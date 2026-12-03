use crate::{
    Journal, JournalError, MAX_OPERATION_BYTES, Result, snapshot_retention::audit_snapshot,
    sql_integer, storage_policy,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sync_extend_core_model::*;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotPruning {
    pub format_version: u32,
    pub space_id: SpaceId,
    pub snapshot_id: SnapshotId,
    pub baseline_root: SnapshotId,
    pub pruned_at_ms: u64,
}

#[derive(Debug, Serialize)]
pub struct SnapshotAudit {
    pub snapshot_id: SnapshotId,
    pub created_at_ms: u64,
    pub state: String,
    pub locked: bool,
    pub content_retained: bool,
    pub pruning: Option<SnapshotPruning>,
}

pub(crate) fn require_unpruned(connection: &Connection, id: &SnapshotId) -> Result<()> {
    let exists: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM snapshot_prunings WHERE snapshot_id=?1)",
        [id.as_str()],
        |r| r.get(0),
    )?;
    if exists {
        return Err(JournalError::Invariant(
            "snapshot content has been explicitly pruned",
        ));
    }
    Ok(())
}

pub(crate) fn pruning(
    connection: &Connection,
    space: &SpaceId,
    id: &SnapshotId,
) -> Result<Option<SnapshotPruning>> {
    let length: Option<i64> = connection
        .query_row(
            "SELECT length(CAST(intent AS BLOB)) FROM snapshot_prunings WHERE snapshot_id=?1",
            [id.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    let Some(length) = length else {
        return Ok(None);
    };
    if !(1..=MAX_OPERATION_BYTES as i64).contains(&length) {
        return Err(JournalError::Invariant("snapshot pruning metadata limit"));
    }
    let (stored_space, baseline, json, hash, time): (String, String, String, String, i64) = connection.query_row(
        "SELECT space_id,baseline_root,intent,intent_hash,pruned_at_ms FROM snapshot_prunings WHERE snapshot_id=?1",
        [id.as_str()], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)),
    )?;
    let intent: SnapshotPruning = serde_json::from_str(&json)?;
    if intent.format_version != FORMAT_VERSION
        || intent.space_id != *space
        || stored_space != space.as_str()
        || intent.snapshot_id != *id
        || intent.baseline_root.as_str() != baseline
        || intent.baseline_root == *id
        || sql_integer(intent.pruned_at_ms)? != time
        || ContentId::hash(json.as_bytes()).as_str() != hash
    {
        return Err(JournalError::Invariant(
            "snapshot pruning intent integrity mismatch",
        ));
    }
    // The baseline is an audit dependency only; later retirement must not require its CAS.
    let (json, length): (String, i64) = connection.query_row(
        "SELECT CASE WHEN length(CAST(manifest AS BLOB))<=?3 THEN manifest ELSE '' END,
         length(CAST(manifest AS BLOB)) FROM snapshots WHERE space_id=?1 AND snapshot_id=?2",
        params![space.as_str(), baseline, MAX_OPERATION_BYTES as i64],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if !(1..=MAX_OPERATION_BYTES as i64).contains(&length) {
        return Err(JournalError::Invariant("pruning baseline metadata limit"));
    }
    let manifest: Manifest = serde_json::from_str(&json)?;
    if manifest.space_id != *space || manifest.root()? != intent.baseline_root {
        return Err(JournalError::Invariant(
            "pruning baseline integrity mismatch",
        ));
    }
    Ok(Some(intent))
}

pub(crate) fn validate_pruned_snapshot(
    connection: &Connection,
    space: &SpaceId,
    id: &SnapshotId,
    locked: i64,
    state: &str,
) -> Result<()> {
    let dependent: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM current_manifests WHERE snapshot_id=?1)
            OR EXISTS(SELECT 1 FROM read_leases WHERE snapshot_id=?1)
            OR EXISTS(SELECT 1 FROM mutations WHERE baseline_root=?1 OR committed_snapshot=?1)
            OR EXISTS(SELECT 1 FROM conflict_resolution_native_history WHERE target_root=?1)
            OR EXISTS(SELECT 1 FROM publications WHERE committed_snapshot=?1
                OR json_extract(intent,'$.baseline_root')=?1 OR json_extract(intent,'$.source_snapshot')=?1)
            OR EXISTS(SELECT 1 FROM tree_restore_preparations p
                WHERE ?1 IN (p.baseline_root,p.target_root)
                AND NOT EXISTS(SELECT 1 FROM tree_restore_cancellations WHERE transaction_id=p.transaction_id))",
        [id.as_str()], |r| r.get(0),
    )?;
    if locked != 0 || state != "materialized" || dependent {
        return Err(JournalError::Invariant(
            "pruned snapshot is still protected",
        ));
    }
    let stored_space: String = connection.query_row(
        "SELECT space_id FROM snapshots WHERE snapshot_id=?1",
        [id.as_str()],
        |r| r.get(0),
    )?;
    if stored_space != space.as_str() {
        return Err(JournalError::Invariant("pruned snapshot space mismatch"));
    }
    Ok(())
}

/// Read-only complete protection gate. The caller must hold the same live
/// connection's IMMEDIATE transaction. Returning an observation issues no
/// pruning, retirement or GC authority and writes no clock or owner row.
pub(crate) fn require_pruning_protections(
    journal: &Journal, intent: &SnapshotPruning, minimum_days: u32, max_rows: usize,
    after_exact_pruning: bool,
) -> Result<Option<crate::deletion_retention::ClockRecord>> {
    if journal.connection.is_autocommit() {
        return Err(JournalError::Invariant("snapshot protection requires the actual transaction"));
    }
    let tx = &journal.connection;
    let view = journal.read_view();
    let mut snapshots = view.retained_snapshots(&intent.space_id)?;
    if after_exact_pruning {
        if pruning(tx, &intent.space_id, &intent.snapshot_id)?.as_ref() != Some(intent)
            || snapshots.iter().any(|snapshot| snapshot.snapshot_id == intent.snapshot_id)
        {
            return Err(JournalError::Invariant("exact already-pruned protection target differs"));
        }
        // Reconstruct only this actual terminal's just-pruned target for the
        // unchanged complete policy/causal/current+three gate below. Its
        // immutable manifest and empty current pin rows are audited together.
        snapshots.push(audit_snapshot(tx, &intent.space_id, &intent.snapshot_id)?);
    }
    let current = view
        .current(&intent.space_id)?
        .ok_or(JournalError::Invariant("missing current snapshot"))?;
    if current.root()? != intent.baseline_root {
        return Err(JournalError::Invariant("snapshot pruning baseline changed"));
    }
    let (policy, _) = crate::deletion_retention::effective_policy(
        &tx,
        &intent.space_id,
        sync_extend_core_model::config::HistoryPolicy {
            deleted_min_retention_days: minimum_days,
            ..Default::default()
        },
        max_rows,
    )?;
    // Real local clock sampled inside this owned write transaction. The
    // caller's audit timestamp cannot age a sender-controlled Delete.
    let now = crate::deletion_retention::local_now_ms().unwrap_or(0);
    let protections = crate::deletion_retention::protections(
        &tx,
        &intent.space_id,
        &snapshots,
        policy.deleted_min_retention_days,
        now,
        max_rows,
    )?;
    if protections
        .get(&intent.snapshot_id)
        .is_some_and(|reasons| !reasons.is_empty())
    {
        return Err(JournalError::Invariant(
            "snapshot protected by local deletion retention",
        ));
    }
    let retention_clock =
        journal.pruning_retention_clock(&intent.space_id, policy.deleted_min_retention_days, now)?;
    let target = snapshots
        .iter()
        .find(|s| s.snapshot_id == intent.snapshot_id)
        .ok_or(JournalError::Invariant("pruning target not retained"))?;
    if target.locked || target.state != "materialized" {
        return Err(JournalError::Invariant("snapshot pruning target protected"));
    }
    // The complete prewrite capacity audit validates every durable owner.
    validate_pruned_snapshot(
        &tx,
        &intent.space_id,
        &intent.snapshot_id,
        0,
        "materialized",
    )?;
    let mut ordered = Vec::new();
    let mut visits = 0usize;
    for snapshot in &snapshots {
        for content in snapshot
            .manifest
            .entries
            .values()
            .filter_map(|e| e.content.as_ref())
        {
            visits = visits
                .checked_add(content.chunks.len())
                .filter(|n| *n <= max_rows)
                .ok_or(JournalError::Invariant("pruning reference count limit"))?;
        }
        let rank = snapshot
            .manifest
            .version_vector
            .0
            .values()
            .try_fold(0u64, |sum, n| sum.checked_add(*n))
            .ok_or(JournalError::Invariant("pruning causal rank overflow"))?;
        ordered.push((
            rank,
            &snapshot.snapshot_id,
            &snapshot.manifest.version_vector,
        ));
    }
    ordered.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    if ordered.last().map(|s| s.1) != Some(&intent.baseline_root)
        || ordered
            .windows(2)
            .any(|p| p[1].2 == p[0].2 || !p[1].2.dominates(p[0].2))
        || ordered
            .iter()
            .rev()
            .take(4)
            .any(|s| s.1 == &intent.snapshot_id)
        || ordered.iter().rev().take(4).any(|s| {
            snapshots
                .iter()
                .find(|snapshot| &snapshot.snapshot_id == s.1)
                .is_none_or(|snapshot| snapshot.state != "materialized")
        })
    {
        return Err(JournalError::Invariant(
            "pruning requires causal history outside current plus three",
        ));
    }
    Ok(retention_clock)
}

impl Journal {
    pub fn check_snapshot_prunings(&self, space: &SpaceId, max_entries: usize) -> Result<()> {
        self.snapshot_audit(space, max_entries)?;
        Ok(())
    }
    pub(crate) fn require_unpruned_root(&self, id: &SnapshotId) -> Result<()> {
        require_unpruned(&self.connection, id)
    }

    pub fn snapshot_pruning(
        &self,
        space: &SpaceId,
        id: &SnapshotId,
    ) -> Result<Option<SnapshotPruning>> {
        let snapshot = audit_snapshot(&self.connection, space, id)?;
        let record = pruning(&self.connection, space, id)?;
        if record.is_some() && snapshot.locked {
            return Err(JournalError::Invariant("pruned snapshot locked"));
        }
        Ok(record)
    }

    pub fn snapshot_audit(
        &self,
        space: &SpaceId,
        max_entries: usize,
    ) -> Result<Vec<SnapshotAudit>> {
        self.check_storage_metadata_limit(max_entries)?;
        self.read_view().snapshot_audit(space)
    }

    pub fn prune_snapshot(
        &mut self,
        intent: &SnapshotPruning,
        max_entries: usize,
    ) -> Result<SnapshotPruning> {
        self.prune_snapshot_with_minimum_days(intent, max_entries, 0)
    }

    pub fn prune_snapshot_with_minimum_days(
        &mut self,
        intent: &SnapshotPruning,
        max_entries: usize,
        minimum_days: u32,
    ) -> Result<SnapshotPruning> {
        self.prune_snapshot_with_original_rows(intent, max_entries, minimum_days, None, None, false)
            .map(|(record, _, _)| record)
    }

    /// The native consuming owner retains these actual transaction row sets.
    /// No caller can supply a clock, SQL closure, row prediction or terminal.
    pub(crate) fn prune_snapshot_with_original_rows(
        &mut self,
        intent: &SnapshotPruning,
        max_entries: usize,
        minimum_days: u32,
        original_limits: Option<crate::JournalCapacityLimits>,
        original_baseline: Option<&[crate::JournalStoredRow]>,
        require_new: bool,
    ) -> Result<(SnapshotPruning, Vec<crate::JournalStoredRow>, Vec<crate::JournalStoredRow>)> {
        let ordinary = self.writer_capacity_limits(max_entries)?;
        let bounds = original_limits.unwrap_or(ordinary);
        let physical = crate::deletion_retention::physical::PhysicalMetadataGuard::capture(self)?;
        if intent.format_version != FORMAT_VERSION || intent.snapshot_id == intent.baseline_root {
            return Err(JournalError::Invariant("invalid snapshot pruning intent"));
        }
        sql_integer(intent.pruned_at_ms)?;
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let view = self.read_view();
        let before = view.audit_history_capacity(&intent.space_id, bounds)?;
        if original_baseline.is_some_and(|expected| before.rows != expected) {
            return Err(JournalError::Invariant(
                "native snapshot pruning IMMEDIATE complete baseline differs",
            ));
        }
        if let Some(old) = pruning(&tx, &intent.space_id, &intent.snapshot_id)? {
            if require_new {
                return Err(JournalError::Invariant(
                    "native snapshot pruning requires a new actual transaction terminal",
                ));
            }
            if old.baseline_root != intent.baseline_root {
                return Err(JournalError::Invariant(
                    "snapshot pruning request baseline mismatch",
                ));
            }
            physical.verify(self)?;
            tx.commit()?;
            return Ok((old, Vec::new(), Vec::new()));
        }
        storage_policy::history::within(&before.report)?;
        let retention_clock = require_pruning_protections(
            self, intent, minimum_days, bounds.max_rows as usize, false,
        )?;
        let json = serde_json::to_string(intent)?;
        storage_policy::history::admit_pruning(&before, &json, retention_clock.as_ref())?;
        if let Some(clock) = &retention_clock {
            self.write_retention_clock(&tx, clock)?;
        }
        tx.execute(
            "INSERT INTO snapshot_prunings VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                intent.snapshot_id.as_str(),
                intent.space_id.as_str(),
                intent.baseline_root.as_str(),
                json,
                ContentId::hash(json.as_bytes()).as_str(),
                sql_integer(intent.pruned_at_ms)?,
            ],
        )?;
        tx.execute(
            "DELETE FROM snapshot_objects WHERE snapshot_id=?1",
            [intent.snapshot_id.as_str()],
        )?;
        let after = view.audit_history_capacity(&intent.space_id, bounds)?;
        storage_policy::history::snapshot_pruned(
            &before,
            &after,
            intent,
            &json,
            retention_clock.as_ref(),
        )?;
        storage_policy::history::within(&after.report)?;
        physical.verify(self)?;
        // Ordinary callers retain their old allocation behavior. Only the
        // actual consuming native caller requests complete terminal evidence.
        let rows = if require_new {
            (before.rows.clone(), after.rows.clone())
        } else {
            (Vec::new(), Vec::new())
        };
        tx.commit()?;
        physical
            .verify(self)
            .map_err(|error| JournalError::RetentionMetadataAfterCommit {
                action: "snapshot pruning",
                identity: intent.snapshot_id.to_string(),
                error: Box::new(error),
            })?;
        Ok((intent.clone(), rows.0, rows.1))
    }
}

impl crate::JournalReadView<'_> {
    pub(crate) fn require_snapshot_retained(&self, space: &SpaceId, id: &SnapshotId) -> Result<()> {
        if pruning(self.connection, space, id)?.is_some() {
            return Err(JournalError::Invariant(
                "snapshot content has been explicitly pruned",
            ));
        }
        Ok(())
    }

    pub(crate) fn snapshot_audit(&self, space: &SpaceId) -> Result<Vec<SnapshotAudit>> {
        let mut statement = self.connection.prepare("SELECT snapshot_id FROM snapshots WHERE space_id=?1 ORDER BY created_at_ms,snapshot_id")?;
        let ids: Vec<String> = statement
            .query_map([space.as_str()], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        ids.into_iter()
            .map(|id| {
                let id = id.parse()?;
                let snapshot = audit_snapshot(self.connection, space, &id)?;
                let pruning = pruning(self.connection, space, &id)?;
                Ok(SnapshotAudit {
                    snapshot_id: id,
                    created_at_ms: snapshot.created_at_ms,
                    state: snapshot.state,
                    locked: snapshot.locked,
                    content_retained: pruning.is_none(),
                    pruning,
                })
            })
            .collect()
    }
}
