//! Transactional bridge from an issued ordinary reservation to exact history.
use super::{OriginalLocalHistoryReservation, consume};
use crate::{Journal, JournalError, LocalHistoryCommitReceipt, Result};
use sync_extend_core_model::{
    Manifest, Operation, SnapshotId, persisted_rename::RenameObservationMap,
};

impl Journal {
    pub(super) fn commit_local_reserved_receipted(
        &mut self,
        expected_root: Option<&SnapshotId>,
        manifest: &Manifest,
        operations: &[Operation],
        timestamp: u64,
        observations: Option<(&RenameObservationMap, usize)>,
        reservation: Option<&OriginalLocalHistoryReservation>,
    ) -> Result<(
        LocalHistoryCommitReceipt,
        Option<super::OriginalNativePhaseChain>,
    )> {
        let result = commit_on_original(&self.connection, &self.original_local_history_issuer,
            self.max_storage_entries, expected_root, manifest, operations, timestamp, observations, reservation)?;
        if reservation.is_none() { self.observe_after_current(&manifest.space_id, result.0.snapshot())?; }
        Ok(result)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn commit_on_original(connection: &rusqlite::Connection, issuer: &std::sync::Arc<()>, instance_max: usize,
    expected_root: Option<&SnapshotId>, manifest: &Manifest, operations: &[Operation], timestamp: u64,
    observations: Option<(&RenameObservationMap, usize)>, reservation: Option<&OriginalLocalHistoryReservation>,
) -> Result<(LocalHistoryCommitReceipt, Option<super::OriginalNativePhaseChain>)> {
    commit_core(connection,issuer,instance_max,expected_root,manifest,operations,timestamp,observations,reservation,
        |tx,reservation|consume(tx,issuer,reservation,expected_root,manifest,operations,timestamp,observations))
}

#[allow(clippy::too_many_arguments)]
fn commit_core<T>(connection:&rusqlite::Connection,_issuer:&std::sync::Arc<()>,instance_max:usize,
    expected_root:Option<&SnapshotId>,manifest:&Manifest,operations:&[Operation],timestamp:u64,
    observations:Option<(&RenameObservationMap,usize)>,reservation:Option<&OriginalLocalHistoryReservation>,
    consume_original:impl FnOnce(&rusqlite::Transaction<'_>,&OriginalLocalHistoryReservation)->Result<T>)
    ->Result<(LocalHistoryCommitReceipt,Option<T>)> {
        crate::sql_integer(timestamp)?;
        manifest.validate()?;
        if operations.len() > sync_extend_core_model::limits::MAX_ENTRIES {
            return Err(JournalError::Invariant(
                "local commit operation count limit",
            ));
        }
        let bounds = match observations {
            Some((_, max)) => {
                crate::storage_policy::validate(max)?;
                crate::storage_policy::capacity_limits(instance_max.min(max))?
            }
            None => crate::storage_policy::capacity_limits(instance_max)?,
        };
        let mut chunk_visits = 0usize;
        for content in manifest
            .entries
            .values()
            .filter_map(|entry| entry.content.as_ref())
        {
            chunk_visits = chunk_visits
                .checked_add(content.chunks.len())
                .ok_or(JournalError::Invariant("local commit chunk count overflow"))?;
            if chunk_visits > sync_extend_core_model::limits::MAX_CHUNKS {
                return Err(JournalError::Invariant("local commit chunk count limit"));
            }
        }
        let snapshot_json = serde_json::to_string(manifest)?;
        if snapshot_json.len() > crate::MAX_OPERATION_BYTES {
            return Err(JournalError::Invariant("local commit snapshot byte limit"));
        }
        let mut operation_json = Vec::new();
        let mut input_bytes = snapshot_json.len() as u64;
        for op in operations {
            op.validate()?;
            crate::sql_integer(op.payload.origin_seq)?;
            let json = serde_json::to_string(op)?;
            if json.len() > crate::MAX_OPERATION_BYTES {
                return Err(JournalError::Invariant("local commit operation byte limit"));
            }
            input_bytes = input_bytes
                .checked_add(json.len() as u64)
                .ok_or(JournalError::Invariant("local commit input byte overflow"))?;
            if input_bytes > sync_extend_core_model::limits::MAX_ENTRIES as u64 * 1024 {
                return Err(JournalError::Invariant(
                    "local commit aggregate input byte limit",
                ));
            }
            operation_json.push(json);
        }
        let observation_bytes = observations
            .map(|(map, max)| {
                map.validate(manifest, max)?;
                crate::rename_observation::serialize_observation(map)
            })
            .transpose()?;
        let observation_json = observation_bytes
            .as_deref()
            .map(std::str::from_utf8)
            .transpose()
            .map_err(|_| JournalError::Invariant("rename observation serialization"))?;
        let evidence_digest = sync_extend_core_model::ContentId::hash(&serde_json::to_vec(&(
            1u32,
            expected_root,
            &snapshot_json,
            &operation_json,
            observation_json,
            timestamp,
        ))?);
        let retained_observation_json = observation_json.map(str::to_owned);
        super::transaction::run(connection, |tx| {
        let view = crate::JournalReadView { connection, dav_read_charge_cache: None };
        let (original_phase_chain, before) = if let Some(reservation) = reservation {
            let prior_reservation_view =
                view.audit_local_commit_capacity(&manifest.space_id, bounds)?;
            let original_phase_chain = consume_original(&tx, reservation)?;
            let consumed_view = view.audit_local_commit_capacity(&manifest.space_id, bounds)?;
            let retained = prior_reservation_view
                .rows
                .iter()
                .filter(|row| {
                    !(row.table() == "local_state" && row.primary_key() == [super::KEY.to_owned()])
                })
                .collect::<Vec<_>>();
            if retained.len() != consumed_view.rows.len()
                || retained.iter().any(|row| {
                    !consumed_view.rows.iter().any(|current| {
                        row.table() == current.table()
                            && row.primary_key() == current.primary_key()
                            && row.columns() == current.columns()
                    })
                })
            {
                return Err(JournalError::Invariant(
                    "original reservation consume collateral rows",
                ));
            }
            // This is already the audited pre-commit state in the same SQL
            // transaction. The collateral check above has made no writes.
            (Some(original_phase_chain), consumed_view)
        } else {
            if view.state(super::KEY)?.is_some() {
                return Err(JournalError::Invariant(
                    "original reserved history defers ordinary commit",
                ));
            }
            (
                None,
                view.audit_local_commit_capacity(&manifest.space_id, bounds)?,
            )
        };
        if observations.is_some() && view.state("worktree")?.is_none() {
            return Err(JournalError::Invariant(
                "observed commit requires initialized worktree",
            ));
        }
        let projection = crate::storage_policy::local_commit::project(
            &before,
            crate::storage_policy::local_commit::Input {
                expected_root,
                manifest,
                operations,
                operation_json: &operation_json,
                snapshot_json: &snapshot_json,
                timestamp,
                observation_json,
            },
        )?;
        let root = crate::commit_history_sql_shared(
            &tx,
            expected_root,
            manifest,
            operations,
            timestamp,
            crate::Completion::None,
        )?;
        if let Some((map, max)) = observations {
            let json = observation_json
                .ok_or(JournalError::Invariant("local observation bytes missing"))?;
            tx.execute(
                "INSERT INTO rename_observations VALUES (?1,?2,?3,?4)",
                rusqlite::params![
                    map.scope.space_id.as_str(),
                    root.as_str(),
                    json,
                    sync_extend_core_model::ContentId::hash(json.as_bytes()).as_str()
                ],
            )?;
            crate::rename_observation::audit_observation(&tx, &manifest.space_id, max)?;
        }
        let after = view.audit_local_commit_capacity(&manifest.space_id, bounds)?;
        projection.receipt(&after)?;
        Ok((
            LocalHistoryCommitReceipt::issued(
                root,
                expected_root.cloned(),
                snapshot_json,
                operation_json,
                retained_observation_json,
                evidence_digest,
            ),
            original_phase_chain,
        ))
        })
}

#[cfg(any(target_os="linux",all(target_os="android",target_arch="aarch64")))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn commit_delete(connection:&rusqlite::Connection,issuer:&std::sync::Arc<()>,maximum:usize,
    manifest:&Manifest,operations:&[Operation],timestamp:u64,observations:&RenameObservationMap,
    reservation:&OriginalLocalHistoryReservation)
    ->Result<(LocalHistoryCommitReceipt,Option<super::OriginalNativeDeletePhaseChain>)> {
    let stored:super::Stored=serde_json::from_str(reservation.exact_json())?;
    stored.validate(maximum)?;
    if stored.version!=6 {return Err(JournalError::Invariant("delete commit purpose"));}
    let baseline=stored.baseline.root()?;
    commit_core(connection,issuer,maximum,Some(&baseline),manifest,operations,timestamp,Some((observations,maximum)),Some(reservation),
        |tx,r|super::file_delete::consume(tx,issuer,r,manifest,operations,timestamp,observations,maximum))
}

#[cfg(any(target_os="linux",all(target_os="android",target_arch="aarch64")))]
#[allow(clippy::too_many_arguments)]
pub(super) fn commit_directory(connection:&rusqlite::Connection,issuer:&std::sync::Arc<()>,maximum:usize,
    manifest:&Manifest,operations:&[Operation],timestamp:u64,observations:&RenameObservationMap,
    reservation:&OriginalLocalHistoryReservation)->Result<(LocalHistoryCommitReceipt,Option<super::OriginalNativeDirectoryPhaseChain>)> {
    super::directory::preflight(connection,maximum)?;
    let stored:super::Stored=serde_json::from_str(reservation.exact_json())?;
    let baseline=stored.baseline.root()?;
    commit_core(connection,issuer,maximum,Some(&baseline),manifest,operations,timestamp,
        Some((observations,maximum)),Some(reservation),|tx,reservation|
            super::directory::consume(tx,issuer,reservation,manifest,operations,timestamp,observations,maximum))
}

#[cfg(any(target_os="linux",all(target_os="android",target_arch="aarch64")))]
pub(crate) fn commit_copy(c:&rusqlite::Connection,issuer:&std::sync::Arc<()>,max:usize,manifest:&Manifest,operations:&[Operation],timestamp:u64,observations:&RenameObservationMap,r:&OriginalLocalHistoryReservation)
    ->Result<(LocalHistoryCommitReceipt,Option<super::OriginalNativeCopyPhaseChain>)> {
    let s:super::Stored=serde_json::from_str(r.exact_json())?;s.validate(max)?;
    if s.version!=7 {return Err(JournalError::Invariant("copy commit purpose"));}
    let baseline=s.baseline.root()?;
    commit_core(c,issuer,max,Some(&baseline),manifest,operations,timestamp,Some((observations,max)),Some(r),
        |tx,r|super::file_copy::consume(tx,issuer,r,manifest,operations,timestamp,observations,max))
}