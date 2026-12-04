//! Original signed inbox materialization. Reception and provenance already
//! exist: this writer cannot insert an operation or change any receive cursor.
use super::*;
use crate::OriginalPageEnvelope;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sync_extend_core_model::{Change, ContentId, EntryKind, Manifest, SnapshotId};
use sync_extend_platform_fs::{OriginalUnixSqliteSessionBinding, SealedUnixNativeFile};

pub struct PreparedOriginalUnixMaterialization {
    binding: OriginalUnixSqliteSessionBinding,
    before: ContentId,
    after: ContentId,
    turn: u32,
    envelope: OriginalPageEnvelope,
    index: usize,
    baseline: Manifest,
    manifest: Manifest,
    intent: Vec<u8>,
    transition: ordered::OriginalUnixTransitionRecord,
}
impl PreparedOriginalUnixMaterialization {
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn durable_intent_bytes(&self) -> &[u8] {
        &self.intent
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    tag: String,
    keys: [(u64, u64, u32); 7],
    turn: u32,
    before: ContentId,
    after: ContentId,
    input: ContentId,
    bytes: u64,
    request: ContentId,
    index: usize,
}

fn mutable(table: &str) -> bool {
    matches!(
        table,
        "operations"
            | "snapshots"
            | "snapshot_objects"
            | "current_manifests"
            | "rename_observations"
            | "gc_invalidations"
    )
}
fn authorize(context: AuthContext<'_>) -> Authorization {
    match context.action {
        AuthAction::Insert { table_name }
            if context.database_name == Some("main")
                && matches!(table_name, "snapshots" | "snapshot_objects") =>
        {
            Authorization::Allow
        }
        AuthAction::Insert {
            table_name: "gc_invalidations",
        } if context.database_name == Some("main")
            && context.accessor == Some("gc_snapshot_pin_insert") =>
        {
            Authorization::Allow
        }
        AuthAction::Update {
            table_name: "operations",
            column_name: "state",
        }
        | AuthAction::Update {
            table_name: "current_manifests",
            column_name: "snapshot_id",
        } if context.database_name == Some("main") => Authorization::Allow,
        AuthAction::Delete {
            table_name: "rename_observations",
        } if context.database_name == Some("main")
            && matches!(
                context.accessor,
                Some("rename_observation_current_insert" | "rename_observation_current_update")
            ) =>
        {
            Authorization::Allow
        }
        _ => restricted(context),
    }
}

pub(super) fn projected(
    envelope: &OriginalPageEnvelope,
    baseline: &Manifest,
    index: usize,
) -> Result<Manifest> {
    let page = &envelope.signed_page.page;
    envelope
        .signed_page
        .verify(
            &envelope.source,
            &envelope.receiver,
            &page.channel_binding,
            page.after_sequence,
        )
        .map_err(|_| JournalError::Invariant("original native exact signed page"))?;
    let op = &page
        .operations
        .get(index)
        .ok_or(JournalError::Invariant("original native page index"))?
        .operation;
    if baseline.space_id != page.space_id || baseline.version_vector != op.payload.causal {
        return Err(JournalError::Invariant(
            "original native exact applied predecessor",
        ));
    }
    let mut manifest = baseline.clone();
    match &op.payload.change {
        Change::Put { entry } => {
            if manifest.tombstones.contains_key(&entry.entry_id)
                || manifest.entries.get(&entry.entry_id).is_some_and(|old| {
                    old.path != entry.path
                        || old.kind != entry.kind
                        || old.kind == EntryKind::Directory
                })
                || entry.kind == EntryKind::Directory && entry.metadata.is_some()
            {
                return Err(JournalError::Invariant(
                    "original native Put exact identity/kind",
                ));
            }
            manifest
                .entries
                .insert(entry.entry_id.clone(), entry.clone());
        }
        Change::Rename { entry_id, path } => {
            let old = manifest
                .entries
                .get(entry_id)
                .ok_or(JournalError::Invariant("original native rename absent"))?;
            if old.path == *path || has_children(&manifest, old) {
                return Err(JournalError::Invariant(
                    "original native indivisible subtree plan required",
                ));
            }
            manifest
                .entries
                .get_mut(entry_id)
                .expect("same original entry")
                .path = path.clone();
        }
        Change::Delete { entry_id } => {
            let old = manifest
                .entries
                .get(entry_id)
                .ok_or(JournalError::Invariant("original native delete absent"))?;
            if has_children(&manifest, old) {
                return Err(JournalError::Invariant(
                    "original native indivisible subtree plan required",
                ));
            }
            manifest.entries.remove(entry_id);
            manifest
                .tombstones
                .insert(entry_id.clone(), op.op_id.clone());
        }
    }
    manifest
        .version_vector
        .observe(page.origin_device.clone(), op.payload.origin_seq);
    manifest.validate()?;
    Ok(manifest)
}
fn has_children(manifest: &Manifest, entry: &sync_extend_core_model::Entry) -> bool {
    entry.kind == EntryKind::Directory
        && manifest.entries.values().any(|child| {
            child
                .path
                .as_str()
                .starts_with(&format!("{}/", entry.path.as_str()))
        })
}

fn apply_sql(
    journal: &mut Journal,
    envelope: &OriginalPageEnvelope,
    index: usize,
    baseline: &Manifest,
    manifest: &Manifest,
    bounds: NodeInspectionBounds,
    planning: bool,
    mut charge: Option<&mut planner::PlannerCharge>,
) -> Result<(SnapshotId, ContentId)> {
    if planning {
        let call = local_commit::LocalCall::begin_with(journal, bounds, authorize)?;
        let result = apply_sql(
            call.journal,
            envelope,
            index,
            baseline,
            manifest,
            bounds,
            false,
            charge,
        );
        return call.finish(result);
    }
    if projected(envelope, baseline, index)? != *manifest {
        return Err(JournalError::Invariant(
            "original native exact target projection",
        ));
    }
    let page = &envelope.signed_page.page;
    let signed = &page.operations[index];
    let op = &signed.operation;
    let request = page
        .request_id()
        .map_err(|_| JournalError::Invariant("original native request identity"))?;
    let root = manifest.root()?;
    journal.require_unpruned_root(&root)?;
    let tx = Transaction::new_unchecked(&journal.connection, TransactionBehavior::Immediate)?;
    let view = JournalReadView {
        connection: &tx,
        dav_read_charge_cache: None,
    };
    if view.state("space_id")?.as_deref() != Some(page.space_id.as_str())
        || view.state("device_id")?.as_deref() != Some(page.receiver_device.as_str())
        || view.current(&page.space_id)?.as_ref() != Some(baseline)
        || crate::cursor(&tx, &page.space_id, &page.origin_device)? < op.payload.origin_seq
    {
        return Err(JournalError::Invariant(
            "original native retained receiver/baseline/cursor",
        ));
    }
    let stored: String = tx.query_row("SELECT CASE WHEN length(CAST(envelope AS BLOB))<=16777216 THEN envelope ELSE NULL END FROM original_page_inbox WHERE request_id=?1", [request.as_str()], |row| row.get(0))?;
    if serde_json::from_str::<OriginalPageEnvelope>(&stored)? != *envelope {
        return Err(JournalError::Invariant(
            "original native retained envelope differs",
        ));
    }
    let proof = crate::original_provenance::audit_rows(&tx, None)?;
    if !proof.contains(&crate::RemotePublicationProof {
        public_key: envelope.source.public_key,
        operation: op.clone(),
        signature: signed.signature.clone(),
    }) {
        return Err(JournalError::Invariant(
            "original native retained signature proof differs",
        ));
    }
    let unsettled: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM publications WHERE space_id=?1 AND (state!='committed' OR cleaned=0)) OR EXISTS(SELECT 1 FROM mutations WHERE space_id=?1 AND state IN ('prepared','executing','quarantined','moved','replaced')) OR EXISTS(SELECT 1 FROM deletion_retention_policies WHERE minimum_days!=0)", [page.space_id.as_str()], |row| row.get(0))?;
    if unsettled {
        return Err(JournalError::Invariant(
            "original native active lineage or retention policy requires dedicated owner",
        ));
    }
    let state: Option<(String, String)> = tx.query_row("SELECT payload,state FROM operations WHERE op_id=?1 AND space_id=?2 AND origin_device_id=?3 AND origin_seq=?4",
        params![op.op_id.as_str(),page.space_id.as_str(),page.origin_device.as_str(),crate::sql_integer(op.payload.origin_seq)?], |row| Ok((row.get(0)?,row.get(1)?))).optional()?;
    if state != Some((serde_json::to_string(op)?, "received".into())) {
        return Err(JournalError::Invariant(
            "original native exact existing received row required",
        ));
    }
    let mut audit = || -> Result<_> {
        let audited = JournalReadView {
            connection: &tx,
            dav_read_charge_cache: None,
        }
        .audit_original_provenance_capacity(
            &page.space_id,
            bounds.max_entries,
            bounds.capacity,
        )?;
        if let Some(charge) = charge.as_deref_mut() {
            charge.audited(&audited.rows)?;
        }
        Ok(audited)
    };
    let before = audit()?;
    crate::storage_policy::receive::tree_gate(&before)?;
    crate::storage_policy::receive::completion_gate(&before)?;
    if tx.execute("UPDATE operations SET state='materialized' WHERE op_id=?1 AND payload=?2 AND state='received'",
        params![op.op_id.as_str(),serde_json::to_string(op)?])? != 1 { return Err(JournalError::Invariant("original native exact materialized transition")); }
    tx.execute(
        "INSERT INTO snapshots VALUES(?1,?2,?3,?4,'materialized',0)",
        params![
            root.as_str(),
            page.space_id.as_str(),
            serde_json::to_string(manifest)?,
            crate::sql_integer(op.payload.created_at_ms)?
        ],
    )?;
    if tx.execute(
        "UPDATE current_manifests SET snapshot_id=?1 WHERE space_id=?2 AND snapshot_id=?3",
        params![
            root.as_str(),
            page.space_id.as_str(),
            baseline.root()?.as_str()
        ],
    )? != 1
    {
        return Err(JournalError::Invariant(
            "original native exact current handoff",
        ));
    }
    let pins = manifest
        .entries
        .values()
        .filter_map(|entry| entry.content.as_ref())
        .flat_map(|content| content.chunks.iter().map(|chunk| &chunk.content_id))
        .collect::<std::collections::BTreeSet<_>>();
    for pin in pins {
        tx.execute(
            "INSERT INTO snapshot_objects VALUES(?1,?2)",
            params![root.as_str(), pin.as_str()],
        )?;
    }
    let after = audit()?;
    if !after.report.within_accounted_limits()
        || before
            .rows
            .iter()
            .filter(|row| !mutable(row.table()))
            .map(JournalStoredRow::fingerprint)
            .ne(after
                .rows
                .iter()
                .filter(|row| !mutable(row.table()))
                .map(JournalStoredRow::fingerprint))
    {
        return Err(JournalError::Invariant(
            "original native complete capacity/protected history differs",
        ));
    }
    let rows = local_commit::rows_digest(&after.rows);
    tx.commit()?;
    Ok((root, rows))
}

impl<'namespace> OriginalUnixRestoredJournal<'namespace> {
    pub fn original_retained_envelope(
        &mut self,
        request: &ContentId,
    ) -> Result<OriginalPageEnvelope> {
        self.verify()?;
        let call = OriginalInspectionCall::begin(
            &mut self
                .journal
                .as_mut()
                .expect("same original Journal")
                .connection,
            self.bounds,
        )?;
        let result = (|| -> Result<_> {
            let bytes: String = call.connection.query_row("SELECT CASE WHEN length(CAST(envelope AS BLOB))<=16777216 THEN envelope ELSE NULL END FROM original_page_inbox WHERE request_id=?1", [request.as_str()], |row| row.get(0))?;
            if bytes.len() > sync_extend_transport::MAX_ORIGINAL_PAGE_BYTES + 128 * 1024 {
                return Err(JournalError::Invariant(
                    "original native envelope byte bound",
                ));
            }
            let envelope: OriginalPageEnvelope = serde_json::from_str(&bytes)?;
            if envelope.signed_page.page.request_id().ok().as_ref() != Some(request) {
                return Err(JournalError::Invariant(
                    "original native retained request differs",
                ));
            }
            Ok(envelope)
        })();
        call.finish(result)
    }
    /// Complete retained original proof and applied frontier, without receive writes.
    pub fn observe_received_original_materialized(
        &mut self,
        envelope: &OriginalPageEnvelope,
    ) -> Result<Manifest> {
        self.verify()?;
        let manifest = self.current_original_manifest()?;
        self.invalidate_audit();
        let call = OriginalInspectionCall::begin(
            &mut self.journal.as_mut().expect("same Journal").connection,
            self.bounds,
        )?;
        let result = observe_materialized(&call.connection, envelope, &manifest);
        call.finish(result)?;
        self.verify()?;
        Ok(manifest)
    }
    pub fn prepare_received_original_step(
        &mut self,
        envelope: &OriginalPageEnvelope,
        approved_origin: &[u8; 32],
        index: usize,
        maximum_storage_entries: usize,
    ) -> Result<PreparedOriginalUnixMaterialization> {
        self.verify()?;
        if &envelope.source.public_key != approved_origin
            || envelope.signed_page.page.operations.len() != 1
            || index != 0
            || maximum_storage_entries == 0
            || self.next_local_turn >= 128
        {
            return Err(JournalError::Invariant(
                "original native current approval/turn bounds",
            ));
        }
        let baseline = self.current_original_manifest()?;
        let manifest = projected(envelope, &baseline, index)?;
        let before = local_commit::rows_digest(&self.expected);
        let bounds = self.bounds;
        let after = self.plan_original(maximum_storage_entries, |planner, charge| {
            let actual = metadata::planning_rows(planner, &baseline.space_id, bounds, charge)?;
            if local_commit::rows_digest(&actual) != before {
                return Err(JournalError::Invariant(
                    "original native planner complete before",
                ));
            }
            Ok(apply_sql(
                planner,
                envelope,
                index,
                &baseline,
                &manifest,
                bounds,
                true,
                Some(charge),
            )?
            .1)
        })?;
        let manifest_bytes = serde_json::to_vec(&manifest)?.len() as u64;
        let pins = manifest
            .entries
            .values()
            .filter_map(|entry| entry.content.as_ref())
            .map(|content| content.chunks.len() as u64)
            .sum();
        self.admit_local_storage_changes(
            std::collections::BTreeMap::from([
                (
                    "operations",
                    (
                        1,
                        serde_json::to_vec(&envelope.signed_page.page.operations[index].operation)?
                            .len() as u64
                            + 512,
                    ),
                ),
                ("snapshots", (1, manifest_bytes + 256)),
                ("snapshot_objects", (pins, 192)),
                ("current_manifests", (1, 160)),
                ("rename_observations", (0, 0)),
                (
                    "gc_invalidations",
                    (
                        self.expected
                            .iter()
                            .filter(|row| row.table() == "gc_marks")
                            .count() as u64,
                        128,
                    ),
                ),
            ]),
            false,
            maximum_storage_entries,
            true,
        )?;
        let loan = self.io.as_ref().expect("same original IO").session_loan()?;
        let (input, bytes) = crate::backup_image::native_history_persistence::bounded_digest(
            &(envelope, &baseline, &manifest),
            32 * 1024 * 1024,
        )?;
        let request = envelope
            .signed_page
            .page
            .request_id()
            .map_err(|_| JournalError::Invariant("original native exact request"))?;
        let intent = serde_json::to_vec(&Intent {
            tag: "sync-extend.original-unix-received-materialization.v1".into(),
            keys: loan
                .observed_keys()?
                .map(|key| (key.device, key.inode, key.uid)),
            turn: self.next_local_turn,
            before: before.clone(),
            after: after.clone(),
            input,
            bytes,
            request: request.clone(),
            index,
        })?;
        if intent.len() > 4096 {
            return Err(JournalError::Invariant("original native intent byte bound"));
        }
        let transition = self.reserve_transition(
            ordered::OriginalUnixTransitionInput::OriginalReceivedStep {
                request,
                index: index as u32,
                expected: baseline.root()?,
                root: manifest.root()?,
            },
            &intent,
        )?;
        Ok(PreparedOriginalUnixMaterialization {
            binding: loan.binding()?,
            before,
            after,
            turn: self.next_local_turn,
            envelope: envelope.clone(),
            index,
            baseline,
            manifest,
            intent,
            transition,
        })
    }
    pub fn commit_received_original_step<'owner>(
        &'owner mut self,
        prepared: PreparedOriginalUnixMaterialization,
        intent: &SealedUnixNativeFile<'_>,
    ) -> Result<local_commit::OriginalUnixCommittedLocal<'owner, 'namespace>> {
        self.verify()?;
        let loan = self.io.as_ref().expect("same original IO").session_loan()?;
        loan.verify_binding(&prepared.binding)?;
        loan.verify_durable_intent(intent, &prepared.intent)?;
        if self.next_local_turn != prepared.turn
            || local_commit::rows_digest(&self.expected) != prepared.before
        {
            return Err(JournalError::Invariant(
                "original native current complete frontier differs",
            ));
        }
        self.poisoned = true;
        let call = local_commit::LocalCall::begin_with(
            self.journal.as_mut().expect("same original Journal"),
            self.bounds,
            authorize,
        )?;
        let applied = apply_sql(
            call.journal,
            &prepared.envelope,
            prepared.index,
            &prepared.baseline,
            &prepared.manifest,
            self.bounds,
            false,
            None,
        );
        let (root, _) = call.finish(applied)?;
        self.checkpoint_forwarded_wal()?;
        let actual = self.audit_rows()?;
        if local_commit::rows_digest(&actual) != prepared.after {
            return Err(JournalError::Invariant(
                "original native exact all-table result differs",
            ));
        }
        self.complete_transition(prepared.transition, &actual)?;
        self.expected = actual;
        self.next_local_turn += 1;
        self.poisoned = false;
        Ok(local_commit::OriginalUnixCommittedLocal {
            owner: self,
            root,
            rows: prepared.after,
            turn: prepared.turn + 1,
            finished: false,
        })
    }
}

fn observe_materialized(
    connection: &rusqlite::Connection,
    envelope: &OriginalPageEnvelope,
    manifest: &Manifest,
) -> Result<()> {
    let page = &envelope.signed_page.page;
    envelope
        .signed_page
        .verify(
            &envelope.source,
            &envelope.receiver,
            &page.channel_binding,
            page.after_sequence,
        )
        .map_err(|_| JournalError::Invariant("original Applied signed domain"))?;
    let request = page
        .request_id()
        .map_err(|_| JournalError::Invariant("original Applied request"))?;
    let stored:String=connection.query_row("SELECT CASE WHEN length(CAST(envelope AS BLOB))<=16777216 THEN envelope ELSE NULL END FROM original_page_inbox WHERE request_id=?1",[request.as_str()],|r|r.get(0))?;
    if serde_json::from_str::<OriginalPageEnvelope>(&stored)? != *envelope
        || page.operations.is_empty()
    {
        return Err(JournalError::Invariant(
            "original Applied exact retained inbox",
        ));
    }
    let proof = crate::original_provenance::audit_rows(connection, None)?;
    for signed in &page.operations {
        let op = &signed.operation;
        let (payload,state):(String,String)=connection.query_row("SELECT CASE WHEN length(CAST(payload AS BLOB))<=16777216 THEN payload ELSE NULL END,state FROM operations WHERE op_id=?1",[op.op_id.as_str()],|r|Ok((r.get(0)?,r.get(1)?)))?;
        if payload != serde_json::to_string(op)?
            || state != "materialized"
            || manifest.version_vector.get(&page.origin_device) < op.payload.origin_seq
            || !proof.contains(&crate::RemotePublicationProof {
                public_key: envelope.source.public_key,
                operation: op.clone(),
                signature: signed.signature.clone(),
            })
        {
            return Err(JournalError::Invariant(
                "original Applied exact materialized signature proof",
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_transition(
    connection: &rusqlite::Connection,
    record: &ordered::OriginalUnixTransitionRecord,
    intent: &[u8],
    request: &ContentId,
    index: u32,
    expected: &SnapshotId,
    root: &SnapshotId,
) -> Result<()> {
    let described: Intent = serde_json::from_slice(intent)?;
    if described.tag != "sync-extend.original-unix-received-materialization.v1"
        || described.keys != record.keys
        || described.turn != record.turn
        || described.before != record.before
        || described.after != record.after
        || described.request != *request
        || described.index != index as usize
    {
        return Err(JournalError::Invariant(
            "original native ordered exact intent",
        ));
    }
    let encoded:String=connection.query_row("SELECT CASE WHEN length(CAST(envelope AS BLOB))<=16777216 THEN envelope ELSE NULL END FROM original_page_inbox WHERE request_id=?1",[request.as_str()],|row|row.get(0))?;
    let envelope: OriginalPageEnvelope = serde_json::from_str(&encoded)?;
    let view = JournalReadView {
        connection,
        dav_read_charge_cache: None,
    };
    let baseline = view.snapshot(&record.space, expected)?;
    let manifest = view.snapshot(&record.space, root)?;
    if projected(&envelope, &baseline, index as usize)? != manifest {
        return Err(JournalError::Invariant(
            "original native ordered target differs",
        ));
    }
    // OriginalReceivedStep is currently one complete signed operation, so the
    // ordered witness must prove that exact original operation materialized.
    observe_materialized(connection, &envelope, &manifest)?;
    let (input, bytes) = crate::backup_image::native_history_persistence::bounded_digest(
        &(&envelope, &baseline, &manifest),
        32 * 1024 * 1024,
    )?;
    if input != described.input || bytes != described.bytes {
        return Err(JournalError::Invariant(
            "original native ordered input differs",
        ));
    }
    Ok(())
}
