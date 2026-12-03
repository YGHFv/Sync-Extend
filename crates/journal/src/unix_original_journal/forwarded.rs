//! Original-session forwarding with exact signed history and native completions.
use super::*;
use crate::forwarded_page_inbox::VerifiedRows;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use sync_extend_core_model::{Change, ContentId, EntryKind, Manifest, SnapshotId};
use sync_extend_platform_fs::{OriginalUnixSqliteSessionBinding, SealedUnixNativeFile};
use sync_extend_transport::ForwardedPageEnvelope;
#[path = "forwarded_subtree.rs"]
mod subtree;
pub use subtree::OriginalUnixForwardedSubtreePlan;

pub struct PreparedOriginalUnixForwardedOperation {
    binding: OriginalUnixSqliteSessionBinding,
    before: ContentId,
    after: ContentId,
    retention: bool,
    index: usize,
    subtree: bool,
    turn: u32,
    envelope: ForwardedPageEnvelope,
    baseline: Manifest,
    manifest: Manifest,
    intent: Vec<u8>,
    transition: ordered::OriginalUnixTransitionRecord,
}
impl PreparedOriginalUnixForwardedOperation {
    pub fn durable_intent_bytes(&self) -> &[u8] {
        &self.intent
    }
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    /// Bind the independently admitted original subtree before any durable
    /// intent. The digest describes native originals; it grants no authority.
    pub fn bind_native_subtree(mut self, native: ContentId) -> Result<Self> {
        if !self.subtree { return Err(JournalError::Invariant("original subtree preparation required")); }
        let mut intent: Intent = serde_json::from_slice(&self.intent)?;
        if intent.native.is_some() { return Err(JournalError::Invariant("original subtree already bound")); }
        intent.native = Some(native.clone());
        self.intent = serde_json::to_vec(&intent)?;
        if self.intent.len() > 4096 { return Err(JournalError::Invariant("subtree bound intent byte limit")); }
        let ordered::OriginalUnixTransitionInput::ForwardedSubtree { native: bound, .. } = &mut self.transition.input else {
            return Err(JournalError::Invariant("original subtree transition required"));
        };
        *bound = Some(native);
        self.transition.intent = ContentId::hash(&self.intent);
        if serde_json::to_vec(&self.transition)?.len() > ordered::MAX_RECEIPT_BYTES {
            return Err(JournalError::Invariant("subtree bound ordered receipt byte limit"));
        }
        Ok(self)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    tag: String,
    space: SpaceId,
    keys: [(u64, u64, u32); 7],
    turn: u32,
    before: ContentId,
    after: ContentId,
    #[serde(default)]
    retention: bool,
    #[serde(default)]
    index: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    subtree: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    native: Option<ContentId>,
    input: ContentId,
    bytes: u64,
}
fn is_false(value: &bool) -> bool { !*value }
fn mutable(table: &str) -> bool {
    matches!(
        table,
        "operations"
            | "receive_cursors"
            | "original_operation_provenance"
            | "forwarded_page_inbox"
            | "snapshots"
            | "snapshot_objects"
            | "current_manifests"
            | "rename_observations"
            | "gc_invalidations"
    )
}
fn retention_table(table: &str) -> bool {
    matches!(
        table,
        "deletion_retention_clock" | "deletion_retention_observations"
    )
}
fn retention_authorize(context: AuthContext<'_>) -> Authorization {
    match context.action {
        AuthAction::Insert { table_name }
            if context.database_name == Some("main") && retention_table(table_name) =>
        {
            Authorization::Allow
        }
        AuthAction::Update {
            table_name: "deletion_retention_clock",
            ..
        } if context.database_name == Some("main") => Authorization::Allow,
        _ => restricted(context),
    }
}
fn authorize(context: AuthContext<'_>) -> Authorization {
    match context.action {
        AuthAction::Insert { table_name }
            if context.database_name == Some("main")
                && mutable(table_name)
                && !matches!(table_name, "rename_observations" | "gc_invalidations") =>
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
            table_name: "receive_cursors",
            column_name: "contiguous_seq",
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
fn input_manifest(
    envelope: &ForwardedPageEnvelope,
    baseline: &Manifest,
    index: usize,
) -> Result<Manifest> {
    envelope
        .validate()
        .map_err(|_| JournalError::Invariant("Unix forwarded signatures"))?;
    manifest_for_step(&envelope.signed_page.page, baseline, index)
}

fn manifest_for_step(
    page: &sync_extend_transport::ForwardedOperationPage,
    baseline: &Manifest,
    index: usize,
) -> Result<Manifest> {
    crate::backup_image::inspection_deadline::check()?;
    if page.operations.is_empty()
        || page.operations.len() > 128
        || index >= page.operations.len()
        || page.space_id != baseline.space_id
    {
        return Err(JournalError::Invariant(
            "Unix forwarded bounded file operation required",
        ));
    }
    let op = &page.operations[index].operation;
    if op.payload.causal != baseline.version_vector
        || baseline.version_vector.get(&page.origin_device)
            != page
                .after_sequence
                .checked_add(index as u64)
                .ok_or(JournalError::Invariant("Unix forwarded index overflow"))?
        || page
            .after_sequence
            .checked_add(index as u64)
            .and_then(|n| n.checked_add(1))
            != Some(op.payload.origin_seq)
    {
        return Err(JournalError::Invariant(
            "Unix forwarded exact causal frontier",
        ));
    }
    let mut manifest = baseline.clone();
    match &op.payload.change {
        Change::Put { entry } => {
            if entry.kind == EntryKind::Directory
                && (entry.content.is_some()
                    || entry.metadata.is_some()
                    || baseline.entries.contains_key(&entry.entry_id))
                || entry.kind == EntryKind::File && entry.content.is_none()
                || baseline.tombstones.contains_key(&entry.entry_id)
                || baseline
                    .entries
                    .get(&entry.entry_id)
                    .is_some_and(|old| old.kind != entry.kind || old.path != entry.path)
                || baseline.entries.values().any(|old| {
                    old.entry_id != entry.entry_id
                        && old.path.collision_key() == entry.path.collision_key()
                })
            {
                return Err(JournalError::Invariant(
                    "Unix forwarded file Put baseline differs",
                ));
            }
            manifest
                .entries
                .insert(entry.entry_id.clone(), entry.clone());
        }
        Change::Rename { entry_id, path } => {
            let entry = manifest
                .entries
                .get_mut(entry_id)
                .ok_or(JournalError::Invariant(
                    "Unix forwarded rename original file absent",
                ))?;
            if entry.path == *path
                || entry.kind == EntryKind::Directory
                    && baseline.entries.values().any(|child| {
                        child
                            .path
                            .as_str()
                            .starts_with(&format!("{}/", entry.path.as_str()))
                    })
                || baseline
                    .entries
                    .values()
                    .any(|old| old.path.collision_key() == path.collision_key())
            {
                return Err(JournalError::Invariant(
                    "Unix forwarded rename requires absent destination",
                ));
            }
            entry.path = path.clone();
        }
        Change::Delete { entry_id } => {
            if baseline.entries.get(entry_id).is_none_or(|entry| {
                entry.kind == EntryKind::Directory
                    && baseline.entries.values().any(|child| {
                        child
                            .path
                            .as_str()
                            .starts_with(&format!("{}/", entry.path.as_str()))
                    })
            }) {
                return Err(JournalError::Invariant(
                    "Unix forwarded delete original file absent",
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

fn snapshot_pins(manifest: &Manifest) -> Result<std::collections::BTreeSet<&ContentId>> {
    let mut pins = std::collections::BTreeSet::new();
    for content in manifest.entries.values().filter_map(|entry| entry.content.as_ref()) {
        crate::backup_image::inspection_deadline::check()?;
        pins.extend(content.chunks.iter().map(|chunk| &chunk.content_id));
    }
    Ok(pins)
}
// This function is private to the original-owner module and its inert planner.
// The live caller reaches it only with an original-bound durable native intent.
fn apply_sql(
    journal: &mut Journal,
    verified: &VerifiedRows<'_>,
    baseline: &Manifest,
    manifest: &Manifest,
    bounds: NodeInspectionBounds,
    planning: bool,
    index: usize,
    subtree: bool,
    charge: Option<&mut planner::PlannerCharge>,
) -> Result<(SnapshotId, ContentId)> {
    if planning {
        let call = local_commit::LocalCall::begin_with(journal, bounds, authorize)?;
        let result = apply_transaction(call.journal, verified, baseline, manifest, bounds, true, index, subtree, charge);
        return call.finish(result);
    }
    apply_transaction(journal, verified, baseline, manifest, bounds, false, index, subtree, charge)
}

fn apply_transaction(
    journal: &mut Journal,
    verified: &VerifiedRows<'_>,
    baseline: &Manifest,
    manifest: &Manifest,
    bounds: NodeInspectionBounds,
    planning: bool,
    index: usize,
    subtree: bool,
    mut charge: Option<&mut planner::PlannerCharge>,
) -> Result<(SnapshotId, ContentId)> {
    let envelope = verified.envelope();
    let planned = if subtree {
        subtree::plan(envelope, baseline)?.manifest
    } else {
        manifest_for_step(&envelope.signed_page.page, baseline, index)?
    };
    if planned != *manifest {
        return Err(JournalError::Invariant(
            "Unix forwarded exact materialized manifest",
        ));
    }
    let page = &envelope.signed_page.page;
    let selected = if subtree {
        page.operations.as_slice()
    } else {
        &page.operations[index..index + 1]
    };
    let signed = &selected[0];
    let op = &signed.operation;
    let root = manifest.root()?;
    let baseline_root = baseline.root()?;
    let tx = Transaction::new_unchecked(&journal.connection, TransactionBehavior::Immediate)?;
    let view = JournalReadView {
        connection: &tx,
        dav_read_charge_cache: None,
    };
    if view.state("space_id")?.as_deref() != Some(page.space_id.as_str())
        || view.state("device_id")?.as_deref() != Some(page.receiver_device.as_str())
        || view.current(&page.space_id)?.as_ref() != Some(baseline)
        || crate::cursor(&tx, &page.space_id, &page.origin_device)?
            != page
                .after_sequence
                .checked_add(index as u64)
                .ok_or(JournalError::Invariant("Unix forwarded index overflow"))?
    {
        return Err(JournalError::Invariant(
            "Unix forwarded original receiver baseline or cursor differs",
        ));
    }
    let mut audit = || -> Result<_> {
        let phase = planning.then(|| crate::webdav_native::VerifiedDavReadChargePhase::read_archived(&tx)).transpose()?;
        let audited = JournalReadView { connection: &tx, dav_read_charge_cache: phase.as_ref().map(|phase| phase.reader()) }
            .audit_forwarded_capacity(&page.space_id, bounds.max_entries, bounds.capacity, verified)?;
        if let Some(charge) = charge.as_deref_mut() { charge.audited(&audited.rows)?; }
        Ok(audited)
    };
    let current = audit()?;
    crate::storage_policy::receive::tree_gate(&current)?;
    crate::storage_policy::receive::completion_gate(&current)?;
    let unsettled: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM publications WHERE space_id=?1 AND (state!='committed' OR cleaned=0)) OR EXISTS(SELECT 1 FROM operations WHERE space_id=?1 AND state!='materialized')", [page.space_id.as_str()], |row| row.get(0))?;
    if unsettled {
        return Err(JournalError::Invariant(
            "Unix forwarded pending receive/native cleanup must finish first",
        ));
    }

    for (device, sequence) in &op.payload.causal.0 {
        if crate::cursor(&tx, &page.space_id, device)? < *sequence {
            return Err(JournalError::Invariant(
                "Unix forwarded causal reception missing",
            ));
        }
    }
    for signed in selected {
        let operation = &signed.operation;
        let duplicate: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM operations WHERE op_id=?1 OR (space_id=?2 AND origin_device_id=?3 AND origin_seq=?4))",
            params![operation.op_id.as_str(),page.space_id.as_str(),page.origin_device.as_str(),crate::sql_integer(operation.payload.origin_seq)?], |row| row.get(0))?;
        if duplicate {
            return Err(JournalError::Invariant(
                "Unix forwarded duplicate cannot enter mutation preparation",
            ));
        }
    }
    let request = page
        .request_id()
        .map_err(|_| JournalError::Invariant("Unix forwarded request"))?;
    let existing: Option<String> = tx
        .query_row(
            "SELECT envelope FROM forwarded_page_inbox WHERE request_id=?1",
            [request.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    if index == 0 {
        if existing.is_some() {
            return Err(JournalError::Invariant(
                "Unix forwarded new page already retained",
            ));
        }
        for signed in &page.operations {
            let present:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM original_operation_provenance WHERE space_id=?1 AND origin_device_id=?2 AND origin_seq=?3) OR EXISTS(SELECT 1 FROM operations WHERE space_id=?1 AND origin_device_id=?2 AND origin_seq=?3)",
                params![page.space_id.as_str(),page.origin_device.as_str(),crate::sql_integer(signed.operation.payload.origin_seq)?],|r|r.get(0))?;
            if present {
                return Err(JournalError::Invariant(
                    "Unix forwarded page contains existing original",
                ));
            }
        }
    } else {
        if existing.as_deref() != Some(serde_json::to_string(envelope)?.as_str()) {
            return Err(JournalError::Invariant(
                "Unix forwarded exact admitted page absent",
            ));
        }
        let proofs = crate::original_provenance::audit_rows(&tx, Some(verified))?;
        for (prior, signed) in page.operations.iter().enumerate() {
            let actual = crate::RemotePublicationProof {
                public_key: envelope.origin.public_key,
                operation: signed.operation.clone(),
                signature: signed.signature.clone(),
            };
            if !proofs.contains(&actual) {
                return Err(JournalError::Invariant(
                    "Unix forwarded admitted original provenance absent",
                ));
            }
            if prior < index {
                let materialized:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM operations WHERE op_id=?1 AND payload=?2 AND state='materialized')",params![signed.operation.op_id.as_str(),serde_json::to_string(&signed.operation)?],|r|r.get(0))?;
                if !materialized {
                    return Err(JournalError::Invariant(
                        "Unix forwarded prior page step incomplete",
                    ));
                }
            }
        }
    }
    journal.require_unpruned_root(&root)?;
    let old: Option<String> = tx
        .query_row(
            "SELECT snapshot_id FROM snapshots WHERE snapshot_id=?1",
            [root.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    if old.is_some() {
        return Err(JournalError::Invariant(
            "Unix forwarded snapshot already present",
        ));
    }
    if index == 0 {
        for signed in &page.operations {
            let (_, values) = verified.proof_row(signed.operation.op_id.as_str())
                .ok_or(JournalError::Invariant("Unix forwarded verified provenance absent"))?;
            let _permit = journal.original_operation_issuance.permit(values.clone())?;
            if tx.execute(
                "INSERT INTO original_operation_provenance VALUES(?1,?2,?3,?4,?5,?6)",
                rusqlite::params_from_iter(values),
            )? != 1
            {
                return Err(JournalError::Invariant(
                    "Unix forwarded original provenance insert",
                ));
            }
        }
        let _permit = journal
            .original_operation_issuance
            .permit(verified.inbox_columns().to_vec())?;
        if tx.execute(
            "INSERT INTO forwarded_page_inbox VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            rusqlite::params_from_iter(verified.inbox_columns()),
        )? != 1
        {
            return Err(JournalError::Invariant("Unix forwarded exact inbox insert"));
        }
    }
    for signed in selected {
        let operation = &signed.operation;
        let json = serde_json::to_string(operation)?;
        tx.execute(
            "INSERT INTO operations VALUES(?1,?2,?3,?4,?5,'received')",
            params![
                operation.op_id.as_str(),
                page.space_id.as_str(),
                page.origin_device.as_str(),
                crate::sql_integer(operation.payload.origin_seq)?,
                json
            ],
        )?;
        crate::set_cursor(
            &tx,
            &page.space_id,
            &page.origin_device,
            operation.payload.origin_seq,
        )?;
        if tx.execute("UPDATE operations SET state='materialized' WHERE op_id=?1 AND payload=?2 AND state='received'",
            params![operation.op_id.as_str(),json])? != 1 {
            return Err(JournalError::Invariant("Unix forwarded exact received to materialized transition"));
        }
    }
    tx.execute(
        "INSERT INTO snapshots VALUES(?1,?2,?3,?4,'materialized',0)",
        params![
            root.as_str(),
            page.space_id.as_str(),
            serde_json::to_string(manifest)?,
            crate::sql_integer(
                selected
                    .last()
                    .expect("nonempty signed selection")
                    .operation
                    .payload
                    .created_at_ms
            )?
        ],
    )?;
    if tx.execute(
        "UPDATE current_manifests SET snapshot_id=?1 WHERE space_id=?2 AND snapshot_id=?3",
        params![
            root.as_str(),
            page.space_id.as_str(),
            baseline_root.as_str()
        ],
    )? != 1
    {
        return Err(JournalError::Invariant(
            "Unix forwarded exact current handoff",
        ));
    }
    for content in snapshot_pins(manifest)? {
        tx.execute("INSERT INTO snapshot_objects VALUES (?1,?2)", params![root.as_str(), content.as_str()])?;
    }
    let after = audit()?;
    if !after.report.within_accounted_limits() {
        return Err(JournalError::Invariant(
            "Unix forwarded complete postwrite capacity",
        ));
    }
    if current
        .rows
        .iter()
        .filter(|r| !mutable(r.table()))
        .map(JournalStoredRow::fingerprint)
        .ne(after
            .rows
            .iter()
            .filter(|r| !mutable(r.table()))
            .map(JournalStoredRow::fingerprint))
    {
        return Err(JournalError::Invariant(
            "Unix forwarded protected history changed",
        ));
    }
    let rows = local_commit::rows_digest(&after.rows);
    tx.commit()?;
    Ok((root, rows))
}
impl<'namespace> OriginalUnixRestoredJournal<'namespace> {
    /// Pure full-history planning over a validated copied closed image. No
    /// source connection, writable descriptor or materialization grant exists.
    pub fn preflight_closed_forwarded_image(image:&[u8],envelope:&ForwardedPageEnvelope,
        bounds:NodeInspectionBounds,maximum_storage_entries:usize,start:usize,subtree:bool)->Result<bool> {
        bounds.validate()?;
        let mut charge = planner::PlannerCharge::new(bounds)?;
        charge.backup_bytes(image.len() as u64)?;
        let verified = VerifiedRows::new(envelope)?;
        if image.len()<512 || image.len()>256*1024*1024 || image.get(18..20)!=Some(&[1,1])
            || maximum_storage_entries==0 || start>=envelope.signed_page.page.operations.len() {
            return Err(JournalError::Invariant("Unix preopen exact bounded image and page"));
        }
        let mut memory=metadata::Memory(Some(rusqlite::Connection::open_in_memory()?));
        let setup=(||->Result<()> {
            let connection=memory.0.as_mut().expect("same inert preopen memory");
            crate::backup_image::inspection_deadline::install_memory(connection)?;
            connection.deserialize_read_exact(rusqlite::MAIN_DB,std::io::Cursor::new(image),image.len(),false)?;
            bounds.configure_planning_connection(connection)?;
            connection.pragma_update(None,"query_only",false)?;
            connection.pragma_update(None,"trusted_schema",true)?;
            Ok(())
        })();
        if let Err(error)=setup {return memory.close(Err(error));}
        let connection=memory.0.take().expect("same inert preopen transfer");
        let planner=match Journal::from_original_planning_memory_retaining(connection,
            std::path::Path::new("closed-unix-forwarded-preflight"),bounds.max_entries.min(maximum_storage_entries)) {
            Ok(planner)=>planner,
            Err((connection,error))=>return metadata::close_prepared_connection(connection,Err(error)),
        };
        let mut planner=metadata::Planner(Some(planner));
        let outcome=(||->Result<bool> {
            let planner=planner.0.as_mut().expect("same inert preopen planner");
            let page=&envelope.signed_page.page;
            let mut current=planner.current(&page.space_id)?.ok_or(JournalError::Invariant("Unix preopen current manifest absent"))?;
            let request=page.request_id().map_err(|_|JournalError::Invariant("Unix preopen request identity"))?;
            let present:bool=planner.connection.query_row("SELECT EXISTS(SELECT 1 FROM forwarded_page_inbox WHERE request_id=?1)",[request.as_str()],|row|row.get(0))?;
            if start==0 && present {observe_materialized(&planner.connection,envelope,&current)?;return Ok(true);}
            if start>0 {observe_materialized_prefix(&planner.connection,envelope,&current,start)?;}
            if subtree {
                if start!=0 {return Err(JournalError::Invariant("Unix preopen subtree prefix unsupported"));}
                let target=subtree::plan(envelope,&current)?.manifest;
                apply_sql(planner,&verified,&current,&target,bounds,true,0,true,Some(&mut charge))?;
                return Ok(false);
            }
            for index in start..page.operations.len() {
                let target=manifest_for_step(page,&current,index)?;
                apply_sql(planner,&verified,&current,&target,bounds,true,index,false,Some(&mut charge))?;
                current=target;
            }
            Ok(false)
        })();
        planner.close(outcome)
    }

    /// Validate the complete original page on one exact inert planning image,
    /// then reserve all cumulative B-tree/WAL growth before the first intent.
    /// Retains only the current portable manifest; no page-sized manifest vector
    /// or execution authority leaves this planning call.
    pub fn preflight_forwarded_file_page(
        &mut self,
        envelope: &ForwardedPageEnvelope,
        approved_origin: &[u8; 32],
        approved_forwarder: &[u8; 32],
        maximum_storage_entries: usize,
    ) -> Result<()> {
        self.preflight_forwarded_file_suffix(
            envelope,
            approved_origin,
            approved_forwarder,
            maximum_storage_entries,
            0,
        )
    }
    /// Revalidate the complete remaining suffix against the same live Journal.
    /// Existing signed inbox/prefix is audited before any new original intent.
    pub fn preflight_forwarded_file_suffix(
        &mut self,
        envelope: &ForwardedPageEnvelope,
        approved_origin: &[u8; 32],
        approved_forwarder: &[u8; 32],
        maximum_storage_entries: usize,
        start: usize,
    ) -> Result<()> {
        self.forwarded_plan = None;
        let started = Instant::now();
        self.verify()?;
        let verified = VerifiedRows::new(envelope)?;
        let page = &envelope.signed_page.page;
        if maximum_storage_entries == 0
            || maximum_storage_entries > sync_extend_core_model::limits::MAX_ENTRIES
            || page.operations.is_empty()
            || page.operations.len() > 128
            || start >= page.operations.len()
            || &envelope.origin.public_key != approved_origin
            || &envelope.forwarder.public_key != approved_forwarder
            || self
                .next_local_turn
                .checked_add((page.operations.len() - start) as u32)
                .is_none_or(|n| n >= 4096)
        {
            return Err(JournalError::Invariant(
                "Unix forwarded complete bounded independent page",
            ));
        }
        let loan = self.io.as_ref().ok_or(JournalError::Invariant("actual physical IO absent"))?.session_loan()?;
        let [(_, main_maximum), ..] = loan.file_extents()?;
        Self::check_forwarded_operations_extent(page.operations.len() - start, main_maximum)?;
        let baseline = self.current_original_manifest()?;
        let before = local_commit::rows_digest(&self.expected);
        let bounds = self.bounds;
        let turn = self.next_local_turn;
        let stamp = forwarded_plan::PlanStamp::capture(self)?;
        let (max_operation, max_manifest, pins, steps) =
            self.plan_original(maximum_storage_entries, |planner, charge| {
                if local_commit::rows_digest(&metadata::planning_rows(
                    planner,
                    &baseline.space_id,
                    bounds, charge,
                )?) != before
                {
                    return Err(JournalError::Invariant(
                        "Unix forwarded page exact original planner",
                    ));
                }
                let mut current = baseline.clone();
                let mut max_operation = 0u64;
                let mut max_manifest = 0u64;
                let mut pins = 0u64;
                let mut snapshot_bytes = 0u64;
                let mut rows = before.clone();
                let mut steps = Vec::with_capacity(page.operations.len() - start);
                for index in start..page.operations.len() {
                    let manifest = manifest_for_step(page, &current, index)?;
                    let (_, operation_bytes) =
                        crate::backup_image::native_history_persistence::bounded_digest(
                            &page.operations[index].operation,
                            1024 * 1024,
                        )?;
                    let (_, manifest_bytes) =
                        crate::backup_image::native_history_persistence::bounded_digest(
                            &manifest,
                            bounds.capacity.max_logical_bytes.min(32 * 1024 * 1024),
                        )?;
                    snapshot_bytes = snapshot_bytes
                        .checked_add(manifest_bytes)
                        .filter(|bytes| *bytes <= bounds.capacity.max_logical_bytes)
                        .ok_or(JournalError::Invariant(
                            "Unix page aggregate planned snapshot bytes",
                        ))?;
                    max_operation = max_operation.max(operation_bytes);
                    max_manifest = max_manifest.max(manifest_bytes);
                    pins = pins.checked_add(snapshot_pins(&manifest)?.len() as u64)
                        .ok_or(JournalError::Invariant("Unix page pin arithmetic"))?;
                    let (input, _) = crate::backup_image::native_history_persistence::bounded_digest(
                        &(envelope, &current, &manifest), 32 * 1024 * 1024,
                    )?;
                    let (_, after) = apply_sql(
                        planner, &verified, &current, &manifest, bounds, true, index, false, Some(charge),
                    )?;
                    steps.push(forwarded_plan::ForwardedStep { index, turn: turn + (index - start) as u32,
                        before: rows, after: after.clone(), input });
                    rows = after;
                    current = manifest;
                }
                Ok((max_operation, max_manifest, pins, steps))
            })?;
        let count = (page.operations.len() - start) as u64;
        let retention = self.expected.iter().any(|row| {
            row.table() == "deletion_retention_policies" && row.columns().iter().any(|column| {
                column.name == "minimum_days"
                    && matches!(&column.value,crate::JournalStorageColumnValue::Integer(n) if *n!=0)
            })
        });
        let changes = BTreeMap::from([
            ("operations", (count, max_operation + 512)),
            ("receive_cursors", (count, 192)),
            (
                "original_operation_provenance",
                (if start == 0 { count } else { 0 }, max_operation + 2048),
            ),
            (
                "forwarded_page_inbox",
                (
                    u64::from(start == 0),
                    serde_json::to_vec(envelope)?.len() as u64 + 1024,
                ),
            ),
            ("snapshots", (count, max_manifest + 256)),
            ("snapshot_objects", (pins, 192)),
            ("current_manifests", (count, 160)),
            ("rename_observations", (0, 0)),
            (
                "deletion_retention_clock",
                (if retention { count } else { 0 }, 4300),
            ),
            (
                "deletion_retention_observations",
                (
                    if retention {
                        self.expected
                            .iter()
                            .filter(|row| row.table() == "operations")
                            .count() as u64
                            + count
                    } else {
                        0
                    },
                    4600,
                ),
            ),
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
        ]);
        self.admit_local_storage_transactions(
            changes,
            count * if retention { 2 } else { 1 },
            maximum_storage_entries,
            !retention && page.operations.len() > 1,
        )?;
        self.verify()?;
        // Keep only a hint from the completed full suffix preflight while the
        // actual source still has the same generation, rows, turn and native IO.
        let plan = if stamp.unchanged(self)? {
            Some(forwarded_plan::ForwardedPlan::new(stamp,
                *approved_origin, *approved_forwarder, maximum_storage_entries, steps))
        } else { None };
        if started.elapsed() >= self.bounds.max_query_time {
            return Err(JournalError::Invariant(
                "Unix forwarded complete page preparation deadline",
            ));
        }
        self.forwarded_plan = plan;
        Ok(())
    }
    /// Recompute one portable intermediate state for pure native admission.
    /// This validates the original envelope and exact causal input; it conveys
    /// no Journal approval, native owner, or prepared write authority.
    pub fn forwarded_file_manifest(
        envelope: &ForwardedPageEnvelope,
        baseline: &Manifest,
        index: usize,
    ) -> Result<Manifest> {
        input_manifest(envelope, baseline, index)
    }

    pub fn verified_forwarded_file_manifest(
        verified: &sync_extend_transport::VerifiedForwardedPage,
        baseline: &Manifest,
        index: usize,
    ) -> Result<Manifest> {
        manifest_for_step(verified.page(), baseline, index)
    }
    /// Both keys must come from the caller's current independent approval
    /// store. Wire identities verify signatures and never approve themselves.
    /// This prepared value conveys no native write or Applied-signing right.
    pub fn prepare_forwarded_file_operation(
        &mut self,
        envelope: &ForwardedPageEnvelope,
        approved_origin: &[u8; 32],
        approved_forwarder: &[u8; 32],
        maximum_storage_entries: usize,
    ) -> Result<PreparedOriginalUnixForwardedOperation> {
        if envelope.signed_page.page.operations.len() != 1 {
            return Err(JournalError::Invariant(
                "Unix forwarded single file operation required",
            ));
        }
        self.prepare_forwarded_file_step(
            envelope,
            approved_origin,
            approved_forwarder,
            maximum_storage_entries,
            0,
        )
    }
    /// Index is in the original signed envelope; no reconstructed subpage is signed or stored.
    pub fn prepare_forwarded_file_step(
        &mut self,
        envelope: &ForwardedPageEnvelope,
        approved_origin: &[u8; 32],
        approved_forwarder: &[u8; 32],
        maximum_storage_entries: usize,
        index: usize,
    ) -> Result<PreparedOriginalUnixForwardedOperation> {
        self.prepare_forwarded_selection(
            envelope,
            approved_origin,
            approved_forwarder,
            maximum_storage_entries,
            index,
            false,
        )
    }
    pub fn prepare_forwarded_subtree_page(
        &mut self,
        envelope: &ForwardedPageEnvelope,
        approved_origin: &[u8; 32],
        approved_forwarder: &[u8; 32],
        maximum_storage_entries: usize,
    ) -> Result<PreparedOriginalUnixForwardedOperation> {
        self.prepare_forwarded_selection(
            envelope,
            approved_origin,
            approved_forwarder,
            maximum_storage_entries,
            0,
            true,
        )
    }
    fn prepare_forwarded_selection(
        &mut self,
        envelope: &ForwardedPageEnvelope,
        approved_origin: &[u8; 32],
        approved_forwarder: &[u8; 32],
        maximum_storage_entries: usize,
        index: usize,
        subtree: bool,
    ) -> Result<PreparedOriginalUnixForwardedOperation> {
        // A failed preparation drops the whole hint; it is restored only after
        // every current approval, capacity and native check below succeeds.
        let mut plan = self.forwarded_plan.take();
        let started = Instant::now();
        self.verify()?;
        if &envelope.origin.public_key != approved_origin
            || &envelope.forwarder.public_key != approved_forwarder
            || self.next_local_turn >= 4096
            || maximum_storage_entries == 0
            || maximum_storage_entries > sync_extend_core_model::limits::MAX_ENTRIES
        {
            return Err(JournalError::Invariant(
                "Unix forwarded independently approved bounded input",
            ));
        }
        let baseline = self.current_original_manifest()?;
        let subtree_plan = subtree.then(|| subtree::plan(envelope, &baseline)).transpose()?;
        let manifest = if let Some(plan) = &subtree_plan {
            plan.manifest.clone()
        } else {
            input_manifest(envelope, &baseline, index)?
        };
        let operation_count = if subtree {
            envelope.signed_page.page.operations.len() as u64
        } else {
            1
        };
        let (input, bytes) = crate::backup_image::native_history_persistence::bounded_digest(
            &(envelope, &baseline, &manifest),
            32 * 1024 * 1024,
        )?;
        let before = local_commit::rows_digest(&self.expected);
        let bounds = self.bounds;
        let cached = if let Some(plan) = plan.as_ref().filter(|_| !subtree) {
            plan.after(self, approved_origin, approved_forwarder, maximum_storage_entries,
                index, &before, &input)?
        } else { None };
        if cached.is_none() { plan = None; }
        let after = if let Some(after) = cached { after } else {
            self.plan_original(maximum_storage_entries, |planner, charge| {
            let rows = metadata::planning_rows(planner, &baseline.space_id, bounds, charge)?;
            if local_commit::rows_digest(&rows) != before {
                return Err(JournalError::Invariant(
                    "Unix forwarded planner exact before",
                ));
            }
            apply_sql(
                planner, &VerifiedRows::new(envelope)?, &baseline, &manifest, bounds, true, index, subtree, Some(charge),
            )?;
            Ok(local_commit::rows_digest(&metadata::planning_rows(
                planner,
                &baseline.space_id,
                bounds, charge,
            )?))
            })?
        };
        // Every mutable B-tree and its indexes are reserved against actual VFS
        // extents before the owner can create the durable intent or work file.
        let retention = self.expected.iter().any(|row| {
            row.table() == "deletion_retention_policies"
            && row.columns().iter().any(|column| column.name == "minimum_days"
                && matches!(&column.value, crate::JournalStorageColumnValue::Integer(n) if *n != 0))
        });
        let operation_bytes = envelope
            .signed_page
            .page
            .operations
            .iter()
            .map(|signed| serde_json::to_vec(&signed.operation).map(|raw| raw.len() as u64))
            .collect::<std::result::Result<Vec<_>, _>>()?
            .into_iter()
            .max()
            .ok_or(JournalError::Invariant("Unix forwarded nonempty page"))?;
        let envelope_bytes = serde_json::to_vec(envelope)?.len() as u64;
        let manifest_bytes = serde_json::to_vec(&manifest)?.len() as u64;
        let pins = snapshot_pins(&manifest)?.len() as u64;
        self.admit_local_storage_changes(
            std::collections::BTreeMap::from([
                ("operations", (operation_count, operation_bytes + 512)),
                ("receive_cursors", (1, 192)),
                (
                    "original_operation_provenance",
                    (
                        if index == 0 {
                            envelope.signed_page.page.operations.len() as u64
                        } else {
                            0
                        },
                        operation_bytes + 2048,
                    ),
                ),
                (
                    "forwarded_page_inbox",
                    (u64::from(index == 0), envelope_bytes + 1024),
                ),
                ("snapshots", (1, manifest_bytes + 256)),
                ("snapshot_objects", (pins, 192)),
                ("current_manifests", (1, 160)),
                ("rename_observations", (0, 0)),
                ("deletion_retention_clock", (u64::from(retention), 4300)),
                (
                    "deletion_retention_observations",
                    (
                        if retention {
                            self.expected
                                .iter()
                                .filter(|r| r.table() == "operations")
                                .count() as u64
                                + operation_count
                        } else {
                            0
                        },
                        4600,
                    ),
                ),
                (
                    "gc_invalidations",
                    (
                        self.expected
                            .iter()
                            .filter(|r| r.table() == "gc_marks")
                            .count() as u64,
                        128,
                    ),
                ),
            ]),
            retention,
            maximum_storage_entries,
            !subtree && !retention && envelope.signed_page.page.operations.len() > 1,
        )?;
        let loan = self.io.as_ref().expect("same original IO").session_loan()?;
        let intent = serde_json::to_vec(&Intent {
            tag: if subtree {
                "sync-extend.original-unix-forwarded-subtree.v5"
            } else {
                "sync-extend.original-unix-forwarded-file.v4"
            }
            .into(),
            space: self.space.clone(),
            keys: loan.observed_keys()?.map(|k| (k.device, k.inode, k.uid)),
            turn: self.next_local_turn,
            before: before.clone(),
            after: after.clone(),
            retention,
            index,
            subtree,
            native: None,
            input,
            bytes,
        })?;
        if intent.len() > 4096 {
            return Err(JournalError::Invariant("Unix forwarded intent bound"));
        }
        let transition =
            self.reserve_transition(
                if subtree {
                    ordered::OriginalUnixTransitionInput::ForwardedSubtree {
                        request: envelope.signed_page.page.request_id().map_err(|_| {
                            JournalError::Invariant("Unix forwarded subtree request")
                        })?,
                        expected: baseline.root()?,
                        root: manifest.root()?,
                        native: None,
                        envelope: ContentId::hash(&serde_json::to_vec(&serde_json::to_value(envelope)?)?),
                        source: subtree_plan.as_ref().expect("planned subtree").source().clone(),
                        destination: subtree_plan.as_ref().expect("planned subtree").destination().cloned(),
                    }
                } else {
                    ordered::OriginalUnixTransitionInput::ForwardedFileStep {
                        index: u32::try_from(index)
                            .map_err(|_| JournalError::Invariant("Unix forwarded step index"))?,
                        request: envelope
                            .signed_page
                            .page
                            .request_id()
                            .map_err(|_| JournalError::Invariant("Unix forwarded request"))?,
                        expected: baseline.root()?,
                        root: manifest.root()?,
                    }
                },
                &intent,
            )?;
        let prepared = PreparedOriginalUnixForwardedOperation {
            binding: loan.binding()?,
            before,
            after,
            retention,
            index,
            subtree,
            turn: self.next_local_turn,
            envelope: envelope.clone(),
            baseline,
            manifest,
            intent,
            transition,
        };
        self.verify()?;
        let plan = match plan {
            Some(plan) if plan.unchanged(self)? => Some(plan),
            _ => None,
        };
        if started.elapsed() >= self.bounds.max_query_time {
            return Err(JournalError::Invariant(
                "Unix forwarded complete preparation deadline",
            ));
        }
        self.forwarded_plan = plan;
        Ok(prepared)
    }
    /// The original durable intent binds history to this actual session.
    /// Materialized history alone is not Applied: only the node issuer may
    /// sign after complete held-worktree/CAS observation and native closure.
    pub fn commit_forwarded_file_operation<'owner>(
        &'owner mut self,
        prepared: PreparedOriginalUnixForwardedOperation,
        intent: &SealedUnixNativeFile<'_>,
    ) -> Result<local_commit::OriginalUnixCommittedLocal<'owner, 'namespace>> {
        let plan = self.forwarded_plan.take();
        self.verify()?;
        let plan = if let Some(plan) = plan.filter(|_| !prepared.subtree && !prepared.retention) {
            let (input, _) = crate::backup_image::native_history_persistence::bounded_digest(
                &(&prepared.envelope, &prepared.baseline, &prepared.manifest), 32 * 1024 * 1024,
            )?;
            if plan.matches_result(self, prepared.index, prepared.turn, &prepared.before, &prepared.after, &input)? {
                Some(plan)
            } else { None }
        } else { None };
        if prepared.subtree && !matches!(&prepared.transition.input,
            ordered::OriginalUnixTransitionInput::ForwardedSubtree { native: Some(_), .. }) {
            return Err(JournalError::Invariant("original subtree native admission absent"));
        }
        let loan = self.io.as_ref().expect("same original IO").session_loan()?;
        loan.verify_binding(&prepared.binding)?;
        loan.verify_durable_intent(intent, &prepared.intent)?;
        if self.next_local_turn != prepared.turn
            || local_commit::rows_digest(&self.expected) != prepared.before
        {
            return Err(JournalError::Invariant(
                "Unix forwarded original baseline changed",
            ));
        }
        self.poisoned = true;
        let call = local_commit::LocalCall::begin_with(
            self.journal.as_mut().expect("same original Journal"),
            self.bounds,
            authorize,
        )?;
        let result = VerifiedRows::new(&prepared.envelope).and_then(|verified| apply_sql(
            call.journal,
            &verified,
            &prepared.baseline,
            &prepared.manifest,
            self.bounds,
            false,
            prepared.index,
            prepared.subtree,
            None,
        ));
        let (root, _) = call.finish(result)?;
        if !prepared.subtree && !prepared.retention && prepared.envelope.signed_page.page.operations.len() > 1 {
            // This ordinary multi-step writer reserves one complete dirty set
            // at a time. Retire its WAL frames before permitting another step.
            // No pointer, alternate database or pathname crosses this call.
            self.checkpoint_forwarded_wal()?;
        }
        // Establish the new WAL reader before observing its native state. The
        // generation PRAGMAs may be served without a B-tree read; the first
        // actual read after our commit can legitimately advance SHM read marks.
        // This read conveys no audit approval: the existing complete receipt
        // audit below must still match every planned row under a stable stamp.
        if plan.is_some() {
            let call = OriginalInspectionCall::begin(
                &mut self.journal.as_mut().expect("same original Journal").connection,
                self.bounds,
            )?;
            let current: Result<String> = call.connection.query_row(
                "SELECT snapshot_id FROM current_manifests WHERE space_id=?1",
                [self.space.as_str()], |row| row.get(0),
            ).map_err(Into::into);
            if call.finish(current)? != root.as_str() {
                return Err(JournalError::Invariant("Unix forwarded committed reader root differs"));
            }
        }
        // The authorized commit invalidates the old generation. Observe before
        // its existing full receipt audit; never bless an unaudited later state.
        let stamp = plan.as_ref().map(|_| forwarded_plan::PlanStamp::capture(self)).transpose()?;
        let mut actual = self.audit_rows()?;
        if local_commit::rows_digest(&actual) != prepared.after {
            return Err(JournalError::Invariant(
                "Unix forwarded exact planned all-table receipt",
            ));
        }
        if prepared.retention {
            // The actual local clock is read only now, after native history is
            // effective. An inert planner cannot supply or backdate this clock.
            let call = local_commit::LocalCall::begin_with(
                self.journal.as_mut().expect("same Journal"),
                self.bounds,
                retention_authorize,
            )?;
            let observed = call.journal.admit_effective_observations(
                &self.space,
                &root,
                call.journal.max_storage_entries(),
            );
            call.finish(observed)?;
            let retained = self.audit_rows()?;
            if actual
                .iter()
                .filter(|r| !retention_table(r.table()))
                .map(JournalStoredRow::fingerprint)
                .ne(retained
                    .iter()
                    .filter(|r| !retention_table(r.table()))
                    .map(JournalStoredRow::fingerprint))
            {
                return Err(JournalError::Invariant(
                    "Unix forwarded retention changed unrelated history",
                ));
            }
            actual = retained;
        }
        self.io
            .as_ref()
            .expect("same original IO")
            .session_loan()?
            .verify_durable_intent(intent, &prepared.intent)?;
        self.complete_transition(prepared.transition, &actual)?;
        let stamp = match stamp {
            Some(stamp) if stamp.unchanged(self)? => Some(stamp),
            _ => None,
        };
        self.expected = actual;
        self.next_local_turn += 1;
        self.poisoned = false;
        if let (Some(plan), Some(stamp)) = (plan, stamp) {
            self.forwarded_plan = plan.advance(stamp, local_commit::rows_digest(&self.expected), self.next_local_turn);
        }
        let rows = local_commit::rows_digest(&self.expected);
        let turn = self.next_local_turn;
        Ok(local_commit::OriginalUnixCommittedLocal {
            owner: self,
            root,
            rows,
            turn,
            finished: false,
        })
    }
    /// Read the original bounded inbox envelope for checkpoint verification.
    /// The returned signed description conveys no native or Applied authority.
    pub fn original_forwarded_envelope(&mut self, request:&ContentId)->Result<ForwardedPageEnvelope> {
        self.original_forwarded_envelopes(&[request.clone()].into_iter().collect())?
            .remove(request).ok_or(JournalError::Invariant("original checkpoint envelope absent"))
    }
    /// One exclusive read scope verifies the complete bounded checkpoint set.
    /// No callback or writable connection escapes this owner.
    pub fn original_forwarded_envelopes(&mut self, requests:&std::collections::BTreeSet<ContentId>)
        ->Result<BTreeMap<ContentId,ForwardedPageEnvelope>> {
        if requests.is_empty() || requests.len()>64 {
            return Err(JournalError::Invariant("bounded original checkpoint request set"));
        }
        self.verify()?;
        let call=OriginalInspectionCall::begin(&mut self.journal.as_mut().expect("same original inbox Journal").connection,
            self.bounds)?;
        let result=(|| {
            let mut envelopes=BTreeMap::new();
            for request in requests {
                let raw:String=call.connection.query_row(
                    "SELECT CASE WHEN length(CAST(envelope AS BLOB))<=?2 THEN envelope ELSE NULL END FROM forwarded_page_inbox WHERE request_id=?1",
                    params![request.as_str(),crate::sql_integer(sync_extend_core_model::operation_batch::MAX_OPERATION_BATCH_BYTES as u64)?],|row|row.get(0))?;
                let envelope:ForwardedPageEnvelope=serde_json::from_str(&raw)?;
                envelope.validate().map_err(|_|JournalError::Invariant("checkpoint original envelope signatures"))?;
                if envelope.signed_page.page.request_id().map_err(|_|JournalError::Invariant("checkpoint request"))?!=*request {
                    return Err(JournalError::Invariant("checkpoint original request differs"));
                }
                envelopes.insert(request.clone(),envelope);
            }
            Ok(envelopes)
        })();
        let envelope=call.finish(result)?;self.verify()?;Ok(envelope)
    }
    pub fn forwarded_page_already_materialized(
        &mut self,
        envelope: &ForwardedPageEnvelope,
    ) -> Result<bool> {
        self.verify()?;
        envelope
            .validate()
            .map_err(|_| JournalError::Invariant("Unix forwarded replay signatures"))?;
        let request = envelope
            .signed_page
            .page
            .request_id()
            .map_err(|_| JournalError::Invariant("Unix forwarded replay request"))?;
        let manifest = self.current_original_manifest()?;
        self.invalidate_audit();
        let call = OriginalInspectionCall::begin(
            &mut self.journal.as_mut().expect("same Journal").connection,
            self.bounds,
        )?;
        let found = (|| {
            let read = Transaction::new_unchecked(&call.connection, TransactionBehavior::Deferred)?;
            let present: bool = call.connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM forwarded_page_inbox WHERE request_id=?1)",
                [request.as_str()],
                |r| r.get(0),
            )?;
            if present {
                observe_materialized(&call.connection, envelope, &manifest)?;
            }
            read.rollback()?;
            Ok(present)
        })();
        let found = call.finish(found)?;
        self.verify()?;
        Ok(found)
    }
    pub fn observe_forwarded_materialized(
        &mut self,
        envelope: &ForwardedPageEnvelope,
    ) -> Result<Manifest> {
        self.verify()?;
        let manifest = self.current_original_manifest()?;
        self.invalidate_audit();
        let call = OriginalInspectionCall::begin(
            &mut self.journal.as_mut().expect("same Journal").connection,
            self.bounds,
        )?;
        let result = (|| {
            let read = Transaction::new_unchecked(&call.connection, TransactionBehavior::Deferred)?;
            observe_materialized(&read, envelope, &manifest)?;
            read.rollback()?;
            Ok(())
        })();
        call.finish(result)?;
        self.verify()?;
        Ok(manifest)
    }
}
fn observe_materialized(
    connection: &rusqlite::Connection,
    envelope: &ForwardedPageEnvelope,
    manifest: &Manifest,
) -> Result<()> {
    observe_materialized_prefix(
        connection,
        envelope,
        manifest,
        envelope.signed_page.page.operations.len(),
    )
}
fn observe_materialized_prefix(
    connection: &rusqlite::Connection,
    envelope: &ForwardedPageEnvelope,
    manifest: &Manifest,
    count: usize,
) -> Result<()> {
    envelope
        .validate()
        .map_err(|_| JournalError::Invariant("Unix Applied exact signatures"))?;
    let page = &envelope.signed_page.page;
    let request = page
        .request_id()
        .map_err(|_| JournalError::Invariant("Unix Applied request"))?;
    let actual: String = connection.query_row(
        "SELECT CASE WHEN length(CAST(envelope AS BLOB))<=16777216 THEN envelope ELSE NULL END FROM forwarded_page_inbox WHERE request_id=?1",
        [request.as_str()],
        |r| r.get(0),
    )?;
    if actual != serde_json::to_string(envelope)? {
        return Err(JournalError::Invariant("Unix Applied exact original inbox"));
    }
    if count == 0 || count > page.operations.len() {
        return Err(JournalError::Invariant(
            "Unix materialized original prefix bound",
        ));
    }
    for signed in page.operations.iter().take(count) {
        let op = &signed.operation;
        let (payload, state): (String, String) = connection.query_row(
            "SELECT CASE WHEN length(CAST(payload AS BLOB))<=16777216 THEN payload ELSE NULL END,state FROM operations WHERE op_id=?1",
            [op.op_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if payload != serde_json::to_string(op)?
            || state != "materialized"
            || manifest.version_vector.get(&page.origin_device) < op.payload.origin_seq
        {
            return Err(JournalError::Invariant(
                "Unix Applied original not materialized",
            ));
        }
    }
    Ok(())
}
pub(super) fn verify_input(
    connection: &rusqlite::Connection,
    record: &ordered::OriginalUnixTransitionRecord,
    intent: &[u8],
    request: &ContentId,
    expected: &SnapshotId,
    root: &SnapshotId,
    index: usize,
    subtree: bool,
    native: Option<&ContentId>,
) -> Result<()> {
    let decoded: Intent = serde_json::from_slice(intent)?;
    let envelope:String=connection.query_row("SELECT CASE WHEN length(CAST(envelope AS BLOB))<=16777216 THEN envelope ELSE NULL END FROM forwarded_page_inbox WHERE request_id=?1",[request.as_str()],|r|r.get(0))?;
    let envelope: ForwardedPageEnvelope = serde_json::from_str(&envelope)?;
    let view = JournalReadView {
        connection,
        dav_read_charge_cache: None,
    };
    let baseline = view.snapshot(&record.space, expected)?;
    let manifest = view.snapshot(&record.space, root)?;
    if subtree {
        let planned=subtree::plan(&envelope,&baseline)?;
        let ordered::OriginalUnixTransitionInput::ForwardedSubtree { envelope:bound,source,destination,.. }=&record.input else {
            return Err(JournalError::Invariant("original subtree ordered description absent"));
        };
        if bound!=&ContentId::hash(&serde_json::to_vec(&serde_json::to_value(&envelope)?)?)
            || source!=planned.source() || destination.as_ref()!=planned.destination() {
            return Err(JournalError::Invariant("original subtree ordered envelope/path differs"));
        }
    }
    let (input, bytes) = crate::backup_image::native_history_persistence::bounded_digest(
        &(&envelope, &baseline, &manifest),
        32 * 1024 * 1024,
    )?;
    let observed_retention = matches!(
        decoded.tag.as_str(),
        "sync-extend.original-unix-forwarded-file.v3"
            | "sync-extend.original-unix-forwarded-file.v4"
            | "sync-extend.original-unix-forwarded-subtree.v5"
    ) && decoded.retention;
    let supported_tag =
        subtree && decoded.tag == "sync-extend.original-unix-forwarded-subtree.v5" && index == 0
            || !subtree
                && (decoded.tag == "sync-extend.original-unix-forwarded-file.v4"
                    || index == 0
                        && envelope.signed_page.page.operations.len() == 1
                        && (decoded.tag == "sync-extend.original-unix-forwarded-file.v3"
                            || decoded.tag == "sync-extend.original-unix-forwarded-file.v2"
                            || decoded.tag == "sync-extend.original-unix-forwarded-put.v1"
                                && envelope.signed_page.page.operations.first().is_some_and(
                                    |signed| {
                                        matches!(&signed.operation.payload.change,
                Change::Put { entry } if !baseline.entries.contains_key(&entry.entry_id))
                                    },
                                )));
    if !supported_tag
        || decoded.index != index
        || decoded.subtree != subtree
        || decoded.native.as_ref() != native
        || subtree != native.is_some()
        || decoded.space != record.space
        || decoded.keys != record.keys
        || decoded.turn != record.turn
        || decoded.before != record.before
        || !observed_retention && decoded.after != record.after
        || decoded.input != input
        || decoded.bytes != bytes
        || (if subtree {
            subtree::plan(&envelope, &baseline)?.manifest
        } else {
            input_manifest(&envelope, &baseline, index)?
        }) != manifest
    {
        return Err(JournalError::Invariant(
            "Unix forwarded original ordered input differs",
        ));
    }
    if observed_retention {
        // Receipt.after records the actual post-observation rows, whose clock
        // cannot be predicted by the inert pre-native planner. The typed full
        // archive audit validates clock/hash/observation provenance; additionally
        // require every effective tombstone to have its original age proof.
        let clock: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM deletion_retention_clock WHERE space_id=?1)",
            [record.space.as_str()],
            |row| row.get(0),
        )?;
        if !clock {
            return Err(JournalError::Invariant(
                "Unix forwarded retained actual clock absent",
            ));
        }
        for operation in manifest.tombstones.values() {
            let exists: bool = connection.query_row("SELECT EXISTS(SELECT 1 FROM deletion_retention_observations WHERE space_id=?1 AND operation_id=?2)",
                rusqlite::params![record.space.as_str(),operation.as_str()], |row|row.get(0))?;
            if !exists {
                return Err(JournalError::Invariant(
                    "Unix forwarded effective delete observation absent",
                ));
            }
        }
    }
    observe_materialized_prefix(
        connection,
        &envelope,
        &manifest,
        if subtree {
            envelope.signed_page.page.operations.len()
        } else {
            index + 1
        },
    )
}
