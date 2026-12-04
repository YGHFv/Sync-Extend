//! Complete original file-Put page admission. This is a separate protocol;
//! singleton prepare/observation and all legacy ordered tags remain unchanged.
use super::*;
use std::collections::BTreeSet;

const TAG: &str = "sync-extend.original-unix-complete-prefix.v4";
const MAX_BYTES: usize = 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrefixIntent {
    tag: String,
    request: ContentId,
    index: u32,
    plan: ContentId,
    ready: ContentId,
    native: ContentId,
    before: ContentId,
    after: ContentId,
    keys: [(u64, u64, u32); 7],
    turn: u32,
    input: ContentId,
}

/// A step is issued only after the actual original SQL owner has rechecked the
/// complete admitted prefix. It has no generic SQL or native authority.
pub struct PreparedOriginalUnixPrefixStep {
    binding: OriginalUnixSqliteSessionBinding,
    described: Description,
    index: usize,
    intent: Vec<u8>,
    transition: ordered::OriginalUnixTransitionRecord,
}
impl PreparedOriginalUnixPrefixStep {
    pub fn durable_intent_bytes(&self) -> &[u8] { &self.intent }
    pub fn manifest(&self) -> &Manifest { &self.described.manifests[self.index + 1] }
}

#[derive(Deserialize)]
struct GroupPlanBinding { domain: String, sql: Vec<u8>, before: NativeRecordBinding }
#[derive(Deserialize)]
struct GroupReadyBinding { domain: String, plan: ContentId }
#[derive(Deserialize)]
struct GroupNativeBinding {
    domain: String, plan: ContentId, ready: ContentId, index: u32,
    before: ContentId, after: ContentId,
}

fn verify_witnesses(described: &Description, index: usize, plan: &[u8], ready: &[u8], native: &[u8])
    -> Result<(ContentId, ContentId, ContentId)> {
    let public = &described.envelope.receiver.public_key;
    let p: GroupPlanBinding = serde_json::from_slice(&signed_native_body(plan, public)?)?;
    let r: GroupReadyBinding = serde_json::from_slice(&signed_native_body(ready, public)?)?;
    let n: GroupNativeBinding = serde_json::from_slice(&signed_native_body(native, public)?)?;
    let ph = ContentId::hash(plan); let rh = ContentId::hash(ready); let nh = ContentId::hash(native);
    let actual = std::iter::once(&p.before.namespace).chain(std::iter::once(&p.before.data))
        .chain(p.before.database.iter()).map(|k| (k.device, k.inode, k.uid)).collect::<Vec<_>>();
    if index >= described.envelope.signed_page.page.operations.len()
        || p.domain != "sync-extend.original-prefix-plan.v4"
        || r.domain != "sync-extend.original-prefix-ready.v4"
        || n.domain != "sync-extend.original-prefix-native.v4"
        || p.sql != serde_json::to_vec(described)? || actual.as_slice() != described.keys.as_slice()
        || p.before.rows != described.rows[0] || p.before.root != described.manifests[0].root()?
        || r.plan != ph || n.plan != ph || n.ready != rh || n.index != index as u32
        || n.before != described.rows[index] || n.after != described.rows[index + 1] {
        return Err(JournalError::Invariant("original prefix signed group/ready/native complete SQL binding"));
    }
    Ok((ph, rh, nh))
}

pub(super) fn verify_member(loan: &sync_extend_platform_fs::OriginalUnixSqliteSessionLoan<'_, '_>,
    root: &sync_extend_platform_fs::OriginalUnixNativeRoot<'_>, member: OriginalUnixRecoveryIntent<'_, '_>,
    expected: &[u8]) -> Result<()> {
    match member {
        OriginalUnixRecoveryIntent::Created(file) => loan.verify_durable_intent(file, expected)?,
        OriginalUnixRecoveryIntent::Observed { member, relative } => {
            loan.verify_recovered_description(root, member, relative, expected)?;
        }
    }
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Description {
    tag: String,
    envelope: OriginalPageEnvelope,
    keys: [(u64, u64, u32); 7],
    first_turn: u32,
    manifests: Vec<Manifest>,
    rows: Vec<ContentId>,
}

/// Read-only complete-page description. Decoding never yields a writer or
/// session binding; actual admission recomputes every SQL frontier under IO.
pub struct OriginalUnixPrefixDescription {
    described: Description,
}

pub struct PendingOriginalUnixPrefixJournal<'namespace> {
    owner: Option<OriginalUnixRestoredJournal<'namespace>>,
    prepared: PreparedOriginalUnixPrefix,
    index: usize,
}

struct PrefixFrontier<'a> { description: &'a Description, index: usize }
impl super::super::OriginalRecoveryFrontier for PrefixFrontier<'_> {
    fn local_turn(&self) -> u32 { self.description.first_turn + self.index as u32 }
    fn verify_opened_frontier(&self, owner: &OriginalUnixRestoredJournal<'_>, before: &ContentId,
        root: &SnapshotId, actual: &ContentId, manifest: &Manifest) -> Result<()> {
        let d = self.description; let i = self.index;
        let keys = owner.io.as_ref().expect("actual prefix IO").session_loan()?.observed_keys()?
            .map(|k| (k.device, k.inode, k.uid));
        if i >= d.envelope.signed_page.page.operations.len() || keys != d.keys || owner.space != d.envelope.signed_page.page.space_id
            || *before != d.rows[i] || *root != d.manifests[i].root()?
            || !(*actual == d.rows[i] && *manifest == d.manifests[i]
                || *actual == d.rows[i + 1] && *manifest == d.manifests[i + 1]) {
            return Err(JournalError::Invariant("original prefix exact full SQL before/after and seven keys"));
        }
        Ok(())
    }
    fn verify_opened_original(&self, owner: &mut OriginalUnixRestoredJournal<'_>) -> Result<()> {
        let d = self.description; let i = self.index;
        if owner.original_retained_envelope(&d.envelope.signed_page.page.request_id()
            .map_err(|_| JournalError::Invariant("original prefix recovery request"))?)? != d.envelope {
            return Err(JournalError::Invariant("original prefix actual retained full envelope differs"));
        }
        let actual = local_commit::rows_digest(&owner.expected);
        let count = if actual == d.rows[i] { i } else if actual == d.rows[i + 1] { i + 1 }
            else { return Err(JournalError::Invariant("original prefix recovery SQL third frontier")); };
        let call = OriginalInspectionCall::begin(&mut owner.journal.as_mut().expect("same actual Journal").connection, owner.bounds)?;
        let result = observe_prefix(&call.connection, &d.envelope, &d.manifests[count], count);
        call.finish(result)?; owner.verify()
    }
}

/// Only the actual original owner can construct this value. No Deserialize,
/// Clone, connection or generic mutation method is exposed.
pub struct PreparedOriginalUnixPrefix {
    binding: OriginalUnixSqliteSessionBinding,
    described: Description,
    bytes: Vec<u8>,
}

fn validate_shape(envelope: &OriginalPageEnvelope, baseline: &Manifest,
    first_turn: u32, maximum_entries: usize) -> Result<Vec<Manifest>> {
    let page = &envelope.signed_page.page;
    let n = page.operations.len();
    if !(2..=128).contains(&n) || n > maximum_entries
        || first_turn.checked_add(n as u32).is_none_or(|turn| turn > 128)
        || baseline.space_id != page.space_id {
        return Err(JournalError::Invariant("original prefix complete page/turn bound"));
    }
    envelope.signed_page.verify(&envelope.source, &envelope.receiver,
        &page.channel_binding, page.after_sequence)
        .map_err(|_| JournalError::Invariant("original prefix exact full signed envelope"))?;
    let mut ids = BTreeSet::new();
    let mut paths = BTreeSet::new();
    let mut manifests = vec![baseline.clone()];
    let mut projected_bytes = serde_json::to_vec(envelope)?.len().checked_add(serde_json::to_vec(baseline)?.len())
        .filter(|n| *n <= MAX_BYTES).ok_or(JournalError::Invariant("original prefix complete projection input bytes"))?;
    for (index, signed) in page.operations.iter().enumerate() {
        crate::backup_image::inspection_deadline::check()?;
        let Change::Put { entry } = &signed.operation.payload.change else {
            return Err(JournalError::Invariant("original prefix distinct file Put only"));
        };
        if entry.kind != EntryKind::File || entry.content.as_ref().is_none_or(|c| c.length == 0)
            || [".sync-extend", ".git", ".sync-tmp"].iter().any(|name|
                entry.path.as_str().split('/').next().unwrap_or("").eq_ignore_ascii_case(name))
            || !ids.insert(entry.entry_id.clone()) || !paths.insert(entry.path.clone())
            || entry.path.parent().is_some_and(|parent| !baseline.entries.values()
                .any(|old| old.kind == EntryKind::Directory && old.path == parent))
            || baseline.entries.values().any(|old| old.path == entry.path && old.entry_id != entry.entry_id) {
            return Err(JournalError::Invariant("original prefix distinct nonempty file/existing parent"));
        }
        let next = projected(envelope, manifests.last().expect("baseline"), index)?;
        projected_bytes = projected_bytes.checked_add(serde_json::to_vec(&next)?.len())
            .filter(|n| *n <= MAX_BYTES).ok_or(JournalError::Invariant("original prefix cumulative manifest byte bound"))?;
        manifests.push(next);
    }
    // An existing parent of one target cannot itself be a target. The check is
    // explicit rather than relying on whichever manifest.validate fails first.
    if paths.iter().any(|path| paths.iter().any(|other| path != other
        && other.as_str().starts_with(&format!("{}/", path.as_str())))) {
        return Err(JournalError::Invariant("original prefix target ancestry overlap"));
    }
    Ok(manifests)
}

pub(in crate::unix_original_journal) fn observe_prefix(connection: &rusqlite::Connection, envelope: &OriginalPageEnvelope,
    manifest: &Manifest, count: usize) -> Result<()> {
    let page = &envelope.signed_page.page;
    if count > page.operations.len() || page.operations.len() < 2 {
        return Err(JournalError::Invariant("original complete prefix count"));
    }
    envelope.signed_page.verify(&envelope.source, &envelope.receiver,
        &page.channel_binding, page.after_sequence)
        .map_err(|_| JournalError::Invariant("original complete prefix signed page"))?;
    let request = page.request_id().map_err(|_| JournalError::Invariant("original prefix request"))?;
    let stored: String = connection.query_row("SELECT CASE WHEN length(CAST(envelope AS BLOB))<=16777216 THEN envelope ELSE NULL END FROM original_page_inbox WHERE request_id=?1",
        [request.as_str()], |row| row.get(0))?;
    let view = JournalReadView { connection, dav_read_charge_cache: None };
    if serde_json::from_str::<OriginalPageEnvelope>(&stored)? != *envelope
        || view.current(&page.space_id)?.as_ref() != Some(manifest)
        || view.state("device_id")?.as_deref() != Some(page.receiver_device.as_str())
        || crate::cursor(connection, &page.space_id, &page.origin_device)?
            < page.operations.last().expect("nonempty").operation.payload.origin_seq {
        return Err(JournalError::Invariant("original complete prefix retained envelope/current receiver/cursor"));
    }
    let proofs = crate::original_provenance::audit_rows(connection, None)?;
    for (index, signed) in page.operations.iter().enumerate() {
        crate::backup_image::inspection_deadline::check()?;
        let operation = &signed.operation;
        let (payload, state): (String, String) = connection.query_row(
            "SELECT CASE WHEN length(CAST(payload AS BLOB))<=16777216 THEN payload ELSE NULL END,state FROM operations WHERE op_id=?1 AND space_id=?2 AND origin_device_id=?3 AND origin_seq=?4",
            params![operation.op_id.as_str(), page.space_id.as_str(), page.origin_device.as_str(), crate::sql_integer(operation.payload.origin_seq)?],
            |row| Ok((row.get(0)?, row.get(1)?)))?;
        let expected_state = if index < count { "materialized" } else { "received" };
        if payload != serde_json::to_string(operation)? || state != expected_state
            || !proofs.contains(&crate::RemotePublicationProof { public_key: envelope.source.public_key,
                operation: operation.clone(), signature: signed.signature.clone() })
            || (index < count && manifest.version_vector.get(&page.origin_device) < operation.payload.origin_seq)
            || (index >= count && manifest.version_vector.get(&page.origin_device) >= operation.payload.origin_seq) {
            return Err(JournalError::Invariant("original complete prefix exact applied prefix/received suffix/proof"));
        }
    }
    Ok(())
}

impl OriginalUnixPrefixDescription {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_BYTES {
            return Err(JournalError::Invariant("original complete prefix description bound"));
        }
        let described: Description = serde_json::from_slice(bytes)?;
        let count = described.envelope.signed_page.page.operations.len();
        if described.tag != TAG || !(2..=128).contains(&count) || described.manifests.len() != count + 1
            || described.rows.len() != count + 1
            || validate_shape(&described.envelope, described.manifests.first()
                .ok_or(JournalError::Invariant("original prefix initial manifest absent"))?,
                described.first_turn, 128)? != described.manifests
            || described.rows.windows(2).any(|pair| pair[0] == pair[1])
            || serde_json::to_vec(&described)? != bytes {
            return Err(JournalError::Invariant("original complete prefix canonical projection differs"));
        }
        Ok(Self { described })
    }
    pub fn request(&self) -> Result<ContentId> {
        self.described.envelope.signed_page.page.request_id()
            .map_err(|_| JournalError::Invariant("original prefix exact full request"))
    }
    pub fn operations(&self) -> usize { self.described.envelope.signed_page.page.operations.len() }
    pub fn envelope(&self) -> &OriginalPageEnvelope { &self.described.envelope }
    pub fn first_turn(&self) -> u32 { self.described.first_turn }
    pub fn keys(&self) -> &[(u64, u64, u32); 7] { &self.described.keys }
    pub fn manifest(&self, prefix: usize) -> Result<&Manifest> {
        self.described.manifests.get(prefix).ok_or(JournalError::Invariant("original prefix frontier index"))
    }
    pub fn rows(&self, prefix: usize) -> Result<&ContentId> {
        self.described.rows.get(prefix).ok_or(JournalError::Invariant("original prefix SQL frontier index"))
    }
}

impl PreparedOriginalUnixPrefix {
    pub fn description_bytes(&self) -> &[u8] { &self.bytes }
    pub fn request(&self) -> Result<ContentId> {
        self.described.envelope.signed_page.page.request_id()
            .map_err(|_| JournalError::Invariant("original prefix exact retained request"))
    }
    pub fn operations(&self) -> usize { self.described.envelope.signed_page.page.operations.len() }
    pub fn description(&self) -> Result<OriginalUnixPrefixDescription> {
        OriginalUnixPrefixDescription::decode(&self.bytes)
    }
}

impl<'namespace> OriginalUnixRestoredJournal<'namespace> {
    pub fn reopen_received_original_prefix_until(io: sync_extend_platform_fs::FreshUnixNativeSqliteIo<'namespace>,
        description: OriginalUnixPrefixDescription, index: usize, bounds: NodeInspectionBounds, deadline: Instant)
        -> std::result::Result<PendingOriginalUnixPrefixJournal<'namespace>, OriginalUnixRestoredJournalFailure<'namespace>> {
        // An invalid caller index must return the actual IO through the same
        // retaining constructor failure, never drop it to manufacture success.
        let described = description.described;
        let frontier = PrefixFrontier { description: &described, index };
        let before = described.rows.get(index).unwrap_or(&described.rows[0]);
        let manifest = described.manifests.get(index).unwrap_or(&described.manifests[0]);
        let owner = Self::open_original_binding(io, None, Some((before, &manifest.root().expect("validated description"))),
            &described.envelope.signed_page.page.space_id, bounds, Some(deadline), None, Some(&frontier))?;
        let prepared = PreparedOriginalUnixPrefix { binding: owner.io.as_ref().unwrap().session_loan()
            .expect("just verified actual prefix IO").binding().expect("just verified actual binding"),
            bytes: serde_json::to_vec(&described).expect("decoded bounded serializable prefix"), described };
        Ok(PendingOriginalUnixPrefixJournal { owner: Some(owner), prepared, index })
    }
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_received_original_prefix_step(&mut self, prepared: &PreparedOriginalUnixPrefix,
        index: usize, root: &sync_extend_platform_fs::OriginalUnixNativeRoot<'_>,
        plan_member: OriginalUnixRecoveryIntent<'_, '_>, plan: &[u8],
        ready_member: OriginalUnixRecoveryIntent<'_, '_>, ready: &[u8],
        native_member: OriginalUnixRecoveryIntent<'_, '_>, native: &[u8],
        maximum_storage_entries: usize) -> Result<PreparedOriginalUnixPrefixStep> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        self.observe_received_original_prefix(prepared, index)?;
        if index >= prepared.operations() {
            return Err(JournalError::Invariant("original prefix next step index"));
        }
        let (plan, ready, native) = {
            let loan = self.io.as_ref().expect("same actual prefix IO").session_loan()?;
            verify_member(&loan, root, plan_member, plan)?;
            verify_member(&loan, root, ready_member, ready)?;
            verify_member(&loan, root, native_member, native)?;
            verify_witnesses(&prepared.described, index, plan, ready, native)?
        };
        let described = &prepared.described;
        let bounds = self.bounds;
        let predicted = self.plan_original(maximum_storage_entries, |planner, charge| {
            observe_prefix(&planner.connection, &described.envelope, &described.manifests[index], index)?;
            let (_, rows) = apply_sql(planner, &described.envelope, index, &described.manifests[index],
                &described.manifests[index + 1], bounds, true, Some(charge))?;
            Ok(rows)
        })?;
        if predicted != described.rows[index + 1] {
            return Err(JournalError::Invariant("original prefix replan exact precomputed SQL after"));
        }
        let request = prepared.request()?;
        let (input, _) = crate::backup_image::native_history_persistence::bounded_digest(
            &(&described.envelope, &described.manifests[index], &described.manifests[index + 1]),
            32 * 1024 * 1024)?;
        let intent = serde_json::to_vec(&PrefixIntent { tag: "sync-extend.original-prefix-intent.v4".into(),
            request: request.clone(), index: index as u32, plan: plan.clone(), ready: ready.clone(), native: native.clone(),
            before: described.rows[index].clone(), after: predicted, keys: described.keys,
            turn: self.next_local_turn, input })?;
        if intent.len() > 4096 { return Err(JournalError::Invariant("original prefix intent byte bound")); }
        let transition = self.reserve_transition(ordered::OriginalUnixTransitionInput::OriginalReceivedPrefixV4 {
            request, index: index as u32, expected: described.manifests[index].root()?,
            root: described.manifests[index + 1].root()?, plan, ready, native }, &intent)?;
        Ok(PreparedOriginalUnixPrefixStep { binding: self.io.as_ref().unwrap().session_loan()?.binding()?,
            described: described.clone(), index, intent, transition })
    }

    pub fn commit_received_original_prefix_step<'owner>(&'owner mut self,
        prepared: PreparedOriginalUnixPrefixStep, intent: &SealedUnixNativeFile<'_>)
        -> Result<local_commit::OriginalUnixCommittedLocal<'owner, 'namespace>> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        self.verify()?;
        let loan = self.io.as_ref().expect("same actual prefix IO").session_loan()?;
        loan.verify_binding(&prepared.binding)?;
        loan.verify_durable_intent(intent, &prepared.intent)?;
        let d = &prepared.described; let i = prepared.index;
        if i >= d.envelope.signed_page.page.operations.len()
            || self.next_local_turn != d.first_turn + i as u32
            || local_commit::rows_digest(&self.expected) != d.rows[i] {
            return Err(JournalError::Invariant("original prefix commit complete SQL/turn"));
        }
        self.poisoned = true;
        let call = local_commit::LocalCall::begin_with(self.journal.as_mut().expect("same prefix Journal"), self.bounds, authorize)?;
        let applied = apply_sql(call.journal, &d.envelope, i, &d.manifests[i], &d.manifests[i + 1], self.bounds, false, None);
        let (root, _) = call.finish(applied)?;
        self.checkpoint_forwarded_wal()?;
        let actual = self.audit_rows()?;
        if local_commit::rows_digest(&actual) != d.rows[i + 1] {
            return Err(JournalError::Invariant("original prefix commit complete SQL after differs"));
        }
        self.complete_transition(prepared.transition, &actual)?;
        self.expected = actual; self.next_local_turn += 1; self.poisoned = false;
        Ok(local_commit::OriginalUnixCommittedLocal { owner: self, root,
            rows: d.rows[i + 1].clone(), turn: d.first_turn + i as u32 + 1, finished: false })
    }

    /// Uses the existing bounded in-memory Backup planner. No original SQL row,
    /// cursor, provenance, inbox or writer turn changes during this call.
    pub fn prepare_received_original_prefix(&mut self, request: &ContentId,
        approved_origin: &[u8; 32], maximum_storage_entries: usize) -> Result<PreparedOriginalUnixPrefix> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        self.verify()?;
        let envelope = self.original_retained_envelope(request)?;
        if envelope.source.public_key != *approved_origin || maximum_storage_entries == 0 {
            return Err(JournalError::Invariant("original complete prefix current approved origin/bound"));
        }
        let baseline = self.current_original_manifest()?;
        let manifests = validate_shape(&envelope, &baseline, self.next_local_turn,
            maximum_storage_entries.min(self.bounds.max_entries))?;
        let bounds = self.bounds;
        let initial = local_commit::rows_digest(&self.expected);
        let rows = self.plan_original(maximum_storage_entries, |planner, charge| {
            let before = metadata::planning_rows(planner, &baseline.space_id, bounds, charge)?;
            if local_commit::rows_digest(&before) != initial {
                return Err(JournalError::Invariant("original complete prefix full initial SQL differs"));
            }
            observe_prefix(&planner.connection, &envelope, &manifests[0], 0)?;
            let mut rows = vec![initial.clone()];
            for index in 0..envelope.signed_page.page.operations.len() {
                crate::backup_image::inspection_deadline::check()?;
                let (_, digest) = apply_sql(planner, &envelope, index, &manifests[index],
                    &manifests[index + 1], bounds, true, Some(&mut *charge))?;
                let actual = metadata::planning_rows(planner, &baseline.space_id, bounds, charge)?;
                if local_commit::rows_digest(&actual) != digest {
                    return Err(JournalError::Invariant("original prefix complete planned SQL differs"));
                }
                observe_prefix(&planner.connection, &envelope, &manifests[index + 1], index + 1)?;
                rows.push(digest);
            }
            Ok(rows)
        })?;
        let loan = self.io.as_ref().expect("same actual original IO").session_loan()?;
        let keys = loan.observed_keys()?.map(|key| (key.device, key.inode, key.uid));
        let binding = loan.binding()?;
        let operations = envelope.signed_page.page.operations.len() as u64;
        let manifest_bytes = manifests.iter().skip(1).map(serde_json::to_vec).collect::<std::result::Result<Vec<_>, _>>()?
            .iter().map(|bytes| bytes.len() as u64 + 256).max().unwrap_or(0);
        let operation_bytes = envelope.signed_page.page.operations.iter().map(|signed| serde_json::to_vec(&signed.operation))
            .collect::<std::result::Result<Vec<_>, _>>()?.iter().map(|bytes| bytes.len() as u64 + 512).max().unwrap_or(0);
        let pins = manifests.iter().skip(1).try_fold(0u64, |sum, manifest| {
            manifest.entries.values().filter_map(|entry| entry.content.as_ref()).try_fold(sum, |sum, content|
                sum.checked_add(content.chunks.len() as u64).ok_or(JournalError::Invariant("original prefix pin sum bound")))
        })?;
        self.admit_local_storage_transactions(std::collections::BTreeMap::from([
            ("operations", (operations, operation_bytes)), ("snapshots", (operations, manifest_bytes)),
            ("snapshot_objects", (pins, 192)), ("current_manifests", (operations, 160)),
            ("gc_invalidations", (0, 128)), ("rename_observations", (0, 0)),
        ]), operations, maximum_storage_entries, true)?;
        let described = Description { tag: TAG.into(), envelope, keys,
            first_turn: self.next_local_turn, manifests, rows };
        let bytes = serde_json::to_vec(&described)?;
        OriginalUnixPrefixDescription::decode(&bytes)?;
        self.check_execution()?;
        Ok(PreparedOriginalUnixPrefix { binding, described, bytes })
    }

    /// Exact complete SQL audit for one admitted prefix. Description bytes
    /// alone cannot enter here as the same held session binding is required.
    pub fn observe_received_original_prefix(&mut self, prepared: &PreparedOriginalUnixPrefix,
        count: usize) -> Result<Manifest> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        self.verify()?;
        self.io.as_ref().expect("same actual original IO").session_loan()?.verify_binding(&prepared.binding)?;
        let manifest = prepared.described.manifests.get(count)
            .ok_or(JournalError::Invariant("original prefix actual frontier count"))?.clone();
        if self.next_local_turn != prepared.described.first_turn + count as u32
            || local_commit::rows_digest(&self.expected) != prepared.described.rows[count] {
            return Err(JournalError::Invariant("original prefix complete SQL/turn differs"));
        }
        let call = OriginalInspectionCall::begin(&mut self.journal.as_mut().expect("same original Journal").connection,
            self.bounds)?;
        let result = observe_prefix(&call.connection, &prepared.described.envelope, &manifest, count);
        call.finish(result)?;
        self.verify()?;
        Ok(manifest)
    }

    /// Final complete prefix and local device observed in one readonly phase.
    /// The returned values confer no native, creator, mutation, approval, or close authority.
    pub fn observe_received_original_final_prefix_device(&mut self, prepared: &PreparedOriginalUnixPrefix)
        -> Result<(Manifest, sync_extend_core_model::DeviceId)> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        if self.poisoned {
            return Err(JournalError::Invariant("original Unix Journal failed mutation retained"));
        }
        self.poisoned = true;
        let result = (|| -> Result<(Manifest, sync_extend_core_model::DeviceId)> {
            let io = self.io.as_ref().ok_or(JournalError::Invariant("original Unix Journal IO closed"))?;
            io.verify()?;
            let loan = io.session_loan()?;
            loan.verify_binding(&prepared.binding)?;
            let keys = loan.observed_keys()?.map(|key| (key.device, key.inode, key.uid));
            let count = prepared.described.envelope.signed_page.page.operations.len();
            if keys != prepared.described.keys
                || self.next_local_turn != prepared.described.first_turn + count as u32
                || local_commit::rows_digest(&self.expected) != prepared.described.rows[count] {
                return Err(JournalError::Invariant("original final prefix complete SQL/turn/keys differs"));
            }
            let manifest = &prepared.described.manifests[count];
            let observed = self.audit_state(OriginalAuditRead::FinalOriginalPrefixDevice {
                envelope: &prepared.described.envelope, manifest, count,
            }, true)?;
            let current = observed.current.ok_or(JournalError::Invariant("original final prefix manifest absent"))?;
            let device = observed.device.ok_or(JournalError::Invariant("original final prefix device absent"))?;
            self.check_execution()?;
            Ok((current, device))
        })();
        if result.is_ok() { self.poisoned = false; }
        result
    }
}

impl<'namespace> PendingOriginalUnixPrefixJournal<'namespace> {
    pub fn is_after(&mut self) -> Result<bool> {
        self.verify()?;
        let actual = local_commit::rows_digest(&self.owner.as_ref().unwrap().expected);
        if actual == self.prepared.described.rows[self.index] { Ok(false) }
        else if actual == self.prepared.described.rows[self.index + 1] { Ok(true) }
        else { Err(JournalError::Invariant("original prefix actual complete SQL third frontier")) }
    }
    pub fn verify(&mut self) -> Result<()> { self.owner.as_mut().expect("same pending prefix owner").verify() }
    pub fn description(&self) -> Result<OriginalUnixPrefixDescription> { self.prepared.description() }
    pub fn device(&mut self) -> Result<sync_extend_core_model::DeviceId> {
        self.owner.as_mut().unwrap().original_metadata_device()
    }
    pub fn verify_archive_source(&mut self, source: &ContentId, image: &ContentId) -> Result<()> {
        self.owner.as_mut().unwrap().verify_original_archive_source(source, image)
    }
    pub fn verify_transition_input(&mut self, transition: &ordered::OriginalUnixTransitionRecord, intent: &[u8]) -> Result<()> {
        self.owner.as_mut().unwrap().verify_original_transition_input(transition, intent)
    }
    pub fn require_before_native(&mut self) -> Result<()> {
        self.verify()?;
        if local_commit::rows_digest(&self.owner.as_ref().unwrap().expected) != self.prepared.described.rows[self.index] {
            return Err(JournalError::Invariant("original prefix native requires exact complete SQL before"));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_witnessed_step<'owner>(&'owner mut self, root: &sync_extend_platform_fs::OriginalUnixNativeRoot<'_>,
        plan_member: OriginalUnixRecoveryIntent<'_, '_>, plan: &[u8],
        ready_member: OriginalUnixRecoveryIntent<'_, '_>, ready: &[u8],
        native_member: OriginalUnixRecoveryIntent<'_, '_>, native: &[u8],
        intent_member: OriginalUnixRecoveryIntent<'_, '_>, maximum_entries: usize)
        -> Result<local_commit::OriginalUnixCommittedLocal<'owner, 'namespace>> {
        let d = &self.prepared.described; let i = self.index;
        let owner = self.owner.as_mut().expect("same pending prefix owner");
        let _execution_scope = owner.execution_scope();
        owner.check_execution()?;
        owner.verify()?;
        let (plan_hash, ready_hash, native_hash) = verify_witnesses(d, i, plan, ready, native)?;
        let (input, _) = crate::backup_image::native_history_persistence::bounded_digest(
            &(&d.envelope, &d.manifests[i], &d.manifests[i + 1]), 32 * 1024 * 1024)?;
        let intent = serde_json::to_vec(&PrefixIntent { tag: "sync-extend.original-prefix-intent.v4".into(),
            request: self.prepared.request()?, index: i as u32, plan: plan_hash.clone(), ready: ready_hash.clone(), native: native_hash.clone(),
            before: d.rows[i].clone(), after: d.rows[i + 1].clone(), keys: d.keys, turn: d.first_turn + i as u32, input })?;
        let loan = owner.io.as_ref().unwrap().session_loan()?;
        loan.verify_binding(&self.prepared.binding)?;
        verify_member(&loan, root, plan_member, plan)?; verify_member(&loan, root, ready_member, ready)?;
        verify_member(&loan, root, native_member, native)?; verify_member(&loan, root, intent_member, &intent)?;
        let actual = local_commit::rows_digest(&owner.expected);
        let mut transition = owner.reserve_transition(ordered::OriginalUnixTransitionInput::OriginalReceivedPrefixV4 {
            request: self.prepared.request()?, index: i as u32, expected: d.manifests[i].root()?, root: d.manifests[i + 1].root()?,
            plan: plan_hash, ready: ready_hash, native: native_hash }, &intent)?;
        transition.before = d.rows[i].clone(); transition.after = d.rows[i + 1].clone();
        if actual == d.rows[i] {
            let bounds = owner.bounds;
            let predicted = owner.plan_original(maximum_entries, |planner, charge| {
                observe_prefix(&planner.connection, &d.envelope, &d.manifests[i], i)?;
                let (_, rows) = apply_sql(planner, &d.envelope, i, &d.manifests[i], &d.manifests[i + 1], bounds, true, Some(charge))?;
                Ok(rows)
            })?;
            if predicted != d.rows[i + 1] { return Err(JournalError::Invariant("original prefix recovered deterministic SQL after differs")); }
            let pins = d.manifests[i + 1].entries.values().filter_map(|entry| entry.content.as_ref())
                .try_fold(0u64, |sum, content| sum.checked_add(content.chunks.len() as u64)
                    .ok_or(JournalError::Invariant("original prefix recovered pin bound")))?;
            owner.admit_local_storage_changes(std::collections::BTreeMap::from([
                ("operations", (1, serde_json::to_vec(&d.envelope.signed_page.page.operations[i].operation)?.len() as u64 + 512)),
                ("snapshots", (1, serde_json::to_vec(&d.manifests[i + 1])?.len() as u64 + 256)),
                ("snapshot_objects", (pins, 192)), ("current_manifests", (1, 160)),
                ("gc_invalidations", (0, 128)), ("rename_observations", (0, 0)),
            ]), false, maximum_entries, true)?;
            owner.poisoned = true;
            let call = local_commit::LocalCall::begin_with(owner.journal.as_mut().unwrap(), owner.bounds, authorize)?;
            let applied = apply_sql(call.journal, &d.envelope, i, &d.manifests[i], &d.manifests[i + 1], owner.bounds, false, None);
            call.finish(applied)?; owner.checkpoint_forwarded_wal()?;
            let rows = owner.audit_rows()?;
            if local_commit::rows_digest(&rows) != d.rows[i + 1] { return Err(JournalError::Invariant("original prefix recovered complete SQL result differs")); }
            owner.complete_transition(transition, &rows)?; owner.expected = rows;
        } else if actual == d.rows[i + 1] {
            // No SQL/native replay: only the precomputed ordered bytes may be
            // reconstituted after the actual complete after frontier is audited.
            let call = OriginalInspectionCall::begin(&mut owner.journal.as_mut().unwrap().connection, owner.bounds)?;
            let checked = observe_prefix(&call.connection, &d.envelope, &d.manifests[i + 1], i + 1);
            call.finish(checked)?;
            owner.completed_transition = Some(serde_json::to_vec(&transition)?);
        } else { return Err(JournalError::Invariant("original prefix recovered SQL third frontier")); }
        owner.next_local_turn += 1; owner.poisoned = false;
        Ok(local_commit::OriginalUnixCommittedLocal { owner, root: d.manifests[i + 1].root()?,
            rows: d.rows[i + 1].clone(), turn: d.first_turn + i as u32 + 1, finished: false })
    }

    pub fn intent_bytes(&self, plan: &[u8], ready: &[u8], native: &[u8]) -> Result<Vec<u8>> {
        let d = &self.prepared.described; let i = self.index;
        let (plan, ready, native) = verify_witnesses(d, i, plan, ready, native)?;
        let (input, _) = crate::backup_image::native_history_persistence::bounded_digest(
            &(&d.envelope, &d.manifests[i], &d.manifests[i + 1]), 32 * 1024 * 1024)?;
        let bytes = serde_json::to_vec(&PrefixIntent { tag: "sync-extend.original-prefix-intent.v4".into(), request: self.prepared.request()?,
            index: i as u32, plan, ready, native, before: d.rows[i].clone(), after: d.rows[i + 1].clone(),
            keys: d.keys, turn: d.first_turn + i as u32, input })?;
        if bytes.len() > 4096 { return Err(JournalError::Invariant("original prefix recovered intent byte bound")); }
        Ok(bytes)
    }

    pub fn into_completed(mut self) -> std::result::Result<(OriginalUnixRestoredJournal<'namespace>, PreparedOriginalUnixPrefix), (JournalError, Self)> {
        let owner = self.owner.as_mut().unwrap();
        let checked = owner.verify().and_then(|_| {
            if owner.completed_transition.is_some() || owner.next_local_turn != self.prepared.described.first_turn + self.index as u32 + 1
                || local_commit::rows_digest(&owner.expected) != self.prepared.described.rows[self.index + 1] {
                return Err(JournalError::Invariant("original prefix actual ordered acknowledgement required"));
            }
            Ok(())
        });
        if let Err(error) = checked { return Err((error, self)); }
        let prepared = PreparedOriginalUnixPrefix { binding: owner.io.as_ref().unwrap().session_loan().expect("verified actual IO")
            .binding().expect("verified binding"), described: self.prepared.described.clone(), bytes: self.prepared.bytes.clone() };
        Ok((self.owner.take().unwrap(), prepared))
    }
    pub fn close_retaining(mut self) -> std::result::Result<sync_extend_platform_fs::ClosedUnixOriginalResources, OriginalUnixRestoredJournalFailure<'namespace>> {
        self.owner.take().unwrap().close_retaining()
    }
}
impl Drop for PendingOriginalUnixPrefixJournal<'_> {
    fn drop(&mut self) { if let Some(owner) = self.owner.take() { let _ = Box::leak(Box::new(owner)); } }
}

pub(in crate::unix_original_journal) fn verify_transition(connection: &rusqlite::Connection,
    record: &ordered::OriginalUnixTransitionRecord, bytes: &[u8]) -> Result<()> {
    let ordered::OriginalUnixTransitionInput::OriginalReceivedPrefixV4 { request, index, expected, root,
        plan, ready, native } = &record.input else { return Err(JournalError::Invariant("original prefix ordered tag")); };
    let intent: PrefixIntent = serde_json::from_slice(bytes)?;
    if intent.tag != "sync-extend.original-prefix-intent.v4" || intent.request != *request
        || intent.index != *index || intent.plan != *plan || intent.ready != *ready || intent.native != *native
        || intent.before != record.before || intent.after != record.after || intent.keys != record.keys
        || intent.turn != record.turn || serde_json::to_vec(&intent)? != bytes {
        return Err(JournalError::Invariant("original prefix ordered exact complete intent"));
    }
    let encoded: String = connection.query_row("SELECT CASE WHEN length(CAST(envelope AS BLOB))<=16777216 THEN envelope ELSE NULL END FROM original_page_inbox WHERE request_id=?1",
        [request.as_str()], |row| row.get(0))?;
    let envelope: OriginalPageEnvelope = serde_json::from_str(&encoded)?;
    let page = &envelope.signed_page.page;
    let view = JournalReadView { connection, dav_read_charge_cache: None };
    let baseline = view.snapshot(&record.space, expected)?;
    let manifest = view.snapshot(&record.space, root)?;
    if page.request_id().ok().as_ref() != Some(request) || page.operations.len() < 2
        || *index as usize >= page.operations.len() || projected(&envelope, &baseline, *index as usize)? != manifest {
        return Err(JournalError::Invariant("original prefix ordered full original projection"));
    }
    let proofs = crate::original_provenance::audit_rows(connection, None)?;
    for signed in &page.operations[..=*index as usize] {
        let operation = &signed.operation;
        let (payload, state): (String, String) = connection.query_row(
            "SELECT CASE WHEN length(CAST(payload AS BLOB))<=16777216 THEN payload ELSE NULL END,state FROM operations WHERE op_id=?1",
            [operation.op_id.as_str()], |row| Ok((row.get(0)?, row.get(1)?)))?;
        if payload != serde_json::to_string(operation)? || state != "materialized"
            || !proofs.contains(&crate::RemotePublicationProof { public_key: envelope.source.public_key,
                operation: operation.clone(), signature: signed.signature.clone() }) {
            return Err(JournalError::Invariant("original prefix ordered exact signed materialized prefix"));
        }
    }
    let (input, _) = crate::backup_image::native_history_persistence::bounded_digest(
        &(&envelope, &baseline, &manifest), 32 * 1024 * 1024)?;
    if input != intent.input { return Err(JournalError::Invariant("original prefix ordered deterministic input")); }
    Ok(())
}
