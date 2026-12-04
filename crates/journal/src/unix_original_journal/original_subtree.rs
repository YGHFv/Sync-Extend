//! One complete, fresh original subtree: one native effect and one SQL commit.
//! Description bytes are readonly; only the actual seven-key owner issues a
//! prepared writer. File-prefix v4 and singleton protocols remain separate.
use super::*;
use std::collections::BTreeSet;

const TAG: &str = "sync-extend.original-unix-complete-subtree.v5";
const MAX_BYTES: usize = 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Description {
    tag: String,
    envelope: OriginalPageEnvelope,
    keys: [(u64, u64, u32); 7],
    turn: u32,
    manifests: Vec<Manifest>,
    rows: [ContentId; 2],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    tag: String, request: ContentId, plan: ContentId, ready: ContentId,
    native: ContentId, before: ContentId, after: ContentId,
    keys: [(u64, u64, u32); 7], turn: u32, input: ContentId,
}

pub struct OriginalUnixSubtreeDescription { described: Description }
pub struct PreparedOriginalUnixSubtree {
    binding: OriginalUnixSqliteSessionBinding,
    described: Description,
    bytes: Vec<u8>,
}
pub struct PreparedOriginalUnixSubtreeCommit {
    binding: OriginalUnixSqliteSessionBinding,
    described: Description,
    intent: Vec<u8>,
    transition: ordered::OriginalUnixTransitionRecord,
}
pub struct PendingOriginalUnixSubtreeJournal<'n> {
    owner: Option<OriginalUnixRestoredJournal<'n>>,
    prepared: PreparedOriginalUnixSubtree,
}

fn validate_shape(envelope: &OriginalPageEnvelope, baseline: &Manifest,
    turn: u32, maximum_entries: usize) -> Result<Vec<Manifest>> {
    let page = &envelope.signed_page.page;
    let n = page.operations.len();
    if !(2..=128).contains(&n) || n > maximum_entries || turn >= 128
        || baseline.space_id != page.space_id {
        return Err(JournalError::Invariant("original subtree whole page/one turn bound"));
    }
    envelope.signed_page.verify(&envelope.source, &envelope.receiver,
        &page.channel_binding, page.after_sequence)
        .map_err(|_| JournalError::Invariant("original subtree complete original signature"))?;
    let Change::Put { entry: root } = &page.operations[0].operation.payload.change else {
        return Err(JournalError::Invariant("original subtree first directory Put"));
    };
    if root.kind != EntryKind::Directory || root.metadata.is_some()
        || root.path.parent().is_some_and(|p| !baseline.entries.values()
            .any(|old| old.kind == EntryKind::Directory && old.path == p))
        || [".sync-extend", ".git", ".sync-tmp"].iter().any(|reserved|
            root.path.as_str().split('/').next().unwrap_or("").eq_ignore_ascii_case(reserved))
        || baseline.entries.values().any(|old| old.path == root.path
            || old.path.as_str().starts_with(&format!("{}/", root.path.as_str()))) {
        return Err(JournalError::Invariant("original subtree absent root/existing parent"));
    }
    let prefix = format!("{}/", root.path.as_str());
    let mut ids = BTreeSet::new(); let mut paths = BTreeSet::new();
    let mut manifests = vec![baseline.clone()]; let mut files = 0usize;
    let mut bytes = serde_json::to_vec(envelope)?.len()
        .checked_add(serde_json::to_vec(baseline)?.len())
        .filter(|n| *n <= MAX_BYTES)
        .ok_or(JournalError::Invariant("original subtree projection byte bound"))?;
    for (index, signed) in page.operations.iter().enumerate() {
        crate::backup_image::inspection_deadline::check()?;
        let Change::Put { entry } = &signed.operation.payload.change else {
            return Err(JournalError::Invariant("original subtree fresh Put only"));
        };
        if !ids.insert(entry.entry_id.clone()) || !paths.insert(entry.path.clone())
            || baseline.entries.contains_key(&entry.entry_id)
            || baseline.tombstones.contains_key(&entry.entry_id)
            || baseline.entries.values().any(|old| old.path == entry.path)
            || index > 0 && !entry.path.as_str().starts_with(&prefix)
            || entry.kind == EntryKind::Directory && entry.metadata.is_some()
            || entry.kind == EntryKind::File && entry.content.as_ref().is_none_or(|c| c.length == 0)
            || entry.path.parent().is_some_and(|parent| !manifests.last().unwrap().entries.values()
                .any(|old| old.kind == EntryKind::Directory && old.path == parent)) {
            return Err(JournalError::Invariant("original subtree distinct fresh parent-first members"));
        }
        if entry.kind == EntryKind::File { files += 1; }
        let next = projected(envelope, manifests.last().unwrap(), index)?;
        bytes = bytes.checked_add(serde_json::to_vec(&next)?.len()).filter(|n| *n <= MAX_BYTES)
            .ok_or(JournalError::Invariant("original subtree cumulative projection byte bound"))?;
        manifests.push(next);
    }
    if files == 0 { return Err(JournalError::Invariant("original subtree nonempty descendant file required")); }
    Ok(manifests)
}

/// Every operation keeps the singleton proof/capacity writer, but the outer
/// transaction is shared. No intermediate snapshot becomes externally current.
fn apply_page(journal: &mut Journal, d: &Description, bounds: NodeInspectionBounds,
    planning: bool, mut charge: Option<&mut planner::PlannerCharge>) -> Result<(SnapshotId, ContentId)> {
    if planning {
        let call = local_commit::LocalCall::begin_with(journal, bounds, authorize)?;
        let applied = apply_page(call.journal, d, bounds, false, charge);
        return call.finish(applied);
    }
    if validate_shape(&d.envelope, &d.manifests[0], d.turn, bounds.max_entries)? != d.manifests {
        return Err(JournalError::Invariant("original subtree deterministic whole SQL projection"));
    }
    let tx = Transaction::new_unchecked(&journal.connection, TransactionBehavior::Immediate)?;
    prefix::observe_prefix(&tx, &d.envelope, &d.manifests[0], 0)?;
    let mut result = None;
    for i in 0..d.envelope.signed_page.page.operations.len() {
        crate::backup_image::inspection_deadline::check()?;
        result = Some(apply_sql_in_transaction(&tx, &d.envelope, i, &d.manifests[i],
            &d.manifests[i + 1], bounds, charge.as_deref_mut())?);
    }
    prefix::observe_prefix(&tx, &d.envelope, d.manifests.last().unwrap(),
        d.envelope.signed_page.page.operations.len())?;
    tx.commit()?;
    result.ok_or(JournalError::Invariant("original subtree complete SQL result absent"))
}

fn input_digest(d: &Description) -> Result<ContentId> {
    Ok(crate::backup_image::native_history_persistence::bounded_digest(
        &(&d.envelope, &d.manifests), 32 * 1024 * 1024)?.0)
}

#[derive(Deserialize)]
struct PlanBinding { domain: String, request: ContentId, before: NativeRecordBinding, sql: Vec<u8> }
#[derive(Deserialize)]
struct ReadyBinding { domain: String, plan: ContentId }
#[derive(Deserialize)]
struct NativeBinding { domain: String, plan: ContentId, ready: ContentId, before: ContentId, after: ContentId }
fn witnessed_intent(d: &Description, plan: &[u8], ready: &[u8], native: &[u8]) -> Result<Vec<u8>> {
    let public = &d.envelope.receiver.public_key;
    let p: PlanBinding = serde_json::from_slice(&signed_native_body(plan, public)?)?;
    let r: ReadyBinding = serde_json::from_slice(&signed_native_body(ready, public)?)?;
    let n: NativeBinding = serde_json::from_slice(&signed_native_body(native, public)?)?;
    let ph = ContentId::hash(plan); let rh = ContentId::hash(ready); let nh = ContentId::hash(native);
    let request = d.envelope.signed_page.page.request_id()
        .map_err(|_| JournalError::Invariant("original subtree exact request"))?;
    let actual: Vec<_> = std::iter::once(&p.before.namespace).chain(std::iter::once(&p.before.data))
        .chain(p.before.database.iter()).map(|k| (k.device, k.inode, k.uid)).collect();
    if p.domain != "sync-extend.original-subtree-plan.v5" || p.request != request
        || r.domain != "sync-extend.original-subtree-ready.v5"
        || n.domain != "sync-extend.original-subtree-native.v5"
        || p.sql != serde_json::to_vec(d)? || p.before.rows != d.rows[0]
        || p.before.root != d.manifests[0].root()? || actual.as_slice() != d.keys.as_slice()
        || r.plan != ph || n.plan != ph || n.ready != rh
        || n.before != d.rows[0] || n.after != d.rows[1] {
        return Err(JournalError::Invariant("original subtree signed plan/ready/native exact full projection"));
    }
    let bytes = serde_json::to_vec(&Intent { tag: "sync-extend.original-subtree-intent.v5".into(),
        request, plan: ph, ready: rh, native: nh, before: d.rows[0].clone(), after: d.rows[1].clone(),
        keys: d.keys, turn: d.turn, input: input_digest(d)? })?;
    if bytes.len() > 4096 { return Err(JournalError::Invariant("original subtree intent byte bound")); }
    Ok(bytes)
}
fn transition(owner: &mut OriginalUnixRestoredJournal<'_>, d: &Description, bytes: &[u8])
    -> Result<ordered::OriginalUnixTransitionRecord> {
    let intent: Intent = serde_json::from_slice(bytes)?;
    let mut record = owner.reserve_transition(ordered::OriginalUnixTransitionInput::OriginalReceivedSubtreeV5 {
        request: intent.request, expected: d.manifests[0].root()?, root: d.manifests.last().unwrap().root()?,
        plan: intent.plan, ready: intent.ready, native: intent.native }, bytes)?;
    record.before = d.rows[0].clone(); record.after = d.rows[1].clone();
    Ok(record)
}
fn admit_storage(owner: &mut OriginalUnixRestoredJournal<'_>, d: &Description, maximum: usize) -> Result<()> {
    let n = d.envelope.signed_page.page.operations.len() as u64;
    let operation_bytes = d.envelope.signed_page.page.operations.iter()
        .map(|s| serde_json::to_vec(&s.operation)).collect::<std::result::Result<Vec<_>, _>>()?
        .iter().map(|b| b.len() as u64 + 512).max().unwrap_or(0);
    let manifest_bytes = d.manifests.iter().skip(1).map(serde_json::to_vec)
        .collect::<std::result::Result<Vec<_>, _>>()?.iter().map(|b| b.len() as u64 + 256).max().unwrap_or(0);
    let pins = d.manifests.iter().skip(1).try_fold(0u64, |total, m| {
        m.entries.values().filter_map(|e| e.content.as_ref()).try_fold(total, |sum, c|
            sum.checked_add(c.chunks.len() as u64).ok_or(JournalError::Invariant("original subtree all snapshot pins bound")))
    })?;
    owner.admit_local_storage_transactions(std::collections::BTreeMap::from([
        ("operations", (n, operation_bytes)), ("snapshots", (n, manifest_bytes)),
        ("snapshot_objects", (pins, 192)), ("current_manifests", (n, 160)),
        ("gc_invalidations", (0, 128)), ("rename_observations", (0, 0)),
    ]), 1, maximum, true)
}

impl OriginalUnixSubtreeDescription {
    pub fn validate_page(envelope: &OriginalPageEnvelope, baseline: &Manifest) -> Result<Manifest> {
        Ok(validate_shape(envelope, baseline, 0, 128)?.pop().unwrap())
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_BYTES {
            return Err(JournalError::Invariant("original subtree description byte bound"));
        }
        let described: Description = serde_json::from_slice(bytes)?;
        if described.tag != TAG || described.manifests.is_empty() || described.rows[0] == described.rows[1]
            || validate_shape(&described.envelope, &described.manifests[0], described.turn, 128)? != described.manifests
            || serde_json::to_vec(&described)? != bytes {
            return Err(JournalError::Invariant("original subtree canonical complete description"));
        }
        Ok(Self { described })
    }
    pub fn request(&self) -> Result<ContentId> { self.described.envelope.signed_page.page.request_id()
        .map_err(|_| JournalError::Invariant("original subtree request")) }
    pub fn envelope(&self) -> &OriginalPageEnvelope { &self.described.envelope }
    pub fn operations(&self) -> usize { self.described.envelope.signed_page.page.operations.len() }
    pub fn local_turn(&self) -> u32 { self.described.turn }
    pub fn keys(&self) -> &[(u64, u64, u32); 7] { &self.described.keys }
    pub fn baseline(&self) -> &Manifest { &self.described.manifests[0] }
    pub fn manifest(&self) -> &Manifest { self.described.manifests.last().unwrap() }
    pub fn rows(&self, after: bool) -> &ContentId { &self.described.rows[usize::from(after)] }
}
impl PreparedOriginalUnixSubtree {
    pub fn description_bytes(&self) -> &[u8] { &self.bytes }
    pub fn description(&self) -> Result<OriginalUnixSubtreeDescription> { OriginalUnixSubtreeDescription::decode(&self.bytes) }
}
impl PreparedOriginalUnixSubtreeCommit {
    pub fn durable_intent_bytes(&self) -> &[u8] { &self.intent }
}

struct SubtreeFrontier<'a> { description: &'a Description }
impl super::super::OriginalRecoveryFrontier for SubtreeFrontier<'_> {
    fn local_turn(&self) -> u32 { self.description.turn }
    fn verify_opened_frontier(&self, owner: &OriginalUnixRestoredJournal<'_>, before: &ContentId,
        root: &SnapshotId, actual: &ContentId, manifest: &Manifest) -> Result<()> {
        let d = self.description;
        let keys = owner.io.as_ref().unwrap().session_loan()?.observed_keys()?
            .map(|k| (k.device, k.inode, k.uid));
        if keys != d.keys || owner.space != d.envelope.signed_page.page.space_id
            || *before != d.rows[0] || *root != d.manifests[0].root()?
            || !(*actual == d.rows[0] && *manifest == d.manifests[0]
                || *actual == d.rows[1] && *manifest == *d.manifests.last().unwrap()) {
            return Err(JournalError::Invariant("original subtree complete SQL before/after seven-key recovery"));
        }
        Ok(())
    }
    fn verify_opened_original(&self, owner: &mut OriginalUnixRestoredJournal<'_>) -> Result<()> {
        let d = self.description;
        let request = d.envelope.signed_page.page.request_id()
            .map_err(|_| JournalError::Invariant("original subtree recovery exact request"))?;
        if owner.original_retained_envelope(&request)? != d.envelope {
            return Err(JournalError::Invariant("original subtree retained complete envelope differs"));
        }
        let digest = local_commit::rows_digest(&owner.expected);
        let index = if digest == d.rows[0] { 0 } else if digest == d.rows[1] {
            d.envelope.signed_page.page.operations.len()
        } else { return Err(JournalError::Invariant("original subtree SQL third frontier")); };
        let call = OriginalInspectionCall::begin(&mut owner.journal.as_mut().unwrap().connection, owner.bounds)?;
        let result = prefix::observe_prefix(&call.connection, &d.envelope, &d.manifests[index], index);
        call.finish(result)?; owner.verify()
    }
}

impl<'n> OriginalUnixRestoredJournal<'n> {
    pub fn reopen_received_original_subtree_until(io: sync_extend_platform_fs::FreshUnixNativeSqliteIo<'n>,
        description: OriginalUnixSubtreeDescription, bounds: NodeInspectionBounds, deadline: Instant)
        -> std::result::Result<PendingOriginalUnixSubtreeJournal<'n>, OriginalUnixRestoredJournalFailure<'n>> {
        let described = description.described;
        let frontier = SubtreeFrontier { description: &described };
        let root = described.manifests[0].root().expect("decoded validated subtree root");
        let owner = Self::open_original_binding(io, None, Some((&described.rows[0], &root)),
            &described.envelope.signed_page.page.space_id, bounds, Some(deadline), None, Some(&frontier))?;
        let prepared = PreparedOriginalUnixSubtree {
            binding: owner.io.as_ref().unwrap().session_loan().expect("just verified actual subtree IO")
                .binding().expect("just verified actual subtree session"),
            bytes: serde_json::to_vec(&described).expect("decoded bounded subtree description"), described,
        };
        Ok(PendingOriginalUnixSubtreeJournal { owner: Some(owner), prepared })
    }
    pub fn prepare_received_original_subtree(&mut self, request: &ContentId, approved: &[u8; 32],
        maximum: usize) -> Result<PreparedOriginalUnixSubtree> {
        let _scope = self.execution_scope(); self.check_execution()?; self.verify()?;
        let envelope = self.original_retained_envelope(request)?;
        if envelope.source.public_key != *approved || maximum == 0 {
            return Err(JournalError::Invariant("original subtree current approval/entry bound"));
        }
        let baseline = self.current_original_manifest()?;
        let manifests = validate_shape(&envelope, &baseline, self.next_local_turn, maximum.min(self.bounds.max_entries))?;
        let loan = self.io.as_ref().unwrap().session_loan()?;
        let binding = loan.binding()?; let keys = loan.observed_keys()?.map(|k| (k.device, k.inode, k.uid));
        let before = local_commit::rows_digest(&self.expected);
        let mut d = Description { tag: TAG.into(), envelope, keys, turn: self.next_local_turn,
            manifests, rows: [before.clone(), before.clone()] };
        let bounds = self.bounds;
        let after = self.plan_original(maximum, |planner, charge| {
            let actual = metadata::planning_rows(planner, &baseline.space_id, bounds, charge)?;
            if local_commit::rows_digest(&actual) != before {
                return Err(JournalError::Invariant("original subtree full SQL before differs"));
            }
            let (_, predicted) = apply_page(planner, &d, bounds, true, Some(&mut *charge))?;
            let actual = metadata::planning_rows(planner, &baseline.space_id, bounds, charge)?;
            if local_commit::rows_digest(&actual) != predicted {
                return Err(JournalError::Invariant("original subtree full SQL after differs"));
            }
            Ok(predicted)
        })?;
        d.rows[1] = after;
        admit_storage(self, &d, maximum)?;
        let bytes = serde_json::to_vec(&d)?; OriginalUnixSubtreeDescription::decode(&bytes)?;
        self.check_execution()?;
        Ok(PreparedOriginalUnixSubtree { binding, described: d, bytes })
    }
    pub fn observe_received_original_subtree(&mut self, prepared: &PreparedOriginalUnixSubtree, after: bool) -> Result<Manifest> {
        let _scope = self.execution_scope(); self.check_execution()?; self.verify()?;
        self.io.as_ref().unwrap().session_loan()?.verify_binding(&prepared.binding)?;
        let d = &prepared.described;
        let count = if after { d.envelope.signed_page.page.operations.len() } else { 0 };
        let manifest = d.manifests[count].clone();
        if self.next_local_turn != d.turn + u32::from(after)
            || local_commit::rows_digest(&self.expected) != d.rows[usize::from(after)] {
            return Err(JournalError::Invariant("original subtree complete SQL/turn differs"));
        }
        let call = OriginalInspectionCall::begin(&mut self.journal.as_mut().unwrap().connection, self.bounds)?;
        let result = prefix::observe_prefix(&call.connection, &d.envelope, &manifest, count);
        call.finish(result)?; self.verify()?; Ok(manifest)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_received_original_subtree_commit(&mut self, prepared: &PreparedOriginalUnixSubtree,
        root: &sync_extend_platform_fs::OriginalUnixNativeRoot<'_>,
        plan_member: OriginalUnixRecoveryIntent<'_, '_>, plan: &[u8],
        ready_member: OriginalUnixRecoveryIntent<'_, '_>, ready: &[u8],
        native_member: OriginalUnixRecoveryIntent<'_, '_>, native: &[u8], maximum: usize)
        -> Result<PreparedOriginalUnixSubtreeCommit> {
        self.observe_received_original_subtree(prepared, false)?;
        let loan = self.io.as_ref().unwrap().session_loan()?;
        prefix::verify_member(&loan, root, plan_member, plan)?;
        prefix::verify_member(&loan, root, ready_member, ready)?;
        prefix::verify_member(&loan, root, native_member, native)?;
        let d = &prepared.described; let intent = witnessed_intent(d, plan, ready, native)?;
        let bounds = self.bounds;
        if self.plan_original(maximum, |planner, charge| Ok(apply_page(planner, d, bounds, true, Some(charge))?.1))? != d.rows[1] {
            return Err(JournalError::Invariant("original subtree whole SQL replan differs"));
        }
        admit_storage(self, d, maximum)?;
        let transition = transition(self, d, &intent)?;
        Ok(PreparedOriginalUnixSubtreeCommit { binding: self.io.as_ref().unwrap().session_loan()?.binding()?,
            described: d.clone(), intent, transition })
    }
    pub fn commit_received_original_subtree<'owner>(&'owner mut self, prepared: PreparedOriginalUnixSubtreeCommit,
        intent: &SealedUnixNativeFile<'_>) -> Result<local_commit::OriginalUnixCommittedLocal<'owner, 'n>> {
        let _scope = self.execution_scope(); self.check_execution()?; self.verify()?;
        let loan = self.io.as_ref().unwrap().session_loan()?;
        loan.verify_binding(&prepared.binding)?; loan.verify_durable_intent(intent, &prepared.intent)?;
        let d = &prepared.described;
        if self.next_local_turn != d.turn || local_commit::rows_digest(&self.expected) != d.rows[0] {
            return Err(JournalError::Invariant("original subtree live full SQL before/turn differs"));
        }
        self.poisoned = true;
        let call = local_commit::LocalCall::begin_with(self.journal.as_mut().unwrap(), self.bounds, authorize)?;
        let result = apply_page(call.journal, d, self.bounds, false, None);
        let (root, _) = call.finish(result)?; self.checkpoint_forwarded_wal()?;
        let actual = self.audit_rows()?;
        if local_commit::rows_digest(&actual) != d.rows[1] {
            return Err(JournalError::Invariant("original subtree committed complete SQL after differs"));
        }
        self.complete_transition(prepared.transition, &actual)?;
        self.expected = actual; self.next_local_turn += 1; self.poisoned = false;
        Ok(local_commit::OriginalUnixCommittedLocal { owner: self, root,
            rows: d.rows[1].clone(), turn: d.turn + 1, finished: false })
    }
}

impl<'n> PendingOriginalUnixSubtreeJournal<'n> {
    pub fn verify(&mut self) -> Result<()> { self.owner.as_mut().unwrap().verify() }
    pub fn description(&self) -> Result<OriginalUnixSubtreeDescription> { self.prepared.description() }
    pub fn device(&mut self) -> Result<sync_extend_core_model::DeviceId> {
        self.owner.as_mut().unwrap().original_metadata_device()
    }
    pub fn verify_archive_source(&mut self, source: &ContentId, image: &ContentId) -> Result<()> {
        self.owner.as_mut().unwrap().verify_original_archive_source(source, image)
    }
    pub fn verify_transition_input(&mut self, transition: &ordered::OriginalUnixTransitionRecord, intent: &[u8]) -> Result<()> {
        self.owner.as_mut().unwrap().verify_original_transition_input(transition, intent)
    }
    pub fn is_after(&mut self) -> Result<bool> {
        self.verify()?;
        let digest = local_commit::rows_digest(&self.owner.as_ref().unwrap().expected);
        let d = &self.prepared.described;
        if digest == d.rows[0] { Ok(false) } else if digest == d.rows[1] { Ok(true) }
        else { Err(JournalError::Invariant("original subtree pending complete SQL third frontier")) }
    }
    pub fn require_before_native(&mut self) -> Result<()> {
        if self.is_after()? { return Err(JournalError::Invariant("original subtree native requires complete SQL before")); }
        Ok(())
    }
    pub fn intent_bytes(&self, plan: &[u8], ready: &[u8], native: &[u8]) -> Result<Vec<u8>> {
        witnessed_intent(&self.prepared.described, plan, ready, native)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn finish_witnessed_subtree<'owner>(&'owner mut self, root: &sync_extend_platform_fs::OriginalUnixNativeRoot<'_>,
        plan_member: OriginalUnixRecoveryIntent<'_, '_>, plan: &[u8],
        ready_member: OriginalUnixRecoveryIntent<'_, '_>, ready: &[u8],
        native_member: OriginalUnixRecoveryIntent<'_, '_>, native: &[u8],
        intent_member: OriginalUnixRecoveryIntent<'_, '_>, maximum: usize)
        -> Result<local_commit::OriginalUnixCommittedLocal<'owner, 'n>> {
        let d = &self.prepared.described;
        let owner = self.owner.as_mut().unwrap();
        let _scope = owner.execution_scope(); owner.check_execution()?; owner.verify()?;
        let intent = witnessed_intent(d, plan, ready, native)?;
        let loan = owner.io.as_ref().unwrap().session_loan()?;
        loan.verify_binding(&self.prepared.binding)?;
        prefix::verify_member(&loan, root, plan_member, plan)?;
        prefix::verify_member(&loan, root, ready_member, ready)?;
        prefix::verify_member(&loan, root, native_member, native)?;
        prefix::verify_member(&loan, root, intent_member, &intent)?;
        let actual = local_commit::rows_digest(&owner.expected);
        let transition = transition(owner, d, &intent)?;
        if actual == d.rows[0] {
            let bounds = owner.bounds;
            let predicted = owner.plan_original(maximum, |planner, charge|
                Ok(apply_page(planner, d, bounds, true, Some(charge))?.1))?;
            if predicted != d.rows[1] { return Err(JournalError::Invariant("original subtree recovered whole SQL replan differs")); }
            admit_storage(owner, d, maximum)?;
            owner.poisoned = true;
            let call = local_commit::LocalCall::begin_with(owner.journal.as_mut().unwrap(), owner.bounds, authorize)?;
            let applied = apply_page(call.journal, d, owner.bounds, false, None);
            call.finish(applied)?; owner.checkpoint_forwarded_wal()?;
            let rows = owner.audit_rows()?;
            if local_commit::rows_digest(&rows) != d.rows[1] {
                return Err(JournalError::Invariant("original subtree recovered full SQL after differs"));
            }
            owner.complete_transition(transition, &rows)?; owner.expected = rows;
        } else if actual == d.rows[1] {
            // Only metadata can follow this branch. The complete precomputed
            // SQL state and actual native/ready FDs were rechecked above.
            let call = OriginalInspectionCall::begin(&mut owner.journal.as_mut().unwrap().connection, owner.bounds)?;
            let checked = prefix::observe_prefix(&call.connection, &d.envelope, d.manifests.last().unwrap(),
                d.envelope.signed_page.page.operations.len());
            call.finish(checked)?;
            owner.completed_transition = Some(serde_json::to_vec(&transition)?);
        } else { return Err(JournalError::Invariant("original subtree recovered SQL third frontier")); }
        owner.next_local_turn += 1; owner.poisoned = false;
        Ok(local_commit::OriginalUnixCommittedLocal { owner, root: d.manifests.last().unwrap().root()?,
            rows: d.rows[1].clone(), turn: d.turn + 1, finished: false })
    }
    pub fn into_completed(mut self) -> std::result::Result<(OriginalUnixRestoredJournal<'n>, PreparedOriginalUnixSubtree), (JournalError, Self)> {
        let owner = self.owner.as_mut().unwrap();
        let checked = owner.verify().and_then(|_| {
            if owner.completed_transition.is_some() || owner.next_local_turn != self.prepared.described.turn + 1
                || local_commit::rows_digest(&owner.expected) != self.prepared.described.rows[1] {
                return Err(JournalError::Invariant("original subtree actual ordered acknowledgement required"));
            }
            Ok(())
        });
        if let Err(error) = checked { return Err((error, self)); }
        let prepared = PreparedOriginalUnixSubtree {
            binding: owner.io.as_ref().unwrap().session_loan().expect("verified actual subtree IO")
                .binding().expect("verified actual subtree binding"),
            described: self.prepared.described.clone(), bytes: self.prepared.bytes.clone(),
        };
        Ok((self.owner.take().unwrap(), prepared))
    }
    pub fn close_retaining(mut self) -> std::result::Result<sync_extend_platform_fs::ClosedUnixOriginalResources, OriginalUnixRestoredJournalFailure<'n>> {
        self.owner.take().unwrap().close_retaining()
    }
}
impl Drop for PendingOriginalUnixSubtreeJournal<'_> {
    fn drop(&mut self) { if let Some(owner) = self.owner.take() { let _ = Box::leak(Box::new(owner)); } }
}

pub(in crate::unix_original_journal) fn verify_transition(connection: &rusqlite::Connection,
    record: &ordered::OriginalUnixTransitionRecord, bytes: &[u8]) -> Result<()> {
    let ordered::OriginalUnixTransitionInput::OriginalReceivedSubtreeV5 { request, expected, root,
        plan, ready, native } = &record.input else {
        return Err(JournalError::Invariant("original subtree ordered tag"));
    };
    let intent: Intent = serde_json::from_slice(bytes)?;
    if intent.tag != "sync-extend.original-subtree-intent.v5" || intent.request != *request
        || intent.plan != *plan || intent.ready != *ready || intent.native != *native
        || intent.before != record.before || intent.after != record.after
        || intent.keys != record.keys || intent.turn != record.turn || serde_json::to_vec(&intent)? != bytes {
        return Err(JournalError::Invariant("original subtree ordered canonical intent"));
    }
    let encoded: String = connection.query_row("SELECT CASE WHEN length(CAST(envelope AS BLOB))<=16777216 THEN envelope ELSE NULL END FROM original_page_inbox WHERE request_id=?1",
        [request.as_str()], |row| row.get(0))?;
    let envelope: OriginalPageEnvelope = serde_json::from_str(&encoded)?;
    let view = JournalReadView { connection, dav_read_charge_cache: None };
    let baseline = view.snapshot(&record.space, expected)?;
    let manifests = validate_shape(&envelope, &baseline, record.turn, 128)?;
    if envelope.signed_page.page.request_id().ok().as_ref() != Some(request)
        || manifests.last().unwrap().root()? != *root {
        return Err(JournalError::Invariant("original subtree ordered whole signed projection"));
    }
    let proofs = crate::original_provenance::audit_rows(connection, None)?;
    for (i, signed) in envelope.signed_page.page.operations.iter().enumerate() {
        crate::backup_image::inspection_deadline::check()?;
        let (payload, state): (String, String) = connection.query_row("SELECT CASE WHEN length(CAST(payload AS BLOB))<=16777216 THEN payload ELSE NULL END,state FROM operations WHERE op_id=?1",
            [signed.operation.op_id.as_str()], |row| Ok((row.get(0)?, row.get(1)?)))?;
        if payload != serde_json::to_string(&signed.operation)? || state != "materialized"
            || view.snapshot(&record.space, &manifests[i + 1].root()?)? != manifests[i + 1]
            || !proofs.contains(&crate::RemotePublicationProof { public_key: envelope.source.public_key,
                operation: signed.operation.clone(), signature: signed.signature.clone() }) {
            return Err(JournalError::Invariant("original subtree ordered all signed rows/snapshots"));
        }
    }
    let input = crate::backup_image::native_history_persistence::bounded_digest(
        &(&envelope, &manifests), 32 * 1024 * 1024)?.0;
    if input != intent.input { return Err(JournalError::Invariant("original subtree ordered deterministic complete input")); }
    Ok(())
}
