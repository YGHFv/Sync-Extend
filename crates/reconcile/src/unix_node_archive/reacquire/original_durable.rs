//! Original-domain durable descriptions. Neither decoding nor a matching path
//! constructs a native creator. Completion records are signed only while the
//! actual native resources which produced them are still retained.
use super::*;
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};

#[path = "original_ready.rs"]
mod ready;
#[path = "original_prefix.rs"]
mod prefix;
#[path = "original_subtree.rs"]
mod subtree;
#[path = "original_relocation.rs"]
mod relocation;
// Distinct v6 format/native consumers; normal/pending dispatch remains explicit.
#[path = "original_prefix_compact.rs"]
mod compact;
pub(super) use compact::verify_compact_lineage;
pub(super) use compact::{PendingCompactDescription, CompactPlanOnly};
pub(super) use relocation::{PendingRelocationDescription, RelocationPlanOnly, verify_relocation_lineage};
pub use subtree::PreparedOriginalSubtreeNative;
pub(super) use subtree::{PendingSubtreeDescription, SubtreePlanOnly, verify_subtree_lineage};
pub use prefix::PreparedOriginalPrefixNative;
pub(super) use prefix::verify_prefix_lineage;
pub(super) use prefix::PendingPrefixDescription;
pub(super) use prefix::PrefixPlanOnly;
const PLAN_V3: &str = "sync-extend.original-native-before.v3";
const NATIVE_V3: &str = "sync-extend.original-native-complete.v3";
const PLAN_DOMAIN: &str = "sync-extend.original-native-before.v2";
const NATIVE_DOMAIN: &str = "sync-extend.original-native-complete.v2";
pub(super) const LIMIT: usize = completion_frames::MAX_FRAME_BYTES;

fn caller_bounds(inspection: NodeInspectionBounds, restore: UnixNodeRestoreBounds,
    local: &sync_extend_core_model::limits::LocalLimits) -> Result<ContentId> {
    inspection.validate()?;
    restore.validate()?;
    local.validate()?;
    let bounded = [
        inspection.max_entries as u64,
        inspection.capacity.inventory.max_rows as u64,
        inspection.capacity.inventory.max_logical_bytes,
        inspection.capacity.max_rows,
        inspection.capacity.max_logical_bytes,
        inspection.max_vm_instructions,
        inspection.max_query_time.as_secs(),
        u64::from(inspection.max_query_time.subsec_nanos()),
        restore.maximum_creations as u64,
        restore.maximum_file_bytes,
        restore.maximum_total_bytes,
        restore.maximum_journal_bytes as u64,
        restore.journal_sidecar_bytes,
    ];
    Ok(ContentId::hash(&serde_json::to_vec(&(bounded, local))?))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    domain: String,
    predecessor: ContentId,
    request: ContentId,
    before: budget::Record,
    planned: budget::Record,
    additional: Vec<budget::Object>,
    sql: Vec<u8>,
    bounds: ContentId,
    listings: Vec<Listing>,
    absences: Vec<(bool, Vec<String>)>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Listing {
    data: bool,
    parent: Vec<String>,
    children: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Completion {
    domain: String,
    plan: ContentId,
    after: budget::Record,
    listings: Vec<Listing>,
}

pub(super) struct PreparedDurableOriginal {
    bytes: Vec<u8>,
    sql: Vec<u8>,
}

pub(super) struct PendingDescription {
    pub(super) prepared: PreparedDurableOriginal,
    completion: Option<Completion>,
    pub(super) ready: Option<ready::Ready>,
    ready_after: bool,
    pub(super) intent: Option<Vec<u8>>,
    pub(super) native_hash: Option<ContentId>,
}

/// One exact original request under retained actual owners. No generic writer
/// escapes this value; resume either closes a real Applied result or retains a
/// typed failure. Merely decoding a signed record cannot construct it.
pub struct PendingOriginalRecovery<'archive, 'namespace> {
    original: Option<ReacquiredOriginalUnixNode<'archive, 'namespace>>,
    request: ContentId,
    limits: sync_extend_core_model::limits::LocalLimits,
    inspection: NodeInspectionBounds,
}

impl VerifiedNodeStateArchive {
    #[allow(clippy::too_many_arguments)]
    pub fn resume_received_original_page_until<'a, 'n>(&'a self, namespace: &'n OriginalUnixNamespace,
        data: &Path, worktree: &Path, generation: u32, frame: &ContentId,
        request: &ContentId, inspection: NodeInspectionBounds, bounds: UnixNodeRestoreBounds,
        limits: &sync_extend_core_model::limits::LocalLimits, deadline: std::time::Instant)
        -> std::result::Result<PendingOriginalRecovery<'a, 'n>, UnixGenerationReacquireFailure<'a, 'n>> {
        self.reacquire_unix_generation_for_create(namespace, data, worktree, generation, frame,
            inspection, bounds, None, None, Some(deadline), None, Some((request, limits)))
            .map(|original| PendingOriginalRecovery { original: Some(original), request: request.clone(), limits: limits.clone(), inspection })
    }
}

impl<'a, 'n> PendingOriginalRecovery<'a, 'n> {
    pub fn resume(mut self) -> std::result::Result<super::original::ClosedOriginalUnixPage, UnixGenerationReacquireFailure<'a, 'n>> {
        let mut node = self.original.take().expect("same retained original recovery");
        if node.original_compact.is_some() { return node.resume_pending_compact(&self.limits); }
        if node.original_compact_plan_only.is_some() { return node.apply_received_original_compact_page(&self.request, &self.limits); }
        if node.original_relocation.is_some() { return node.resume_pending_relocation(&self.limits); }
        if node.original_relocation_plan_only.is_some() { return node.apply_received_original_page(&self.request, &self.limits); }
        if node.original_subtree.is_some() { return node.resume_pending_subtree(&self.limits); }
        if node.original_subtree_plan_only.is_some() { return node.prepare_received_original_subtree_native(&self.request, &self.limits)?.apply(); }
        if node.original_prefix.is_some() { return node.resume_pending_prefix(&self.limits); }
        if node.original_prefix_plan_only.is_some() { return node.prepare_received_original_prefix_native(&self.request, &self.limits)?.apply(); }
        let result = (|| -> Result<()> {
            node.check_execution()?;
            require_current_generation(node.root(true), node.record.generation, node.execution_deadline)?;
            let pending = node.original_recovery.as_ref().ok_or(ReconcileError::Invariant("original exact pending description absent"))?;
            node.verify_pending_original_listings(pending)?;
            if pending.ready.is_some() && pending.native_hash.is_none() {
                node.verify_pending_original_base(self.inspection)?;
                node.resume_original_ready_native()?;
            }
            let pending = node.original_recovery.as_ref().unwrap();
            if pending.native_hash.is_none() {
                node.verify()?;
                node.original_resume_plan = Some(node.original_recovery.take().unwrap().prepared);
                return Ok(());
            }
            node.verify_pending_original_base(self.inspection)?;
            let pending = node.original_recovery.as_ref().unwrap();
            let projection = sync_extend_journal::OriginalUnixMaterializationRecovery::decode(pending.prepared.sql_bytes())?;
            node.manifest = projection.after_manifest().clone();
            node.observe_forwarded_native()?;
            let plan_hash = ContentId::hash(pending.prepared.bytes());
            let native_hash = pending.native_hash.as_ref().unwrap().clone();
            let intent = projection.witnessed_intent_bytes(&plan_hash, &native_hash)?;
            let (plan_slot, native_slot) = pending.prepared.slots(node.archive)?;
            let intent_slot = Slot::new(true, &[&format!("unix-original-{}-{}.intent", node.record.generation, node.record.turns)]);
            let receipt_slot = Slot::new(true, &[&format!("unix-ordered-{}-{}.receipt", node.record.generation, node.record.turns)]);
            // All future members were reserved in the signed before plan. An
            // already occupied ordered slot is not reclassified as a creator.
            if !matches!(node.root(true).child_is_directory(receipt_slot.name()), Err(error) if error.kind() == std::io::ErrorKind::NotFound) {
                return Err(ReconcileError::Invariant("original pending ordered slot occupied; dedicated receipt-close recovery required"));
            }
            if node.original_recovery.as_ref().unwrap().intent.is_none() {
                node.create(&intent_slot, &intent)?;
                node.record.objects.push(node.describe_created(&intent_slot, "original_intent", &intent)?);
            }
            let next_turn = node.record.turns.checked_add(1).ok_or(ReconcileError::Invariant("original recovered turn exhausted"))?;
            node.poisoned = true;
            let mut journal = node.original_pending_journal.take().expect("same pending original SQL owner");
            let completed = (|| -> Result<_> {
                let intent = if let Some(member) = node.created.get(&intent_slot) {
                    sync_extend_journal::OriginalUnixRecoveryIntent::Created(member)
                } else { sync_extend_journal::OriginalUnixRecoveryIntent::Observed {
                    member: &node.observed[&intent_slot], relative: intent_slot.name() } };
                let phase = journal.finish_witnessed_step(node.root(true), &node.observed[&plan_slot], plan_slot.name(), &plan_hash,
                    &node.observed[&native_slot], native_slot.name(), &native_hash, intent, self.limits.max_storage_entries)?;
                crate::fault::checkpoint("unix_original_recovery_sql_completed_before_receipt");
                let bytes = phase.receipt_bytes()?.to_vec();
                node.create(&receipt_slot, &bytes)?;
                node.record.objects.push(node.describe_created(&receipt_slot, "ordered_receipt", &bytes)?);
                node.observe_forwarded_native()?;
                phase.finish(&node.created[&receipt_slot]).map_err(Into::into)
            })();
            match completed {
                Err(error) => { node.original_pending_journal = Some(journal); return Err(error); },
                Ok(actual) => {
                    node.record.rows = actual.rows; node.record.root = actual.root;
                    node.record.turns = next_turn;
                }
            }
            match journal.into_completed() {
                Ok(journal) => node.journal = Some(journal),
                Err((error, journal)) => { node.original_pending_journal = Some(journal); return Err(error.into()); }
            }
            node.original_recovery = None;
            node.poisoned = false;
            node.verify()
        })();
        if let Err(error) = result { return Err(UnixGenerationReacquireFailure { error, original: Some(node), original_close: None }); }
        node.apply_received_original_page(&self.request, &self.limits)
    }

    /// End this attempt without changing its durable recovery state. A typed
    /// close failure preserves the same actual resources for close_remaining.
    pub fn close(mut self) -> std::result::Result<ClosedUnixOriginalResources, UnixGenerationReacquireFailure<'a, 'n>> {
        let mut node = self.original.take().expect("same pending original");
        let mut close = UnixOriginalCloseAttempt::new();
        node.close_resources(&mut close);
        close.finish().map_err(|failure| { let (error, failure) = failure.into_error_pair();
            UnixGenerationReacquireFailure { error: error.into(), original: Some(node), original_close: Some(failure) } })
    }
}
impl Drop for PendingOriginalRecovery<'_, '_> {
    fn drop(&mut self) { if let Some(node) = self.original.take() { let _ = Box::leak(Box::new(node)); } }
}

fn description_object(slot: &Slot, role: &str, observed: &ObservedUnixNativeFile<'_>, bytes: &[u8]) -> Result<budget::Object> {
    Ok(budget::Object { role: role.into(), path: slot.parts.join("/"),
        original: budget::Key::observed(observed.key()?), parent: budget::Key::observed(observed.parent_key()?),
        bytes: bytes.len() as u64, digest: Some(ContentId::hash(bytes)), projected_metadata: None })
}

impl ReacquiredOriginalUnixNode<'_, '_> {
    pub(super) fn require_original_description_membership(&self) -> Result<()> {
        for name in self.root(true).read_only_child_names(budget::MAX_OBJECTS)? {
            self.check_execution()?;
            if !name.starts_with("unix-original-") { continue; }
            let role = if name.starts_with("unix-original-compact-") && name.ends_with(".plan.v6") { "original_compact_plan" }
                else if name.starts_with("unix-original-compact-") && name.ends_with(".ready.v6") { "original_compact_ready" }
                else if name.starts_with("unix-original-compact-") && name.ends_with(".native.v6") { "original_compact_native" }
                else if name.starts_with("unix-original-compact-") && name.ends_with(".intent.v6") { "original_compact_intent" }
                else if name.starts_with("unix-original-compact-") && name.ends_with(".progress.v6") { "original_compact_progress" }
                else if name.starts_with("unix-original-relocation-") && name.ends_with(".plan.v1") { "original_relocation_plan" }
                else if name.starts_with("unix-original-relocation-") && name.ends_with(".ready.v1") { "original_relocation_ready" }
                else if name.starts_with("unix-original-relocation-") && name.ends_with(".native.v1") { "original_relocation_native" }
                else if name.starts_with("unix-original-relocation-") && name.ends_with(".intent.v1") { "original_relocation_intent" }
                else if name.starts_with("unix-original-relocation-") && name.ends_with(".progress.v1") { "original_relocation_progress" }
                else if name.starts_with("unix-original-subtree-") && name.ends_with(".plan.v5") { "original_subtree_plan" }
                else if name.starts_with("unix-original-subtree-") && name.ends_with(".ready.v5") { "original_subtree_ready" }
                else if name.starts_with("unix-original-subtree-") && name.ends_with(".native.v5") { "original_subtree_native" }
                else if name.starts_with("unix-original-subtree-") && name.ends_with(".intent.v5") { "original_subtree_intent" }
                else if name.starts_with("unix-original-subtree-") && name.ends_with(".progress.v5") { "original_subtree_progress" }
                else if name.starts_with("unix-original-prefix-") && name.ends_with(".plan.v4") { "original_prefix_plan" }
                else if name.starts_with("unix-original-prefix-") && name.ends_with(".ready.v4") { "original_prefix_ready" }
                else if name.starts_with("unix-original-prefix-") && name.ends_with(".native.v4") { "original_prefix_native" }
                else if name.starts_with("unix-original-prefix-") && name.ends_with(".intent.v4") { "original_prefix_intent" }
                else if name.starts_with("unix-original-prefix-") && name.ends_with(".progress.v4") { "original_prefix_progress" }
                else if name.ends_with(".plan.v2") || name.ends_with(".plan.v3") { "original_native_plan" }
                else if name.ends_with(".native.v2") || name.ends_with(".native.v3") { "original_native_witness" }
                else if name.ends_with(".ready.v3") { "original_native_ready" }
                else if name.ends_with(".intent") { "original_intent" }
                else { return Err(ReconcileError::Invariant("unrecognized reserved original recovery description")); };
            if !self.record.objects.iter().any(|object| object.role == role && object.path == name) {
                return Err(ReconcileError::Invariant("pending original description requires dedicated exact recovery before writer"));
            }
        }
        self.check_execution()
    }

    pub(super) fn verify_pending_original_base(&mut self, inspection: NodeInspectionBounds) -> Result<()> {
        self.verify_original_graph()?;
        require_current_generation(self.root(true), self.record.generation, self.execution_deadline)?;
        let pending = self.original_recovery.as_ref().ok_or(ReconcileError::Invariant("original recovery signed description absent"))?;
        let ready_before = pending.ready.is_some() && !pending.ready_after && pending.completion.is_none();
        self.verify_pending_original_listings(pending)?;
        let plan: Payload = authenticated(self.archive, pending.prepared.bytes())?;
        let projection = sync_extend_journal::OriginalUnixMaterializationRecovery::decode(&plan.sql)?;
        let envelope = self.original_pending_journal.as_ref().ok_or(ReconcileError::Invariant("original pending actual SQL owner absent"))?.envelope().clone();
        let page = &envelope.signed_page.page;
        if page.request_id().ok().as_ref() != Some(&plan.request) || projection.request()? != plan.request
            || page.space_id != *self.archive.space() || page.receiver_device != *self.archive.device()
            || self.original_pending_journal.as_mut().unwrap().device()? != *self.archive.device() {
            return Err(ReconcileError::Invariant("original recovery exact retained receiver/device/request"));
        }
        let actual_device = self.original_pending_journal.as_mut().unwrap().device()?;
        self.require_held_original_approvals(&envelope, &actual_device)?;
        if let Some(source) = self.record.source.as_ref() {
            let image = super::super::plan::hash_until(self.archive.journal_bytes()?, self.execution_deadline)?;
            self.original_pending_journal.as_mut().unwrap().verify_archive_source(source, &image)?;
        } else { self.verify_adopted_baseline(inspection)?; }
        let inputs = super::metadata::ordered_inputs(self.archive, &plan.before,
            &|slot, maximum| self.held_metadata_bytes(slot, maximum), self.execution_deadline)?;
        for (transition, intent) in inputs {
            self.original_pending_journal.as_mut().unwrap().verify_transition_input(&transition, &intent)?;
        }
        self.manifest = if ready_before {
            projection.before_manifest().clone()
        } else { projection.after_manifest().clone() };
        self.observe_forwarded_native()?;
        self.original_pending_journal.as_mut().unwrap().verify()?;
        self.check_execution()
    }

    pub(super) fn load_pending_original(&mut self, request: &ContentId,
        limits: &sync_extend_core_model::limits::LocalLimits) -> Result<PendingDescription> {
        limits.validate()?;
        let v3 = self.root(true).observed_child_names(budget::MAX_OBJECTS)?.contains(&format!("unix-original-{}-{}.plan.v3", self.record.generation, self.record.turns));
        let (plan_slot, native_slot) = protocol_names(self.record.generation, self.record.turns, v3);
        if v3 && self.root(true).observed_child_names(budget::MAX_OBJECTS)?.contains(&names(self.record.generation, self.record.turns).0.parts.join("/")) {
            return Err(ReconcileError::Invariant("original mixed v2/v3 pending plans"));
        }
        let plan_file = self.root(true).observe_file(plan_slot.name(), LIMIT, true)
            .map_err(|error| if error.kind() == std::io::ErrorKind::NotFound {
                ReconcileError::Invariant("original recovery requires the durable signed v2 before plan; legacy gap unsupported")
            } else { error.into() })?;
        self.observed.insert(plan_slot.clone(), plan_file);
        let plan_bytes = read_observed(&self.observed[&plan_slot], self.execution_deadline)?;
        let plan: Payload = authenticated(self.archive, &plan_bytes)?;
        let bounds = caller_bounds(self.inspection, self.bounds, limits)?;
        let projection = sync_extend_journal::OriginalUnixMaterializationRecovery::decode(&plan.sql)?;
        if !matches!(plan.domain.as_str(), PLAN_DOMAIN | PLAN_V3) || (plan.domain == PLAN_V3) != v3 || plan.predecessor != self.record_digest || plan.request != *request
            || plan.bounds != bounds || serde_json::to_vec(&plan.before)? != serde_json::to_vec(&self.record)?
            || projection.request()? != *request || projection.before_rows() != &self.record.rows
            || projection.before_manifest().root()? != self.record.root || self.record.pending_forwarded.is_some() {
            return Err(ReconcileError::Invariant("original pending exact closed before/request/caller bounds required"));
        }
        validate_before_plan(&plan)?;
        if plan.planned.objects.len().checked_add(plan.additional.len())
            .is_none_or(|count| count > limits.max_storage_entries.min(budget::MAX_OBJECTS)) {
            return Err(ReconcileError::ResourceLimit("original recovery complete finite future member count"));
        }
        self.require_next_close_budget(&plan.planned, &plan.additional, 1)?;
        let plan_object = description_object(&plan_slot, "original_native_plan", &self.observed[&plan_slot], &plan_bytes)?;
        let ready = if v3 { self.load_original_ready(&plan_bytes, &plan)? } else { None };
        let native_file = match self.root(true).observe_file(native_slot.name(), LIMIT, true) {
            Ok(file) => Some(file), Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let mut intent = None;
        let mut native_hash = None;
        let completion = if let Some(native_file) = native_file {
            self.observed.insert(native_slot.clone(), native_file);
            let native_bytes = read_observed(&self.observed[&native_slot], self.execution_deadline)?;
            let native: Completion = authenticated(self.archive, &native_bytes)?;
            let plan_hash = ContentId::hash(&plan_bytes);
            if native.domain != native_domain(&plan) || native.plan != plan_hash {
                return Err(ReconcileError::Invariant("original pending signed native completion differs"));
            }
            validate_native_projection(&plan, &native.after, &plan_hash)?;
            validate_inventory_listings(&native.after, &native.listings)?;
            if v3 { self.validate_original_ready_completion(ready.as_ref(), &native.after)?; }
            if !native.after.objects.iter().any(|object| serde_json::to_vec(object).ok() == serde_json::to_vec(&plan_object).ok()) {
                return Err(ReconcileError::Invariant("original pending plan actual inode witness differs"));
            }
            self.record = native.after.clone();
            self.record.objects.push(description_object(&native_slot, "original_native_witness", &self.observed[&native_slot], &native_bytes)?);
            let hash = ContentId::hash(&native_bytes);
            let intent_bytes = projection.witnessed_intent_bytes(&plan_hash, &hash)?;
            let intent_slot = Slot::new(true, &[&format!("unix-original-{}-{}.intent", self.record.generation, self.record.turns)]);
            match self.root(true).observe_file(intent_slot.name(), 4096, true) {
                Ok(file) => {
                    self.observed.insert(intent_slot.clone(), file);
                    if read_observed(&self.observed[&intent_slot], self.execution_deadline)? != intent_bytes {
                        return Err(ReconcileError::Invariant("original pending exact canonical intent differs"));
                    }
                    self.record.objects.push(description_object(&intent_slot, "original_intent", &self.observed[&intent_slot], &intent_bytes)?);
                    intent = Some(intent_bytes);
                },
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
                Err(error) => return Err(error.into()),
            }
            native_hash = Some(hash);
            Some(native)
        } else {
            self.record.objects.push(plan_object);
            None
        };
        Ok(PendingDescription { prepared: PreparedDurableOriginal { bytes: plan_bytes, sql: plan.sql },
            completion, intent, native_hash, ready, ready_after: false })
    }

    pub(super) fn verify_pending_original_listings(&self, pending: &PendingDescription) -> Result<()> {
        let plan: Payload = authenticated(self.archive, &pending.prepared.bytes)?;
        if pending.ready.is_some() && pending.completion.is_none() { return self.verify_original_ready_listings(pending); }
        let (plan_slot, native_slot) = protocol_names(plan.before.generation, plan.before.turns, plan.domain == PLAN_V3);
        let mut expected = match &pending.completion {
            Some(native) => native.listings.clone(), None => plan.listings,
        };
        let mut add = |slot: &Slot| -> Result<()> {
            let listing = expected.iter_mut().find(|entry| entry.data == slot.data && entry.parent == slot.parent().parts)
                .ok_or(ReconcileError::Invariant("original pending complete listing parent missing"))?;
            if listing.children.iter().any(|name| name == slot.name()) {
                return Err(ReconcileError::Invariant("original pending unplanned occupied description slot"));
            }
            listing.children.push(slot.name().into()); listing.children.sort();
            Ok(())
        };
        if pending.completion.is_some() {
            add(&native_slot)?;
            if pending.intent.is_some() {
                add(&Slot::new(true, &[&format!("unix-original-{}-{}.intent", plan.before.generation, plan.before.turns)]))?;
            }
        } else { add(&plan_slot)?; }
        if expected != self.durable_original_listings()? {
            return Err(ReconcileError::Invariant("original pending complete original listings differ; effects without witness unsupported"));
        }
        // Plan-only admission proves every originally missing name still absent
        // except this exact signed plan. It never infers that fact from SQL.
        if pending.completion.is_none() {
            for (data, parts) in &plan.absences {
                let slot = Slot { data: *data, parts: parts.clone() };
                if slot == plan_slot { continue; }
                if expected.iter().find(|entry| entry.data == slot.data && entry.parent == slot.parent().parts)
                    .is_none_or(|entry| entry.children.iter().any(|name| name == slot.name())) {
                    return Err(ReconcileError::Invariant("original pending complete before absences not proven"));
                }
            }
        }
        self.check_execution()
    }
}

fn signing_key(archive: &VerifiedNodeStateArchive) -> Result<SigningKey> {
    let stored = archive.archive.section(&super::super::super::ArchiveRole::DeviceSecret)
        .ok_or(ReconcileError::Invariant("original native witness device source absent"))?;
    let key = SigningKey::from_bytes(&crate::identity::decode_stored_backup(stored)?);
    if sync_extend_core_model::DeviceId::from_public_key(key.verifying_key().as_bytes()) != *archive.device() {
        return Err(ReconcileError::Invariant("original native witness local device differs"));
    }
    Ok(key)
}
fn signed<T: Serialize>(archive: &VerifiedNodeStateArchive, payload: &T) -> Result<Vec<u8>> {
    let body = serde_json::to_vec(payload)?;
    if body.len() > completion_frames::MAX_RECORD_BYTES {
        return Err(ReconcileError::ResourceLimit("original complete witness payload bound"));
    }
    let signature = signing_key(archive)?.sign(&body).to_bytes().to_vec();
    let encoded = serde_json::to_vec(&(body, signature))?;
    if encoded.len() > LIMIT {
        return Err(ReconcileError::ResourceLimit("original complete signed witness envelope bound"));
    }
    Ok(encoded)
}
fn authenticated<T: serde::de::DeserializeOwned + Serialize>(archive: &VerifiedNodeStateArchive, encoded: &[u8]) -> Result<T> {
    if encoded.is_empty() || encoded.len() > LIMIT {
        return Err(ReconcileError::ResourceLimit("original bounded signed witness input"));
    }
    let (body, signature): (Vec<u8>, Vec<u8>) = serde_json::from_slice(encoded)?;
    if body.is_empty() || body.len() > completion_frames::MAX_RECORD_BYTES
        || serde_json::to_vec(&(body.as_slice(), signature.as_slice()))? != encoded {
        return Err(ReconcileError::ResourceLimit("original bounded signed witness body"));
    }
    let signature = Signature::from_slice(&signature)
        .map_err(|_| ReconcileError::Invariant("original witness signature format"))?;
    signing_key(archive)?.verifying_key().verify_strict(&body, &signature)
        .map_err(|_| ReconcileError::Invariant("original witness signature differs"))?;
    let payload: T = serde_json::from_slice(&body)?;
    if serde_json::to_vec(&payload)? != body {
        return Err(ReconcileError::Invariant("original signed witness canonical payload differs"));
    }
    Ok(payload)
}
pub(super) fn names(generation: u32, turn: u32) -> (Slot, Slot) {
    (Slot::new(true, &[&format!("unix-original-{generation}-{turn}.plan.v2")]),
     Slot::new(true, &[&format!("unix-original-{generation}-{turn}.native.v2")]))
}

impl ReacquiredOriginalUnixNode<'_, '_> {
    fn durable_original_listings(&self) -> Result<Vec<Listing>> {
        let mut result = Vec::new();
        for data in [true, false] {
            for parent in std::iter::once(Slot::new(data, &[]))
                .chain(self.directories.keys().filter(|slot| slot.data == data).cloned()) {
                self.check_execution()?;
                let children = if parent.parts.is_empty() {
                    self.root(data).observed_child_names(budget::MAX_OBJECTS)?
                } else { self.directories[&parent].observed_child_names(budget::MAX_OBJECTS)? };
                result.push(Listing { data, parent: parent.parts, children });
            }
        }
        self.check_execution()?;
        Ok(result)
    }

    pub(super) fn prepare_durable_original(
        &self, request: &ContentId, sql: Vec<u8>, limits: &sync_extend_core_model::limits::LocalLimits,
        absences: &[Slot], planned: &budget::Record, additional: &[budget::Object], ready: bool,
    ) -> Result<PreparedDurableOriginal> {
        self.check_execution()?;
        self.verify_original_graph()?;
        let listings = self.durable_original_listings()?;
        validate_inventory_listings(&self.record, &listings)?;
        for slot in absences {
            if listings.iter().find(|entry| entry.data == slot.data && entry.parent == slot.parent().parts)
                .is_none_or(|entry| entry.children.iter().any(|name| name == slot.name())) {
                return Err(ReconcileError::Invariant("original complete before absence is not proven"));
            }
        }
        let bounds = caller_bounds(self.inspection, self.bounds, limits)?;
        let payload = Payload { domain: if ready { PLAN_V3 } else { PLAN_DOMAIN }.into(), predecessor: self.record_digest.clone(),
            request: request.clone(), before: self.record.clone(), planned: planned.clone(),
            additional: additional.to_vec(), sql: sql.clone(), bounds, listings,
            absences: absences.iter().map(|slot| (slot.data, slot.parts.clone())).collect() };
        validate_before_plan(&payload)?;
        if ready { ready::reserve_future(&payload)?; }
        let bytes = signed(self.archive, &payload)?;
        // Size the complete projected inventory, including every prospective
        // member. Maximal inode/uid values cover actual later creator keys.
        let mut after = planned.clone();
        after.objects.extend_from_slice(additional);
        let maximum = budget::Key::observed(UnixProtectedArtifactKey {
            device: u64::MAX, inode: u64::MAX, uid: u32::MAX,
        });
        for object in &mut after.objects { object.original = maximum.clone(); object.parent = maximum.clone(); }
        let future = Completion { domain: native_domain(&payload).into(), plan: ContentId::hash(&bytes),
            after, listings: payload.listings };
        let future_bytes = serde_json::to_vec(&future)?;
        // Four is an upper bound for each JSON byte-array element plus comma.
        // All new child names are already present as full paths in additional;
        // charge their complete lengths once more for the after listings.
        let children = future.after.objects.iter().try_fold(0usize, |n, object| -> Result<usize> {
            // Charge both complete escaped path copies, including newly held
            // directory entries and relocated names, plus each listing header.
            // Counting all members also covers a Rename with no new creator.
            let path = serde_json::to_vec(&object.path)?.len();
            n.checked_add(path.checked_mul(2).and_then(|n| n.checked_add(256))
                .ok_or(ReconcileError::ResourceLimit("original future listing member byte sum"))?)
                .ok_or(ReconcileError::ResourceLimit("original future listing byte sum"))
        })?;
        if future_bytes.len().checked_add(children).and_then(|n| n.checked_mul(4))
            .and_then(|n| n.checked_add(512)).is_none_or(|n| n > LIMIT) {
            return Err(ReconcileError::ResourceLimit("original future complete native witness before effects"));
        }
        Ok(PreparedDurableOriginal { bytes, sql })
    }

    pub(super) fn verify_resumed_durable_inputs(&self, prepared: &PreparedDurableOriginal,
        request: &ContentId, sql: &[u8], limits: &sync_extend_core_model::limits::LocalLimits,
        planned: &budget::Record, additional: &[budget::Object]) -> Result<()> {
        let plan: Payload = authenticated(self.archive, &prepared.bytes)?;
        let (plan_slot, _) = protocol_names(plan.before.generation, plan.before.turns, plan.domain == PLAN_V3);
        let without_plan = |record: &budget::Record| {
            let mut record = record.clone();
            record.objects.retain(|object| !(object.role == "original_native_plan" && object.path == plan_slot.parts.join("/")));
            record
        };
        if !matches!(plan.domain.as_str(), PLAN_DOMAIN | PLAN_V3) || plan.request != *request || plan.predecessor != self.record_digest
            || plan.bounds != caller_bounds(self.inspection, self.bounds, limits)?
            || plan.sql != sql || prepared.sql != sql
            || serde_json::to_vec(&without_plan(&self.record))? != serde_json::to_vec(&plan.before)?
            || serde_json::to_vec(&without_plan(planned))? != serde_json::to_vec(&plan.planned)?
            || serde_json::to_vec(additional)? != serde_json::to_vec(&plan.additional)? {
            return Err(ReconcileError::Invariant("original plan-only resumed complete deterministic native/SQL input differs"));
        }
        self.check_execution()
    }

    pub(super) fn complete_durable_original(
        &self, prepared: &PreparedDurableOriginal, after: &budget::Record,
    ) -> Result<Vec<u8>> {
        self.check_execution()?;
        self.verify_original_graph()?;
        let payload: Payload = authenticated(self.archive, &prepared.bytes)?;
        if !matches!(payload.domain.as_str(), PLAN_DOMAIN | PLAN_V3) || payload.predecessor != self.record_digest
            || payload.sql != prepared.sql || payload.before.database != after.database
            || payload.before.namespace != after.namespace || payload.before.data != after.data
            || payload.before.worktree != after.worktree || payload.before.archive != after.archive
            || payload.before.generation != after.generation || payload.before.turns != after.turns {
            return Err(ReconcileError::Invariant("original live completion differs from bounded plan"));
        }
        validate_native_projection(&payload, after, &ContentId::hash(&prepared.bytes))?;
        let listings = self.durable_original_listings()?;
        validate_inventory_listings(after, &listings)?;
        if payload.domain == PLAN_V3 { self.verify_live_original_ready(after)?; }
        signed(self.archive, &Completion { domain: native_domain(&payload).into(),
            plan: ContentId::hash(&prepared.bytes), after: after.clone(), listings })
    }
}

// Every effect is fixed before its first creator. Actual inode values are
// supplied only by the still-retained native descriptors at completion; they
// are never predicted from a pathname or a decoded completion description.
fn validate_native_projection(plan: &Payload, after: &budget::Record, plan_digest: &ContentId) -> Result<()> {
    validate_before_plan(plan)?;
    let mut header = after.clone();
    header.objects = plan.planned.objects.clone();
    if serde_json::to_vec(&header)? != serde_json::to_vec(&plan.planned)? {
        return Err(ReconcileError::Invariant("original native completion changed unplanned header"));
    }
    let included = |object: &budget::Object| !matches!(object.role.as_str(),
        "original_native_witness" | "original_intent" | "ordered_receipt");
    let additions: Vec<_> = plan.additional.iter().filter(|object| included(object)).collect();
    if after.objects.len() != plan.planned.objects.len() + additions.len() {
        return Err(ReconcileError::Invariant("original native completion exact finite membership"));
    }
    let mut paths = std::collections::BTreeSet::new();
    for actual in &after.objects {
        let actual_slot = slot(actual)?;
        if !paths.insert(actual_slot.clone()) {
            return Err(ReconcileError::Invariant("original native completion duplicate member"));
        }
        if let Some(expected) = plan.planned.objects.iter()
            .find(|object| object.role == actual.role && object.path == actual.path) {
            // Relocation changes a parent only to the signed destination's
            // actual retained directory. The inode and all file facts survive.
            let mut comparable = actual.clone();
            comparable.parent = expected.parent.clone();
            if serde_json::to_vec(&comparable)? != serde_json::to_vec(expected)? {
                return Err(ReconcileError::Invariant("original native completion changed retained original"));
            }
        } else {
            let expected = additions.iter().find(|object| object.role == actual.role && object.path == actual.path)
                .ok_or(ReconcileError::Invariant("original native completion unplanned creator"))?;
            if actual.role == "original_native_plan" || actual.role == "original_native_ready" && plan.domain == PLAN_V3 {
                if actual.bytes == 0 || actual.bytes > expected.bytes || actual.role == "original_native_plan" && actual.digest.as_ref() != Some(plan_digest) {
                    return Err(ReconcileError::Invariant("original native completion exact signed plan"));
                }
            } else if actual.bytes != expected.bytes || actual.digest != expected.digest {
                return Err(ReconcileError::Invariant("original native completion planned creator bytes"));
            }
        }
        let parent = actual_slot.parent();
        let expected_parent = if parent.parts.is_empty() {
            if parent.data { &after.data } else { &after.worktree }
        } else {
            &after.objects.iter().find(|object| object.role.ends_with("_directory")
                && slot(object).ok().as_ref() == Some(&parent))
                .ok_or(ReconcileError::Invariant("original native completion parent inventory absent"))?.original
        };
        if actual.parent != *expected_parent {
            return Err(ReconcileError::Invariant("original native completion actual parent differs"));
        }
    }
    Ok(())
}

fn validate_before_plan(plan: &Payload) -> Result<()> {
    validate_inventory_listings(&plan.before, &plan.listings)?;
    let mut header = plan.planned.clone();
    header.objects = plan.before.objects.clone();
    if serde_json::to_vec(&header)? != serde_json::to_vec(&plan.before)?
        || plan.planned.objects.len() != plan.before.objects.len()
        || plan.additional.len() > budget::MAX_OBJECTS || plan.absences.len() > budget::MAX_OBJECTS
        || plan.listings.len() > budget::MAX_OBJECTS + 2 {
        return Err(ReconcileError::Invariant("original before plan exact complete header/member bounds"));
    }
    let mut relocations = 0usize;
    for (before, planned) in plan.before.objects.iter().zip(&plan.planned.objects) {
        let mut original = planned.clone(); original.path = before.path.clone();
        if serde_json::to_vec(&original)? != serde_json::to_vec(before)? {
            return Err(ReconcileError::Invariant("original before plan changed retained inode facts"));
        }
        if before.path != planned.path {
            relocations += 1;
            if !matches!(before.role.as_str(), "work_file" | "work_directory") {
                return Err(ReconcileError::Invariant("original before plan relocated protected metadata"));
            }
        }
        slot(planned)?;
    }
    if relocations > 1 { return Err(ReconcileError::Invariant("original before plan single operation relocation bound")); }
    if !matches!(plan.domain.as_str(), PLAN_DOMAIN | PLAN_V3) { return Err(ReconcileError::Invariant("original before protocol domain")); }
    if plan.domain == PLAN_DOMAIN && plan.additional.iter().any(|o| o.role == "original_native_ready") {
        return Err(ReconcileError::Invariant("original v2 cannot acquire new ready protocol roles"));
    }
    let (plan_slot, native_slot) = protocol_names(plan.before.generation, plan.before.turns, plan.domain == PLAN_V3);
    if plan.domain == PLAN_V3 { ready::validate_reservation(plan)?; }
    for (role, path, bytes) in [
        ("original_native_plan", plan_slot.parts.join("/"), LIMIT as u64),
        ("original_native_witness", native_slot.parts.join("/"), LIMIT as u64),
        ("original_intent", format!("unix-original-{}-{}.intent", plan.before.generation, plan.before.turns), 4096),
        ("ordered_receipt", format!("unix-ordered-{}-{}.receipt", plan.before.generation, plan.before.turns), 65536),
    ] {
        if plan.additional.iter().filter(|object| object.role == role).count() != 1
            || !plan.additional.iter().any(|object| object.role == role && object.path == path && object.bytes == bytes)
            || !plan.absences.iter().any(|(data, parts)| *data && parts.as_slice() == [path.clone()]) {
            return Err(ReconcileError::Invariant("original before plan fixed metadata creators and absences"));
        }
    }
    Ok(())
}

fn validate_inventory_listings(record: &budget::Record, listings: &[Listing]) -> Result<()> {
    let mut members = std::collections::BTreeMap::<Slot, std::collections::BTreeSet<String>>::new();
    members.insert(Slot::new(true, &[]), Default::default());
    members.insert(Slot::new(false, &[]), Default::default());
    for object in &record.objects {
        let target = slot(object)?;
        if object.role.ends_with("_directory") { members.entry(target.clone()).or_default(); }
        members.entry(target.parent()).or_default().insert(target.name().to_owned());
    }
    let data = members.get_mut(&Slot::new(true, &[])).expect("data root inventory");
    for name in ["journal.sqlite", "journal.sqlite-wal", "journal.sqlite-journal", "journal.sqlite-shm",
        if record.adoption_image.is_some() { "cas-access.lock" } else { "cas.lock" }] { data.insert(name.into()); }
    data.insert(format!("unix-generation-{:04}.frames", record.generation));
    if listings.len() != members.len() { return Err(ReconcileError::Invariant("original complete directory inventory differs")); }
    for listing in listings {
        let parent = Slot { data: listing.data, parts: listing.parent.clone() };
        let expected = members.remove(&parent).ok_or(ReconcileError::Invariant("original complete directory inventory missing/duplicate parent"))?;
        if listing.children.iter().collect::<std::collections::BTreeSet<_>>().len() != listing.children.len()
            || listing.children.iter().cloned().collect::<std::collections::BTreeSet<_>>() != expected {
            return Err(ReconcileError::Invariant("original complete inventory has unrecorded or absent child"));
        }
    }
    Ok(())
}
fn native_domain(plan: &Payload) -> &'static str { if plan.domain == PLAN_V3 { NATIVE_V3 } else { NATIVE_DOMAIN } }
pub(super) fn protocol_names(generation: u32, turn: u32, ready: bool) -> (Slot, Slot) {
    if ready { (Slot::new(true, &[&format!("unix-original-{generation}-{turn}.plan.v3")]),
        Slot::new(true, &[&format!("unix-original-{generation}-{turn}.native.v3")])) } else { names(generation, turn) }
}
impl PreparedDurableOriginal {
    fn authenticated_plan(&self, archive: &VerifiedNodeStateArchive) -> Result<Payload> {
        let plan: Payload = authenticated(archive, &self.bytes)?;
        if !matches!(plan.domain.as_str(), PLAN_DOMAIN | PLAN_V3) || plan.sql != self.sql {
            return Err(ReconcileError::Invariant("original prepared authenticated protocol/SQL differs"));
        }
        validate_before_plan(&plan)?;
        Ok(plan)
    }
    pub(super) fn uses_ready(&self, archive: &VerifiedNodeStateArchive) -> Result<bool> {
        Ok(self.authenticated_plan(archive)?.domain == PLAN_V3)
    }
    fn slots(&self, archive: &VerifiedNodeStateArchive) -> Result<(Slot, Slot)> {
        let plan = self.authenticated_plan(archive)?;
        Ok(protocol_names(plan.before.generation, plan.before.turns, plan.domain == PLAN_V3))
    }
    pub(super) fn bytes(&self) -> &[u8] { &self.bytes }
    pub(super) fn sql_bytes(&self) -> &[u8] { &self.sql }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_lineage(archive: &VerifiedNodeStateArchive, current: &budget::Record,
    prior: &budget::Record, transition: &sync_extend_journal::OriginalUnixTransitionRecord,
    request: &ContentId, expected: &sync_extend_core_model::SnapshotId,
    plan_hash: &ContentId, native_hash: &ContentId, turn: u32,
    read: &impl Fn(&Slot, usize) -> Result<Vec<u8>>) -> Result<()> {
    let v3 = current.objects.iter().any(|o| o.role == "original_native_plan" && o.path == protocol_names(prior.generation, turn, true).0.parts.join("/"));
    let (plan_slot, native_slot) = protocol_names(prior.generation, turn, v3);
    let get = |slot: &Slot, role: &str, hash: &ContentId| -> Result<Vec<u8>> {
        let object = current.objects.iter().find(|object| object.role == role && object.path == slot.parts.join("/"))
            .ok_or(ReconcileError::Invariant("original v2 ordered native member absent"))?;
        let bytes = read(slot, LIMIT)?;
        if bytes.len() as u64 != object.bytes || object.digest.as_ref() != Some(hash)
            || ContentId::hash(&bytes) != *hash {
            return Err(ReconcileError::Invariant("original v2 ordered complete native member digest"));
        }
        Ok(bytes)
    };
    let plan_bytes = get(&plan_slot, "original_native_plan", plan_hash)?;
    let native_bytes = get(&native_slot, "original_native_witness", native_hash)?;
    let plan: Payload = authenticated(archive, &plan_bytes)?;
    let native: Completion = authenticated(archive, &native_bytes)?;
    if plan.domain != if v3 { PLAN_V3 } else { PLAN_DOMAIN } || native.domain != native_domain(&plan) || native.plan != *plan_hash
        || plan.request != *request || plan.before.generation != prior.generation || plan.before.turns != turn
        || plan.before.rows != transition.before || plan.before.root != *expected
        || plan.before.namespace != prior.namespace || plan.before.data != prior.data
        || plan.before.worktree != prior.worktree || plan.before.database != prior.database
        || plan.before.archive != prior.archive {
        return Err(ReconcileError::Invariant("original v2 ordered signed plan/native scope differs"));
    }
    validate_native_projection(&plan, &native.after, plan_hash)?;
    validate_inventory_listings(&native.after, &native.listings)?;
    let projection = sync_extend_journal::OriginalUnixMaterializationRecovery::decode(&plan.sql)?;
    projection.verify_transition(transition, plan_hash, native_hash)?;
    if v3 { ready::verify_lineage_ready(archive, current, &plan, &native, plan_hash, read)?; }
    Ok(())
}
