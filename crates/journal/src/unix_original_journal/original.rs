//! Original signed inbox materialization. Reception and provenance already
//! exist: this writer cannot insert an operation or change any receive cursor.
use super::*;
use crate::OriginalPageEnvelope;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sync_extend_core_model::{Change, ContentId, EntryKind, Manifest, SnapshotId};
use sync_extend_platform_fs::{OriginalUnixSqliteSessionBinding, SealedUnixNativeFile};

#[path = "original_prefix.rs"]
pub(super) mod prefix;
pub use prefix::{OriginalUnixPrefixDescription, PreparedOriginalUnixPrefix, PreparedOriginalUnixPrefixStep, PendingOriginalUnixPrefixJournal};
#[path = "original_prefix_compact.rs"]
pub(in crate::unix_original_journal) mod compact_prefix;
pub use compact_prefix::{OriginalUnixCompactPrefixDescription, PreparedOriginalUnixCompactPrefix,
    OriginalUnixCompactPrefixStepPrediction, PendingOriginalUnixCompactPrefixJournal,
    PreparedOriginalUnixCompactPrefixStep};
#[path = "original_subtree.rs"]
pub(super) mod subtree;
pub use subtree::{OriginalUnixSubtreeDescription, PreparedOriginalUnixSubtree, PreparedOriginalUnixSubtreeCommit, PendingOriginalUnixSubtreeJournal};
#[path = "original_relocation.rs"]
pub(super) mod relocation;
pub use relocation::{OriginalUnixRelocationDescription, OriginalUnixRelocationKind,
    PreparedOriginalUnixRelocation, PendingOriginalUnixRelocationJournal};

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
    pub fn request_id(&self) -> Result<ContentId> {
        self.envelope.signed_page.page.request_id()
            .map_err(|_| JournalError::Invariant("original prepared exact page request"))
    }
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn durable_intent_bytes(&self) -> &[u8] {
        &self.intent
    }

    /// A bounded description of the complete deterministic SQL transition.
    /// This serialization contains no live session binding or writer authority.
    pub fn recovery_plan_bytes(&self) -> Result<Vec<u8>> {
        let mut transition = self.transition.clone();
        transition.after = self.after.clone();
        let bytes = serde_json::to_vec(&RecoveryPlan {
            tag: "sync-extend.original-unix-received-plan.v2".into(),
            intent: self.intent.clone(), transition,
            envelope: self.envelope.clone(), index: self.index,
            baseline: self.baseline.clone(), manifest: self.manifest.clone(),
        })?;
        if bytes.len() > 1024 * 1024 {
            return Err(JournalError::Invariant("original complete recovery projection byte bound"));
        }
        Ok(bytes)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryPlan {
    tag: String,
    intent: Vec<u8>,
    transition: ordered::OriginalUnixTransitionRecord,
    envelope: OriginalPageEnvelope,
    index: usize,
    baseline: Manifest,
    manifest: Manifest,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessedIntent {
    tag: String,
    plan: ContentId,
    native: ContentId,
    original: Vec<u8>,
}

#[derive(Deserialize)]
struct NativeKey { device: u64, inode: u64, uid: u32 }
#[derive(Deserialize)]
struct NativeRecordBinding {
    generation: u32, turns: u32, space: sync_extend_core_model::SpaceId,
    namespace: NativeKey, data: NativeKey, database: [NativeKey; 5],
    root: SnapshotId, rows: ContentId,
}
#[derive(Deserialize)]
struct NativeBeforeBinding { domain: String, request: ContentId, before: NativeRecordBinding, sql: Vec<u8> }
#[derive(Deserialize)]
struct NativeAfterBinding { domain: String, plan: ContentId, after: NativeRecordBinding }

fn signed_native_body(encoded: &[u8], public: &[u8; 32]) -> Result<Vec<u8>> {
    if encoded.is_empty() || encoded.len() > 1024 * 1024 {
        return Err(JournalError::Invariant("original signed native recovery envelope bound"));
    }
    let (body, signature): (Vec<u8>, Vec<u8>) = serde_json::from_slice(encoded)?;
    if body.is_empty() || body.len() > 384 * 1024 || signature.len() != 64
        || serde_json::to_vec(&(body.as_slice(), signature.as_slice()))? != encoded {
        return Err(JournalError::Invariant("original signed native canonical body bound"));
    }
    let key = ed25519_dalek::VerifyingKey::from_bytes(public)
        .map_err(|_| JournalError::Invariant("original signed native receiver key"))?;
    let signature = ed25519_dalek::Signature::from_slice(&signature)
        .map_err(|_| JournalError::Invariant("original signed native signature format"))?;
    key.verify_strict(&body, &signature)
        .map_err(|_| JournalError::Invariant("original signed native receiver signature differs"))?;
    Ok(body)
}

/// Bounded, internally consistent SQL description. This value contains no
/// session, connection, file creator or permission to execute a transition.
/// A signed native plan and freshly acquired actual IO remain prerequisites.
pub struct OriginalUnixMaterializationRecovery {
    plan: RecoveryPlan,
}

impl super::OriginalRecoveryFrontier for OriginalUnixMaterializationRecovery {
    fn local_turn(&self) -> u32 { OriginalUnixMaterializationRecovery::local_turn(self) }
    fn verify_opened_frontier(&self, original: &OriginalUnixRestoredJournal<'_>, before: &ContentId,
        root: &SnapshotId, actual: &ContentId, manifest: &Manifest) -> Result<()> {
        OriginalUnixMaterializationRecovery::verify_opened_frontier(self, original, before, root, actual, manifest)
    }
    fn verify_opened_original(&self, original: &mut OriginalUnixRestoredJournal<'_>) -> Result<()> {
        OriginalUnixMaterializationRecovery::verify_opened_original(self, original)
    }
}

/// Holds actual recovered IO behind the one original transition described by
/// the signed native completion. It has no generic writer or receive method.
pub struct PendingOriginalUnixMaterializationJournal<'namespace> {
    original: Option<OriginalUnixRestoredJournal<'namespace>>,
    projection: OriginalUnixMaterializationRecovery,
}

pub enum OriginalUnixRecoveryIntent<'owner, 'namespace> {
    Created(&'owner SealedUnixNativeFile<'namespace>),
    Observed { member: &'owner sync_extend_platform_fs::ObservedUnixNativeFile<'namespace>, relative: &'owner str },
}

impl<'namespace> OriginalUnixRestoredJournal<'namespace> {
    pub fn reopen_received_original_until(
        io: sync_extend_platform_fs::FreshUnixNativeSqliteIo<'namespace>,
        projection: OriginalUnixMaterializationRecovery, bounds: NodeInspectionBounds,
        deadline: Instant,
    ) -> std::result::Result<PendingOriginalUnixMaterializationJournal<'namespace>, OriginalUnixRestoredJournalFailure<'namespace>> {
        let original = Self::open_original_binding(io, None,
            Some((&projection.plan.transition.before, &projection.plan.baseline.root()
                .expect("decoded original projection has validated roots"))),
            &projection.plan.transition.space, bounds, Some(deadline), None, Some(&projection))?;
        Ok(PendingOriginalUnixMaterializationJournal { original: Some(original), projection })
    }
}

impl<'namespace> PendingOriginalUnixMaterializationJournal<'namespace> {
    /// Native-ready replay may only start from the exact deterministic SQL
    /// before frontier. SQLafter permits ordered completion, never native IO.
    pub fn require_before_native(&mut self) -> Result<()> {
        let owner = self.original.as_mut().expect("same pending original Journal");
        owner.verify()?;
        if local_commit::rows_digest(&owner.expected) != self.projection.plan.transition.before {
            return Err(JournalError::Invariant("original ready native primitive requires complete SQL before"));
        }
        Ok(())
    }
    pub fn verify_ready_description(&mut self,
        root: &sync_extend_platform_fs::OriginalUnixNativeRoot<'_>,
        member: &sync_extend_platform_fs::ObservedUnixNativeFile<'_>, name: &str, bytes: &[u8],
    ) -> Result<()> {
        self.require_before_native()?;
        let owner = self.original.as_mut().expect("same actual pending Journal");
        owner.io.as_ref().expect("same actual original IO").session_loan()?
            .verify_recovered_description(root, member, name, bytes)?;
        owner.verify()
    }
    pub fn envelope(&self) -> &OriginalPageEnvelope { &self.projection.plan.envelope }

    pub fn verify(&mut self) -> Result<()> { self.original.as_mut().expect("pending actual Journal").verify() }
    pub fn device(&mut self) -> Result<sync_extend_core_model::DeviceId> {
        self.original.as_mut().expect("pending actual Journal").original_metadata_device()
    }
    pub fn verify_transition_input(&mut self, transition: &ordered::OriginalUnixTransitionRecord, intent: &[u8]) -> Result<()> {
        self.original.as_mut().expect("pending actual Journal").verify_original_transition_input(transition, intent)
    }
    pub fn verify_archive_source(&mut self, source: &ContentId, image: &ContentId) -> Result<()> {
        self.original.as_mut().expect("pending actual Journal").verify_original_archive_source(source, image)
    }

    pub fn finish_witnessed_step<'owner>(&'owner mut self,
        root: &sync_extend_platform_fs::OriginalUnixNativeRoot<'_>,
        plan: &sync_extend_platform_fs::ObservedUnixNativeFile<'_>, plan_name: &str, plan_hash: &ContentId,
        native: &sync_extend_platform_fs::ObservedUnixNativeFile<'_>, native_name: &str, native_hash: &ContentId,
        intent: OriginalUnixRecoveryIntent<'_, '_>, maximum_entries: usize,
    ) -> Result<local_commit::OriginalUnixCommittedLocal<'owner, 'namespace>> {
        let projection_bytes = serde_json::to_vec(&self.projection.plan)?;
        let expected_intent = self.projection.witnessed_intent_bytes(plan_hash, native_hash)?;
        let transition = self.projection.witnessed_transition(plan_hash, native_hash)?;
        let owner = self.original.as_mut().expect("same pending actual Journal");
        owner.verify()?;
        let loan = owner.io.as_ref().expect("same original IO").session_loan()?;
        let plan_bytes = plan.read_bounded()?;
        let native_bytes = native.read_bounded()?;
        let (exact_plan, exact_native, exact_intent) = self.projection.verify_signed_native(&plan_bytes, &native_bytes)?;
        if plan_name != exact_plan || native_name != exact_native {
            return Err(JournalError::Invariant("original recovery exact signed native metadata slots"));
        }
        for (member, name, digest) in [(plan, plan_name, plan_hash), (native, native_name, native_hash)] {
            loan.verify_retention_member(root, member, name)?;
            let bytes = member.read_bounded()?;
            if bytes.is_empty() || bytes.len() > 1024 * 1024 || ContentId::hash(&bytes) != *digest {
                return Err(JournalError::Invariant("original recovery actual native description differs"));
            }
        }
        match intent {
            OriginalUnixRecoveryIntent::Created(member) => loan.verify_durable_intent(member, &expected_intent)?,
            OriginalUnixRecoveryIntent::Observed { member, relative } => {
                if relative != exact_intent { return Err(JournalError::Invariant("original recovery exact canonical intent slot")); }
                loan.verify_recovered_description(root, member, relative, &expected_intent)?;
            },
        }
        if local_commit::rows_digest(&owner.expected) == self.projection.plan.transition.before {
            let mut prepared = owner.prepare_received_original_step(&self.projection.plan.envelope,
                &self.projection.plan.envelope.source.public_key, 0, maximum_entries)?;
            if prepared.recovery_plan_bytes()? != projection_bytes {
                return Err(JournalError::Invariant("original recovery complete before planner differs"));
            }
            prepared.intent = expected_intent;
            prepared.transition = transition;
            return owner.commit_received_original_checked(prepared);
        }
        if local_commit::rows_digest(&owner.expected) != self.projection.plan.transition.after
            || owner.next_local_turn != transition.turn || owner.completed_transition.is_some() {
            return Err(JournalError::Invariant("original recovery complete SQL after differs"));
        }
        owner.poisoned = true;
        let call = OriginalInspectionCall::begin(&mut owner.journal.as_mut().expect("same original Journal").connection,
            owner.bounds)?;
        let result = ordered::verify_transition_input(&call.connection, &owner.space, owner.bounds,
            &transition, &expected_intent);
        call.finish(result)?;
        let receipt = serde_json::to_vec(&transition)?;
        if receipt.len() > ordered::MAX_RECEIPT_BYTES {
            return Err(JournalError::Invariant("original recovered ordered receipt bound"));
        }
        owner.completed_transition = Some(receipt);
        owner.next_local_turn += 1;
        owner.poisoned = false;
        Ok(local_commit::OriginalUnixCommittedLocal { owner,
            root: self.projection.plan.manifest.root()?, rows: self.projection.plan.transition.after.clone(),
            turn: self.projection.plan.transition.turn + 1, finished: false })
    }

    /// Only the actual ordered creator ACK clears the pending gate. Decoded
    /// descriptions alone cannot expose the ordinary fixed writer methods.
    pub fn into_completed(mut self) -> std::result::Result<OriginalUnixRestoredJournal<'namespace>, (JournalError, Self)> {
        let checked = (|| -> Result<()> {
            let original = self.original.as_mut().expect("same pending original");
            original.verify()?;
            if original.completed_transition.is_some()
                || original.next_local_turn != self.projection.plan.transition.turn + 1
                || local_commit::rows_digest(&original.expected) != self.projection.plan.transition.after {
                return Err(JournalError::Invariant("original recovery actual ordered creator acknowledgment required"));
            }
            Ok(())
        })();
        if let Err(error) = checked { return Err((error, self)); }
        Ok(self.original.take().expect("completed actual original"))
    }

    pub fn close_retaining(mut self) -> std::result::Result<sync_extend_platform_fs::ClosedUnixOriginalResources,
        OriginalUnixRestoredJournalFailure<'namespace>> {
        self.original.take().expect("same pending original").close_retaining()
    }
}
impl Drop for PendingOriginalUnixMaterializationJournal<'_> {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() { let _ = Box::leak(Box::new(original)); }
    }
}
impl OriginalUnixMaterializationRecovery {
    fn verify_signed_native(&self, plan: &[u8], native: &[u8]) -> Result<(String, String, String)> {
        let public = &self.plan.envelope.receiver.public_key;
        let before: NativeBeforeBinding = serde_json::from_slice(&signed_native_body(plan, public)?)?;
        let after: NativeAfterBinding = serde_json::from_slice(&signed_native_body(native, public)?)?;
        let keys_match = |record: &NativeRecordBinding| {
            let keys = std::iter::once(&record.namespace).chain(std::iter::once(&record.data)).chain(record.database.iter())
                .map(|key| (key.device, key.inode, key.uid)).collect::<Vec<_>>();
            keys.as_slice() == self.plan.transition.keys.as_slice()
                && record.rows == self.plan.transition.before && record.root == self.plan.baseline.root().expect("decoded root")
                && record.space == self.plan.transition.space
        };
        let version = match (before.domain.as_str(), after.domain.as_str()) {
            ("sync-extend.original-native-before.v2", "sync-extend.original-native-complete.v2") => 2,
            ("sync-extend.original-native-before.v3", "sync-extend.original-native-complete.v3") => 3,
            _ => return Err(JournalError::Invariant("original native exact paired protocol domain")),
        };
        if after.plan != ContentId::hash(plan)
            || before.request != self.request()? || before.sql != serde_json::to_vec(&self.plan)?
            || !keys_match(&before.before) || !keys_match(&after.after)
            || before.before.generation != after.after.generation || before.before.turns != after.after.turns {
            return Err(JournalError::Invariant("original signed native complete SQL/keys/domain binding differs"));
        }
        let prefix = format!("unix-original-{}-{}", before.before.generation, before.before.turns);
        Ok((format!("{prefix}.plan.v{version}"), format!("{prefix}.native.v{version}"), format!("{prefix}.intent")))
    }
    pub(super) fn local_turn(&self) -> u32 { self.plan.transition.turn }

    pub(super) fn verify_opened_frontier(&self, original: &OriginalUnixRestoredJournal<'_>,
        before: &ContentId, root: &SnapshotId, actual: &ContentId, manifest: &Manifest) -> Result<()> {
        let keys = original.io.as_ref().ok_or(JournalError::Invariant("recovery original IO absent"))?
            .session_loan()?.observed_keys()?.map(|key| (key.device, key.inode, key.uid));
        if *before != self.plan.transition.before || *root != self.plan.baseline.root()?
            || self.plan.transition.space != original.space || keys != self.plan.transition.keys
            || !(*actual == self.plan.transition.before && *manifest == self.plan.baseline
                || *actual == self.plan.transition.after && *manifest == self.plan.manifest) {
            return Err(JournalError::Invariant("original recovery exact complete SQL before/after and actual seven keys"));
        }
        Ok(())
    }

    pub(super) fn verify_opened_original(&self, original: &mut OriginalUnixRestoredJournal<'_>) -> Result<()> {
        if original.original_retained_envelope(&self.request()?)? != self.plan.envelope {
            return Err(JournalError::Invariant("original recovery retained signed inbox differs"));
        }
        if local_commit::rows_digest(&original.expected) == self.plan.transition.after {
            let call = OriginalInspectionCall::begin(&mut original.journal.as_mut()
                .expect("same original Journal").connection, original.bounds)?;
            let result = observe_materialized(&call.connection, &self.plan.envelope, &self.plan.manifest);
            call.finish(result)?;
        }
        original.verify()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > 1024 * 1024 {
            return Err(JournalError::Invariant("original recovery complete projection bound"));
        }
        let plan: RecoveryPlan = serde_json::from_slice(bytes)?;
        let described: Intent = serde_json::from_slice(&plan.intent)?;
        let page = &plan.envelope.signed_page.page;
        let request = page.request_id().map_err(|_| JournalError::Invariant("original recovery request"))?;
        let expected = plan.baseline.root()?;
        let root = plan.manifest.root()?;
        let input_matches = matches!(&plan.transition.input,
            ordered::OriginalUnixTransitionInput::OriginalReceivedStep { request: id, index: 0, expected: from, root: to }
                if *id == request && *from == expected && *to == root);
        let (input, size) = crate::backup_image::native_history_persistence::bounded_digest(
            &(&plan.envelope, &plan.baseline, &plan.manifest), 32 * 1024 * 1024)?;
        if plan.tag != "sync-extend.original-unix-received-plan.v2" || plan.index != 0
            || page.operations.len() != 1 || !input_matches || plan.intent.len() > 4096
            || plan.transition.tag != "sync-extend.original-unix-ordered-transition.v2"
            || plan.transition.space != page.space_id || plan.transition.turn >= 128
            || described.tag != "sync-extend.original-unix-received-materialization.v1"
            || described.keys != plan.transition.keys || described.turn != plan.transition.turn
            || described.before != plan.transition.before || described.after != plan.transition.after
            || described.request != request || described.index != 0
            || described.input != input || described.bytes != size
            || plan.transition.intent != ContentId::hash(&plan.intent)
            || projected(&plan.envelope, &plan.baseline, 0)? != plan.manifest
            || serde_json::to_vec(&plan)? != bytes {
            return Err(JournalError::Invariant("original recovery deterministic complete projection differs"));
        }
        Ok(Self { plan })
    }

    pub fn request(&self) -> Result<ContentId> {
        self.plan.envelope.signed_page.page.request_id()
            .map_err(|_| JournalError::Invariant("original recovery exact request"))
    }
    pub fn before_rows(&self) -> &ContentId { &self.plan.transition.before }
    pub fn after_rows(&self) -> &ContentId { &self.plan.transition.after }
    pub fn before_manifest(&self) -> &Manifest { &self.plan.baseline }
    pub fn after_manifest(&self) -> &Manifest { &self.plan.manifest }

    pub fn witnessed_intent_bytes(&self, plan: &ContentId, native: &ContentId) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(&WitnessedIntent {
            tag: "sync-extend.original-unix-witnessed-materialization.v2".into(),
            plan: plan.clone(), native: native.clone(), original: self.plan.intent.clone(),
        })?;
        if bytes.len() > 4096 { return Err(JournalError::Invariant("original recovery witnessed intent bound")); }
        Ok(bytes)
    }

    fn witnessed_transition(&self, plan: &ContentId, native: &ContentId)
        -> Result<ordered::OriginalUnixTransitionRecord> {
        let mut transition = self.plan.transition.clone();
        transition.input = ordered::OriginalUnixTransitionInput::OriginalReceivedStepV2 {
            request: self.request()?, index: 0, expected: self.plan.baseline.root()?,
            root: self.plan.manifest.root()?, plan: plan.clone(), native: native.clone(),
        };
        transition.intent = ContentId::hash(&self.witnessed_intent_bytes(plan, native)?);
        Ok(transition)
    }

    pub fn verify_transition(&self, actual: &ordered::OriginalUnixTransitionRecord,
        plan: &ContentId, native: &ContentId) -> Result<()> {
        if serde_json::to_vec(actual)? != serde_json::to_vec(&self.witnessed_transition(plan, native)?)? {
            return Err(JournalError::Invariant("original recovery ordered complete after frontier differs"));
        }
        Ok(())
    }
}

fn legacy_intent<'a>(intent: &'a [u8], record: &ordered::OriginalUnixTransitionRecord)
    -> Result<std::borrow::Cow<'a, [u8]>> {
    match &record.input {
        ordered::OriginalUnixTransitionInput::OriginalReceivedStepV2 { plan, native, .. } => {
            let wrapped: WitnessedIntent = serde_json::from_slice(intent)?;
            if wrapped.tag != "sync-extend.original-unix-witnessed-materialization.v2"
                || wrapped.plan != *plan || wrapped.native != *native || wrapped.original.len() > 4096 {
                return Err(JournalError::Invariant("original v2 exact native/plan intent binding"));
            }
            Ok(std::borrow::Cow::Owned(wrapped.original))
        }
        ordered::OriginalUnixTransitionInput::OriginalReceivedStep { .. } =>
            Ok(std::borrow::Cow::Borrowed(intent)),
        _ => Err(JournalError::Invariant("original recovery refuses other signature domain")),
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
    let tx = Transaction::new_unchecked(&journal.connection, TransactionBehavior::Immediate)?;
    let result = apply_sql_in_transaction(&tx, envelope, index, baseline, manifest, bounds, charge)?;
    tx.commit()?;
    Ok(result)
}

/// Shared original proof and mutation body. The caller owns the one actual
/// transaction; this function cannot commit a partial original page.
fn apply_sql_in_transaction(
    tx: &rusqlite::Connection, envelope: &OriginalPageEnvelope, index: usize,
    baseline: &Manifest, manifest: &Manifest, bounds: NodeInspectionBounds,
    mut charge: Option<&mut planner::PlannerCharge>,
) -> Result<(SnapshotId, ContentId)> {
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
    crate::snapshot_pruning::require_unpruned(tx, &root)?;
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
    Ok((root, rows))
}

impl<'namespace> OriginalUnixRestoredJournal<'namespace> {
    /// Bind the already prepared deterministic SQL transition to two actual
    /// durable creator files. Hashes alone cannot supply this session's FDs.
    pub fn bind_received_original_witness(
        &mut self,
        mut prepared: PreparedOriginalUnixMaterialization,
        plan: &SealedUnixNativeFile<'_>, plan_bytes: &[u8],
        native: &SealedUnixNativeFile<'_>, native_bytes: &[u8],
    ) -> Result<PreparedOriginalUnixMaterialization> {
        self.verify()?;
        if plan_bytes.is_empty() || native_bytes.is_empty()
            || plan_bytes.len() > 1024 * 1024 || native_bytes.len() > 1024 * 1024 {
            return Err(JournalError::Invariant("original complete durable plan/native byte bounds"));
        }
        let loan = self.io.as_ref().expect("same original IO").session_loan()?;
        loan.verify_binding(&prepared.binding)?;
        loan.verify_durable_intent(plan, plan_bytes)?;
        loan.verify_durable_intent(native, native_bytes)?;
        self.bind_received_original_hashes(prepared, plan_bytes, native_bytes)
    }

    pub fn bind_received_original_recovered_plan(
        &mut self, prepared: PreparedOriginalUnixMaterialization,
        root: &sync_extend_platform_fs::OriginalUnixNativeRoot<'_>,
        plan: &sync_extend_platform_fs::ObservedUnixNativeFile<'_>, plan_name: &str, plan_bytes: &[u8],
        native: &SealedUnixNativeFile<'_>, native_bytes: &[u8],
    ) -> Result<PreparedOriginalUnixMaterialization> {
        self.verify()?;
        if native_bytes.is_empty() || native_bytes.len() > 1024 * 1024 {
            return Err(JournalError::Invariant("original recovered native witness byte bound"));
        }
        let loan = self.io.as_ref().expect("same original IO").session_loan()?;
        loan.verify_binding(&prepared.binding)?;
        loan.verify_recovered_description(root, plan, plan_name, plan_bytes)?;
        loan.verify_durable_intent(native, native_bytes)?;
        self.bind_received_original_hashes(prepared, plan_bytes, native_bytes)
    }

    fn bind_received_original_hashes(&mut self, mut prepared: PreparedOriginalUnixMaterialization,
        plan_bytes: &[u8], native_bytes: &[u8]) -> Result<PreparedOriginalUnixMaterialization> {
        let projection = OriginalUnixMaterializationRecovery::decode(&prepared.recovery_plan_bytes()?)?;
        projection.verify_signed_native(plan_bytes, native_bytes)?;
        let plan = ContentId::hash(plan_bytes);
        let native = ContentId::hash(native_bytes);
        let request = prepared.envelope.signed_page.page.request_id()
            .map_err(|_| JournalError::Invariant("original v2 exact request"))?;
        let intent = serde_json::to_vec(&WitnessedIntent {
            tag: "sync-extend.original-unix-witnessed-materialization.v2".into(),
            plan: plan.clone(), native: native.clone(), original: prepared.intent,
        })?;
        if intent.len() > 4096 {
            return Err(JournalError::Invariant("original v2 witnessed intent byte bound"));
        }
        prepared.transition = self.reserve_transition(
            ordered::OriginalUnixTransitionInput::OriginalReceivedStepV2 {
                request, index: prepared.index as u32,
                expected: prepared.baseline.root()?, root: prepared.manifest.root()?, plan, native,
            }, &intent)?;
        prepared.intent = intent;
        Ok(prepared)
    }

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
        self.commit_received_original_checked(prepared)
    }

    fn commit_received_original_checked<'owner>(&'owner mut self,
        prepared: PreparedOriginalUnixMaterialization,
    ) -> Result<local_commit::OriginalUnixCommittedLocal<'owner, 'namespace>> {
        self.verify()?;
        self.io.as_ref().expect("same original IO").session_loan()?.verify_binding(&prepared.binding)?;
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
    let legacy = legacy_intent(intent, record)?;
    let described: Intent = serde_json::from_slice(&legacy)?;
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
