//! Readonly exact singleton relocation projection. Decoding grants no session,
//! native owner, creator, SQL mutation or permission to acknowledge a receipt.
use super::*;
use sync_extend_core_model::{Entry, PortablePath};

const DESCRIPTION: &str = "sync-extend.original-unix-relocation-description.v1";
const MAXIMUM_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginalUnixRelocationKind { Rename, Delete }

/// Only an actual original Journal can issue this prepared SQL capability.
/// Readonly descriptions never manufacture its live SQLite session binding.
pub struct PreparedOriginalUnixRelocation {
    prepared: PreparedOriginalUnixMaterialization,
    described: OriginalUnixRelocationDescription,
}

pub struct PendingOriginalUnixRelocationJournal<'namespace> {
    owner: Option<OriginalUnixRestoredJournal<'namespace>>,
    described: OriginalUnixRelocationDescription,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelocationIntent {
    tag: String,
    plan: ContentId,
    ready: ContentId,
    native: ContentId,
    original: Vec<u8>,
}

#[derive(Deserialize)]
struct PlanBinding { domain: String, request: ContentId, before: NativeRecordBinding, sql: Vec<u8> }
#[derive(Deserialize)]
struct ReadyBinding { domain: String, plan: ContentId }
#[derive(Deserialize)]
struct NativeBinding { domain: String, plan: ContentId, ready: ContentId, before_rows: ContentId, after_rows: ContentId }

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EncodedDescription {
    domain: String,
    kind: OriginalUnixRelocationKind,
    sql: Vec<u8>,
}

/// Fields are private and no Deserialize implementation can manufacture a
/// prepared writer. The full underlying projection is checked on every decode.
pub struct OriginalUnixRelocationDescription {
    projection: OriginalUnixMaterializationRecovery,
    kind: OriginalUnixRelocationKind,
    source: Entry,
    target: Option<PortablePath>,
}

impl OriginalUnixRelocationDescription {
    pub fn decode(encoded: &[u8]) -> Result<Self> {
        if encoded.is_empty() || encoded.len() > MAXIMUM_BYTES {
            return Err(JournalError::Invariant("original relocation complete description byte bound"));
        }
        let body: EncodedDescription = serde_json::from_slice(encoded)?;
        if body.domain != DESCRIPTION || serde_json::to_vec(&body)? != encoded {
            return Err(JournalError::Invariant("original relocation canonical description domain"));
        }
        let description = Self::from_original_sql(&body.sql)?;
        if body.kind != description.kind {
            return Err(JournalError::Invariant("original relocation kind differs from authentic operation"));
        }
        Ok(description)
    }

    /// Validate the already prepared original complete SQL description without
    /// broadening its signed inbox, full rows, operation count or receipt tags.
    pub fn from_original_sql(sql: &[u8]) -> Result<Self> {
        let projection = OriginalUnixMaterializationRecovery::decode(sql)?;
        let plan = &projection.plan;
        let page = &plan.envelope.signed_page.page;
        if page.operations.len() != 1 || plan.index != 0 {
            return Err(JournalError::Invariant("original relocation requires one complete original operation"));
        }
        let (id, kind, target) = match &page.operations[0].operation.payload.change {
            Change::Rename { entry_id, path } => (entry_id, OriginalUnixRelocationKind::Rename, Some(path.clone())),
            Change::Delete { entry_id } => (entry_id, OriginalUnixRelocationKind::Delete, None),
            Change::Put { .. } => return Err(JournalError::Invariant("original relocation cannot classify file Put as relocation")),
        };
        let source = plan.baseline.entries.get(id)
            .ok_or(JournalError::Invariant("original relocation existing entry absent"))?.clone();
        if source.kind != EntryKind::File {
            return Err(JournalError::Invariant("original relocation first protocol requires existing file"));
        }
        // decode() already proves the complete authoritative projection,
        // including version-vector and tombstone updates. Here constrain only
        // the existing-file location/content delta, without duplicating that
        // full projection policy with an incomplete baseline clone.
        let mut expected = plan.baseline.entries.clone();
        match &target {
            Some(path) => {
                if *path == source.path || expected.values().any(|entry| entry.path == *path) {
                    return Err(JournalError::Invariant("original relocation distinct absent destination required"));
                }
                expected.get_mut(id).expect("validated existing entry").path = path.clone();
            }
            None => { expected.remove(id); }
        }
        if expected != plan.manifest.entries || plan.transition.before == plan.transition.after {
            return Err(JournalError::Invariant("original relocation exact complete unchanged-content projection"));
        }
        Ok(Self { projection, kind, source, target })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let sql = serde_json::to_vec(&self.projection.plan)?;
        let bytes = serde_json::to_vec(&EncodedDescription { domain: DESCRIPTION.into(), kind: self.kind, sql })?;
        if bytes.len() > MAXIMUM_BYTES {
            return Err(JournalError::Invariant("original relocation encoded description byte bound"));
        }
        Ok(bytes)
    }

    pub fn kind(&self) -> OriginalUnixRelocationKind { self.kind }
    pub fn source(&self) -> &Entry { &self.source }
    pub fn target(&self) -> Option<&PortablePath> { self.target.as_ref() }
    pub fn request(&self) -> Result<ContentId> { self.projection.request() }
    pub fn before_rows(&self) -> &ContentId { self.projection.before_rows() }
    pub fn after_rows(&self) -> &ContentId { self.projection.after_rows() }
    pub fn before_manifest(&self) -> &Manifest { self.projection.before_manifest() }
    pub fn after_manifest(&self) -> &Manifest { self.projection.after_manifest() }
    pub fn envelope(&self) -> &OriginalPageEnvelope { &self.projection.plan.envelope }
    pub fn keys(&self) -> &[(u64, u64, u32); 7] { &self.projection.plan.transition.keys }
    pub fn turn(&self) -> u32 { self.projection.plan.transition.turn }

    /// Authenticate the new protocol without broadening the v2/v3 native tag
    /// allowlist. The caller still must prove every actual retained member.
    fn witnessed(&self, plan: &[u8], ready: &[u8], native: &[u8])
        -> Result<(Vec<u8>, ordered::OriginalUnixTransitionRecord)> {
        let public = &self.envelope().receiver.public_key;
        let p: PlanBinding = serde_json::from_slice(&signed_native_body(plan, public)?)?;
        let r: ReadyBinding = serde_json::from_slice(&signed_native_body(ready, public)?)?;
        let n: NativeBinding = serde_json::from_slice(&signed_native_body(native, public)?)?;
        let ph = ContentId::hash(plan); let rh = ContentId::hash(ready); let nh = ContentId::hash(native);
        let actual: Vec<_> = std::iter::once(&p.before.namespace).chain(std::iter::once(&p.before.data))
            .chain(p.before.database.iter()).map(|key| (key.device, key.inode, key.uid)).collect();
        if p.domain != "sync-extend.original-relocation-plan.v1"
            || r.domain != "sync-extend.original-relocation-ready.v1"
            || n.domain != "sync-extend.original-relocation-native.v1"
            || p.request != self.request()? || p.sql != self.encode()?
            || actual.as_slice() != self.keys().as_slice() || p.before.space != self.envelope().signed_page.page.space_id
            || p.before.rows != *self.before_rows() || p.before.root != self.before_manifest().root()?
            || r.plan != ph || n.plan != ph || n.ready != rh
            || n.before_rows != *self.before_rows() || n.after_rows != *self.after_rows() {
            return Err(JournalError::Invariant("original relocation signed plan/ready/native complete SQL binding"));
        }
        let intent = serde_json::to_vec(&RelocationIntent {
            tag: "sync-extend.original-relocation-intent.v1".into(),
            plan: ph.clone(), ready: rh.clone(), native: nh.clone(), original: self.projection.plan.intent.clone(),
        })?;
        if intent.len() > 4096 { return Err(JournalError::Invariant("original relocation witnessed intent bound")); }
        let mut transition = self.projection.plan.transition.clone();
        transition.input = ordered::OriginalUnixTransitionInput::OriginalReceivedRelocationV1 {
            request: self.request()?, expected: self.before_manifest().root()?, root: self.after_manifest().root()?,
            plan: ph, ready: rh, native: nh,
        };
        transition.intent = ContentId::hash(&intent);
        if serde_json::to_vec(&transition)?.len() > ordered::MAX_RECEIPT_BYTES {
            return Err(JournalError::Invariant("original relocation ordered reservation bound"));
        }
        Ok((intent, transition))
    }

    pub fn witnessed_intent_bytes(&self, plan: &[u8], ready: &[u8], native: &[u8]) -> Result<Vec<u8>> {
        Ok(self.witnessed(plan, ready, native)?.0)
    }
    pub fn verify_transition(&self, actual: &ordered::OriginalUnixTransitionRecord,
        plan: &[u8], ready: &[u8], native: &[u8]) -> Result<()> {
        if serde_json::to_vec(actual)? != serde_json::to_vec(&self.witnessed(plan, ready, native)?.1)? {
            return Err(JournalError::Invariant("original relocation complete witnessed ordered projection differs"));
        }
        Ok(())
    }
}

impl PreparedOriginalUnixRelocation {
    pub fn description_bytes(&self) -> Result<Vec<u8>> { self.described.encode() }
    pub fn description(&self) -> Result<OriginalUnixRelocationDescription> {
        OriginalUnixRelocationDescription::decode(&self.described.encode()?)
    }
    pub fn manifest(&self) -> &Manifest { self.described.after_manifest() }
}

impl<'namespace> OriginalUnixRestoredJournal<'namespace> {
    pub fn prepare_received_original_relocation(&mut self, request: &ContentId,
        approved_origin: &[u8; 32], maximum_entries: usize) -> Result<PreparedOriginalUnixRelocation> {
        let envelope = self.original_retained_envelope(request)?;
        let prepared = self.prepare_received_original_step(&envelope, approved_origin, 0, maximum_entries)?;
        let described = OriginalUnixRelocationDescription::from_original_sql(&prepared.recovery_plan_bytes()?)?;
        Ok(PreparedOriginalUnixRelocation { prepared, described })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn commit_received_original_relocation<'owner>(&'owner mut self,
        mut prepared: PreparedOriginalUnixRelocation,
        root: &sync_extend_platform_fs::OriginalUnixNativeRoot<'_>,
        plan_member: OriginalUnixRecoveryIntent<'_, '_>, plan: &[u8],
        ready_member: OriginalUnixRecoveryIntent<'_, '_>, ready: &[u8],
        native_member: OriginalUnixRecoveryIntent<'_, '_>, native: &[u8],
        intent_member: OriginalUnixRecoveryIntent<'_, '_>)
        -> Result<local_commit::OriginalUnixCommittedLocal<'owner, 'namespace>> {
        self.verify()?;
        let (intent, transition) = prepared.described.witnessed(plan, ready, native)?;
        let loan = self.io.as_ref().expect("same original relocation IO").session_loan()?;
        loan.verify_binding(&prepared.prepared.binding)?;
        prefix::verify_member(&loan, root, plan_member, plan)?;
        prefix::verify_member(&loan, root, ready_member, ready)?;
        prefix::verify_member(&loan, root, native_member, native)?;
        prefix::verify_member(&loan, root, intent_member, &intent)?;
        prepared.prepared.intent = intent; prepared.prepared.transition = transition;
        self.commit_received_original_checked(prepared.prepared)
    }

    pub fn reopen_received_original_relocation_until(
        io: sync_extend_platform_fs::FreshUnixNativeSqliteIo<'namespace>,
        described: OriginalUnixRelocationDescription, bounds: NodeInspectionBounds, deadline: Instant)
        -> std::result::Result<PendingOriginalUnixRelocationJournal<'namespace>, OriginalUnixRestoredJournalFailure<'namespace>> {
        let projection = &described.projection;
        let original = Self::open_original_binding(io, None,
            Some((described.before_rows(), &described.before_manifest().root().expect("validated relocation root"))),
            &described.envelope().signed_page.page.space_id, bounds, Some(deadline), None, Some(projection))?;
        Ok(PendingOriginalUnixRelocationJournal { owner: Some(original), described })
    }
}

impl<'namespace> PendingOriginalUnixRelocationJournal<'namespace> {
    pub fn is_after(&mut self) -> Result<bool> {
        self.verify()?;
        let rows = local_commit::rows_digest(&self.owner.as_ref().unwrap().expected);
        if rows == *self.described.before_rows() { Ok(false) }
        else if rows == *self.described.after_rows() { Ok(true) }
        else { Err(JournalError::Invariant("original relocation complete SQL third frontier")) }
    }
    pub fn description(&self) -> Result<OriginalUnixRelocationDescription> {
        OriginalUnixRelocationDescription::decode(&self.described.encode()?)
    }
    pub fn verify(&mut self) -> Result<()> { self.owner.as_mut().expect("same relocation owner").verify() }
    pub fn require_before_native(&mut self) -> Result<()> {
        self.verify()?;
        if local_commit::rows_digest(&self.owner.as_ref().unwrap().expected) != *self.described.before_rows() {
            return Err(JournalError::Invariant("original relocation native requires complete SQL before"));
        }
        Ok(())
    }
    pub fn device(&mut self) -> Result<sync_extend_core_model::DeviceId> {
        self.owner.as_mut().unwrap().original_metadata_device()
    }
    pub fn verify_archive_source(&mut self, source: &ContentId, image: &ContentId) -> Result<()> {
        self.owner.as_mut().unwrap().verify_original_archive_source(source, image)
    }
    pub fn verify_transition_input(&mut self, transition: &ordered::OriginalUnixTransitionRecord, intent: &[u8]) -> Result<()> {
        self.owner.as_mut().unwrap().verify_original_transition_input(transition, intent)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_witnessed_step<'owner>(&'owner mut self, root: &sync_extend_platform_fs::OriginalUnixNativeRoot<'_>,
        plan_member: OriginalUnixRecoveryIntent<'_, '_>, plan: &[u8],
        ready_member: OriginalUnixRecoveryIntent<'_, '_>, ready: &[u8],
        native_member: OriginalUnixRecoveryIntent<'_, '_>, native: &[u8],
        intent_member: OriginalUnixRecoveryIntent<'_, '_>, maximum_entries: usize)
        -> Result<local_commit::OriginalUnixCommittedLocal<'owner, 'namespace>> {
        let (intent, transition) = self.described.witnessed(plan, ready, native)?;
        let owner = self.owner.as_mut().expect("same pending relocation Journal");
        owner.verify()?;
        let loan = owner.io.as_ref().unwrap().session_loan()?;
        prefix::verify_member(&loan, root, plan_member, plan)?;
        prefix::verify_member(&loan, root, ready_member, ready)?;
        prefix::verify_member(&loan, root, native_member, native)?;
        prefix::verify_member(&loan, root, intent_member, &intent)?;
        let actual = local_commit::rows_digest(&owner.expected);
        if actual == *self.described.before_rows() {
            let mut prepared = owner.prepare_received_original_relocation(&self.described.request()?,
                &self.described.envelope().source.public_key, maximum_entries)?;
            if prepared.description_bytes()? != self.described.encode()? {
                return Err(JournalError::Invariant("original relocation actual before planner differs"));
            }
            prepared.prepared.intent = intent; prepared.prepared.transition = transition;
            return owner.commit_received_original_checked(prepared.prepared);
        }
        if actual != *self.described.after_rows() || owner.next_local_turn != self.described.turn()
            || owner.completed_transition.is_some() {
            return Err(JournalError::Invariant("original relocation complete SQL third frontier or turn differs"));
        }
        owner.poisoned = true;
        let call = OriginalInspectionCall::begin(&mut owner.journal.as_mut().unwrap().connection, owner.bounds)?;
        let result = ordered::verify_transition_input(&call.connection, &owner.space, owner.bounds, &transition, &intent);
        call.finish(result)?;
        owner.completed_transition = Some(serde_json::to_vec(&transition)?);
        owner.next_local_turn += 1; owner.poisoned = false;
        Ok(local_commit::OriginalUnixCommittedLocal { owner, root: self.described.after_manifest().root()?,
            rows: self.described.after_rows().clone(), turn: self.described.turn() + 1, finished: false })
    }

    /// Requires real ordered-creator ACK; signed bytes cannot release a writer.
    pub fn into_completed(mut self) -> std::result::Result<OriginalUnixRestoredJournal<'namespace>, (JournalError, Self)> {
        let result = (|| -> Result<()> {
            let owner = self.owner.as_mut().unwrap(); owner.verify()?;
            if owner.completed_transition.is_some() || owner.next_local_turn != self.described.turn() + 1
                || local_commit::rows_digest(&owner.expected) != *self.described.after_rows() {
                return Err(JournalError::Invariant("original relocation actual ordered creator acknowledgement required"));
            }
            Ok(())
        })();
        if let Err(error) = result { return Err((error, self)); }
        Ok(self.owner.take().unwrap())
    }
    pub fn close_retaining(mut self) -> std::result::Result<sync_extend_platform_fs::ClosedUnixOriginalResources,
        OriginalUnixRestoredJournalFailure<'namespace>> { self.owner.take().unwrap().close_retaining() }
}
impl Drop for PendingOriginalUnixRelocationJournal<'_> {
    fn drop(&mut self) { if let Some(owner) = self.owner.take() { let _ = Box::leak(Box::new(owner)); } }
}

pub(in crate::unix_original_journal) fn verify_transition(connection: &rusqlite::Connection,
    record: &ordered::OriginalUnixTransitionRecord, intent: &[u8]) -> Result<()> {
    let ordered::OriginalUnixTransitionInput::OriginalReceivedRelocationV1 { request, expected, root, plan, ready, native } = &record.input else {
        return Err(JournalError::Invariant("original relocation ordered signature domain"));
    };
    let wrapped: RelocationIntent = serde_json::from_slice(intent)?;
    if wrapped.tag != "sync-extend.original-relocation-intent.v1" || wrapped.plan != *plan
        || wrapped.ready != *ready || wrapped.native != *native || wrapped.original.len() > 4096
        || serde_json::to_vec(&wrapped)? != intent {
        return Err(JournalError::Invariant("original relocation ordered exact canonical witness hashes"));
    }
    let mut legacy = record.clone();
    legacy.input = ordered::OriginalUnixTransitionInput::OriginalReceivedStep {
        request: request.clone(), index: 0, expected: expected.clone(), root: root.clone(),
    };
    legacy.intent = ContentId::hash(&wrapped.original);
    // Reuse the unchanged original signed-inbox/full-projection verifier. The
    // separately tagged input also narrows its operation to an existing file;
    // it cannot relabel Put/directory mutations as this relocation protocol.
    super::verify_transition(connection, &legacy, &wrapped.original, request, 0, expected, root)?;
    let encoded: String = connection.query_row("SELECT CASE WHEN length(CAST(envelope AS BLOB))<=16777216 THEN envelope ELSE NULL END FROM original_page_inbox WHERE request_id=?1",
        [request.as_str()], |row| row.get(0))?;
    let envelope: OriginalPageEnvelope = serde_json::from_str(&encoded)?;
    let baseline = JournalReadView { connection, dav_read_charge_cache: None }.snapshot(&record.space, expected)?;
    let id = match envelope.signed_page.page.operations.as_slice() {
        [signed] => match &signed.operation.payload.change {
            Change::Rename { entry_id, .. } | Change::Delete { entry_id } => entry_id,
            _ => return Err(JournalError::Invariant("original relocation ordered forbids Put")),
        },
        _ => return Err(JournalError::Invariant("original relocation ordered complete singleton required")),
    };
    if baseline.entries.get(id).is_none_or(|entry| entry.kind != EntryKind::File) {
        return Err(JournalError::Invariant("original relocation ordered existing file required"));
    }
    Ok(())
}
