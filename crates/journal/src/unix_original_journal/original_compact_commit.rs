//! Real SQL step admission after actual original-member custody and v6 signed
//! witnesses. Readonly compact predictions cannot construct this capability.
use super::*;
use crate::unix_original_journal::original_compact_wire::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    tag: String, request: ContentId, index: u32,
    plan: ContentId, ready: ContentId, native: ContentId,
    predecessor: ContentId, caller: ContentId,
    before: ContentId, after: ContentId, keys: [(u64, u64, u32); 7], turn: u32, input: ContentId,
}

pub struct PreparedOriginalUnixCompactPrefixStep {
    binding: OriginalUnixSqliteSessionBinding, envelope: OriginalPageEnvelope,
    index: usize, before: Manifest, after: Manifest, before_rows: ContentId, after_rows: ContentId,
    turn: u32, intent: Vec<u8>, transition: ordered::OriginalUnixTransitionRecord,
}
impl PreparedOriginalUnixCompactPrefixStep {
    pub fn durable_intent_bytes(&self) -> &[u8] { &self.intent }
    pub fn manifest(&self) -> &Manifest { &self.after }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeFrontier { rows: ContentId, root: SnapshotId, graph: ContentId, listings: ContentId }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeRecipe {
    domain: String, request: ContentId, predecessor: ContentId, bounds: ContentId,
    first_turn: u32, initial: serde_json::Value, listings: Vec<serde_json::Value>,
    steps: Vec<serde_json::Value>, frontiers: Vec<NativeFrontier>,
}

fn native_frontier(d: &Description, encoded: &[u8], public: &[u8; 32],
    predecessor: &ContentId, caller: &ContentId, index: usize) -> Result<ContentId> {
    // The complete G/listing reconstruction and actual native holder audit is
    // the native consumer's mandatory responsibility. This independent signed
    // projection checks every complete Q/root under the exact same ready blob;
    // it does not issue a native writer or infer a creator from encoded keys.
    const DOMAIN: &str = "sync-extend.original-prefix-description.v6";
    const HEADER: usize = 14;
    if encoded.len() < HEADER + 64 || encoded.len() > 1024 * 1024 || &encoded[..8] != b"SEORIG06" {
        return Err(JournalError::Invariant("compact native readonly recipe header"));
    }
    let domain = u16::from_le_bytes([encoded[8], encoded[9]]) as usize;
    let length = u32::from_le_bytes(encoded[10..14].try_into().expect("fixed recipe header")) as usize;
    let unsigned = HEADER.checked_add(DOMAIN.len()).and_then(|n| n.checked_add(length))
        .filter(|_| length != 0 && length <= COMPACT_PAYLOAD_BYTES)
        .ok_or(JournalError::Invariant("compact native recipe body bound"))?;
    if unsigned.checked_add(64) != Some(encoded.len()) || domain != DOMAIN.len()
        || &encoded[HEADER..HEADER + domain] != DOMAIN.as_bytes() {
        return Err(JournalError::Invariant("compact native recipe exact domain/length"));
    }
    let key = ed25519_dalek::VerifyingKey::from_bytes(public)
        .map_err(|_| JournalError::Invariant("compact native recipe receiver key"))?;
    let signature = ed25519_dalek::Signature::from_slice(&encoded[unsigned..])
        .map_err(|_| JournalError::Invariant("compact native recipe signature format"))?;
    key.verify_strict(&encoded[..unsigned], &signature)
        .map_err(|_| JournalError::Invariant("compact native recipe original signature domain"))?;
    crate::backup_image::inspection_deadline::check()?;
    let recipe: NativeRecipe = serde_json::from_slice(&encoded[HEADER + domain..unsigned])?;
    if recipe.domain != DOMAIN || recipe.request != d.request()? || recipe.predecessor != *predecessor
        || recipe.bounds != *caller
        || recipe.steps.len() != d.operations() || recipe.frontiers.len() != d.operations() + 1
        || recipe.listings.len() > 4098 || index >= d.operations() {
        return Err(JournalError::Invariant("compact native recipe complete caller/N+1 binding"));
    }
    let before: NativeRecordBinding = serde_json::from_value(recipe.initial)?;
    require_record(d, &before)?;
    // Native turns persist across closed generations; the newly opened
    // Journal session has its own local first_turn. They are not aliases.
    if recipe.first_turn != before.turns {
        return Err(JournalError::Invariant("compact native original first turn differs"));
    }
    for (native, sql) in recipe.frontiers.iter().zip(&d.frontiers) {
        crate::backup_image::inspection_deadline::check()?;
        if native.rows != sql.rows || native.root != sql.root {
            return Err(JournalError::Invariant("compact native recipe all complete Q/root differs"));
        }
        // Both fields are strict64hex IDs even though listings/G reconstruction
        // remains exclusively with the actual original native holder.
        let _ = &native.listings;
    }
    Ok(recipe.frontiers[index + 1].graph.clone())
}

fn require_record(d: &Description, before: &NativeRecordBinding) -> Result<()> {
    let keys = std::iter::once(&before.namespace).chain(std::iter::once(&before.data))
        .chain(before.database.iter()).map(|k| (k.device, k.inode, k.uid)).collect::<Vec<_>>();
    if before.space != d.envelope.signed_page.page.space_id || keys.as_slice() != d.keys.as_slice()
        || before.rows != d.frontiers[0].rows || before.root != d.frontiers[0].root
        || before.turns.checked_add(d.operations() as u32).is_none_or(|n| n > 128) {
        return Err(JournalError::Invariant("compact native exact seven original keys/full initial Q/root"));
    }
    Ok(())
}

struct Evidence {
    plan: ContentId, ready: ContentId, native: ContentId,
    ready_member: OriginalUnixCompactMemberIdentity,
}
fn evidence(d: &Description, index: usize, predecessor: &ContentId, caller: &ContentId,
    plan: &[u8], ready: &[u8], native: &[u8]) -> Result<Evidence> {
    use OriginalUnixCompactFrameKind::{Plan, Ready, Native};
    if index >= d.operations() { return Err(JournalError::Invariant("compact actual witnessed index")); }
    let public = &d.envelope.receiver.public_key;
    let p = OriginalUnixCompactSignedFrame::decode(Plan, plan, public)?;
    let r = OriginalUnixCompactSignedFrame::decode(Ready, ready, public)?;
    let n = OriginalUnixCompactSignedFrame::decode(Native, native, public)?;
    let pm: OriginalUnixCompactPlanMetadata = p.metadata()?;
    let rm: OriginalUnixCompactReadyMetadata = r.metadata()?;
    let nm: OriginalUnixCompactNativeMetadata = n.metadata()?;
    let before: NativeRecordBinding = serde_json::from_value(pm.before)?;
    require_record(d, &before)?;
    let ph = ContentId::hash(plan); let rh = ContentId::hash(ready); let nh = ContentId::hash(native);
    if pm.domain != Plan.domain() || pm.request != d.request()? || pm.predecessor != *predecessor
        || pm.bounds != *caller || p.sql() != serde_json::to_vec(d)?
        || !pm.members.is_array() || pm.members.as_array().is_none_or(|v| v.len() != d.operations())
        || !pm.listings.is_array() || !pm.additional.is_array()
        || rm.domain != Ready.domain() || rm.plan != ph || rm.request != d.request()?
        || rm.predecessor != *predecessor || rm.bounds != *caller || rm.sql != ContentId::hash(p.sql())
        || nm.domain != Native.domain() || nm.request != d.request()? || nm.plan != ph || nm.ready != rh
        || nm.index != index as u32 || nm.before != d.frontiers[index].rows || nm.after != d.frontiers[index + 1].rows
        || nm.graph != native_frontier(d, r.native(), public, predecessor, caller, index)?
        || nm.ready_member.role != "original_compact_ready"
        || nm.ready_member.path != format!("unix-original-compact-{}-{}.ready.v6", before.generation, before.turns)
        || nm.ready_member.bytes != ready.len() as u64 || nm.ready_member.digest != rh {
        return Err(JournalError::Invariant("compact authenticated plan/ready/native full SQL/caller binding"));
    }
    Ok(Evidence { plan: ph, ready: rh, native: nh, ready_member: nm.ready_member })
}

fn actual_member(loan: &sync_extend_platform_fs::OriginalUnixSqliteSessionLoan<'_, '_>,
    root: &sync_extend_platform_fs::OriginalUnixNativeRoot<'_>, member: OriginalUnixRecoveryIntent<'_, '_>,
    expected: &[u8], ready: Option<&OriginalUnixCompactMemberIdentity>) -> Result<()> {
    if let Some(ready) = ready {
        let (key, parent, bytes) = match &member {
            OriginalUnixRecoveryIntent::Created(file) => (file.key()?, file.parent_key()?, file.bytes()?),
            OriginalUnixRecoveryIntent::Observed { member, relative } => {
                if *relative != ready.path { return Err(JournalError::Invariant("compact ready exact held relative slot")); }
                (member.key()?, member.parent_key()?, member.bytes()?)
            }
        };
        let equals = |left: sync_extend_platform_fs::UnixProtectedArtifactKey, right: &OriginalUnixCompactMemberKey|
            left.device == right.device && left.inode == right.inode && left.uid == right.uid;
        if !equals(key, &ready.original) || !equals(parent, &ready.parent) || bytes != ready.bytes {
            return Err(JournalError::Invariant("compact actual ready FD/parent/inode/bytes differ"));
        }
    }
    prefix::verify_member(loan, root, member, expected)
}

fn intent(d: &Description, index: usize, e: &Evidence, predecessor: &ContentId, caller: &ContentId,
    before: &Manifest, after: &Manifest) -> Result<Vec<u8>> {
    let (input, _) = crate::backup_image::native_history_persistence::bounded_digest(
        &(&d.envelope, before, after), local_commit::MAX_INPUT_BYTES)?;
    let encoded = serde_json::to_vec(&Intent { tag: "sync-extend.original-prefix-intent.v6".into(),
        request: d.request()?, index: index as u32, plan: e.plan.clone(), ready: e.ready.clone(), native: e.native.clone(),
        predecessor: predecessor.clone(), caller: caller.clone(), before: d.frontiers[index].rows.clone(),
        after: d.frontiers[index + 1].rows.clone(), keys: d.keys, turn: d.first_turn + index as u32, input })?;
    if encoded.len() > COMPACT_INTENT_BYTES { return Err(JournalError::Invariant("compact actual intent cap")); }
    Ok(encoded)
}

fn transition(d: &Description, index: usize, e: &Evidence) -> ordered::OriginalUnixTransitionInput {
    ordered::OriginalUnixTransitionInput::OriginalReceivedCompactPrefixV6 {
        request: d.request().expect("validated actual request"), index: index as u32,
        expected: d.frontiers[index].root.clone(), root: d.frontiers[index + 1].root.clone(),
        plan: e.plan.clone(), ready: e.ready.clone(), native: e.native.clone(),
    }
}

fn fixed_caps(d: &Description) -> Result<[usize; 4]> {
    // These are actual encodings of the exact Rust schemas, not a compression
    // estimate. Fixed roles/member names are ASCII; all typed IDs are64hex.
    // Complete caller/file/Journal/G/close reservation remains additional.
    let (native, progress) = OriginalUnixCompactSignedFrame::maximum_fixed_frame_bytes()?;
    let id = ContentId::hash(&[]);
    let keys = [(u64::MAX, u64::MAX, u32::MAX); 7];
    let bytes = serde_json::to_vec(&Intent { tag: "sync-extend.original-prefix-intent.v6".into(),
        request: id.clone(), index: u32::MAX, plan: id.clone(), ready: id.clone(), native: id.clone(),
        predecessor: id.clone(), caller: id.clone(), before: id.clone(), after: id.clone(), keys,
        turn: u32::MAX, input: id.clone() })?;
    let record = ordered::OriginalUnixTransitionRecord {
        tag: "sync-extend.original-unix-ordered-transition.v2".into(),
        space: d.envelope.signed_page.page.space_id.clone(), keys, turn: u32::MAX,
        before: id.clone(), after: id.clone(), intent: id.clone(),
        input: ordered::OriginalUnixTransitionInput::OriginalReceivedCompactPrefixV6 {
            request: id.clone(), index: u32::MAX, expected: d.frontiers[0].root.clone(),
            root: d.frontiers[0].root.clone(), plan: id.clone(), ready: id.clone(), native: id.clone(),
        },
    };
    let receipt = serde_json::to_vec(&record)?.len();
    if bytes.len() > COMPACT_INTENT_BYTES || receipt > ordered::MAX_RECEIPT_BYTES
        || native > COMPACT_NATIVE_BYTES || progress > COMPACT_PROGRESS_BYTES {
        return Err(JournalError::Invariant("compact exact maximum-width schema exceeds reserved fixed cap"));
    }
    Ok([native, bytes.len(), progress, receipt])
}

impl PreparedOriginalUnixCompactPrefix {
    /// Actual Rust encoded maxima, for admission before any native creator.
    /// [native signed frame, intent, progress signed frame, ordered receipt].
    /// This readonly arithmetic proof carries no creator or mutation right.
    pub fn fixed_maximum_encoding_bytes(&self) -> Result<[usize; 4]> { fixed_caps(&self.described) }
}

impl OriginalUnixCompactPrefixDescription {
    /// Exact width proof for this authenticated description's fixed schemas.
    /// No IO owner, native creator or mutation capability is returned.
    pub fn fixed_maximum_encoding_bytes(&self) -> Result<[usize; 4]> { fixed_caps(&self.described) }
}

impl<'namespace> OriginalUnixRestoredJournal<'namespace> {
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_received_original_compact_step(&mut self, prepared: &PreparedOriginalUnixCompactPrefix,
        index: usize, root: &sync_extend_platform_fs::OriginalUnixNativeRoot<'_>,
        predecessor: &ContentId, caller: &ContentId,
        plan_member: OriginalUnixRecoveryIntent<'_, '_>, plan: &[u8],
        ready_member: OriginalUnixRecoveryIntent<'_, '_>, ready: &[u8],
        native_member: OriginalUnixRecoveryIntent<'_, '_>, native: &[u8], maximum_entries: usize)
        -> Result<PreparedOriginalUnixCompactPrefixStep> {
        let _execution_scope = self.execution_scope(); self.check_execution()?;
        let prediction = self.plan_received_original_compact_next(prepared, index, maximum_entries)?;
        let d = &prepared.described;
        fixed_caps(d)?;
        let e = evidence(d, index, predecessor, caller, plan, ready, native)?;
        let loan = self.io.as_ref().expect("same compact SQL IO").session_loan()?;
        actual_member(&loan, root, plan_member, plan, None)?;
        actual_member(&loan, root, ready_member, ready, Some(&e.ready_member))?;
        actual_member(&loan, root, native_member, native, None)?;
        let binding = loan.binding()?;
        drop(loan);
        let intent = intent(d, index, &e, predecessor, caller, &prediction.before, &prediction.after)?;
        let transition = self.reserve_transition(transition(d, index, &e), &intent)?;
        Ok(PreparedOriginalUnixCompactPrefixStep { binding, envelope: d.envelope.clone(),
            index, before: prediction.before, after: prediction.after,
            before_rows: prediction.before_rows, after_rows: prediction.after_rows,
            turn: d.first_turn + index as u32, intent, transition })
    }

    pub fn commit_received_original_compact_step<'owner>(&'owner mut self,
        prepared: PreparedOriginalUnixCompactPrefixStep, intent_member: &SealedUnixNativeFile<'_>)
        -> Result<local_commit::OriginalUnixCommittedLocal<'owner, 'namespace>> {
        let _execution_scope = self.execution_scope(); self.check_execution()?; self.verify()?;
        let loan = self.io.as_ref().expect("same compact actual SQL IO").session_loan()?;
        loan.verify_binding(&prepared.binding)?; loan.verify_durable_intent(intent_member, &prepared.intent)?;
        if self.next_local_turn != prepared.turn || local_commit::rows_digest_until(&self.expected)? != prepared.before_rows {
            return Err(JournalError::Invariant("compact SQL commit full before/turn"));
        }
        self.poisoned = true;
        let call = local_commit::LocalCall::begin_with(self.journal.as_mut().expect("same compact SQL Journal"), self.bounds, authorize)?;
        let applied = apply_sql(call.journal, &prepared.envelope, prepared.index, &prepared.before, &prepared.after, self.bounds, false, None);
        let (root, _) = call.finish(applied)?;
        self.checkpoint_forwarded_wal()?;
        let actual = self.audit_rows()?;
        if root != prepared.after.root()? || local_commit::rows_digest_until(&actual)? != prepared.after_rows {
            return Err(JournalError::Invariant("compact SQL real commit complete after differs"));
        }
        self.complete_transition(prepared.transition, &actual)?;
        self.expected = actual; self.next_local_turn += 1; self.poisoned = false;
        Ok(local_commit::OriginalUnixCommittedLocal { owner: self, root, rows: prepared.after_rows,
            turn: prepared.turn + 1, finished: false })
    }
}

impl<'namespace> PendingOriginalUnixCompactPrefixJournal<'namespace> {
    /// Return the same actual owner only after the real ordered creator ACK
    /// has consumed the committed-local token. Prediction and SQL-after alone
    /// leave completed_transition present and cannot pass this boundary.
    pub fn into_completed(mut self) -> std::result::Result<
        (OriginalUnixRestoredJournal<'namespace>, PreparedOriginalUnixCompactPrefix), (JournalError, Self)> {
        let checked = (|| -> Result<PreparedOriginalUnixCompactPrefix> {
            let owner = self.owner.as_mut().expect("same pending compact owner");
            let _execution_scope = owner.execution_scope();
            owner.check_execution()?;
            owner.verify()?;
            let d = &self.prepared.described;
            if owner.completed_transition.is_some()
                || owner.next_local_turn != d.first_turn + self.index as u32 + 1
                || local_commit::rows_digest_until(&owner.expected)? != d.frontiers[self.index + 1].rows {
                return Err(JournalError::Invariant("compact original actual ordered acknowledgement required"));
            }
            let decoded = OriginalUnixCompactPrefixDescription::decode(&self.prepared.bytes)?;
            let loan = owner.io.as_ref().expect("same completed compact IO").session_loan()?;
            loan.verify_binding(&self.prepared.binding)?;
            let binding = loan.binding()?;
            owner.check_execution()?;
            Ok(PreparedOriginalUnixCompactPrefix { binding, described: decoded.described,
                bytes: self.prepared.bytes.clone() })
        })();
        match checked {
            Ok(prepared) => Ok((self.owner.take().expect("same completed compact owner"), prepared)),
            Err(error) => Err((error, self)),
        }
    }

    pub fn intent_bytes(&self, predecessor: &ContentId, caller: &ContentId,
        plan: &[u8], ready: &[u8], native: &[u8]) -> Result<Vec<u8>> {
        let owner = self.owner.as_ref().expect("same pending compact owner");
        let _execution_scope = owner.execution_scope(); owner.check_execution()?;
        let d = &self.prepared.described; let i = self.index;
        let e = evidence(d, i, predecessor, caller, plan, ready, native)?;
        intent(d, i, &e, predecessor, caller, &d.manifest(i)?, &d.manifest(i + 1)?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_witnessed_step<'owner>(&'owner mut self, root: &sync_extend_platform_fs::OriginalUnixNativeRoot<'_>,
        predecessor: &ContentId, caller: &ContentId,
        plan_member: OriginalUnixRecoveryIntent<'_, '_>, plan: &[u8],
        ready_member: OriginalUnixRecoveryIntent<'_, '_>, ready: &[u8],
        native_member: OriginalUnixRecoveryIntent<'_, '_>, native: &[u8],
        intent_member: OriginalUnixRecoveryIntent<'_, '_>, maximum_entries: usize)
        -> Result<local_commit::OriginalUnixCommittedLocal<'owner, 'namespace>> {
        let prediction = self.plan_next(maximum_entries)?;
        let d = &self.prepared.described; let i = self.index;
        fixed_caps(d)?;
        let owner = self.owner.as_mut().expect("same pending compact SQL owner");
        let _execution_scope = owner.execution_scope(); owner.check_execution()?; owner.verify()?;
        let e = evidence(d, i, predecessor, caller, plan, ready, native)?;
        let bytes = intent(d, i, &e, predecessor, caller, &prediction.before, &prediction.after)?;
        let loan = owner.io.as_ref().expect("same pending compact SQL IO").session_loan()?;
        loan.verify_binding(&self.prepared.binding)?;
        actual_member(&loan, root, plan_member, plan, None)?;
        actual_member(&loan, root, ready_member, ready, Some(&e.ready_member))?;
        actual_member(&loan, root, native_member, native, None)?;
        actual_member(&loan, root, intent_member, &bytes, None)?;
        let mut transition = owner.reserve_transition(transition(d, i, &e), &bytes)?;
        transition.before = prediction.before_rows.clone(); transition.after = prediction.after_rows.clone();
        let actual = local_commit::rows_digest_until(&owner.expected)?;
        if !prediction.already_after && actual == prediction.before_rows {
            let pins = prediction.after.entries.values().filter_map(|e| e.content.as_ref())
                .flat_map(|c| c.chunks.iter().map(|c| &c.content_id)).collect::<BTreeSet<_>>().len() as u64;
            let op_bytes = bounded_length(&d.envelope.signed_page.page.operations[i].operation, MAX_BYTES as u64)?;
            let manifest_bytes = bounded_length(&prediction.after, local_commit::MAX_INPUT_BYTES)?;
            owner.admit_local_storage_changes(BTreeMap::from([
                ("operations", (1, op_bytes + 512)), ("snapshots", (1, manifest_bytes + 256)),
                ("snapshot_objects", (pins, 192)), ("current_manifests", (1, 160)),
                ("gc_invalidations", (0, 128)), ("rename_observations", (0, 0)),
            ]), false, maximum_entries, true)?;
            owner.poisoned = true;
            let call = local_commit::LocalCall::begin_with(owner.journal.as_mut().unwrap(), owner.bounds, authorize)?;
            let applied = apply_sql(call.journal, &d.envelope, i, &prediction.before, &prediction.after, owner.bounds, false, None);
            let (root, _) = call.finish(applied)?; owner.checkpoint_forwarded_wal()?;
            let rows = owner.audit_rows()?;
            if root != prediction.after.root()? || local_commit::rows_digest_until(&rows)? != prediction.after_rows {
                return Err(JournalError::Invariant("compact pending real SQL full after differs"));
            }
            owner.complete_transition(transition, &rows)?; owner.expected = rows;
        } else if prediction.already_after && actual == prediction.after_rows {
            // The original complete Q-after and retained envelope/prefix were
            // already audited by plan_next. Do not replay native or real SQL.
            let encoded = serde_json::to_vec(&transition)?;
            if encoded.len() > ordered::MAX_RECEIPT_BYTES { return Err(JournalError::Invariant("compact pending exact ordered cap")); }
            owner.completed_transition = Some(encoded);
        } else { return Err(JournalError::Invariant("compact pending actual full SQL third frontier")); }
        owner.next_local_turn += 1; owner.poisoned = false;
        Ok(local_commit::OriginalUnixCommittedLocal { owner, root: prediction.after.root()?, rows: prediction.after_rows,
            turn: d.first_turn + i as u32 + 1, finished: false })
    }
}

pub(in crate::unix_original_journal) fn verify_transition(connection: &rusqlite::Connection,
    record: &ordered::OriginalUnixTransitionRecord, bytes: &[u8]) -> Result<()> {
    let ordered::OriginalUnixTransitionInput::OriginalReceivedCompactPrefixV6 { request, index,
        expected, root, plan, ready, native } = &record.input else {
        return Err(JournalError::Invariant("compact original exact ordered input tag"));
    };
    if bytes.len() > COMPACT_INTENT_BYTES { return Err(JournalError::Invariant("compact original ordered intent cap")); }
    let intent: Intent = serde_json::from_slice(bytes)?;
    if intent.tag != "sync-extend.original-prefix-intent.v6" || intent.request != *request || intent.index != *index
        || intent.plan != *plan || intent.ready != *ready || intent.native != *native || intent.before != record.before
        || intent.after != record.after || intent.keys != record.keys || intent.turn != record.turn
        || serde_json::to_vec(&intent)? != bytes {
        return Err(JournalError::Invariant("compact original exact canonical complete ordered intent"));
    }
    let encoded: String = connection.query_row("SELECT CASE WHEN length(CAST(envelope AS BLOB))<=16777216 THEN envelope ELSE NULL END FROM original_page_inbox WHERE request_id=?1",
        [request.as_str()], |row| row.get(0))?;
    let envelope: OriginalPageEnvelope = serde_json::from_str(&encoded)?;
    let page = &envelope.signed_page.page;
    envelope.signed_page.verify(&envelope.source, &envelope.receiver, &page.channel_binding, page.after_sequence)
        .map_err(|_| JournalError::Invariant("compact ordered original signed full page"))?;
    let view = JournalReadView { connection, dav_read_charge_cache: None };
    let before = view.snapshot(&record.space, expected)?; let after = view.snapshot(&record.space, root)?;
    if page.request_id().ok().as_ref() != Some(request) || !(2..=MAX_OPS).contains(&page.operations.len())
        || *index as usize >= page.operations.len() || projected(&envelope, &before, *index as usize)? != after {
        return Err(JournalError::Invariant("compact ordered authentic complete prefix projection"));
    }
    let proofs = crate::original_provenance::audit_rows(connection, None)?;
    for signed in &page.operations[..=*index as usize] {
        crate::backup_image::inspection_deadline::check()?;
        let operation = &signed.operation;
        let (payload, state): (String, String) = connection.query_row(
            "SELECT CASE WHEN length(CAST(payload AS BLOB))<=16777216 THEN payload ELSE NULL END,state FROM operations WHERE op_id=?1 AND space_id=?2 AND origin_device_id=?3 AND origin_seq=?4",
            params![operation.op_id.as_str(), record.space.as_str(), page.origin_device.as_str(), crate::sql_integer(operation.payload.origin_seq)?],
            |row| Ok((row.get(0)?, row.get(1)?)))?;
        if payload != serde_json::to_string(operation)? || state != "materialized"
            || !proofs.contains(&crate::RemotePublicationProof { public_key: envelope.source.public_key,
                operation: operation.clone(), signature: signed.signature.clone() }) {
            return Err(JournalError::Invariant("compact ordered exact signed materialized prefix"));
        }
    }
    let (input, _) = crate::backup_image::native_history_persistence::bounded_digest(
        &(&envelope, &before, &after), local_commit::MAX_INPUT_BYTES)?;
    if input != intent.input { return Err(JournalError::Invariant("compact ordered exact deterministic full input")); }
    Ok(())
}
