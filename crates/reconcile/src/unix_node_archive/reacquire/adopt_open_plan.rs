//! A signed description of the exact owners before SQLite may change WAL bytes.
//! Decoding authenticates a description; only adoption admission reacquires FDs.
use super::*;
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};

pub(super) const NAME: &str = "unix-adopt-open.v2.witness";
const DOMAIN: &str = "sync-extend.ordinary-unix-adoption-open.v2";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    domain: String,
    request: ContentId,
    intent: ContentId,
    before: budget::Record,
    bounds: [u64; 13],
}

/// No Deserialize/Clone or public fields: a wire object is not this token.
pub(super) struct VerifiedOpenPlan {
    payload: Payload,
    bytes: Vec<u8>,
}

fn limits(inspection: NodeInspectionBounds, restore: UnixNodeRestoreBounds) -> [u64; 13] {
    [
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
    ]
}

fn key(archive: &VerifiedNodeStateArchive) -> Result<SigningKey> {
    let stored = archive.archive.section(&super::super::super::ArchiveRole::DeviceSecret)
        .ok_or(ReconcileError::Invariant("adoption open witness device source absent"))?;
    let key = SigningKey::from_bytes(&crate::identity::decode_stored_backup(stored)?);
    if sync_extend_core_model::DeviceId::from_public_key(key.verifying_key().as_bytes()) != *archive.device() {
        return Err(ReconcileError::Invariant("adoption open witness device identity differs"));
    }
    Ok(key)
}

fn canonical(record: &budget::Record) -> Result<Vec<u8>> {
    let mut record = record.clone();
    record.objects.sort_by(|a, b| (&a.role, &a.path).cmp(&(&b.role, &b.path)));
    budget::encode(&record)
}

impl VerifiedOpenPlan {
    /// Reserve the complete payload and its JSON byte-array envelope before
    /// intent/sidecar creators. Maximal keys cover later actual creator IDs.
    pub(super) fn admit(
        node: &ReacquiredOriginalUnixNode<'_, '_>, request: &ContentId,
        inspection: NodeInspectionBounds, additional: &[budget::Object],
    ) -> Result<()> {
        node.check_execution()?;
        let mut before = node.record.clone();
        for key in &mut before.database {
            *key = budget::Key::observed(UnixProtectedArtifactKey { device: u64::MAX, inode: u64::MAX, uid: u32::MAX });
        }
        before.objects.extend(additional.iter().filter(|object| object.path != NAME).cloned());
        let body = serde_json::to_vec(&Payload { domain: DOMAIN.into(), request: request.clone(),
            intent: ContentId::hash(&[]), before, bounds: limits(inspection, node.bounds) })?;
        if body.len() > completion_frames::MAX_RECORD_BYTES
            || body.len().checked_mul(4).and_then(|size| size.checked_add(512))
                .is_none_or(|size| size > completion_frames::MAX_FRAME_BYTES)
        {
            return Err(ReconcileError::ResourceLimit("adoption open complete future signed plan budget before creators"));
        }
        node.check_execution()
    }

    /// Call only with all actual namespace/writer/CAS owners and every database
    /// original already acquired. This still creates no SQLite or work writer.
    pub(super) fn prepare(
        node: &ReacquiredOriginalUnixNode<'_, '_>,
        request: &ContentId,
        intent: &[u8],
        inspection: NodeInspectionBounds,
    ) -> Result<Self> {
        node.check_execution()?;
        if node.journal.is_some() || node.record.generation != 0 || node.record.turns != 0
            || node.record.database.iter().any(|key| key.described().inode == 0)
        {
            return Err(ReconcileError::Invariant("adoption open exact pre-Journal original owners required"));
        }
        node.verify_admission_inventory(&[])?;
        let mut actual = Vec::new();
        for file in &node.pending { actual.push(budget::Key::observed(file.key()?)); }
        for file in &node.creations { actual.push(budget::Key::observed(file.key()?)); }
        if actual.len() != 4 || node.record.database[..4].iter().any(|key|
            actual.iter().filter(|actual| *actual == key).count() != 1)
        {
            return Err(ReconcileError::Invariant("adoption open four actual retained database FDs required"));
        }
        let payload = Payload {
            domain: DOMAIN.into(), request: request.clone(), intent: ContentId::hash(intent),
            before: node.record.clone(), bounds: limits(inspection, node.bounds),
        };
        let bytes = serde_json::to_vec(&payload)?;
        if bytes.len() > completion_frames::MAX_RECORD_BYTES {
            return Err(ReconcileError::ResourceLimit("adoption open complete signed plan bytes"));
        }
        let signature = key(node.archive)?.sign(&bytes).to_bytes().to_vec();
        let encoded = serde_json::to_vec(&(bytes, signature))?;
        if encoded.len() > completion_frames::MAX_FRAME_BYTES {
            return Err(ReconcileError::ResourceLimit("adoption open signed envelope bytes"));
        }
        node.check_execution()?;
        Ok(Self { payload, bytes: encoded })
    }

    pub(super) fn verify(
        archive: &VerifiedNodeStateArchive,
        encoded: Vec<u8>,
        request: &ContentId,
        inspection: NodeInspectionBounds,
        restore: UnixNodeRestoreBounds,
    ) -> Result<Self> {
        if encoded.is_empty() || encoded.len() > completion_frames::MAX_FRAME_BYTES {
            return Err(ReconcileError::ResourceLimit("adoption open witness input bytes"));
        }
        let (bytes, signature): (Vec<u8>, Vec<u8>) = serde_json::from_slice(&encoded)?;
        if bytes.is_empty() || bytes.len() > completion_frames::MAX_RECORD_BYTES {
            return Err(ReconcileError::ResourceLimit("adoption open witness payload bytes"));
        }
        let signature = Signature::from_slice(&signature)
            .map_err(|_| ReconcileError::Invariant("adoption open witness signature format"))?;
        key(archive)?.verifying_key().verify_strict(&bytes, &signature)
            .map_err(|_| ReconcileError::Invariant("adoption open witness signature differs"))?;
        let payload: Payload = serde_json::from_slice(&bytes)?;
        if payload.domain != DOMAIN || payload.request != *request
            || payload.bounds != limits(inspection, restore)
            || payload.before.archive != *archive.digest()
            || payload.before.space != *archive.space()
            || payload.before.generation != 0 || payload.before.turns != 0
            || payload.before.source.is_some() || payload.before.predecessor.is_some()
            || payload.before.adoption_image.as_ref() != Some(&ContentId::hash(archive.journal_bytes()?))
        {
            return Err(ReconcileError::Invariant("adoption open exact request/archive/bounds/domain differs"));
        }
        Ok(Self { payload, bytes: encoded })
    }

    pub(super) fn verify_originals(&self, record: &budget::Record, intent: &[u8]) -> Result<()> {
        if self.payload.intent != ContentId::hash(intent)
            || canonical(&self.payload.before)? != canonical(record)?
        {
            return Err(ReconcileError::Invariant("adoption open complete original inode inventory differs"));
        }
        Ok(())
    }

    pub(super) fn bytes(&self) -> &[u8] { &self.bytes }
}
