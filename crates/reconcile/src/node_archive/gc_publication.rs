use super::*;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    path::{Path, PathBuf},
};
use sync_extend_core_model::EntryId;
use sync_extend_journal::{NodeInspectionBounds, RecoveredGcCustody, RecoveredGcCustodyPhase};

const DOMAIN: &str = "recovered-gc-chain-publication-v1";
const MAX: u64 = 1024 * 1024;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    archive: ContentId,
    parent: SpaceId,
    session: SpaceId,
    step: RecoveredGcCustody,
    key: String,
    directory: String,
    intended: ContentId,
    intended_bytes: u64,
    final_digest: ContentId,
    final_bytes: u64,
}
pub(super) struct Publication {
    descriptor: Descriptor,
    pub(super) complete: Vec<u8>,
}
impl Publication {
    pub(super) fn virtual_bytes(
        &self,
        object: &HistoryRestartObject,
        actual: &[u8],
    ) -> Result<Vec<u8>> {
        let d = &self.descriptor;
        if object.key != d.key
            || object.parent != d.directory
            || object.name != format!("node-history-chain8-{}.frames", d.session)
            || (actual.len() as u64) < d.intended_bytes
            || !self.complete.starts_with(actual)
            || actual.len() >= self.complete.len()
        {
            return Err(ReconcileError::Invariant(
                "GC closed chain original publication prefix differs",
            ));
        }
        Ok(self.complete.clone())
    }
}

pub(super) fn record(
    session: &FreshRecoveredNodeWalV2Session,
    held: &ReacquiredDirectory,
    evidence: &OwnedFileCreation,
    step: &RecoveredGcCustody,
    intended: &[u8],
    suffix: &[u8],
) -> Result<()> {
    let mut complete =
        super::super::completion_frames::intended(b"SYNC-HISTORY-CHAIN8\n", intended)?;
    let prefix = complete.len() as u64;
    let digest = ContentId::hash(&complete);
    complete.extend_from_slice(suffix);
    if complete.len() as u64 > MAX.min(session.bounds.capacity.max_logical_bytes) {
        return Err(ReconcileError::ResourceLimit("GC closed publication bytes"));
    }
    let desc = Descriptor {
        archive: session.archive.clone(),
        parent: session.previous.clone(),
        session: session.fresh.clone(),
        step: step.clone(),
        key: evidence.original_creation()?.key()?.to_string(),
        directory: held.key.to_string(),
        intended: digest,
        intended_bytes: prefix,
        final_digest: ContentId::hash(&complete),
        final_bytes: complete.len() as u64,
    };
    let payload = serde_json::to_vec(&(DOMAIN, &desc))?;
    let device = session
        .read
        .read
        .files
        .iter()
        .find(|f| f.path == session.read.read.data.join("device.secret"))
        .ok_or(ReconcileError::Invariant(
            "GC signed close original device missing",
        ))?;
    let key = SigningKey::from_bytes(&crate::identity::decode_stored_backup(
        &device.file.exact_bytes(device.bytes)?,
    )?);
    let signature = key.sign(&payload);
    let signed = serde_json::to_vec(&(payload, signature.to_bytes().to_vec()))?;
    if signed.len() > 64 * 1024 {
        return Err(ReconcileError::ResourceLimit("GC close signature bound"));
    }
    let stem = format!("gc-publish-{}-{}", session.previous, session.fresh);
    for (suffix, bytes) in [("frames", complete.as_slice()), ("json", signed.as_slice())] {
        let mut writer = held.file.create_new_file(&format!("{stem}.{suffix}"))?;
        writer.writer().write_all(bytes)?;
        writer.writer().sync_all()?;
    }
    sync_extend_cas::sync_directory(&held.path)?;
    Ok(())
}

impl super::super::VerifiedNodeStateArchive {
    #[allow(clippy::too_many_arguments)]
    pub fn finish_interrupted_gc_publication(
        &self,
        worktree: &Path,
        data: &Path,
        original_frames: &Path,
        ledger: &Path,
        previous: &Path,
        generation: u32,
        bounds: NodeInspectionBounds,
        ledger_bounds: super::super::LedgerBounds,
        phase: RecoveredGcCustodyPhase,
        execution: &EntryId,
        content: &ContentId,
        max_bytes: u32,
    ) -> Result<Option<(PathBuf, RecoveredGcCustody)>> {
        let parent = original_frames
            .parent()
            .ok_or(ReconcileError::Invariant("GC publication external parent"))?;
        if previous.parent() != Some(parent)
            || ledger.parent() != Some(parent)
            || !(1..=4 * 1024 * 1024).contains(&max_bytes)
        {
            return Err(ReconcileError::Invariant(
                "GC publication request bounds or target differs",
            ));
        }
        let Some(previous_id) = previous
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_prefix("node-history-chain8-"))
            .and_then(|n| n.strip_suffix(".frames"))
        else {
            return Ok(None);
        };
        let dirs = super::super::external::hold_ancestors(parent)?;
        let dir = &dirs
            .last()
            .ok_or(ReconcileError::Invariant("GC publication retained parent"))?
            .1;
        let stem = format!("gc-publish-{previous_id}-");
        let mut found = None;
        for (index, item) in std::fs::read_dir(parent)?.enumerate() {
            if index as u64 >= ledger_bounds.max_records {
                return Err(ReconcileError::ResourceLimit("GC publication record count"));
            }
            let name = item?.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|n| n.strip_prefix(&stem))
                .and_then(|n| n.strip_suffix(".json"))
            else {
                continue;
            };
            let id: SpaceId = id.parse()?;
            if found.replace(id).is_some() {
                return Err(ReconcileError::Invariant("GC ambiguous outer publication"));
            }
        }
        let Some(fresh) = found else { return Ok(None) };
        let tag = format!("{stem}{fresh}");
        let proof_file = dir.reacquire_existing_node_read_file(&format!("{tag}.json"))?;
        let d: Descriptor = super::gc_epoch_retry::verified_receipt(
            self,
            DOMAIN,
            &proof_file.exact_bytes(64 * 1024)?,
        )?;
        if d.parent.as_str() != previous_id
            || d.session != fresh
            || d.archive != *self.digest()
            || d.directory != dir.key()?.to_string()
            || d.final_bytes
                > MAX
                    .min(bounds.capacity.max_logical_bytes)
                    .min(ledger_bounds.max_content_bytes)
            || d.intended_bytes >= d.final_bytes
        {
            return Err(ReconcileError::Invariant(
                "GC signed original publication differs",
            ));
        }
        let name = format!("node-history-chain8-{fresh}.frames");
        let path = parent.join(&name);
        let original = dir.reacquire_existing_node_read_file(&name)?;
        let bytes = original.exact_bytes(MAX)?;
        if original.key()?.to_string() != d.key {
            return Err(ReconcileError::Invariant(
                "GC original chain identity differs",
            ));
        }
        if bytes.len() as u64 == d.final_bytes && ContentId::hash(&bytes) == d.final_digest {
            return Ok(None);
        }
        if d.step.phase != phase
            || d.step.execution.execution_id != *execution
            || d.step.execution.authorization.mark.content_id != *content
            || d.step.execution.authorization.mark.observation.length > max_bytes
        {
            return Err(ReconcileError::Invariant(
                "GC interrupted publication exact request differs",
            ));
        }
        let image = dir.reacquire_existing_node_read_file(&format!("{tag}.frames"))?;
        let complete = image.exact_bytes(d.final_bytes)?;
        if complete.len() as u64 != d.final_bytes
            || ContentId::hash(&complete) != d.final_digest
            || ContentId::hash(&complete[..d.intended_bytes as usize]) != d.intended
        {
            return Err(ReconcileError::Invariant(
                "GC signed closed publication bytes differ",
            ));
        }
        let publication = Publication {
            descriptor: d,
            complete,
        };
        drop(original);
        let retry = live_retention::CustodyRetry {
            predecessor: previous,
            generation,
            phase,
            execution,
            content,
            max_object_bytes: max_bytes,
            publication: Some(&publication),
        };
        self.open_or_inspect_history_chain8(
            worktree,
            data,
            original_frames,
            ledger,
            &path,
            bounds,
            ledger_bounds,
            false,
            None,
            None,
            Some(&retry),
        )?;
        Ok(Some((path, publication.descriptor.step)))
    }
}
