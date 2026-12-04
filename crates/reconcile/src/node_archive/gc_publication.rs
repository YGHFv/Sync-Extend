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
const ANCHOR_DOMAIN: &str = "recovered-gc-chain-close-anchor-v1";
const MAX: u64 = 1024 * 1024;
const CHAIN_HEADER: &[u8] = b"SYNC-HISTORY-CHAIN8\n";
const INNER_HEADER: &[u8] = b"SYNC-RECOVERED-MUTATION-HISTORY-CLOSE8\n";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CloseAnchor {
    archive: ContentId,
    parent: SpaceId,
    session: SpaceId,
    step: RecoveredGcCustody,
    directory: String,
    outer_key: String,
    outer_intended: ContentId,
    outer_bytes: u64,
    inner_key: String,
    inner_intended: ContentId,
    inner_bytes: u64,
    wal_key: String,
}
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
    pub(super) inner: Option<(HistoryRestartObject, Vec<u8>)>,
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

pub(super) fn record_anchor(
    session: &FreshRecoveredNodeWalV2Session,
    held: &ReacquiredDirectory,
    outer: &OwnedFileCreation,
    inner: &OwnedFileCreation,
    step: &RecoveredGcCustody,
) -> Result<()> {
    let outer_bytes =
        read_history_owned_bytes(outer, MAX.min(session.bounds.capacity.max_logical_bytes))?;
    let inner_bytes = read_history_owned_bytes(inner, 256 * 1024 + 64)?;
    let anchor = CloseAnchor {
        archive: session.archive.clone(),
        parent: session.previous.clone(),
        session: session.fresh.clone(),
        step: step.clone(),
        directory: held.key.to_string(),
        outer_key: outer.original_creation()?.key()?.to_string(),
        outer_intended: ContentId::hash(&outer_bytes),
        outer_bytes: outer_bytes.len() as u64,
        inner_key: inner.original_creation()?.key()?.to_string(),
        inner_intended: ContentId::hash(&inner_bytes),
        inner_bytes: inner_bytes.len() as u64,
        wal_key: session.frames.original_creation()?.key()?.to_string(),
    };
    let payload = serde_json::to_vec(&(ANCHOR_DOMAIN, &anchor))?;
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
    let name = format!(
        "gc-close-anchor-{}-{}.json",
        session.previous, session.fresh
    );
    let mut writer = held.file.create_new_file(&name)?;
    writer.writer().write_all(&signed)?;
    writer.writer().sync_all()?;
    sync_extend_cas::sync_directory(&held.path)?;
    Ok(())
}

impl CloseAnchor {
    fn resolve(
        self,
        dir: &sync_extend_platform_fs::LockedDirectory,
        limit: u64,
    ) -> Result<Publication> {
        let invalid = || {
            ReconcileError::Invariant("GC native close anchor identity or original prefix differs")
        };
        let read = |name: String,
                    expected: &str,
                    maximum: u64|
         -> Result<(HistoryRestartObject, Vec<u8>)> {
            let file = dir.reacquire_existing_node_read_file(&name)?;
            if file.key()?.to_string() != expected
                || file.parent_key()?.to_string() != self.directory
            {
                return Err(invalid());
            }
            let bytes = file.exact_bytes(maximum)?;
            Ok((
                HistoryRestartObject {
                    name,
                    key: expected.into(),
                    parent: self.directory.clone(),
                    digest: ContentId::hash(&bytes),
                    bytes: bytes.len() as u64,
                },
                bytes,
            ))
        };
        let (_, outer) = read(
            format!("node-history-chain8-{}.frames", self.session),
            &self.outer_key,
            limit,
        )?;
        let prefix = outer
            .get(..usize::try_from(self.outer_bytes).map_err(|_| invalid())?)
            .ok_or_else(invalid)?;
        if ContentId::hash(prefix) != self.outer_intended {
            return Err(invalid());
        }
        let intended = prefix.get(CHAIN_HEADER.len() + 4..).ok_or_else(invalid)?;
        if super::super::completion_frames::intended(CHAIN_HEADER, intended)? != prefix {
            return Err(invalid());
        }
        let mut record: HistoryChain8Record = serde_json::from_slice(intended)?;
        let (actual_close, close_bytes) = read(
            format!(
                "node-recovered-mutation-history-close-{}.frames",
                self.session
            ),
            &self.inner_key,
            512 * 1024,
        )?;
        let inner_prefix = close_bytes
            .get(..usize::try_from(self.inner_bytes).map_err(|_| invalid())?)
            .ok_or_else(invalid)?;
        if ContentId::hash(inner_prefix) != self.inner_intended {
            return Err(invalid());
        }
        let (wal, bytes) = read(
            format!("node-recovered-wal-{}.frames", self.session),
            &self.wal_key,
            256 * 1024,
        )?;
        history_restart_wal_records(&bytes)?;
        let inner_intended = inner_prefix
            .get(INNER_HEADER.len() + 4..)
            .ok_or_else(invalid)?;
        if super::super::completion_frames::intended(INNER_HEADER, inner_intended)? != inner_prefix
        {
            return Err(invalid());
        }
        let mut inner_record: RecoveredMutationHistoryCloseRecord =
            serde_json::from_slice(inner_intended)?;
        inner_record.index = 1;
        inner_record.phase = "closed".into();
        inner_record.wal2_frames = Some(wal.digest.clone());
        let mut inner_complete = inner_prefix.to_vec();
        inner_complete.extend(super::super::completion_frames::terminal(
            inner_intended,
            &serde_json::to_vec(&inner_record)?,
        )?);
        if inner_complete.len() > 512 * 1024 || !inner_complete.starts_with(&close_bytes) {
            return Err(invalid());
        }
        let mut close = actual_close.clone();
        close.bytes = inner_complete.len() as u64;
        close.digest = ContentId::hash(&inner_complete);
        let inner =
            (close_bytes.len() != inner_complete.len()).then_some((actual_close, inner_complete));
        record.index = 1;
        record.phase = "closed".into();
        record.wal2 = Some(wal);
        record.history_close = Some(close);
        let mut complete = prefix.to_vec();
        complete.extend(super::super::completion_frames::terminal(
            intended,
            &history_close_budget::encode(&record)?,
        )?);
        if complete.len() as u64 > limit || !complete.starts_with(&outer) {
            return Err(invalid());
        }
        let descriptor = Descriptor {
            archive: self.archive,
            parent: self.parent,
            session: self.session,
            step: self.step,
            key: self.outer_key,
            directory: self.directory,
            intended: self.outer_intended,
            intended_bytes: self.outer_bytes,
            final_digest: ContentId::hash(&complete),
            final_bytes: complete.len() as u64,
        };
        Ok(Publication {
            descriptor,
            complete,
            inner,
        })
    }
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
        let anchor_stem = format!("gc-close-anchor-{previous_id}-");
        let mut found = None;
        for (index, item) in std::fs::read_dir(parent)?.enumerate() {
            if index as u64 >= ledger_bounds.max_records {
                return Err(ReconcileError::ResourceLimit("GC publication record count"));
            }
            let name = item?.file_name();
            let Some(name) = name.to_str().and_then(|n| n.strip_suffix(".json")) else {
                continue;
            };
            let (id, anchor) = if let Some(id) = name.strip_prefix(&anchor_stem) {
                (id, true)
            } else if let Some(id) = name.strip_prefix(&stem) {
                (id, false)
            } else {
                continue;
            };
            let id: SpaceId = id.parse()?;
            if found.replace((id, anchor)).is_some() {
                return Err(ReconcileError::Invariant("GC ambiguous outer publication"));
            }
        }
        let Some((fresh, anchor)) = found else {
            let stem=format!("gc-sql-intent-{previous_id}-");
            let mut pending=false;
            for (index,entry) in std::fs::read_dir(parent)?.enumerate(){
                if index as u64>=ledger_bounds.max_records{return Err(ReconcileError::ResourceLimit("GC SQL publication record count"));}
                let name=entry?.file_name();
                let Some(id)=name.to_str().and_then(|n|n.strip_prefix(&stem)).and_then(|n|n.strip_suffix(".json")) else{continue;};
                let session:SpaceId=id.parse()?;
                if !parent.join(format!("node-history-chain8-{session}.frames")).try_exists()? {
                    if pending {return Err(ReconcileError::Invariant("ambiguous interrupted GC SQL sessions"));}pending=true;
                }
            }
            if !pending{return Ok(None);}
            let operation=RecoveredHistoryOperation::GcCustody{phase,execution,content,max_object_bytes:max_bytes};
            let result=self.open_or_inspect_history_chain8(worktree,data,original_frames,ledger,previous,bounds,ledger_bounds,true,Some(operation),None,None,Some(generation))?;
            let RecoveredHistoryOpen::RecoveredGc(path,step)=result else{return Err(ReconcileError::Invariant("GC interrupted SQL publication absent"));};
            return Ok(Some((path,step)));
        };
        let tag = format!("{stem}{fresh}");
        let limit = MAX
            .min(bounds.capacity.max_logical_bytes)
            .min(ledger_bounds.max_content_bytes);
        let publication = if anchor {
            let file =
                dir.reacquire_existing_node_read_file(&format!("{anchor_stem}{fresh}.json"))?;
            let anchor: CloseAnchor = super::gc_epoch_retry::verified_receipt(
                self,
                ANCHOR_DOMAIN,
                &file.exact_bytes(64 * 1024)?,
            )?;
            if anchor.parent.as_str() != previous_id
                || anchor.session != fresh
                || anchor.archive != *self.digest()
                || anchor.directory != dir.key()?.to_string()
            {
                return Err(ReconcileError::Invariant(
                    "GC signed original close anchor differs",
                ));
            }
            anchor.resolve(dir, limit)?
        } else {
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
            Publication {
                descriptor: d,
                complete,
                inner: None,
            }
        };
        let d = &publication.descriptor;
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
            None,
        )?;
        Ok(Some((path, publication.descriptor.step)))
    }
}
