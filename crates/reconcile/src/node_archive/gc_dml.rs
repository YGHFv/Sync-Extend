use super::*;
use ed25519_dalek::{Signer, SigningKey};
use std::io::Write;
use std::{collections::BTreeSet, path::Path};
use sync_extend_journal::{RecoveredGcCustody, RecoveredGcCustodyPhase};
use sync_extend_platform_fs::LockedDirectory;

const DOMAIN: &str = "recovered-gc-custody-sql-intent-v1";

pub(super) fn supported(phase: RecoveredGcCustodyPhase) -> bool {
    matches!(
        phase,
        RecoveredGcCustodyPhase::Quarantine
            | RecoveredGcCustodyPhase::Restore
            | RecoveredGcCustodyPhase::Dispose
    )
}
fn invalid() -> ReconcileError {
    ReconcileError::Invariant("GC original custody SQL transaction differs")
}

fn signed_wal_prefix<'a>(bytes: &'a [u8], digest: &ContentId) -> Result<&'a [u8]> {
    let header = b"SYNC-RECOVERED-WAL2\n";
    let size = |offset: usize| -> Result<usize> {
        Ok(u32::from_le_bytes(
            bytes
                .get(offset..offset + 4)
                .ok_or_else(invalid)?
                .try_into()
                .map_err(|_| invalid())?,
        ) as usize)
    };
    let mut offset = header.len() + 4 + size(header.len())?;
    for _ in 0..2 {
        offset = offset
            .checked_add(136 + size(offset + 4)?)
            .ok_or_else(invalid)?;
    }
    let prefix = bytes.get(..offset).ok_or_else(invalid)?;
    if !bytes.starts_with(header) || ContentId::hash(prefix) != *digest {
        return Err(invalid());
    }
    Ok(prefix)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    archive: ContentId,
    previous: SpaceId,
    session: SpaceId,
    generation: u32,
    external: String,
    parent: HistoryRestartObject,
    native: [String; 4],
    owner: String,
    wal: (String, ContentId),
    receipt: (String, ContentId),
    baseline: HistoryRestartObject,
    step: RecoveredGcCustody,
    max_bytes: u32,
}

pub(super) struct Committed {
    cap: u64,
    proof: Intent,
    pub(super) parent_image: Vec<u8>,
    pub(super) observed: [ContentId; 4],
    end: Vec<u8>,
}

#[path = "gc_dml_close.rs"]
mod close;

#[allow(clippy::too_many_arguments)]
pub(super) fn inspect(
    archive: &super::super::VerifiedNodeStateArchive,
    dir: &LockedDirectory,
    parent: &HistoryChain8Record,
    head: &HistoryRestartObject,
    unknown: &BTreeSet<String>,
    request: Option<&RecoveredHistoryOperation<'_>>,
    generation: usize,
    data: &Path,
    scope: &OriginalWriteScope,
    limits: super::super::LedgerBounds,
    bounds: sync_extend_journal::NodeInspectionBounds,
) -> Result<Option<Committed>> {
    let Some(RecoveredHistoryOperation::GcCustody {
        execution,
        content,
        max_object_bytes,
        phase,
    }) = request
    else {
        return Ok(None);
    };
    if !supported(*phase) {
        return Ok(None);
    }
    let Some(id) = unknown.iter().find_map(|n| {
        n.strip_prefix("node-recovered-retention-")
            .and_then(|n| n.strip_suffix("-0.frames"))
    }) else {
        return Ok(None);
    };
    let fresh: SpaceId = id.parse()?;
    let file = dir.reacquire_existing_node_read_file(&format!(
        "gc-sql-intent-{}-{fresh}.json",
        parent.session
    ))?;
    let limit = 65536
        .min(limits.max_content_bytes)
        .min(limits.max_record_bytes);
    let proof: Intent =
        super::gc_epoch_retry::verified_receipt(archive, DOMAIN, &file.exact_bytes(limit)?)?;
    if proof.archive != parent.archive
        || proof.previous != parent.session
        || proof.session != fresh
        || proof.generation as usize != generation
        || proof.external != dir.key()?.to_string()
        || serde_json::to_vec(&proof.parent)? != serde_json::to_vec(head)?
        || proof.native != parent.native_keys
        || proof.step.phase != *phase
        || proof.step.execution.execution_id != **execution
        || proof.step.execution.authorization.mark.content_id != **content
        || proof.max_bytes != *max_object_bytes
        || proof.step.execution.authorization.mark.observation.length > proof.max_bytes
    {
        return Err(invalid());
    }
    let baseline_name = format!("node-history-baseline-{fresh}.image");
    let owner = format!("node-recovered-wal-{fresh}.owner");
    let wal = format!("node-recovered-wal-{fresh}.frames");
    let epoch = format!("node-recovered-shm-epoch-{fresh}.frames");
    let receipt = format!("node-recovered-retention-{fresh}-0.frames");
    let names = BTreeSet::from([
        baseline_name.clone(),
        owner.clone(),
        wal.clone(),
        epoch,
        receipt.clone(),
    ]);
    let inner = format!("node-recovered-mutation-history-close-{fresh}.frames");
    if !(names.is_subset(unknown) && unknown.difference(&names).all(|name| name == &inner))
        || proof.baseline.name != baseline_name
        || proof.baseline.parent != proof.external
    {
        return Err(invalid());
    }
    let exact = |name: &str, key: &str, max: u64| -> Result<Vec<u8>> {
        let file = dir.reacquire_existing_node_read_file(name)?;
        if file.key()?.to_string() != key || file.parent_key()? != dir.key()? {
            return Err(invalid());
        }
        Ok(file.exact_bytes(max)?)
    };
    let owner_bytes = exact(&owner, &proof.owner, 65536)?;
    if owner_bytes != serde_json::to_vec(&(2u32, archive.digest(), &fresh))? {
        return Err(invalid());
    }
    let stream = exact(&wal, &proof.wal.0, 256 * 1024)?;
    let records = recovered_wal_v2_prefix(signed_wal_prefix(&stream, &proof.wal.1)?)?;
    let [first, second] = records.as_slice() else {
        return Err(invalid());
    };
    if first.main != parent.main
        || first.rows != parent.rows
        || second.main != proof.baseline.digest
        || second.fresh != fresh
        || second.previous != parent.session
        || second.keys != parent.native_keys
    {
        return Err(invalid());
    }
    let source = exact(
        &baseline_name,
        &proof.baseline.key,
        scope.max_main_bytes.min(bounds.capacity.max_logical_bytes),
    )?;
    if source.len() as u64 != proof.baseline.bytes
        || ContentId::hash(&source) != proof.baseline.digest
    {
        return Err(invalid());
    }
    let parent_image = gc_session_commit::rewind::verify_checkpoint(&source, parent, &fresh)?;
    let baseline = sync_extend_journal::JournalBackupImage::from_current_node_image(
        source,
        proof.baseline.digest.as_str(),
        scope.max_main_bytes as usize,
        archive.space(),
        bounds,
    )?;
    let dirs = super::super::external::hold_ancestors(data)?;
    let root = &dirs.last().ok_or_else(invalid)?.1;
    if root.key()?.to_string() != parent.data_key {
        return Err(invalid());
    }
    let mut images = Vec::new();
    let mut remaining = bounds.capacity.max_logical_bytes.min(64 * 1024 * 1024);
    for ((name, cap), key) in [
        ("journal.sqlite", scope.max_main_bytes),
        ("journal.sqlite-wal", scope.max_wal_bytes),
        ("journal.sqlite-journal", scope.max_rollback_bytes),
        ("journal.sqlite-shm", 1024 * 1024),
    ]
    .into_iter()
    .zip(&parent.native_keys)
    {
        let f = root.reacquire_existing_node_read_file(name)?;
        if f.key()?.to_string() != *key || f.parent_key()? != root.key()? {
            return Err(invalid());
        }
        let bytes = f.exact_bytes(cap.min(remaining))?;
        remaining -= bytes.len() as u64;
        images.push(bytes);
    }
    if !images[1].is_empty()
        || (!images[2].is_empty() && images[2].get(..8) != Some(&[0; 8]))
        || images[3].len() != 1024 * 1024
    {
        return Err(invalid());
    }
    let observed: [ContentId; 4] = std::array::from_fn(|i| ContentId::hash(&images[i]));
    if observed[3] != second.shm {
        return Err(ReconcileError::Invariant(
            "GC committed transaction original SHM differs",
        ));
    }
    let current = sync_extend_journal::JournalBackupImage::from_current_node_image(
        std::mem::take(&mut images[0]),
        observed[0].as_str(),
        scope.max_main_bytes as usize,
        archive.space(),
        bounds,
    )?;
    let outcome = sync_extend_journal::RecoveredMetadataOutcome::GcCustody(proof.step.clone());
    current.audit_recovered_metadata_transition(&baseline, archive.space(), &outcome, bounds)?;
    let intention = serde_json::to_vec(&(
        1u32,
        "gc_custody",
        execution,
        archive.digest(),
        &fresh,
        &proof.baseline.digest,
    ))?;
    let mut end = (intention.len() as u32).to_le_bytes().to_vec();
    end.extend(intention);
    if ContentId::hash(&end) != proof.receipt.1 {
        return Err(invalid());
    }
    let prefix = exact(&receipt, &proof.receipt.0, limit)?;
    let intended = end.len();
    let terminal = serde_json::to_vec(&(1u32, "committed", &outcome, &observed[0]))?;
    end.extend((terminal.len() as u32).to_le_bytes());
    end.extend(terminal);
    if prefix.len() < intended || !end.starts_with(&prefix) || end.len() as u64 > limit {
        return Err(invalid());
    }
    Ok(Some(Committed {
        cap: limit,
        proof,
        parent_image,
        observed,
        end,
    }))
}

pub(super) fn record(
    session: &mut FreshRecoveredNodeWalV2Session,
    receipt: &OwnedFileCreation,
    step: &RecoveredGcCustody,
) -> Result<()> {
    let Some((max_bytes, ledger)) = session.gc_request_limit else {
        return Err(invalid());
    };
    let parent = session.history_chain_parent.clone().ok_or_else(invalid)?;
    let root = session.path.parent().ok_or_else(invalid)?.to_owned();
    let parent_dir = || {
        session
            .read
            .read
            .directories
            .iter()
            .find(|d| d.path == root)
            .ok_or_else(invalid)
    };
    let dir = parent_dir()?;
    let budget = ledger
        .max_content_bytes
        .min(session.bounds.capacity.max_logical_bytes);
    if session.history_baseline.len() as u64 > budget
        || session.history_baseline.len() > 64 * 1024 * 1024
    {
        return Err(invalid());
    }
    let mut image = dir
        .file
        .create_new_file(&format!("node-history-baseline-{}.image", session.fresh))?;
    image.writer().write_all(&session.history_baseline)?;
    image.writer().sync_all()?;
    let baseline = session.retain_history_creation(image, budget)?;
    let dir = session
        .read
        .read
        .directories
        .iter()
        .find(|d| d.path == root)
        .ok_or_else(invalid)?;
    let proof = Intent {
        archive: session.archive.clone(),
        previous: session.previous.clone(),
        session: session.fresh.clone(),
        generation: session.history_chain_depth + 1,
        external: dir.key.to_string(),
        parent,
        native: session.native_keys.clone(),
        owner: session.owner.original_creation()?.key()?.to_string(),
        wal: (
            session.frames.original_creation()?.key()?.to_string(),
            ContentId::hash(&read_history_owned_bytes(&session.frames, 256 * 1024)?),
        ),
        receipt: (
            receipt.original_creation()?.key()?.to_string(),
            ContentId::hash(&read_history_owned_bytes(receipt, 256 * 1024)?),
        ),
        baseline,
        step: step.clone(),
        max_bytes,
    };
    let payload = serde_json::to_vec(&(DOMAIN, &proof))?;
    let device = session
        .read
        .read
        .files
        .iter()
        .find(|f| f.path == session.read.read.data.join("device.secret"))
        .ok_or_else(invalid)?;
    let key = SigningKey::from_bytes(&crate::identity::decode_stored_backup(
        &device.file.exact_bytes(device.bytes)?,
    )?);
    let bytes = serde_json::to_vec(&(&payload, key.sign(&payload).to_bytes().to_vec()))?;
    if bytes.len() as u64 > 65536.min(ledger.max_record_bytes).min(budget) {
        return Err(invalid());
    }
    let mut out = dir.file.create_new_file(&format!(
        "gc-sql-intent-{}-{}.json",
        session.previous, session.fresh
    ))?;
    out.writer().write_all(&bytes)?;
    out.writer().sync_all()?;
    sync_extend_cas::sync_directory(&root)?;
    Ok(())
}
