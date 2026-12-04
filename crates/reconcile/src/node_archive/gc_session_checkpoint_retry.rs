use super::*;
use sync_extend_platform_fs::LockedDirectory;
#[path = "gc_checkpoint_intent.rs"]
mod intent;

/// A candidate can only supply a predecessor image to the ordinary closed-chain audit.
/// Original mutation authority is acquired by that audit independently.
pub(in super::super) struct CheckpointRetry {
    pub(in super::super) session: SpaceId,
    pub(in super::super) parent_image: Vec<u8>,
    pub(in super::super) observed: [ContentId; 4],
    pub(in super::super) needs_checkpoint: bool,
    marker: Option<intent::MarkerIntent>,
}

pub(in super::super) fn checkpoint_shm(bytes: &[u8], prior: &[u8]) -> bool {
    if bytes.len() != 1024 * 1024
        || prior.len() != bytes.len()
        || bytes[..48] != bytes[48..96]
        || bytes[..24] != prior[..24]
        || bytes[96..] != prior[96..]
    {
        return false;
    }
    let le = |b: &[u8]| u32::from_le_bytes(b[..4].try_into().unwrap());
    le(bytes) == 3007000
        && le(&bytes[16..]) == 0
        && checksum(&bytes[..40], false, [0, 0]) == [le(&bytes[40..]), le(&bytes[44..])]
}

impl CheckpointRetry {
    pub(in super::super) fn accepts_shm(&self, observed: &[u8], prior: &[u8]) -> bool {
        self.needs_checkpoint
            || self
                .marker
                .as_ref()
                .is_some_and(|m| m.admits_shm(observed, prior))
    }
    pub(in super::super) fn restore_parent_main(
        &self,
        archive: &super::super::super::VerifiedNodeStateArchive,
        directory: &LockedDirectory,
        external: &Path,
        ledger: super::super::super::LedgerBounds,
        read: &mut ReacquiredClosedNodeLockedReadScope,
        data: &Path,
        parent: &HistoryChain8Record,
        limit: u64,
    ) -> Result<()> {
        let path = data.join("journal.sqlite");
        let entry = read
            .read
            .files
            .iter_mut()
            .find(|f| f.path == path)
            .ok_or_else(invalid)?;
        let RecoveredFileProtection::Sqlite(original) = &entry.file else {
            return Err(invalid());
        };
        let bytes = original.exact_bytes(limit)?;
        let marker = self.marker.as_ref().ok_or_else(invalid)?;
        let (source, previous) = marker.reconstruct(&bytes, parent, &self.session)?;
        if ContentId::hash(&bytes) != self.observed[0] || previous != self.parent_image {
            return Err(invalid());
        }
        marker.publish(
            archive,
            directory,
            external,
            &format!(
                "gc-native-commit-rewind-{}-{}.json",
                parent.session, self.session
            ),
            65536
                .min(ledger.max_record_bytes)
                .min(ledger.max_content_bytes),
        )?;
        original.restore_checkpointed_session_marker(
            &path,
            &parent.native_keys[0],
            &source,
            &bytes,
            &self.parent_image,
            self.session.as_str(),
            parent.session.as_str(),
            || crate::fault::checkpoint("gc_marker_first_counter_written"),
        )?;
        entry.digest = parent.main.clone();
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub(in super::super) fn inspect(
    archive: &super::super::super::VerifiedNodeStateArchive,
    dir: &LockedDirectory,
    parent: &HistoryChain8Record,
    head: &ReacquiredFile,
    generation: usize,
    data: &Path,
    scope: &OriginalWriteScope,
    bounds: NodeInspectionBounds,
    ledger: super::super::super::LedgerBounds,
    step: &sync_extend_journal::RecoveredGcCustody,
    max_bytes: u32,
    unknown: &std::collections::BTreeSet<String>,
) -> Result<Option<CheckpointRetry>> {
    let Some(session) = unknown.iter().find_map(|n| {
        n.strip_prefix("node-recovered-wal-")
            .and_then(|n| {
                n.strip_suffix(".owner")
                    .or_else(|| n.strip_suffix(".frames"))
            })
            .or_else(|| {
                n.strip_prefix("node-recovered-shm-epoch-")
                    .and_then(|n| n.strip_suffix(".frames"))
            })
    }) else {
        return Ok(None);
    };
    let fresh: SpaceId = session.parse()?;
    let name = format!("gc-native-commit-{}-{fresh}.json", parent.session);
    let file = match dir.reacquire_existing_node_read_file(&name) {
        Ok(file) => Some(file),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let limit = 65536
        .min(ledger.max_record_bytes)
        .min(ledger.max_content_bytes);
    let mut handoff = None;
    if let Some(file) = &file {
        let signed = file.exact_bytes(limit)?;
        handoff = Some(ContentId::hash(&signed));
        let proof: CommitHandoff = super::super::gc_epoch_retry::verified_receipt(
            archive,
            "recovered-gc-native-commit-handoff-v1",
            &signed,
        )?;
        if proof.archive != parent.archive
            || proof.chain_key != head.file.key()?.to_string()
            || proof.chain_digest != head.digest
            || proof.external_key != dir.key()?.to_string()
            || proof.generation as usize != generation
            || proof.phase != step.phase
            || proof.execution != step.execution.execution_id
            || proof.content != step.execution.authorization.mark.content_id
            || proof.max_bytes != max_bytes
            || proof.native.predecessor != parent.session
            || proof.native.session != fresh
            || proof.native.native_keys != parent.native_keys
            || proof.native.predecessor_rows != parent.rows
        {
            return Err(invalid());
        }
    }
    let dirs = super::super::super::external::hold_ancestors(data)?;
    let root = &dirs.last().ok_or_else(invalid)?.1;
    if root.key()?.to_string() != parent.data_key {
        return Err(invalid());
    }
    if file.is_none()
        && root
            .reacquire_existing_node_read_file("journal.sqlite-wal")?
            .exact_bytes(
                scope
                    .max_wal_bytes
                    .min(bounds.capacity.max_logical_bytes)
                    .min(64 * 1024 * 1024),
            )?
            .is_empty()
    {
        return Ok(None);
    }
    super::super::gc_epoch_retry::verify_session_commit_intent(
        archive,
        dir,
        parent,
        &fresh,
        step.phase,
        &step.execution.execution_id,
        &step.execution.authorization.mark.content_id,
        max_bytes,
    )?;
    let mut images = Vec::new();
    let mut remaining = bounds.capacity.max_logical_bytes.min(64 * 1024 * 1024);
    for ((name, limit), key) in [
        ("journal.sqlite", scope.max_main_bytes),
        ("journal.sqlite-wal", scope.max_wal_bytes),
        ("journal.sqlite-journal", scope.max_rollback_bytes),
        ("journal.sqlite-shm", 1024 * 1024),
    ]
    .into_iter()
    .zip(&parent.native_keys)
    {
        let file = root.reacquire_existing_node_read_file(name)?;
        if file.key()?.to_string() != *key || file.parent_key()? != root.key()? {
            return Err(invalid());
        }
        let bytes = file.exact_bytes(limit.min(remaining))?;
        remaining -= bytes.len() as u64;
        images.push(bytes);
    }
    let needs_checkpoint = !images[1].is_empty();
    if !images[2].is_empty() && (needs_checkpoint || images[2].get(..8) != Some(&[0; 8])) {
        return Err(invalid());
    }
    let mut marker = None;
    let parent_image = if needs_checkpoint {
        audit_native_session_commit(
            &images[0],
            &images[1],
            &images[3],
            parent,
            &fresh,
            archive.space(),
            bounds,
        )?;
        let mut image = images[0].clone();
        image[18..20].copy_from_slice(&[1, 1]);
        let counter = word(&image[24..]).wrapping_sub(1).to_be_bytes();
        image[24..28].copy_from_slice(&counter);
        image[92..96].copy_from_slice(&counter);
        if ContentId::hash(&image) != parent.main {
            return Err(invalid());
        }
        image
    } else {
        let handoff = handoff.ok_or_else(invalid)?;
        let name = format!("gc-native-commit-rewind-{}-{fresh}.json", parent.session);
        let m = match intent::MarkerIntent::load(archive, dir, &name, limit, &handoff, &images[2])?
        {
            Some(m) => m,
            None => {
                rewind::verify_checkpoint(&images[0], parent, &fresh)?;
                intent::MarkerIntent::new(handoff, &images, &fresh)?
            }
        };
        let (_, image) = m.reconstruct(&images[0], parent, &fresh)?;
        marker = Some(m);
        image
    };
    Ok(Some(CheckpointRetry {
        session: fresh,
        parent_image,
        observed: std::array::from_fn(|i| ContentId::hash(&images[i])),
        needs_checkpoint,
        marker,
    }))
}
