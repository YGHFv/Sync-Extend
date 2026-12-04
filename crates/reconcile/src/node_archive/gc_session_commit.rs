use super::*;
use std::{io::Write, path::Path};
use sync_extend_core_model::EntryId;
use sync_extend_journal::{JournalBackupImage, NodeInspectionBounds, RecoveredGcCustodyPhase};

#[path = "gc_session_rewind.rs"]
pub(super) mod rewind;
#[path = "gc_session_checkpoint_retry.rs"]
pub(super) mod retry;

fn invalid() -> ReconcileError {
    ReconcileError::Invariant("GC interrupted native session commit differs")
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes[..4].try_into().expect("fixed SQLite field"))
}

fn checksum(bytes: &[u8], big: bool, mut sums: [u32; 2]) -> [u32; 2] {
    for pair in bytes.chunks_exact(8) {
        let load = |part: &[u8]| {
            let bytes = part.try_into().expect("WAL word");
            if big {
                u32::from_be_bytes(bytes)
            } else {
                u32::from_le_bytes(bytes)
            }
        };
        sums[0] = sums[0].wrapping_add(load(&pair[..4])).wrapping_add(sums[1]);
        sums[1] = sums[1].wrapping_add(load(&pair[4..])).wrapping_add(sums[0]);
    }
    sums
}

fn audit_native_session_commit(
    main: &[u8],
    wal: &[u8],
    shm: &[u8],
    parent: &HistoryChain8Record,
    fresh: &SpaceId,
    space: &SpaceId,
    bounds: NodeInspectionBounds,
) -> Result<usize> {
    if main.len() < 512
        || main.get(..16) != Some(b"SQLite format 3\0")
        || main[18..20] != [2, 2]
        || main[24..28] != main[92..96]
        || wal.len() < 32
        || shm.len() != 1024 * 1024
    {
        return Err(invalid());
    }
    let mut prior = main.to_vec();
    prior[18..20].copy_from_slice(&[1, 1]);
    let counter = word(&prior[24..28]).wrapping_sub(1).to_be_bytes();
    prior[24..28].copy_from_slice(&counter);
    prior[92..96].copy_from_slice(&counter);
    if ContentId::hash(&prior) != parent.main {
        return Err(invalid());
    }
    let size = match u16::from_be_bytes(main[16..18].try_into().unwrap()) {
        1 => 65536,
        size => usize::from(size),
    };
    let big = match word(wal) {
        0x377f0682 => false,
        0x377f0683 => true,
        _ => return Err(invalid()),
    };
    if !size.is_power_of_two()
        || !(512..=65536).contains(&size)
        || main.len() % size != 0
        || word(&wal[4..]) != 3007000
        || word(&wal[8..]) as usize != size
    {
        return Err(invalid());
    }
    let stride = 24 + size;
    let count = (wal.len() - 32) / stride;
    if !(1..=64).contains(&count) || (wal.len() - 32) % stride != 0 {
        return Err(invalid());
    }
    let mut sums = checksum(&wal[..24], big, [0, 0]);
    if sums != [word(&wal[24..]), word(&wal[28..])] {
        return Err(invalid());
    }
    let first = &wal[32..32 + stride];
    let page = word(first) as usize;
    if page <= 1 || page > main.len() / size {
        return Err(invalid());
    }
    for frame in wal[32..].chunks_exact(stride) {
        if frame[..8] != first[..8]
            || frame[24..] != first[24..]
            || frame[8..16] != wal[16..24]
            || word(&frame[4..]) as usize != main.len() / size
        {
            return Err(invalid());
        }
        sums = checksum(&frame[24..], big, checksum(&frame[..8], big, sums));
        if sums != [word(&frame[16..]), word(&frame[20..])] {
            return Err(invalid());
        }
    }
    let le = |bytes: &[u8]| u32::from_le_bytes(bytes[..4].try_into().unwrap());
    if shm[..48] != shm[48..96]
        || le(shm) != 3007000
        || shm[12] != 1
        || shm[13] != u8::from(big)
        || le(&shm[16..]) as usize != count
        || le(&shm[20..]) as usize != main.len() / size
        || [le(&shm[24..]), le(&shm[28..])] != sums
        || shm[32..40] != wal[16..24]
        || checksum(&shm[..40], false, [0, 0]) != [le(&shm[40..]), le(&shm[44..])]
        || le(&shm[96..]) != 0
    {
        return Err(invalid());
    }
    let previous = parent.session.as_str().as_bytes();
    let slot = &mut prior[(page - 1) * size..page * size];
    let mut positions = slot
        .windows(previous.len())
        .enumerate()
        .filter(|(_, bytes)| *bytes == previous)
        .map(|(offset, _)| offset);
    let offset = positions.next().ok_or_else(invalid)?;
    if positions.next().is_some() {
        return Err(invalid());
    }
    slot[offset..offset + previous.len()].copy_from_slice(fresh.as_str().as_bytes());
    if slot != &first[24..] {
        return Err(invalid());
    }
    let hash = ContentId::hash(&prior);
    let size = prior.len();
    let image =
        JournalBackupImage::from_current_node_image(prior, hash.as_str(), size, space, bounds)?;
    if image.recovered_session_preserved_rows_digest(space, bounds, &parent.session, fresh)?
        != parent.rows
    {
        return Err(invalid());
    }
    Ok(count)
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq)]
pub struct InterruptedGcSessionCommit {
    predecessor: SpaceId,
    session: SpaceId,
    native_keys: [String; 4],
    native_digests: [ContentId; 4],
    committed_wal_frames: usize,
    predecessor_rows: ContentId,
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct CommitHandoff {
    archive: ContentId,
    chain_key: String,
    chain_digest: ContentId,
    external_key: String,
    generation: u32,
    phase: RecoveredGcCustodyPhase,
    execution: EntryId,
    content: ContentId,
    max_bytes: u32,
    native: InterruptedGcSessionCommit,
}

impl super::super::VerifiedNodeStateArchive {
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_gc_session_commit(
        &self,
        work: &Path,
        data: &Path,
        original: &Path,
        chain: &Path,
        generation: u32,
        bounds: NodeInspectionBounds,
        ledger_bounds: super::super::LedgerBounds,
        phase: RecoveredGcCustodyPhase,
        execution: &EntryId,
        content: &ContentId,
        max_bytes: u32,
    ) -> Result<InterruptedGcSessionCommit> {
        self.gc_session_commit_handoff(
            work,
            data,
            original,
            chain,
            generation,
            bounds,
            ledger_bounds,
            phase,
            execution,
            content,
            max_bytes,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn gc_session_commit_handoff(
        &self,
        work: &Path,
        data: &Path,
        original: &Path,
        chain: &Path,
        generation: u32,
        bounds: NodeInspectionBounds,
        ledger_bounds: super::super::LedgerBounds,
        phase: RecoveredGcCustodyPhase,
        execution: &EntryId,
        content: &ContentId,
        max_bytes: u32,
        seal: bool,
    ) -> Result<InterruptedGcSessionCommit> {
        self.run_gc_session_commit(
            work,
            data,
            original,
            chain,
            generation,
            bounds,
            ledger_bounds,
            phase,
            execution,
            content,
            max_bytes,
            seal,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_gc_session_commit(
        &self,
        work: &Path,
        data: &Path,
        original: &Path,
        chain: &Path,
        generation: u32,
        bounds: NodeInspectionBounds,
        ledger_bounds: super::super::LedgerBounds,
        phase: RecoveredGcCustodyPhase,
        execution: &EntryId,
        content: &ContentId,
        max_bytes: u32,
        seal: bool,
        checkpoint: bool,
    ) -> Result<InterruptedGcSessionCommit> {
        let external = chain.parent().ok_or_else(invalid)?;
        if original.parent() != Some(external)
            || !(1..=64).contains(&generation)
            || !(1..=4 * 1024 * 1024).contains(&max_bytes)
        {
            return Err(invalid());
        }
        let ancestors = super::super::external::hold_ancestors(external)?;
        let held = &ancestors.last().ok_or_else(invalid)?.1;
        let file = held.reacquire_existing_node_read_file(
            chain
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(invalid)?,
        )?;
        let chain_bytes = file.exact_bytes(1024 * 1024)?;
        let record = history_chain8_records(&chain_bytes)?;
        if record.archive != *self.digest()
            || chain != external.join(format!("node-history-chain8-{}.frames", record.session))
            || record.worktree != work.to_string_lossy()
            || record.data != data.to_string_lossy()
            || record.external_key != held.key()?.to_string()
        {
            return Err(invalid());
        }
        let mut predecessor = record.predecessor.clone();
        let mut depth = 1;
        let mut retained = std::collections::BTreeMap::new();
        let mut aggregate = 0;
        while let Some(p) = predecessor {
            if depth >= 64 {
                return Err(invalid());
            }
            let previous = history_chain8_records(&hold_history_chain_object(
                held,
                external,
                &p,
                1024 * 1024,
                &mut retained,
                &mut aggregate,
            )?)?;
            if previous.archive != record.archive
                || previous.external_key != record.external_key
                || p.name != format!("node-history-chain8-{}.frames", previous.session)
            {
                return Err(invalid());
            }
            predecessor = previous.predecessor;
            depth += 1;
        }
        // Generation one is the original restore descriptor, before the first chain record.
        if depth + 1 != generation {
            return Err(invalid());
        }
        let original = held.reacquire_existing_node_read_file(
            original
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(invalid)?,
        )?;
        let original_bytes = original.exact_bytes(1024 * 1024)?;
        if ContentId::hash(&original_bytes) != record.original_frames
            || self
                .classify_original_node_write_frames(&original_bytes)
                .state
                != "closed_evidence"
        {
            return Err(invalid());
        }
        let start = 84;
        let length = u32::from_le_bytes(original_bytes[16..20].try_into().unwrap()) as usize;
        let scope: OriginalWriteScope = serde_json::from_slice(
            original_bytes
                .get(start..start + length)
                .ok_or_else(invalid)?,
        )?;
        scope.validate()?;
        let prefix = format!("gc-opened-{}-", record.session);
        let mut matching = None;
        for (index, item) in std::fs::read_dir(external)?.enumerate() {
            if index as u64 >= ledger_bounds.max_records {
                return Err(invalid());
            }
            let name = item?.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|n| n.strip_prefix(&prefix))
                .and_then(|n| n.strip_suffix(".json"))
            else {
                continue;
            };
            let fresh: SpaceId = id.parse()?;
            if held
                .reacquire_existing_node_read_file(&format!("node-recovered-wal-{fresh}.owner"))
                .is_err()
            {
                continue;
            }
            if matching.replace(fresh).is_some() {
                return Err(invalid());
            }
        }
        let fresh = matching.ok_or_else(invalid)?;
        super::gc_epoch_retry::verify_session_commit_intent(
            self, held, &record, &fresh, phase, execution, content, max_bytes,
        )?;
        let dirs = super::super::external::hold_ancestors(data)?;
        let dir = &dirs.last().ok_or_else(invalid)?.1;
        if dir.key()?.to_string() != record.data_key {
            return Err(invalid());
        }
        let mut locks = Vec::new();
        let work_dirs = super::super::external::hold_ancestors(work)?;
        let work_dir = &work_dirs.last().ok_or_else(invalid)?.1;
        if work_dir.key()?.to_string() != record.work_key {
            return Err(invalid());
        }
        let local_dirs = super::super::external::hold_ancestors(&work.join(".sync-extend"))?;
        let local = &local_dirs.last().ok_or_else(invalid)?.1;
        if checkpoint {
            for (root, path, owner, name) in [
                ("data", "writer.lock", dir, "writer.lock"),
                ("work", ".sync-extend/writer.lock", local, "writer.lock"),
                ("data", "cas-access.lock", dir, "cas-access.lock"),
            ] {
                let file = owner.reacquire_existing_node_read_file(name)?;
                let expected = record
                    .current_objects
                    .iter()
                    .find(|o| o.root == root && o.path == path && !o.directory && o.bytes == 0)
                    .ok_or_else(invalid)?;
                if file.key()?.to_string() != expected.key
                    || file.parent_key()?.to_string() != expected.parent
                    || !file.exact_bytes(0)?.is_empty()
                {
                    return Err(invalid());
                }
                locks.push(file.acquire_fresh_coordination_lock(false)?);
            }
        }
        let mut files = Vec::new();
        let mut images = Vec::new();
        let mut total = 0u64;
        for ((name, key), max) in [
            "journal.sqlite",
            "journal.sqlite-wal",
            "journal.sqlite-journal",
            "journal.sqlite-shm",
        ]
        .into_iter()
        .zip(&record.native_keys)
        .zip([
            scope.max_main_bytes,
            scope.max_wal_bytes,
            scope.max_rollback_bytes,
            1024 * 1024,
        ]) {
            let held = dir.reacquire_existing_sqlite_exclusive_file(name)?;
            if held.key()?.to_string() != *key {
                return Err(invalid());
            }
            let cap = bounds
                .capacity
                .max_logical_bytes
                .min(64 * 1024 * 1024)
                .saturating_sub(total);
            let bytes = held.exact_bytes(max.min(cap))?;
            total += bytes.len() as u64;
            files.push(held);
            images.push(bytes);
        }
        if !images[2].is_empty()
            && !(checkpoint && images[1].is_empty() && images[2].get(..8) == Some(&[0; 8]))
        {
            return Err(invalid());
        }
        let domain = "recovered-gc-native-commit-handoff-v1";
        let name = format!("gc-native-commit-{}-{}.json", record.session, fresh);
        let receipt_limit = 65536
            .min(ledger_bounds.max_record_bytes)
            .min(ledger_bounds.max_content_bytes);
        let existing = match held.reacquire_existing_node_read_file(&name) {
            Ok(f) => Some(super::gc_epoch_retry::verified_receipt::<CommitHandoff>(
                self,
                domain,
                &f.exact_bytes(receipt_limit)?,
            )?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        if checkpoint && images[1].is_empty() {
            let proof = existing.ok_or_else(invalid)?;
            if proof.archive != *self.digest()
                || proof.chain_key != file.key()?.to_string()
                || proof.chain_digest != ContentId::hash(&chain_bytes)
                || proof.external_key != held.key()?.to_string()
                || proof.generation != generation
                || proof.phase != phase
                || proof.execution != *execution
                || proof.content != *content
                || proof.max_bytes != max_bytes
                || proof.native.predecessor != record.session
                || proof.native.session != fresh
                || proof.native.native_keys != record.native_keys
                || proof.native.predecessor_rows != record.rows
            {
                return Err(invalid());
            }
            let main = std::mem::take(&mut images[0]);
            rewind::verify_checkpoint(&main, &record, &fresh)?;
            let digest = ContentId::hash(&main);
            let len = main.len();
            let audited = JournalBackupImage::from_current_node_image(
                main,
                digest.as_str(),
                len,
                self.space(),
                bounds,
            )?;
            if audited.recovered_session_preserved_rows_digest(
                self.space(),
                bounds,
                &record.session,
                &fresh,
            )? != record.rows
            {
                return Err(invalid());
            }
            return Ok(proof.native);
        }
        let count = audit_native_session_commit(
            &images[0],
            &images[1],
            &images[3],
            &record,
            &fresh,
            self.space(),
            bounds,
        )?;
        let native_digests = std::array::from_fn(|index| ContentId::hash(&images[index]));
        let native = InterruptedGcSessionCommit {
            predecessor: record.session,
            session: fresh,
            native_keys: record.native_keys,
            native_digests,
            committed_wal_frames: count,
            predecessor_rows: record.rows,
        };
        if !seal && !checkpoint {
            return Ok(native);
        }
        let proof = CommitHandoff {
            archive: self.digest().clone(),
            chain_key: file.key()?.to_string(),
            chain_digest: ContentId::hash(&chain_bytes),
            external_key: held.key()?.to_string(),
            generation,
            phase,
            execution: execution.clone(),
            content: content.clone(),
            max_bytes,
            native,
        };
        let published = match held.reacquire_existing_node_read_file(&name) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let signed = super::gc_epoch_retry::signed_receipt(self, domain, &proof)?;
                if signed.len() as u64 > receipt_limit {
                    return Err(invalid());
                }
                let mut writer = held
                    .create_new_file(&format!("gc-native-commit-draft-{}", SpaceId::random()?))?;
                writer.writer().write_all(&signed)?;
                writer.writer().sync_all()?;
                writer
                    .seal_original()?
                    .rename_no_replace_to_parent(held, &name)?;
                sync_extend_cas::sync_directory(external)?;
                held.reacquire_existing_node_read_file(&name)?
            }
            Err(e) => return Err(e.into()),
        };
        let existing: CommitHandoff = super::gc_epoch_retry::verified_receipt(
            self,
            domain,
            &published.exact_bytes(receipt_limit)?,
        )?;
        if proof != existing {
            return Err(invalid());
        }
        if checkpoint {
            let mut live = sync_extend_journal::FreshNativeWalConnection::open(
                &data.join("journal.sqlite"),
                files.try_into().map_err(|_| invalid())?,
                [
                    scope.max_main_bytes,
                    scope.max_wal_bytes,
                    scope.max_rollback_bytes,
                    1024 * 1024,
                ],
            )?;
            live.checkpoint_recovered_session(&proof.native.session)?;
            let main = live.exact_closed_main_bytes()?;
            rewind::verify_checkpoint(
                &main,
                &history_chain8_records(&chain_bytes)?,
                &proof.native.session,
            )?;
            let digest = ContentId::hash(&main);
            let size = main.len();
            let audited = JournalBackupImage::from_current_node_image(
                main,
                digest.as_str(),
                size,
                self.space(),
                bounds,
            )?;
            if live.all_native_keys()?.map(|k| k.to_string()) != proof.native.native_keys
                || audited.recovered_session_preserved_rows_digest(
                    self.space(),
                    bounds,
                    &proof.native.predecessor,
                    &proof.native.session,
                )? != proof.native.predecessor_rows
            {
                return Err(invalid());
            }
            crate::fault::checkpoint("gc_original_session_checkpoint_before_handoff_return");
        }
        Ok(proof.native)
    }
}
