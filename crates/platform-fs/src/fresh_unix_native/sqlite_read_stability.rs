//! Conservative observation of one original IO between adjacent SQL reads.
//! This never creates a mapping, opens a path, writes, or grants an IO action.
use super::{
    refuse, OriginalUnixSqliteSessionBinding, OriginalUnixSqliteSessionLoan, State, SHM_REGION,
};
use std::{io, os::unix::fs::MetadataExt};

const MAX_OBSERVED_SHM_BYTES: usize = 1024 * 1024;

#[derive(Eq, PartialEq)]
struct FileState {
    device: u64,
    inode: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    links: u64,
    bytes: u64,
    blocks: u64,
    block_size: u64,
    accessed: (i64, i64),
    modified: (i64, i64),
    changed: (i64, i64),
    maximum: u64,
}

#[derive(Eq, PartialEq)]
struct ReadState {
    files: [FileState; 4],
    active_files: usize,
    shm_locks: u8,
    mappings: Vec<(i32, usize, usize)>,
    shm_hash: [u8; 32],
}

/// Private fields and a Weak binding require the actual live IO issuer.
/// Moving or dropping this observation never extends a resource's lifetime.
pub struct OriginalUnixSqliteReadStability {
    binding: OriginalUnixSqliteSessionBinding,
    observed: Option<ReadState>,
}

fn files(state: &State<'_>) -> io::Result<[FileState; 4]> {
    let observe = |index: usize| -> io::Result<FileState> {
        let file = &state.files[index];
        let m = file.file().metadata()?;
        Ok(FileState {
            device: m.dev(),
            inode: m.ino(),
            uid: m.uid(),
            gid: m.gid(),
            mode: m.mode(),
            links: m.nlink(),
            bytes: m.len(),
            blocks: m.blocks(),
            block_size: m.blksize(),
            accessed: (m.atime(), m.atime_nsec()),
            modified: (m.mtime(), m.mtime_nsec()),
            changed: (m.ctime(), m.ctime_nsec()),
            maximum: file.maximum(),
        })
    };
    Ok([observe(0)?, observe(1)?, observe(2)?, observe(3)?])
}

fn observe(state: &State<'_>) -> io::Result<Option<ReadState>> {
    let before = files(state)?;
    let maps = state
        .mappings
        .try_borrow()
        .map_err(|_| refuse("original read stability mapping already borrowed"))?;
    if maps.len() > MAX_OBSERVED_SHM_BYTES / SHM_REGION {
        return Ok(None);
    }
    let mut mappings = Vec::with_capacity(maps.len());
    let mut hash = blake3::Hasher::new();
    let mut buffer = [0u8; 4096];
    for (region, mapping) in maps.iter() {
        let offset = u64::try_from(*region)
            .ok()
            .and_then(|region| region.checked_mul(SHM_REGION as u64));
        if mapping.address.is_null()
            || mapping.bytes != SHM_REGION
            || offset
                .and_then(|offset| offset.checked_add(mapping.bytes as u64))
                .is_none_or(|end| end > before[3].bytes)
        {
            return Ok(None);
        }
        mappings.push((*region, mapping.address as usize, mapping.bytes));
        hash.update(&region.to_le_bytes());
        for offset in (0..mapping.bytes).step_by(buffer.len()) {
            for (index, byte) in buffer.iter_mut().enumerate() {
                // SAFETY: the original thread holds the mappings RefCell read
                // borrow, preventing unmap; fixed size/bounds were checked.
                // No SQLite callback runs here. Volatile reads observe the
                // actual shared bytes without a mutable/slice alias or pread
                // that would itself update file access time.
                *byte = unsafe {
                    std::ptr::read_volatile(mapping.address.cast::<u8>().add(offset + index))
                };
            }
            hash.update(&buffer);
        }
    }
    let after = files(state)?;
    if before != after {
        return Ok(None);
    }
    Ok(Some(ReadState {
        files: after,
        active_files: state.active_files.get(),
        shm_locks: state.shm_locks.get(),
        mappings,
        shm_hash: *hash.finalize().as_bytes(),
    }))
}

impl OriginalUnixSqliteSessionLoan<'_, '_> {
    /// Conservative reuse hint only. Oversized mapped SHM or changing stats
    /// produce a non-reusable observation, leaving full scans available.
    pub fn observe_read_stability(&self) -> io::Result<OriginalUnixSqliteReadStability> {
        let binding = self.binding()?;
        let state = &self
            .original
            .registration
            .as_ref()
            .expect("verified original IO")
            .state;
        let observed = observe(state)?;
        self.verify_binding(&binding)?;
        Ok(OriginalUnixSqliteReadStability { binding, observed })
    }

    /// Identity failures remain errors. Any ordinary stat, extent, context,
    /// mapping, or SHM-byte change requests the existing full capacity scan.
    /// SHM includes read marks/locks; their changes are deliberately not
    /// interpreted as permission to reuse a previous observation.
    pub fn read_stability_unchanged(
        &self,
        observed: &OriginalUnixSqliteReadStability,
    ) -> io::Result<bool> {
        self.verify_binding(&observed.binding)?;
        let state = &self
            .original
            .registration
            .as_ref()
            .expect("verified original IO")
            .state;
        let current = observe(state)?;
        self.verify_binding(&observed.binding)?;
        Ok(matches!((&observed.observed, &current), (Some(before), Some(after)) if before == after))
    }
}
