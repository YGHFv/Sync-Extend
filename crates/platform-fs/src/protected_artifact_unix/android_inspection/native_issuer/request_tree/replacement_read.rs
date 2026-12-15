//! One bounded read of an already owned old file. No namespace/owner authority.
use std::{fs::{File, Metadata}, io, os::unix::fs::{FileExt, MetadataExt}, time::Instant};

fn refused(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn same_snapshot(before: &Metadata, after: &Metadata) -> bool {
    before.dev() == after.dev() && before.ino() == after.ino() &&
    before.mode() == after.mode() && before.uid() == after.uid() &&
    before.gid() == after.gid() && before.nlink() == after.nlink() &&
    before.len() == after.len() && before.blocks() == after.blocks() &&
    before.mtime() == after.mtime() && before.mtime_nsec() == after.mtime_nsec() &&
    before.ctime() == after.ctime() && before.ctime_nsec() == after.ctime_nsec()
}

/// The caller owns this File for the entire call and rechecks original parent,
/// slot, mount and security before/after. This read grants no such authority.
pub(super) fn read_preimage(file: &File, identity: (u64, u64), length: u64,
    digest: &str, deadline: Instant) -> io::Result<Vec<u8>> {
    read_preimage_with_links(file, identity, length, digest, 1, deadline)
}

pub(crate) fn read_preimage_with_links(file: &File, identity: (u64, u64), length: u64,
    digest: &str, links: u64, deadline: Instant) -> io::Result<Vec<u8>> {
    if !matches!(links, 1 | 2) || length > 4 * 1024 * 1024 || digest.len() != 64 ||
        !digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) ||
        Instant::now() >= deadline {
        return Err(refused("replacement preimage bounds or deadline"));
    }
    let before = file.metadata()?;
    if !before.is_file() || (before.dev(), before.ino()) != identity ||
        before.nlink() != links || before.len() != length {
        return Err(refused("replacement preimage original kind identity length or links"));
    }
    let mut bytes = vec![0; length as usize];
    let mut offset = 0;
    let mut interrupted = 0;
    while offset < bytes.len() {
        if Instant::now() >= deadline { return Err(refused("replacement preimage read deadline")); }
        let end = (offset + 65536).min(bytes.len());
        match file.read_at(&mut bytes[offset..end], offset as u64) {
            Ok(0) => return Err(refused("replacement preimage short EOF")),
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted && interrupted < 16 => interrupted += 1,
            Err(error) => return Err(error),
        }
    }
    if Instant::now() >= deadline { return Err(refused("replacement preimage EOF deadline")); }
    let mut extra = [0];
    if file.read_at(&mut extra, length)? != 0 { return Err(refused("replacement preimage extra EOF")); }
    let after = file.metadata()?;
    if !same_snapshot(&before, &after) || blake3::hash(&bytes).to_hex().as_str() != digest {
        return Err(refused("replacement preimage snapshot or content changed"));
    }
    if Instant::now() >= deadline { return Err(refused("replacement preimage terminal deadline")); }
    Ok(bytes)
}
