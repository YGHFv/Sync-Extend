//! Admission classification on borrowed, already registered original sidecars.
//! No recovery/open/create/write/close or namespace authority exists here.
use std::{error::Error, fmt, fs::File, io, os::unix::fs::MetadataExt};

/// Private typed payload; the existing public acquisition failure exposes a
/// diagnostic accessor without widening its IO result or ownership API.
#[derive(Debug)]
struct HotJournalRecoveryRequired {
    sidecar_index: usize,
    logical_bytes: u64,
    allocated_blocks: u64,
}

impl fmt::Display for HotJournalRecoveryRequired {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Preserve the existing refusal text and PermissionDenied kind.
        out.write_str("quiescent empty Android Journal sidecars required")
    }
}

impl Error for HotJournalRecoveryRequired {}

pub(super) fn require_empty<'a>(files: impl IntoIterator<Item = &'a File>) -> io::Result<()> {
    let mut count = 0;
    for file in files {
        if count == 3 { return Err(super::refuse("incomplete original Android Journal graph")); }
        let metadata = file.metadata()?;
        if metadata.len() != 0 || metadata.blocks() != 0 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied,
                HotJournalRecoveryRequired { sidecar_index: count,
                    logical_bytes: metadata.len(), allocated_blocks: metadata.blocks() }));
        }
        count += 1;
    }
    if count != 3 { return Err(super::refuse("incomplete original Android Journal graph")); }
    Ok(())
}

pub(super) fn recovery_required(error: &io::Error) -> bool {
    let mut current: &(dyn Error + 'static) = error;
    // Traverse typed sources only. io::Error can elide its payload from
    // Error::source, so inspect get_ref explicitly before following wrappers.
    for _ in 0..32 {
        if let Some(hot) = current.downcast_ref::<HotJournalRecoveryRequired>() {
            return hot.sidecar_index < 3 && (hot.logical_bytes != 0 || hot.allocated_blocks != 0);
        }
        current = match current.downcast_ref::<io::Error>() {
            Some(error) => match error.get_ref() { Some(inner) => inner, None => return false },
            None => match current.source() { Some(inner) => inner, None => return false },
        };
    }
    false
}
