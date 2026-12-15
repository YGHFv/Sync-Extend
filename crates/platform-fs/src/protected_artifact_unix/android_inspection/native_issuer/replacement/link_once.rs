//! One original-FD no-replace link call. No path fallback or rollback.
use std::{ffi::{CStr, CString}, fs::File, io, os::fd::AsRawFd};

pub(super) fn retention_component(value: &str) -> io::Result<CString> {
    let suffix = value.strip_prefix("replacement-preimage-").ok_or_else(||
        io::Error::new(io::ErrorKind::PermissionDenied, "dedicated retention component required"))?;
    if suffix.len() != 32 || !suffix.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "exact lowercase retention suffix required"));
    }
    CString::new(value).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "retention component NUL"))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct LinkFacts {
    pub attempted: bool,
    pub succeeded: bool,
}

fn call_once(facts: &mut LinkFacts, call: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    if facts.attempted {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "retention link already attempted"));
    }
    facts.attempted = true;
    call()?;
    // Actual syscall0 is captured before any observation, fsync or deadline.
    facts.succeeded = true;
    Ok(())
}

pub(super) fn link_original(source: &File, parent: &File, name: &CStr,
    facts: &mut LinkFacts) -> io::Result<()> {
    call_once(facts, || {
        // SAFETY: both borrowed Files own live original FDs for this entire
        // call, and the caller supplies one validated NUL-terminated component.
        // AT_EMPTY_PATH names the source FD itself. No /proc path fallback,
        // overwrite, symlink traversal, duplicate FD or automatic retry occurs.
        if unsafe { libc::linkat(source.as_raw_fd(), c"".as_ptr(), parent.as_raw_fd(),
            name.as_ptr(), libc::AT_EMPTY_PATH) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })
}
