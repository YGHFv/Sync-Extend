//! Rename the same held file between original parents without replacing a slot.
use super::{namespace::NamespaceLoan, AcquiredUnixChildDirectory, OriginalUnixNativeRoot};
use super::super::{component, mount_identity, observe_fd, observe_slot, refuse,
    AnchoredParent, FileObservation, UnixOriginalCloseAttempt, UnixIoErrorChain};
use std::{ffi::{CString, OsStr}, fs::File, io, os::fd::AsRawFd, sync::Arc};

pub(super) fn relocate(
    namespace: &NamespaceLoan<'_>, file: &File, parent: &mut Arc<AnchoredParent>,
    name: &mut CString, expected: FileObservation,
    target_namespace: &NamespaceLoan<'_>, target: &Arc<AnchoredParent>, target_name: &str,
) -> io::Result<FileObservation> {
    namespace.verify_current()?;
    target_namespace.verify_current()?;
    parent.verify()?; target.verify()?;
    if !namespace.same_original(target_namespace) || observe_fd(file.as_raw_fd())? != expected
        || observe_slot(parent.fd()?, name)? != expected
        || mount_identity::mount_id(file.as_raw_fd())? != mount_identity::mount_id(target.fd()?)?
        || parent.key()?.device != target.key()?.device {
        return Err(refuse("same original namespace and file relocation scope required"));
    }
    let destination = component(OsStr::new(target_name))?;
    match observe_slot(target.fd()?, &destination) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {},
        Err(error) => return Err(error),
        Ok(_) => return Err(io::Error::new(io::ErrorKind::AlreadyExists, "original relocation destination exists")),
    }
    // SAFETY: actual original parents and checked single components stay held.
    // NOREPLACE supplies the final absent-target gate in the same native effect.
    if unsafe { libc::syscall(libc::SYS_renameat2, parent.fd()?, name.as_ptr(),
        target.fd()?, destination.as_ptr(), libc::RENAME_NOREPLACE) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Update the actual held file's location immediately after the successful
    // syscall, even if a subsequent durability or observation check fails.
    let previous = std::mem::replace(parent, Arc::clone(target));
    *name = destination;
    let checked = (|| {
        previous.directories.last().ok_or_else(|| refuse("original relocation parent absent"))?.file.sync_all()?;
        target.directories.last().ok_or_else(|| refuse("original target parent absent"))?.file.sync_all()?;
        let actual = observe_fd(file.as_raw_fd())?;
        if !actual.same_object(expected) || actual.bytes != expected.bytes
            || actual.modified_seconds != expected.modified_seconds || actual.modified_nanoseconds != expected.modified_nanoseconds
            || observe_slot(target.fd()?, name)? != actual
            || mount_identity::mount_id(file.as_raw_fd())? != mount_identity::slot_mount_id(target.fd()?, name)? {
            return Err(refuse("actual relocated file identity/content capture differs"));
        }
        namespace.verify_current()?; target.verify()?; Ok(actual)
    })();
    let mut close = UnixOriginalCloseAttempt::new();
    if let Ok(previous) = Arc::try_unwrap(previous) { previous.close_into_attempt(&mut close); }
    let terminal = close.finish().err().map(|failure| failure.retain_and_report());
    match (checked, terminal) {
        (Ok(value), None) => Ok(value),
        (Err(error), None) | (Ok(_), Some(error)) => Err(error),
        (Err(error), Some(terminal)) => Err(io::Error::new(error.kind(), UnixIoErrorChain {
            first: error, later: vec![terminal], actual_closed_descriptors: 0,
            uncertain_close_attempts: 0, retained_parent_scopes: 0,
        })),
    }
}

impl<'n> OriginalUnixNativeRoot<'n> {
    /// Synchronize this retained original root after a witnessed relocation.
    /// This exposes no path reopen, child creator or relocation permission.
    pub fn sync_original_until(&self, deadline: std::time::Instant) -> io::Result<()> {
        super::sealed::check_deadline(Some(deadline))?; self.verify()?;
        self.original.original.directories.last().ok_or_else(|| refuse("original sync root FD absent"))?.file.sync_all()?;
        super::sealed::check_deadline(Some(deadline))?; self.verify()
    }
    pub(super) fn relocation_parent(&self) -> io::Result<(&NamespaceLoan<'n>, &Arc<AnchoredParent>)> {
        self.verify()?; Ok((&self.namespace, &self.original.original))
    }
}
impl<'n> AcquiredUnixChildDirectory<'n> {
    /// Synchronize an already held directory, including the source directory
    /// whose last child has just moved away. This grants no child creator.
    pub fn sync_original_until(&self, deadline: std::time::Instant) -> io::Result<()> {
        super::sealed::check_deadline(Some(deadline))?; self.verify()?;
        self.original.original.directories.last().ok_or_else(|| refuse("original sync directory FD absent"))?.file.sync_all()?;
        super::sealed::check_deadline(Some(deadline))?; self.verify()
    }
    pub(super) fn relocation_parent(&self) -> io::Result<(&NamespaceLoan<'n>, &Arc<AnchoredParent>)> {
        self.verify()?; Ok((&self.namespace, &self.original.original))
    }
}

pub(super) fn exchange(
    namespace: &NamespaceLoan<'_>, file: &File, parent: &mut Arc<AnchoredParent>, name: &mut CString, expected: FileObservation,
    other_namespace: &NamespaceLoan<'_>, other_file: &File, other_parent: &mut Arc<AnchoredParent>, other_name: &mut CString, other_expected: FileObservation,
) -> io::Result<(FileObservation, FileObservation)> {
    namespace.verify_current()?; other_namespace.verify_current()?;
    parent.verify()?; other_parent.verify()?;
    if !namespace.same_original(other_namespace) || expected.key == other_expected.key
        || observe_fd(file.as_raw_fd())? != expected || observe_slot(parent.fd()?, name)? != expected
        || observe_fd(other_file.as_raw_fd())? != other_expected || observe_slot(other_parent.fd()?, other_name)? != other_expected
        || mount_identity::mount_id(file.as_raw_fd())? != mount_identity::mount_id(other_file.as_raw_fd())? {
        return Err(refuse("two distinct same-namespace original files required for exchange"));
    }
    // SAFETY: both exact original slots and files are held. EXCHANGE cannot
    // drop an original inode and refuses if either slot disappears.
    if unsafe { libc::syscall(libc::SYS_renameat2, parent.fd()?, name.as_ptr(),
        other_parent.fd()?, other_name.as_ptr(), libc::RENAME_EXCHANGE) } != 0 {
        return Err(io::Error::last_os_error());
    }
    std::mem::swap(parent, other_parent); std::mem::swap(name, other_name);
    parent.directories.last().ok_or_else(|| refuse("exchange original parent absent"))?.file.sync_all()?;
    other_parent.directories.last().ok_or_else(|| refuse("exchange second parent absent"))?.file.sync_all()?;
    let first = observe_fd(file.as_raw_fd())?; let second = observe_fd(other_file.as_raw_fd())?;
    for (actual, before) in [(first, expected), (second, other_expected)] {
        if !actual.same_object(before) || actual.bytes != before.bytes
            || actual.modified_seconds != before.modified_seconds || actual.modified_nanoseconds != before.modified_nanoseconds {
            return Err(refuse("exchanged original file capture differs"));
        }
    }
    if observe_slot(parent.fd()?, name)? != first || observe_slot(other_parent.fd()?, other_name)? != second
        || mount_identity::mount_id(file.as_raw_fd())? != mount_identity::slot_mount_id(parent.fd()?, name)?
        || mount_identity::mount_id(other_file.as_raw_fd())? != mount_identity::slot_mount_id(other_parent.fd()?, other_name)? {
        return Err(refuse("exchanged original slot binding differs"));
    }
    namespace.verify_current()?; parent.verify()?; other_parent.verify()?;
    Ok((first, second))
}
