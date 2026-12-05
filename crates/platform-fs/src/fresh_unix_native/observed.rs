//! Bounded read-only observations acquired relative to retained originals.
//! A previously existing file is never represented as an O_EXCL creator.
use super::super::{
    component, mount_identity, observe_fd, observe_slot, open_child, refuse, verify_file,
    AnchoredParent, ClosedUnixOriginalResources, FileObservation, UnixOriginalCloseAttempt,
    UnixOriginalResourceCloseFailure,
};
use super::{namespace::NamespaceLoan, AcquiredUnixChildDirectory, OriginalUnixNativeRoot};
use crate::PortableMetadataCapture;
use std::{
    ffi::{CString, OsStr},
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::{FileExt, MetadataExt}},
    sync::Arc,
};

pub struct ObservedUnixNativeFile<'namespace> {
    pub(super) namespace: NamespaceLoan<'namespace>,
    pub(super) parent: Option<Arc<AnchoredParent>>,
    pub(super) component: CString,
    pub(super) original: Option<File>,
    pub(super) captured: FileObservation,
    metadata: PortableMetadataCapture,
    maximum: usize,
    private: bool,
}

fn acquire<'n>(
    namespace: &NamespaceLoan<'n>,
    parent: &Arc<AnchoredParent>,
    name: &str,
    maximum: usize,
    private: bool,
) -> io::Result<ObservedUnixNativeFile<'n>> {
    acquire_with_flags(namespace, parent, name, maximum, private, 0)
}

fn acquire_with_flags<'n>(
    namespace: &NamespaceLoan<'n>,
    parent: &Arc<AnchoredParent>,
    name: &str,
    maximum: usize,
    private: bool,
    flags: i32,
) -> io::Result<ObservedUnixNativeFile<'n>> {
    namespace.verify_current()?;
    parent.verify()?;
    let name = component(OsStr::new(name))?;
    let original = open_child(parent.fd()?, &name, libc::O_RDONLY | libc::O_NONBLOCK | flags)?;
    let checked = (|| {
        let captured = observe_fd(original.as_raw_fd())?;
        verify_file(captured, private, maximum)?;
        if observe_slot(parent.fd()?, &name)? != captured
            || mount_identity::mount_id(original.as_raw_fd())?
                != mount_identity::slot_mount_id(parent.fd()?, &name)?
        {
            return Err(refuse(
                "original Unix observed file changed during acquisition",
            ));
        }
        let metadata = crate::capture_portable_file_metadata(&original)?;
        if observe_fd(original.as_raw_fd())? != captured {
            return Err(refuse(
                "original Unix observed metadata changed during acquisition",
            ));
        }
        namespace.verify_current()?;
        parent.verify()?;
        Ok((captured, metadata))
    })();
    let (captured, metadata) = match checked {
        Ok(values) => values,
        Err(error) => {
            let mut close = UnixOriginalCloseAttempt::new();
            close.note_error(error);
            close.close_file(original);
            let failure = close.finish().err().expect("original observation first error");
            return Err(failure.retain_and_report());
        }
    };
    Ok(ObservedUnixNativeFile {
        namespace: namespace.clone(),
        parent: Some(Arc::clone(parent)),
        component: name,
        original: Some(original),
        captured,
        metadata,
        maximum,
        private,
    })
}

/// Read-only, no-atime original for a closed generation capture. The wrapper
/// exposes neither relocation nor exchange nor a writable SQLite constructor.
pub struct ReadOnlyUnixNativeFile<'namespace> {
    original: ObservedUnixNativeFile<'namespace>,
    accessed: (i64, i64),
    exclusive: bool,
}

fn acquire_readonly<'n>(namespace: &NamespaceLoan<'n>, parent: &Arc<AnchoredParent>,
    name: &str, maximum: usize, private: bool) -> io::Result<ReadOnlyUnixNativeFile<'n>> {
    let original = acquire_with_flags(namespace, parent, name, maximum, private, libc::O_NOATIME)?;
    let metadata = match original.original.as_ref().expect("acquired original").metadata() {
        Ok(metadata) => metadata,
        Err(error) => {
            let mut close = UnixOriginalCloseAttempt::new();
            close.note_error(error);
            close.append_result(original.close_retaining());
            return Err(close.finish().err().expect("read-only capture first error").retain_and_report());
        }
    };
    Ok(ReadOnlyUnixNativeFile { original, accessed: (metadata.atime(), metadata.atime_nsec()), exclusive: false })
}

impl<'n> OriginalUnixNativeRoot<'n> {
    pub fn read_only_file(&self, name: &str, maximum: usize, private: bool) -> io::Result<ReadOnlyUnixNativeFile<'n>> {
        self.verify()?;
        acquire_readonly(&self.namespace, &self.original.original, name, maximum, private)
    }
}
impl<'n> AcquiredUnixChildDirectory<'n> {
    pub fn read_only_file(&self, name: &str, maximum: usize, private: bool) -> io::Result<ReadOnlyUnixNativeFile<'n>> {
        self.verify()?;
        acquire_readonly(&self.namespace, &self.original.original, name, maximum, private)
    }
}
impl ReadOnlyUnixNativeFile<'_> {
    pub fn into_end_only(mut self) -> super::EndOnlyUnixOriginal {
        super::EndOnlyUnixOriginal::from_parts(self.original.namespace.take_end_only(),
            self.original.original.take(), self.original.parent.take())
    }
    pub fn verify(&self) -> io::Result<()> {
        self.original.verify()?;
        let file = self.original.original.as_ref().expect("verified original");
        let metadata = file.metadata()?;
        if (metadata.atime(), metadata.atime_nsec()) != self.accessed {
            return Err(refuse("read-only original access timestamp changed"));
        }
        if self.exclusive {
            // SAFETY: reassert the lock on this exact retained read-only FD.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
    pub fn lock_exclusive(&mut self) -> io::Result<()> {
        self.verify()?;
        if !matches!(self.original.component.to_bytes(), b"cas.lock" | b"cas-access.lock" | b"writer.lock")
            || self.original.bytes()? != 0 {
            return Err(refuse("read-only empty original coordination file required"));
        }
        // SAFETY: a live read-only original FD; flock changes no file bytes.
        if unsafe { libc::flock(self.original.original.as_ref().expect("verified original").as_raw_fd(),
            libc::LOCK_EX | libc::LOCK_NB) } != 0 { return Err(io::Error::last_os_error()); }
        self.exclusive = true;
        self.verify()
    }
    pub fn read_bounded(&self) -> io::Result<Vec<u8>> {
        self.verify()?;
        let bytes = self.original.read_bounded()?;
        self.verify()?;
        Ok(bytes)
    }
    pub fn key(&self) -> io::Result<super::super::UnixProtectedArtifactKey> { self.verify()?; self.original.key() }
    pub fn parent_key(&self) -> io::Result<super::super::UnixProtectedArtifactKey> { self.verify()?; self.original.parent_key() }
    pub fn bytes(&self) -> io::Result<u64> { self.verify()?; self.original.bytes() }
    pub fn metadata(&self) -> io::Result<PortableMetadataCapture> { self.verify()?; self.original.metadata() }
    pub fn close_retaining(self) -> Result<ClosedUnixOriginalResources, UnixOriginalResourceCloseFailure> {
        let mut close = UnixOriginalCloseAttempt::new();
        if let Err(error) = self.verify() { close.note_error(error); }
        close.append_result(self.original.close_retaining());
        close.finish()
    }
}

impl<'n> OriginalUnixNativeRoot<'n> {
    pub fn observe_file(
        &self,
        name: &str,
        maximum: usize,
        private: bool,
    ) -> io::Result<ObservedUnixNativeFile<'n>> {
        self.verify()?;
        acquire(
            &self.namespace,
            &self.original.original,
            name,
            maximum,
            private,
        )
    }
}
impl<'n> AcquiredUnixChildDirectory<'n> {
    pub fn observe_file(
        &self,
        name: &str,
        maximum: usize,
        private: bool,
    ) -> io::Result<ObservedUnixNativeFile<'n>> {
        self.verify()?;
        acquire(
            &self.namespace,
            &self.original.original,
            name,
            maximum,
            private,
        )
    }
}
impl ObservedUnixNativeFile<'_> {
    /// Read the group from this same retained FD, with the complete captured
    /// file observation checked on both sides. No creator or writer is issued.
    pub fn original_group_id(&self) -> io::Result<u32> {
        self.verify()?;
        let group = self.original.as_ref().ok_or_else(|| refuse("original group observation file absent"))?.metadata()?.gid();
        self.verify()?;
        Ok(group)
    }
    /// Describe the current regular member through this actual retained FD.
    /// This readonly value grants no creator, parent or relocation authority.
    /// The caller supplies its own already authenticated directory membership;
    /// `parent` is intentionally absent from this standalone observation.
    pub fn describe_subtree_member(&self) -> io::Result<super::OriginalUnixSubtreeFileBinding> {
        self.verify()?;
        let actual = observe_fd(self.original.as_ref()
            .ok_or_else(|| refuse("original subtree observed file absent"))?.as_raw_fd())?;
        let parent = self.parent.as_ref().ok_or_else(|| refuse("original subtree observed parent absent"))?;
        let path = parent.path.join(OsStr::new(self.component.to_str()
            .map_err(|_| refuse("original subtree UTF8 observed component"))?));
        let described = super::OriginalUnixSubtreeFileBinding {
            path, identity: (actual.key.device, actual.key.inode, actual.key.uid), parent: None,
            bytes: actual.bytes, mode: actual.mode, links: actual.links,
            modified: (actual.modified_seconds, actual.modified_nanoseconds),
            changed: (actual.changed_seconds, actual.changed_nanoseconds), fresh: false,
        };
        self.verify()?;
        Ok(described)
    }
    /// Synchronize this retained original and its actual original parent. No
    /// bytes are written and no creator is obtained. Errors preserve custody.
    pub fn sync_original_and_parent_until(&self, deadline: std::time::Instant) -> io::Result<()> {
        super::sealed::check_deadline(Some(deadline))?; self.verify()?;
        self.original.as_ref().ok_or_else(|| refuse("original sync file absent"))?.sync_all()?;
        super::sealed::check_deadline(Some(deadline))?;
        self.parent.as_ref().ok_or_else(|| refuse("original sync parent absent"))?
            .directories.last().ok_or_else(|| refuse("original sync parent FD absent"))?.file.sync_all()?;
        super::sealed::check_deadline(Some(deadline))?; self.verify()
    }
    pub(super) fn retention_ancestry(
        &self,
        namespace: &super::namespace::NamespaceLoan<'_>,
        root: &AnchoredParent,
        relative: &str,
    ) -> io::Result<()> {
        self.verify()?;
        if !self.namespace.same_original(namespace) {
            return Err(refuse("retention member has a different original namespace"));
        }
        retention_ancestry(
            self.parent.as_ref().ok_or_else(|| refuse("retention member parent closed"))?,
            &self.component, root, relative,
        )
    }
    pub fn held_ancestor_descriptors(&self) -> io::Result<usize> {
        self.verify()?;
        Ok(self.parent.as_ref().ok_or_else(||refuse("original file parent absent"))?.directories.len())
    }
    /// Reports both the callback and actual original verification. Callers
    /// which own a terminal protocol must preserve both failures.
    pub fn with_scoped_reader_terminal<T, E>(&self, start: u64, length: u64,
        read: impl FnOnce(&mut dyn std::io::Read) -> Result<T, E>) -> io::Result<(Result<T, E>, io::Result<()>)> {
        self.verify()?;
        let mut reader = super::streaming::ScopedOriginalReader::new(
            self.original.as_ref().expect("verified original reader"), start, length)?;
        let result = read(&mut reader);
        Ok((result, self.verify()))
    }
    pub fn with_scoped_reader<T, E: From<io::Error>>(&self, start: u64, length: u64,
        read: impl FnOnce(&mut dyn std::io::Read) -> Result<T, E>) -> Result<T, E> {
        self.verify()?;
        let mut reader = super::streaming::ScopedOriginalReader::new(
            self.original.as_ref().expect("verified original reader"), start, length)?;
        let result = read(&mut reader);
        let verified = self.verify();
        match result { Err(error) => Err(error), Ok(value) => { verified?; Ok(value) } }
    }
    pub fn exchange_with(&mut self, other: &mut super::SealedUnixNativeFile<'_>) -> io::Result<()> {
        self.verify()?; other.verify()?;
        let (first, second) = super::file_relocation::exchange(&self.namespace,
            self.original.as_ref().ok_or_else(|| refuse("original exchange file absent"))?,
            self.parent.as_mut().ok_or_else(|| refuse("original exchange parent absent"))?, &mut self.component, self.captured,
            &other.original.namespace, &other.original.original.file, &mut other.original.original.parent,
            &mut other.original.original.component, other.captured)?;
        self.captured = first; other.captured = second;
        self.verify()?; other.verify()
    }
    /// Exchange two exact already observed originals. This creates no file and
    /// grants no authority from a description: both same-namespace FD/slot
    /// bindings are rechecked by the native primitive, which syncs both parents.
    pub fn exchange_with_observed(&mut self, other: &mut ObservedUnixNativeFile<'_>) -> io::Result<()> {
        self.verify()?; other.verify()?;
        let (first, second) = super::file_relocation::exchange(&self.namespace,
            self.original.as_ref().ok_or_else(|| refuse("original exchange file absent"))?,
            self.parent.as_mut().ok_or_else(|| refuse("original exchange parent absent"))?, &mut self.component, self.captured,
            &other.namespace, other.original.as_ref().ok_or_else(|| refuse("second original exchange file absent"))?,
            other.parent.as_mut().ok_or_else(|| refuse("second original exchange parent absent"))?, &mut other.component, other.captured)?;
        self.captured = first; other.captured = second;
        self.verify()?; other.verify()
    }
    pub fn relocate_to_root(&mut self, target: &OriginalUnixNativeRoot<'_>, name: &str) -> io::Result<()> {
        let (namespace, parent) = target.relocation_parent()?;
        self.relocate(namespace, parent, name)
    }
    pub fn relocate_to_directory(&mut self, target: &AcquiredUnixChildDirectory<'_>, name: &str) -> io::Result<()> {
        let (namespace, parent) = target.relocation_parent()?;
        self.relocate(namespace, parent, name)
    }
    fn relocate(&mut self, namespace: &NamespaceLoan<'_>, target: &Arc<AnchoredParent>, name: &str) -> io::Result<()> {
        self.verify()?;
        self.captured = super::file_relocation::relocate(&self.namespace,
            self.original.as_ref().ok_or_else(|| refuse("original relocation file absent"))?,
            self.parent.as_mut().ok_or_else(|| refuse("original relocation parent absent"))?,
            &mut self.component, self.captured, namespace, target, name)?;
        self.verify()
    }
    /// End an old polling observation after external edits. This proves only
    /// descriptor closure, never that its former path/content is unchanged.
    pub fn end_observation(
        mut self,
    ) -> Result<ClosedUnixOriginalResources, UnixOriginalResourceCloseFailure> {
        let mut close = UnixOriginalCloseAttempt::new();
        if let Err(error) = self.namespace.verify_current() {
            close.note_error(error);
        }
        if let Some(original) = self.original.take() {
            close.close_file(original);
        }
        if let Some(parent) = self.parent.take() {
            if let Ok(parent) = Arc::try_unwrap(parent) {
                parent.close_into_attempt(&mut close);
            }
        }
        close.finish()
    }
    pub fn verify(&self) -> io::Result<()> {
        self.namespace.verify_current()?;
        let parent = self
            .parent
            .as_ref()
            .ok_or_else(|| refuse("original Unix observation parent closed"))?;
        parent.verify()?;
        let original = self
            .original
            .as_ref()
            .ok_or_else(|| refuse("original Unix observation closed"))?;
        let actual = observe_fd(original.as_raw_fd())?;
        verify_file(actual, self.private, self.maximum)?;
        if actual != self.captured
            || observe_slot(parent.fd()?, &self.component)? != actual
            || mount_identity::mount_id(original.as_raw_fd())?
                != mount_identity::slot_mount_id(parent.fd()?, &self.component)?
            || crate::capture_portable_file_metadata(original)? != self.metadata
        {
            return Err(refuse(
                "actual Unix observed file content/metadata capture changed",
            ));
        }
        Ok(())
    }
    pub fn read_bounded(&self) -> io::Result<Vec<u8>> {
        self.verify()?;
        let length = usize::try_from(self.captured.bytes)
            .map_err(|_| refuse("observed Unix file length"))?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| refuse("observed Unix file allocation"))?;
        bytes.resize(length, 0);
        self.original
            .as_ref()
            .expect("verified actual observation")
            .read_exact_at(&mut bytes, 0)?;
        self.verify()?;
        Ok(bytes)
    }
    /// Read the same observed original with one unchanged caller deadline.
    /// Filesystem calls are cooperative and never replace actual typed close.
    pub fn read_bounded_until(&self, deadline: std::time::Instant) -> io::Result<Vec<u8>> {
        super::sealed::check_deadline(Some(deadline))?;
        self.verify()?;
        super::sealed::check_deadline(Some(deadline))?;
        let length = usize::try_from(self.captured.bytes)
            .map_err(|_| refuse("observed Unix file length"))?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(length)
            .map_err(|_| refuse("observed Unix file allocation"))?;
        bytes.resize(length, 0);
        let file = self.original.as_ref().expect("verified actual observation");
        let mut offset = 0u64;
        for part in bytes.chunks_mut(64 * 1024) {
            let count = crate::unix_descriptor_io::read_until_eof_until(file, part, offset, deadline)?;
            if count != part.len() {
                return Err(refuse("observed Unix original ended early"));
            }
            offset += count as u64;
        }
        self.verify()?;
        super::sealed::check_deadline(Some(deadline))?;
        Ok(bytes)
    }
    pub fn metadata(&self) -> io::Result<PortableMetadataCapture> {
        self.verify()?;
        Ok(self.metadata)
    }
    pub fn key(&self) -> io::Result<super::super::UnixProtectedArtifactKey> {
        self.verify()?;
        Ok(self.captured.key)
    }
    pub fn parent_key(&self) -> io::Result<super::super::UnixProtectedArtifactKey> {
        self.verify()?;
        self.parent
            .as_ref()
            .expect("verified original observation parent")
            .key()
    }
    pub fn bytes(&self) -> io::Result<u64> {
        self.verify()?;
        Ok(self.captured.bytes)
    }
    pub fn close_retaining(
        mut self,
    ) -> Result<ClosedUnixOriginalResources, UnixOriginalResourceCloseFailure> {
        let mut close = UnixOriginalCloseAttempt::new();
        if let Err(error) = self.verify() {
            close.note_error(error);
        }
        if let Some(original) = self.original.take() {
            close.close_file(original);
        }
        if let Some(parent) = self.parent.take() {
            if let Ok(parent) = Arc::try_unwrap(parent) {
                parent.close_into_attempt(&mut close);
            }
        }
        close.finish()
    }
}

// Both arguments are live retained ancestor chains, not reported keys. The
// root itself is separately required to be the exact parent borrowed by VFS.
pub(super) fn retention_ancestry(
    parent: &AnchoredParent, name: &CString, root: &AnchoredParent, relative: &str,
) -> io::Result<()> {
    parent.verify()?;
    root.verify()?;
    let parts: Vec<_> = relative.split('/').collect();
    if parts.is_empty() || parts.len() > 64 || parts.iter().any(|p| component(OsStr::new(p)).is_err())
        || name.to_bytes() != parts.last().expect("nonempty member path").as_bytes()
        || parent.directories.len() != root.directories.len() + parts.len() - 1
    {
        return Err(refuse("retention member relative ancestry differs"));
    }
    for (actual, original) in parent.directories.iter().zip(&root.directories) {
        // fstat and mount observations are obtained from both still held FDs.
        if observe_fd(actual.file.as_raw_fd())? != observe_fd(original.file.as_raw_fd())?
            || mount_identity::mount_id(actual.file.as_raw_fd())?
                != mount_identity::mount_id(original.file.as_raw_fd())?
            || actual.component != original.component
        {
            return Err(refuse("retention member is outside the original held root"));
        }
    }
    for (ancestor, part) in parent.directories[root.directories.len()..].iter().zip(&parts) {
        if ancestor.component.as_ref().map(|n| n.to_bytes()) != Some(part.as_bytes()) {
            return Err(refuse("retention member actual component differs"));
        }
    }
    parent.verify()?;
    root.verify()
}

impl super::SealedUnixNativeFile<'_> {
    pub(super) fn retention_ancestry(
        &self, namespace: &super::namespace::NamespaceLoan<'_>, root: &AnchoredParent, relative: &str,
    ) -> io::Result<()> {
        self.verify()?;
        if !self.original.namespace.same_original(namespace) {
            return Err(refuse("retention creator has a different original namespace"));
        }
        retention_ancestry(&self.original.original.parent, &self.original.original.component, root, relative)
    }

    /// Read the same sealed creator; this does not acquire another descriptor.
    pub fn read_retention_member(&self) -> io::Result<Vec<u8>> {
        self.verify()?;
        let length = usize::try_from(self.bytes()?).map_err(|_| refuse("retention creator length"))?;
        if length == 0 || length > 4 * 1024 * 1024 {
            return Err(refuse("bounded nonempty retention creator required"));
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(length).map_err(|_| refuse("retention creator allocation"))?;
        bytes.resize(length, 0);
        self.original.original.file.read_exact_at(&mut bytes, 0)?;
        self.verify()?;
        Ok(bytes)
    }
}

impl Drop for ObservedUnixNativeFile<'_> {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            // Cancellation preserves the complete actual prefix; it never
            // turns an implicit close into a positive terminal witness.
            let _ = Box::leak(Box::new((
                original,
                self.parent.take(),
                self.namespace.clone(),
            )));
        }
    }
}

impl<'n> ObservedUnixNativeFile<'n> {
    pub(super) fn cas_disposal_parts(&self) -> io::Result<(
        &NamespaceLoan<'n>, &Arc<AnchoredParent>, &CString, &File, FileObservation,
    )> {
        Ok((&self.namespace,
            self.parent.as_ref().ok_or_else(|| refuse("original CAS observation parent closed"))?,
            &self.component,
            self.original.as_ref().ok_or_else(|| refuse("original CAS observation closed"))?,
            self.captured))
    }
}
