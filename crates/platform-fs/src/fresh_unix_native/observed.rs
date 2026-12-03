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
    os::{fd::AsRawFd, unix::fs::FileExt},
    sync::Arc,
};

pub struct ObservedUnixNativeFile<'namespace> {
    namespace: NamespaceLoan<'namespace>,
    parent: Option<Arc<AnchoredParent>>,
    component: CString,
    original: Option<File>,
    captured: FileObservation,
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
    namespace.verify_current()?;
    parent.verify()?;
    let name = component(OsStr::new(name))?;
    let original = open_child(parent.fd()?, &name, libc::O_RDONLY | libc::O_NONBLOCK)?;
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
            return Err(close
                .finish()
                .err()
                .expect("original observation first error")
                .retain_and_report());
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
