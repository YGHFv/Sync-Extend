//! Ordered content and projected metadata on the same actual original creator.
use super::super::{
    observe_fd, refuse, ClosedUnixOriginalResources, FileObservation, UnixOriginalCloseAttempt,
    UnixOriginalResourceCloseFailure, UnixProtectedArtifactKey,
};
use super::FreshUnixNativeFile;
use crate::{CapturedFileMetadata, PortableMetadataCapture};
use std::{io, os::fd::AsRawFd, time::Instant};

pub(super) fn check_deadline(deadline: Option<Instant>) -> io::Result<()> {
    if deadline.is_some_and(|end| Instant::now() >= end) {
        return Err(refuse("original Unix file absolute deadline"));
    }
    Ok(())
}

pub struct SealedUnixNativeFile<'namespace> {
    pub(super) original: FreshUnixNativeFile<'namespace>,
    pub(super) captured: FileObservation,
    pub(super) metadata: PortableMetadataCapture,
}

pub struct UnixNativeFileSealFailure<'namespace> {
    pub error: io::Error,
    pub original: Option<FreshUnixNativeFile<'namespace>>,
}

impl std::fmt::Debug for UnixNativeFileSealFailure<'_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("UnixNativeFileSealFailure")
            .field("error", &self.error)
            .field("original_retained", &self.original.is_some())
            .finish()
    }
}

impl Drop for UnixNativeFileSealFailure<'_> {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            let _ = Box::leak(Box::new(original));
        }
    }
}

impl<'namespace> FreshUnixNativeFile<'namespace> {
    /// Preflight all ordered input lengths before the first write; zero-length
    /// files are valid. Any failed prefix remains attempted on this creator.
    pub fn write_ordered_and_sync(&mut self, chunks: &[&[u8]]) -> io::Result<()> {
        self.write_ordered_and_sync_inner(chunks, None)
    }

    /// Cooperative checks use the caller's unchanged absolute end. A failed
    /// write retains the attempted prefix on this same creator.
    pub fn write_ordered_and_sync_until(
        &mut self,
        chunks: &[&[u8]],
        deadline: Instant,
    ) -> io::Result<()> {
        self.write_ordered_and_sync_inner(chunks, Some(deadline))
    }
    fn write_ordered_and_sync_inner(
        &mut self,
        chunks: &[&[u8]],
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        check_deadline(deadline)?;
        self.verify()?;
        let mut total = 0u64;
        for chunk in chunks {
            check_deadline(deadline)?;
            total = total
                .checked_add(chunk.len() as u64)
                .filter(|total| *total <= self.maximum)
                .ok_or_else(|| refuse("bounded ordered original Unix file bytes"))?;
        }
        if self.original.write_attempted || self.original.file.metadata()?.len() != 0 {
            return Err(refuse("fresh empty unattempted Unix creator required"));
        }
        self.original.write_attempted = true;
        let mut offset = 0;
        for chunk in chunks {
            check_deadline(deadline)?;
            for part in chunk.chunks(64 * 1024) {
                check_deadline(deadline)?;
                match deadline {
                    Some(end) => crate::unix_descriptor_io::write_all_until(
                        &self.original.file,
                        part,
                        offset,
                        end,
                    )?,
                    None => {
                        crate::unix_descriptor_io::write_all(&self.original.file, part, offset)?
                    }
                }
                check_deadline(deadline)?;
            offset += part.len() as u64;
        }
        }
        check_deadline(deadline)?;
        self.original.file.sync_all()?;
        check_deadline(deadline)?;
        self.original
            .parent
            .directories
            .last()
            .expect("actual original parent")
            .file
            .sync_all()?;
        check_deadline(deadline)?;
        self.verify_ordered_bytes_inner(chunks, deadline)
    }

    pub fn verify_ordered_bytes(&self, chunks: &[&[u8]]) -> io::Result<()> {
        self.verify_ordered_bytes_inner(chunks, None)
    }
    pub fn verify_ordered_bytes_until(
        &self,
        chunks: &[&[u8]],
        deadline: Instant,
    ) -> io::Result<()> {
        self.verify_ordered_bytes_inner(chunks, Some(deadline))
    }
    fn verify_ordered_bytes_inner(
        &self,
        chunks: &[&[u8]],
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        check_deadline(deadline)?;
        self.verify()?;
        let before = observe_fd(self.original.file.as_raw_fd())?;
        let mut offset = 0u64;
        let mut buffer = [0u8; 64 * 1024];
        for chunk in chunks {
            check_deadline(deadline)?;
            for part in chunk.chunks(buffer.len()) {
                check_deadline(deadline)?;
                if offset
                    .checked_add(part.len() as u64)
                    .is_none_or(|end| end > self.maximum)
                {
                    return Err(refuse("bounded original content verification"));
                }
                let read = match deadline {
                    Some(end) => crate::unix_descriptor_io::read_until_eof_until(
                        &self.original.file,
                        &mut buffer[..part.len()],
                        offset,
                        end,
                    )?,
                    None => crate::unix_descriptor_io::read_until_eof(
                    &self.original.file,
                    &mut buffer[..part.len()],
                    offset,
                    )?,
                };
                check_deadline(deadline)?;
                if read != part.len() || buffer[..read] != *part {
                    return Err(refuse("actual original Unix ordered contents differ"));
                }
                offset += read as u64;
            }
        }
        if before.bytes != offset || observe_fd(self.original.file.as_raw_fd())? != before {
            return Err(refuse(
                "actual original Unix content length/capture changed",
            ));
        }
        self.verify()?;
        check_deadline(deadline)
    }

    pub fn seal_projected_metadata(
        self,
        chunks: &[&[u8]],
        metadata: Option<&CapturedFileMetadata>,
    ) -> Result<SealedUnixNativeFile<'namespace>, UnixNativeFileSealFailure<'namespace>> {
        self.seal_projected_metadata_inner(chunks, metadata, None)
    }
    pub fn seal_projected_metadata_until(
        self,
        chunks: &[&[u8]],
        metadata: Option<&CapturedFileMetadata>,
        deadline: Instant,
    ) -> Result<SealedUnixNativeFile<'namespace>, UnixNativeFileSealFailure<'namespace>> {
        self.seal_projected_metadata_inner(chunks, metadata, Some(deadline))
    }
    fn seal_projected_metadata_inner(
        self,
        chunks: &[&[u8]],
        metadata: Option<&CapturedFileMetadata>,
        deadline: Option<Instant>,
    ) -> Result<SealedUnixNativeFile<'namespace>, UnixNativeFileSealFailure<'namespace>> {
        let checked = (|| -> io::Result<_> {
            check_deadline(deadline)?;
            if !self.original.write_attempted {
                return Err(refuse("original Unix content write was not attempted"));
            }
            self.verify_ordered_bytes_inner(chunks, deadline)?;
            if let Some(metadata) = metadata {
                check_deadline(deadline)?;
                crate::apply_portable_file_metadata(&self.original.file, metadata)?;
                check_deadline(deadline)?;
                self.original.file.sync_all()?;
                check_deadline(deadline)?;
            }
            let captured = observe_fd(self.original.file.as_raw_fd())?;
            let metadata = crate::capture_portable_file_metadata(&self.original.file)?;
            self.verify_ordered_bytes_inner(chunks, deadline)?;
            if observe_fd(self.original.file.as_raw_fd())? != captured {
                return Err(refuse("original Unix metadata changed while sealing"));
            }
            check_deadline(deadline)?;
            Ok((captured, metadata))
        })();
        match checked {
            Ok((captured, metadata)) => Ok(SealedUnixNativeFile {
                original: self,
                captured,
                metadata,
            }),
            Err(error) => Err(UnixNativeFileSealFailure {
                error,
                original: Some(self),
            }),
        }
    }
}

impl SealedUnixNativeFile<'_> {
    /// Synchronize this same sealed file and its retained original parent.
    /// No bytes are written and no new creator or observation is obtained.
    pub fn sync_original_and_parent_until(&self, deadline: Instant) -> io::Result<()> {
        check_deadline(Some(deadline))?;
        self.verify()?;
        check_deadline(Some(deadline))?;
        self.original.original.file.sync_all()?;
        check_deadline(Some(deadline))?;
        self.original.original.parent.directories.last()
            .ok_or_else(|| refuse("sealed original sync parent FD absent"))?
            .file.sync_all()?;
        check_deadline(Some(deadline))?;
        self.verify()?;
        check_deadline(Some(deadline))
    }
    pub fn exchange_with(&mut self, other: &mut SealedUnixNativeFile<'_>) -> io::Result<()> {
        self.verify()?; other.verify()?;
        let (first, second) = super::file_relocation::exchange(
            &self.original.namespace, &self.original.original.file, &mut self.original.original.parent,
            &mut self.original.original.component, self.captured,
            &other.original.namespace, &other.original.original.file, &mut other.original.original.parent,
            &mut other.original.original.component, other.captured)?;
        self.captured = first; other.captured = second;
        self.verify()?; other.verify()
    }
    pub fn relocate_to_root(&mut self, target: &super::OriginalUnixNativeRoot<'_>, name: &str) -> io::Result<()> {
        let (namespace, parent) = target.relocation_parent()?;
        self.relocate(namespace, parent, name)
    }
    pub fn relocate_to_directory(&mut self, target: &super::AcquiredUnixChildDirectory<'_>, name: &str) -> io::Result<()> {
        let (namespace, parent) = target.relocation_parent()?;
        self.relocate(namespace, parent, name)
    }
    fn relocate(&mut self, namespace: &super::namespace::NamespaceLoan<'_>, target: &std::sync::Arc<super::super::AnchoredParent>, name: &str) -> io::Result<()> {
        self.verify()?;
        self.captured = super::file_relocation::relocate(&self.original.namespace,
            &self.original.original.file, &mut self.original.original.parent,
            &mut self.original.original.component, self.captured, namespace, target, name)?;
        self.verify()
    }
    pub fn read_bounded(&self) -> io::Result<Vec<u8>> {
        self.verify()?;
        let length = usize::try_from(self.captured.bytes).map_err(|_| refuse("sealed native read length"))?;
        if length > 32 * 1024 * 1024 { return Err(refuse("sealed native read capacity")); }
        let mut bytes = vec![0; length];
        if crate::unix_descriptor_io::read_until_eof(&self.original.original.file, &mut bytes, 0)? != length {
            return Err(refuse("sealed native original read truncated"));
        }
        self.verify()?;
        Ok(bytes)
    }
    /// Explicitly end a superseded worktree observation for polling. This is
    /// only an actual descriptor terminal, not proof that content is unchanged.
    pub fn end_observation(
        self,
    ) -> Result<ClosedUnixOriginalResources, UnixOriginalResourceCloseFailure> {
        let mut close = UnixOriginalCloseAttempt::new();
        if let Err(error) = self.original.namespace.verify_current() {
            close.note_error(error);
        }
        close.close_file(self.original.original.file);
        if let Ok(parent) = std::sync::Arc::try_unwrap(self.original.original.parent) {
            parent.close_into_attempt(&mut close);
        }
        close.finish()
    }
    pub fn verify(&self) -> io::Result<()> {
        self.original.verify()?;
        if observe_fd(self.original.original.file.as_raw_fd())? != self.captured
            || crate::capture_portable_file_metadata(&self.original.original.file)? != self.metadata
        {
            return Err(refuse("sealed original Unix file complete capture differs"));
        }
        Ok(())
    }
    pub fn verify_ordered_bytes(&self, chunks: &[&[u8]]) -> io::Result<()> {
        self.verify()?;
        self.original.verify_ordered_bytes(chunks)?;
        self.verify()
    }
    pub fn verify_ordered_bytes_until(
        &self,
        chunks: &[&[u8]],
        deadline: Instant,
    ) -> io::Result<()> {
        check_deadline(Some(deadline))?;
        self.verify()?;
        self.original.verify_ordered_bytes_until(chunks, deadline)?;
        self.verify()?;
        check_deadline(Some(deadline))
    }

    pub fn held_ancestor_descriptors(&self) -> io::Result<usize> {
        self.verify()?;
        Ok(self.original.original.parent.directories.len())
    }
    pub fn key(&self) -> io::Result<UnixProtectedArtifactKey> {
        self.verify()?;
        Ok(self.captured.key)
    }
    pub fn parent_key(&self) -> io::Result<UnixProtectedArtifactKey> {
        self.verify()?;
        self.original.original.parent_key()
    }
    pub fn metadata(&self) -> io::Result<PortableMetadataCapture> {
        self.verify()?;
        Ok(self.metadata)
    }
    pub fn bytes(&self) -> io::Result<u64> {
        self.verify()?;
        Ok(self.captured.bytes)
    }
    pub fn close_retaining(
        self,
    ) -> Result<ClosedUnixOriginalResources, UnixOriginalResourceCloseFailure> {
        let mut close = UnixOriginalCloseAttempt::new();
        if let Err(error) = self.verify() {
            close.note_error(error);
        }
        close.append_result(self.original.close_retaining());
        close.finish()
    }
}

impl<'n> SealedUnixNativeFile<'n> {
    pub(super) fn cas_disposal_parts(&self) -> io::Result<(
        &super::namespace::NamespaceLoan<'n>, &std::sync::Arc<super::super::AnchoredParent>,
        &std::ffi::CString, &std::fs::File, FileObservation,
    )> {
        Ok((&self.original.namespace, &self.original.original.parent,
            &self.original.original.component, &self.original.original.file, self.captured))
    }
}
