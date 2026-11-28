//! Same original writer crosses one rename, restores its already checked
//! metadata, syncs and verifies before the actual writer can be sealed.
use super::super::{LockedDirectory, LockedDirectoryMutation, key, regular};
use super::{OriginalFileSealFailure, OwnedFileCreation, SealedOriginalFile};
use crate::{FileKey, WindowsOriginalCloseAttempt};
use std::{cell::RefCell, io, path::Path};

pub struct OriginalPublishedFileWriter {
    original: Option<OwnedFileCreation>,
    metadata: crate::PortableMetadataCapture,
    current_path: std::path::PathBuf,
    first_verification_error: RefCell<Option<io::Error>>,
}
pub struct OriginalWriterPublicationFailure {
    pub error: io::Error,
    pub native_rename_succeeded: bool,
    original: Option<OwnedFileCreation>,
    current_path: std::path::PathBuf,
}
impl OriginalWriterPublicationFailure {
    /// Describes this actual terminal owner's current slot, not CREATE lineage.
    pub fn current_path(&self) -> &Path {
        &self.current_path
    }
    pub fn close_into_attempt(mut self, terminal: &mut WindowsOriginalCloseAttempt) {
        terminal.note_error_retaining(std::mem::replace(
            &mut self.error,
            io::Error::other("original publication failure transferred to terminal"),
        ));
        if let Some(original) = self.original.take() {
            original.close_into_attempt(terminal);
        }
    }
}
impl OriginalPublishedFileWriter {
    fn original(&self) -> &OwnedFileCreation {
        self.original
            .as_ref()
            .expect("actual published original writer")
    }
    fn reader(&self) -> &std::fs::File {
        self.original().reader()
    }
    pub fn key(&self) -> io::Result<FileKey> {
        self.verify()?;
        self.original().original_creation()?.key()
    }
    pub fn parent_key(&self) -> io::Result<FileKey> {
        self.verify()?;
        self.original().original_creation()?.parent_key()
    }
    pub fn created_component(&self) -> &str {
        &self.original().created_component
    }
    pub fn current_path(&self) -> &Path {
        &self.current_path
    }
    pub fn metadata(&self) -> io::Result<std::fs::Metadata> {
        self.verify()?;
        self.reader().metadata()
    }
    pub fn portable_metadata(&self) -> io::Result<crate::PortableMetadataCapture> {
        self.verify()?;
        crate::capture_portable_file_metadata(self.reader())
    }
    pub fn matches_path(&self, path: &Path) -> io::Result<bool> {
        self.verify()?;
        super::super::regular_file_matches_path(self.reader(), path)
    }
    /// Both results must be handled independently. The callback never sees a
    /// File/raw HANDLE, and a failed post-check permanently poisons this writer.
    /// The original post-check error remains owned here until actual terminal;
    /// its reporting copy cannot replace or discard that original error.
    pub fn with_original_reader_terminal<T, E>(
        &self,
        maximum: u64,
        inspect: impl FnOnce(&mut super::OriginalHandleReader<'_>) -> Result<T, E>,
    ) -> io::Result<(Result<T, E>, io::Result<()>)> {
        self.verify()?;
        let mut reader = super::original_reader(self.reader(), maximum)?;
        let result = inspect(&mut reader);
        Ok((result, self.verify()))
    }
    pub fn verify(&self) -> io::Result<()> {
        if let Some(error) = self.first_verification_error.borrow().as_ref() {
            return Err(report_error(error));
        }
        let result = self.verify_original_state();
        if let Err(error) = result {
            let report = report_error(&error);
            *self.first_verification_error.borrow_mut() = Some(error);
            return Err(report);
        }
        Ok(())
    }
    fn verify_original_state(&self) -> io::Result<()> {
        self.original().original_creation()?.verify()?;
        if !super::super::regular_file_matches_path(self.reader(), &self.current_path)?
            || !super::super::directory_matches_path(
                &self.original().parent,
                self.current_path
                    .parent()
                    .ok_or_else(|| super::super::invalid("published writer current parent"))?,
            )?
            || crate::capture_portable_file_metadata(self.reader())? != self.metadata
        {
            return Err(super::super::invalid(
                "published original writer metadata changed",
            ));
        }
        Ok(())
    }
    /// Actual DuplicateHandle reduction and original writable CloseHandle;
    /// the same historical CREATE remains the lineage, never the new name.
    pub fn seal_retaining(mut self) -> Result<SealedOriginalFile, OriginalFileSealFailure> {
        if let Err(report) = self.verify() {
            let error = self
                .first_verification_error
                .get_mut()
                .take()
                .unwrap_or(report);
            return Err(OriginalFileSealFailure {
                error,
                original: super::OriginalFileSealFailureState::Creator(
                    self.original.take().expect("actual failed writer"),
                ),
            });
        }
        self.original
            .take()
            .expect("verified original writer")
            .seal_original_retaining()
    }
    pub fn close_into_attempt(mut self, terminal: &mut WindowsOriginalCloseAttempt) {
        if let Some(error) = self.first_verification_error.get_mut().take() {
            terminal.note_error_retaining(error);
        }
        if let Some(original) = self.original.take() {
            original.close_into_attempt(terminal);
        }
    }
}
impl Drop for OriginalPublishedFileWriter {
    fn drop(&mut self) {
        if let Some(error) = self.first_verification_error.get_mut().take() {
            let _ = Box::leak(Box::new(error));
        }
        if let Some(original) = self.original.take() {
            let _ = Box::leak(Box::new(original));
        }
    }
}
impl Drop for OriginalWriterPublicationFailure {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            let error = std::mem::replace(
                &mut self.error,
                io::Error::other("original publication failure retained"),
            );
            let _ = Box::leak(Box::new((error, original)));
        }
    }
}
impl OwnedFileCreation {
    pub fn publish_original_writer_within_parent(
        self,
        parent: &LockedDirectory,
        parent_path: &Path,
        name: &str,
    ) -> Result<OriginalPublishedFileWriter, OriginalWriterPublicationFailure> {
        self.publish_original_writer(&parent.file, parent_path, name)
    }
    pub fn publish_original_writer_within_mutation_parent(
        self,
        parent: &LockedDirectoryMutation,
        parent_path: &Path,
        name: &str,
    ) -> Result<OriginalPublishedFileWriter, OriginalWriterPublicationFailure> {
        self.publish_original_writer(&parent.file, parent_path, name)
    }
    fn publish_original_writer(
        mut self,
        parent: &std::fs::File,
        parent_path: &Path,
        name: &str,
    ) -> Result<OriginalPublishedFileWriter, OriginalWriterPublicationFailure> {
        use std::os::windows::fs::MetadataExt;
        let mut native_rename_succeeded = false;
        let mut current_path = parent_path.join(&self.created_component);
        let result = (|| -> io::Result<crate::PortableMetadataCapture> {
            self.original_creation()?.verify()?;
            regular(parent, true)?;
            super::super::require_case_insensitive(parent)?;
            if key(parent)? != self.original_parent_key
                || !super::super::directory_matches_path(parent, parent_path)?
                || !super::super::regular_file_matches_path(
                    self.reader(),
                    &parent_path.join(&self.created_component),
                )?
            {
                return Err(super::super::invalid(
                    "original writer publication exact CREATE slot",
                ));
            }
            let parent_birth = parent.metadata()?.creation_time();
            let expected = crate::capture_portable_file_metadata(self.reader())?;
            let length = self.reader().metadata()?.len();
            super::rename_original_component(self.reader(), None, name)?;
            native_rename_succeeded = true;
            current_path = parent_path.join(name);
            let verify_slot = |original: &OwnedFileCreation| -> io::Result<()> {
                original.original_creation()?.verify()?;
                if key(parent)? != original.original_parent_key
                    || parent.metadata()?.creation_time() != parent_birth
                    || !super::super::directory_matches_path(parent, parent_path)?
                    || !super::super::regular_file_matches_path(
                        original.reader(),
                        &parent_path.join(name),
                    )?
                    || original.reader().metadata()?.len() != length
                {
                    return Err(super::super::invalid(
                        "published original writer identity or slot changed",
                    ));
                }
                Ok(())
            };
            verify_slot(&self)?;
            // NTFS tunneling may change creation time on this same file object.
            // The original CREATE still has actual WRITE_ATTRIBUTES and data
            // sync rights. Apply only the captured, pre-publication metadata.
            crate::apply_portable_file_metadata(self.reader(), &expected.metadata)?;
            self.writer().sync_all()?;
            verify_slot(&self)?;
            if crate::capture_portable_file_metadata(self.reader())? != expected {
                return Err(super::super::invalid(
                    "published original writer complete metadata differs",
                ));
            }
            Ok(expected)
        })();
        match result {
            Ok(metadata) => Ok(OriginalPublishedFileWriter {
                original: Some(self),
                metadata,
                current_path,
                first_verification_error: RefCell::new(None),
            }),
            Err(error) => Err(OriginalWriterPublicationFailure {
                error,
                native_rename_succeeded,
                original: Some(self),
                current_path,
            }),
        }
    }
}

fn report_error(error: &io::Error) -> io::Error {
    error.raw_os_error().map_or_else(
        || io::Error::new(error.kind(), error.to_string()),
        io::Error::from_raw_os_error,
    )
}
