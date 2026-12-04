use super::{
    directory_create::{create_new_child, NewChildKind},
    key, regular, rename_no_replace, request_delete_on_close, LockedDirectory,
    LockedDirectoryMutation,
};
use crate::FileKey;
use std::{fs::File, io, path::Path};

#[path = "owned_file/writer_publication.rs"]
mod writer_publication;
pub use writer_publication::{OriginalPublishedFileWriter, OriginalWriterPublicationFailure};

/// Original newly created READ|WRITE|DELETE file handle with no shared opens.
/// Native success is not durable restart-safe ownership; callers journal intent
/// before creation and the full identity before publication. Errors preserve
/// possible orphans, never clean up or adopt another pathname occupant.
/// Sharing does not prevent hard-link creation; independently recheck link count
/// before and after action boundaries. No external alias-free proof is implied.
pub struct OwnedFileCreation {
    file: File,
    parent: File,
    original_key: FileKey,
    original_parent_key: FileKey,
    created_component: String,
}

/// Borrowed provenance from an actual exclusive native CREATE, not a reopened
/// pathname, immutable-content receipt, current-slot witness or Journal grant.
/// No public constructor, cloning or deserialization can mint this proof.
pub struct OriginalFileCreation<'a> {
    creator: &'a OwnedFileCreation,
}

impl OriginalFileCreation<'_> {
    pub fn key(&self) -> io::Result<FileKey> {
        self.verify()?;
        Ok(self.creator.original_key)
    }

    pub fn parent_key(&self) -> io::Result<FileKey> {
        self.verify()?;
        Ok(self.creator.original_parent_key)
    }

    /// Historical name used by CREATE; a later rename does not make this a
    /// claim that the original pathname still identifies the created file.
    pub fn created_component(&self) -> &str {
        &self.creator.created_component
    }

    pub fn verify(&self) -> io::Result<()> {
        regular(&self.creator.file, false)?;
        regular(&self.creator.parent, true)?;
        if key(&self.creator.file)? != self.creator.original_key
            || key(&self.creator.parent)? != self.creator.original_parent_key
        {
            return Err(super::invalid("original creator lineage changed"));
        }
        Ok(())
    }
}

fn create(parent: &File, name: &str) -> io::Result<OwnedFileCreation> {
    let original_parent_key = key(parent)?;
    let file = create_new_child(parent, name, NewChildKind::File)?;
    let original_key = key(&file)?;
    let created = OwnedFileCreation {
        file,
        parent: parent.try_clone()?,
        original_key,
        original_parent_key,
        created_component: name.into(),
    };
    created.original_creation()?.verify()?;
    Ok(created)
}

impl LockedDirectory {
    /// Create one new file through this exact retained real NTFS parent.
    pub fn create_new_file(&self, name: &str) -> io::Result<OwnedFileCreation> {
        create(&self.file, name)
    }

    /// Kernel lifetime begins at exclusive CREATE, before any application code.
    pub fn create_request_file(&self, name: &str) -> io::Result<OwnedFileCreation> {
        let original_parent_key = key(&self.file)?;
        let file = super::directory_create::create_request_file(&self.file, name)?;
        let original_key = key(&file)?;
        let created = OwnedFileCreation {
            file,
            parent: self.file.try_clone()?,
            original_key,
            original_parent_key,
            created_component: name.into(),
        };
        created.original_creation()?.verify()?;
        Ok(created)
    }
}

impl LockedDirectoryMutation {
    /// Create one new file through the original live owned parent handle.
    pub fn create_new_file(&self, name: &str) -> io::Result<OwnedFileCreation> {
        create(&self.file, name)
    }
}

impl OwnedFileCreation {
    /// Consume the actual CREATE file and its actual retained parent. This
    /// terminal grants no creator, replacement object, or pathname authority.
    pub fn close_into_attempt(self, attempt: &mut crate::WindowsOriginalCloseAttempt) {
        attempt.close_file(self.file);
        attempt.close_file(self.parent);
    }

    /// Retains both original handles for the entire lifetime of the proof.
    /// The creator remains writable; callers must separately close content and
    /// durably bind the proof to their exact transaction before native effects.
    pub fn original_creation(&self) -> io::Result<OriginalFileCreation<'_>> {
        let proof = OriginalFileCreation { creator: self };
        proof.verify()?;
        Ok(proof)
    }

    pub fn key(&self) -> io::Result<FileKey> {
        key(&self.file)
    }

    /// Materialize only this exact created file, without releasing its handle.
    /// This is a writable owner, not an immutable read guard.
    pub fn writer(&mut self) -> &mut File {
        &mut self.file
    }

    pub fn reader(&self) -> &File {
        &self.file
    }

    pub fn verify_single_link(&self) -> io::Result<()> {
        regular(&self.file, false)
    }

    /// Caller retains destination ancestors and owns durable publication intent.
    pub fn rename_no_replace(&self, destination: &Path) -> io::Result<()> {
        self.verify_single_link()?;
        rename_no_replace(&self.file, destination)
    }

    /// Mark only this exact created file; compatible cloned handles may defer
    /// actual absence. This does not certify a durable disposition terminal.
    pub fn delete_on_close(&self) -> io::Result<()> {
        self.verify_single_link()?;
        request_delete_on_close(&self.file)
    }
}

/// No writer method; only a reduced-right duplicate of the actual original CREATE.
/// Consuming the writable creator cannot close external cloned aliases; callers
/// must not clone writer(). This type alone is not a durable Journal receipt.
pub struct SealedOriginalFile {
    file: File,
    parent: File,
    original_key: FileKey,
    original_parent_key: FileKey,
    created_component: String,
    current_parent: Option<File>,
    original_creator_terminal: Option<crate::ClosedWindowsOriginalResources>,
}

impl SealedOriginalFile {
    pub fn close_into_attempt(self, attempt: &mut crate::WindowsOriginalCloseAttempt) {
        if let Some(closed) = self.original_creator_terminal {
            attempt.append_result(Ok(closed));
        }
        attempt.close_file(self.file);
        attempt.close_file(self.parent);
        if let Some(parent) = self.current_parent {
            attempt.close_file(parent);
        }
    }
}

/// A refused reduction retains the same creator, or the same reduced handle
/// together with every still-owned original writable handle. This failure has
/// only terminal operations and cannot issue a new creator or sealed result.
pub struct OriginalFileSealFailure {
    pub error: io::Error,
    original: OriginalFileSealFailureState,
}

enum OriginalFileSealFailureState {
    Creator(OwnedFileCreation),
    Sealed {
        sealed: SealedOriginalFile,
        original_writable: Option<File>,
        original_resources: Option<crate::WindowsOriginalResourceCloseFailure>,
    },
}

impl std::fmt::Debug for OriginalFileSealFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("OriginalFileSealFailure")
            .field("error", &self.error)
            .field("originals_retained", &self.has_retained_originals())
            .finish()
    }
}

impl OriginalFileSealFailure {
    pub fn has_retained_originals(&self) -> bool {
        true
    }

    pub fn close_into_attempt(self, attempt: &mut crate::WindowsOriginalCloseAttempt) {
        attempt.note_error_retaining(self.error);
        match self.original {
            OriginalFileSealFailureState::Creator(creator) => creator.close_into_attempt(attempt),
            OriginalFileSealFailureState::Sealed {
                sealed,
                original_writable,
                original_resources,
            } => {
                if let Some(original) = original_writable {
                    attempt.close_file(original);
                }
                if let Some(original) = original_resources {
                    attempt.append_failure(original.close_remaining());
                }
                sealed.close_into_attempt(attempt);
            }
        }
    }

    pub fn retain_until_process_exit(self) {
        let _ = Box::leak(Box::new(self));
    }

    pub fn retain_and_report(self) -> io::Error {
        let error = match self.error.raw_os_error() {
            Some(code) => io::Error::from_raw_os_error(code),
            None => io::Error::new(self.error.kind(), self.error.to_string()),
        };
        let mut terminal = crate::WindowsOriginalCloseAttempt::new();
        self.close_into_attempt(&mut terminal);
        if let Err(original) = terminal.finish() {
            original.retain_until_process_exit();
        }
        error
    }
}

impl OwnedFileCreation {
    /// Keep the same original file object continuously held while closing our
    /// writable handle. No path lookup or reopen is used to obtain read rights.
    pub fn seal_original(self) -> io::Result<SealedOriginalFile> {
        self.seal_original_retaining()
            .map_err(OriginalFileSealFailure::retain_and_report)
    }

    /// Reduce the same original CREATE with DuplicateHandle, then end the
    /// actual writable HANDLE before returning a sealed result. Every failed
    /// native prefix retains its original objects for terminal close.
    pub fn seal_original_retaining(self) -> Result<SealedOriginalFile, OriginalFileSealFailure> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle};
        use windows_sys::Win32::{
            Foundation::{DuplicateHandle, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE},
            System::Threading::GetCurrentProcess,
        };
        if let Err(error) = self
            .original_creation()
            .and_then(|original| original.verify())
            .and_then(|_| self.verify_single_link())
            .and_then(|_| self.file.sync_all())
        {
            return Err(OriginalFileSealFailure {
                error,
                original: OriginalFileSealFailureState::Creator(self),
            });
        }
        let mut duplicate: HANDLE = std::ptr::null_mut();
        // SAFETY: the pseudo-process handle is valid in this process; source
        // owns a live File; duplicate is writable HANDLE output. Desired access
        // is READ|DELETE only, inherit=false, options=0 cannot preserve WRITE.
        let success = unsafe {
            let process = GetCurrentProcess();
            DuplicateHandle(
                process,
                self.file.as_raw_handle() as HANDLE,
                process,
                &mut duplicate,
                GENERIC_READ | windows_sys::Win32::Storage::FileSystem::DELETE,
                0,
                0,
            )
        };
        if success == 0 {
            return Err(OriginalFileSealFailure {
                error: io::Error::last_os_error(),
                original: OriginalFileSealFailureState::Creator(self),
            });
        }
        if duplicate.is_null() || duplicate == INVALID_HANDLE_VALUE {
            return Err(OriginalFileSealFailure {
                error: super::invalid("no sealed original handle"),
                original: OriginalFileSealFailureState::Creator(self),
            });
        }
        // SAFETY: successful DuplicateHandle transferred one new owned handle.
        let file = unsafe { File::from_raw_handle(duplicate) };
        let Self {
            file: writable,
            parent,
            original_key,
            original_parent_key,
            created_component,
        } = self;
        let mut sealed = SealedOriginalFile {
            file,
            parent,
            original_key,
            original_parent_key,
            created_component,
            current_parent: None,
            original_creator_terminal: None,
        };
        if let Err(error) = sealed.verify_original() {
            return Err(OriginalFileSealFailure {
                error,
                original: OriginalFileSealFailureState::Sealed {
                    sealed,
                    original_writable: Some(writable),
                    original_resources: None,
                },
            });
        }
        let mut terminal = crate::WindowsOriginalCloseAttempt::new();
        terminal.close_file(writable);
        match terminal.finish() {
            Ok(closed) => sealed.original_creator_terminal = Some(closed),
            Err(original_resources) => {
                let error = match original_resources.error.raw_os_error() {
                    Some(code) => io::Error::from_raw_os_error(code),
                    None => io::Error::new(
                        original_resources.error.kind(),
                        original_resources.error.to_string(),
                    ),
                };
                return Err(OriginalFileSealFailure {
                    error,
                    original: OriginalFileSealFailureState::Sealed {
                        sealed,
                        original_writable: None,
                        original_resources: Some(original_resources),
                    },
                });
            }
        }
        if let Err(error) = sealed.verify_original() {
            return Err(OriginalFileSealFailure {
                error,
                original: OriginalFileSealFailureState::Sealed {
                    sealed,
                    original_writable: None,
                    original_resources: None,
                },
            });
        }
        Ok(sealed)
    }
}

impl SealedOriginalFile {
    pub fn reader(&self) -> &File {
        &self.file
    }
    pub fn key(&self) -> io::Result<FileKey> {
        self.verify_original()?;
        Ok(self.original_key)
    }
    pub fn parent_key(&self) -> io::Result<FileKey> {
        self.verify_original()?;
        if let Some(parent) = &self.current_parent {
            regular(parent, true)?;
            key(parent)
        } else {
            Ok(self.original_parent_key)
        }
    }
    pub fn created_component(&self) -> &str {
        &self.created_component
    }
    pub fn verify_original(&self) -> io::Result<()> {
        regular(&self.file, false)?;
        regular(&self.parent, true)?;
        if key(&self.file)? != self.original_key || key(&self.parent)? != self.original_parent_key {
            return Err(super::invalid("sealed original CREATE lineage changed"));
        }
        Ok(())
    }
    pub fn rename_no_replace(&self, destination: &Path) -> io::Result<()> {
        self.verify_original()?;
        rename_no_replace(&self.file, destination)
    }
    pub fn matches_path(&self, path: &Path) -> io::Result<bool> {
        super::regular_file_matches_path(&self.file, path)
    }
    pub fn delete_on_close(&self) -> io::Result<()> {
        self.verify_original()?;
        request_delete_on_close(&self.file)
    }
}

/// The same original sealed CREATE file, after releasing its historical owner parent.
/// This retains read/delete exclusion and never reopens a pathname or regains write.
pub struct PublishedOriginalFile {
    file: File,
    original_key: FileKey,
    original_parent_key: FileKey,
    created_component: String,
    original_creator_terminal: Option<crate::ClosedWindowsOriginalResources>,
}
impl SealedOriginalFile {
    pub fn release_creation_parent(self) -> io::Result<PublishedOriginalFile> {
        self.verify_original()?;
        let Self {
            file,
            parent,
            original_key,
            original_parent_key,
            created_component,
            current_parent,
            original_creator_terminal,
        } = self;
        if current_parent.is_some() {
            return Err(super::invalid(
                "moved namespace file cannot release original creation lineage",
            ));
        }
        let result = PublishedOriginalFile {
            file,
            original_key,
            original_parent_key,
            created_component,
            original_creator_terminal,
        };
        drop(parent);
        result.verify_original()?;
        Ok(result)
    }
}
impl PublishedOriginalFile {
    pub fn close_into_attempt(self, attempt: &mut crate::WindowsOriginalCloseAttempt) {
        if let Some(closed) = self.original_creator_terminal {
            attempt.append_result(Ok(closed));
        }
        attempt.close_file(self.file);
    }

    pub fn reader(&self) -> &File {
        &self.file
    }
    pub fn key(&self) -> io::Result<FileKey> {
        self.verify_original()?;
        Ok(self.original_key)
    }
    pub fn original_parent_key(&self) -> FileKey {
        self.original_parent_key
    }
    pub fn created_component(&self) -> &str {
        &self.created_component
    }
    pub fn verify_original(&self) -> io::Result<()> {
        regular(&self.file, false)?;
        if key(&self.file)? != self.original_key {
            return Err(super::invalid("original published CREATE file key changed"));
        }
        Ok(())
    }
    pub fn matches_path(&self, path: &Path) -> io::Result<bool> {
        super::regular_file_matches_path(&self.file, path)
    }
}

#[path = "owned_file/created_identity.rs"]
mod created_identity;
pub use created_identity::{
    ReleasedOriginalCoordinationFile, ReleasedOriginalFileIdentity, ReleasedOriginalReadFile,
};

impl OriginalFileCreation<'_> {
    /// Observe the original empty writer sentinel through a reduced-right
    /// duplicate. The CREATE remains held by its original restore coordinator.
    pub(crate) fn retain_writer_sentinel_into_attempt(
        &self,
        terminal: &mut crate::WindowsOriginalCloseAttempt,
    ) -> io::Result<File> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle};
        use windows_sys::Win32::{
            Foundation::{DuplicateHandle, GENERIC_READ, HANDLE},
            System::Threading::GetCurrentProcess,
        };
        self.verify()?;
        self.creator.verify_single_link()?;
        if self.created_component() != "writer.lock" || self.creator.file.metadata()?.len() != 0 {
            return Err(super::invalid("original empty writer sentinel required"));
        }
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: the CREATE is live; this produces one READ-only duplicate
        // without inheritance, writable rights or pathname resolution.
        let success = unsafe {
            let process = GetCurrentProcess();
            DuplicateHandle(
                process,
                self.creator.file.as_raw_handle() as HANDLE,
                process,
                &mut handle,
                GENERIC_READ,
                0,
                0,
            )
        };
        if success == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful duplication transferred exactly one owned handle.
        let file = unsafe { File::from_raw_handle(handle) };
        let checked = (|| -> io::Result<()> {
            regular(&file, false)?;
            if key(&file)? != self.key()? || file.metadata()?.len() != 0 {
                return Err(super::invalid("original writer sentinel duplicate differs"));
            }
            Ok(())
        })();
        if let Err(error) = checked {
            terminal.close_file(file);
            return Err(error);
        }
        Ok(file)
    }
}

#[path = "owned_file/sqlite_capabilities.rs"]
mod sqlite_capabilities;
pub use sqlite_capabilities::{
    OriginalSqliteMainHandoff, OriginalSqliteMainHandoffFailure, OriginalSqliteSidecarHandoff,
    OriginalSqliteSidecarHandoffFailure, OriginalSqliteSidecarKind,
};

impl LockedDirectory {
    /// Original exclusive CREATE receives a current-process-user protected DACL
    /// in its OBJECT_ATTRIBUTES. No plaintext precedes actual handle ACL audit.
    pub fn create_new_current_user_file(&self, name: &str) -> io::Result<OwnedFileCreation> {
        let original_parent_key = key(&self.file)?;
        let file = super::directory_create::create_new_current_user_file(&self.file, name)?;
        let original_key = key(&file)?;
        let created = OwnedFileCreation {
            file,
            parent: self.file.try_clone()?,
            original_key,
            original_parent_key,
            created_component: name.into(),
        };
        created.original_creation()?.verify()?;
        Ok(created)
    }
}

// Rename only the original sealed file into the exact retained native parent.
impl SealedOriginalFile {
    pub fn rename_no_replace_in(
        &self,
        parent: &LockedDirectoryMutation,
        name: &str,
    ) -> io::Result<()> {
        use std::mem::{offset_of, size_of};
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::{
            Foundation::{RtlNtStatusToDosError, HANDLE, STATUS_SUCCESS},
            Storage::FileSystem::FILE_RENAME_INFO,
            System::IO::IO_STATUS_BLOCK,
        };
        #[link(name = "ntdll")]
        unsafe extern "system" {
            fn NtSetInformationFile(
                handle: HANDLE,
                status: *mut IO_STATUS_BLOCK,
                information: *const std::ffi::c_void,
                length: u32,
                class: u32,
            ) -> i32;
        }
        if name.is_empty()
            || name.len() > 255
            || name == "."
            || name == ".."
            || name.ends_with(['.', ' '])
            || name
                .chars()
                .any(|ch| ch.is_control() || "<>:\"/\\|?*".contains(ch))
        {
            return Err(super::invalid(
                "relative rename single safe component required",
            ));
        }
        self.verify_original()?;
        parent.original_creation()?.verify()?;
        if self.key()?.volume != parent.key()?.volume {
            return Err(super::invalid("relative rename same volume required"));
        }
        let encoded: Vec<u16> = name.encode_utf16().collect();
        let bytes = encoded
            .len()
            .checked_mul(2)
            .ok_or_else(|| super::invalid("relative rename name overflow"))?;
        let length = offset_of!(FILE_RENAME_INFO, FileName)
            .checked_add(bytes)
            .ok_or_else(|| super::invalid("relative rename structure overflow"))?
            .max(size_of::<FILE_RENAME_INFO>());
        let size = u32::try_from(length)
            .map_err(|_| super::invalid("relative rename structure too large"))?;
        let mut storage = vec![0usize; length.div_ceil(size_of::<usize>())];
        let header = storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        let mut status = IO_STATUS_BLOCK::default();
        // SAFETY: both native handles stay owned; aligned storage has a sized
        // zeroed ABI header and counted single-component UTF16 tail. RootDirectory
        // is the exact retained destination, ReplaceIfExists remains false.
        let result = unsafe {
            std::ptr::write(header, FILE_RENAME_INFO::default());
            (*header).RootDirectory = parent.file.as_raw_handle() as HANDLE;
            (*header).FileNameLength = bytes as u32;
            std::ptr::copy_nonoverlapping(
                encoded.as_ptr(),
                std::ptr::addr_of_mut!((*header).FileName).cast(),
                encoded.len(),
            );
            NtSetInformationFile(
                self.file.as_raw_handle() as HANDLE,
                &mut status,
                header.cast(),
                size,
                10,
            )
        };
        if result != STATUS_SUCCESS {
            // SAFETY: conversion accepts the returned NTSTATUS without pointers.
            let error = unsafe { RtlNtStatusToDosError(result) };
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        self.verify_original()?;
        parent.original_creation()?.verify()?;
        Ok(())
    }
}

// Fresh explicitly acquired objects; no CREATE provenance or old authority is claimed.
pub struct ReacquiredNodeFile {
    file: File,
    parent: File,
    key: FileKey,
    parent_key: FileKey,
}
impl LockedDirectory {
    /// Acquire one existing file through this retained native directory. Only
    /// new READ protection is granted; no historical CREATE/write/delete right.
    pub fn reacquire_existing_node_read_file(&self, name: &str) -> io::Result<ReacquiredNodeFile> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle};
        use windows_sys::{
            Wdk::{
                Foundation::OBJECT_ATTRIBUTES,
                Storage::FileSystem::{
                    NtCreateFile, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
                    FILE_SYNCHRONOUS_IO_NONALERT,
                },
            },
            Win32::{
                Foundation::{
                    RtlNtStatusToDosError, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
                    OBJ_CASE_INSENSITIVE, STATUS_SUCCESS, UNICODE_STRING,
                },
                Storage::FileSystem::{FILE_SHARE_READ, SYNCHRONIZE},
                System::{WindowsProgramming::FILE_OPENED, IO::IO_STATUS_BLOCK},
            },
        };
        if name.is_empty()
            || name.len() > 255
            || name == "."
            || name == ".."
            || name.ends_with(['.', ' '])
            || name
                .chars()
                .any(|ch| ch.is_control() || "<>:\"/\\|?*".contains(ch))
        {
            return Err(super::invalid(
                "recovery single safe file component required",
            ));
        }
        regular(&self.file, true)?;
        let parent_key = key(&self.file)?;
        let mut encoded: Vec<u16> = name.encode_utf16().collect();
        let bytes = u16::try_from(encoded.len() * 2)
            .map_err(|_| super::invalid("recovery file name too long"))?;
        let unicode = UNICODE_STRING {
            Length: bytes,
            MaximumLength: bytes,
            Buffer: encoded.as_mut_ptr(),
        };
        let attributes = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: self.file.as_raw_handle() as HANDLE,
            ObjectName: &unicode,
            Attributes: OBJ_CASE_INSENSITIVE,
            SecurityDescriptor: std::ptr::null(),
            SecurityQualityOfService: std::ptr::null(),
        };
        let mut status_block = IO_STATUS_BLOCK::default();
        let mut handle = std::ptr::null_mut();
        // SAFETY: exact retained parent and counted single-component name remain
        // live; output pointers are sized. FILE_OPEN forbids CREATE or truncation,
        // READ-only access and no WRITE/DELETE sharing acquire fresh exclusion.
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                GENERIC_READ | SYNCHRONIZE,
                &attributes,
                &mut status_block,
                std::ptr::null(),
                0,
                FILE_SHARE_READ,
                FILE_OPEN,
                FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
                std::ptr::null(),
                0,
            )
        };
        if status != STATUS_SUCCESS {
            // SAFETY: NTSTATUS conversion is pointer-free.
            return Err(io::Error::from_raw_os_error(
                unsafe { RtlNtStatusToDosError(status) } as i32,
            ));
        }
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(super::invalid("recovery existing file handle absent"));
        }
        // SAFETY: successful NtCreateFile transferred one new owned handle.
        let file = unsafe { File::from_raw_handle(handle) };
        if status_block.Information != FILE_OPENED as usize {
            return Err(super::invalid(
                "recovery file must be existing opened object",
            ));
        }
        regular(&file, false)?;
        let file_key = key(&file)?;
        let value = ReacquiredNodeFile {
            file,
            parent: self.file.try_clone()?,
            key: file_key,
            parent_key,
        };
        value.verify()?;
        Ok(value)
    }
}
impl ReacquiredNodeFile {
    pub fn close_into_attempt(self, attempt: &mut crate::WindowsOriginalCloseAttempt) {
        attempt.close_file(self.file);
        attempt.close_file(self.parent);
    }

    pub fn key(&self) -> io::Result<FileKey> {
        self.verify()?;
        Ok(self.key)
    }
    pub fn parent_key(&self) -> io::Result<FileKey> {
        self.verify()?;
        Ok(self.parent_key)
    }
    pub fn matches_path(&self, path: &Path) -> io::Result<bool> {
        self.verify()?;
        super::regular_file_matches_path(&self.file, path)
    }
    pub fn exact_bytes(&self, maximum: u64) -> io::Result<Vec<u8>> {
        use std::os::windows::fs::FileExt;
        self.verify()?;
        let bytes = self.file.metadata()?.len();
        if maximum > 256 * 1024 * 1024 || bytes > maximum {
            return Err(super::invalid("recovery file bytes exceed explicit bound"));
        }
        let length = usize::try_from(bytes)
            .map_err(|_| super::invalid("recovery file byte conversion overflow"))?;
        let mut result = vec![0; length];
        let mut offset = 0;
        while offset < result.len() {
            let count = self.file.seek_read(&mut result[offset..], offset as u64)?;
            if count == 0 {
                return Err(super::invalid("recovery existing file short read"));
            }
            offset += count;
        }
        self.verify()?;
        if self.file.metadata()?.len() != bytes {
            return Err(super::invalid("recovery existing file changed length"));
        }
        Ok(result)
    }
    pub fn verify(&self) -> io::Result<()> {
        regular(&self.file, false)?;
        regular(&self.parent, true)?;
        if key(&self.file)? != self.key
            || key(&self.parent)? != self.parent_key
            || self.key.volume != self.parent_key.volume
        {
            return Err(super::invalid(
                "recovery newly acquired file identity changed",
            ));
        }
        Ok(())
    }
}

// Each fresh FILE_OPEN has its own description; its lock shares that read description.
pub struct ReacquiredNodeLock {
    exclusive: bool,
    file: File,
    parent: File,
    key: FileKey,
    parent_key: FileKey,
}
impl ReacquiredNodeFile {
    /// Lock this session's newly opened description, so its own exact-byte
    /// audit remains possible under Windows mandatory byte locks. Competing
    /// sessions and probes use their independent native FILE_OPEN descriptions.
    pub fn acquire_fresh_coordination_lock(&self, shared: bool) -> io::Result<ReacquiredNodeLock> {
        self.verify()?;
        let file = self.file.try_clone()?;
        if shared {
            file.try_lock_shared()
        } else {
            file.try_lock()
        }
        .map_err(|_| super::invalid("fresh coordination lock busy"))?;
        let result = ReacquiredNodeLock {
            exclusive: !shared,
            file,
            parent: self.parent.try_clone()?,
            key: self.key,
            parent_key: self.parent_key,
        };
        result.verify()?;
        Ok(result)
    }
}
impl ReacquiredNodeLock {
    pub fn protects_exclusively(&self, expected: FileKey) -> io::Result<bool> {
        self.verify()?;
        Ok(self.exclusive && self.key == expected)
    }
    /// Closing this same owning lock description releases its actual native
    /// byte lock; its retained original parent is ended independently.
    pub fn close_into_attempt(self, attempt: &mut crate::WindowsOriginalCloseAttempt) {
        attempt.close_file(self.file);
        attempt.close_file(self.parent);
    }

    pub fn verify(&self) -> io::Result<()> {
        regular(&self.file, false)?;
        regular(&self.parent, true)?;
        if key(&self.file)? != self.key || key(&self.parent)? != self.parent_key {
            return Err(super::invalid(
                "fresh coordination retained identity differs",
            ));
        }
        Ok(())
    }
}

// Fresh writable acquisition is explicit and separate from the old CREATE issuer.
pub struct FreshExclusiveSqliteFile {
    pub(in super::super) acquired: ReacquiredNodeFile,
}
impl FreshExclusiveSqliteFile {
    /// Restore only the verified session marker and two standalone SQLite change counters.
    pub fn restore_checkpointed_session_marker(&self,path:&Path,key:&str,source:&[u8],current:&[u8],prior:&[u8],session:&str,previous:&str,after_counter:impl FnOnce())->io::Result<()> {
        use std::os::windows::fs::FileExt;
        if path.file_name().and_then(|s|s.to_str())!=Some("journal.sqlite") || !self.matches_path(path)? || self.key()?.to_string()!=key || source.len()!=prior.len() || source.len()!=current.len() || source.len()<512 || source.len()>64*1024*1024 || session.len()!=32 || previous.len()!=32 || source.get(..16)!=Some(b"SQLite format 3\0") || source[18..20]!=[1,1] || source[24..28]!=source[92..96] || prior[24..28]!=prior[92..96] || self.exact_bytes(source.len() as u64)?!=current {return Err(super::invalid("original session marker restore scope differs"));}
        let cut=current.iter().zip(prior).position(|(a,b)|a!=b).unwrap_or(current.len());
        if current[cut..]!=source[cut..]{return Err(super::invalid("unfinished marker restore is not an exact original prefix"));}
        let counter = |b:&[u8]| u32::from_be_bytes(b[24..28].try_into().unwrap());
        let mut positions=source.windows(32).enumerate().filter(|(_,b)|*b==session.as_bytes()).map(|(offset,_)|offset);
        let pos=positions.next().filter(|p|*p>=100).ok_or_else(||super::invalid("original session marker absent"))?;
        let ranges=[24..28,92..96,pos..pos+32];
        if positions.next().is_some() || &prior[ranges[2].clone()]!=previous.as_bytes() || counter(source)!=counter(prior).wrapping_add(2) || [0..24,28..92,96..pos,pos+32..source.len()].into_iter().any(|r|source[r.clone()]!=prior[r]) {return Err(super::invalid("session marker restore differs outside fixed fields"));}
        let mut notify=Some(after_counter);
        for r in ranges {
            if current[r.clone()]==prior[r.clone()] {continue;}
            let mut off=r.start;
            while off<r.end {
                let count=self.acquired.file.seek_write(&prior[off..r.end],off as u64)?;
                if count==0 {return Err(io::ErrorKind::WriteZero.into());}
                off+=count;
            }
            if r.start==24 {if let Some(callback)=notify.take(){callback();}}
        }
        self.acquired.file.sync_all()?;
        if self.exact_bytes(prior.len() as u64)?!=prior {return Err(super::invalid("session marker restore readback differs"));}
        Ok(())
    }
    pub fn restore_held_shm_index(
        &self,
        path: &Path,
        expected_key: &str,
        expected_current: &[u8],
        previous: &[u8],
    ) -> io::Result<()> {
        self.restore_held_shm_index_observed(path, expected_key, expected_current, previous, || {})
    }
    pub fn restore_held_shm_index_observed(
        &self,
        path: &Path,
        expected_key: &str,
        expected_current: &[u8],
        previous: &[u8],
        after_header_prefix: impl FnOnce(),
    ) -> io::Result<()> {
        use std::os::windows::fs::FileExt;
        const SIZE: usize = 1024 * 1024;
        if path.file_name().and_then(|n| n.to_str()) != Some("journal.sqlite-shm")
            || previous.len() != SIZE
            || expected_current.len() != SIZE
            || self.key()?.to_string() != expected_key
            || !self.matches_path(path)?
            || self.exact_bytes(SIZE as u64)? != expected_current
        {
            return Err(io::Error::other(
                "exact original SHM restoration scope differs",
            ));
        }
        let mut offset = 0;
        let mut notify = Some(after_header_prefix);
        while offset < SIZE {
            let end = if offset < 32 {
                32
            } else {
                (offset + 65536).min(SIZE)
            };
            let n = self
                .acquired
                .file
                .seek_write(&previous[offset..end], offset as u64)?;
            if n == 0 {
                return Err(io::Error::other("original SHM restoration short write"));
            }
            offset += n;
            if offset == 32 {
                if let Some(callback) = notify.take() {
                    callback();
                }
            }
        }
        self.acquired.file.sync_all()?;
        if self.exact_bytes(SIZE as u64)? != previous {
            return Err(io::Error::other(
                "original SHM restoration readback differs",
            ));
        }
        Ok(())
    }
    pub fn close_into_attempt(self, attempt: &mut crate::WindowsOriginalCloseAttempt) {
        self.acquired.close_into_attempt(attempt);
    }

    pub fn verify(&self) -> io::Result<()> {
        self.acquired.verify()
    }
    pub fn key(&self) -> io::Result<FileKey> {
        self.acquired.key()
    }
    pub fn parent_key(&self) -> io::Result<FileKey> {
        self.acquired.parent_key()
    }
    pub fn matches_path(&self, path: &Path) -> io::Result<bool> {
        self.acquired.matches_path(path)
    }
    pub fn exact_bytes(&self, maximum: u64) -> io::Result<Vec<u8>> {
        self.acquired.exact_bytes(maximum)
    }
    pub(in super::super) fn native_file(&self) -> &File {
        &self.acquired.file
    }
}
impl LockedDirectory {
    /// Acquire current SQLite bytes through the retained parent with exclusive
    /// native sharing. No old CREATE or historical cleanup rights are claimed.
    pub fn reacquire_existing_sqlite_exclusive_file(
        &self,
        name: &str,
    ) -> io::Result<FreshExclusiveSqliteFile> {
        if !matches!(name,"journal.sqlite"|"journal.sqlite-wal"|"journal.sqlite-journal"|"journal.sqlite-shm") {return Err(super::invalid("fresh SQLite acquisition exact component required"));}
        self.open_existing_exclusive_file(name).map(|acquired|FreshExclusiveSqliteFile{acquired})
    }
    pub fn complete_original_history_chain(&self,name:&str,original_key:&str,expected:&[u8],complete:&[u8])->io::Result<()> {
        use std::os::windows::fs::FileExt;
        let (id,header,maximum)=if let Some(id)=name.strip_prefix("node-history-chain8-") {
            (id,b"SYNC-HISTORY-CHAIN8\n".as_slice(),1024*1024)
        }else if let Some(id)=name.strip_prefix("node-recovered-mutation-history-close-") {
            (id,b"SYNC-RECOVERED-MUTATION-HISTORY-CLOSE8\n".as_slice(),512*1024)
        }else{return Err(super::invalid("original close publication component"));};
        let component=id.strip_suffix(".frames");
        if component.is_none_or(|id|id.len()!=32 || !id.bytes().all(|b|b.is_ascii_hexdigit())) || complete.len()>maximum || !complete.starts_with(expected) || !expected.starts_with(header) {return Err(super::invalid("bounded original chain publication shape"));}
        let file=self.open_existing_exclusive_file(name)?;
        if file.key()?.to_string()!=original_key || file.exact_bytes(1024*1024)?!=expected {return Err(super::invalid("original chain publication identity or prefix differs"));}
        let mut pos=expected.len();
        while pos<complete.len(){let count=file.file.seek_write(&complete[pos..],pos as u64)?;if count==0{return Err(super::invalid("short chain publication write"));}pos+=count;}
        file.file.sync_all()?;
        if file.exact_bytes(1024*1024)?!=complete{return Err(super::invalid("original chain publication readback differs"));}
        Ok(())
    }
    pub fn append_recovered_gc_frame(&self,name:&str,original_key:&str,expected:&[u8],complete:&[u8])->io::Result<()> {
        use std::os::windows::fs::FileExt;
        let session=name.strip_prefix("node-recovered-retention-").and_then(|n|n.strip_suffix("-0.frames")).or_else(||name.strip_prefix("node-recovered-wal-").and_then(|n|n.strip_suffix(".frames")));
        if session.is_none_or(|n|n.len()!=32 || !n.bytes().all(|b|b.is_ascii_hexdigit())) || expected.len()<4 || !complete.starts_with(expected) || complete.len()>256*1024{return Err(super::invalid("GC recovery immutable frame scope"));}
        let file=self.open_existing_exclusive_file(name)?;
        if file.key()?.to_string()!=original_key || file.exact_bytes(256*1024)?!=expected{return Err(super::invalid("GC recovery frame original differs"));}
        let mut offset=expected.len();while offset<complete.len(){let n=file.file.seek_write(&complete[offset..],offset as u64)?;if n==0{return Err(io::ErrorKind::WriteZero.into());}offset+=n;}
        file.file.sync_all()?;
        if file.exact_bytes(256*1024)?!=complete{return Err(super::invalid("GC recovery frame readback differs"));}Ok(())
    }
    fn open_existing_exclusive_file(&self,name:&str)->io::Result<ReacquiredNodeFile>{
        use std::os::windows::io::{AsRawHandle, FromRawHandle};
        use windows_sys::{
            Wdk::{
                Foundation::OBJECT_ATTRIBUTES,
                Storage::FileSystem::{
                    NtCreateFile, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
                    FILE_SYNCHRONOUS_IO_NONALERT,
                },
            },
            Win32::{
                Foundation::{
                    RtlNtStatusToDosError, GENERIC_READ, GENERIC_WRITE, HANDLE,
                    INVALID_HANDLE_VALUE, OBJ_CASE_INSENSITIVE, STATUS_SUCCESS, UNICODE_STRING,
                },
                Storage::FileSystem::SYNCHRONIZE,
                System::{WindowsProgramming::FILE_OPENED, IO::IO_STATUS_BLOCK},
            },
        };
        regular(&self.file, true)?;
        let parent_key = key(&self.file)?;
        let mut encoded: Vec<u16> = name.encode_utf16().collect();
        let bytes = u16::try_from(encoded.len() * 2)
            .map_err(|_| super::invalid("fresh SQLite name bound"))?;
        let unicode = UNICODE_STRING {
            Length: bytes,
            MaximumLength: bytes,
            Buffer: encoded.as_mut_ptr(),
        };
        let attributes = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: self.file.as_raw_handle() as HANDLE,
            ObjectName: &unicode,
            Attributes: OBJ_CASE_INSENSITIVE,
            SecurityDescriptor: std::ptr::null(),
            SecurityQualityOfService: std::ptr::null(),
        };
        let mut block = IO_STATUS_BLOCK::default();
        let mut handle = std::ptr::null_mut();
        // SAFETY: retained directory and counted component remain live; outputs
        // are sized. FILE_OPEN excludes CREATE/truncate and share0 excludes every
        // independently opened reader/writer/deleter before any byte is admitted.
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
                &attributes,
                &mut block,
                std::ptr::null(),
                0,
                0,
                FILE_OPEN,
                FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
                std::ptr::null(),
                0,
            )
        };
        if status != STATUS_SUCCESS {
            // SAFETY: pointer-free conversion of returned NTSTATUS.
            return Err(io::Error::from_raw_os_error(
                unsafe { RtlNtStatusToDosError(status) } as i32,
            ));
        }
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(super::invalid("fresh SQLite handle absent"));
        }
        // SAFETY: successful NtCreateFile transferred exactly one new handle.
        let file = unsafe { File::from_raw_handle(handle) };
        if block.Information != FILE_OPENED as usize {
            return Err(super::invalid("fresh SQLite must open an existing file"));
        }
        regular(&file, false)?;
        let result = ReacquiredNodeFile {
            key: key(&file)?,
            file,
            parent: self.file.try_clone()?,
            parent_key,
        };
        result.verify()?;
        Ok(result)
    }
}

impl OwnedFileCreation {
    /// Transfer the actual new exclusive SHM CREATE; retain its parent and key.
    pub fn into_fresh_sqlite_shm(self) -> io::Result<FreshExclusiveSqliteFile> {
        self.original_creation()?.verify()?;
        if self.created_component != "journal.sqlite-shm" || self.file.metadata()?.len() != 0 {
            return Err(super::invalid(
                "fresh SHM exact empty actual CREATE required",
            ));
        }
        let result = FreshExclusiveSqliteFile {
            acquired: ReacquiredNodeFile {
                file: self.file,
                parent: self.parent,
                key: self.original_key,
                parent_key: self.original_parent_key,
            },
        };
        result.verify()?;
        Ok(result)
    }
}

/// Fresh explicit READ|DELETE native acquisition. No historical CREATE rights.
pub struct FreshRecoveredMutationFile {
    acquired: ReacquiredNodeFile,
}
impl FreshRecoveredMutationFile {
    pub fn dispose_original_and_close(self) -> io::Result<()> {
        self.dispose_original_with_receipt(|| Ok(()))
    }
    pub fn dispose_original_with_receipt(
        self,
        accepted: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        self.verify()?;
        super::request_readonly_delete_on_close(&self.acquired.file)?;
        let attested = accepted();
        let mut attempt = crate::WindowsOriginalCloseAttempt::new();
        self.close_into_attempt(&mut attempt);
        attempt.finish().map(|_|()).map_err(|failure| {
            let error=io::Error::new(failure.error.kind(), failure.error.to_string());
            failure.retain_until_process_exit();
            error
        })?;
        attested
    }
    pub fn close_into_attempt(self, attempt: &mut crate::WindowsOriginalCloseAttempt) {
        self.acquired.close_into_attempt(attempt);
    }
}
impl LockedDirectory {
    pub fn reacquire_existing_node_mutation_file(
        &self,
        name: &str,
    ) -> io::Result<FreshRecoveredMutationFile> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle};
        use windows_sys::{
            Wdk::{
                Foundation::OBJECT_ATTRIBUTES,
                Storage::FileSystem::{
                    NtCreateFile, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
                    FILE_SYNCHRONOUS_IO_NONALERT,
                },
            },
            Win32::{
                Foundation::{
                    RtlNtStatusToDosError, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
                    OBJ_CASE_INSENSITIVE, STATUS_SUCCESS, UNICODE_STRING,
                },
                Storage::FileSystem::{DELETE, FILE_SHARE_READ, SYNCHRONIZE},
                System::{WindowsProgramming::FILE_OPENED, IO::IO_STATUS_BLOCK},
            },
        };
        if name.is_empty()
            || name.len() > 255
            || name == "."
            || name == ".."
            || name.ends_with(['.', ' '])
            || name
                .chars()
                .any(|ch| ch.is_control() || "<>:\"/\\|?*".contains(ch))
        {
            return Err(super::invalid(
                "recovery single safe file component required",
            ));
        }
        regular(&self.file, true)?;
        let parent_key = key(&self.file)?;
        let mut encoded: Vec<u16> = name.encode_utf16().collect();
        let bytes = u16::try_from(encoded.len() * 2)
            .map_err(|_| super::invalid("recovery file name too long"))?;
        let unicode = UNICODE_STRING {
            Length: bytes,
            MaximumLength: bytes,
            Buffer: encoded.as_mut_ptr(),
        };
        let attributes = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: self.file.as_raw_handle() as HANDLE,
            ObjectName: &unicode,
            Attributes: OBJ_CASE_INSENSITIVE,
            SecurityDescriptor: std::ptr::null(),
            SecurityQualityOfService: std::ptr::null(),
        };
        let mut status_block = IO_STATUS_BLOCK::default();
        let mut handle = std::ptr::null_mut();
        // SAFETY: exact retained parent and counted single-component name remain
        // live; output pointers are sized. FILE_OPEN forbids CREATE or truncation,
        // Explicit new READ|DELETE access and no WRITE/DELETE sharing acquire fresh exclusion.
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                GENERIC_READ | DELETE | SYNCHRONIZE,
                &attributes,
                &mut status_block,
                std::ptr::null(),
                0,
                FILE_SHARE_READ,
                FILE_OPEN,
                FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
                std::ptr::null(),
                0,
            )
        };
        if status != STATUS_SUCCESS {
            // SAFETY: NTSTATUS conversion is pointer-free.
            return Err(io::Error::from_raw_os_error(
                unsafe { RtlNtStatusToDosError(status) } as i32,
            ));
        }
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(super::invalid("recovery existing file handle absent"));
        }
        // SAFETY: successful NtCreateFile transferred one new owned handle.
        let file = unsafe { File::from_raw_handle(handle) };
        if status_block.Information != FILE_OPENED as usize {
            return Err(super::invalid(
                "recovery file must be existing opened object",
            ));
        }
        regular(&file, false)?;
        let file_key = key(&file)?;
        let value = ReacquiredNodeFile {
            file,
            parent: self.file.try_clone()?,
            key: file_key,
            parent_key,
        };
        value.verify()?;
        Ok(FreshRecoveredMutationFile { acquired: value })
    }
}

impl FreshRecoveredMutationFile {
    pub fn verify(&self) -> io::Result<()> {
        self.acquired.verify()
    }
    pub fn key(&self) -> io::Result<FileKey> {
        self.acquired.key()
    }
    pub fn parent_key(&self) -> io::Result<FileKey> {
        self.acquired.parent_key()
    }
    pub fn matches_path(&self, path: &Path) -> io::Result<bool> {
        self.acquired.matches_path(path)
    }
    pub fn exact_bytes(&self, bound: u64) -> io::Result<Vec<u8>> {
        self.acquired.exact_bytes(bound)
    }
    pub fn metadata(&self) -> io::Result<std::fs::Metadata> {
        self.verify()?;
        self.acquired.file.metadata()
    }

    pub fn portable_metadata(&self) -> io::Result<crate::PortableMetadataCapture> {
        self.acquired.portable_metadata()
    }
}

impl FreshRecoveredMutationFile {
    pub fn rename_no_replace_in(
        &self,
        parent: &LockedDirectoryMutation,
        name: &str,
    ) -> io::Result<()> {
        use std::mem::{offset_of, size_of};
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::{
            Foundation::{RtlNtStatusToDosError, HANDLE, STATUS_SUCCESS},
            Storage::FileSystem::FILE_RENAME_INFO,
            System::IO::IO_STATUS_BLOCK,
        };
        #[link(name = "ntdll")]
        unsafe extern "system" {
            fn NtSetInformationFile(
                handle: HANDLE,
                status: *mut IO_STATUS_BLOCK,
                information: *const std::ffi::c_void,
                length: u32,
                class: u32,
            ) -> i32;
        }
        if name.is_empty()
            || name.len() > 255
            || name == "."
            || name == ".."
            || name.ends_with(['.', ' '])
            || name
                .chars()
                .any(|ch| ch.is_control() || "<>:\"/\\|?*".contains(ch))
        {
            return Err(super::invalid(
                "relative rename single safe component required",
            ));
        }
        self.verify()?;
        parent.original_creation()?.verify()?;
        if self.key()?.volume != parent.key()?.volume {
            return Err(super::invalid("relative rename same volume required"));
        }
        let encoded: Vec<u16> = name.encode_utf16().collect();
        let bytes = encoded
            .len()
            .checked_mul(2)
            .ok_or_else(|| super::invalid("relative rename name overflow"))?;
        let length = offset_of!(FILE_RENAME_INFO, FileName)
            .checked_add(bytes)
            .ok_or_else(|| super::invalid("relative rename structure overflow"))?
            .max(size_of::<FILE_RENAME_INFO>());
        let size = u32::try_from(length)
            .map_err(|_| super::invalid("relative rename structure too large"))?;
        let mut storage = vec![0usize; length.div_ceil(size_of::<usize>())];
        let header = storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        let mut status = IO_STATUS_BLOCK::default();
        // SAFETY: both native handles stay owned; aligned storage has a sized
        // zeroed ABI header and counted single-component UTF16 tail. RootDirectory
        // is the exact retained destination, ReplaceIfExists remains false.
        let result = unsafe {
            std::ptr::write(header, FILE_RENAME_INFO::default());
            (*header).RootDirectory = parent.file.as_raw_handle() as HANDLE;
            (*header).FileNameLength = bytes as u32;
            std::ptr::copy_nonoverlapping(
                encoded.as_ptr(),
                std::ptr::addr_of_mut!((*header).FileName).cast(),
                encoded.len(),
            );
            NtSetInformationFile(
                self.acquired.file.as_raw_handle() as HANDLE,
                &mut status,
                header.cast(),
                size,
                10,
            )
        };
        if result != STATUS_SUCCESS {
            // SAFETY: conversion accepts the returned NTSTATUS without pointers.
            let error = unsafe { RtlNtStatusToDosError(result) };
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        self.verify()?;
        parent.original_creation()?.verify()?;
        Ok(())
    }
}

impl ReacquiredNodeFile {
    pub fn metadata(&self) -> io::Result<std::fs::Metadata> {
        self.verify()?;
        self.file.metadata()
    }

    /// Observe metadata through this retained read handle without granting
    /// callers a new handle or metadata-writing authority.
    pub fn portable_metadata(&self) -> io::Result<crate::PortableMetadataCapture> {
        self.verify()?;
        let captured = crate::capture_portable_file_metadata(&self.file)?;
        self.verify()?;
        Ok(captured)
    }
}

impl LockedDirectoryMutation {
    /// Reduce the same continuously retained CREATE handle to a directory read
    /// guard. No pathname is reopened and the creator remains held by the caller.
    pub fn duplicate_read_guard(&self) -> io::Result<LockedDirectory> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle};
        use windows_sys::Win32::{
            Foundation::{DuplicateHandle, GENERIC_READ, HANDLE},
            System::Threading::GetCurrentProcess,
        };
        self.original_creation()?.verify()?;
        let mut output: HANDLE = std::ptr::null_mut();
        // SAFETY: both process handles and retained source are live; output is
        // sized, non-inherited, and READ access cannot expand mutation authority.
        let success = unsafe {
            let process = GetCurrentProcess();
            DuplicateHandle(
                process,
                self.file.as_raw_handle() as HANDLE,
                process,
                &mut output,
                GENERIC_READ,
                0,
                0,
            )
        };
        if success == 0 {
            return Err(io::Error::last_os_error());
        }
        if output.is_null() {
            return Err(super::invalid("directory read duplicate absent"));
        }
        // SAFETY: successful duplication transfers one new owned handle.
        let file = unsafe { File::from_raw_handle(output) };
        regular(&file, true)?;
        if key(&file)? != self.key()? {
            return Err(super::invalid("directory duplicate key differs"));
        }
        Ok(LockedDirectory { file })
    }
}
fn rename_held_object_to_parent(
    file: &File,
    parent: &LockedDirectory,
    name: &str,
    directory: bool,
) -> io::Result<File> {
    use std::mem::{offset_of, size_of};
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{
        Foundation::{RtlNtStatusToDosError, HANDLE, STATUS_SUCCESS},
        Storage::FileSystem::FILE_RENAME_INFO,
        System::IO::IO_STATUS_BLOCK,
    };
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSetInformationFile(
            handle: HANDLE,
            status: *mut IO_STATUS_BLOCK,
            information: *const std::ffi::c_void,
            length: u32,
            class: u32,
        ) -> i32;
    }
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.starts_with('.')
        || name.ends_with(['.', ' '])
        || name
            .chars()
            .any(|c| c.is_control() || "<>:\"/\\|?*".contains(c))
    {
        return Err(super::invalid("namespace relative rename safe component"));
    }
    regular(file, directory)?;
    regular(&parent.file, true)?;
    parent.require_case_insensitive()?;
    if key(file)?.volume != parent.key()?.volume {
        return Err(super::invalid("namespace relative rename same held volume"));
    }
    // Retain the new parent before the effect. A later error never drops the
    // old file guard or turns a pathname into recovered cleanup authority.
    let retained_parent = parent.file.try_clone()?;
    let encoded: Vec<u16> = name.encode_utf16().collect();
    let bytes = encoded
        .len()
        .checked_mul(2)
        .ok_or_else(|| super::invalid("namespace name size"))?;
    let length = offset_of!(FILE_RENAME_INFO, FileName)
        .checked_add(bytes)
        .ok_or_else(|| super::invalid("namespace rename structure size"))?
        .max(size_of::<FILE_RENAME_INFO>());
    let size =
        u32::try_from(length).map_err(|_| super::invalid("namespace rename size conversion"))?;
    let mut storage = vec![0usize; length.div_ceil(size_of::<usize>())];
    let header = storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: aligned zeroed header and counted UTF16 tail remain live; both
    // native handles are retained, exact RootDirectory and replace=false.
    let result = unsafe {
        std::ptr::write(header, FILE_RENAME_INFO::default());
        (*header).RootDirectory = parent.file.as_raw_handle() as HANDLE;
        (*header).FileNameLength = bytes as u32;
        std::ptr::copy_nonoverlapping(
            encoded.as_ptr(),
            std::ptr::addr_of_mut!((*header).FileName).cast(),
            encoded.len(),
        );
        NtSetInformationFile(
            file.as_raw_handle() as HANDLE,
            &mut status,
            header.cast(),
            size,
            10,
        )
    };
    if result != STATUS_SUCCESS {
        // SAFETY: pointer-free conversion of the returned NTSTATUS.
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(result) } as i32,
        ));
    }
    regular(file, directory)?;
    regular(&retained_parent, true)?;
    Ok(retained_parent)
}
impl FreshRecoveredMutationFile {
    pub fn rename_no_replace_to_parent(
        &mut self,
        parent: &LockedDirectory,
        name: &str,
    ) -> io::Result<()> {
        self.verify()?;
        let held = rename_held_object_to_parent(&self.acquired.file, parent, name, false)?;
        self.acquired.parent_key = key(&held)?;
        self.acquired.parent = held;
        self.verify()
    }
}
impl SealedOriginalFile {
    pub fn rename_no_replace_to_parent(
        &mut self,
        parent: &LockedDirectory,
        name: &str,
    ) -> io::Result<()> {
        self.verify_original()?;
        let held = rename_held_object_to_parent(&self.file, parent, name, false)?;
        self.current_parent = Some(held);
        self.verify_original()
    }
}

impl LockedDirectoryMutation {
    /// Only an actual retained CREATE is eligible. Original CREATE lineage
    /// remains historical; the caller independently binds the new parent slot.
    pub fn rename_created_directory_to_parent(
        &self,
        parent: &LockedDirectory,
        name: &str,
    ) -> io::Result<()> {
        self.original_creation()?.verify()?;
        rename_held_object_to_parent(&self.file, parent, name, true)?;
        self.original_creation()?.verify()
    }
}

impl LockedDirectory {
    /// Another read guard for the same continuously retained native directory.
    /// The source and duplicate share the kernel exclusion and cannot mint CREATE provenance.
    pub fn duplicate_read_guard(&self) -> io::Result<Self> {
        regular(&self.file, true)?;
        self.require_case_insensitive()?;
        let file = self.file.try_clone()?;
        if key(&file)? != self.key()? {
            return Err(super::invalid("held directory duplicate identity"));
        }
        Ok(Self { file })
    }
}

/// A NULL root means a simple-name rename within the source's current parent.
/// The only other form accepts an actual retained parent; never a target path.
fn rename_original_component(file: &File, parent: Option<&File>, name: &str) -> io::Result<()> {
    use std::mem::{offset_of, size_of};
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{
        Foundation::{RtlNtStatusToDosError, HANDLE, STATUS_SUCCESS},
        Storage::FileSystem::FILE_RENAME_INFO,
        System::IO::IO_STATUS_BLOCK,
    };
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSetInformationFile(
            handle: HANDLE,
            status: *mut IO_STATUS_BLOCK,
            information: *const std::ffi::c_void,
            length: u32,
            class: u32,
        ) -> i32;
    }
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || (parent.is_some() && name.starts_with('.'))
        || name.ends_with(['.', ' '])
        || name
            .chars()
            .any(|c| c.is_control() || "<>:\"/\\|?*".contains(c))
    {
        return Err(super::invalid("namespace relative rename safe component"));
    }
    let encoded: Vec<u16> = name.encode_utf16().collect();
    let bytes = encoded
        .len()
        .checked_mul(2)
        .ok_or_else(|| super::invalid("namespace name size"))?;
    let length = offset_of!(FILE_RENAME_INFO, FileName)
        .checked_add(bytes)
        .ok_or_else(|| super::invalid("namespace rename structure size"))?
        .max(size_of::<FILE_RENAME_INFO>());
    let size =
        u32::try_from(length).map_err(|_| super::invalid("namespace rename size conversion"))?;
    let mut storage = vec![0usize; length.div_ceil(size_of::<usize>())];
    let header = storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: aligned zeroed header and counted UTF16 tail remain live; both
    // native handles are retained, exact RootDirectory (or same-parent NULL)
    // and replace=false. The name cannot contain a path separator.
    let result = unsafe {
        std::ptr::write(header, FILE_RENAME_INFO::default());
        (*header).RootDirectory = parent.map_or(std::ptr::null_mut(), |parent| parent.as_raw_handle() as HANDLE);
        (*header).FileNameLength = bytes as u32;
        std::ptr::copy_nonoverlapping(
            encoded.as_ptr(),
            std::ptr::addr_of_mut!((*header).FileName).cast(),
            encoded.len(),
        );
        NtSetInformationFile(
            file.as_raw_handle() as HANDLE,
            &mut status,
            header.cast(),
            size,
            10,
        )
    };
    if result != STATUS_SUCCESS {
        // SAFETY: pointer-free conversion of the returned NTSTATUS.
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(result) } as i32,
        ));
    }
    Ok(())
}


/// A finite read borrow of one continuously held original HANDLE. The caller
/// cannot obtain, clone or reopen the handle, and reads use explicit offsets.
pub struct OriginalHandleReader<'original> {
    file: &'original File,
    key: FileKey,
    length: u64,
    offset: u64,
}
impl io::Read for OriginalHandleReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        use std::os::windows::fs::FileExt;
        if self.offset == self.length || buffer.is_empty() { return Ok(0); }
        regular(self.file, false)?;
        if key(self.file)? != self.key || self.file.metadata()?.len() != self.length {
            return Err(super::invalid("original finite reader identity/length changed"));
        }
        let count = buffer.len().min(64 * 1024).min((self.length - self.offset) as usize);
        let read = self.file.seek_read(&mut buffer[..count], self.offset)?;
        if read == 0 { return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "original finite reader short read")); }
        self.offset += read as u64;
        Ok(read)
    }
}
fn original_reader(file: &File, maximum: u64) -> io::Result<OriginalHandleReader<'_>> {
    regular(file, false)?;
    let length = file.metadata()?.len();
    if length > maximum { return Err(super::invalid("original reader exceeds admitted length")); }
    Ok(OriginalHandleReader { file, key: key(file)?, length, offset: 0 })
}
