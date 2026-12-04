use super::{
    invalid, key, regular, require_case_insensitive, require_ntfs, LockedDirectory,
    LockedDirectoryMutation,
};
use crate::FileKey;
use std::{fs::File, io, mem::size_of, os::windows::io::AsRawHandle, ptr};
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE},
    Storage::FileSystem::{GetDriveTypeW, DELETE, FILE_SHARE_READ},
    System::WindowsProgramming::DRIVE_FIXED,
};

pub(super) struct DirectoryCreationLineage {
    parent: File,
    original_key: FileKey,
    original_parent_key: FileKey,
    created_component: String,
}
impl DirectoryCreationLineage {
    pub(super) fn close_into_attempt(self, attempt: &mut crate::WindowsOriginalCloseAttempt) {
        attempt.close_file(self.parent);
    }
}

/// Borrowed lineage from an actual native directory CREATE. Reopened mutation
/// guards cannot mint this proof. It does not freeze membership or grant durable
/// Journal ownership, and the original component is historical after rename.
pub struct OriginalDirectoryCreation<'a> {
    creator: &'a LockedDirectoryMutation,
    lineage: &'a DirectoryCreationLineage,
}

impl OriginalDirectoryCreation<'_> {
    pub fn key(&self) -> io::Result<FileKey> {
        self.verify()?;
        Ok(self.lineage.original_key)
    }

    pub fn parent_key(&self) -> io::Result<FileKey> {
        self.verify()?;
        Ok(self.lineage.original_parent_key)
    }

    /// The CREATE component is not evidence of the current pathname occupant.
    pub fn created_component(&self) -> &str {
        &self.lineage.created_component
    }

    pub fn verify(&self) -> io::Result<()> {
        let lineage = self.lineage;
        regular(&self.creator.file, true)?;
        regular(&lineage.parent, true)?;
        require_case_insensitive(&self.creator.file)?;
        require_case_insensitive(&lineage.parent)?;
        if key(&self.creator.file)? != lineage.original_key
            || key(&lineage.parent)? != lineage.original_parent_key
        {
            return Err(invalid("original directory creator lineage changed"));
        }
        Ok(())
    }
}

impl LockedDirectory {
    /// CREATE a held child parent for subsequent original file publication.
    /// The kernel may open it for child rename; its own rename/delete remain
    /// excluded. Membership is always checked by the private transaction issuer.
    pub fn create_new_publication_directory(
        &self,
        name: &str,
    ) -> io::Result<LockedDirectoryMutation> {
        create_new_directory_child(&self.file, name, NewChildKind::PublicationDirectory)
    }
    /// Create a new child through this exact retained parent handle.
    /// Caller must durably journal intent first and retain all root ancestors.
    /// Creation success alone is not durable restart-safe ownership.
    pub fn create_new_child(&self, name: &str) -> io::Result<LockedDirectoryMutation> {
        create_new_directory_child(&self.file, name, NewChildKind::Directory)
    }

    /// Fixed internal scaffold only; ordinary component creation still refuses
    /// reserved names. Callers must activate this distinct CREATE beforehand.
    pub fn create_new_staging_directory(&self) -> io::Result<LockedDirectoryMutation> {
        create_new_directory_child(&self.file, ".sync-tmp", NewChildKind::StagingDirectory)
    }
}

impl LockedDirectoryMutation {
    /// Same original CREATE contract for a child of an already held parent.
    pub fn create_new_publication_directory(&self, name: &str) -> io::Result<Self> {
        create_new_directory_child(&self.file, name, NewChildKind::PublicationDirectory)
    }
    /// Only an actual CREATE retains original lineage and the immediate parent.
    /// This is not recovery/adoption authority or an all-ancestors guard.
    pub fn original_creation(&self) -> io::Result<OriginalDirectoryCreation<'_>> {
        let lineage = self
            .original_creation
            .as_ref()
            .ok_or_else(|| invalid("reopened directory has no original creator lineage"))?;
        let proof = OriginalDirectoryCreation {
            creator: self,
            lineage,
        };
        proof.verify()?;
        Ok(proof)
    }

    /// A newly created parent's original handle can create its own children.
    /// Failures preserve possibly created orphans; no pathname cleanup/adoption.
    /// Publish parents before opening descendants that may block parent rename.
    pub fn create_new_child(&self, name: &str) -> io::Result<Self> {
        create_new_directory_child(&self.file, name, NewChildKind::Directory)
    }
}

fn local_ntfs_from_handle(file: &File) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFinalPathNameByHandleW, FILE_NAME_OPENED, VOLUME_NAME_GUID,
    };
    let mut name = vec![0u16; 32768];
    // SAFETY: file owns a live handle; name is a sized writable UTF-16 buffer.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle() as HANDLE,
            name.as_mut_ptr(),
            name.len() as u32,
            FILE_NAME_OPENED | VOLUME_NAME_GUID,
        )
    } as usize;
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    let prefix: Vec<u16> = r"\\?\Volume{".encode_utf16().collect();
    if length >= name.len() || !name[..length].starts_with(&prefix) {
        return Err(invalid("retained directory volume GUID is unavailable"));
    }
    let end = name[..length]
        .iter()
        .position(|&unit| unit == b'}' as u16)
        .filter(|&end| name.get(end + 1) == Some(&(b'\\' as u16)))
        .ok_or_else(|| invalid("retained directory volume root is unavailable"))?;
    name.truncate(end + 2);
    name.push(0);
    // SAFETY: the successful final-path query supplied this terminated GUID root.
    if unsafe { GetDriveTypeW(name.as_ptr()) } != DRIVE_FIXED {
        return Err(invalid("directory creation requires a fixed local volume"));
    }
    require_ntfs(file)
}

pub(super) enum NewChildKind {
    PrivateProfileDirectory,
    Directory,
    RenameDestination,
    StagingDirectory,
    PublicationDirectory,
    WorktreeMarkerDirectory,
    RetainedMutationDirectory,
    File,
    SidecarFile,
}

fn create_new_directory_child(
    file: &File,
    name: &str,
    kind: NewChildKind,
) -> io::Result<LockedDirectoryMutation> {
    let original_parent_key = key(file)?;
    let created = create_new_child(file, name, kind)?;
    let original_key = key(&created)?;
    let held = LockedDirectoryMutation {
        file: created,
        original_creation: Some(DirectoryCreationLineage {
            parent: file.try_clone()?,
            original_key,
            original_parent_key,
            created_component: name.into(),
        }),
    };
    held.original_creation()?.verify()?;
    Ok(held)
}

pub(super) fn create_new_child(file: &File, name: &str, kind: NewChildKind) -> io::Result<File> {
    create_new_child_lifetime(file, name, kind, false)
}

/// Request temporary uses FILE_DELETE_ON_CLOSE in the CREATE syscall itself.
pub(super) fn create_request_file(file: &File, name: &str) -> io::Result<File> {
    create_new_child_lifetime(file, name, NewChildKind::File, true)
}

fn create_new_child_lifetime(
    file: &File,
    name: &str,
    kind: NewChildKind,
    delete_on_close: bool,
) -> io::Result<File> {
    create_new_child_security(file, name, kind, delete_on_close, None)
}

pub(super) fn create_new_current_user_file(file: &File, name: &str) -> io::Result<File> {
    create_new_current_user_file_attempt(file, name).map_err(|failure| failure.error)
}

pub(super) struct NativeChildCreateFailure {
    pub(super) error: io::Error,
    pub(super) original_created: Option<File>,
}

impl From<io::Error> for NativeChildCreateFailure {
    fn from(error: io::Error) -> Self {
        Self {
            error,
            original_created: None,
        }
    }
}

/// The exact original HANDLE survives every check failure after native CREATE.
/// The ordinary API above retains its existing close-on-error behavior.
pub(super) fn create_new_current_user_file_attempt(
    file: &File,
    name: &str,
) -> Result<File, NativeChildCreateFailure> {
    let security = super::current_user_file::CurrentUserSecurity::new()?;
    let created =
        create_new_child_security_attempt(file, name, NewChildKind::File, false, Some(&security))?;
    if let Err(error) = super::current_user_file::verify_current_user_private_file(&created) {
        return Err(NativeChildCreateFailure {
            error,
            original_created: Some(created),
        });
    }
    Ok(created)
}

pub(super) fn create_original_sidecar_file_attempt(
    file: &File,
    name: &str,
) -> Result<File, NativeChildCreateFailure> {
    let security = super::current_user_file::CurrentUserSecurity::new()?;
    let created = create_new_child_security_attempt(
        file, name, NewChildKind::SidecarFile, true, Some(&security),
    )?;
    if let Err(error) = super::current_user_file::verify_current_user_private_file(&created) {
        return Err(NativeChildCreateFailure { error, original_created: Some(created) });
    }
    Ok(created)
}

/// New private profile directory, with its original CREATE handle retained on
/// every later error. Existing directories are never opened or ACL-converted.
pub(super) fn create_private_profile_directory_attempt(
    file: &File,
    name: &str,
) -> Result<File, NativeChildCreateFailure> {
    let security = super::current_user_file::CurrentUserSecurity::directory()?;
    let created = create_new_child_security_attempt(
        file, name, NewChildKind::PrivateProfileDirectory, false, Some(&security),
    )?;
    if let Err(error) = super::current_user_file::verify_current_user_private_directory(&created) {
        return Err(NativeChildCreateFailure { error, original_created: Some(created) });
    }
    Ok(created)
}

fn create_new_child_security(
    file: &File,
    name: &str,
    kind: NewChildKind,
    delete_on_close: bool,
    security: Option<&super::current_user_file::CurrentUserSecurity>,
) -> io::Result<File> {
    create_new_child_security_attempt(file, name, kind, delete_on_close, security)
        .map_err(|failure| failure.error)
}

fn create_new_child_security_attempt(
    file: &File,
    name: &str,
    kind: NewChildKind,
    delete_on_close: bool,
    security: Option<&super::current_user_file::CurrentUserSecurity>,
) -> Result<File, NativeChildCreateFailure> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::{
        Wdk::{
            Foundation::OBJECT_ATTRIBUTES,
            Storage::FileSystem::{
                NtCreateFile, FILE_CREATE, FILE_DELETE_ON_CLOSE, FILE_DIRECTORY_FILE,
                FILE_NON_DIRECTORY_FILE, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
            },
        },
        Win32::{
            Foundation::{
                RtlNtStatusToDosError, INVALID_HANDLE_VALUE, OBJ_CASE_INSENSITIVE, STATUS_SUCCESS,
                UNICODE_STRING,
            },
            Storage::FileSystem::{FILE_ATTRIBUTE_NORMAL, SYNCHRONIZE},
            System::{WindowsProgramming::FILE_CREATED, IO::IO_STATUS_BLOCK},
        },
    };
    if matches!(kind, NewChildKind::StagingDirectory) {
        if name != ".sync-tmp" {
            return Err(invalid("internal scaffold name differs").into());
        }
    } else if matches!(kind, NewChildKind::WorktreeMarkerDirectory) {
        if name != ".sync-extend" {
            return Err(invalid("fixed worktree marker name differs").into());
        }
    } else {
        validate_directory_component(name)?;
    }
    regular(file, true)?;
    require_case_insensitive(file)?;
    local_ntfs_from_handle(file)?;
    let parent_key = key(file)?;
    let (access, share, options, directory) = match kind {
        NewChildKind::Directory
        | NewChildKind::StagingDirectory
        | NewChildKind::WorktreeMarkerDirectory => (
            GENERIC_READ | DELETE | SYNCHRONIZE,
            FILE_SHARE_READ,
            FILE_DIRECTORY_FILE,
            true,
        ),
        // A destination directory must share WRITE for the kernel's child
        // rename while withholding DELETE to retain its original parent slot.
        // This grants no native receipt or namespace membership authority.
        NewChildKind::PublicationDirectory => (
            GENERIC_READ | DELETE | SYNCHRONIZE,
            FILE_SHARE_READ | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE,
            FILE_DIRECTORY_FILE,
            true,
        ),
        NewChildKind::RenameDestination => (
            GENERIC_READ | DELETE | SYNCHRONIZE,
            FILE_SHARE_READ | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE,
            FILE_DIRECTORY_FILE,
            true,
        ),
        NewChildKind::RetainedMutationDirectory => (
            GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
            FILE_SHARE_READ | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE,
            FILE_DIRECTORY_FILE,
            true,
        ),
        NewChildKind::PrivateProfileDirectory => (
            GENERIC_READ | SYNCHRONIZE,
            FILE_SHARE_READ | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE,
            FILE_DIRECTORY_FILE,
            true,
        ),
        NewChildKind::File => (
            GENERIC_READ | GENERIC_WRITE | DELETE | SYNCHRONIZE,
            0,
            FILE_NON_DIRECTORY_FILE,
            false,
        ),
        NewChildKind::SidecarFile => (
            GENERIC_READ | GENERIC_WRITE | DELETE | SYNCHRONIZE,
            FILE_SHARE_READ,
            FILE_NON_DIRECTORY_FILE,
            false,
        ),
    };
    let mut encoded: Vec<u16> = name.encode_utf16().collect();
    let bytes = u16::try_from(
        encoded
            .len()
            .checked_mul(2)
            .ok_or_else(|| invalid("directory component too long"))?,
    )
    .map_err(|_| invalid("directory component too long"))?;
    let unicode = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: encoded.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: file.as_raw_handle() as HANDLE,
        ObjectName: &unicode,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: security.map_or(ptr::null(), |held| held.pointer().cast()),
        SecurityQualityOfService: ptr::null(),
    };
    let mut status_block = IO_STATUS_BLOCK::default();
    let mut handle = ptr::null_mut();
    // SAFETY: parent owns a live real-directory handle. The single-component
    // UTF-16 buffer, counted string and attributes remain live and aligned
    // throughout synchronous creation; fixed internal kind flags select only
    // new file/directory creation and handle/status are sized writable outputs.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access,
            &attributes,
            &mut status_block,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            FILE_CREATE,
            options
                | FILE_OPEN_REPARSE_POINT
                | FILE_SYNCHRONOUS_IO_NONALERT
                | if delete_on_close {
                    FILE_DELETE_ON_CLOSE
                } else {
                    0
                },
            ptr::null(),
            0,
        )
    };
    if status < 0 {
        // SAFETY: conversion takes only the NTSTATUS returned by the syscall.
        return Err(
            io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32).into(),
        );
    }
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(invalid("native create returned no owned handle").into());
    }
    // SAFETY: successful synchronous creation returned one owned native handle.
    // File assumes ownership once. The attempt API retains it after errors.
    let created = unsafe { File::from_raw_handle(handle) };
    // SAFETY: synchronous completion initialized the status member of the union.
    let completion = unsafe { status_block.Anonymous.Status };
    if status != STATUS_SUCCESS
        || completion != STATUS_SUCCESS
        || status_block.Information != FILE_CREATED as usize
    {
        return Err(NativeChildCreateFailure {
            error: invalid("new native creation ownership unavailable"),
            original_created: Some(created),
        });
    }
    let checked = (|| -> io::Result<()> {
        regular(&created, directory)?;
        if directory {
            require_case_insensitive(&created)?;
        }
        if key(&created)?.volume != parent_key.volume {
            return Err(invalid("created native volume changed"));
        }
        Ok(())
    })();
    if let Err(error) = checked {
        return Err(NativeChildCreateFailure {
            error,
            original_created: Some(created),
        });
    }
    Ok(created)
}

fn validate_directory_component(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.ends_with(['.', ' '])
        || name
            .chars()
            .any(|c| c.is_control() || "<>:\"/\\|?*".contains(c))
    {
        return Err(invalid("unsafe directory component"));
    }
    let stem = name.split('.').next().unwrap_or("").to_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CLOCK$"
            | "CONIN$"
            | "CONOUT$"
            | "COM\u{b9}"
            | "COM\u{b2}"
            | "COM\u{b3}"
            | "LPT\u{b9}"
            | "LPT\u{b2}"
            | "LPT\u{b3}"
    ) || ["COM", "LPT"].iter().any(|prefix| {
        stem.strip_prefix(prefix)
            .is_some_and(|n| n.len() == 1 && matches!(n.as_bytes()[0], b'1'..=b'9'))
    }) || [".sync-tmp", ".sync-extend", ".git"]
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
    {
        return Err(invalid("reserved directory component"));
    }
    Ok(())
}

// Within directory_create.rs. No caller-selected reserved directory allowed.
impl LockedDirectoryMutation {
    /// Fixed worktree identity directory only. Caller activates its distinct
    /// durable intent and retains actual root/ancestors before this CREATE.
    pub fn create_new_worktree_marker_directory(&self) -> io::Result<Self> {
        create_new_directory_child(
            &self.file,
            ".sync-extend",
            NewChildKind::WorktreeMarkerDirectory,
        )
    }
}

impl OriginalDirectoryCreation<'_> {
    /// Only an actual directory CREATE can supply this original observer.
    pub fn retain_writer_directory(
        &self,
        path: &std::path::Path,
    ) -> io::Result<super::RetainedWriterDirectory> {
        self.verify()?;
        super::retain_writer_directory(&self.creator.file, path)
    }

    pub fn retain_writer_directory_retaining(
        &self,
        path: &std::path::Path,
    ) -> Result<super::RetainedWriterDirectory, crate::WindowsOriginalResourceOpenFailure> {
        self.verify()
            .map_err(|error| crate::WindowsOriginalResourceOpenFailure {
                error,
                original_resources: None,
            })?;
        super::retain_writer_directory_retaining(&self.creator.file, path)
    }

    pub fn retain_writer_directory_into_attempt(
        &self,
        path: &std::path::Path,
        terminal: &mut crate::WindowsOriginalCloseAttempt,
    ) -> io::Result<super::RetainedWriterDirectory> {
        self.verify()?;
        super::retain_writer_directory_into_attempt(&self.creator.file, path, terminal)
    }
}

impl LockedDirectory {
    /// New isolated retention directory, with native add-file access for a
    /// sealed original rename. It retains its own original CREATE lineage.
    pub fn create_new_retained_mutation_directory(
        &self,
        name: &str,
    ) -> io::Result<LockedDirectoryMutation> {
        if !name.starts_with("node-retained-") {
            return Err(invalid("retained mutation directory prefix required"));
        }
        create_new_directory_child(&self.file, name, NewChildKind::RetainedMutationDirectory)
    }
}

impl LockedDirectory {
    /// Explicit new namespace destination keeps the original CREATE and DELETE
    /// sharing exclusion; relative native rename requires namespace WRITE sharing.
    pub fn create_new_rename_destination(&self, name: &str) -> io::Result<LockedDirectoryMutation> {
        create_new_directory_child(&self.file, name, NewChildKind::RenameDestination)
    }
}
