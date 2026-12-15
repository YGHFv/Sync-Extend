//! One retained-source, same-parent NTFS replacement. No automatic rollback.
//! Same-SID malicious writers are outside this contract; all named slots are
//! audited before/after the single native rename, not frozen by an invented CAS.
use super::{component, current_user_file, invalid, key, regular,
    WindowsProtectedArtifactCreator, WindowsProtectedArtifactParent};
use crate::FileKey;
use std::{fs::{File, OpenOptions}, io::{self, Read, Seek, SeekFrom},
    mem::{offset_of, size_of}, os::windows::{fs::OpenOptionsExt, io::AsRawHandle}, path::{Path, PathBuf}};
use windows_sys::Win32::{Foundation::{GENERIC_READ, HANDLE, RtlNtStatusToDosError, STATUS_SUCCESS},
    Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_RENAME_INFO, FILE_SHARE_READ, FILE_SHARE_DELETE},
    System::IO::IO_STATUS_BLOCK};

const MAX_CONFIG: usize = 65_536;
fn close_parent(parent: WindowsProtectedArtifactParent) {
    let mut close = crate::WindowsOriginalCloseAttempt::new(); close.close_artifact_parent(parent);
    if let Err(original) = close.finish() { let _ = original.retain_and_report(); }
}
fn close_file_parent(file: File, parent: WindowsProtectedArtifactParent) {
    let mut close = crate::WindowsOriginalCloseAttempt::new();
    close.close_file(file); close.close_artifact_parent(parent);
    if let Err(original) = close.finish() { let _ = original.retain_and_report(); }
}

pub struct WindowsPrivateOperationLock {
    parent: WindowsProtectedArtifactParent,
    file: File,
    original: FileKey,
}
impl WindowsPrivateOperationLock {
    pub fn acquire(root: &Path) -> io::Result<Self> {
        let parent = WindowsProtectedArtifactParent::open_private(root)?;
        let file = match OpenOptions::new().read(true).write(true).share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(root.join("operation.lock")) {
            Ok(file) => file, Err(error) => { close_parent(parent); return Err(error); }
        };
        let original = match key(&file) { Ok(key) => key, Err(error) => {
            close_file_parent(file, parent); return Err(error);
        } };
        let result = Self { original, file, parent };
        if let Err(error) = result.verify() {
            if let Err(original) = result.close_retaining() { let _ = original.retain_and_report(); }
            return Err(error);
        }
        Ok(result)
    }
    pub fn verify(&self) -> io::Result<()> {
        self.parent.verify_original()?;
        regular(&self.file, false)?;
        if current_user_file::verify_current_user_private_file(&self.file).is_err() {
            current_user_file::verify_current_user_private_inherited_file(&self.file)?;
        }
        if key(&self.file)? != self.original || self.file.metadata()?.len() != 0
            || !super::super::regular_file_matches_path(&self.file, &self.parent.path().join("operation.lock"))? {
            return Err(invalid("original managed operation lock changed"));
        }
        Ok(())
    }
    pub fn close_retaining(self) -> Result<crate::ClosedWindowsOriginalResources, crate::WindowsOriginalResourceCloseFailure> {
        let mut close = crate::WindowsOriginalCloseAttempt::new();
        close.close_file(self.file); close.close_artifact_parent(self.parent); close.finish()
    }
}

/// Read/write/delete-excluding image pin below the exact protected install root.
pub struct WindowsPrivateProgram {
    parent: WindowsProtectedArtifactParent,
    path: PathBuf,
    file: crate::GuardedReadFile,
    original: FileKey,
}
impl WindowsPrivateProgram {
    pub fn open(path: &Path, root: &Path) -> io::Result<Self> {
        let parent = WindowsProtectedArtifactParent { original: std::sync::Arc::new(
            super::Parent::open_retaining_under(path.parent().ok_or_else(|| invalid("program parent required"))?, Some(root))
                .map_err(crate::WindowsOriginalResourceOpenFailure::retain_and_report)?) };
        let file = match crate::GuardedReadFile::open(path) {
            Ok(file) => file, Err(error) => { close_parent(parent); return Err(error); }
        };
        let original = match file.key() { Ok(key) => key, Err(error) => {
            let mut close = crate::WindowsOriginalCloseAttempt::new();
            file.close_into_attempt(&mut close); close.close_artifact_parent(parent);
            if let Err(original) = close.finish() { let _ = original.retain_and_report(); }
            return Err(error);
        } };
        let result = Self { original, parent, path: path.into(), file };
        if let Err(error) = result.verify() {
            if let Err(original) = result.close_retaining() { let _ = original.retain_and_report(); }
            return Err(error);
        }
        Ok(result)
    }
    pub fn reader(&self) -> &File { self.file.reader() }
    pub fn key(&self) -> FileKey { self.original }
    pub fn verify(&self) -> io::Result<()> {
        self.parent.verify_original()?;
        self.file.verify_single_link()?;
        if current_user_file::verify_current_user_private_file(self.reader()).is_err() {
            current_user_file::verify_current_user_private_inherited_file(self.reader())?;
        }
        if self.file.key()? != self.original
            || !super::super::regular_file_matches_path(self.reader(), &self.path)? {
            return Err(invalid("original managed program changed"));
        }
        Ok(())
    }
    pub fn close_retaining(self) -> Result<crate::ClosedWindowsOriginalResources, crate::WindowsOriginalResourceCloseFailure> {
        let mut close = crate::WindowsOriginalCloseAttempt::new();
        self.file.close_into_attempt(&mut close); close.close_artifact_parent(self.parent); close.finish()
    }
}

pub(crate) fn safe_component(name: &str) -> io::Result<()> {
    component(name)?;
    let base = name.split('.').next().unwrap_or("").to_uppercase();
    if matches!(base.as_str(), "CON"|"AUX"|"NUL"|"PRN"|"CLOCK$"|"CONIN$"|"CONOUT$")
        || ((base.starts_with("COM") || base.starts_with("LPT"))
            && base.chars().count() == 4 && base.ends_with(['0','1','2','3','4','5','6','7','8','9','¹','²','³'])) {
        return Err(invalid("reserved Windows component refused"));
    }
    Ok(())
}

pub struct WindowsPrivateConfig {
    parent: WindowsProtectedArtifactParent,
    path: PathBuf,
    file: File,
    original: FileKey,
    bytes: Vec<u8>,
    inherited: bool,
}

impl WindowsPrivateConfig {
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::open_under(path, None)
    }
    /// Existing inherited input is allowed only below this exact held protected
    /// root, with every descendant directory's sole-SID ACL re-audited.
    pub fn open_under(path: &Path, private_root: Option<&Path>) -> io::Result<Self> {
        let name = path.file_name().and_then(|value| value.to_str())
            .ok_or_else(|| invalid("exact existing private filename required"))?;
        safe_component(name)?;
        let parent_path = path.parent().ok_or_else(|| invalid("existing private parent required"))?;
        let parent = WindowsProtectedArtifactParent { original: std::sync::Arc::new(
            super::Parent::open_retaining_under(parent_path, private_root)
                .map_err(crate::WindowsOriginalResourceOpenFailure::retain_and_report)?) };
        let file = OpenOptions::new().access_mode(GENERIC_READ)
            // Exclude writes. DELETE sharing is essential for one atomic replace;
            // retain this old object, rather than closing/reopening its pathname.
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path);
        let file = match file { Ok(file) => file, Err(error) => { close_parent(parent); return Err(error); } };
        let checked = (|| {
            regular(&file, false)?;
            let inherited = current_user_file::verify_current_user_private_file(&file).is_err();
            if inherited {
                parent.verify_original()?;
                current_user_file::verify_current_user_private_inherited_file(&file)?;
            }
            let original = key(&file)?;
            let bytes = read(&file)?;
            Ok((inherited, original, bytes))
        })();
        let (inherited, original, bytes) = match checked {
            Ok(value) => value,
            Err(error) => {
                let mut close = crate::WindowsOriginalCloseAttempt::new();
                close.close_file(file); close.close_artifact_parent(parent);
                if let Err(failure) = close.finish() { let _ = failure.retain_and_report(); }
                return Err(error);
            }
        };
        let result = Self { parent, path: path.into(), file, original, bytes, inherited };
        if let Err(error) = result.verify() {
            if let Err(failure) = result.close_retaining() { let _ = failure.retain_and_report(); }
            return Err(error);
        }
        Ok(result)
    }

    pub fn bytes(&self) -> &[u8] { &self.bytes }
    pub fn path(&self) -> &Path { &self.path }
    pub fn key(&self) -> FileKey { self.original }
    pub fn parent_key(&self) -> io::Result<FileKey> { self.parent.key() }
    pub fn inherited_private_acl(&self) -> bool { self.inherited }

    pub fn verify(&self) -> io::Result<()> {
        self.parent.verify_original()?;
        regular(&self.file, false)?;
        if self.inherited {
            current_user_file::verify_current_user_private_inherited_file(&self.file)?;
        } else { current_user_file::verify_current_user_private_file(&self.file)?; }
        if key(&self.file)? != self.original
            || !super::super::regular_file_matches_path(&self.file, &self.path)?
            || read(&self.file)? != self.bytes {
            return Err(invalid("original private configuration changed"));
        }
        self.parent.verify_original()
    }

    pub fn replace(&self, expected: &[u8], next: &[u8]) -> Result<WindowsPrivateConfigReplacement, WindowsPrivateConfigReplaceFailure> {
        let mut attempted = false;
        let mut stage: Option<WindowsProtectedArtifactCreator> = None;
        let mut backup: Option<WindowsProtectedArtifactCreator> = None;
        let mut backup_path = None;
        let mut staged_custody = None;
        let mut backup_custody = None;
        let mut early_close_uncertain = false;
        let operation = (|| -> io::Result<()> {
            self.verify()?;
            if expected != self.bytes || next.is_empty() || next.len() > MAX_CONFIG {
                return Err(invalid("exact original and bounded new configuration required"));
            }
            let mut random = [0u8; 16]; getrandom::fill(&mut random).map_err(io::Error::other)?;
            let suffix: String = random.iter().map(|value| format!("{value:02x}")).collect();
            let backup_name = format!(".sync-extend-backup-{suffix}");
            let mut original = match self.parent.create_new(&backup_name) {
                Ok(created) => created,
                Err(failure) => {
                    if let Some(created) = failure.original_created {
                        backup_custody = Some(WindowsPrivateConfigPartialArtifact {
                            created_at:self.parent.path().join(&backup_name), original_key:created.observed_key().ok() });
                        if let Err(close) = created.close_retaining() { early_close_uncertain = true; let _ = close.retain_and_report(); }
                    }
                    return Err(failure.error);
                }
            };
            backup_path = Some(self.parent.path().join(&backup_name));
            backup_custody = Some(WindowsPrivateConfigPartialArtifact {
                created_at:self.parent.path().join(&backup_name), original_key:Some(original.key()) });
            if let Err(error) = original.write_and_sync(expected) {
                if let Err(close) = original.close_retaining() { early_close_uncertain = true; let _ = close.retain_and_report(); }
                return Err(error);
            }
            // Keep the original exclusive CREATE HANDLE; no unreported
            // close/reopen handoff is needed for this private backup.
            backup = Some(original);
            let stage_name = format!(".sync-extend-new-{suffix}");
            stage = Some(match self.parent.create_new(&stage_name) {
                Ok(created) => created,
                Err(failure) => {
                    if let Some(created) = failure.original_created {
                        staged_custody = Some(WindowsPrivateConfigPartialArtifact {
                            created_at:self.parent.path().join(&stage_name), original_key:created.observed_key().ok() });
                        if let Err(close) = created.close_retaining() { early_close_uncertain = true; let _ = close.retain_and_report(); }
                    }
                    return Err(failure.error);
                }
            });
            staged_custody = Some(WindowsPrivateConfigPartialArtifact {
                created_at:self.parent.path().join(&stage_name), original_key:Some(stage.as_ref().expect("retained stage").key()) });
            let staged = stage.as_mut().expect("created stage retained");
            staged.write_and_sync(next)?;
            backup.as_ref().expect("original backup retained").verify_bytes(expected)?;
            self.verify()?;
            staged.verify_bytes(next)?;
            // Rename uses the original CREATE HANDLE, exact retained parent and
            // one fixed target component. There is no delete+move or two-rename gap.
            attempted = true;
            rename_replace(&staged.file, &self.parent.original.directory()?.file,
                self.path.file_name().and_then(|name| name.to_str()).expect("checked component"))?;
            staged.component = self.path.file_name().expect("checked component").to_string_lossy().into_owned();
            staged.file.sync_all()?;
            staged.verify_bytes(next)?;
            backup.as_ref().expect("original backup retained").verify_bytes(expected)?;
            self.parent.verify_original()?;
            Ok(())
        })();
        if let Err(error) = operation {
            let mut close = crate::WindowsOriginalCloseAttempt::new();
            if let Some(stage) = stage { close.append_result(stage.close_retaining()); }
            if let Some(backup) = backup { close.append_result(backup.close_retaining()); }
            let close_uncertain = if let Err(failure) = close.finish() { let _ = failure.retain_and_report(); true } else { false };
            return Err(WindowsPrivateConfigReplaceFailure { error, may_have_committed: attempted,
                original_close_uncertain: close_uncertain || early_close_uncertain, backup: backup_path, staged_custody, backup_custody });
        }
        Ok(WindowsPrivateConfigReplacement { stage: stage.expect("successful stage retained"),
            backup: backup.expect("successful backup retained"), backup_path: backup_path.expect("backup path retained"),
            old_bytes: self.bytes.clone(), new_bytes: next.into() })
    }

    pub fn close_retaining(self) -> Result<crate::ClosedWindowsOriginalResources, crate::WindowsOriginalResourceCloseFailure> {
        let mut close = crate::WindowsOriginalCloseAttempt::new();
        close.close_file(self.file); close.close_artifact_parent(self.parent); close.finish()
    }
}

/// Original CREATE custody; created_at is not a claim that the named slot is
/// still current after an attempted rename. No path-based cleanup authority.
pub struct WindowsPrivateConfigPartialArtifact {
    pub created_at: PathBuf,
    pub original_key: Option<FileKey>,
}
pub struct WindowsPrivateConfigReplaceFailure {
    pub error: io::Error,
    pub may_have_committed: bool,
    pub original_close_uncertain: bool,
    pub backup: Option<PathBuf>,
    pub staged_custody: Option<WindowsPrivateConfigPartialArtifact>,
    pub backup_custody: Option<WindowsPrivateConfigPartialArtifact>,
}

pub struct WindowsPrivateConfigReplacement {
    stage: WindowsProtectedArtifactCreator,
    backup: WindowsProtectedArtifactCreator,
    backup_path: PathBuf,
    old_bytes: Vec<u8>,
    new_bytes: Vec<u8>,
}
impl WindowsPrivateConfigReplacement {
    pub fn backup(&self) -> &Path { &self.backup_path }
    pub fn published_key(&self) -> FileKey { self.stage.original_key }
    pub fn backup_key(&self) -> FileKey { self.backup.original_key }
    pub fn verify(&self) -> io::Result<()> {
        self.stage.verify_bytes(&self.new_bytes)?;
        self.backup.verify_bytes(&self.old_bytes)
    }
    pub fn close_retaining(self) -> Result<crate::ClosedWindowsOriginalResources, crate::WindowsOriginalResourceCloseFailure> {
        let mut close = crate::WindowsOriginalCloseAttempt::new();
        close.append_result(self.stage.close_retaining());
        close.append_result(self.backup.close_retaining()); close.finish()
    }
}

fn read(file: &File) -> io::Result<Vec<u8>> {
    let length = file.metadata()?.len();
    if length == 0 || length > MAX_CONFIG as u64 { return Err(invalid("bounded existing private config required")); }
    let mut file = file;
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::with_capacity(length as usize);
    file.take(MAX_CONFIG as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != length || file.metadata()?.len() != length {
        return Err(invalid("private configuration length changed"));
    }
    Ok(bytes)
}

fn rename_replace(source: &File, parent: &File, name: &str) -> io::Result<()> {
    safe_component(name)?;
    let encoded: Vec<u16> = name.encode_utf16().collect();
    let length = (offset_of!(FILE_RENAME_INFO, FileName) + encoded.len() * 2).max(size_of::<FILE_RENAME_INFO>());
    let mut storage = vec![0usize; length.div_ceil(size_of::<usize>())];
    let header = storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    let mut status = IO_STATUS_BLOCK::default();
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSetInformationFile(handle: HANDLE, status: *mut IO_STATUS_BLOCK,
            information: *const std::ffi::c_void, length: u32, class: u32) -> i32;
    }
    // SAFETY: live original HANDLEs, aligned sized header, bounded UTF16 single
    // component. FileRenameInformationEx (class65), REPLACE_IF_EXISTS=1 plus
    // POSIX_SEMANTICS=2, is mandatory: the original target READ HANDLE remains
    // held with DELETE sharing throughout. Classic class10 refuses that case.
    // Windows versions/filesystems without this Ex operation fail closed;
    // never close the target or fall back to two renames to obtain success.
    let result = unsafe {
        std::ptr::write(header, FILE_RENAME_INFO::default());
        (*header).Anonymous.Flags = 3;
        (*header).RootDirectory = parent.as_raw_handle() as HANDLE;
        (*header).FileNameLength = (encoded.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(encoded.as_ptr(), std::ptr::addr_of_mut!((*header).FileName).cast(), encoded.len());
        NtSetInformationFile(source.as_raw_handle() as HANDLE, &mut status, header.cast(), length as u32, 65)
    };
    if result != STATUS_SUCCESS {
        // SAFETY: converts only the native status from this completed call.
        return Err(io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(result) } as i32));
    }
    Ok(())
}
