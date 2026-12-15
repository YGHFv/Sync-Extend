use crate::{Journal, JournalError, Result};
use std::{
    fs::{self, File, OpenOptions, TryLockError},
    path::{Path, PathBuf},
};
use sync_extend_core_model::ContentId;

fn try_lock(file: &File, shared: bool, busy: &'static str) -> Result<()> {
    // Rust 1.92's File locks return Unsupported on Android. Use the same
    // kernel flock API as the local writer locks for every operation there.
    #[cfg(target_os = "android")]
    let acquired = (if shared {
        fs2::FileExt::try_lock_shared(file)
    } else {
        fs2::FileExt::try_lock_exclusive(file)
    })
    .map_err(|error| {
        if error.kind() == std::io::ErrorKind::WouldBlock {
            TryLockError::WouldBlock
        } else {
            TryLockError::Error(error)
        }
    });
    #[cfg(not(target_os = "android"))]
    let acquired = if shared {
        file.try_lock_shared()
    } else {
        file.try_lock()
    };
    acquired.map_err(|error| match error {
        TryLockError::WouldBlock => JournalError::Invariant(busy),
        TryLockError::Error(error) => error.into(),
    })
}

/// Cooperative process-lifetime CAS coordination, not a content pin or delete right.
pub struct CasAccessGuard {
    file: Option<File>,
    path: PathBuf,
    #[cfg(target_os = "linux")]
    original_linux: Option<sync_extend_platform_fs::LinuxStorageCasCoordinationGuard>,
    #[cfg(target_os = "linux")]
    linux_close_tracker: Option<LinuxCasAccessCloseTracker>,
    #[cfg(windows)]
    _directories: Vec<sync_extend_platform_fs::LockedDirectory>,
    #[cfg(windows)]
    ordinary_capture_close: bool,
}

impl CasAccessGuard {
    /// End the actual coordination resources without reopening their slots.
    #[cfg(windows)]
    pub(crate) fn close_original_resources(
        self,
    ) -> std::result::Result<
        sync_extend_platform_fs::ClosedWindowsOriginalResources,
        sync_extend_platform_fs::WindowsOriginalResourceCloseFailure,
    > {
        let mut terminal = sync_extend_platform_fs::WindowsOriginalCloseAttempt::new();
        let Self {
            file, _directories, ..
        } = self;
        if let Some(file) = file {
            terminal.close_file(file);
        }
        for directory in _directories {
            terminal.close_directory(directory);
        }
        terminal.finish()
    }

    fn shared(database: &Path) -> Result<Self> {
        Self::shared_impl(database, true)
    }

    #[cfg(windows)]
    fn shared_existing(database: &Path) -> Result<Self> {
        Self::shared_impl(database, false)
    }

    fn shared_impl(database: &Path, allow_create: bool) -> Result<Self> {
        let parent = database
            .parent()
            .ok_or(JournalError::Invariant("CAS lock parent missing"))?;
        let path = parent.join("cas-access.lock");
        #[cfg(windows)]
        let mut directories = Vec::new();
        for ancestor in parent.ancestors() {
            let metadata = fs::symlink_metadata(ancestor)?;
            if !metadata.is_dir() || unsafe_metadata(&metadata) {
                return Err(JournalError::Invariant("unsafe CAS coordination directory"));
            }
            #[cfg(windows)]
            {
                let directory = sync_extend_platform_fs::LockedDirectory::open(ancestor)?;
                directory.require_case_insensitive()?;
                directories.push(directory);
            }
        }
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if !metadata.is_file() || unsafe_metadata(&metadata) || metadata.len() != 0 {
                    return Err(JournalError::Invariant("unsafe CAS coordination file"));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && allow_create => {}
            Err(e) => return Err(e.into()),
        }
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create(allow_create)
            .truncate(false);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // Deny ordinary replacement of the sentinel while a lock handle lives.
            options.share_mode(0x1 | 0x2).custom_flags(0x00200000);
        }
        let file = options.open(&path)?;
        try_lock(&file, true, "CAS exclusive access is running")?;
        let guard = Self {
            file: Some(file),
            path,
            #[cfg(target_os = "linux")]
            original_linux: None,
            #[cfg(target_os = "linux")]
            linux_close_tracker: None,
            #[cfg(windows)]
            _directories: directories,
            #[cfg(windows)]
            ordinary_capture_close: true,
        };
        guard.verify()?;
        Ok(guard)
    }


    #[cfg(target_os="linux")]
    pub(crate) fn try_retirement_exclusive_retaining(&mut self)->Result<()>{
        if self.file.is_some(){return Err(JournalError::Invariant("mixed retirement guard refused"));}
        self.original_linux.as_mut().ok_or(JournalError::Invariant("actual original retirement guard absent"))?.try_exclusive()?;
        self.verify()
    }
    pub(crate) fn try_exclusive(&mut self) -> Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(original) = &mut self.original_linux {
            original.try_exclusive().map_err(|error| {
                if error.kind() == std::io::ErrorKind::WouldBlock {
                    JournalError::Invariant("original Linux CAS readers are running")
                } else {
                    error.into()
                }
            })?;
            return self.verify();
        }
        // A failed upgrade grants nothing; callers roll back their DB transaction.
        let file = self.file.as_ref().ok_or(JournalError::Invariant(
            "ordinary CAS coordination descriptor absent",
        ))?;
        #[cfg(target_os = "android")]
        fs2::FileExt::unlock(file)?;
        #[cfg(not(target_os = "android"))]
        file.unlock()?;
        try_lock(file, false, "CAS readers are running")?;
        self.verify()
    }

    pub(crate) fn verify(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(original) = &self.original_linux {
            if self.file.is_some() {
                return Err(JournalError::Invariant(
                    "original Linux CAS guard cannot contain an escaping ordinary descriptor",
                ));
            }
            original.verify()?;
            return Ok(());
        }
        let file = self.file.as_ref().ok_or(JournalError::Invariant(
            "ordinary CAS coordination descriptor absent",
        ))?;
        let held = file.metadata()?;
        let named = fs::symlink_metadata(&self.path)?;
        if !held.is_file()
            || !named.is_file()
            || held.len() != 0
            || named.len() != 0
            || unsafe_metadata(&held)
            || unsafe_metadata(&named)
        {
            return Err(JournalError::Invariant("CAS coordination file changed"));
        }
        #[cfg(windows)]
        {
            use sync_extend_platform_fs::verify_regular_file;
            verify_regular_file(file)?;
            // Observe only the named slot. File::open's default READ sharing
            // conflicts with the retained original RW coordination handles.
            // This metadata-only nonfollowing check grants no writer authority.
            if !sync_extend_platform_fs::regular_file_matches_path(file, &self.path)? {
                return Err(JournalError::Invariant("CAS coordination identity changed"));
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if held.dev() != named.dev() || held.ino() != named.ino() || held.nlink() != 1 {
                return Err(JournalError::Invariant("CAS coordination identity changed"));
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn shared_original_linux(
        database: &Path,
        original: &sync_extend_platform_fs::LinuxStorageCasCoordinationLoan,
    ) -> Result<Self> {
        let parent = database.parent().ok_or(JournalError::Invariant(
            "original Linux CAS Journal parent absent",
        ))?;
        let guard = original.acquire_shared()?;
        let result = Self {
            file: None,
            // Audit label only; actual opens/checks/upgrade use the typed loan.
            path: parent.join("cas-access.lock"),
            original_linux: Some(guard),
            linux_close_tracker: None,
        };
        result.verify()?;
        original.verify()?;
        Ok(result)
    }

    /// Verify actual typed original possession. Ordinary and v1 guards cannot
    /// acquire an original storage capability from matching paths or keys.
    #[cfg(target_os = "linux")]
    pub fn verify_linux_storage_original(&self) -> Result<()> {
        if self.original_linux.is_none() {
            return Err(JournalError::Invariant(
                "actual original Linux CAS guard required for verification",
            ));
        }
        self.verify()
    }

    #[cfg(target_os = "linux")]
    pub fn linux_storage_exclusive(
        &self,
    ) -> Result<sync_extend_platform_fs::LinuxStorageCasExclusiveCoordination<'_>> {
        if self.file.is_some() {
            return Err(JournalError::Invariant(
                "ordinary CAS descriptor cannot issue an original exclusive borrow",
            ));
        }
        Ok(self
            .original_linux
            .as_ref()
            .ok_or(JournalError::Invariant(
                "actual original Linux CAS guard required for exclusive borrowing",
            ))?
            .exclusive_borrow()?)
    }

    /// Register a guard with the owning callback terminal. This is custody
    /// accounting only and cannot create a lock or native owner capability.
    #[cfg(target_os = "linux")]
    pub fn track_linux_storage_close(
        &mut self,
        tracker: &LinuxCasAccessCloseTracker,
    ) -> Result<()> {
        if self.linux_close_tracker.is_some() {
            return Err(JournalError::Invariant(
                "CAS guard close custody already registered",
            ));
        }
        tracker
            .0
            .lock()
            .map_err(|_| JournalError::Invariant("CAS access close custody mutex poisoned"))?
            .active += 1;
        self.linux_close_tracker = Some(tracker.clone());
        Ok(())
    }
    #[cfg(target_os = "linux")]
    pub fn close_storage_access_retaining(
        self,
    ) -> std::result::Result<(), LinuxCasAccessCloseFailure> {
        let mut failure = LinuxCasAccessCloseFailure {
            first: None,
            later: Vec::new(),
            original: Some(self),
            native_failure: None,
            guard_failure: None,
            actual_closed_descriptors: 0,
        };
        failure.advance();
        if failure.first.is_none() {
            Ok(())
        } else {
            Err(failure)
        }
    }
    #[cfg(target_os = "linux")]
    pub fn close_storage_access(self) -> Result<()> {
        self.close_storage_access_retaining()
            .map_err(LinuxCasAccessCloseFailure::retain_and_report)
    }
    #[cfg(target_os = "linux")]
    pub fn close_linux_storage_original_retaining(self) -> std::result::Result<(), LinuxCasAccessCloseFailure> {
        if self.original_linux.is_none() || self.file.is_some() {
            return Err(LinuxCasAccessCloseFailure { first: Some(JournalError::Invariant("actual unmixed original Linux CAS guard required for explicit close")),later:Vec::new(),original:Some(self),native_failure:None,guard_failure:None,actual_closed_descriptors:0 });
        }
        self.close_storage_access_retaining()
    }
    #[cfg(target_os = "linux")]
    pub fn close_linux_storage_original(self) -> Result<()> {
        if self.original_linux.is_none() || self.file.is_some() {
            let failure = LinuxCasAccessCloseFailure {
                first: Some(JournalError::Invariant(
                    "actual unmixed original Linux CAS guard required for explicit close",
                )),
                later: Vec::new(),
                original: Some(self),
                native_failure: None,
                guard_failure: None,
                actual_closed_descriptors: 0,
            };
            return Err(failure.retain_and_report());
        }
        self.close_storage_access()
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Default)]
pub struct LinuxCasAccessCloseTracker(std::sync::Arc<std::sync::Mutex<LinuxCasAccessCloseState>>);
#[cfg(target_os = "linux")]
#[derive(Default)]
struct LinuxCasAccessCloseState {
    active: usize,
    failures: Vec<LinuxCasAccessCloseFailure>,
}
#[cfg(target_os = "linux")]
impl LinuxCasAccessCloseTracker {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn has_retained_originals(&self) -> bool {
        self.0
            .lock()
            .map(|state| {
                state.active != 0
                    || state
                        .failures
                        .iter()
                        .any(LinuxCasAccessCloseFailure::has_retained_originals)
            })
            .unwrap_or(true)
    }
    pub fn close_remaining(&self) -> Vec<JournalError> {
        self.advance(true)
    }
    pub fn operation_errors(&self) -> Vec<JournalError> {
        self.advance(false)
    }
    fn advance(&self, require_no_active: bool) -> Vec<JournalError> {
        let mut state = match self.0.lock() {
            Ok(state) => state,
            Err(_) => {
                return vec![JournalError::Invariant(
                    "CAS access close custody mutex poisoned",
                )]
            }
        };
        let mut errors = Vec::new();
        for failure in std::mem::take(&mut state.failures) {
            let (error, failure) = failure.close_remaining().into_error_pair();
            errors.push(error);
            state.failures.push(failure)
        }
        if require_no_active && state.active != 0 {
            errors.push(JournalError::Invariant(
                "actual CAS operation/session guards still active",
            ));
        }
        errors
    }
}
#[cfg(target_os = "linux")]
pub struct LinuxCasAccessCloseFailure {
    first: Option<JournalError>,
    later: Vec<JournalError>,
    original: Option<CasAccessGuard>,
    native_failure: Option<sync_extend_platform_fs::UnixOriginalResourceCloseFailure>,
    guard_failure: Option<sync_extend_platform_fs::LinuxStorageCasCoordinationGuardCloseFailure>,
    actual_closed_descriptors: usize,
}
#[cfg(target_os = "linux")]
impl LinuxCasAccessCloseFailure {
    fn note(&mut self, error: JournalError) {
        if self.first.is_none() {
            self.first = Some(error)
        } else {
            self.later.push(error)
        }
    }
    fn advance(&mut self) {
        let Some(mut original) = self.original.take() else {
            return;
        };
        if let Some(failure) = self.guard_failure.take() {
            let (error, failure) = failure.close_remaining().into_error_pair();
            let retained = failure.has_retained_originals();
            self.note(error.into());
            self.guard_failure = Some(failure);
            if retained {
                self.original = Some(original);
                return;
            }
        } else if let Some(guard) = original.original_linux.take() {
            match guard.close_retaining() {
                Ok(()) => self.actual_closed_descriptors += 2,
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    let retained = failure.has_retained_originals();
                    self.note(error.into());
                    self.guard_failure = Some(failure);
                    if retained {
                        self.original = Some(original);
                        return;
                    }
                }
            }
        }
        if self.native_failure.is_some() {
            self.original = Some(original);
            return;
        }
        if let Some(file) = original.file.take() {
            let mut close = sync_extend_platform_fs::UnixOriginalCloseAttempt::new();
            close.close_file(file);
            match close.finish() {
                Ok(closed) => self.actual_closed_descriptors += closed.actual_closed_descriptors(),
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    self.note(error.into());
                    self.native_failure = Some(failure);
                    self.original = Some(original);
                    return;
                }
            }
        }
        // Empty original Drop unregisters this exact active borrow only after
        // its native children have actually ended.
    }
    pub fn has_retained_originals(&self) -> bool {
        self.original.is_some()||self.native_failure.is_some()||self.guard_failure.as_ref().is_some_and(sync_extend_platform_fs::LinuxStorageCasCoordinationGuardCloseFailure::has_retained_originals)
    }
    pub fn actual_closed_descriptors(&self) -> usize {
        self.actual_closed_descriptors
            + self
                .native_failure
                .as_ref()
                .map_or(0, |failure| failure.actual_closed_descriptors)
            + self
                .guard_failure
                .as_ref()
                .map_or(0, |failure| failure.actual_closed_descriptors())
    }
    pub fn first_error(&self) -> &JournalError {
        self.first.as_ref().expect("CAS access first close error")
    }
    pub fn later_errors(&self) -> &[JournalError] {
        &self.later
    }
    pub fn close_remaining(mut self) -> Self {
        self.advance();
        self
    }
    pub fn into_error_pair(mut self) -> (JournalError, Self) {
        let first = self.first.take().expect("CAS access first close error");
        let later = std::mem::take(&mut self.later);
        let shared = std::sync::Arc::new(if later.is_empty() {
            first
        } else {
            JournalError::Terminal {
                first: Box::new(first),
                later,
            }
        });
        self.first = Some(JournalError::SharedOriginal(std::sync::Arc::clone(&shared)));
        (JournalError::SharedOriginal(shared), self)
    }
    pub fn retain_and_report(self) -> JournalError {
        let (error, retained) = self.into_error_pair();
        let _ = Box::leak(Box::new(retained));
        error
    }
}
#[cfg(target_os = "linux")]
impl std::fmt::Debug for LinuxCasAccessCloseFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxCasAccessCloseFailure")
            .field("first", &self.first)
            .field("later", &self.later)
            .field("retained", &self.has_retained_originals())
            .finish()
    }
}
#[cfg(target_os = "linux")]
impl Drop for LinuxCasAccessCloseFailure {
    fn drop(&mut self) {
        if self.has_retained_originals() {
            let _ = Box::leak(Box::new((
                self.original.take(),
                self.native_failure.take(),
                self.guard_failure.take(),
            )));
        }
    }
}
#[cfg(target_os = "linux")]
impl Drop for CasAccessGuard {
    fn drop(&mut self) {
        let tracker = self.linux_close_tracker.take();
        if self.file.is_none() && self.original_linux.is_none() {
            if let Some(tracker) = tracker {
                if let Ok(mut state) = tracker.0.lock() {
                    state.active = state.active.saturating_sub(1);
                };
            }
            return;
        }
        let original = Self {
            file: self.file.take(),
            path: std::mem::take(&mut self.path),
            original_linux: self.original_linux.take(),
            linux_close_tracker: None,
        };
        let result = original.close_storage_access_retaining();
        if let Some(tracker) = tracker {
            match tracker.0.lock() {
                Ok(mut state) => {
                    state.active = state.active.saturating_sub(1);
                    if let Err(failure) = result {
                        state.failures.push(failure)
                    }
                }
                Err(_) => {
                    if let Err(failure) = result {
                        let _ = Box::leak(Box::new(failure));
                    }
                }
            };
        } else if let Err(failure) = result {
            let _ = Box::leak(Box::new(failure));
        }
    }
}

fn unsafe_metadata(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_type().is_symlink() || metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    metadata.file_type().is_symlink()
}

impl Journal {
    /// Inspection-only acquisition from the original v2 coordination loan.
    /// Ordinary/v1 guards are rejected before any fallback open or CREATE.
    #[cfg(target_os = "linux")]
    pub fn acquire_linux_storage_retirement_exclusive(
        &self,
        content: &ContentId,
    ) -> Result<CasAccessGuard> {
        if self.original_linux_cas_coordination.is_none() {
            return Err(JournalError::Invariant(
                "Unix retirement requires an acquired original v2 CAS coordination loan",
            ));
        }
        let mut guard = self.acquire_cas_coordination()?;
        self.require_cas_access(content)?;
        guard.try_exclusive()?;
        guard.linux_storage_exclusive()?.verify()?;
        Ok(guard)
    }

    /// Acquire cooperative session exclusion before any per-content fence checks.
    /// This is not a persistent owner and cannot override an existing fence.
    pub fn acquire_cas_session(&self) -> Result<CasAccessGuard> {
        self.acquire_cas_coordination()
    }

    pub fn acquire_cas_access(&self, content: &ContentId) -> Result<CasAccessGuard> {
        let guard = self.acquire_cas_coordination()?;
        self.require_cas_access(content)?;
        Ok(guard)
    }


    #[cfg(target_os="linux")]
    pub(crate) fn acquire_retirement_coordination_retaining(&self,custody:&mut crate::storage_retirement_unix::ownership::Custody)->Result<()>{
        let original=self.original_linux_cas_coordination.as_ref().ok_or(JournalError::Invariant("actual original Linux CAS coordination required"))?;
        self.linux_storage_cas_coordination_key()?.ok_or(JournalError::Invariant("original Linux CAS coordination binding lost"))?;
        let parent=self.database_path.parent().ok_or(JournalError::Invariant("original Linux CAS Journal parent absent"))?;
        let guard=match original.acquire_shared_retaining(){Ok(guard)=>guard,Err(failure)=>{
            let(first,failure)=failure.into_error_pair();custody.platform.push(failure);return Err(first.into());
        }};
        custody.coordination=Some(CasAccessGuard{file:None,path:parent.join("cas-access.lock"),original_linux:Some(guard),linux_close_tracker:None});
        custody.coordination.as_ref().expect("registered same guard").verify()?;original.verify()?;Ok(())
    }
    pub(crate) fn acquire_cas_coordination(&self) -> Result<CasAccessGuard> {
        #[cfg(target_os = "linux")]
        if let Some(original) = &self.original_linux_cas_coordination {
            self.linux_storage_cas_coordination_key()?
                .ok_or(JournalError::Invariant(
                    "original Linux CAS coordination binding lost",
                ))?;
            return CasAccessGuard::shared_original_linux(&self.database_path, original);
        }
        #[cfg(windows)]
        if self.original_restored_image.is_some() {
            let original =
                self.original_cas_coordination
                    .as_ref()
                    .ok_or(JournalError::Invariant(
                        "restored Journal original CAS sentinel unbound",
                    ))?;
            self.verify_original_created_image()?;
            return CasAccessGuard::shared_original(&self.database_path, original);
        }
        #[cfg(windows)]
        if self.stopped_capture_existing_only {
            return CasAccessGuard::shared_existing(&self.database_path);
        }
        CasAccessGuard::shared(&self.database_path)
    }
}

// Included inside original cas_access.rs to reuse exact guard/verify/upgrade.
impl CasAccessGuard {
    /// End the actual ordinary CAS capture guard without opening a replacement.
    /// Native-original guards retain their complete original scope on refusal.
    #[cfg(windows)]
    pub fn close_stopped_capture(
        self,
    ) -> std::result::Result<
        sync_extend_platform_fs::ClosedWindowsOriginalResources,
        crate::CasCaptureCloseFailure,
    > {
        if !self.ordinary_capture_close {
            return Err(crate::CasCaptureCloseFailure {
                error: JournalError::Invariant(
                    "original-created CAS guard cannot use stopped capture close",
                ),
                original_native_guard: Some(self),
                original_resources: None,
            });
        }
        let verification_error = self.verify().err();
        let mut attempt = sync_extend_platform_fs::WindowsOriginalCloseAttempt::new();
        if let Some(error) = &verification_error {
            attempt.note_error(std::io::Error::other(error.to_string()));
        }
        let Self {
            file, _directories, ..
        } = self;
        if let Some(file) = file {
            attempt.close_file(file);
        } else {
            attempt.note_error(std::io::Error::other(
                "ordinary CAS capture descriptor absent at actual close",
            ));
        }
        for directory in _directories {
            attempt.close_directory(directory);
        }
        match attempt.finish() {
            Ok(closed) => Ok(closed),
            Err(original_resources) => {
                let error = verification_error.unwrap_or_else(|| {
                    let error = match original_resources.error.raw_os_error() {
                        Some(code) => std::io::Error::from_raw_os_error(code),
                        None => std::io::Error::new(
                            original_resources.error.kind(),
                            original_resources.error.to_string(),
                        ),
                    };
                    JournalError::from(error)
                });
                Err(crate::CasCaptureCloseFailure {
                    error,
                    original_native_guard: None,
                    original_resources: Some(original_resources),
                })
            }
        }
    }

    #[cfg(windows)]
    fn shared_original(
        database: &Path,
        original: &sync_extend_platform_fs::ReleasedOriginalCoordinationFile,
    ) -> Result<Self> {
        let parent = database
            .parent()
            .ok_or(JournalError::Invariant("original CAS parent absent"))?;
        let path = parent.join("cas-access.lock");
        original.verify(&path)?;
        // The retained original CREATE parent has DELETE access and excludes
        // a fresh read open that omits DELETE sharing. Duplicate its actual
        // read-only witness without releasing the creator or reopening its path.
        let mut directories = vec![original.retain_original_parent_directory(parent)?];
        for ancestor in parent.ancestors().skip(1) {
            let directory = sync_extend_platform_fs::LockedDirectory::open(ancestor)?;
            directory.require_local_ntfs(ancestor)?;
            directory.require_case_insensitive()?;
            directories.push(directory);
        }
        let file = original.open_for_shared_coordination(&path)?;
        try_lock(&file, true, "original CAS exclusive access running")?;
        let guard = Self {
            file: Some(file),
            path,
            _directories: directories,
            ordinary_capture_close: false,
        };
        guard.verify()?;
        original.verify(&guard.path)?;
        Ok(guard)
    }
}

#[cfg(windows)]
impl crate::OriginalJournalWriteTransition {
    pub fn acquire_original_cas_session(&self) -> crate::Result<crate::CasAccessGuard> {
        self.verify()?;
        crate::CasAccessGuard::shared_original(&self.path, &self.cas)
    }
}
