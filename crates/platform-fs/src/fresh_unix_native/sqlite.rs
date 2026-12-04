//! Original FD/VFS resources only; the Journal crate owns its sole Connection.
use super::super::{
    refuse, ClosedUnixOriginalResources, UnixOriginalCloseAttempt, UnixOriginalResourceCloseFailure,
};
use super::super::resource_close::{share_io_error, UnixIoErrorChain};
use super::sqlite_resources::{SqliteCoordination, SqliteOriginalFile};
use super::{
    FreshUnixNativeFile, OriginalUnixCasSentinel, ReacquiredUnixSqliteFile,
    ReacquiredUnixSqliteLock, SealedUnixNativeFile,
};
use crate::original_sqlite_dispatch::{reserve_registration, Dispatch, MAX_NAME_BYTES};
use rusqlite::ffi;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    ffi::CString,
    io,
    os::unix::ffi::OsStrExt,
    rc::{Rc, Weak},
};

#[path = "sqlite_callbacks.rs"]
mod callbacks;
#[path = "sqlite_read_stability.rs"]
mod read_stability;
pub use read_stability::OriginalUnixSqliteReadStability;
/// Permanent dispatch payloads are capped at 1024 * 512 bytes, excluding the
/// allocator's bookkeeping. Names never repeat; consumed slots are not reused.
pub const FRESH_UNIX_SQLITE_MAX_REGISTRATIONS: u64 =
    crate::original_sqlite_dispatch::MAX_REGISTRATIONS;
pub const FRESH_UNIX_SQLITE_MAX_DISPATCH_BYTES: usize =
    crate::original_sqlite_dispatch::MAX_DISPATCH_BYTES;
const MAX_FILE: u64 = 256 * 1024 * 1024;
const SHM_REGION: usize = 32 * 1024;

struct Mapping {
    address: *mut std::ffi::c_void,
    bytes: usize,
}

struct State<'namespace> {
    session: Rc<()>,
    files: [SqliteOriginalFile<'namespace>; 4],
    coordination: SqliteCoordination<'namespace>,
    paths: [CString; 4],
    poisoned: Cell<bool>,
    active_files: Cell<usize>,
    main_opened: Cell<bool>,
    main_active: Cell<bool>,
    main_open_permitted: Cell<bool>,
    mappings: RefCell<BTreeMap<i32, Mapping>>,
    shm_locks: Cell<u8>,
}

impl State<'_> {
    fn on_original_thread(&self) -> bool {
        self.files[0].namespace().on_original_thread()
    }
    fn verify(&self) -> io::Result<()> {
        if !self.on_original_thread() {
            return Err(refuse("original Unix SQLite used from foreign thread"));
        }
        if self.poisoned.get() {
            return Err(refuse("original Unix SQLite owner is poisoned"));
        }
        self.files[0].namespace().with_observation(|phase| {
            super::sqlite_observation::verify_resources(phase, &self.files, &self.coordination)
        })
    }

    fn unmap(&self) -> io::Result<()> {
        let mut maps = self
            .mappings
            .try_borrow_mut()
            .map_err(|_| refuse("original Unix SQLite mapping is borrowed"))?;
        let mut first = None;
        let mut later = Vec::new();
        maps.retain(|_, map| {
            // SAFETY: these are exact owned mmap addresses/lengths. A successful
            // unmap removes that entry once; failed mappings remain retained.
            if unsafe { libc::munmap(map.address, map.bytes) } == 0 {
                false
            } else {
                let error = io::Error::last_os_error();
                if first.is_none() {
                    first = Some(error);
                } else {
                    later.push(error);
                }
                true
            }
        });
        match first {
            Some(first) => Err(io::Error::new(
                first.kind(),
                UnixIoErrorChain {
                    first,
                    later,
                    actual_closed_descriptors: 0,
                    uncertain_close_attempts: 0,
                    retained_parent_scopes: 0,
                },
            )),
            None => Ok(()),
        }
    }
}

struct Registration<'namespace> {
    state: Box<State<'namespace>>,
    table: Box<ffi::sqlite3_vfs>,
    name: CString,
    dispatch: Box<Dispatch>,
    registered: bool,
    published: bool,
}

/// Owns only actual original files and VFS state. No Connection is accepted or
/// returned; the higher-level Journal owner retains its single Connection.
pub struct FreshUnixNativeSqliteIo<'namespace> {
    registration: Option<Registration<'namespace>>,
}

/// A stopped ordinary sidecar retains its actual acquisition provenance.
/// Existing members remain acquisitions; only O_EXCL results are creators.
pub enum OrdinaryUnixSqliteSidecar<'namespace> {
    Existing(ReacquiredUnixSqliteFile<'namespace>),
    Created(FreshUnixNativeFile<'namespace>),
}

/// An opaque identity issued by one actual live IO owner. Descriptive keys
/// cannot construct it, and it does not keep the IO or namespace alive.
pub struct OriginalUnixSqliteSessionBinding {
    session: Weak<()>,
}

/// Borrowed access to the already opened four originals and CAS lock. There is
/// no serialized form or constructor from paths, descriptors, keys or hashes.
pub struct OriginalUnixSqliteSessionLoan<'owner, 'namespace> {
    original: &'owner FreshUnixNativeSqliteIo<'namespace>,
}

impl OriginalUnixSqliteSessionLoan<'_, '_> {
    fn verify_retention_root(&self, root: &super::OriginalUnixNativeRoot<'_>) -> io::Result<()> {
        self.verify()?;
        root.verify()?;
        let state = &self.original.registration.as_ref().expect("original session").state;
        let first = &state.files[0];
        if !first.namespace().same_original(&root.namespace)
            || !std::ptr::eq(first.parent(), root.original.original.as_ref())
        {
            return Err(refuse("retention requires the actual VFS original data parent loan"));
        }
        Ok(())
    }

    pub fn verify_retention_worktree(&self, root: &super::OriginalUnixNativeRoot<'_>) -> io::Result<()> {
        self.verify()?;
        root.verify()?;
        let state = &self.original.registration.as_ref().expect("original session").state;
        if !state.files[0].namespace().same_original(&root.namespace) {
            return Err(refuse("retention worktree requires the actual original namespace loan"));
        }
        Ok(())
    }

    pub fn verify_retention_member(
        &self, root: &super::OriginalUnixNativeRoot<'_>,
        member: &super::ObservedUnixNativeFile<'_>, relative: &str,
    ) -> io::Result<()> {
        self.verify_retention_root(root)?;
        let first = &self.original.registration.as_ref().expect("original session").state.files[0];
        member.retention_ancestry(first.namespace(), first.parent(), relative)?;
        self.verify()
    }

    pub fn verify_retention_creator(
        &self, root: &super::OriginalUnixNativeRoot<'_>,
        member: &super::SealedUnixNativeFile<'_>, relative: &str,
    ) -> io::Result<()> {
        self.verify_retention_root(root)?;
        let first = &self.original.registration.as_ref().expect("original session").state.files[0];
        member.retention_ancestry(first.namespace(), first.parent(), relative)?;
        self.verify()
    }

    pub fn verify(&self) -> io::Result<()> {
        self.original.verify_connection_opened()
    }

    pub fn binding(&self) -> io::Result<OriginalUnixSqliteSessionBinding> {
        self.verify()?;
        Ok(OriginalUnixSqliteSessionBinding {
            session: Rc::downgrade(
                &self
                    .original
                    .registration
                    .as_ref()
                    .expect("actual original session")
                    .state
                    .session,
            ),
        })
    }

    pub fn verify_binding(&self, binding: &OriginalUnixSqliteSessionBinding) -> io::Result<()> {
        self.verify()?;
        let state = &self
            .original
            .registration
            .as_ref()
            .expect("actual original session")
            .state;
        if !binding.session.ptr_eq(&Rc::downgrade(&state.session)) {
            return Err(refuse("different original Unix SQLite session"));
        }
        Ok(())
    }

    /// Namespace, actual parent, main/WAL/rollback/SHM and CAS descriptors are
    /// observations only. They never recreate this loan or the session binding.
    pub fn observed_keys(&self) -> io::Result<[super::super::UnixProtectedArtifactKey; 7]> {
        self.verify()?;
        let state = &self
            .original
            .registration
            .as_ref()
            .expect("actual original session")
            .state;
        Ok([
            state.files[0].namespace().key()?,
            state.files[0].parent().key()?,
            state.files[0].key()?,
            state.files[1].key()?,
            state.files[2].key()?,
            state.files[3].key()?,
            state.coordination.key()?,
        ])
    }

    /// Actual held-file lengths and immutable maxima in VFS slot order:
    /// main, WAL, rollback journal, SHM. Descriptive values grant no reservation.
    pub fn file_extents(&self) -> io::Result<[(u64, u64); 4]> {
        self.verify()?;
        let observed = (|| {
            let state = &self.original.registration.as_ref().expect("actual original session").state;
            let mut extents = [(0, 0); 4];
            for (slot, file) in state.files.iter().enumerate() {
                let length = file.file().metadata()?.len();
                let maximum = file.maximum();
                if length > maximum {
                    return Err(refuse("held original SQLite extent exceeds its maximum"));
                }
                extents[slot] = (length, maximum);
            }
            Ok(extents)
        })();
        self.finish_extent_observation(observed)
    }

    /// Read the actual held main descriptor at offset zero without moving its
    /// shared cursor, cloning a descriptor, or opening a pathname.
    pub fn database_page_format(&self) -> io::Result<(u32, u8)> {
        use std::os::unix::fs::FileExt;
        self.verify()?;
        let observed = (|| {
            let state = &self.original.registration.as_ref().expect("actual original session").state;
            let mut header = [0u8; 100];
            state.files[0].file().read_exact_at(&mut header, 0)?;
            if &header[..16] != b"SQLite format 3\0" {
                return Err(refuse("held original SQLite main header magic differs"));
            }
            let encoded = u16::from_be_bytes([header[16], header[17]]);
            let page = if encoded == 1 { 65_536 } else { u32::from(encoded) };
            if !(512..=65_536).contains(&page) || !page.is_power_of_two()
                || page.checked_sub(u32::from(header[20])).is_none_or(|usable| usable < 480)
            {
                return Err(refuse("held original SQLite main page format differs"));
            }
            Ok((page, header[20]))
        })();
        self.finish_extent_observation(observed)
    }

    /// Freshly compare every actual slot: current <= required <= held maximum.
    /// This check does not allocate, grow, unlock, transfer or close any file.
    pub fn require_file_extents(&self, required: [u64; 4]) -> io::Result<()> {
        self.verify()?;
        let checked = (|| {
            let extents = self.file_extents()?;
            for (slot, ((current, maximum), needed)) in extents.into_iter().zip(required).enumerate() {
                if current > needed || needed > maximum {
                    let name = ["main", "WAL", "rollback", "SHM"][slot];
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!(
                        "held original SQLite physical extent capacity exceeded: slot={name} current={current} needed={needed} admitted={maximum}",
                    )));
                }
            }
            Ok(())
        })();
        self.finish_extent_observation(checked)
    }

    fn finish_extent_observation<T>(&self, observed: io::Result<T>) -> io::Result<T> {
        match (observed, self.verify()) {
            (Ok(value), Ok(())) => Ok(value),
            (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
            (Err(first), Err(later)) => Err(io::Error::new(first.kind(), UnixIoErrorChain {
                first, later: vec![later], actual_closed_descriptors: 0,
                uncertain_close_attempts: 0, retained_parent_scopes: 0,
            })),
        }
    }

    /// The complete intent must be durable on a sealed original creator in the
    /// same actual data parent and namespace before the Journal admits effects.
    pub fn verify_durable_intent(
        &self,
        file: &SealedUnixNativeFile<'_>,
        expected: &[u8],
    ) -> io::Result<()> {
        self.verify()?;
        let state = &self
            .original
            .registration
            .as_ref()
            .expect("actual original session")
            .state;
        file.verify_ordered_bytes(&[expected])?;
        if !state.files[0]
            .namespace()
            .same_original(&file.original.namespace)
            || state.files[0].parent().key()? != file.original.original.parent.key()?
            || state.files.iter().any(|native| {
                native
                    .key()
                    .is_ok_and(|key| key == file.original.original.key())
            })
            || state.coordination.key()? == file.original.original.key()
        {
            return Err(refuse("original Unix session intent scope differs"));
        }
        self.verify()
    }

    /// Revalidate and synchronize an existing bounded recovery description.
    /// This remains a readonly observation: no O_EXCL creator or native write
    /// capability is manufactured from its pathname, key, or matching bytes.
    pub fn verify_recovered_description(
        &self, root: &super::OriginalUnixNativeRoot<'_>,
        member: &super::ObservedUnixNativeFile<'_>, relative: &str, expected: &[u8],
    ) -> io::Result<()> {
        if expected.is_empty() || expected.len() > 1024 * 1024 {
            return Err(refuse("original recovery description byte bound"));
        }
        self.verify_retention_member(root, member, relative)?;
        if member.read_bounded()? != expected {
            return Err(refuse("original recovery description bytes differ"));
        }
        member.original.as_ref().ok_or_else(|| refuse("original recovery observation closed"))?.sync_all()?;
        member.parent.as_ref().ok_or_else(|| refuse("original recovery parent closed"))?
            .directories.last().ok_or_else(|| refuse("original recovery parent absent"))?.file.sync_all()?;
        self.verify_retention_member(root, member, relative)?;
        if member.read_bounded()? != expected {
            return Err(refuse("original recovery synchronized description changed"));
        }
        self.verify()
    }
}

pub struct FreshUnixNativeSqliteIoFailure<'namespace> {
    pub error: io::Error,
    pub later_errors: Vec<io::Error>,
    pub actual_closed_descriptors: usize,
    original: Option<FreshUnixNativeSqliteIo<'namespace>>,
    pub original_close: Option<UnixOriginalResourceCloseFailure>,
}

impl std::fmt::Debug for FreshUnixNativeSqliteIoFailure<'_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("FreshUnixNativeSqliteIoFailure")
            .field("error", &self.error)
            .field("later_errors", &self.later_errors.len())
            .field("actual_closed_descriptors", &self.actual_closed_descriptors)
            .field("original_owner_retained", &self.original.is_some())
            .field("original_close_uncertain", &self.original_close.is_some())
            .finish()
    }
}

impl FreshUnixNativeSqliteIoFailure<'_> {
    pub fn retains_original_owner(&self) -> bool {
        self.original.is_some()
    }
    pub fn has_retained_originals(&self) -> bool {
        self.original.is_some()
            || self
                .original_close
                .as_ref()
                .is_some_and(|failure| failure.retained_parent_scopes() != 0)
    }
    pub fn actual_closed_descriptors(&self) -> usize {
        self.actual_closed_descriptors
            + self
                .original_close
                .as_ref()
                .map_or(0, |failure| failure.actual_closed_descriptors)
    }

    pub fn into_error_pair(mut self) -> (io::Error, Self) {
        let later = std::mem::take(&mut self.later_errors);
        let error = if later.is_empty() { self.error } else {
            io::Error::new(self.error.kind(), UnixIoErrorChain {
                first: self.error, later,
                // Bare IO prefix only; the retained original_close owns its
                // separate prefix. The failure getter is the canonical total.
                actual_closed_descriptors: self.actual_closed_descriptors,
                uncertain_close_attempts: 0,
                retained_parent_scopes: 0,
            })
        };
        let (reported, retained) = share_io_error(error);
        self.error = retained;
        (reported, self)
    }

    pub fn close_remaining(mut self) -> Self {
        if let Some(original) = self.original.take() {
            match original.close_retaining() {
                Ok(closed) => {
                    self.actual_closed_descriptors += closed.actual_closed_descriptors();
                }
                Err(mut later) => {
                    self.actual_closed_descriptors += later.actual_closed_descriptors;
                    self.original = later.original.take();
                    self.later_errors.push(later.error);
                    self.later_errors.append(&mut later.later_errors);
                    if let Some(later) = later.original_close.take() {
                        let mut close = UnixOriginalCloseAttempt::new();
                        if let Some(previous) = self.original_close.take() {
                            close.append_result(Err(previous));
                        }
                        close.append_result(Err(later));
                        self.original_close = close.finish().err();
                    }
                }
            }
        }
        if let Some(original) = self.original_close.take() {
            let mut original = original.close_remaining();
            // The earlier first is already shared with this IO failure. Move
            // only newly encountered parent-close errors into its ordered tail.
            self.later_errors.append(&mut original.later_errors);
            self.original_close = Some(original);
        }
        self
    }
}

impl<'namespace> FreshUnixNativeSqliteIo<'namespace> {
    /// File order is main, WAL, rollback journal, SHM. Every value comes from an
    /// actual O_EXCL creator in one original parent and this exact namespace.
    pub fn acquire(
        files: [FreshUnixNativeFile<'namespace>; 4],
        coordination: OriginalUnixCasSentinel<'namespace>,
    ) -> Result<Self, FreshUnixNativeSqliteIoFailure<'namespace>> {
        Self::acquire_resources(
            files.map(SqliteOriginalFile::Created),
            SqliteCoordination::Created(coordination),
            false,
        )
    }

    /// Consume independently acquired existing originals. These retain their
    /// distinct acquisition type throughout the shared native VFS protocol.
    pub fn reacquire(
        files: [ReacquiredUnixSqliteFile<'namespace>; 4],
        coordination: ReacquiredUnixSqliteLock<'namespace>,
    ) -> Result<Self, FreshUnixNativeSqliteIoFailure<'namespace>> {
        Self::acquire_resources(
            files.map(SqliteOriginalFile::Acquired),
            SqliteCoordination::Acquired(coordination),
            true,
        )
    }

    /// Enter an explicitly admitted ordinary image with an existing main and
    /// empty original sidecars. The consumer must hold its durable adoption
    /// intent before this mutating call; all capacity/namespace/slot checks are
    /// identical to the ordinary original VFS. SHM is sized on this same FD.
    pub fn adopt_ordinary(
        main: ReacquiredUnixSqliteFile<'namespace>,
        sidecars: [OrdinaryUnixSqliteSidecar<'namespace>; 3],
        coordination: ReacquiredUnixSqliteLock<'namespace>,
    ) -> Result<Self, FreshUnixNativeSqliteIoFailure<'namespace>> {
        let [wal, rollback, shm] = sidecars.map(|file| match file {
            OrdinaryUnixSqliteSidecar::Existing(file) => SqliteOriginalFile::Acquired(file),
            OrdinaryUnixSqliteSidecar::Created(file) => SqliteOriginalFile::Created(file),
        });
        Self::acquire_resources(
            [SqliteOriginalFile::Acquired(main), wal, rollback, shm],
            SqliteCoordination::Acquired(coordination), false,
        )
    }

    fn acquire_resources(
        files: [SqliteOriginalFile<'namespace>; 4],
        coordination: SqliteCoordination<'namespace>,
        existing: bool,
    ) -> Result<Self, FreshUnixNativeSqliteIoFailure<'namespace>> {
        // Each successful reservation is permanently consumed, even if a later
        // open fails. Admission occurs before any registration allocation.
        let reserved = reserve_registration();
        let mut random = [0u8; 16];
        let (number, dispatch) = match reserved.and_then(|number| {
            getrandom::fill(&mut random)
                .map_err(|_| io::Error::other("Unix SQLite registration randomness unavailable"))?;
            Ok((number, Dispatch::new()?))
        }) {
            Ok(reserved) => reserved,
            Err(error) => {
                let mut close = UnixOriginalCloseAttempt::new();
                for file in files {
                    close.append_result(file.close_retaining());
                }
                close.append_result(coordination.close_retaining());
                let (actual_closed_descriptors, original_close, later_errors) = match close.finish() {
                    Ok(closed) => (closed.actual_closed_descriptors(), None, Vec::new()),
                    Err(failure) => {
                        let (reported, failure) = failure.into_error_pair();
                        (0, Some(failure), vec![reported])
                    },
                };
                return Err(FreshUnixNativeSqliteIoFailure {
                    error,
                    later_errors,
                    actual_closed_descriptors,
                    original: None,
                    original_close,
                });
            }
        };
        let paths = std::array::from_fn(|index| {
            let source = &files[index];
            // Components were bounded and NUL checked by the actual creator.
            CString::new(
                source
                    .parent()
                    .path
                    .join(OsStr::from_bytes(source.component().to_bytes()))
                    .as_os_str()
                    .as_bytes(),
            )
            .expect("checked original Unix SQLite path")
        });
        let random = u128::from_ne_bytes(random);
        let name = CString::new(format!(
            "sync-fresh-unix-{}-{number}-{random:032x}",
            std::process::id()
        ))
        .expect("fixed Unix SQLite registration encoding");
        let state = Box::new(State {
            session: Rc::new(()),
            files,
            coordination,
            paths,
            poisoned: Cell::new(false),
            active_files: Cell::new(0),
            main_opened: Cell::new(false),
            main_active: Cell::new(false),
            main_open_permitted: Cell::new(false),
            mappings: RefCell::new(BTreeMap::new()),
            shm_locks: Cell::new(0),
        });
        let mut owner = Self {
            registration: Some(Registration {
                state,
                table: callbacks::table(),
                name,
                registered: false,
                published: false,
                dispatch: Box::new(dispatch),
            }),
        };
        let opened = (|| -> io::Result<()> {
            let reg = owner.registration.as_mut().expect("original registration");
            reg.state.verify()?;
            if number == 0 || number == u64::MAX {
                return Err(refuse("Unix SQLite registration generation exhausted"));
            }
            if reg.name.to_bytes_with_nul().len() > MAX_NAME_BYTES {
                return Err(refuse("bounded permanent Unix SQLite dispatch payload"));
            }
            let first = &reg.state.files[0];
            let parent = first.parent().key()?;
            let expected = [
                "journal.sqlite",
                "journal.sqlite-wal",
                "journal.sqlite-journal",
                "journal.sqlite-shm",
            ];
            for (index, file) in reg.state.files.iter().enumerate() {
                if !file.namespace().same_original(first.namespace())
                    || file.parent().key()? != parent
                    || file.component().to_bytes() != expected[index].as_bytes()
                    || file.maximum() > MAX_FILE
                    || index > 0 && !existing && file.file().metadata()?.len() != 0
                {
                    return Err(refuse("exact original Unix SQLite creator set required"));
                }
            }
            if !reg
                .state
                .coordination
                .namespace()
                .same_original(first.namespace())
                || reg.state.coordination.parent().key()? != parent
                || reg.state.files[3].maximum() < SHM_REGION as u64
                || reg.state.files[3].maximum() % SHM_REGION as u64 != 0
            {
                return Err(refuse("original Unix SQLite CAS/SHM owner scope differs"));
            }
            if existing {
                if reg.state.files[3].file().metadata()?.len() != reg.state.files[3].maximum() {
                    return Err(refuse("existing Unix SHM original allocation differs"));
                }
            } else {
                reg.state.files[3]
                    .file()
                    .set_len(reg.state.files[3].maximum())?;
                reg.state.files[3].file().sync_all()?;
            }
            reg.table.zName = reg.name.as_ptr();
            reg.dispatch
                .publish((&*reg.state as *const State<'_>).cast_mut().cast());
            reg.table.pAppData = (&*reg.dispatch as *const Dispatch).cast_mut().cast();
            reg.published = true;
            // SAFETY: table/name/state are stable boxed values retained until
            // the same connection and all its IO callbacks have closed.
            if unsafe { ffi::sqlite3_vfs_register(&mut *reg.table, 0) } != ffi::SQLITE_OK {
                return Err(io::Error::other(
                    "original Unix SQLite VFS registration refused",
                ));
            }
            reg.registered = true;
            owner.verify()
        })();
        match opened {
            Ok(()) => Ok(owner),
            Err(error) => Err(FreshUnixNativeSqliteIoFailure {
                error,
                later_errors: Vec::new(),
                actual_closed_descriptors: 0,
                original: Some(owner),
                original_close: None,
            }),
        }
    }

    pub fn verify(&self) -> io::Result<()> {
        self.registration
            .as_ref()
            .ok_or_else(|| refuse("original Unix SQLite registration closed"))?
            .state
            .verify()?;
        Ok(())
    }

    pub fn single_open_scope(&self) -> io::Result<FreshUnixSqliteOpenScope<'_, 'namespace>> {
        self.verify()?;
        let reg = self
            .registration
            .as_ref()
            .expect("actual original VFS registration");
        if reg.state.main_opened.get() || reg.state.main_open_permitted.replace(true) {
            return Err(refuse(
                "original Unix SQLite main open already permitted or consumed",
            ));
        }
        Ok(FreshUnixSqliteOpenScope { original: self })
    }

    pub fn verify_connection_opened(&self) -> io::Result<()> {
        self.verify()?;
        let state = &self
            .registration
            .as_ref()
            .expect("original VFS registration")
            .state;
        if !state.main_opened.get()
            || !state.main_active.get()
            || state.active_files.get() == 0
            || state.main_open_permitted.get()
        {
            return Err(refuse(
                "one completed original Unix SQLite main open required",
            ));
        }
        Ok(())
    }

    pub fn session_loan(&self) -> io::Result<OriginalUnixSqliteSessionLoan<'_, 'namespace>> {
        self.verify_connection_opened()?;
        Ok(OriginalUnixSqliteSessionLoan { original: self })
    }

    pub fn close_retaining(
        mut self,
    ) -> Result<ClosedUnixOriginalResources, FreshUnixNativeSqliteIoFailure<'namespace>> {
        let mut first = None;
        let mut later_errors = Vec::new();
        let reg = self
            .registration
            .as_mut()
            .expect("original registration retained until close");
        // Every IO callback must end before its owner can close the originals.
        // A recorded callback failure never becomes a successful witness.
        if let Err(error) = reg.state.verify() {
            if first.is_none() {
                first = Some(error);
            } else {
                later_errors.push(error);
            }
        }
        let active = reg.state.active_files.get() != 0;
        let mapped = !reg.state.mappings.borrow().is_empty();
        for error in [
            active.then(|| refuse("original Unix SQLite IO remains live")),
            mapped.then(|| refuse("original Unix SQLite mapping remains live")),
        ].into_iter().flatten() {
            if first.is_none() { first = Some(error); } else { later_errors.push(error); }
        }
        if active || mapped {
            return Err(FreshUnixNativeSqliteIoFailure {
                error: first.take().expect("live original IO/mapping failure recorded"),
                later_errors,
                actual_closed_descriptors: 0,
                original: Some(self),
                original_close: None,
            });
        }
        if reg.registered {
            // SAFETY: the same connection is closed and no callback context or
            // mapping remains. Unregister precedes every descriptor terminal.
            if unsafe { ffi::sqlite3_vfs_unregister(&mut *reg.table) } != ffi::SQLITE_OK {
                let error = refuse("original Unix SQLite VFS unregister failed");
                if first.is_none() {
                    first = Some(error);
                } else {
                    later_errors.push(error);
                }
                return Err(FreshUnixNativeSqliteIoFailure {
                    error: first.take().expect("VFS unregister failure recorded"),
                    later_errors,
                    actual_closed_descriptors: 0,
                    original: Some(self),
                    original_close: None,
                });
            }
            reg.registered = false;
        }
        let reg = self
            .registration
            .take()
            .expect("unregistered original resources");
        reg.dispatch.clear();
        let Registration {
            state,
            table,
            dispatch,
            name,
            published,
            ..
        } = reg;
        if published {
            // SQLite callers can retain a global table lookup past unregister.
            // Keep only this bounded inert table/name/dispatch, never live state.
            let _ = Box::leak(table);
            let _ = Box::leak(dispatch);
            std::mem::forget(name);
        }
        let State {
            files,
            coordination,
            ..
        } = *state;
        let mut close = UnixOriginalCloseAttempt::new();
        for file in files {
            close.append_result(file.close_retaining());
        }
        close.append_result(coordination.close_retaining());
        match close.finish() {
            Ok(closed) if first.is_none() && later_errors.is_empty() => Ok(closed),
            Ok(closed) => Err(FreshUnixNativeSqliteIoFailure {
                error: first.take().expect("earlier original failure"),
                later_errors,
                actual_closed_descriptors: closed.actual_closed_descriptors(),
                original: None,
                original_close: None,
            }),
            Err(failure) => {
                let (close_error, failure) = failure.into_error_pair();
                let error = match first.take() {
                    Some(first) => {
                        later_errors.push(close_error);
                        first
                    }
                    None => close_error,
                };
                Err(FreshUnixNativeSqliteIoFailure {
                    error,
                    later_errors,
                    actual_closed_descriptors: 0,
                    original: None,
                    original_close: Some(failure),
                })
            }
        }
    }
}

impl Drop for FreshUnixNativeSqliteIo<'_> {
    fn drop(&mut self) {
        // Cancellation/implicit drop cannot close SQLite before proving its
        // callbacks ended. Preserve the actual objects until explicit terminal.
        if let Some(registration) = self.registration.take() {
            let _ = Box::leak(Box::new(registration));
        }
    }
}

use std::ffi::OsStr;

/// A short original owner loan permits one main xOpen. Strings only route that
/// open; neither they nor cached VFS pointers can reconstruct the owner scope.
pub struct FreshUnixSqliteOpenScope<'owner, 'namespace> {
    original: &'owner FreshUnixNativeSqliteIo<'namespace>,
}
impl FreshUnixSqliteOpenScope<'_, '_> {
    pub fn database_path(&self) -> io::Result<&str> {
        self.original.verify()?;
        self.original
            .registration
            .as_ref()
            .expect("actual registration")
            .state
            .paths[0]
            .to_str()
            .map_err(io::Error::other)
    }
    pub fn vfs_name(&self) -> io::Result<&str> {
        self.original.verify()?;
        self.original
            .registration
            .as_ref()
            .expect("actual registration")
            .name
            .to_str()
            .map_err(io::Error::other)
    }
}
impl Drop for FreshUnixSqliteOpenScope<'_, '_> {
    fn drop(&mut self) {
        if let Some(registration) = self.original.registration.as_ref() {
            registration.state.main_open_permitted.set(false);
        }
    }
}

impl OriginalUnixSqliteSessionLoan<'_, '_> {
    pub(super) fn verify_cas_disposal_observed(
        &self, member: &super::ObservedUnixNativeFile<'_>, relative: &str,
    ) -> io::Result<()> {
        self.verify()?;
        let first = &self.original.registration.as_ref().expect("original CAS session").state.files[0];
        member.retention_ancestry(first.namespace(), first.parent(), relative)?;
        self.verify()
    }

    pub(super) fn verify_cas_disposal_creator(
        &self, member: &super::SealedUnixNativeFile<'_>, relative: &str,
    ) -> io::Result<()> {
        self.verify()?;
        let first = &self.original.registration.as_ref().expect("original CAS session").state.files[0];
        member.retention_ancestry(first.namespace(), first.parent(), relative)?;
        self.verify()
    }
}
