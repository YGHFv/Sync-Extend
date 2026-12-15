//! Android-only original-FD WAL VFS, one same-thread primary/CAS connection pair.
use super::{AndroidJournalOriginals, AndroidNativeResourceCloseFailure,
    AndroidReplacementObservationScope, AndroidReplacementSlotObservations,
    ClosedUnixOriginalResources, UnixOriginalCloseAttempt, refuse};
use rusqlite::{ffi, Connection};
use std::{cell::{Cell, RefCell}, collections::BTreeMap, ffi::{CString, c_int}, fs::File,
    io, os::{fd::AsRawFd, unix::fs::MetadataExt}, ptr, rc::Rc,
    sync::{Arc, atomic::{AtomicBool, AtomicU64, Ordering}}, time::{Duration, Instant}};

mod copy_actor;
pub use copy_actor::{AndroidFileCopyIo,AndroidFileCopyTerminal};
mod delete_actor;
pub use delete_actor::{AndroidFileDeleteIo,AndroidFileDeleteTerminal};
mod directory_actor;
pub use directory_actor::{AndroidDirectoryIo, AndroidDirectoryTerminal};
mod callbacks;
mod locking;
mod cas_actor;
mod retained;
pub use retained::{AndroidReplacementJournalSqlite, AndroidReplacementJournalTerminal};
pub use cas_actor::{AndroidCasIo, AndroidCasStage};
const MIB: u64 = 1024 * 1024;
// Main/WAL/SHM/rollback; actual KEEP_SIZE reservations, not promised free space.
const LIMITS: [u64; 4] = [64 * MIB, 16 * MIB, MIB, 64 * MIB];
const REGION: usize = 32768;
const MAX_REGIONS: usize = 32;
const PATHS: [&str; 4] = [
    "/data/adb/sync-extend-native/state/journal.sqlite",
    "/data/adb/sync-extend-native/state/journal.sqlite-wal",
    "/data/adb/sync-extend-native/state/journal.sqlite-shm",
    "/data/adb/sync-extend-native/state/journal.sqlite-journal",
];
static NEXT: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct OpenRecord { class: usize, level: c_int, shm: [u8; 8] }
struct Mapping { address: *mut std::ffi::c_void, bytes: usize }
struct State {
    graph: RefCell<Option<AndroidJournalOriginals>>,
    errors: RefCell<Vec<io::Error>>,
    omitted_errors: Cell<usize>,
    files: RefCell<BTreeMap<u64, OpenRecord>>,
    next_file: Cell<u64>,
    mappings: RefCell<Vec<Option<Mapping>>>,
    directory_closing: Cell<bool>,
    file_delete_mode: bool,
    file_copy_mode: bool,
    reservations: Cell<bool>,
    unmapped: Cell<usize>,
}

impl State {
    fn note(&self, error: io::Error) -> io::Error {
        let (reported, retained) = UnixOriginalCloseAttempt::share_error(error);
        let mut errors = self.errors.borrow_mut();
        if errors.len() < 16 { errors.push(retained); }
        else {
            // DELETE keeps every actual overflow error object as well as count.
            if self.file_delete_mode||self.file_copy_mode{std::mem::forget(retained);}
            self.omitted_errors.set(self.omitted_errors.get().saturating_add(1));
        }
        reported
    }
    fn failed(&self) -> bool { self.directory_closing.get() || !self.errors.borrow().is_empty() }
    fn directory_work_cap(&self) -> io::Result<()> {
        let graph = self.graph.borrow();
        if let Some(directory) = graph.as_ref().and_then(|graph| graph.directory.as_ref()) {
            directory.cap(directory.work_end)?;
        }
        if let Some(delete)=graph.as_ref().and_then(|graph|graph.file_delete.as_ref()){delete.cap(delete.work_end)?;}
        if let Some(copy)=graph.as_ref().and_then(|graph|graph.file_copy.as_ref()){copy.cap(copy.work_end)?;}
        Ok(())
    }
    fn with_file<T>(&self, class: usize, action: impl FnOnce(&File) -> io::Result<T>) -> io::Result<T> {
        let graph = self.graph.borrow();
        let graph = graph.as_ref().ok_or_else(|| refuse("Android SQLite original graph consumed"))?;
        let index = *graph.files.get(class).ok_or_else(|| refuse("Android SQLite original class absent"))?;
        action(&graph.prefix.originals[index].file)
    }
    // Mutable SQLite bytes are permitted only inside this consumed VFS owner.
    // The original prefix still validates every FD/slot/label/mount/caller;
    // the earlier quiescent snapshot is deliberately not a live-byte promise.
    fn verify(&self) -> io::Result<()> {
        let graph = self.graph.borrow();
        let graph = graph.as_ref().ok_or_else(|| refuse("Android SQLite graph absent"))?;
        if self.directory_closing.get() {
            if (graph.directory.is_none() && graph.file_delete.is_none() && graph.file_copy.is_none()) || graph.files.iter().any(|index| *index >= graph.prefix.originals.len()) {
                return Err(refuse("directory terminal lost original cleanup graph"));
            }
            // Only cleanup callbacks can enter: failed() rejects all work and
            // non-cleanup callbacks. Do not require a poisoned business fence
            // to release owned locks/contexts; no new open/write is admitted.
            return Ok(());
        }
        if graph.prefix.first_error.is_some() { return Err(refuse("Android original prefix failed")); }
        graph.verify_vfs_prefix()?;
        graph.verify_cas()?;
        if graph.files.len() != 4 || !graph.prefix.originals[graph.files[0]].locked {
            return Err(refuse("Android SQLite original main coordination absent"));
        }
        for (class, index) in graph.files.iter().enumerate() {
            let meta = graph.prefix.originals[*index].file.metadata()?;
            let allocated = meta.blocks().checked_mul(512).ok_or_else(|| refuse("Android SQLite allocation overflow"))?;
            if meta.len() > LIMITS[class] || allocated > LIMITS[class] + MIB ||
                self.reservations.get() && allocated < LIMITS[class] {
                return Err(refuse("Android SQLite actual logical/physical bound changed"));
            }
        }
        Ok(())
    }
    fn work(&self) -> io::Result<()> {
        if self.failed() { return Err(refuse("Android SQLite owner permanently failed")); }
        self.directory_work_cap()?;
        self.verify()?;
        self.directory_work_cap()
    }
    fn reserve_file(&self, class: usize) -> io::Result<()> {
        self.directory_work_cap()?;
        self.with_file(class, |file| {
            // SAFETY: the same live original owns fd; KEEP_SIZE allocates within
            // our fixed extent budget without changing SQLite's logical EOF.
            if unsafe { libc::fallocate(file.as_raw_fd(), libc::FALLOC_FL_KEEP_SIZE,
                0, LIMITS[class] as libc::off_t) } != 0 { return Err(io::Error::last_os_error()); }
            Ok(())
        })?;
        self.directory_work_cap()
    }
    fn resize(&self, class: usize, length: u64) -> io::Result<()> {
        if length > LIMITS[class] || class == 2 { return Err(refuse("Android SQLite truncate authority")); }
        self.with_file(class, |file| file.set_len(length))?;
        // ftruncate can release the original reservation: restore it before
        // reporting success. A failure is an actual partial effect and poisons.
        self.reserve_file(class)
    }
    fn reserve(&self) -> io::Result<()> {
        self.work()?;
        self.with_file(0, |file| {
            let mut fs = std::mem::MaybeUninit::<libc::statvfs>::uninit();
            // SAFETY: retained original and writable statvfs output.
            if unsafe { libc::fstatvfs(file.as_raw_fd(), fs.as_mut_ptr()) } != 0 { return Err(io::Error::last_os_error()); }
            // SAFETY: successful fstatvfs initialized fs.
            let fs = unsafe { fs.assume_init() };
            let free = (fs.f_bavail as u64).checked_mul(fs.f_frsize as u64)
                .ok_or_else(|| refuse("Android SQLite free-space overflow"))?;
            if free < LIMITS.iter().sum::<u64>() + 64 * MIB { return Err(refuse("Android SQLite reservation free-space floor")); }
            Ok(())
        })?;
        for class in 0..4 { self.reserve_file(class)?; }
        self.reservations.set(true);
        self.verify()
    }
    fn map(&self, id: u64, region: c_int, bytes: c_int, extend: c_int) -> io::Result<*mut std::ffi::c_void> {
        if bytes != REGION as c_int || region < 0 || region as usize >= MAX_REGIONS ||
            self.files.borrow().get(&id).is_none_or(|record| record.class != 0) {
            return Err(refuse("Android original SHM region/class bound"));
        }
        let region = region as usize;
        let mut maps = self.mappings.borrow_mut();
        if let Some(Some(map)) = maps.get(region) { return Ok(map.address); }
        let end = ((region + 1) * REGION) as u64;
        let pointer = self.with_file(2, |file| {
            if file.metadata()?.len() < end {
                if extend == 0 { return Ok(ptr::null_mut()); }
                file.set_len(end)?;
                self.reserve_file(2)?;
            }
            // SAFETY: live original SHM FD, fixed aligned bounded region. Its
            // File and mapping are retained until both original connections end.
            let pointer = unsafe { libc::mmap(ptr::null_mut(), REGION,
                libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED,
                file.as_raw_fd(), (region * REGION) as libc::off_t) };
            if pointer == libc::MAP_FAILED { return Err(io::Error::last_os_error()); }
            Ok(pointer)
        })?;
        if pointer.is_null() { return Ok(pointer); }
        if maps.len() <= region { maps.resize_with(region + 1, || None); }
        maps[region] = Some(Mapping { address: pointer, bytes: REGION });
        Ok(pointer)
    }
}

/// Real original connection pair. It cannot move threads through its Rc graph.
/// Closure loans cannot move/replace/close an owned Connection or escape a
/// Statement borrowing it. This is SQL ownership, not publication permission.
#[must_use = "close both original Android SQLite connections explicitly"]
pub struct AndroidJournalSqlite {
    state: Option<Rc<State>>,
    table: Option<Box<ffi::sqlite3_vfs>>,
    name: Option<CString>,
    registered: bool,
    registration_owner: bool,
    primary: Option<Connection>,
    cas: Option<Connection>,
    pending: Option<ptr::NonNull<ffi::sqlite3>>,
    closed_connections: usize,
    terminal_attempted: bool,
    schema_work: Arc<AtomicBool>,
}

/// Original primary SQL view. Hook setters compose the same absolute work cap;
/// no DerefMut or owned Connection escapes this scoped borrow.
pub struct AndroidJournalSqliteWork<'a> { connection: &'a mut Connection, deadline: Instant }
impl std::ops::Deref for AndroidJournalSqliteWork<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection { self.connection }
}
impl AndroidJournalSqliteWork<'_> {
    pub fn progress_handler<F>(&mut self, num_ops: i32, mut handler: Option<F>) -> rusqlite::Result<()>
    where F: FnMut() -> bool + Send + 'static {
        let deadline = self.deadline;
        self.connection.progress_handler(num_ops.clamp(1, 1000), Some(move ||
            Instant::now() >= deadline || handler.as_mut().is_some_and(|handler| handler())))
    }
    /// Compose a caller COMMIT veto with this original absolute work cap.
    /// None removes only the caller veto; it never removes the deadline veto.
    pub fn commit_hook<F>(&mut self, mut hook: Option<F>) -> rusqlite::Result<()>
    where F: FnMut() -> bool + Send + 'static {
        let deadline = self.deadline;
        self.connection.commit_hook(Some(move ||
            Instant::now() >= deadline || hook.as_mut().is_some_and(|hook| hook())))
    }
    pub fn transaction(&mut self) -> rusqlite::Result<rusqlite::Transaction<'_>> {
        rusqlite::Transaction::new_unchecked(self.connection, rusqlite::TransactionBehavior::Deferred)
    }
    pub fn transaction_with_behavior(&mut self, behavior: rusqlite::TransactionBehavior)
        -> rusqlite::Result<rusqlite::Transaction<'_>> {
        rusqlite::Transaction::new_unchecked(self.connection, behavior)
    }
}
struct SchemaWork(Arc<AtomicBool>);
impl Drop for SchemaWork { fn drop(&mut self) { self.0.store(false, Ordering::Release); } }

#[must_use = "failure retains actual live original connections/maps/FD graph"]
pub struct AndroidJournalSqliteFailure {
    pub first_error: io::Error,
    pub later_errors: Vec<io::Error>,
    pub omitted_errors: usize,
    retained: Option<AndroidJournalSqlite>,
    native_close: Option<AndroidNativeResourceCloseFailure>,
    directory_facts: Option<super::AndroidDirectoryFacts>,
    directory_custody: Option<super::directory::DirectoryFailureCustody>,
}
impl std::fmt::Debug for AndroidJournalSqliteFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("AndroidJournalSqliteFailure").field("first", &self.first_error)
            .field("retained", &self.retained.is_some()).field("native_close", &self.native_close).finish()
    }
}
impl AndroidJournalSqliteFailure {
    pub fn original_close_failure(&self) -> Option<&AndroidNativeResourceCloseFailure> { self.native_close.as_ref() }
    pub fn retained_connections(&self) -> usize { self.retained.as_ref().map_or(0, |owner|
        usize::from(owner.primary.is_some()) + usize::from(owner.cas.is_some()) + usize::from(owner.pending.is_some())) }
    // A failed open may need to close already acquired children. This is a
    // single explicit close attempt, never retry of a consumed uncertain FD.
    pub fn close_children_retaining(mut self) -> Self {
        if self.retained.as_ref().is_some_and(|owner| owner.terminal_attempted) { return self; }
        if let Some(owner) = self.retained.take() {
            let state = owner.state.as_ref().expect("retained Android owner").clone();
            let (_, retained) = UnixOriginalCloseAttempt::share_error(self.first_error);
            state.errors.borrow_mut().insert(0, retained);
            state.errors.borrow_mut().append(&mut self.later_errors);
            match owner.close_retaining() {
                Err(failure) => failure,
                Ok(_) => unreachable!("first failure cannot become a successful close"),
            }
        } else { self }
    }
}

#[derive(Debug)]
pub struct AndroidJournalSqliteClosed {
    originals: ClosedUnixOriginalResources,
    connections: usize,
    regions: usize,
}
impl AndroidJournalSqliteClosed {
    pub fn actual_closed_descriptors(&self) -> usize { self.originals.actual_closed_descriptors() }
    pub fn actual_closed_connections(&self) -> usize { self.connections }
    pub fn actual_unmapped_regions(&self) -> usize { self.regions }
}

fn sqlite_error(code: c_int) -> io::Error {
    io::Error::other(rusqlite::Error::SqliteFailure(ffi::Error::new(code), None))
}

impl AndroidJournalSqlite {
    pub fn open(mut graph: AndroidJournalOriginals) -> Result<Self, AndroidJournalSqliteFailure> {
        let initial = graph.revalidate().err();
        let file_delete_mode=graph.file_delete_deadline.is_some();
        let file_copy_mode=graph.file_copy_deadline.is_some();
        let state = Rc::new(State { graph: RefCell::new(Some(graph)), errors: RefCell::new(Vec::new()),
            omitted_errors: Cell::new(0), files: RefCell::new(BTreeMap::new()), next_file: Cell::new(1),
            mappings: RefCell::new(Vec::new()), directory_closing: Cell::new(false), file_delete_mode, file_copy_mode, reservations: Cell::new(false), unmapped: Cell::new(0) });
        let name = CString::new(format!("android-original-journal-{}-{}", std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed))).expect("fixed VFS name");
        let mut table = callbacks::registration();
        table.zName = name.as_ptr();
        table.pAppData = Rc::into_raw(state.clone()).cast_mut().cast();
        let mut owner = Self { state: Some(state.clone()), table: Some(table), name: Some(name),
            registered: false, registration_owner: true, primary: None, cas: None,
            pending: None, closed_connections: 0, terminal_attempted: false,
            schema_work: Arc::new(AtomicBool::new(false)) };
        if let Some(error) = initial { return Err(owner.failure(error, None)); }
        let setup = (|| {
            state.directory_work_cap()?;
            state.claim_shm_lifetime()?;
            state.reserve()?;
            state.directory_work_cap()?;
            // SAFETY: this stable Box, name and raw Rc remain retained in owner
            // until explicit unregister after every original xOpen has ended.
            let result = unsafe { ffi::sqlite3_vfs_register(owner.table.as_deref_mut().expect("table"), 0) };
            if result != ffi::SQLITE_OK { return Err(sqlite_error(result)); }
            owner.registered = true;
            owner.open_one(false)?;
            owner.open_one(true)?;
            state.work()
        })();
        match setup { Ok(()) => Ok(owner), Err(error) => Err(owner.failure(error, None)) }
    }

    fn failure(self, error: io::Error, native_close: Option<AndroidNativeResourceCloseFailure>) -> AndroidJournalSqliteFailure {

        if self.state.as_ref().is_some_and(|state|state.file_copy_mode){
            let facts=self.file_copy_facts();let state=self.state.as_ref().expect("original copy state");
            let reported=state.note(error);let mut errors=std::mem::take(&mut *state.errors.borrow_mut());let mut first=errors.remove(0);
            let custody=super::copy::FailureCustody::capture(&mut first,&mut errors,facts);let _=Box::leak(Box::new(custody));let _=Box::leak(Box::new(reported));
            let omitted_errors=state.omitted_errors.get();return AndroidJournalSqliteFailure{first_error:first,later_errors:errors,omitted_errors,
                retained:Some(self),native_close,directory_facts:None,directory_custody:None};
        }
        let directory_facts = self.directory_facts();
        if let Some(facts)=self.file_delete_facts(){
            // Root shared original errors and known partial facts even if a raw
            // failure is dropped before the caller chooses its typed terminal.
            let state=self.state.as_ref().expect("delete original state");
            let reported=state.note(error);
            let mut errors=std::mem::take(&mut *state.errors.borrow_mut());
            let mut first=errors.remove(0);
            let custody=super::file_delete::FailureCustody::capture(&mut first,&mut errors,Some(facts));
            let _=Box::leak(Box::new(custody));
            // The actual first error is shared above; this new reported view
            // is retained too, never substituted for its errno/source.
            let _=Box::leak(Box::new(reported));
            let omitted_errors=state.omitted_errors.get();
            return AndroidJournalSqliteFailure{first_error:first,later_errors:errors,omitted_errors,
                retained:Some(self),native_close,directory_facts:None,directory_custody:None};
        }
        let state = self.state.as_ref().expect("actual Android SQLite state");
        let _ = state.note(error);
        let mut errors = std::mem::take(&mut *state.errors.borrow_mut());
        let mut first_error = errors.remove(0);
        let omitted_errors = state.omitted_errors.get();
        let directory_custody = directory_facts.clone().map(|facts|
            super::directory::DirectoryFailureCustody::capture(&mut first_error, &mut errors, Some(facts)));
        AndroidJournalSqliteFailure { first_error, later_errors: errors, omitted_errors,
            retained: Some(self), native_close, directory_facts, directory_custody }
    }

    fn open_one(&mut self, cas: bool) -> io::Result<()> {
        self.state.as_ref().expect("original state").directory_work_cap()?;
        let filename = CString::new(PATHS[0]).expect("fixed path");
        let mut raw = ptr::null_mut();
        // SAFETY: fresh output, stable explicit original-FD VFS; no CREATE,
        // shared cache, default VFS or pathname adoption is permitted.
        let result = unsafe { ffi::sqlite3_open_v2(filename.as_ptr(), &mut raw,
            ffi::SQLITE_OPEN_READWRITE | ffi::SQLITE_OPEN_NOMUTEX | ffi::SQLITE_OPEN_PRIVATECACHE |
                ffi::SQLITE_OPEN_EXRESCODE, self.name.as_ref().expect("name").as_ptr()) };
        // Record even SQLite's failed-open handle before inspecting its result.
        self.pending = ptr::NonNull::new(raw);
        if result != ffi::SQLITE_OK { return Err(sqlite_error(result)); }
        let raw = self.pending.ok_or_else(|| refuse("SQLite successful open without original handle"))?;
        // SAFETY: pending holds this exact owned sqlite3_open_v2 handle. No
        // Rust Connection exists yet; conversion transfers ownership once.
        let connection = unsafe { Connection::from_handle_owned(raw.as_ptr()) }.map_err(io::Error::other)?;
        self.pending = None;
        let slot = if cas { &mut self.cas } else { &mut self.primary };
        *slot = Some(connection);
        let connection = slot.as_mut().expect("same acquired connection");
        connection.busy_timeout(Duration::ZERO).map_err(io::Error::other)?;
        connection.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_ATTACHED, 0).map_err(io::Error::other)?;
        connection.execute_batch("PRAGMA temp_store=MEMORY; PRAGMA mmap_size=0; PRAGMA foreign_keys=ON; \
            PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=0; PRAGMA locking_mode=NORMAL;")
            .map_err(io::Error::other)?;
        let mode: String = connection.pragma_query_value(None, "journal_mode", |row| row.get(0)).map_err(io::Error::other)?;
        if !mode.eq_ignore_ascii_case("wal") { return Err(refuse("original Android Journal must remain WAL")); }
        // Force each actual primary/CAS connection through its real main/WAL/
        // SHM callbacks before returning, rather than returning lazy handles.
        let _: i64 = connection.query_row("SELECT count(*) FROM main.sqlite_schema", [], |row| row.get(0)).map_err(io::Error::other)?;
        let schema_work = self.schema_work.clone();
        connection.authorizer(Some(move |context: rusqlite::hooks::AuthContext<'_>| {
            use rusqlite::hooks::{AuthAction, Authorization};
            match context.action {
                AuthAction::Attach { .. } | AuthAction::Detach { .. } | AuthAction::Unknown { .. } => Authorization::Deny,
                AuthAction::Pragma { pragma_name, pragma_value } => {
                    let name = pragma_name.to_ascii_lowercase();
                    if schema_work.load(Ordering::Acquire) && matches!(name.as_str(),
                        "journal_mode" | "synchronous" | "foreign_keys" | "user_version" | "max_page_count") {
                        return Authorization::Allow;
                    }
                    if matches!(name.as_str(), "table_info" | "table_xinfo" | "index_list" | "index_info" |
                        "index_xinfo" | "foreign_key_list" | "foreign_key_check" | "integrity_check" | "quick_check") ||
                        pragma_value.is_none() && matches!(name.as_str(), "user_version" | "schema_version" |
                            "page_count" | "page_size" | "freelist_count" | "journal_mode" | "database_list" | "data_version") {
                        Authorization::Allow
                    } else { Authorization::Deny }
                }
                _ => Authorization::Allow,
            }
        })).map_err(io::Error::other)?;
        Ok(())
    }

    /// Observe only this attempt's exact user/preimage/stage slots through the
    /// same original graph. No SQL loan is held across the native action; the
    /// Journal caller supplies its genuine before/after paired read snapshots.
    /// Result::Ok means all three slots/full snapshots passed the final guard,
    /// never that any historical syscall, COMMIT or durability is known.
    pub fn observe_replacement_slots(&mut self, attempt: &str, user_component: &str,
        deadline: Instant) -> io::Result<()> {
        let state = self.state.as_ref().expect("same original state").clone();
        if self.terminal_attempted {
            return Err(state.note(refuse("replacement observation after original terminal attempt")));
        }
        super::replacement_observation_deadline(deadline).map_err(|error| state.note(error))?;
        state.work().map_err(|error| state.note(error))?;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut graph = state.graph.borrow_mut();
            graph.as_mut().ok_or_else(|| refuse("replacement observation original graph absent"))?
                .observe_replacement_slots(attempt, user_component, deadline)
        }));
        let result = match result {
            Ok(Err(error)) => Ok(Err(state.note(error))),
            Err(panic) => { let _ = state.note(refuse("replacement observation original action panicked")); Err(panic) }
            Ok(Ok(())) => Ok(Ok(())),
        };
        let after = state.verify().and_then(|()| super::replacement_observation_deadline(deadline));
        if let Err(error) = after {
            let error = state.note(error);
            if matches!(&result, Ok(Ok(()))) { return Err(error); }
        }
        match result {
            Ok(Ok(())) if !state.failed() => Ok(()),
            Ok(Ok(())) => Err(refuse("replacement observation original graph failed")),
            Ok(Err(error)) => Err(error),
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    /// Pure captured facts: no state.work(), revalidation, IO or retry. Partial
    /// facts remain accessible after a failed native/SQL tail or poisoned graph.
    pub fn replacement_slot_observations(&self) -> AndroidReplacementSlotObservations {
        let Some(state) = self.state.as_ref() else {
            return AndroidReplacementSlotObservations::unobserved(None);
        };
        let graph = state.graph.borrow();
        graph.as_ref().map_or_else(|| AndroidReplacementSlotObservations::unobserved(None),
            |graph| graph.replacement_slot_observations())
    }

    /// Pure original acquisition scope, also available before any payload read.
    pub fn replacement_observation_scope(&self) -> Option<AndroidReplacementObservationScope> {
        let state = self.state.as_ref()?;
        let graph = state.graph.borrow();
        graph.as_ref()?.replacement_observation_scope()
    }

    /// Scoped original SQL loans; T cannot borrow either input connection.
    /// No DerefMut, raw-handle getter or ownership-moving API is supplied.
    pub fn with_connections<T>(&mut self, action: impl FnOnce(&Connection, &Connection) -> rusqlite::Result<T>) -> io::Result<T> {
        let state = self.state.as_ref().expect("original state");
        state.work().map_err(|error| state.note(error))?;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(||
            action(self.primary.as_ref().expect("primary"), self.cas.as_ref().expect("CAS"))));
        let result = match result {
            Ok(Err(error)) => Ok(Err(state.note(io::Error::other(error)))),
            Err(panic) => { let _ = state.note(refuse("Android SQL loan panicked")); Err(panic) }
            Ok(Ok(value)) => Ok(Ok(value)),
        };
        let after = state.verify();
        if let Err(error) = after { let error = state.note(error); if matches!(&result, Ok(Ok(_))) { return Err(error); } }
        match result {
            Ok(Ok(value)) if !state.failed() => Ok(value),
            Ok(Ok(_)) => Err(refuse("Android SQLite callback failed during SQL loan")),
            Ok(Err(error)) => Err(error),
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    /// Dedicated bounded Journal configuration/business loan; schema purpose
    /// is scoped, resets on unwind, and never issues publication authority.
    /// Both original connections remain in this same owner throughout.
    pub fn with_work_io<T>(&mut self, deadline: Instant, configure_schema: bool,
        action: impl FnOnce(&mut AndroidJournalSqliteWork<'_>, &Connection) -> io::Result<T>) -> io::Result<T> {
        let state = self.state.as_ref().expect("same original state").clone();
        state.work().map_err(|error| state.note(error))?;
        if Instant::now() >= deadline { return Err(state.note(io::Error::new(io::ErrorKind::TimedOut,
            "Android Journal original work deadline exhausted"))); }
        self.schema_work.store(configure_schema, Ordering::Release);
        let purpose = SchemaWork(self.schema_work.clone());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut primary = AndroidJournalSqliteWork { connection: self.primary.as_mut().expect("primary"), deadline };
            primary.progress_handler(1000, None::<fn() -> bool>).map_err(io::Error::other)?;
            let cas = self.cas.as_mut().expect("CAS");
            cas.progress_handler(1000, Some(move || Instant::now() >= deadline)).map_err(io::Error::other)?;
            action(&mut primary, cas)
        }));
        drop(purpose);
        let result = match result {
            Ok(Err(error)) => Ok(Err(state.note(error))),
            Err(panic) => { let _ = state.note(refuse("Android Journal original work panicked")); Err(panic) }
            Ok(Ok(value)) => Ok(Ok(value)),
        };
        let after = state.verify().and_then(|()| if Instant::now() >= deadline {
            Err(io::Error::new(io::ErrorKind::TimedOut, "Android Journal work exceeded original deadline"))
        } else { Ok(()) });
        if let Err(error) = after { let error = state.note(error); if matches!(&result, Ok(Ok(_))) { return Err(error); } }
        match result {
            Ok(Ok(value)) if !state.failed() => Ok(value),
            Ok(Ok(_)) => Err(refuse("Android Journal original callback failed")),
            Ok(Err(error)) => Err(error),
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    /// SQL and FD operations alternate without holding a graph RefCell loan
    /// across SQLite callbacks. The scoped actor shares this exact owner.
    pub fn with_cas_work_io<T>(&mut self, deadline: Instant,
        action: impl FnOnce(&mut AndroidJournalSqliteWork<'_>, &Connection, &mut AndroidCasIo<'_>) -> io::Result<T>) -> io::Result<T> {
        let state = self.state.as_ref().expect("same original state").clone();
        let binding = {
            let graph = state.graph.borrow();
            graph.as_ref().and_then(|graph| graph.cas.as_ref()).map(|cas| (cas.content.clone(), cas.length))
        };
        let (content, length) = binding.ok_or_else(|| state.note(refuse("same original CAS acquisition absent")))?;
        let mut actor = AndroidCasIo { state, deadline, content, length, _loan: std::marker::PhantomData };
        self.with_work_io(deadline, false, |primary, cas| action(primary, cas, &mut actor))
    }

    pub fn close_retaining(mut self) -> Result<AndroidJournalSqliteClosed, AndroidJournalSqliteFailure> {
        if self.state.as_ref().is_some_and(|state|state.file_copy_mode){return Err(self.failure(refuse("COPY purpose requires typed close_file_copy_retaining terminal"),None));}

        if self.file_delete_facts().is_some(){
            return Err(self.failure(refuse("delete purpose requires owned close_file_delete_retaining terminal"),None));
        }
        if self.directory_facts().is_some() {
            return Err(self.failure(refuse("directory purpose requires owned close_directory_retaining terminal"), None));
        }
        if self.terminal_attempted {
            return Err(self.failure(refuse("Android SQLite original terminal already attempted; no retry"), None));
        }
        self.terminal_attempted = true;
        let state = self.state.as_ref().expect("state").clone();
        if let Err(error) = state.verify() { let _ = state.note(error); }
        if let Some(raw) = self.pending {
            // SAFETY: same retained failed-open handle; no Rust owner aliases it.
            let result = unsafe { ffi::sqlite3_close(raw.as_ptr()) };
            if result != ffi::SQLITE_OK { return Err(self.failure(sqlite_error(result), None)); }
            self.pending = None;
            self.closed_connections += 1;
        }
        for cas in [true, false] {
            let slot = if cas { &mut self.cas } else { &mut self.primary };
            if let Some(connection) = slot.take() {
                match connection.close() {
                    Ok(()) => self.closed_connections += 1,
                    Err((connection, error)) => {
                        *slot = Some(connection);
                        return Err(self.failure(io::Error::other(error), None));
                    }
                }
            }
        }
        if !state.files.borrow().is_empty() || Rc::strong_count(&state) != 3 {
            return Err(self.failure(refuse("Android SQLite original callback children remain"), None));
        }
        if state.failed() { return Err(self.failure(refuse("failed Android SQLite graph retained after child close"), None)); }
        let cleanup = (|| {
            state.verify()?;
            // All statements and both original DB handles are closed. No xOpen
            // can still use these mappings; stop on the first munmap failure.
            for map in state.mappings.borrow_mut().iter_mut().rev() {
                if let Some(mapping) = map.as_ref() {
                    // SAFETY: actual live original mmap region, unique group owner.
                    if unsafe { libc::msync(mapping.address, mapping.bytes, libc::MS_SYNC) } != 0 { return Err(io::Error::last_os_error()); }
                    // SAFETY: every original connection/context has ended; this
                    // consumes the exact retained region once, never via Drop.
                    if unsafe { libc::munmap(mapping.address, mapping.bytes) } != 0 { return Err(io::Error::last_os_error()); }
                    *map = None;
                    state.unmapped.set(state.unmapped.get() + 1);
                }
            }
            for class in [1, 3] {
                if state.with_file(class, |file| Ok(file.metadata()?.len()))? != 0 {
                    return Err(refuse("Android SQLite close left a hot WAL/rollback; originals retained"));
                }
            }
            state.with_file(2, |file| file.set_len(0))?;
            // Return unused reserved extents without changing any main bytes.
            state.reservations.set(false);
            for (class, maximum) in LIMITS.iter().enumerate() {
                state.with_file(class, |file| {
                    let length = file.metadata()?.len();
                    if length < *maximum {
                        // SAFETY: same original extent, strictly at/after EOF;
                        // never punches live main bytes or uncheckpointed WAL.
                        if unsafe { libc::fallocate(file.as_raw_fd(), libc::FALLOC_FL_PUNCH_HOLE |
                            libc::FALLOC_FL_KEEP_SIZE, length as libc::off_t,
                            (*maximum - length) as libc::off_t) } != 0 { return Err(io::Error::last_os_error()); }
                    }
                    file.sync_all()
                })?;
            }
            let mut graph = state.graph.borrow_mut();
            let graph = graph.as_mut().expect("same graph");
            graph.snapshot = Some(graph.read_snapshot()?);
            graph.verify_all()?;
            let parent = graph.prefix.state.expect("original state");
            graph.prefix.originals[parent].file.sync_all()
        })();
        if let Err(error) = cleanup { return Err(self.failure(error, None)); }
        if self.registered {
            // SAFETY: stable original table; both DB handles and every context
            // have actually closed, and no safe API exported another opener.
            let result = unsafe { ffi::sqlite3_vfs_unregister(self.table.as_deref_mut().expect("table")) };
            if result != ffi::SQLITE_OK { return Err(self.failure(sqlite_error(result), None)); }
            self.registered = false;
        }
        if self.registration_owner {
            // SAFETY: consumes the exact single raw Rc registered in pAppData.
            unsafe { drop(Rc::from_raw(self.table.as_ref().expect("table").pAppData.cast::<State>())) };
            self.registration_owner = false;
        }
        let graph = state.graph.borrow_mut().take().expect("same original graph");
        let originals = match graph.close_retaining() {
            Ok(closed) => closed,
            Err(mut failure) => {
                let actual = std::mem::replace(&mut failure.failure.error, refuse("shared original close error slot"));
                let (reported, retained) = UnixOriginalCloseAttempt::share_error(actual);
                failure.failure.error = retained;
                return Err(self.failure(reported, Some(failure)));
            }
        };
        let closed = AndroidJournalSqliteClosed { originals, connections: self.closed_connections, regions: state.unmapped.get() };
        self.state = None; self.table = None; self.name = None;
        Ok(closed)
    }
}

impl Drop for AndroidJournalSqlite {
    fn drop(&mut self) {
        if self.state.is_some() {
            // No automatic Connection::drop, unregister, munmap or File drop
            // beneath an unobserved/failed child. The process owns this bounded
            // retained graph until explicit terminal handling or process exit.
            let _ = Box::leak(Box::new((self.state.take(), self.table.take(), self.name.take(),
                self.primary.take(), self.cas.take(), self.pending.take())));
        }
    }
}
