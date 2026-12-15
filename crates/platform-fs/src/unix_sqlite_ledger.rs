//! Closed private SQLite ledger kinds use retained local Unix descriptors.
//! SQLite never opens a pathname. A process-wide file lock serializes writers;
//! WAL/FULL remains responsible for durable commit and crash recovery.
use crate::UnixFileKey;
use rusqlite::{ffi, Connection, OpenFlags};
use std::{
    ffi::CString,
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

mod callbacks;
#[cfg(target_os="linux")]
mod service;
#[cfg(target_os="linux")]
pub use service::{LinuxServiceTrafficSqlite,LinuxServiceTrafficOpenFailure,LinuxServiceTrafficClosed,LinuxServiceTrafficCloseObservation};

#[derive(Clone, Copy)]
enum LedgerKind {
    StoragePullAttempt,
    StorageTraffic,
    TransportAttempt,
}

impl LedgerKind {
    fn basename(self) -> &'static str {
        match self {
            Self::StoragePullAttempt => "storage-pull-attempt-budget.sqlite",
            Self::StorageTraffic => "storage-traffic.sqlite",
            Self::TransportAttempt => "transport-attempt-budget.sqlite",
        }
    }

    fn maximum_file_bytes(self) -> u64 {
        match self {
            Self::StoragePullAttempt => 100_000 * 4096 + 1024 * 1024,
            Self::StorageTraffic => 1_000_000 * 4096 + 1024 * 1024,
            Self::TransportAttempt => 100_000 * 4096 + 1024 * 1024,
        }
    }

    fn registration(self) -> &'static str {
        match self {
            Self::StoragePullAttempt => "budget",
            Self::StorageTraffic => "storage-traffic",
            Self::TransportAttempt => "transport-attempt",
        }
    }
}
const MAX_PATH: usize = 4096;
const LOCK_WAIT: Duration = Duration::from_secs(5);
static NEXT_VFS: AtomicU64 = AtomicU64::new(1);

fn refused(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn identity(file: &File) -> io::Result<UnixFileKey> {
    let metadata = file.metadata()?;
    if metadata.ino() == 0 {
        return Err(refused("Unix ledger inode unavailable"));
    }
    Ok(UnixFileKey {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

fn descriptor(value: libc::c_int) -> io::Result<File> {
    if value < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful open/openat transfers one owned descriptor.
    Ok(unsafe { File::from_raw_fd(value) })
}

fn component(bytes: &[u8]) -> io::Result<CString> {
    if bytes.is_empty()
        || bytes.len() > 255
        || bytes == b"."
        || bytes == b".."
        || bytes.contains(&b'/')
    {
        return Err(refused("one normalized Unix ledger component required"));
    }
    CString::new(bytes).map_err(|_| refused("NUL in Unix ledger component"))
}

struct HeldDirectory {
    file: File,
    key: UnixFileKey,
    component: Option<CString>,
}

fn hold_directory(path: &Path) -> io::Result<Vec<HeldDirectory>> {
    if !path.is_absolute() || path.as_os_str().as_bytes().len() > MAX_PATH {
        return Err(refused(
            "bounded absolute transport control directory required",
        ));
    }
    // SAFETY: terminated root path and non-following directory flags.
    let root = descriptor(unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
    })?;
    let mut directories = vec![HeldDirectory {
        key: identity(&root)?,
        file: root,
        component: None,
    }];
    for part in path.components() {
        match part {
            Component::RootDir => {}
            Component::Normal(part) => {
                let name = component(part.as_bytes())?;
                // SAFETY: retained original parent and bounded terminated child.
                let file = descriptor(unsafe {
                    libc::openat(
                        directories.last().expect("parent").file.as_raw_fd(),
                        name.as_ptr(),
                        libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                    )
                })?;
                directories.push(HeldDirectory {
                    key: identity(&file)?,
                    file,
                    component: Some(name),
                });
            }
            _ => return Err(refused("normalized transport directory lineage required")),
        }
    }
    Ok(directories)
}

fn verify_directory_lineage(directories: &[HeldDirectory]) -> io::Result<()> {
    for (index, directory) in directories.iter().enumerate() {
        if !directory.file.metadata()?.is_dir() || identity(&directory.file)? != directory.key {
            return Err(refused("retained transport directory identity changed"));
        }
        let observed = if index == 0 {
            // SAFETY: terminated root path with non-following directory flags.
            descriptor(unsafe {
                libc::open(
                    c"/".as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                )
            })?
        } else {
            // SAFETY: retained predecessor and its acquired bounded component.
            descriptor(unsafe {
                libc::openat(
                    directories[index - 1].file.as_raw_fd(),
                    directory.component.as_ref().expect("child").as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                )
            })?
        };
        if identity(&observed)? != directory.key {
            return Err(refused("transport directory slot was replaced"));
        }
    }
    Ok(())
}

fn metadata_owner_present(directory: &File) -> io::Result<bool> {
    let mut output = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: retained directory, terminated fixed marker, sized output.
    let result = unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            c"journal.sqlite.metadata-owner".as_ptr(),
            output.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        Ok(false)
    } else {
        Err(error)
    }
}

/// Read-only actual directory lineage, prepared before the private worker starts.
/// File/CString fields can move to that worker without moving any SQLite VFS.
/// No caller can manufacture this proof or extract a mutable directory handle.
pub struct UnixTransportAttemptRoots {
    data: Vec<HeldDirectory>,
    control: Vec<HeldDirectory>,
    control_path: PathBuf,
    owner: u32,
    process: u32,
}

impl UnixTransportAttemptRoots {
    pub fn verify(&self) -> io::Result<()> {
        // SAFETY: effective-uid query has no arguments or pointers.
        if self.owner != unsafe { libc::geteuid() } || self.process != std::process::id() {
            return Err(refused("transport directory owner/process changed"));
        }
        verify_directory_lineage(&self.data)?;
        verify_directory_lineage(&self.control)?;
        let data = self.data.last().expect("data root");
        let control = self.control.last().expect("control root");
        let metadata = control.file.metadata()?;
        if metadata.uid() != self.owner || metadata.mode() & 0o077 != 0 {
            return Err(refused("transport control root must remain owner-only"));
        }
        for directory in &self.control {
            if metadata_owner_present(&directory.file)? {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "transport control root cannot be owned metadata or its subtree",
                ));
            }
        }
        if metadata_owner_present(&data.file)?
            && self
                .control
                .iter()
                .any(|directory| directory.key == data.key)
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "transport control directory aliases an owned data root",
            ));
        }
        Ok(())
    }
}

struct HeldFile {
    file: File,
    key: UnixFileKey,
}

struct State {
    kind: LedgerKind,
    directories: Vec<HeldDirectory>,
    files: [Option<HeldFile>; 3],
    main_path: PathBuf,
    names: [CString; 3],
    paths: [CString; 3],
    max_bytes: u64,
    read_only: bool,
    owner: u32,
    process: u32,
    poisoned: AtomicBool,
    transport_roots: Option<UnixTransportAttemptRoots>,
    #[cfg(target_os="linux")]
    service: Option<service::ServiceAcquisition>,
    #[cfg(target_os="linux")]
    service_connection: Option<crate::linux_storage_service_envelope::ServiceConnectionProbe>,
    #[cfg(target_os="linux")]
    service_close_failed: AtomicBool,
    #[cfg(target_os="linux")]
    service_errors:service::CallbackErrors,
}

impl State {
    fn parent(&self) -> &File {
        &self.directories.last().expect("retained parent").file
    }

    fn file(&self, class: usize) -> io::Result<&HeldFile> {
        self.files
            .get(class)
            .and_then(Option::as_ref)
            .ok_or_else(|| refused("Unix ledger auxiliary descriptor unavailable"))
    }

    fn observe(&self, name: &CString) -> io::Result<Option<libc::stat>> {
        let mut output = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: retained directory, terminated single component, sized stat output.
        let result = unsafe {
            libc::fstatat(
                self.parent().as_raw_fd(),
                name.as_ptr(),
                output.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result == 0 {
            // SAFETY: successful fstatat initialized the entire output.
            return Ok(Some(unsafe { output.assume_init() }));
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(error)
        }
    }

    fn verify(&self) -> io::Result<()> {
        #[cfg(target_os="linux")]
        let stamp=self.service.as_ref().map(service::ServiceAcquisition::begin_current).transpose()?;
        let result=self.verify_original();
        #[cfg(target_os="linux")]
        let post=stamp.map_or(Ok(()),|stamp|stamp.finish());
        #[cfg(not(target_os="linux"))]
        let post=Ok(());
        match (result,post){
            (Ok(()),Ok(()))=>Ok(()),
            (Err(first),Err(later))=>Err(io::Error::new(first.kind(),crate::protected_artifact_unix::UnixIoErrorChain{
                first,later:vec![later],actual_closed_descriptors:0,uncertain_close_attempts:0,retained_parent_scopes:1})),
            (Err(error),_)|(_,Err(error))=>Err(error),
        }
    }
    fn verify_original(&self)->io::Result<()> {
        #[cfg(target_os="linux")]
        if let Some(context)=&self.service{context.owner.verify()?;}
        if let Some(roots) = &self.transport_roots {
            roots.verify()?;
        }
        // SAFETY: argument-free effective-uid query.
        let owner = unsafe { libc::geteuid() };
        if self.poisoned.load(Ordering::Acquire)
            || self.process != std::process::id()
            || self.owner != owner
        {
            return Err(refused("Unix ledger owner/registration is no longer live"));
        }
        for (index, directory) in self.directories.iter().enumerate() {
            if !directory.file.metadata()?.is_dir() || identity(&directory.file)? != directory.key {
                return Err(refused("Unix ledger retained ancestor changed"));
            }
            let observed = if index == 0 {
                // SAFETY: terminated root path and non-following directory open.
                descriptor(unsafe {
                    libc::open(
                        c"/".as_ptr(),
                        libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                    )
                })?
            } else {
                // SAFETY: retained predecessor and originally acquired component.
                descriptor(unsafe {
                    libc::openat(
                        self.directories[index - 1].file.as_raw_fd(),
                        directory.component.as_ref().expect("child name").as_ptr(),
                        libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                    )
                })?
            };
            if identity(&observed)? != directory.key {
                return Err(refused("Unix ledger ancestor slot was replaced"));
            }
        }
        let parent = self.parent().metadata()?;
        if parent.uid() != self.owner || parent.mode() & 0o077 != 0 {
            return Err(refused(
                "Unix ledger parent must remain private to its owner",
            ));
        }
        for (class, name) in self.names.iter().enumerate() {
            let observed = self.observe(name)?;
            let Some(held) = &self.files[class] else {
                if observed.is_some() {
                    return Err(refused("Unix ledger absent sidecar appeared"));
                }
                continue;
            };
            let metadata = held.file.metadata()?;
            let Some(slot) = observed else {
                return Err(refused("Unix ledger retained file lost its fixed slot"));
            };
            if !metadata.is_file()
                || metadata.nlink() != 1
                || metadata.uid() != self.owner
                || metadata.mode() & 0o077 != 0
                || metadata.len() > self.max_bytes
                || identity(&held.file)? != held.key
                || held.key.device != self.directories.last().expect("parent").key.device
                || u128::from(slot.st_dev) != u128::from(held.key.device)
                || u128::from(slot.st_ino) != u128::from(held.key.inode)
                || slot.st_mode & libc::S_IFMT != libc::S_IFREG
                || slot.st_nlink != 1
                || slot.st_uid != self.owner
                || slot.st_mode & 0o077 != 0
            {
                return Err(refused(
                    "Unix ledger inode, private owner, link or size changed",
                ));
            }
            if self.read_only && class != 0 && metadata.len() != 0 {
                return Err(refused(
                    "Unix ledger status requires a closed main without WAL",
                ));
            }
        }
        let shm = component(format!("{}-shm", self.kind.basename()).as_bytes())?;
        if self.observe(&shm)?.is_some() {
            return Err(refused(
                "Unix ledger SHM has no retained descriptor authority",
            ));
        }
        Ok(())
    }
}

/// Keep this owner alive until its single returned SQLite connection is closed.
/// Readers hold shared flock and cannot checkpoint or create/delete sidecars.
pub struct UnixSqliteLedger {
    registration: Box<ffi::sqlite3_vfs>,
    name: CString,
    state: Arc<State>,
    registered: bool,
    close_uncertain: bool,
    #[cfg(target_os="linux")]
    service_owner: Option<crate::linux_storage_service_envelope::ServiceConnectionOwner>,
    #[cfg(target_os="linux")]
    service_descriptor_close: Option<crate::linux_storage_service_envelope::ServiceNativeClosePurpose>,
}

#[derive(Clone, Debug)]
pub struct UnixSqliteLedgerFileObservation {
    pub class: &'static str,
    pub identity: UnixFileKey,
    pub actual_file_bytes: u64,
    pub allocated_bytes: u64,
    pub capacity_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct UnixSqliteLedgerObservation {
    pub parent: UnixFileKey,
    pub active_sqlite_files: usize,
    pub retained_directory_descriptors: usize,
    pub files: Vec<UnixSqliteLedgerFileObservation>,
}

/// Only an actual consuming close can produce this value. Its observations
/// cannot recreate a connection, VFS, descriptor, lock or owner.
pub struct UnixSqliteLedgerClosed {
    original: UnixSqliteLedgerObservation,
}

impl UnixSqliteLedgerClosed {
    pub fn original(&self) -> &UnixSqliteLedgerObservation {
        &self.original
    }
}

/// Field order closes SQLite before unregistering its VFS and releasing flock.
/// Only shared Connection access is exposed, so its owner cannot be extracted.
pub struct UnixSqliteLedgerConnection {
    connection: Connection,
    vfs: UnixSqliteLedger,
}

impl std::ops::Deref for UnixSqliteLedgerConnection {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.connection
    }
}

impl UnixSqliteLedgerConnection {
    pub fn duplicate_original_main(&self) -> io::Result<File> { self.verify()?; self.vfs.main_file().try_clone() }

    pub fn verify(&self) -> io::Result<()> {
        self.vfs.verify()
    }

    pub fn progress_handler<F>(&mut self, num_ops: i32, handler: Option<F>) -> rusqlite::Result<()>
    where
        F: FnMut() -> bool + Send + 'static,
    {
        self.connection.progress_handler(num_ops, handler)
    }

    pub fn descriptor_inventory(&self) -> io::Result<UnixSqliteLedgerObservation> {
        self.vfs.descriptor_inventory()
    }
    #[cfg(target_os="linux")]
    pub fn capture_permissions(&self)->io::Result<Vec<(String,(u32,u32,u32,Vec<(Vec<u8>,Vec<u8>)>))>> {
        self.verify()?;
        let mut output=Vec::new();
        for (class,original) in ["main","wal","rollback_journal"].into_iter().zip(&self.vfs.state.files) {
            if let Some(original)=original {
                output.push((class.into(),crate::LinuxMetadataBudget::capture_file_permissions(&original.file)?));
            }
        }
        self.verify()?;Ok(output)
    }

    /// Close the same SQLite connection before unregistering its VFS or
    /// releasing any original parent. A refusal retains that exact child.
    pub fn close_retaining(self) -> Result<UnixSqliteLedgerClosed, UnixSqliteLedgerCloseFailure> {
        self.close_retaining_before(None)
    }
    #[cfg(target_os="linux")]
    pub fn close_retaining_with_budget(self,budget:crate::LinuxStorageCloseBudget)
        ->Result<UnixSqliteLedgerClosed,UnixSqliteLedgerCloseFailure> {
        self.close_retaining_before(Some(budget.deadline().checked_sub(budget.terminal_reserve()).unwrap_or(budget.deadline())))
    }
    fn close_retaining_before(self,deadline:Option<std::time::Instant>)->Result<UnixSqliteLedgerClosed,UnixSqliteLedgerCloseFailure> {
        let first = check_close_deadline(deadline).and_then(|()|self.verify()).err();
        let mut terminal = UnixSqliteLedgerCloseFailure {
            deadline,error: first,
            later_errors: Vec::new(),
            actual_closed_descriptors: 0,
            uncertain_close_attempts: 0,
            original: Some(LedgerCloseOriginal {
                connection: Some(self.connection),
                vfs: Some(self.vfs),
                observation: None,
                observed: false,
            }),
        };
        terminal.advance();
        if terminal.error.is_none(){if let Err(error)=check_close_deadline(terminal.deadline){terminal.note(error);}}
        if terminal.error.is_none() {
            let original = terminal
                .original
                .take()
                .expect("successful ledger close state");
            return Ok(UnixSqliteLedgerClosed {
                original: original
                    .observation
                    .expect("actual closed ledger observation"),
            });
        }
        Err(terminal)
    }

    /// Compatibility path retains any failed original; it never turns Drop
    /// into a close receipt or closes parent descriptors under a busy child.
    pub fn close(self) -> io::Result<UnixSqliteLedgerClosed> {
        self.close_retaining()
            .map_err(UnixSqliteLedgerCloseFailure::retain_and_report)
    }
}

fn check_close_deadline(deadline:Option<std::time::Instant>)->io::Result<()> {
    if deadline.is_some_and(|deadline|std::time::Instant::now()>=deadline) {
        return Err(io::Error::new(io::ErrorKind::TimedOut,"original Unix ledger parent close deadline exhausted"));
    }
    Ok(())
}
#[cfg(target_os="linux")]
fn tighten_close_deadline(deadline:Option<std::time::Instant>,budget:crate::LinuxStorageCloseBudget)->Option<std::time::Instant> {
    let parent=budget.deadline().checked_sub(budget.terminal_reserve()).unwrap_or(budget.deadline());
    Some(deadline.map_or(parent,|deadline|deadline.min(parent)))
}

struct LedgerCloseOriginal {
    connection: Option<Connection>,
    vfs: Option<UnixSqliteLedger>,
    observation: Option<UnixSqliteLedgerObservation>,
    observed: bool,
}

/// Before VFS registration every acquired descriptor is already in this
/// private stage. An uncertain child close retains all actual parent scopes.
struct LedgerAcquiring {
    pending:Option<File>,directories:Vec<HeldDirectory>,state:Option<State>,shared:Option<Arc<State>>,
    completed:Option<UnixSqliteLedger>,
    #[cfg(target_os="linux")]
    service:Option<service::ServiceAcquisition>,
    #[cfg(target_os="linux")]
    service_close:Option<crate::linux_storage_service_envelope::ServiceNativeClosePurpose>,
}
impl LedgerAcquiring{
    fn new()->Self{Self{pending:None,directories:Vec::new(),state:None,shared:None,completed:None,
        #[cfg(target_os="linux")]service:None,
        #[cfg(target_os="linux")]service_close:None}}
    fn check_service_work(&self)->io::Result<()> {
        #[cfg(target_os="linux")]
        if let Some(context)=&self.service{context.check_work()?;}
        Ok(())
    }
}
pub struct UnixSqliteLedgerOpenFailure{
    deadline:Option<std::time::Instant>,
    first:Option<io::Error>,later:Vec<io::Error>,acquired:LedgerAcquiring,
    actual_closed_descriptors:usize,uncertain_close_attempts:usize,
}
impl UnixSqliteLedgerOpenFailure{
    fn note(&mut self,error:io::Error){if self.first.is_none(){self.first=Some(error)}else{self.later.push(error)}}
    pub fn first_error(&self)->&io::Error{self.first.as_ref().expect("original ledger acquisition first error")}
    pub fn later_errors(&self)->&[io::Error]{&self.later}
    pub fn has_retained_originals(&self)->bool{self.uncertain_close_attempts!=0||self.acquired.pending.is_some()
        ||!self.acquired.directories.is_empty()||self.acquired.state.is_some()||self.acquired.shared.is_some()
        ||self.acquired.completed.is_some()}
    pub fn actual_closed_descriptors(&self)->usize{self.actual_closed_descriptors}
    pub fn uncertain_close_attempts(&self)->usize{self.uncertain_close_attempts}
    fn close_one(&mut self,file:File)->bool{match close_descriptor(file){Ok(())=>{self.actual_closed_descriptors+=1;true},Err(error)=>{
        self.uncertain_close_attempts+=1;self.note(error);false
    }}}
    #[cfg(target_os="linux")]
    pub fn close_remaining_with_budget(mut self,budget:crate::LinuxStorageCloseBudget)->Self {
        self.deadline=tighten_close_deadline(self.deadline,budget);self.close_remaining()
    }
    fn close_allowed(&mut self)->bool {
        #[cfg(target_os="linux")]
        if let Some(purpose)=&self.acquired.service_close{
            if let Err(error)=purpose.remaining(){self.note(error);return false}
        }
        match check_close_deadline(self.deadline){Ok(())=>true,Err(error)=>{self.note(error);false}}
    }
    pub fn close_remaining(mut self)->Self{
        #[cfg(target_os="linux")]
        let stamp={
            let admitted=(||->io::Result<Option<crate::LinuxStorageServiceStamp>>{
                let Some(context)=&self.acquired.service else{return Ok(None)};
                if self.acquired.service_close.is_none(){self.acquired.service_close=Some(
                    crate::linux_storage_service_envelope::ServiceNativeClosePurpose::capture(&context.probe)?);}
                self.acquired.service_close.as_ref().expect("same acquiring traffic close purpose").begin().map(Some)
            })();
            match admitted{Ok(stamp)=>stamp,Err(error)=>{self.note(error);return self}}
        };
        self.close_remaining_original();
        #[cfg(target_os="linux")]
        if let Err(error)=stamp.map_or(Ok(()),|stamp|stamp.finish()){self.note(error)}
        self
    }
    fn close_remaining_original(&mut self){
        if !self.close_allowed(){return}
        if self.uncertain_close_attempts!=0{return}
        if let Some(ledger)=&mut self.acquired.completed{
            #[cfg(target_os="linux")]
            if ledger.service_descriptor_close.is_none(){ledger.service_descriptor_close=self.acquired.service_close.clone();}
            let(done,errors,closed,uncertain)=ledger.close_original_descriptors_step_before(self.deadline);
            self.actual_closed_descriptors+=closed;self.uncertain_close_attempts+=uncertain;
            for error in errors{self.note(error)}
            if done{self.acquired.completed=None}else{return}
        }
        if let Some(shared)=self.acquired.shared.take(){match Arc::try_unwrap(shared){
            Ok(state)=>self.acquired.state=Some(state),Err(shared)=>{self.acquired.shared=Some(shared);self.note(refused("actual acquiring ledger still borrowed"));return}
        }}
        if !self.close_allowed(){return}
        if let Some(file)=self.acquired.pending.take(){if !self.close_one(file){return}}
        if let Some(mut state)=self.acquired.state.take(){
            for index in (0..3).rev(){if !self.close_allowed(){self.acquired.state=Some(state);return}if let Some(file)=state.files[index].take(){if !self.close_one(file.file){self.acquired.state=Some(state);return}}}
            while !state.directories.is_empty(){if !self.close_allowed(){self.acquired.state=Some(state);return}let directory=state.directories.pop().expect("same retained parent");if !self.close_one(directory.file){self.acquired.state=Some(state);return}}
            // The retaining constructor is exclusively StorageTraffic; it
            // never borrows another role's transport roots.
            if state.transport_roots.is_some(){self.acquired.state=Some(state);self.note(refused("unexpected acquiring transport roots retained"));return}
        }
        while !self.acquired.directories.is_empty(){if !self.close_allowed(){return}let directory=self.acquired.directories.pop().expect("same acquired parent");if !self.close_one(directory.file){return}}
    }
    pub fn into_error_pair(mut self)->(io::Error,Self){
        let first=self.first.take().expect("ledger acquisition first error");let later=std::mem::take(&mut self.later);
        let chain=io::Error::new(first.kind(),crate::protected_artifact_unix::UnixIoErrorChain{
            first,later,actual_closed_descriptors:self.actual_closed_descriptors,uncertain_close_attempts:self.uncertain_close_attempts,
            retained_parent_scopes:usize::from(self.has_retained_originals()),
        });
        let(reported,retained)=crate::protected_artifact_unix::share_io_error(chain);self.first=Some(retained);(reported,self)
    }
}
impl std::fmt::Debug for UnixSqliteLedgerOpenFailure{fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
    out.debug_struct("UnixSqliteLedgerOpenFailure").field("first",&self.first).field("later",&self.later)
        .field("actual_closed_descriptors",&self.actual_closed_descriptors).field("uncertain_close_attempts",&self.uncertain_close_attempts)
        .field("has_retained_originals",&self.has_retained_originals()).finish()
}}
impl Drop for UnixSqliteLedgerOpenFailure{fn drop(&mut self){if self.has_retained_originals(){
    let _=Box::leak(Box::new(std::mem::replace(&mut self.acquired,LedgerAcquiring::new())));
}}}

/// A failed terminal preserves the first error even after a later attempt
/// closes the remaining originals. Descriptor numbers consumed by close are
/// never stored or retried.
pub struct UnixSqliteLedgerCloseFailure {
    deadline:Option<std::time::Instant>,
    error: Option<io::Error>,
    later_errors: Vec<io::Error>,
    actual_closed_descriptors: usize,
    uncertain_close_attempts: usize,
    original: Option<LedgerCloseOriginal>,
}

impl std::fmt::Debug for UnixSqliteLedgerCloseFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("UnixSqliteLedgerCloseFailure")
            .field("error", &self.error)
            .field("later_errors", &self.later_errors)
            .field("actual_closed_descriptors", &self.actual_closed_descriptors)
            .field("uncertain_close_attempts", &self.uncertain_close_attempts)
            .field("has_retained_originals", &self.has_retained_originals())
            .finish()
    }
}

impl UnixSqliteLedgerCloseFailure {
    fn note(&mut self, error: io::Error) {
        if self.error.is_none() {
            self.error = Some(error);
        } else {
            self.later_errors.push(error);
        }
    }

    fn advance(&mut self) {
        if let Err(error)=check_close_deadline(self.deadline){self.note(error);return;}
        let Some(mut original) = self.original.take() else {
            return;
        };
        if let Some(connection) = original.connection.take() {
            match connection.close() {
                Ok(()) => {}
                Err((connection, error)) => {
                    original.connection = Some(connection);
                    self.note(io::Error::other(error));
                    self.original = Some(original);
                    return;
                }
            }
        }
        if let Err(error)=check_close_deadline(self.deadline){self.note(error);self.original=Some(original);return;}
        let Some(vfs) = original.vfs.as_mut() else {
            self.original = Some(original);
            return;
        };
        if !original.observed {
            original.observed = true;
            match vfs.descriptor_inventory() {
                Ok(observation) => original.observation = Some(observation),
                Err(error) => self.note(error),
            }
        }
        if let Err(error)=check_close_deadline(self.deadline){self.note(error);self.original=Some(original);return;}
        let (completed, errors, closed, uncertain) = vfs.close_original_descriptors_step_before(self.deadline);
        for error in errors {
            self.note(error);
        }
        self.actual_closed_descriptors += closed;
        self.uncertain_close_attempts += uncertain;
        if completed {
            original.vfs = None;
        }
        self.original = Some(original);
    }

    pub fn first_error(&self) -> &io::Error {
        self.error
            .as_ref()
            .expect("failed ledger terminal has a first error")
    }
    pub fn later_errors(&self) -> &[io::Error] {
        &self.later_errors
    }
    pub fn actual_closed_descriptors(&self) -> usize {
        self.actual_closed_descriptors
    }
    pub fn uncertain_close_attempts(&self) -> usize {
        self.uncertain_close_attempts
    }
    pub fn has_retained_originals(&self) -> bool {
        self.original
            .as_ref()
            .is_some_and(|original| original.connection.is_some() || original.vfs.is_some())
    }
    /// Extract only a proven actual resource-close prefix. The failure and
    /// every historical error remain; this is never a reusable owner terminal.
    pub fn take_actual_closed_prefix(&mut self) -> Option<UnixSqliteLedgerClosed> {
        if self.uncertain_close_attempts != 0 {
            return None;
        }
        let original = self.original.as_mut()?;
        if original.connection.is_some() || original.vfs.is_some() {
            return None;
        }
        original
            .observation
            .take()
            .map(|original| UnixSqliteLedgerClosed { original })
    }
    #[cfg(target_os="linux")]
    pub fn close_remaining_with_budget(mut self,budget:crate::LinuxStorageCloseBudget)->Self {
        self.deadline=tighten_close_deadline(self.deadline,budget);self.advance();self
    }
    pub fn close_remaining(mut self) -> Self {
        self.advance();
        self
    }

    pub fn into_error_pair(mut self) -> (io::Error, Self) {
        let first = self.error.take().expect("failed ledger first error");
        let later = std::mem::take(&mut self.later_errors);
        let chain = io::Error::new(
            first.kind(),
            crate::protected_artifact_unix::UnixIoErrorChain {
                first,
                later,
                actual_closed_descriptors: self.actual_closed_descriptors,
                uncertain_close_attempts: self.uncertain_close_attempts,
                retained_parent_scopes: usize::from(self.has_retained_originals()),
            },
        );
        let (reported, retained) = crate::protected_artifact_unix::share_io_error(chain);
        self.error = Some(retained);
        (reported, self)
    }
    pub fn retain_and_report(self) -> io::Error {
        let (reported, retained) = self.into_error_pair();
        let _ = Box::leak(Box::new(retained));
        reported
    }
}

impl Drop for UnixSqliteLedgerCloseFailure {
    fn drop(&mut self) {
        if self.has_retained_originals() {
            // Losing the terminal must not release parents beneath a refused
            // SQLite child or unregister a still-live callback table.
            let _ = Box::leak(Box::new(self.original.take()));
        }
    }
}

impl UnixSqliteLedger {
    /// Budget issuance keeps its existing fixed basename and separate journal schema.
    pub fn open(path: &Path, max_bytes: u64, fresh: bool, read_only: bool) -> io::Result<Self> {
        Self::open_kind(
            LedgerKind::StoragePullAttempt,
            path,
            max_bytes,
            fresh,
            read_only,
            None,
        )
    }

    /// Ordinary logical traffic has only its own trusted fixed basename.
    /// Callers cannot supply arbitrary SQLite filenames or budget authority.
    pub fn open_storage_traffic(
        path: &Path,
        max_bytes: u64,
        fresh: bool,
        read_only: bool,
    ) -> io::Result<Self> {
        Self::open_kind(
            LedgerKind::StorageTraffic,
            path,
            max_bytes,
            fresh,
            read_only,
            None,
        )
    }

    /// Independently selected roots are retained and checked before worker spawn.
    pub fn hold_transport_attempt_roots(
        data_root: &Path,
        control_root: &Path,
    ) -> io::Result<UnixTransportAttemptRoots> {
        let data = hold_directory(data_root)?;
        let control = hold_directory(control_root)?;
        // SAFETY: argument-free effective owner query.
        let owner = unsafe { libc::geteuid() };
        let final_control = &control.last().expect("control root").file;
        let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: retained actual control directory and sized statfs output.
        if unsafe { libc::fstatfs(final_control.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful fstatfs initialized the entire output.
        let filesystem = unsafe { filesystem.assume_init() };
        if !matches!(filesystem.f_type as u64, 0xef53 | 0xf2f52010) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "transport control directory requires local ext4 or F2FS",
            ));
        }
        let roots = UnixTransportAttemptRoots {
            data,
            control,
            control_path: control_root.to_path_buf(),
            owner,
            process: std::process::id(),
        };
        roots.verify()?;
        Ok(roots)
    }

    /// Only the separately proven transport roots can issue this closed basename.
    pub fn open_transport_attempt(
        roots: UnixTransportAttemptRoots,
        max_bytes: u64,
        fresh: bool,
        read_only: bool,
    ) -> io::Result<Self> {
        roots.verify()?;
        let path = roots
            .control_path
            .join(LedgerKind::TransportAttempt.basename());
        Self::open_kind(
            LedgerKind::TransportAttempt,
            &path,
            max_bytes,
            fresh,
            read_only,
            Some(roots),
        )
    }

    fn open_kind(
        kind: LedgerKind,
        path: &Path,
        max_bytes: u64,
        fresh: bool,
        read_only: bool,
        transport_roots: Option<UnixTransportAttemptRoots>,
    ) -> io::Result<Self> {
        Self::open_kind_staged(kind,path,max_bytes,fresh,read_only,transport_roots,&mut LedgerAcquiring::new())
    }

    pub fn open_storage_traffic_retaining(path:&Path,max_bytes:u64,fresh:bool)
        ->Result<Self,UnixSqliteLedgerOpenFailure>{
        let mut acquired=LedgerAcquiring::new();
        match Self::open_kind_staged(LedgerKind::StorageTraffic,path,max_bytes,fresh,false,None,&mut acquired){
            Ok(ledger)=>Ok(ledger),Err(first)=>Err(UnixSqliteLedgerOpenFailure{deadline:None,first:Some(first),later:Vec::new(),acquired,
                actual_closed_descriptors:0,uncertain_close_attempts:0})
        }
    }

    fn open_kind_staged(kind:LedgerKind,path:&Path,max_bytes:u64,fresh:bool,read_only:bool,
        transport_roots:Option<UnixTransportAttemptRoots>,acquired:&mut LedgerAcquiring)->io::Result<Self>{
        acquired.check_service_work()?;
        #[cfg(target_os="linux")]
        let service=acquired.service.clone();
        let check_service=||->io::Result<()>{
            #[cfg(target_os="linux")]
            if let Some(context)=&service{context.check_work()?;}
            Ok(())
        };
        let file_name = kind.basename();
        if matches!(kind, LedgerKind::TransportAttempt) != transport_roots.is_some() {
            return Err(refused(
                "transport ledger requires its independently retained roots",
            ));
        }
        if let Some(roots) = &transport_roots {
            roots.verify()?;
        }
        let raw = path.as_os_str().as_bytes();
        if !path.is_absolute()
            || raw.len() > MAX_PATH
            || max_bytes == 0
            || max_bytes > kind.maximum_file_bytes()
            || fresh && read_only
            || path.file_name().map(OsStrExt::as_bytes) != Some(file_name.as_bytes())
        {
            return Err(refused(
                "fixed absolute private Unix ledger path and bound required",
            ));
        }
        let parent = path
            .parent()
            .ok_or_else(|| refused("Unix ledger parent absent"))?;
        check_service()?;
        // SAFETY: terminated root and flags that never follow a symlink.
        acquired.pending=Some(descriptor(unsafe {
            libc::open(c"/".as_ptr(),libc::O_RDONLY|libc::O_CLOEXEC|libc::O_DIRECTORY|libc::O_NOFOLLOW)
        })?);
        let key=identity(acquired.pending.as_ref().expect("actual acquired root"))?;
        acquired.directories.push(HeldDirectory{key,file:acquired.pending.take().expect("same root"),component:None});
        let directories=&mut acquired.directories;
        for part in parent.components() {
            check_service()?;
            match part {
                Component::RootDir => {}
                Component::Normal(part) => {
                    let name = component(part.as_bytes())?;
                    // SAFETY: retained real parent and terminated bounded child name.
                    acquired.pending=Some(descriptor(unsafe {
                        libc::openat(directories.last().expect("parent").file.as_raw_fd(),name.as_ptr(),
                            libc::O_RDONLY|libc::O_CLOEXEC|libc::O_DIRECTORY|libc::O_NOFOLLOW)
                    })?);
                    let key=identity(acquired.pending.as_ref().expect("actual acquired directory"))?;
                    directories.push(HeldDirectory{key,file:acquired.pending.take().expect("same directory"),component:Some(name)});
                }
                _ => return Err(refused("unsafe Unix ledger ancestor component")),
            }
        }
        // SAFETY: effective-uid query has no pointers or arguments.
        let owner = unsafe { libc::geteuid() };
        let parent_file = &directories.last().expect("parent").file;
        let metadata = parent_file.metadata()?;
        if metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
            return Err(refused("Unix ledger data parent must be owner-only"));
        }
        let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: retained directory and properly sized statfs output.
        if unsafe { libc::fstatfs(parent_file.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful fstatfs initialized the output.
        let filesystem = unsafe { filesystem.assume_init() };
        if !matches!(filesystem.f_type as u64, 0xef53 | 0xf2f52010) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unix private ledger requires local ext4 or F2FS",
            ));
        }
        let names = [
            component(file_name.as_bytes())?,
            component(format!("{file_name}-wal").as_bytes())?,
            component(format!("{file_name}-journal").as_bytes())?,
        ];
        let path_name = |suffix: &[u8]| {
            let mut bytes = raw.to_vec();
            bytes.extend_from_slice(suffix);
            CString::new(bytes).map_err(|_| refused("NUL in Unix ledger path"))
        };
        let paths = [
            path_name(b"")?,
            path_name(b"-wal")?,
            path_name(b"-journal")?,
        ];
        acquired.state=Some(State {
            kind,
            directories:std::mem::take(directories),
            files: [None, None, None],
            main_path: path.to_path_buf(),
            names,
            paths,
            max_bytes,
            read_only,
            owner,
            process: std::process::id(),
            poisoned: AtomicBool::new(false),
            transport_roots,
            #[cfg(target_os="linux")]
            service:service.clone(),
            #[cfg(target_os="linux")]
            service_connection:None,
            #[cfg(target_os="linux")]
            service_close_failed:AtomicBool::new(false),
            #[cfg(target_os="linux")]
            service_errors:service::CallbackErrors::new(),
        });
        let state=acquired.state.as_mut().expect("same acquiring native state");
        let shm = component(format!("{file_name}-shm").as_bytes())?;
        if state.observe(&shm)?.is_some() {
            return Err(refused("Unix ledger SHM is not supported"));
        }
        if fresh
            && state
                .names
                .iter()
                .any(|name| !matches!(state.observe(name), Ok(None)))
        {
            return Err(refused("fresh Unix ledger or sidecar already exists"));
        }
        // Reject a preexisting foreign auxiliary object before creating any missing one.
        for name in &state.names {
            if let Some(slot) = state.observe(name)? {
                if slot.st_mode & libc::S_IFMT != libc::S_IFREG
                    || u128::from(slot.st_dev)
                        != u128::from(state.directories.last().expect("parent").key.device)
                    || slot.st_uid != owner
                    || slot.st_nlink != 1
                    || slot.st_mode & 0o077 != 0
                    || slot.st_size < 0
                    || slot.st_size as u64 > max_bytes
                {
                    return Err(refused("Unix ledger pre-open file contract rejected"));
                }
            }
        }
        for class in 0..3 {
            check_service()?;
            let present = state.observe(&state.names[class])?;
            if present.is_none() && (read_only || class == 0 && !fresh) {
                if class == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "initialized private Unix ledger missing",
                    ));
                }
                continue;
            }
            if let Some(slot) = &present {
                if slot.st_mode & libc::S_IFMT != libc::S_IFREG
                    || u128::from(slot.st_dev)
                        != u128::from(state.directories.last().expect("parent").key.device)
                    || slot.st_uid != owner
                    || slot.st_nlink != 1
                    || slot.st_mode & 0o077 != 0
                    || slot.st_size < 0
                    || slot.st_size as u64 > max_bytes
                {
                    return Err(refused("Unix ledger pre-open file contract rejected"));
                }
            }
            let mut flags = libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOATIME;
            flags |= if read_only {
                libc::O_RDONLY
            } else {
                libc::O_RDWR
            };
            if present.is_none() {
                flags |= libc::O_CREAT | libc::O_EXCL;
            }
            check_service()?;
            // SAFETY: retained directory and exact component; owner-only mode for O_CREAT.
            acquired.pending=Some(descriptor(unsafe {
                libc::openat(state.parent().as_raw_fd(),state.names[class].as_ptr(),flags,0o600 as libc::mode_t)
            })?);
            let key=identity(acquired.pending.as_ref().expect("actual acquired ledger file"))?;
            if key.device != state.directories.last().expect("parent").key.device {
                return Err(refused(
                    "Unix ledger file crossed its retained parent filesystem",
                ));
            }
            if let Some(slot) = present {
                if u128::from(slot.st_dev) != u128::from(key.device)
                    || u128::from(slot.st_ino) != u128::from(key.inode)
                {
                    return Err(refused(
                        "Unix ledger file changed during descriptor acquisition",
                    ));
                }
            }
            state.files[class]=Some(HeldFile{file:acquired.pending.take().expect("same ledger file"),key});
            let file=&state.files[class].as_ref().expect("actual acquired file before flock").file;
            if class == 0 {
                let operation = if read_only {
                    libc::LOCK_SH
                } else {
                    libc::LOCK_EX
                };
                let started = Instant::now();
                loop {
                    check_service()?;
                    // SAFETY: retained main descriptor and a nonblocking advisory lock.
                    if unsafe { libc::flock(file.as_raw_fd(), operation | libc::LOCK_NB) } == 0 {
                        break;
                    }
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if error.kind() != io::ErrorKind::WouldBlock || started.elapsed() >= LOCK_WAIT {
                        return Err(error);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                    check_service()?;
                }
            }
        }
        state.verify()?;
        if !read_only {
            check_service()?;
            state.file(0)?.file.sync_all()?;
            check_service()?;
            state.parent().sync_all()?;
        }
        check_service()?;
        #[cfg(target_os="linux")]
        let service_owner=service.as_ref().map(|context|
            crate::linux_storage_service_envelope::ServiceConnectionOwner::for_registration(context.probe.clone())).transpose()?;
        #[cfg(target_os="linux")]
        {state.service_connection=service_owner.as_ref().map(|owner|owner.probe());}
        acquired.shared=Some(Arc::new(acquired.state.take().expect("same verified state")));
        let state=acquired.shared.as_ref().expect("same original state");
        let sequence = NEXT_VFS
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                if current == 0 {
                    None
                } else {
                    current.checked_add(1)
                }
            })
            .map_err(|_| refused("Unix ledger VFS generation exhausted"))?;
        let name = CString::new(format!(
            "sync-{}-{}-{sequence}",
            kind.registration(),
            std::process::id()
        ))
        .map_err(|_| refused("Unix ledger VFS name"))?;
        let mut registration = callbacks::registration();
        registration.zName = name.as_ptr();
        registration.pAppData = Arc::as_ptr(state).cast_mut().cast();
        check_service()?;
        // SAFETY: boxed table/name/state stay alive until unregister after connection close.
        if unsafe { ffi::sqlite3_vfs_register(&mut *registration, 0) } != ffi::SQLITE_OK {
            return Err(refused("Unix ledger VFS registration refused"));
        }
        Ok(Self {
            registration,
            name,
            state:acquired.shared.take().expect("same registered native state"),
            registered: true,
            close_uncertain: false,
            #[cfg(target_os="linux")]
            service_owner,
            #[cfg(target_os="linux")]
            service_descriptor_close:None,
        })
    }

    pub fn main_file(&self) -> &File {
        &self.state.files[0].as_ref().expect("retained main").file
    }

    pub fn verify(&self) -> io::Result<()> {
        self.state.verify()
    }

    fn descriptor_inventory(&self) -> io::Result<UnixSqliteLedgerObservation> {
        self.verify()?;
        let mut files = Vec::with_capacity(3);
        for (index, class) in ["main", "wal", "rollback_journal"].into_iter().enumerate() {
            if let Some(held) = &self.state.files[index] {
                let metadata = held.file.metadata()?;
                files.push(UnixSqliteLedgerFileObservation {
                    class,
                    identity: held.key,
                    actual_file_bytes: metadata.len(),
                    allocated_bytes: metadata
                        .blocks()
                        .checked_mul(512)
                        .ok_or_else(|| refused("Unix ledger allocation count overflow"))?,
                    capacity_bytes: self.state.max_bytes,
                });
            }
        }
        let retained_directory_descriptors = self.state.directories.len()
            + self
                .state
                .transport_roots
                .as_ref()
                .map_or(0, |roots| roots.data.len() + roots.control.len());
        self.verify()?;
        Ok(UnixSqliteLedgerObservation {
            parent: self.state.directories.last().expect("parent").key,
            // Every remaining strong reference is one original xOpen context.
            // IO callbacks are synchronous and have ended before this call.
            active_sqlite_files: Arc::strong_count(&self.state) - 1,
            retained_directory_descriptors,
            files,
        })
    }

    fn close_original_descriptors_step(&mut self) -> (bool, Vec<io::Error>, usize, usize) {
        self.close_original_descriptors_step_before(None)
    }
    fn close_original_descriptors_step_before(&mut self,deadline:Option<std::time::Instant>)->(bool,Vec<io::Error>,usize,usize) {
        #[cfg(target_os="linux")]
        let stamp={
            let admitted=(||->io::Result<Option<crate::LinuxStorageServiceStamp>>{
                let Some(context)=&self.state.service else{return Ok(None)};
                if self.service_descriptor_close.is_none(){self.service_descriptor_close=Some(
                    crate::linux_storage_service_envelope::ServiceNativeClosePurpose::capture(&context.probe)?);}
                self.service_descriptor_close.as_ref().expect("same traffic descriptor purpose").begin().map(Some)
            })();
            match admitted{Ok(stamp)=>stamp,Err(error)=>return(false,vec![error],0,0)}
        };
        let(completed,mut errors,closed,uncertain)=self.close_original_descriptors_original_step_before(deadline);
        #[cfg(target_os="linux")]
        if let Err(error)=stamp.map_or(Ok(()),|stamp|stamp.finish()){
            errors.push(error);
            // Preserve actual closure/counts when completed=true. The caller
            // still receives the late error; this is not product success.
        }
        (completed,errors,closed,uncertain)
    }
    fn check_descriptor_close_phase(&self)->io::Result<()> {
        #[cfg(target_os="linux")]
        if let Some(purpose)=&self.service_descriptor_close{purpose.remaining()?;}
        Ok(())
    }
    fn close_original_descriptors_original_step_before(&mut self,deadline:Option<std::time::Instant>)->(bool,Vec<io::Error>,usize,usize) {
        let mut errors = Vec::new();
        if let Err(error)=self.check_descriptor_close_phase(){return(false,vec![error],0,0)}
        // Clone only the fixed first-purpose capability, not native custody.
        // This avoids borrowing self across the later mutable State loan.
        #[cfg(target_os="linux")]
        let purpose=self.service_descriptor_close.clone();
        let allowed=||->io::Result<()>{
            #[cfg(target_os="linux")]
            if let Some(purpose)=&purpose{purpose.remaining()?;}
            check_close_deadline(deadline)
        };
        #[cfg(target_os="linux")]
        if self.state.service_close_failed.load(Ordering::Acquire){
            errors.push(self.state.service_errors.result().err().unwrap_or_else(||
                refused("same traffic SQLite callback close failed; native originals retained")));
            return(false,errors,0,0);
        }
        #[cfg(target_os="linux")]
        if let Some(probe)=&self.state.service_connection{
            if let Some(owner)=&mut self.service_owner{
                if let Err(error)=owner.seal_never_entered(){errors.push(error);return(false,errors,0,0)}
            }
            if let Err(error)=probe.require_sqlite_child_ended(){errors.push(error);return(false,errors,0,0)}
        }
        if let Err(error)=allowed(){errors.push(error);return (false,errors,0,0);}
        if self.close_uncertain {
            return (false, errors, 0, 0);
        }
        if Arc::strong_count(&self.state) != 1 {
            errors.push(refused(
                "actual Unix ledger SQLite contexts remain active at descriptor close",
            ));
            return (false, errors, 0, 0);
        }
        if self.registered {
            if let Err(error)=allowed(){errors.push(error);return(false,errors,0,0)}
            // SAFETY: the same SQLite connection closed successfully and no
            // xOpen context remains. A failed unregister keeps the table alive.
            if unsafe { ffi::sqlite3_vfs_unregister(&mut *self.registration) } != ffi::SQLITE_OK {
                errors.push(refused("actual Unix ledger VFS unregister failed"));
                return (false, errors, 0, 0);
            }
            self.registered = false;
        }
        let mut closed = 0;
        let mut uncertain = 0;
        let state = Arc::get_mut(&mut self.state).expect("verified unique ledger state");
        // The duplicate main keeps the cooperative flock through ledger close.
        // Only consuming the last original description releases that lock.
        fn close_one(
            file: File,
            errors: &mut Vec<io::Error>,
            closed: &mut usize,
            uncertain: &mut usize,
        ) {
            match close_descriptor(file) {
                Ok(()) => *closed += 1,
                Err(error) => {
                    *uncertain += 1;
                    errors.push(error);
                }
            }
        }
        for held in &mut state.files {
            if let Err(error)=allowed(){errors.push(error);return (false,errors,closed,uncertain);}
            if let Some(original) = held.as_ref() {
                if !state.read_only {
                    if let Err(error) = original.file.sync_all() {errors.push(error);}
                }
            }
            if let Err(error)=allowed(){errors.push(error);return (false,errors,closed,uncertain);}
            if let Some(held)=held.take(){close_one(held.file,&mut errors,&mut closed,&mut uncertain);}
            if uncertain!=0{self.close_uncertain=true;return (false,errors,closed,uncertain);}
        }
        if uncertain != 0 {
            self.close_uncertain = true;
            return (false, errors, closed, uncertain);
        }
        while !state.directories.is_empty() {
            if let Err(error)=allowed(){errors.push(error);return (false,errors,closed,uncertain);}
            let directory=state.directories.pop().expect("same retained directory");
            close_one(directory.file, &mut errors, &mut closed, &mut uncertain);
            if uncertain != 0 {
                self.close_uncertain = true;
                return (false, errors, closed, uncertain);
            }
        }
        if let Some(roots) = state.transport_roots.as_mut() {
            for directories in [&mut roots.control, &mut roots.data] {
                while !directories.is_empty() {
                    if let Err(error)=allowed(){errors.push(error);return (false,errors,closed,uncertain);}
                    let directory=directories.pop().expect("same retained transport directory");
                    close_one(directory.file, &mut errors, &mut closed, &mut uncertain);
                    if uncertain != 0 {
                        self.close_uncertain = true;
                        return (false, errors, closed, uncertain);
                    }
                }
            }
        }
        state.transport_roots = None;
        (true, errors, closed, uncertain)
    }

    pub fn open_connection_retaining(self) -> Result<UnixSqliteLedgerConnection, UnixSqliteLedgerCloseFailure> {
        let mut state = UnixSqliteLedgerCloseFailure {
            deadline:None,error: None, later_errors: Vec::new(), actual_closed_descriptors: 0,
            uncertain_close_attempts: 0,
            original: Some(LedgerCloseOriginal { connection: None, vfs: Some(self), observation: None, observed: false }),
        };
        let opened = (|| -> rusqlite::Result<()> {
            let original = state.original.as_mut().expect("same acquiring ledger");
            let vfs = original.vfs.as_ref().expect("same original VFS");
            #[cfg(target_os="linux")]
            if vfs.state.service.is_some(){return Err(rusqlite::Error::InvalidQuery)}
            // This retaining entry is deliberately for writable Storage acquisition.
            if vfs.state.read_only { return Err(rusqlite::Error::InvalidQuery); }
            original.connection = Some(Connection::open_with_flags_and_vfs(
                &vfs.state.main_path, OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_READ_WRITE,
                vfs.name.to_str().expect("ASCII VFS"))?);
            let connection = original.connection.as_ref().expect("same opened connection");
            connection.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
            connection.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_ATTACHED, 0)?;
            Ok(())
        })();
        if let Err(error) = opened { state.note(io::Error::other(error)); return Err(state); }
        let mut original = state.original.take().expect("configured original ledger");
        Ok(UnixSqliteLedgerConnection {
            connection: original.connection.take().expect("same connection"),
            vfs: original.vfs.take().expect("same VFS"),
        })
    }

    pub fn open_connection(self) -> rusqlite::Result<UnixSqliteLedgerConnection> {
        #[cfg(target_os="linux")]
        if self.state.service.is_some(){
            // Legacy ownership/Deref cannot receive an actual service key.
            let _=Box::leak(Box::new(self));
            return Err(rusqlite::Error::InvalidQuery);
        }
        let flags = OpenFlags::SQLITE_OPEN_NO_MUTEX
            | if self.state.read_only {
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI
            } else {
                OpenFlags::SQLITE_OPEN_READ_WRITE
            };
        let connection = if self.state.read_only {
            let mut uri = String::from("file:");
            for byte in self.state.main_path.as_os_str().as_bytes() {
                use std::fmt::Write as _;
                if byte.is_ascii_alphanumeric() || b"/-._~".contains(byte) {
                    uri.push(char::from(*byte));
                } else {
                    write!(&mut uri, "%{byte:02X}").expect("String write");
                }
            }
            uri.push_str("?immutable=1");
            Connection::open_with_flags_and_vfs(uri, flags, self.name.to_str().expect("ASCII VFS"))?
        } else {
            let connection = Connection::open_with_flags_and_vfs(
                &self.state.main_path,
                flags,
                self.name.to_str().expect("ASCII VFS"),
            )?;
            // WAL's heap index is permitted only under our retained exclusive main flock.
            connection.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
            connection
        };
        connection.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_ATTACHED, 0)?;
        Ok(UnixSqliteLedgerConnection {
            connection,
            vfs: self,
        })
    }
}

impl Drop for UnixSqliteLedger {
    fn drop(&mut self) {
        if !self.registered {
            return;
        }
        #[cfg(target_os="linux")]
        if self.state.service.is_some(){
            // Drop cannot manufacture same-SQLite close or VFS unregister.
            // Preserve stable registered addresses/state rather than releasing
            // a real service child's native parents under an unproven close.
            // SAFETY: sqlite3_vfs consists of integers, raw pointers and nullable callbacks.
            // The zeroed replacement is only dropped and never registered.
            let table=std::mem::replace(&mut self.registration,Box::new(unsafe{std::mem::zeroed()}));
            let name=std::mem::replace(&mut self.name,CString::new("").expect("empty placeholder"));
            let _=Box::leak(Box::new((table,name,self.state.clone(),self.service_owner.take())));
            self.registered=false;return;
        }
        // SAFETY: the caller drops SQLite first; live IO contexts independently retain State.
        unsafe { ffi::sqlite3_vfs_unregister(&mut *self.registration) };
        // Descriptors and their flock remain until State and every IO context are dropped.
    }
}

fn close_descriptor(file: File) -> io::Result<()> {
    let descriptor = file.into_raw_fd();
    // SAFETY: consume exactly this original descriptor once. Never retry
    // close(EINTR), because Linux may already have reused the descriptor number.
    if unsafe { libc::close(descriptor) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
