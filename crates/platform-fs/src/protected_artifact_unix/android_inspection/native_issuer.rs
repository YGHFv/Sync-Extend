//! Actual Android directory/coordination prefix, NOT a Journal or mutation loan.
//!
//! Supported provisioned layout: root-owned0700 ext4 directories under
//! /data/adb/sync-extend-native/{state,worktree,uploads}. All participating native
//! owners must take the same original locks. flock does not exclude a hostile
//! root process or freeze a mount namespace. Revalidation detects changed
//! observations. The dedicated Journal child can opt into one actual CAS-only
//! publication. Separate consuming retention owners, including the dedicated
//! retained-Journal VFS, can preserve one selected old inode in the private
//! marker; neither exposes a general worktree mutation loan.
use super::{domain_context, enforcing, file_context, security_observation, Caller,
    PROC_FS, SELINUX_FS};
use super::super::{component, mount_identity, observe_fd, observe_slot, open_child, open_root,
    refuse, FileObservation, UnixOriginalCloseAttempt, UnixOriginalResourceCloseFailure,
    ClosedUnixOriginalResources};
use std::{ffi::CString, fs::File, io, marker::PhantomData, mem::MaybeUninit,
    os::{fd::{AsRawFd, FromRawFd}, unix::fs::MetadataExt}, path::{Component, Path}, rc::Rc};

const DOMAIN: &str = "u:r:su:s0";
const LABEL: &str = "u:object_r:adb_data_file:s0";
const EXT4: libc::c_long = 0xef53;
const NSFS: libc::c_long = 0x6e736673;
const MAX_TARGET_COMPONENTS: usize = 32;
const COORDINATION_LOCKS: usize = 7; // base + state3 + worktree writer + target + uploads

#[derive(Clone, Copy)]
enum Kind { Ancestor, DataAncestor, PrivateDirectory, Coordination, Anonymous, ProcDirectory,
    SystemDirectory, Namespace, Domain, Enforcing, Journal, CasObject, CasStage, TargetCreator, TargetPublished, RequestUpload, WorktreeFile, GatewayInput, ReplacementObservedFile, DirectoryOwned, FileDeleteOwned, CopyCreator, CopyPublished }

struct Slot { parent: usize, name: CString }

struct Original {
    file: File,
    kind: Kind,
    observed: Option<FileObservation>,
    mount: Option<u64>,
    slot: Option<Slot>,
    locked: bool,
}

/// Only production acquisition constructs this non-Send/non-Sync owner. No raw
/// FD, File clone, pathname adoption, serialization, or general mutation loan escapes.
/// Abandoning it retains originals until process exit; explicit close is needed
/// to observe the original close results. Successful acquisition is a prefix,
/// never `JournalReady`, native_write_supported, or authorization for PUT.
#[must_use = "explicitly close the original Android resource prefix"]
pub struct AndroidNativeResourcePrefix {
    caller: Caller,
    originals: Vec<Original>,
    domain: Option<usize>,
    enforce: Option<usize>,
    namespace: Option<usize>,
    private_mount: Option<u64>,
    private_device: Option<u64>,
    state: Option<usize>,
    target_parent: Option<usize>,
    worktree: Option<usize>,
    target_relative: String,
    first_error: Option<io::Error>,
    gateway_inputs: Vec<(usize,Vec<u8>)>,
    _same_thread: PhantomData<Rc<()>>,
}

#[must_use = "failed acquisition retains its actual original prefix"]
pub struct AndroidNativeResourceAcquireFailure {
    pub error: io::Error,
    original: AndroidNativeResourcePrefix,
}

impl std::fmt::Debug for AndroidNativeResourceAcquireFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("AndroidNativeResourceAcquireFailure")
            .field("error", &self.error).field("retained", &self.retained_descriptors()).finish()
    }
}

impl AndroidNativeResourceAcquireFailure {
    /// Directory SDK early refusal uses its SAME original full deadline; no
    /// Journal acquisition or invented directory purpose is needed to close.
    pub fn close_directory_retaining(self, deadline: std::time::Instant)
        -> Result<ClosedUnixOriginalResources, AndroidNativeResourceCloseFailure> {
        let mut original = self.original;
        if original.first_error.is_none() { original.first_error = Some(self.error); }
        journal::close_directory_prefix(original, deadline)
    }
    pub fn retained_descriptors(&self) -> usize { self.original.originals.len() }
    pub fn close_retaining(self) -> Result<ClosedUnixOriginalResources, AndroidNativeResourceCloseFailure> {
        self.original.close_retaining()
    }
}

/// On uncertain close the attempted descriptor is never retried. Every still
/// unattempted original (including coordination/ancestor FDs) remains owned here.
#[must_use = "uncertain Android original closure cannot authorize reuse"]
pub struct AndroidNativeResourceCloseFailure {
    failure: UnixOriginalResourceCloseFailure,
    remaining: Vec<Original>,
    _same_thread: PhantomData<Rc<()>>,
}

impl std::fmt::Debug for AndroidNativeResourceCloseFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("AndroidNativeResourceCloseFailure").field("failure", &self.failure)
            .field("retained", &self.remaining.len()).finish()
    }
}

impl AndroidNativeResourceCloseFailure {
    pub fn original_failure(&self) -> &UnixOriginalResourceCloseFailure { &self.failure }
    pub fn retained_descriptors(&self) -> usize { self.remaining.len() }
}

impl Drop for AndroidNativeResourceCloseFailure {
    fn drop(&mut self) {
        if !self.remaining.is_empty() {
            let _ = Box::leak(Box::new(std::mem::take(&mut self.remaining)));
        }
    }
}

fn filesystem(file: &File, expected: libc::c_long) -> io::Result<()> {
    let mut value = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the retained original File owns this FD and output is writable.
    if unsafe { libc::fstatfs(file.as_raw_fd(), value.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstatfs initialized value.
    if unsafe { value.assume_init() }.f_type as libc::c_long != expected {
        return Err(refuse("unsupported Android issuer filesystem"));
    }
    Ok(())
}

fn api26() -> io::Result<()> {
    let mut value = [0 as libc::c_char; 92];
    // SAFETY: Bionic property API writes at most PROP_VALUE_MAX92 including NUL
    // into this live buffer. The fixed property name is NUL terminated.
    let count = unsafe { libc::__system_property_get(c"ro.build.version.sdk".as_ptr(), value.as_mut_ptr()) };
    if count <= 0 || count as usize >= value.len() { return Err(refuse("Android API level unavailable")); }
    let bytes: Vec<u8> = value[..count as usize].iter().map(|b| *b as u8).collect();
    let level = std::str::from_utf8(&bytes).ok().filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u32>().ok());
    if !level.is_some_and(|n| n >= 26) { return Err(refuse("Android API26 or newer required")); }
    Ok(())
}

impl AndroidNativeResourcePrefix {
    /// target_parent is an empty path (the retained worktree root), or at most
    /// 32 normal relative components of already-existing private directories.
    /// Never creates directories, lock sentinels, Journal files, or visible data.
    pub fn acquire(target_parent: &Path) -> Result<Self, AndroidNativeResourceAcquireFailure> {
        let mut owner = Self { caller: Caller::current(), originals: Vec::new(), domain: None,
            enforce: None, namespace: None, private_mount: None, private_device: None,
            state: None, target_parent: None, worktree: None, target_relative: String::new(), first_error: None, gateway_inputs: Vec::new(), _same_thread: PhantomData };
        if let Err(error) = owner.acquire_originals(target_parent) {
            let (error, retained) = UnixOriginalCloseAttempt::share_error(error);
            owner.first_error = Some(retained);
            return Err(AndroidNativeResourceAcquireFailure { error, original: owner });
        }
        Ok(owner)
    }

    fn add(&mut self, file: File, kind: Kind, slot: Option<Slot>) -> io::Result<usize> {
        let index = self.originals.len();
        // Register the actual opened FD before the first fallible observation.
        self.originals.push(Original { file, kind, observed: None, mount: None, slot, locked: false });
        let original = &mut self.originals[index];
        original.observed = Some(observe_fd(original.file.as_raw_fd())?);
        if !matches!(kind, Kind::Namespace | Kind::Domain | Kind::Enforcing) {
            original.mount = Some(mount_identity::mount_id(original.file.as_raw_fd())?);
        }
        Ok(index)
    }

    fn child(&mut self, parent: usize, name: &str, kind: Kind, directory: bool) -> io::Result<usize> {
        let name = component(std::ffi::OsStr::new(name))?;
        let flags = libc::O_RDONLY | libc::O_NONBLOCK | if directory { libc::O_DIRECTORY } else { 0 };
        let file = open_child(self.originals[parent].file.as_raw_fd(), &name, flags)?;
        let index = self.add(file, kind, Some(Slot { parent, name }))?;
        self.verify_one(index)?;
        Ok(index)
    }

    fn lock(&mut self, index: usize) -> io::Result<()> {
        // SAFETY: the exact original is live and never cloned/exported. This
        // nonblocking advisory lock excludes only owners following this contract.
        if unsafe { libc::flock(self.originals[index].file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.originals[index].locked = true;
        Ok(())
    }

    fn acquire_originals(&mut self, target_parent: &Path) -> io::Result<()> {
        if self.caller.uid != 0 || self.caller.euid != 0 || self.caller.gid != 0 || self.caller.egid != 0 {
            return Err(refuse("Android native prefix requires the original root caller"));
        }
        api26()?;
        if target_parent.is_absolute() || target_parent.as_os_str().len() > 4096 {
            return Err(refuse("bounded relative Android target parent required"));
        }
        let mut target = Vec::new();
        for part in target_parent.components() {
            match part {
                Component::Normal(name) => {
                    component(name)?;
                    target.push(name.to_str().ok_or_else(|| refuse("UTF8 target component required"))?);
                }
                _ => return Err(refuse("normal Android target components required")),
            }
        }
        if target.len() > MAX_TARGET_COMPONENTS { return Err(refuse("Android target depth bound")); }
        if target.iter().any(|s| matches!(*s, ".sync-extend" | ".git" | ".sync-tmp")) {
            return Err(refuse("reserved Android target parent"));
        }
        let root = self.add(open_root()?, Kind::Ancestor, None)?;
        self.verify_one(root)?;
        let proc = self.child(root, "proc", Kind::ProcDirectory, true)?;
        let pid = self.child(proc, &self.caller.pid.to_string(), Kind::ProcDirectory, true)?;
        let task = self.child(pid, "task", Kind::ProcDirectory, true)?;
        let tid = self.child(task, &self.caller.tid.to_string(), Kind::ProcDirectory, true)?;
        let attr = self.child(tid, "attr", Kind::ProcDirectory, true)?;
        self.domain = Some(self.child(attr, "current", Kind::Domain, false)?);
        let ns = self.child(tid, "ns", Kind::ProcDirectory, true)?;
        // The only deliberately followed link is procfs's kernel mnt namespace
        // link. Its original procfs parent and resulting NSFS object are retained.
        let name = CString::new("mnt").expect("fixed namespace component");
        // SAFETY: original procfs parent/name live; successful openat yields one
        // fresh FD. Following this kernel namespace link is intentional.
        let fd = unsafe { libc::openat(self.originals[ns].file.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd < 0 { return Err(io::Error::last_os_error()); }
        // SAFETY: the successful open returned one owned, not shared FD.
        let file = unsafe { File::from_raw_fd(fd) };
        self.namespace = Some(self.add(file, Kind::Namespace, Some(Slot { parent: ns, name }))?);
        let sys = self.child(root, "sys", Kind::SystemDirectory, true)?;
        let fs = self.child(sys, "fs", Kind::SystemDirectory, true)?;
        let selinux = self.child(fs, "selinux", Kind::SystemDirectory, true)?;
        self.enforce = Some(self.child(selinux, "enforce", Kind::Enforcing, false)?);
        self.security()?;

        let data = self.child(root, "data", Kind::DataAncestor, true)?;
        let adb = self.child(data, "adb", Kind::Ancestor, true)?;
        let base = self.child(adb, "sync-extend-native", Kind::PrivateDirectory, true)?;
        self.private_mount = self.originals[base].mount;
        self.private_device = self.originals[base].observed.map(|value| value.key.device);
        self.lock(base)?;
        let state = self.child(base, "state", Kind::PrivateDirectory, true)?;
        self.state = Some(state);
        // Same sentinel names as ordinary LocalSpace/Schema076 exclusion. No
        // optional missing sentinel is silently created or bypassed in this API.
        for name in ["writer.lock", "cas.lock", "cas-access.lock"] {
            let index = self.child(state, name, Kind::Coordination, false)?;
            self.lock(index)?;
        }
        let worktree = self.child(base, "worktree", Kind::PrivateDirectory, true)?;
        self.worktree = Some(worktree);
        self.target_relative = target.join("/");
        let marker = self.child(worktree, ".sync-extend", Kind::PrivateDirectory, true)?;
        let writer = self.child(marker, "writer.lock", Kind::Coordination, false)?;
        self.lock(writer)?;
        let mut parent = worktree;
        for name in target { parent = self.child(parent, name, Kind::PrivateDirectory, true)?; }
        // Retain and lock the actual target parent, not a reconstructed pathname.
        self.lock(parent)?;
        self.target_parent = Some(parent);
        let uploads = self.child(base, "uploads", Kind::PrivateDirectory, true)?;
        self.lock(uploads)?;
        // Reuse the anonymous upload opener with this very original parent FD;
        // do not reopen a pathname or lose a created FD on post-open inspection.
        let anonymous = crate::unix_noreplace::create_anonymous_upload_in_original(
            &self.originals[uploads].file)?;
        self.add(anonymous, Kind::Anonymous, None)?;
        self.verify_all()
    }

    fn verify_one(&self, index: usize) -> io::Result<()> {
        let original = &self.originals[index];
        let observed = observe_fd(original.file.as_raw_fd())?;
        let expected = original.observed.ok_or_else(|| refuse("incomplete Android original observation"))?;
        if !expected.same_object(observed) { return Err(refuse("Android original identity/mode/link changed")); }
        if let Some(mount) = original.mount {
            if mount_identity::mount_id(original.file.as_raw_fd())? != mount {
                return Err(refuse("Android original mount changed"));
            }
        }
        if let Some(slot) = &original.slot {
            let parent = self.originals[slot.parent].file.as_raw_fd();
            let named = if matches!(original.kind, Kind::Namespace) {
                let mut value = MaybeUninit::<libc::stat>::uninit();
                // SAFETY: original procfs parent/name live; this intentionally
                // follows only the kernel namespace link, never a storage slot.
                if unsafe { libc::fstatat(parent, slot.name.as_ptr(), value.as_mut_ptr(), 0) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: successful fstatat initialized value.
                FileObservation::from_stat(&unsafe { value.assume_init() })?
            } else { observe_slot(parent, &slot.name)? };
            if !named.same_object(observed) { return Err(refuse("Android original slot replaced")); }
            if let Some(mount) = original.mount {
                if mount_identity::slot_mount_id(parent, &slot.name)? != mount {
                    return Err(refuse("Android original slot mount replaced"));
                }
            }
        }
        let mode = observed.mode & 0o7777;
        let directory = observed.mode & libc::S_IFMT == libc::S_IFDIR && observed.links != 0;
        match original.kind {
            Kind::CopyCreator | Kind::CopyPublished | Kind::FileDeleteOwned | Kind::DirectoryOwned | Kind::PrivateDirectory | Kind::Coordination | Kind::Anonymous | Kind::Journal | Kind::CasObject | Kind::CasStage | Kind::TargetCreator | Kind::TargetPublished | Kind::RequestUpload | Kind::WorktreeFile | Kind::GatewayInput | Kind::ReplacementObservedFile => {
                filesystem(&original.file, EXT4)?;
                if observed.key.uid != 0 || file_context(&original.file)? != LABEL ||
                    self.private_mount.is_some_and(|m| original.mount != Some(m)) ||
                    self.private_device.is_some_and(|d| observed.key.device != d) {
                    return Err(refuse("Android private ext4 owner/label/mount mismatch"));
                }
                match original.kind {
                    Kind::CopyCreator | Kind::CopyPublished if observed.mode & libc::S_IFMT == libc::S_IFREG && mode == 0o600 &&
                        observed.links == (if matches!(original.kind,Kind::CopyCreator){0}else{1}) && observed.bytes <= 4*1024*1024 &&
                        original.file.metadata()?.gid()==0 && original.file.metadata()?.blocks().checked_mul(512).is_some_and(|n|n<=5*1024*1024) => {}
                    Kind::FileDeleteOwned if observed.mode & libc::S_IFMT == libc::S_IFREG &&
                        mode == 0o600 && matches!(observed.links,1|2) && observed.bytes <= 4*1024*1024 &&
                        original.file.metadata()?.gid() == 0 && original.file.metadata()?.blocks().checked_mul(512)
                            .is_some_and(|n| n <= 4*1024*1024) => {}
                    Kind::DirectoryOwned if directory && mode == 0o700 && observed.links == 2 && original.file.metadata()?.gid() == 0 && observed.bytes <= 1024 * 1024 && original.file.metadata()?.blocks().checked_mul(512).is_some_and(|bytes| bytes <= 1024 * 1024) => {}
                    Kind::PrivateDirectory if directory && mode == 0o700 => {}
                    Kind::Coordination if observed.mode & libc::S_IFMT == libc::S_IFREG &&
                        mode == 0o600 && observed.links == 1 && observed.bytes == 0 => {}
                    Kind::Anonymous if observed.mode & libc::S_IFMT == libc::S_IFREG &&
                        mode == 0o600 && observed.links == 0 && observed.bytes == 0 => {}
                    Kind::Journal if observed.mode & libc::S_IFMT == libc::S_IFREG &&
                        mode == 0o600 && observed.links == 1 => {}
                    Kind::GatewayInput if observed.mode & libc::S_IFMT == libc::S_IFREG &&
                        mode == 0o600 && observed.links == 1 && observed.bytes <= 65536 => {
                        if let Some((_,expected))=self.gateway_inputs.iter().find(|(held,_)|*held==index){
                            if gateway_inputs::read_original_input(&original.file)?!=*expected{
                                return Err(refuse("Android original gateway input bytes changed"));
                            }
                        }
                    }
                    // A descriptive, read-only three-slot child owns these FDs.
                    // Ordinary Worktree/CAS/published invariants stay links1.
                    Kind::ReplacementObservedFile if observed.mode & libc::S_IFMT == libc::S_IFREG &&
                        mode == 0o600 && matches!(observed.links, 1 | 2) &&
                        observed.bytes <= 4 * 1024 * 1024 && original.file.metadata()?.gid() == 0 &&
                        original.file.metadata()?.blocks().checked_mul(512)
                            .is_some_and(|bytes| bytes <= 4 * 1024 * 1024) => {}
                    Kind::CasObject | Kind::TargetPublished | Kind::WorktreeFile if observed.mode & libc::S_IFMT == libc::S_IFREG &&
                        mode == 0o600 && observed.links == 1 && observed.bytes <= 4 * 1024 * 1024 => {}
                    Kind::CasStage | Kind::TargetCreator | Kind::RequestUpload if observed.mode & libc::S_IFMT == libc::S_IFREG &&
                        mode == 0o600 && observed.links == 0 && observed.bytes <= 4 * 1024 * 1024 => {}
                    _ => return Err(refuse("Android private original kind/mode/length mismatch")),
                }
            }
            Kind::Ancestor | Kind::SystemDirectory => {
                if !directory || observed.key.uid != 0 || mode & 0o7022 != 0 {
                    return Err(refuse("Android root-owned nonwritable ancestor required"));
                }
            }
            Kind::DataAncestor => {
                // Android's actual /data may be system:system0771. This exact
                // trusted-system exception is only for the fixed /data ancestor,
                // never for the private base or any mutable child/target parent.
                if !directory || !((observed.key.uid == 1000 && mode == 0o771 &&
                    original.file.metadata()?.gid() == 1000) ||
                    (observed.key.uid == 0 && mode & 0o7022 == 0)) {
                    return Err(refuse("unsupported Android data ancestor"));
                }
            }
            Kind::ProcDirectory => {
                filesystem(&original.file, PROC_FS)?;
                if !directory || observed.key.uid != 0 { return Err(refuse("original root procfs directory required")); }
            }
            Kind::Namespace => { filesystem(&original.file, NSFS)?; }
            Kind::Domain => { security_observation(&original.file, PROC_FS)?; }
            Kind::Enforcing => { security_observation(&original.file, SELINUX_FS)?; }
        }
        Ok(())
    }

    fn security(&self) -> io::Result<()> {
        if Caller::current() != self.caller { return Err(refuse("Android original caller changed")); }
        let domain = self.domain.ok_or_else(|| refuse("Android original domain absent"))?;
        let enforce = self.enforce.ok_or_else(|| refuse("Android original SELinux state absent"))?;
        let namespace = self.namespace.ok_or_else(|| refuse("Android original mount namespace absent"))?;
        for index in [domain, enforce, namespace] { self.verify_one(index)?; }
        if domain_context(&self.originals[domain].file)? != DOMAIN {
            return Err(refuse("unsupported Android native caller domain"));
        }
        enforcing(&self.originals[enforce].file)
    }

    // COPY alone may own one additional captured source-parent lock. Never relax the original constant.
    fn verify_copy_coordination(&self,fixed:&std::collections::BTreeSet<usize>,extra:Option<usize>)->io::Result<()> {
        self.security()?;
        if fixed.len()!=COORDINATION_LOCKS{return Err(refuse("copy fixed coordination count differs"));}
        if let Some(index)=extra{
            if index>=self.originals.len()||!matches!(self.originals[index].kind,Kind::PrivateDirectory){return Err(refuse("copy one distinct source parent lock"));}
        }
        let actual:std::collections::BTreeSet<_>=self.originals.iter().enumerate().filter(|(_,o)|o.locked&&!matches!(o.kind,Kind::Journal)).map(|(i,_)|i).collect();
        if !copy_coordination_matches(fixed,extra,&actual){return Err(refuse("copy exact original coordination ledger differs"));}
        for index in 0..self.originals.len(){self.verify_one(index)?;}self.security()
    }
    fn verify_all(&self) -> io::Result<()> {
        self.security()?;
        if self.originals.iter().filter(|original| original.locked &&
            !matches!(original.kind, Kind::Journal)).count() != COORDINATION_LOCKS {
            return Err(refuse("Android original coordination graph incomplete"));
        }
        for index in 0..self.originals.len() { self.verify_one(index)?; }
        self.security()
    }

    /// Any observed error poisons this original acquisition permanently. A
    /// changed caller/namespace/slot cannot be repaired by restoring the path.
    pub fn revalidate(&mut self) -> io::Result<()> {
        if self.first_error.is_some() { return Err(refuse("Android resource prefix already failed")); }
        match self.verify_all() {
            Ok(()) => Ok(()),
            Err(error) => {
                let (reported, retained) = UnixOriginalCloseAttempt::share_error(error);
                self.first_error = Some(retained);
                Err(reported)
            }
        }
    }

    pub fn first_error(&self) -> Option<&io::Error> { self.first_error.as_ref() }
    /// Description of this original held parent, never an acquisition token.
    pub fn request_target_parent(&self) -> &str { &self.target_relative }
    pub fn retained_descriptors(&self) -> usize { self.originals.len() }

    /// Close an early directory-request prefix within the original full budget.
    /// A prior error remains an error even when all actual FDs close.
    pub fn close_directory_retaining(self, deadline: std::time::Instant)
        -> Result<ClosedUnixOriginalResources, AndroidNativeResourceCloseFailure> {
        journal::close_directory_prefix(self, deadline)
    }

    /// Close the actual acquired originals in reverse dependency order. Even a
    /// complete close after a prior failure cannot produce a successful witness.
    pub fn close_retaining(mut self) -> Result<ClosedUnixOriginalResources, AndroidNativeResourceCloseFailure> {
        if self.first_error.is_none() { let _ = self.revalidate(); }
        let mut close = UnixOriginalCloseAttempt::new();
        if let Some(error) = self.first_error.take() { close.note_error(error); }
        let mut remaining = std::mem::take(&mut self.originals);
        while let Some(original) = remaining.pop() {
            close.close_file(original.file);
            if close.has_retained_originals() { break; }
        }
        close.finish().map_err(|failure| AndroidNativeResourceCloseFailure {
            failure, remaining, _same_thread: PhantomData,
        })
    }
}

impl Drop for AndroidNativeResourcePrefix {
    fn drop(&mut self) {
        if !self.originals.is_empty() {
            let _ = Box::leak(Box::new(std::mem::take(&mut self.originals)));
        }
    }
}

mod upload;
pub use upload::AndroidReceivedUpload;
mod request_tree;
pub use request_tree::{AndroidRequestTree, AndroidRequestTreeEntry};
mod replacement;
pub use replacement::{AndroidReplacementRetention, AndroidReplacementRetentionFailure,
    AndroidReplacementRetentionTerminal, AndroidReplacementRetentionFacts};
mod gateway_inputs;
pub use gateway_inputs::{close_android_original_tcp_stream,close_android_original_tcp_listener};
mod journal;
pub use journal::{AndroidJournalOriginals, AndroidJournalAcquireFailure, AndroidJournalLayout,
    AndroidReplacementJournalSqlite, AndroidReplacementJournalTerminal,
    AndroidJournalSqlite, AndroidJournalSqliteFailure, AndroidJournalSqliteClosed, AndroidJournalSqliteWork,
    AndroidCasIo, AndroidCasStage, AndroidCasPublication, AndroidCasPublicationFacts,
    AndroidTargetCreator, AndroidTargetCreatorFacts, AndroidTargetLineage,
    AndroidFileCopyBinding, AndroidFileCopyObservation, AndroidFileCopyLineage, AndroidFileCopyTransition, AndroidFileCopyContentRead, AndroidFileCopyMembership, AndroidFileCopyFacts, AndroidFileCopyIo, AndroidFileCopyTerminal,
    AndroidFileDeleteBinding, AndroidFileDeleteObservation, AndroidFileDeleteFacts, AndroidFileDeleteTransition, AndroidFileDeleteContentRead, AndroidFileDeleteMembership, AndroidFileDeleteIo, AndroidFileDeleteTerminal,
    AndroidDirectoryBinding, AndroidDirectoryObservation, AndroidDirectoryFacts, AndroidDirectoryTransition, AndroidDirectoryIo, AndroidDirectoryTerminal,
    AndroidReplacementSlotObservation, AndroidReplacementObservationScope, AndroidReplacementSlotObservations};

impl AndroidNativeResourcePrefix {
    /// Same original full deadline, no new acquisition or generic unbounded loop.
    pub fn close_file_delete_retaining(self, deadline: std::time::Instant)
        -> Result<ClosedUnixOriginalResources, AndroidNativeResourceCloseFailure> {
        journal::close_file_delete_prefix(self, deadline)
    }
}
impl AndroidNativeResourceAcquireFailure {
    pub fn close_file_delete_retaining(self, deadline: std::time::Instant)
        -> Result<ClosedUnixOriginalResources, AndroidNativeResourceCloseFailure> {
        let mut original=self.original;
        if original.first_error.is_none(){original.first_error=Some(self.error);}
        else { let _=Box::leak(Box::new(self.error)); }
        journal::close_file_delete_prefix(original,deadline)
    }
}

impl AndroidNativeResourcePrefix {
    pub fn close_file_copy_retaining(self,deadline:std::time::Instant)->Result<ClosedUnixOriginalResources,AndroidNativeResourceCloseFailure>{journal::close_file_copy_prefix(self,deadline)}
}
impl AndroidNativeResourceAcquireFailure {
    pub fn close_file_copy_retaining(self,deadline:std::time::Instant)->Result<ClosedUnixOriginalResources,AndroidNativeResourceCloseFailure>{
        let mut original=self.original;if original.first_error.is_none(){original.first_error=Some(self.error);}else{let _=Box::leak(Box::new(self.error));}
        journal::close_file_copy_prefix(original,deadline)
    }
}

// Pure set check shared by the actual COPY verifier and source regression.
fn copy_coordination_matches(fixed:&std::collections::BTreeSet<usize>,extra:Option<usize>,actual:&std::collections::BTreeSet<usize>)->bool{
    if fixed.len()!=COORDINATION_LOCKS{return false;}
    let mut expected=fixed.clone();if let Some(index)=extra{if !expected.insert(index){return false;}}
    *actual==expected
}
