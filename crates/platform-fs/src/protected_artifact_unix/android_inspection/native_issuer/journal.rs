//! Retained original Journal file graph for a quiescent, provisioned database.
//! The quiescent graph may be consumed by the dedicated child SQLite adapter.
//! Ordinary acquisition grants no namespace authority. A separate consuming
//! retained-Journal child admits only its exact intent-gated private old link.
use super::{AndroidNativeResourcePrefix, AndroidNativeResourceCloseFailure,
    ClosedUnixOriginalResources, UnixOriginalCloseAttempt, Kind, Slot, component,
    open_child, refuse};
use std::{ffi::{CString, OsStr}, fs::Metadata, io, mem::MaybeUninit,
    os::{fd::AsRawFd, unix::fs::{FileExt, MetadataExt}}, time::Instant};

const NAMES: [&str; 4] = ["journal.sqlite", "journal.sqlite-wal", "journal.sqlite-shm",
    "journal.sqlite-journal"];
const MAX_MAIN_BYTES: u64 = 256 * 1024 * 1024;
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Observations only: copying this value never grants access to originals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AndroidJournalLayout {
    pub main_bytes: u64,
    pub main_allocated_bytes: u64,
    pub page_bytes: u32,
    pub page_count: u32,
    pub schema_cookie: u32,
    pub user_version: u32,
}

/// Descriptive observations, never a pathname/FD acquisition or mutation loan.
/// Unobserved includes an opened original whose verification did not finish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AndroidReplacementSlotObservation {
    Unobserved,
    Absent,
    Present { file: super::AndroidRequestTreeEntry, links: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidReplacementObservationScope {
    pub root: (u64, u64),
    pub target_parent: (u64, u64),
    pub namespace: (u64, u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidReplacementSlotObservations {
    pub user: AndroidReplacementSlotObservation,
    pub backup: AndroidReplacementSlotObservation,
    pub scratch: AndroidReplacementSlotObservation,
    pub scope: Option<AndroidReplacementObservationScope>,
}

impl AndroidReplacementSlotObservations {
    fn unobserved(scope: Option<AndroidReplacementObservationScope>) -> Self {
        Self { user: AndroidReplacementSlotObservation::Unobserved,
            backup: AndroidReplacementSlotObservation::Unobserved,
            scratch: AndroidReplacementSlotObservation::Unobserved, scope }
    }
}

// FileObservation::same_object deliberately omits length/times/gid/blocks.
// The independent observed purpose keeps every one of these fields exact.
#[derive(Clone, Copy, PartialEq, Eq)]
struct ReplacementMetadata {
    file: super::FileObservation,
    gid: u32,
    blocks: u64,
}

impl ReplacementMetadata {
    fn from_stat(stat: &libc::stat) -> io::Result<Self> {
        Ok(Self { file: super::FileObservation::from_stat(stat)?, gid: stat.st_gid,
            blocks: u64::try_from(stat.st_blocks)
                .map_err(|_| refuse("negative replacement observation allocation"))? })
    }
    fn original(file: &std::fs::File) -> io::Result<Self> {
        let mut stat = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: the same retained File owns fd; stat is writable storage.
        if unsafe { libc::fstat(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful fstat initialized this stat.
        Self::from_stat(&unsafe { stat.assume_init() })
    }
    fn named(parent: &std::fs::File, name: &CString) -> io::Result<Self> {
        let mut stat = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: parent/name are retained; the actual slot is not followed.
        if unsafe { libc::fstatat(parent.as_raw_fd(), name.as_ptr(), stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW) } != 0 { return Err(io::Error::last_os_error()); }
        // SAFETY: successful fstatat initialized this stat.
        Self::from_stat(&unsafe { stat.assume_init() })
    }
}

#[derive(Clone, PartialEq, Eq)]
struct ReplacementSnapshot {
    metadata: ReplacementMetadata,
    label: String,
    mount: u64,
}

impl ReplacementSnapshot {
    fn original(prefix: &AndroidNativeResourcePrefix, index: usize) -> io::Result<Self> {
        prefix.verify_one(index)?;
        let original = &prefix.originals[index];
        let before = ReplacementMetadata::original(&original.file)?;
        let label = super::file_context(&original.file)?;
        let mount = super::mount_identity::mount_id(original.file.as_raw_fd())?;
        if before != ReplacementMetadata::original(&original.file)? || label != super::LABEL ||
            before.gid != 0 || prefix.private_mount != Some(mount) ||
            prefix.private_device != Some(before.file.key.device) {
            return Err(refuse("replacement observation original snapshot/security changed"));
        }
        Ok(Self { metadata: before, label, mount })
    }

    fn named(&self, prefix: &AndroidNativeResourcePrefix, parent: usize, name: &CString) -> io::Result<()> {
        let parent = &prefix.originals[parent].file;
        let before = ReplacementMetadata::named(parent, name)?;
        let mount = super::mount_identity::slot_mount_id(parent.as_raw_fd(), name)?;
        if before != self.metadata || mount != self.mount ||
            ReplacementMetadata::named(parent, name)? != before {
            return Err(refuse("replacement observation named full snapshot/mount changed"));
        }
        Ok(())
    }
}

struct ReplacementObservedSlot {
    parent: usize,
    name: CString,
    path: String,
    original: Option<usize>,
    snapshot: Option<ReplacementSnapshot>,
    absence_sampled: bool,
    read_bytes: u64,
    interrupted: usize,
    captured: AndroidReplacementSlotObservation,
}

impl ReplacementObservedSlot {
    fn new(parent: usize, name: CString, path: String) -> Self {
        Self { parent, name, path, original: None, snapshot: None,
            absence_sampled: false, read_bytes: 0, interrupted: 0,
            captured: AndroidReplacementSlotObservation::Unobserved }
    }
}

/// Private FD indexes and all partial facts stay inside the original graph.
/// No expected inode/digest, execution capability or external File enters it.
struct ReplacementObservation {
    slots: [ReplacementObservedSlot; 3],
    parents: Vec<(usize, ReplacementSnapshot)>,
    namespace: (usize, ReplacementMetadata),
}

fn replacement_observation_deadline(deadline: Instant) -> io::Result<()> {
    let remaining = deadline.checked_duration_since(Instant::now()).ok_or_else(||
        io::Error::new(io::ErrorKind::TimedOut, "replacement observation original deadline"))?;
    if remaining.is_zero() {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "replacement observation original deadline"));
    }
    if remaining > std::time::Duration::from_secs(600) {
        return Err(refuse("replacement observation finite maximum600s deadline required"));
    }
    Ok(())
}

impl ReplacementObservation {
    fn acquire(prefix: &AndroidNativeResourcePrefix, attempt: &str, user_component: &str,
        deadline: Instant) -> io::Result<Self> {
        replacement_observation_deadline(deadline)?;
        if attempt.len() != 32 || !attempt.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) ||
            matches!(user_component, ".sync-extend" | ".git" | ".sync-tmp") {
            return Err(refuse("canonical bounded replacement observation names required"));
        }
        let user = component(OsStr::new(user_component))?;
        let parent = prefix.target_parent.ok_or_else(|| refuse("replacement observation target parent absent"))?;
        let root = prefix.worktree.ok_or_else(|| refuse("replacement observation worktree absent"))?;
        let namespace = prefix.namespace.ok_or_else(|| refuse("replacement observation namespace absent"))?;
        let marker = prefix.originals.iter().position(|original| matches!(original.kind, Kind::PrivateDirectory) &&
            original.slot.as_ref().is_some_and(|slot| slot.parent == root && slot.name.as_bytes() == b".sync-extend"))
            .ok_or_else(|| refuse("replacement observation held marker absent"))?;
        if !prefix.originals[parent].locked {
            return Err(refuse("replacement observation original target exclusion absent"));
        }
        prefix.verify_all()?;
        // Snapshot every already-held private directory, including the actual
        // user/marker parents. No path walk or directory enumeration is added.
        let mut parents = Vec::new();
        for (index, original) in prefix.originals.iter().enumerate() {
            replacement_observation_deadline(deadline)?;
            if matches!(original.kind, Kind::PrivateDirectory) {
                parents.push((index, ReplacementSnapshot::original(prefix, index)?));
            }
        }
        let namespace_snapshot = ReplacementMetadata::original(&prefix.originals[namespace].file)?;
        let backup = format!("replacement-preimage-{attempt}");
        let scratch = format!("replacement-stage-{attempt}");
        let path = if prefix.target_relative.is_empty() { user_component.to_owned() }
            else { format!("{}/{user_component}", prefix.target_relative) };
        let observation = Self { parents, namespace: (namespace, namespace_snapshot), slots: [
            ReplacementObservedSlot::new(parent, user, path),
            ReplacementObservedSlot::new(marker, component(OsStr::new(&backup))?, format!(".sync-extend/{backup}")),
            ReplacementObservedSlot::new(marker, component(OsStr::new(&scratch))?, format!(".sync-extend/{scratch}")),
        ] };
        observation.verify(prefix)?;
        replacement_observation_deadline(deadline)?;
        Ok(observation)
    }

    fn require_absent(prefix: &AndroidNativeResourcePrefix, slot: &ReplacementObservedSlot) -> io::Result<()> {
        match ReplacementMetadata::named(&prefix.originals[slot.parent].file, &slot.name) {
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            Err(error) => Err(error),
            Ok(_) => Err(refuse("replacement observation absent slot appeared")),
        }
    }

    fn verify_parents_and_namespace(&self, prefix: &AndroidNativeResourcePrefix) -> io::Result<()> {
        for (index, snapshot) in &self.parents {
            if ReplacementSnapshot::original(prefix, *index)? != *snapshot {
                return Err(refuse("replacement observation private parent full snapshot changed"));
            }
        }
        if ReplacementMetadata::original(&prefix.originals[self.namespace.0].file)? != self.namespace.1 {
            return Err(refuse("replacement observation original namespace snapshot changed"));
        }
        prefix.security()
    }

    fn verify(&self, prefix: &AndroidNativeResourcePrefix) -> io::Result<()> {
        prefix.verify_all()?;
        self.verify_parents_and_namespace(prefix)?;
        for slot in &self.slots {
            if let Some(index) = slot.original {
                let original = &prefix.originals[index];
                let snapshot = slot.snapshot.as_ref().ok_or_else(|| refuse("replacement observation partial original retained"))?;
                if !matches!(original.kind, Kind::ReplacementObservedFile) ||
                    !original.slot.as_ref().is_some_and(|held| held.parent == slot.parent && held.name == slot.name) ||
                    ReplacementSnapshot::original(prefix, index)? != *snapshot {
                    return Err(refuse("replacement observation captured full snapshot changed"));
                }
                snapshot.named(prefix, slot.parent, &slot.name)?;
            } else if slot.absence_sampled { Self::require_absent(prefix, slot)?; }
        }
        // Bracket every named Present/ENOENT sample with the same complete
        // held-parent/namespace/security snapshots, never refresh the baseline.
        self.verify_parents_and_namespace(prefix)
    }

    fn capture(&mut self, prefix: &mut AndroidNativeResourcePrefix, role: usize, deadline: Instant) -> io::Result<()> {
        replacement_observation_deadline(deadline)?;
        self.verify(prefix)?;
        let slot = &self.slots[role];
        let named = match ReplacementMetadata::named(&prefix.originals[slot.parent].file, &slot.name) {
            Ok(named) => named,
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
                self.slots[role].absence_sampled = true;
                self.verify(prefix)?;
                replacement_observation_deadline(deadline)?;
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        if named.file.mode & libc::S_IFMT != libc::S_IFREG || named.file.mode & 0o7777 != 0o600 ||
            named.file.key.uid != 0 || named.gid != 0 || !matches!(named.file.links, 1 | 2) ||
            named.file.bytes > 4 * 1024 * 1024 || named.blocks.checked_mul(512)
                .is_none_or(|bytes| bytes > 4 * 1024 * 1024) {
            return Err(refuse("replacement observation named file kind/security/size bound"));
        }
        let parent = slot.parent;
        let name = slot.name.clone();
        let named_mount = super::mount_identity::slot_mount_id(prefix.originals[parent].file.as_raw_fd(), &name)?;
        replacement_observation_deadline(deadline)?;
        let file = open_child(prefix.originals[parent].file.as_raw_fd(), &name, libc::O_RDONLY | libc::O_NONBLOCK)?;
        let index = prefix.originals.len();
        // This infallible role assignment precedes add's first fstat/MNT call.
        // Even a failure inside add retains the actual FD in the shared ledger.
        self.slots[role].original = Some(index);
        prefix.add(file, Kind::ReplacementObservedFile, Some(Slot { parent, name }))?;
        let before = ReplacementSnapshot::original(prefix, index)?;
        if before.metadata != named || before.mount != named_mount {
            return Err(refuse("replacement observation preopen slot/original changed"));
        }
        self.slots[role].snapshot = Some(before.clone());
        before.named(prefix, parent, &self.slots[role].name)?;
        self.verify(prefix)?;
        let mut hash = blake3::Hasher::new();
        let mut buffer = [0u8; 65536];
        while self.slots[role].read_bytes < before.metadata.file.bytes {
            replacement_observation_deadline(deadline)?;
            let offset = self.slots[role].read_bytes;
            let length = (before.metadata.file.bytes - offset).min(buffer.len() as u64) as usize;
            match prefix.originals[index].file.read_at(&mut buffer[..length], offset) {
                Ok(0) => return Err(refuse("replacement observation short EOF")),
                Ok(count) => { hash.update(&buffer[..count]); self.slots[role].read_bytes += count as u64; }
                Err(error) if error.kind() == io::ErrorKind::Interrupted && self.slots[role].interrupted < 16 => {
                    self.slots[role].interrupted += 1;
                }
                Err(error) => return Err(error),
            }
        }
        loop {
            replacement_observation_deadline(deadline)?;
            let mut extra = [0];
            match prefix.originals[index].file.read_at(&mut extra, before.metadata.file.bytes) {
                Ok(0) => break,
                Ok(_) => return Err(refuse("replacement observation extra EOF")),
                Err(error) if error.kind() == io::ErrorKind::Interrupted && self.slots[role].interrupted < 16 => {
                    self.slots[role].interrupted += 1;
                }
                Err(error) => return Err(error),
            }
        }
        self.verify(prefix)?;
        replacement_observation_deadline(deadline)?;
        self.slots[role].captured = AndroidReplacementSlotObservation::Present {
            file: super::AndroidRequestTreeEntry { path: self.slots[role].path.clone(), directory: false,
                identity: (before.metadata.file.key.device, before.metadata.file.key.inode),
                content: Some(hash.finalize().to_hex().to_string()), length: before.metadata.file.bytes },
            links: before.metadata.file.links,
        };
        Ok(())
    }

    fn observe(&mut self, prefix: &mut AndroidNativeResourcePrefix, deadline: Instant) -> io::Result<()> {
        for role in 0..3 { self.capture(prefix, role, deadline)?; }
        self.verify(prefix)?;
        replacement_observation_deadline(deadline)?;
        for slot in &mut self.slots {
            if slot.absence_sampled { slot.captured = AndroidReplacementSlotObservation::Absent; }
        }
        // Published facts survive a failed final check; the Result cannot be
        // success unless every exact parent/slot/security snapshot is stable.
        self.verify(prefix)?;
        replacement_observation_deadline(deadline)
    }

    fn captured(&self, scope: Option<AndroidReplacementObservationScope>) -> AndroidReplacementSlotObservations {
        AndroidReplacementSlotObservations { user: self.slots[0].captured.clone(),
            backup: self.slots[1].captured.clone(), scratch: self.slots[2].captured.clone(), scope }
    }
}

mod copy;
pub use copy::{AndroidFileCopyBinding,AndroidFileCopyObservation,AndroidFileCopyLineage,AndroidFileCopyFacts,AndroidFileCopyTransition,AndroidFileCopyContentRead,AndroidFileCopyMembership};
pub(super) fn close_file_copy_prefix(prefix:AndroidNativeResourcePrefix,deadline:Instant)->Result<ClosedUnixOriginalResources,AndroidNativeResourceCloseFailure>{copy::close_prefix(prefix,deadline)}
mod file_delete;
pub use file_delete::{AndroidFileDeleteBinding, AndroidFileDeleteObservation, AndroidFileDeleteFacts, AndroidFileDeleteTransition, AndroidFileDeleteContentRead, AndroidFileDeleteMembership};
pub(super) fn close_file_delete_prefix(prefix:AndroidNativeResourcePrefix,deadline:Instant)
    ->Result<ClosedUnixOriginalResources,AndroidNativeResourceCloseFailure>{file_delete::close_prefix(prefix,deadline)}
mod directory;
pub(super) fn close_directory_prefix(prefix: AndroidNativeResourcePrefix, deadline: Instant)
    -> Result<ClosedUnixOriginalResources, AndroidNativeResourceCloseFailure> {
    directory::close_prefix(prefix, deadline)
}
pub use directory::{AndroidDirectoryBinding, AndroidDirectoryObservation, AndroidDirectoryFacts, AndroidDirectoryTransition};
mod vfs;
mod cas;
mod target;
mod quiescent;
mod retained;
pub use vfs::{AndroidJournalSqlite, AndroidJournalSqliteFailure, AndroidJournalSqliteClosed, AndroidJournalSqliteWork,
    AndroidCasIo, AndroidCasStage};
pub use vfs::{AndroidReplacementJournalSqlite, AndroidReplacementJournalTerminal};
pub use vfs::{AndroidDirectoryIo, AndroidDirectoryTerminal};
pub use vfs::{AndroidFileCopyIo,AndroidFileCopyTerminal};
pub use vfs::{AndroidFileDeleteIo, AndroidFileDeleteTerminal};
pub use cas::{AndroidCasPublication, AndroidCasPublicationFacts};
pub use target::{AndroidTargetCreator, AndroidTargetCreatorFacts, AndroidTargetLineage};

/// Owns the same prefix plus four newly acquired original file descriptions.
/// No external File/FD, adopt-by-path, connection getter or mutation API exists.
/// Initial graph order: prefix -> main -> WAL -> SHM -> rollback. Descriptive
/// observation FDs, if requested later, append to this very same ledger.
/// The successful owner remains !Send/!Sync through its same-thread prefix.
#[must_use = "close the same actual Journal originals explicitly"]
pub struct AndroidJournalOriginals {
    prefix: AndroidNativeResourcePrefix,
    files: Vec<usize>,
    snapshot: Option<Snapshot>,
    cas: Option<cas::CasOriginals>,
    target: Option<target::TargetOriginal>,
    retention: Option<retained::OriginalRetention>,
    directory: Option<directory::DirectoryOriginal>,
    directory_deadline: Option<Instant>,
    file_delete: Option<file_delete::FileDeleteOriginal>,
    file_delete_deadline: Option<Instant>,
    file_delete_custody: Option<file_delete::FailureCustody>,
    file_copy: Option<copy::CopyOriginal>,
    file_copy_deadline: Option<Instant>,
    file_copy_custody: Option<copy::FailureCustody>,
    replacement_observation_attempted: bool,
    replacement_observation: Option<ReplacementObservation>,
}

struct Snapshot {
    metadata: Metadata,
    header: [u8; 100],
    layout: AndroidJournalLayout,
}

#[must_use = "failed Journal acquisition retains the partial original graph"]
pub struct AndroidJournalAcquireFailure {
    pub error: io::Error,
    original: AndroidJournalOriginals,
    directory_custody: Option<directory::DirectoryFailureCustody>,
}

impl std::fmt::Debug for AndroidJournalAcquireFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("AndroidJournalAcquireFailure").field("error", &self.error)
            .field("retained", &self.original.retained_descriptors()).finish()
    }
}

impl AndroidJournalAcquireFailure {
    pub fn retained_descriptors(&self) -> usize { self.original.retained_descriptors() }
    /// Typed observation of the original refusal, including its shared first
    /// error view. This grants no recovery, sidecar adoption or namespace work.
    pub fn requires_hot_journal_recovery(&self) -> bool {
        quiescent::recovery_required(&self.error)
    }
    pub fn close_retaining(self) -> Result<ClosedUnixOriginalResources, AndroidNativeResourceCloseFailure> {
        self.original.close_retaining()
    }
}

fn same_snapshot(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino() && a.mode() == b.mode() &&
        a.uid() == b.uid() && a.gid() == b.gid() && a.nlink() == b.nlink() &&
        a.len() == b.len() && a.blocks() == b.blocks() &&
        a.mtime() == b.mtime() && a.mtime_nsec() == b.mtime_nsec() &&
        a.ctime() == b.ctime() && a.ctime_nsec() == b.ctime_nsec()
}

fn word(header: &[u8; 100], offset: usize) -> u32 {
    u32::from_be_bytes(header[offset..offset + 4].try_into().expect("fixed SQLite header field"))
}

impl AndroidJournalOriginals {
    pub fn acquire_with_file_copy(prefix:AndroidNativeResourcePrefix,source:&super::AndroidRequestTreeEntry,target_component:&str,deadline:Instant)
        ->Result<Self,AndroidJournalAcquireFailure>{
        let mut original=Self{prefix,files:Vec::new(),snapshot:None,cas:None,target:None,retention:None,directory:None,directory_deadline:None,
            file_delete:None,file_delete_deadline:None,file_delete_custody:None,file_copy:None,file_copy_deadline:Some(deadline),file_copy_custody:None,
            replacement_observation_attempted:false,replacement_observation:None};
        let result=(||{
            copy::CopyOriginal::install(&mut original.prefix,source,target_component,deadline,&mut original.file_copy)?;
            original.acquire_files()?;let copy=original.file_copy.as_ref().expect("actual copy purpose");copy.cap(copy.work_end)
        })();
        if let Err(error)=result{if let Some(copy)=original.file_copy.as_mut(){copy.facts.transition=AndroidFileCopyTransition::Failed;}let mut error=original.record_error(error);let facts=original.file_copy.as_ref().map(|c|c.facts.clone());
            original.file_copy_custody=Some(copy::FailureCustody::capture(&mut error,&mut [],facts));
            return Err(AndroidJournalAcquireFailure{error,original,directory_custody:None});}Ok(original)
    }

    /// Exclusive same-original regular-file deletion purpose, with no new CAS.
    pub fn acquire_with_file_delete(prefix:AndroidNativeResourcePrefix,name:&str,
        expected:&super::AndroidRequestTreeEntry,deadline:Instant)->Result<Self,AndroidJournalAcquireFailure>{
        let mut original=Self{prefix,files:Vec::new(),snapshot:None,cas:None,target:None,retention:None,
            directory:None,directory_deadline:None,file_delete:None,file_delete_deadline:Some(deadline),file_delete_custody:None,file_copy:None,file_copy_deadline:None,file_copy_custody:None,
            replacement_observation_attempted:false,replacement_observation:None};
        let result=(||{
            original.file_delete=Some(file_delete::FileDeleteOriginal::acquire(&mut original.prefix,name,expected,deadline)?);
            original.acquire_files()?;
            let delete=original.file_delete.as_ref().expect("actual delete purpose");delete.cap(delete.work_end)
        })();
        if let Err(error)=result{
            let mut error=original.record_error(error);
            let facts=original.file_delete.as_ref().map(|value|value.facts.clone());
            original.file_delete_custody=Some(file_delete::FailureCustody::capture(&mut error,&mut [],facts));
            return Err(AndroidJournalAcquireFailure{error,original,directory_custody:None});
        }Ok(original)
    }

    /// Explicit independent directory purpose. No mkdir or future inode is
    /// acquired here, and no CAS/file creator/retention purpose can be added.
    pub fn acquire_with_directory(prefix: AndroidNativeResourcePrefix, target_component: &str,
        deadline: Instant) -> Result<Self, AndroidJournalAcquireFailure> {
        let mut original = Self { prefix, files: Vec::new(), snapshot: None, cas: None,
            target: None, retention: None, directory: None, directory_deadline: Some(deadline), file_delete: None, file_delete_deadline: None, file_delete_custody: None, file_copy:None,file_copy_deadline:None,file_copy_custody:None,
            replacement_observation_attempted: false, replacement_observation: None };
        let result = (|| {
            original.directory = Some(directory::DirectoryOriginal::acquire(&original.prefix, target_component, deadline)?);
            original.acquire_files()?;
            let directory = original.directory.as_ref().expect("selected directory");
            directory.cap(directory.work_end)
        })();
        if let Err(error) = result {
            let mut error = original.record_error(error);
            let facts = original.directory.as_ref().map(|directory| directory.facts.clone());
            let directory_custody = Some(directory::DirectoryFailureCustody::capture(&mut error, &mut [], facts));
            return Err(AndroidJournalAcquireFailure { error, original, directory_custody });
        }
        Ok(original)
    }

    /// Consume an actual acquired prefix; do not reopen state by pathname.
    /// Requires an initialized WAL-mode main and all three *existing empty*
    /// sidecars. No recovery, bootstrap, sidecar creation or retry is attempted.
    pub fn acquire(prefix: AndroidNativeResourcePrefix) -> Result<Self, AndroidJournalAcquireFailure> {
        let mut original = Self { prefix, files: Vec::new(), snapshot: None, cas: None, target: None, retention: None, directory: None, directory_deadline: None, file_delete: None, file_delete_deadline: None, file_delete_custody: None, file_copy:None,file_copy_deadline:None,file_copy_custody:None, replacement_observation_attempted: false, replacement_observation: None };
        if let Err(error) = original.acquire_files() {
            let error = original.record_error(error);
            return Err(AndroidJournalAcquireFailure { error, original, directory_custody: None });
        }
        Ok(original)
    }

    /// One provisioned content key and one anonymous stage, retained in this
    /// very prefix ledger before the SQLite originals are acquired.
    pub fn acquire_with_cas(prefix: AndroidNativeResourcePrefix, content_id: &str, length: u32)
        -> Result<Self, AndroidJournalAcquireFailure> {
        let mut original = Self { prefix, files: Vec::new(), snapshot: None, cas: None, target: None, retention: None, directory: None, directory_deadline: None, file_delete: None, file_delete_deadline: None, file_delete_custody: None, file_copy:None,file_copy_deadline:None,file_copy_custody:None, replacement_observation_attempted: false, replacement_observation: None };
        if let Err(error) = original.acquire_cas(content_id, length).and_then(|()| original.acquire_files()) {
            let error = original.record_error(error);
            return Err(AndroidJournalAcquireFailure { error, original, directory_custody: None });
        }
        Ok(original)
    }

    /// Explicitly select one linkable original CAS stage. This admits no
    /// worktree mutation and promises no link support before the actual syscall.
    pub fn acquire_with_cas_publication(prefix: AndroidNativeResourcePrefix, content_id: &str, length: u32)
        -> Result<Self, AndroidJournalAcquireFailure> {
        let mut original = Self { prefix, files: Vec::new(), snapshot: None, cas: None, target: None, retention: None, directory: None, directory_deadline: None, file_delete: None, file_delete_deadline: None, file_delete_custody: None, file_copy:None,file_copy_deadline:None,file_copy_custody:None, replacement_observation_attempted: false, replacement_observation: None };
        if let Err(error) = original.acquire_cas_mode(content_id, length, true).and_then(|()| original.acquire_files()) {
            let error = original.record_error(error);
            return Err(AndroidJournalAcquireFailure { error, original, directory_custody: None });
        }
        Ok(original)
    }

    /// One original creator in the already acquired/locked worktree parent.
    /// The target name must remain absent. This creates no visible target and
    /// grants no generation/history or worktree publication authorization.
    pub fn acquire_with_target_creator(prefix: AndroidNativeResourcePrefix, content_id: &str,
        length: u32, target_component: &str) -> Result<Self, AndroidJournalAcquireFailure> {
        let mut original = Self { prefix, files: Vec::new(), snapshot: None, cas: None, target: None, retention: None, directory: None, directory_deadline: None, file_delete: None, file_delete_deadline: None, file_delete_custody: None, file_copy:None,file_copy_deadline:None,file_copy_custody:None, replacement_observation_attempted: false, replacement_observation: None };
        let acquired = original.acquire_cas_mode(content_id, length, true)
            .and_then(|()| original.acquire_target_creator(target_component))
            .and_then(|()| original.acquire_files());
        if let Err(error) = acquired {
            let error = original.record_error(error);
            return Err(AndroidJournalAcquireFailure { error, original, directory_custody: None });
        }
        Ok(original)
    }

    fn record_error(&mut self, error: io::Error) -> io::Error {
        let (reported, retained) = UnixOriginalCloseAttempt::share_error(error);
        if self.prefix.first_error.is_none() { self.prefix.first_error = Some(retained); }
        reported
    }

    fn acquire_files(&mut self) -> io::Result<()> {
        if let Some(copy)=&self.file_copy{copy.verify(&self.prefix)?;}else{self.prefix.revalidate()?;}
        let parent = self.prefix.state.ok_or_else(|| refuse("original Android state directory absent"))?;
        for name in NAMES {
            if let Some(directory) = &self.directory { directory.cap(directory.work_end)?; }
            if let Some(delete) = &self.file_delete { delete.cap(delete.work_end)?; }
            if let Some(copy)=&self.file_copy{copy.cap(copy.work_end)?;}
            let name = component(std::ffi::OsStr::new(name))?;
            let file = open_child(self.prefix.originals[parent].file.as_raw_fd(), &name,
                libc::O_RDWR | libc::O_NONBLOCK)?;
            // add registers the actual FD before any fallible fstat/MNT_ID.
            // If add fails, its File still belongs to the retained prefix.
            let index = self.prefix.add(file, Kind::Journal, Some(Slot { parent, name }))?;
            self.files.push(index);
            self.prefix.verify_one(index)?;
            if let Some(directory) = &self.directory { directory.cap(directory.work_end)?; }
            if let Some(delete) = &self.file_delete { delete.cap(delete.work_end)?; }
            if let Some(copy)=&self.file_copy{copy.cap(copy.work_end)?;}
        }
        // Same original main description, held through every child close. This
        // is cooperative exclusion, not a substitute for SQLite byte locks.
        self.prefix.lock(self.files[0])?;
        self.verify_quiescent_sidecars()?;
        self.snapshot = Some(self.read_snapshot()?);
        self.verify_all()
    }

    fn verify_quiescent_sidecars(&self) -> io::Result<()> {
        if self.files.len() != NAMES.len() { return Err(refuse("incomplete original Android Journal graph")); }
        // Borrow only already registered originals. This child neither opens
        // sidecars by path nor closes or recovers them on a refusal.
        quiescent::require_empty(self.files[1..].iter()
            .map(|index| &self.prefix.originals[*index].file))
    }

    fn read_snapshot(&self) -> io::Result<Snapshot> {
        let file = &self.prefix.originals[self.files[0]].file;
        let before = file.metadata()?;
        let allocated = before.blocks().checked_mul(512)
            .ok_or_else(|| refuse("Android Journal physical bytes overflow"))?;
        if before.len() < 512 || before.len() > MAX_MAIN_BYTES ||
            allocated < before.len() || allocated > MAX_MAIN_BYTES {
            return Err(refuse("Android Journal existing logical/physical size bound"));
        }
        let mut header = [0; 100];
        let mut count = 0;
        let mut interrupted = 0;
        while count < header.len() {
            match file.read_at(&mut header[count..], count as u64) {
                Ok(0) => return Err(refuse("Android Journal header EOF")),
                Ok(n) => count += n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted && interrupted < 16 => {
                    interrupted += 1;
                }
                Err(error) => return Err(error),
            }
        }
        let after = file.metadata()?;
        if !same_snapshot(&before, &after) { return Err(refuse("Android Journal changed during original read")); }
        let raw_page = u16::from_be_bytes([header[16], header[17]]);
        let page = if raw_page == 1 { 65536 } else { u32::from(raw_page) };
        let pages = word(&header, 28);
        if &header[..16] != SQLITE_MAGIC || !(512..=65536).contains(&page) ||
            !page.is_power_of_two() || header[18] != 2 || header[19] != 2 ||
            header[20] != 0 || header[21..24] != [64, 32, 32] || pages == 0 ||
            u64::from(pages) * u64::from(page) != before.len() ||
            word(&header, 24) != word(&header, 92) || word(&header, 44) != 4 {
            return Err(refuse("unsupported quiescent Android SQLite WAL header"));
        }
        Ok(Snapshot { metadata: before, header, layout: AndroidJournalLayout {
            main_bytes: after.len(), main_allocated_bytes: allocated, page_bytes: page,
            page_count: pages, schema_cookie: word(&header, 40), user_version: word(&header, 60),
        } })
    }

    fn verify_all(&self) -> io::Result<()> {
        self.verify_vfs_prefix()?;
        self.verify_cas()?;
        self.verify_quiescent_sidecars()?;
        let expected = self.snapshot.as_ref().ok_or_else(|| refuse("Android Journal snapshot absent"))?;
        let observed = self.read_snapshot()?;
        if !same_snapshot(&expected.metadata, &observed.metadata) || expected.header != observed.header {
            return Err(refuse("original quiescent Android Journal snapshot changed"));
        }
        // Named slots, SELinux/caller/MNT_ID and original main lock remain part
        // of the same acquired graph after the final original-file read.
        if !self.prefix.originals[self.files[0]].locked {
            return Err(refuse("original Android Journal main lock absent"));
        }
        self.verify_vfs_prefix()
    }

    // The writer retention and independent descriptive observation purposes
    // are exclusive. Ordinary Kind::WorktreeFile always keeps its links1 rule.
    fn verify_vfs_prefix(&self) -> io::Result<()> {
        if let Some(copy)=&self.file_copy{return copy.verify(&self.prefix);}
        if let Some(delete)=&self.file_delete { return delete.verify(&self.prefix); }
        if let Some(directory) = &self.directory { directory.verify(&self.prefix)?; }
        match &self.retention {
            Some(retention) => retention.verify(&self.prefix),
            None => self.prefix.verify_all(),
        }?;
        if let Some(observation) = &self.replacement_observation { observation.verify(&self.prefix)?; }
        Ok(())
    }

    // Pure acquisition facts. No revalidation, pathname open or fresh IO is
    // hidden in a getter, including after a partial/poisoned native action.
    fn replacement_observation_scope(&self) -> Option<AndroidReplacementObservationScope> {
        let key = |index: Option<usize>| {
            let observed = self.prefix.originals.get(index?)?.observed?;
            Some((observed.key.device, observed.key.inode))
        };
        Some(AndroidReplacementObservationScope { root: key(self.prefix.worktree)?,
            target_parent: key(self.prefix.target_parent)?, namespace: key(self.prefix.namespace)? })
    }

    fn replacement_slot_observations(&self) -> AndroidReplacementSlotObservations {
        let scope = self.replacement_observation_scope();
        self.replacement_observation.as_ref().map_or_else(
            || AndroidReplacementSlotObservations::unobserved(scope.clone()),
            |observation| observation.captured(scope.clone()))
    }

    fn observe_replacement_slots(&mut self, attempt: &str, user_component: &str,
        deadline: Instant) -> io::Result<()> {
        let result = (|| {
            if self.replacement_observation_attempted {
                return Err(refuse("replacement observation already attempted; no retry"));
            }
            self.replacement_observation_attempted = true;
            // Never add a descriptive file purpose to a live writer/CAS/CREATE
            // or retained graph. This method mints no mutation-capable actor.
            if self.retention.is_some() || self.target.is_some() || self.cas.is_some() || self.directory.is_some() || self.file_delete.is_some() || self.file_copy_deadline.is_some() {
                return Err(refuse("replacement observation requires an ordinary fresh Journal graph"));
            }
            self.verify_vfs_prefix()?;
            self.replacement_observation = Some(ReplacementObservation::acquire(
                &self.prefix, attempt, user_component, deadline)?);
            self.replacement_observation.as_mut().expect("installed original observation")
                .observe(&mut self.prefix, deadline)
        })();
        result.map_err(|error| self.record_error(error))
    }

    /// No schema readiness is implied by this bounded header observation.
    pub fn observed_layout(&self) -> Option<AndroidJournalLayout> {
        self.snapshot.as_ref().map(|snapshot| snapshot.layout)
    }

    pub fn retained_descriptors(&self) -> usize { self.prefix.retained_descriptors() }
    pub fn first_error(&self) -> Option<&io::Error> { self.prefix.first_error() }

    pub fn revalidate(&mut self) -> io::Result<()> {
        if self.prefix.first_error.is_some() { return Err(refuse("Android Journal original graph already failed")); }
        self.verify_all().map_err(|error| self.record_error(error))
    }

    /// Appended observation FDs close first, then rollback/SHM/WAL/main, then
    /// the prefix parents/locks/security FDs, all in actual ledger order. One
    /// uncertain close stops that exact shared original ledger without retry.
    pub fn close_retaining(mut self) -> Result<ClosedUnixOriginalResources, AndroidNativeResourceCloseFailure> {
        if self.file_copy_deadline.is_some(){
            let terminal=self.close_file_copy_retaining();let _=Box::leak(Box::new(terminal));
            let mut close=UnixOriginalCloseAttempt::new();close.note_error(refuse("copy requires typed original terminal"));
            return close.finish().map_err(|failure|AndroidNativeResourceCloseFailure{failure,remaining:Vec::new(),_same_thread:std::marker::PhantomData});
        }

        if self.prefix.first_error.is_none() { let _ = self.revalidate(); }
        if self.file_delete_deadline.is_some() {
            let terminal=self.close_file_delete_retaining();let _=Box::leak(Box::new(terminal));
            let mut close=UnixOriginalCloseAttempt::new();close.note_error(refuse("delete requires typed original terminal"));
            return close.finish().map_err(|failure|AndroidNativeResourceCloseFailure{failure,remaining:Vec::new(),_same_thread:std::marker::PhantomData});
        }
        if self.directory_deadline.is_some() {
            // Directory callers use the typed terminal to retain BOTH facts
            // and the real witness. A legacy generic call must not silently
            // consume this purpose and discard its facts or run an unbounded
            // reverse loop. Preserve the entire terminal at process lifetime.
            let error = self.prefix.first_error.take().unwrap_or_else(|| refuse("directory purpose requires typed terminal"));
            let failure = AndroidJournalAcquireFailure { error, original: self, directory_custody: None };
            let terminal = failure.close_directory_retaining();
            let _ = Box::leak(Box::new(terminal));
            let mut close = UnixOriginalCloseAttempt::new();
            close.note_error(refuse("directory typed terminal retained; generic witness unavailable"));
            return close.finish().map_err(|failure| AndroidNativeResourceCloseFailure {
                failure, remaining: Vec::new(), _same_thread: std::marker::PhantomData,
            });
        }
        match (self.retention.is_some(), self.replacement_observation.is_some()) {
            // Graph/VFS already verified this dedicated purpose, including
            // full observed snapshots when present. Reuse the actual reverse
            // close implementation; no constructed/synthetic Closed witness.
            (true, _) | (_, true) => retained::close_original_prefix(self.prefix),
            (false, false) => self.prefix.close_retaining(),
        }
    }
}
