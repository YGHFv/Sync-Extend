//! One empty-directory purpose. This is not a Journal intent/history receipt.
use super::{AndroidNativeResourcePrefix, ReplacementMetadata, Kind, Slot, component, refuse};
use std::{ffi::{CString, OsStr}, io, os::fd::AsRawFd, time::{Duration, Instant}};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidDirectoryBinding {
    pub root: (u64, u64),
    pub namespace: (u64, u64),
    pub target_parent: (u64, u64),
    pub marker: (u64, u64),
    pub target_component: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidDirectoryObservation {
    pub identity: (u64, u64),
    pub parent: (u64, u64),
    pub mount: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub links: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub modified_seconds: i64,
    pub modified_nanoseconds: i64,
    pub changed_seconds: i64,
    pub changed_nanoseconds: i64,
    pub empty: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AndroidDirectoryTransition { Bound, StageAttempted, StagedObserved, PublishAttempted, PublishedObserved, Failed }

/// Pure historical facts survive a failed callback, deadline or final guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidDirectoryFacts {
    pub binding: AndroidDirectoryBinding,
    pub transition: AndroidDirectoryTransition,
    pub attempt: Option<String>,
    pub stage_name: Option<String>,
    pub stage: Option<AndroidDirectoryObservation>,
    pub published: Option<AndroidDirectoryObservation>,
    pub stage_opened_identity: Option<(u64, u64)>,
    pub stage_marker_after: Option<AndroidDirectoryObservation>,
    pub stage_target_parent_after: Option<AndroidDirectoryObservation>,
    pub publish_marker_after: Option<AndroidDirectoryObservation>,
    pub publish_target_parent_after: Option<AndroidDirectoryObservation>,
    pub stage_parent_transition_verified: bool,
    pub publish_parent_transition_verified: bool,
    pub stage_parents_before: Option<(AndroidDirectoryObservation, AndroidDirectoryObservation)>,
    pub stage_parents_after: Option<(AndroidDirectoryObservation, AndroidDirectoryObservation)>,
    pub publish_parents_before: Option<(AndroidDirectoryObservation, AndroidDirectoryObservation)>,
    pub publish_parents_after: Option<(AndroidDirectoryObservation, AndroidDirectoryObservation)>,
    pub mkdir_attempted: bool,
    pub mkdir_succeeded: bool,
    pub stage_open_attempted: bool,
    pub stage_open_succeeded: bool,
    pub stage_sync_attempted: bool,
    pub stage_synced: bool,
    pub stage_marker_sync_attempted: bool,
    pub stage_marker_synced: bool,
    pub publish_attempted: bool,
    pub publish_succeeded: bool,
    pub stage_absent: bool,
    pub final_verified: bool,
    pub final_directory_sync_attempted: bool,
    pub final_directory_synced: bool,
    pub target_sync_attempted: bool,
    pub target_synced: bool,
    pub final_marker_sync_attempted: bool,
    pub final_marker_synced: bool,
}

// Directory-only error custody before a caller chooses an explicit terminal.
// A FIELD guard avoids adding Drop to old public owners (their existing
// consuming code still moves fields). Generic Err drop retains actual errors
// and observations; prefix/SQLite Drop separately retains live originals.
pub(super) struct DirectoryFailureCustody {
    facts: Option<AndroidDirectoryFacts>,
    errors: Vec<io::Error>,
}
impl DirectoryFailureCustody {
    pub(super) fn capture(first: &mut io::Error, later: &mut [io::Error], facts: Option<AndroidDirectoryFacts>) -> Self {
        let mut retained = Vec::with_capacity(later.len() + 1);
        for error in std::iter::once(first).chain(later.iter_mut()) {
            let actual = std::mem::replace(error, refuse("directory shared error transfer"));
            let (reported, original) = super::UnixOriginalCloseAttempt::share_error(actual);
            *error = reported; retained.push(original);
        }
        Self { facts, errors: retained }
    }
}
impl Drop for DirectoryFailureCustody {
    fn drop(&mut self) {
        let _ = Box::leak(Box::new((self.facts.take(), std::mem::take(&mut self.errors))));
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Snapshot { metadata: ReplacementMetadata, mount: u64, label: String }

impl Snapshot {
    fn capture(prefix: &AndroidNativeResourcePrefix, index: usize) -> io::Result<Self> {
        let original = &prefix.originals[index];
        let before = ReplacementMetadata::original(&original.file)?;
        let mount = super::super::mount_identity::mount_id(original.file.as_raw_fd())?;
        let label = super::super::file_context(&original.file)?;
        if before != ReplacementMetadata::original(&original.file)? || label != super::super::LABEL ||
            before.file.key.uid != 0 || before.gid != 0 ||
            before.file.mode & libc::S_IFMT != libc::S_IFDIR || before.file.mode & 0o7777 != 0o700 ||
            before.file.links < 2 || before.file.bytes > 1024 * 1024 ||
            before.blocks.checked_mul(512).is_none_or(|n| n > 1024 * 1024) ||
            prefix.private_mount != Some(mount) || prefix.private_device != Some(before.file.key.device) {
            return Err(refuse("directory full snapshot/security/bounds changed"));
        }
        super::super::filesystem(&original.file, super::super::EXT4)?;
        Ok(Self { metadata: before, mount, label })
    }
    fn key(&self) -> (u64, u64) { (self.metadata.file.key.device, self.metadata.file.key.inode) }
    fn observation(&self, parent: (u64, u64), empty: bool) -> AndroidDirectoryObservation {
        let m = self.metadata;
        AndroidDirectoryObservation { identity: self.key(), parent, mount: self.mount,
            mode: m.file.mode, uid: m.file.key.uid, gid: m.gid, links: m.file.links,
            logical_bytes: m.file.bytes, allocated_bytes: m.blocks * 512,
            modified_seconds: m.file.modified_seconds, modified_nanoseconds: m.file.modified_nanoseconds,
            changed_seconds: m.file.changed_seconds, changed_nanoseconds: m.file.changed_nanoseconds, empty }
    }
    fn named(&self, prefix: &AndroidNativeResourcePrefix, parent: usize, name: &CString) -> io::Result<()> {
        let file = &prefix.originals[parent].file;
        let before = ReplacementMetadata::named(file, name)?;
        if before != self.metadata || super::super::mount_identity::slot_mount_id(file.as_raw_fd(), name)? != self.mount ||
            ReplacementMetadata::named(file, name)? != before {
            return Err(refuse("directory named slot/full snapshot changed"));
        }
        Ok(())
    }
}

fn require_absent(prefix: &AndroidNativeResourcePrefix, parent: usize, name: &CString) -> io::Result<()> {
    match ReplacementMetadata::named(&prefix.originals[parent].file, name) {
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        Err(error) => Err(error), Ok(_) => Err(refuse("directory exact slot already exists")),
    }
}

fn normal_attempt(attempt: &str) -> bool {
    attempt.len() == 32 && attempt.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn require_stage_once(transition: AndroidDirectoryTransition, attempted: bool, attempt: &str) -> io::Result<()> {
    if transition != AndroidDirectoryTransition::Bound || attempted || !normal_attempt(attempt) {
        Err(refuse("directory one canonical stage attempt required"))
    } else { Ok(()) }
}

fn linked_parent_after(before: &Snapshot, after: &Snapshot, delta: i8) -> io::Result<()> {
    let expected_links = if delta >= 0 { before.metadata.file.links.checked_add(delta as u64) }
        else { before.metadata.file.links.checked_sub(delta.unsigned_abs() as u64) }
        .ok_or_else(|| refuse("directory parent link overflow"))?;
    let mut allowed = before.clone();
    allowed.metadata.file.links = expected_links;
    if delta != 0 {
        allowed.metadata.file.bytes = after.metadata.file.bytes;
        allowed.metadata.blocks = after.metadata.blocks;
        allowed.metadata.file.modified_seconds = after.metadata.file.modified_seconds;
        allowed.metadata.file.modified_nanoseconds = after.metadata.file.modified_nanoseconds;
        allowed.metadata.file.changed_seconds = after.metadata.file.changed_seconds;
        allowed.metadata.file.changed_nanoseconds = after.metadata.file.changed_nanoseconds;
    }
    if allowed != *after { return Err(refuse("directory unexpected exact parent transition")); }
    Ok(())
}

// Parses actual ARM64 linux_dirent64 records, shared by production and tests.
// Only the exact two dot identities may occur; every record must terminate.
fn empty_records(bytes: &[u8], directory_inode: u64, parent_inode: u64, dots: &mut u8) -> io::Result<()> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        if bytes.len() - offset < 20 { return Err(refuse("directory short dirent")); }
        let record = u16::from_ne_bytes([bytes[offset + 16], bytes[offset + 17]]) as usize;
        if record < 24 || record % 8 != 0 || record > bytes.len() - offset || bytes[offset + 18] != libc::DT_DIR {
            return Err(refuse("directory invalid dirent64 record"));
        }
        let name = &bytes[offset + 19..offset + record];
        let end = name.iter().position(|b| *b == 0).ok_or_else(|| refuse("directory dirent terminator"))?;
        let bit = match &name[..end] { b"." => 1, b".." => 2, _ => return Err(refuse("directory is not empty")) };
        let inode = u64::from_ne_bytes(bytes[offset..offset + 8].try_into().expect("dirent inode bytes"));
        if inode != if bit == 1 { directory_inode } else { parent_inode } {
            return Err(refuse("directory dot entry actual identity mismatch"));
        }
        if *dots & bit != 0 { return Err(refuse("directory duplicate dot entry")); }
        *dots |= bit;
        offset += record;
    }
    Ok(())
}

pub(super) fn terminal_cap(deadline: Instant) -> io::Result<()> {
    let remaining = deadline.checked_duration_since(Instant::now());
    if remaining.is_none_or(|remaining| remaining.is_zero() || remaining > Duration::from_secs(600)) {
        Err(io::Error::new(io::ErrorKind::TimedOut, "directory original full close deadline"))
    } else { Ok(()) }
}

/// The close executor admits each actual original only within the SAME full
/// deadline. Unknown/expired remaining originals stay owned, never retried.
pub(super) fn close_prefix(mut prefix: AndroidNativeResourcePrefix, deadline: Instant)
    -> Result<super::ClosedUnixOriginalResources, super::AndroidNativeResourceCloseFailure> {
    let mut close = super::UnixOriginalCloseAttempt::new();
    if let Some(error) = prefix.first_error.take() { close.note_error(error); }
    let mut remaining = std::mem::take(&mut prefix.originals);
    while !remaining.is_empty() {
        if let Err(error) = terminal_cap(deadline) { close.note_error(error); break; }
        let original = remaining.pop().expect("nonempty original ledger");
        close.close_file(original.file);
        if close.has_retained_originals() { break; }
        if let Err(error) = terminal_cap(deadline) { close.note_error(error); break; }
    }
    close.finish().map_err(|failure| super::AndroidNativeResourceCloseFailure {
        failure, remaining, _same_thread: std::marker::PhantomData,
    })
}

pub(super) struct DirectoryOriginal {
    parent: usize,
    marker: usize,
    namespace: (usize, ReplacementMetadata),
    parents: Vec<(usize, Snapshot)>,
    target: CString,
    stage_name: Option<CString>,
    original: Option<usize>,
    snapshot: Option<Snapshot>,
    pub(super) work_end: Instant,
    pub(super) deadline: Instant,
    pub(super) facts: AndroidDirectoryFacts,
}

impl DirectoryOriginal {
    pub(super) fn acquire(prefix: &AndroidNativeResourcePrefix, target: &str, deadline: Instant) -> io::Result<Self> {
        let remaining = deadline.checked_duration_since(Instant::now()).ok_or_else(|| refuse("directory deadline elapsed"))?;
        if remaining <= Duration::from_secs(5) || remaining > Duration::from_secs(600) ||
            matches!(target, ".sync-extend" | ".git" | ".sync-tmp") {
            return Err(refuse("directory requires original deadline with5s reserve/max600s and ordinary target"));
        }
        let work_end = deadline.checked_sub(Duration::from_secs(5)).ok_or_else(|| refuse("directory close reserve"))?;
        let target_name = component(OsStr::new(target))?;
        prefix.verify_all()?;
        let parent = prefix.target_parent.ok_or_else(|| refuse("directory original target parent absent"))?;
        let root = prefix.worktree.ok_or_else(|| refuse("directory original root absent"))?;
        let ns = prefix.namespace.ok_or_else(|| refuse("directory original namespace absent"))?;
        let marker = prefix.originals.iter().position(|original| matches!(original.kind, Kind::PrivateDirectory) &&
            original.slot.as_ref().is_some_and(|slot| slot.parent == root && slot.name.as_bytes() == b".sync-extend"))
            .ok_or_else(|| refuse("directory original marker absent"))?;
        let root_snapshot = Snapshot::capture(prefix, root)?;
        let parent_snapshot = Snapshot::capture(prefix, parent)?;
        let marker_snapshot = Snapshot::capture(prefix, marker)?;
        if parent_snapshot.key() == marker_snapshot.key() || !prefix.originals[parent].locked {
            return Err(refuse("directory marker/target alias or missing original exclusion"));
        }
        let namespace = ReplacementMetadata::original(&prefix.originals[ns].file)?;
        let binding = AndroidDirectoryBinding { root: root_snapshot.key(), namespace: (namespace.file.key.device, namespace.file.key.inode),
            target_parent: parent_snapshot.key(), marker: marker_snapshot.key(), target_component: target.to_owned() };
        let mut parents = Vec::new();
        for (index, original) in prefix.originals.iter().enumerate() {
            if matches!(original.kind, Kind::PrivateDirectory) { parents.push((index, Snapshot::capture(prefix, index)?)); }
        }
        let facts = AndroidDirectoryFacts { binding, transition: AndroidDirectoryTransition::Bound,
            attempt: None, stage_name: None, stage: None, published: None, stage_opened_identity: None,
            stage_marker_after: None, stage_target_parent_after: None, publish_marker_after: None, publish_target_parent_after: None,
            stage_parent_transition_verified: false, publish_parent_transition_verified: false,
            stage_parents_before: None, stage_parents_after: None, publish_parents_before: None, publish_parents_after: None,
            mkdir_attempted: false, mkdir_succeeded: false, stage_open_attempted: false, stage_open_succeeded: false,
            stage_sync_attempted: false, stage_synced: false, stage_marker_sync_attempted: false, stage_marker_synced: false,
            publish_attempted: false, publish_succeeded: false, stage_absent: false, final_verified: false,
            final_directory_sync_attempted: false, final_directory_synced: false,
            target_sync_attempted: false, target_synced: false, final_marker_sync_attempted: false, final_marker_synced: false };
        let value = Self { parent, marker, namespace: (ns, namespace), parents, target: target_name,
            stage_name: None, original: None, snapshot: None, work_end, deadline, facts };
        value.verify(prefix)?;
        value.cap(work_end)?;
        Ok(value)
    }

    pub(super) fn cap(&self, deadline: Instant) -> io::Result<()> {
        if deadline > self.work_end || Instant::now() >= deadline {
            Err(io::Error::new(io::ErrorKind::TimedOut, "directory original work deadline/close reserve"))
        } else { Ok(()) }
    }

    pub(super) fn verify(&self, prefix: &AndroidNativeResourcePrefix) -> io::Result<()> {
        if self.facts.transition == AndroidDirectoryTransition::Failed {
            return Err(refuse("directory purpose permanently failed"));
        }
        prefix.verify_all()?;
        for (index, snapshot) in &self.parents {
            if Snapshot::capture(prefix, *index)? != *snapshot { return Err(refuse("directory unrelated/parent full snapshot changed")); }
        }
        if ReplacementMetadata::original(&prefix.originals[self.namespace.0].file)? != self.namespace.1 {
            return Err(refuse("directory original namespace changed"));
        }
        match (self.original, self.snapshot.as_ref()) {
            (Some(index), Some(snapshot)) => {
                if Snapshot::capture(prefix, index)? != *snapshot { return Err(refuse("directory held snapshot changed")); }
                if self.facts.publish_succeeded {
                    snapshot.named(prefix, self.parent, &self.target)?;
                    require_absent(prefix, self.marker, self.stage_name.as_ref().ok_or_else(|| refuse("directory stage name absent"))?)?;
                } else {
                    snapshot.named(prefix, self.marker, self.stage_name.as_ref().ok_or_else(|| refuse("directory stage name absent"))?)?;
                    require_absent(prefix, self.parent, &self.target)?;
                }
            }
            (None, None) => require_absent(prefix, self.parent, &self.target)?,
            _ => return Err(refuse("directory partially observed original retained")),
        }
        prefix.security()
    }

    fn parents_observed(&self, prefix: &AndroidNativeResourcePrefix) -> io::Result<(AndroidDirectoryObservation, AndroidDirectoryObservation)> {
        Ok((Snapshot::capture(prefix, self.marker)?.observation(self.facts.binding.marker, false),
            Snapshot::capture(prefix, self.parent)?.observation(self.facts.binding.target_parent, false)))
    }

    fn parent_transition(&mut self, prefix: &mut AndroidNativeResourcePrefix, marker_delta: i8, parent_delta: i8) -> io::Result<()> {
        // Never call ordinary verify_all while the expected link count is stale.
        // Only these exact held parent identities may change. Other baselines
        // remain untouched; no global directory observation refresh occurs.
        let marker_after = Snapshot::capture(prefix, self.marker)?;
        let marker_fact = marker_after.observation(self.facts.binding.marker, false);
        if marker_delta == 1 { self.facts.stage_marker_after = Some(marker_fact); }
        else { self.facts.publish_marker_after = Some(marker_fact); }
        let target_after = Snapshot::capture(prefix, self.parent)?;
        let target_fact = target_after.observation(self.facts.binding.target_parent, false);
        if marker_delta == 1 {
            self.facts.stage_target_parent_after = Some(target_fact);
            self.facts.stage_parents_after = Some((self.facts.stage_marker_after.as_ref().expect("captured marker").clone(),
                self.facts.stage_target_parent_after.as_ref().expect("captured target parent").clone()));
        } else {
            self.facts.publish_target_parent_after = Some(target_fact);
            self.facts.publish_parents_after = Some((self.facts.publish_marker_after.as_ref().expect("captured marker").clone(),
                self.facts.publish_target_parent_after.as_ref().expect("captured target parent").clone()));
        }
        let mut verified = Vec::with_capacity(2);
        for (index, delta, after) in [(self.marker, marker_delta, marker_after), (self.parent, parent_delta, target_after)] {
            let position = self.parents.iter().position(|(held, _)| *held == index).ok_or_else(|| refuse("directory parent baseline absent"))?;
            let before = &self.parents[position].1;
            // Directory entry operations may change size/allocation/mtime/ctime;
            // all are sampled, bounded, and retained in before/after facts.
            linked_parent_after(before, &after, delta)?;
            verified.push((position, index, after));
        }
        for (position, index, after) in verified {
            self.parents[position].1 = after.clone();
            prefix.originals[index].observed = Some(after.metadata.file);
        }
        if marker_delta == 1 { self.facts.stage_parent_transition_verified = true; }
        else { self.facts.publish_parent_transition_verified = true; }
        Ok(())
    }

    fn empty(&mut self, prefix: &AndroidNativeResourcePrefix, index: usize, deadline: Instant) -> io::Result<()> {
        self.cap(deadline)?;
        let before = Snapshot::capture(prefix, index)?;
        let fd = prefix.originals[index].file.as_raw_fd();
        // SAFETY: the one original directory FD stays held; offset is private
        // to this purpose and is not shared with any exported/duplicated File.
        if unsafe { libc::lseek(fd, 0, libc::SEEK_SET) } < 0 { return Err(io::Error::last_os_error()); }
        let mut buffer = [0u8; 4096];
        let mut total = 0usize;
        let mut dots = 0u8;
        for _ in 0..4 {
            self.cap(deadline)?;
            // SAFETY: arm64 linux_dirent64 writes within the bounded buffer.
            let count = unsafe { libc::syscall(libc::SYS_getdents64, fd, buffer.as_mut_ptr(), buffer.len()) };
            if count < 0 { return Err(io::Error::last_os_error()); }
            if count == 0 {
                if dots != 3 || Snapshot::capture(prefix, index)? != before {
                    return Err(refuse("directory empty EOF/dot/full snapshot mismatch"));
                }
                // Capture the actual EOF/full-snapshot fact BEFORE a fallible
                // final clock check. Result::Err still forbids adopting success.
                let observation = before.observation(if self.facts.publish_succeeded {
                    self.facts.binding.target_parent
                } else { self.facts.binding.marker }, true);
                if self.facts.publish_succeeded { self.facts.published = Some(observation); }
                else { self.facts.stage = Some(observation); }
                self.cap(deadline)?;
                return Ok(());
            }
            let count = usize::try_from(count).map_err(|_| refuse("directory getdents count"))?;
            if count > buffer.len() { return Err(refuse("directory getdents overflow")); }
            total = total.checked_add(count).ok_or_else(|| refuse("directory enumeration overflow"))?;
            if total > 8192 { return Err(refuse("directory enumeration byte bound")); }
            let parent = if self.facts.publish_succeeded { self.facts.binding.target_parent } else { self.facts.binding.marker };
            empty_records(&buffer[..count], before.key().1, parent.1, &mut dots)?;
        }
        Err(refuse("directory bounded real EOF not observed"))
    }

    pub(super) fn stage(&mut self, prefix: &mut AndroidNativeResourcePrefix, attempt: &str, deadline: Instant)
        -> io::Result<AndroidDirectoryObservation> {
        let result = self.stage_once(prefix, attempt, deadline);
        if result.is_err() { self.facts.transition = AndroidDirectoryTransition::Failed; }
        result
    }

    fn stage_once(&mut self, prefix: &mut AndroidNativeResourcePrefix, attempt: &str, deadline: Instant)
        -> io::Result<AndroidDirectoryObservation> {
        self.cap(deadline)?;
        require_stage_once(self.facts.transition, self.facts.mkdir_attempted, attempt)?;
        self.verify(prefix)?;
        let name = format!("mkdir-stage-{attempt}");
        self.stage_name = Some(component(OsStr::new(&name))?);
        self.facts.attempt = Some(attempt.to_owned()); self.facts.stage_name = Some(name);
        require_absent(prefix, self.marker, self.stage_name.as_ref().expect("stage name"))?;
        let original_slot = Slot { parent: self.marker, name: self.stage_name.as_ref().expect("stage name").clone() };
        prefix.originals.try_reserve(1).map_err(io::Error::other)?;
        self.facts.stage_parents_before = Some(self.parents_observed(prefix)?);
        self.cap(deadline)?;
        self.facts.transition = AndroidDirectoryTransition::StageAttempted;
        self.facts.mkdir_attempted = true;
        // SAFETY: actual held marker and exact absent attempt-owned name.
        if unsafe { libc::mkdirat(prefix.originals[self.marker].file.as_raw_fd(), self.stage_name.as_ref().expect("stage").as_ptr(), 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.facts.mkdir_succeeded = true;
        self.cap(deadline)?;
        self.facts.stage_open_attempted = true;
        let file = super::super::open_child(prefix.originals[self.marker].file.as_raw_fd(), self.stage_name.as_ref().expect("stage"),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK)?;
        self.facts.stage_open_succeeded = true;
        let index = prefix.originals.len(); self.original = Some(index);
        let registered = prefix.add(file, Kind::DirectoryOwned, Some(original_slot));
        self.facts.stage_opened_identity = prefix.originals[index].observed.map(|observed| (observed.key.device, observed.key.inode));
        registered?;
        let snapshot = Snapshot::capture(prefix, index)?;
        self.facts.stage = Some(snapshot.observation(self.facts.binding.marker, false));
        self.snapshot = Some(snapshot.clone());
        if snapshot.metadata.file.links != 2 { return Err(refuse("new empty directory links2 required")); }
        snapshot.named(prefix, self.marker, self.stage_name.as_ref().expect("stage"))?;
        self.empty(prefix, index, deadline)?;
        self.facts.stage = Some(snapshot.observation(self.facts.binding.marker, true));
        self.snapshot = Some(snapshot);
        self.parent_transition(prefix, 1, 0)?;
        self.verify(prefix)?; self.cap(deadline)?;
        self.facts.stage_sync_attempted = true;
        prefix.originals[index].file.sync_all()?; self.facts.stage_synced = true;
        self.cap(deadline)?;
        self.facts.stage_marker_sync_attempted = true;
        prefix.originals[self.marker].file.sync_all()?; self.facts.stage_marker_synced = true;
        self.verify(prefix)?; self.empty(prefix, index, deadline)?; self.cap(deadline)?;
        self.facts.transition = AndroidDirectoryTransition::StagedObserved;
        Ok(self.facts.stage.as_ref().expect("captured stage").clone())
    }

    pub(super) fn publish(&mut self, prefix: &mut AndroidNativeResourcePrefix, deadline: Instant)
        -> io::Result<AndroidDirectoryObservation> {
        let result = self.publish_once(prefix, deadline);
        if result.is_err() { self.facts.transition = AndroidDirectoryTransition::Failed; }
        result
    }

    fn publish_once(&mut self, prefix: &mut AndroidNativeResourcePrefix, deadline: Instant)
        -> io::Result<AndroidDirectoryObservation> {
        self.cap(deadline)?;
        if self.facts.transition != AndroidDirectoryTransition::StagedObserved || self.facts.publish_attempted ||
            !self.facts.stage_synced || !self.facts.stage_marker_synced { return Err(refuse("directory fully synced one stage required")); }
        self.verify(prefix)?;
        let index = self.original.ok_or_else(|| refuse("directory original stage absent"))?;
        self.empty(prefix, index, deadline)?;
        self.facts.publish_parents_before = Some(self.parents_observed(prefix)?);
        self.cap(deadline)?;
        self.facts.transition = AndroidDirectoryTransition::PublishAttempted;
        self.facts.publish_attempted = true;
        // SAFETY: exact held marker and target parent, no replacement/fallback.
        if unsafe { libc::syscall(libc::SYS_renameat2, prefix.originals[self.marker].file.as_raw_fd(),
            self.stage_name.as_ref().expect("stage").as_ptr(), prefix.originals[self.parent].file.as_raw_fd(),
            self.target.as_ptr(), libc::RENAME_NOREPLACE) } != 0 { return Err(io::Error::last_os_error()); }
        self.facts.publish_succeeded = true;
        self.cap(deadline)?;
        require_absent(prefix, self.marker, self.stage_name.as_ref().expect("stage"))?;
        self.facts.stage_absent = true;
        let after = Snapshot::capture(prefix, index)?;
        self.facts.published = Some(after.observation(self.facts.binding.target_parent, false));
        let mut allowed = self.snapshot.as_ref().expect("stage snapshot").clone();
        allowed.metadata.file.changed_seconds = after.metadata.file.changed_seconds;
        allowed.metadata.file.changed_nanoseconds = after.metadata.file.changed_nanoseconds;
        if after != allowed { return Err(refuse("directory identity/full metadata changed across publication")); }
        after.named(prefix, self.parent, &self.target)?;
        self.empty(prefix, index, deadline)?;
        self.facts.published = Some(after.observation(self.facts.binding.target_parent, true));
        self.parent_transition(prefix, -1, 1)?;
        // Only after actual same-FD final binding/empty/stage absence succeeds
        // may this one ledger slot point at the final name. History is separate.
        prefix.originals[index].slot = Some(Slot { parent: self.parent, name: self.target.clone() });
        prefix.originals[index].observed = Some(after.metadata.file);
        self.snapshot = Some(after);
        self.verify(prefix)?; self.cap(deadline)?;
        self.facts.final_directory_sync_attempted = true;
        prefix.originals[index].file.sync_all()?; self.facts.final_directory_synced = true;
        self.cap(deadline)?;
        self.facts.target_sync_attempted = true;
        prefix.originals[self.parent].file.sync_all()?; self.facts.target_synced = true;
        self.cap(deadline)?;
        self.facts.final_marker_sync_attempted = true;
        prefix.originals[self.marker].file.sync_all()?; self.facts.final_marker_synced = true;
        self.verify(prefix)?; self.empty(prefix, index, deadline)?; self.cap(deadline)?;
        self.facts.final_verified = true;
        self.facts.transition = AndroidDirectoryTransition::PublishedObserved;
        Ok(self.facts.published.as_ref().expect("captured final").clone())
    }
}
