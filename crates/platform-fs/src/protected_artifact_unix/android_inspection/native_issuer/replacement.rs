//! Persistent old-inode retention only, never a replacement/history issuer.
use super::{AndroidNativeResourcePrefix, AndroidNativeResourceCloseFailure,
    AndroidRequestTreeEntry, Kind, FileObservation, UnixOriginalCloseAttempt,
    ClosedUnixOriginalResources, component, observe_fd, observe_slot, mount_identity,
    file_context, LABEL, COORDINATION_LOCKS, refuse};
use std::{ffi::{CString, OsStr}, io, os::{fd::AsRawFd, unix::fs::MetadataExt},
    time::{Duration, Instant}};

mod link_once;

// Same single-call primitive for the purpose-bound Journal child. The facts
// live in its graph before the actual syscall; no receipt/callback boolean is
// accepted as proof that a link happened or that a SQL transaction committed.
pub(super) fn link_original_for_journal(source: &std::fs::File, parent: &std::fs::File,
    name: &std::ffi::CStr, facts: &mut AndroidReplacementRetentionFacts) -> io::Result<()> {
    if facts.link_call_attempted { return Err(refuse("retention link already attempted")); }
    facts.link_call_attempted = true;
    let mut actual = link_once::LinkFacts::default();
    let result = link_once::link_original(source, parent, name, &mut actual);
    facts.link_call_succeeded = actual.succeeded;
    result
}

pub(super) fn journal_retention_component(value: &str) -> io::Result<CString> {
    link_once::retention_component(value)
}

/// Descriptive effects survive poison/tail/close errors. Attempted without
/// succeeded means unknown, never proof that no link exists. No write token.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AndroidReplacementRetentionFacts {
    pub original_path: String,
    pub content_id: Option<String>,
    pub length: u64,
    pub retained_component: String,
    pub original_identity: Option<(u64, u64)>,
    pub marker_identity: Option<(u64, u64)>,
    pub link_call_attempted: bool,
    pub link_call_succeeded: bool,
    pub two_original_slots_verified: bool,
    pub marker_sync_attempted: bool,
    pub marker_synced: bool,
    pub content_verified: bool,
    pub terminal_verified: bool,
}

/// Owns the SAME prefix; there is deliberately no into_prefix, raw FD or new
/// Journal adapter. Ordinary capture/CREATE cannot see this two-link original.
#[must_use = "persistent retention and actual original closure must remain owned"]
pub struct AndroidReplacementRetention {
    prefix: Option<AndroidNativeResourcePrefix>,
    original: Option<usize>,
    marker: Option<usize>,
    name: Option<CString>,
    post_link: Option<FileObservation>,
    post_gid_blocks: Option<(u32, u64)>,
    expected: AndroidRequestTreeEntry,
    facts: AndroidReplacementRetentionFacts,
    first: Option<io::Error>,
    deadline: Instant,
    work_end: Instant,
}

#[must_use = "failure retains same originals and persistent namespace facts"]
pub struct AndroidReplacementRetentionFailure {
    pub error: io::Error,
    owner: AndroidReplacementRetention,
}
impl std::fmt::Debug for AndroidReplacementRetentionFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("AndroidReplacementRetentionFailure").field("error", &self.error)
            .field("facts", &self.owner.facts).finish()
    }
}
impl AndroidReplacementRetentionFailure {
    pub fn facts(&self) -> &AndroidReplacementRetentionFacts { &self.owner.facts }
    pub fn close_retaining(self) -> AndroidReplacementRetentionTerminal { self.owner.close_retaining() }
}

/// A pending namespace effect is never a clean Ready terminal. The originals
/// result retains actual closed-descriptor/uncertainty counts, even when all
/// FDs closed but unresolved intent/recovery still requires an error terminal.
#[derive(Debug)]
#[must_use = "original close facts do not resolve retained namespace effects"]
pub struct AndroidReplacementRetentionTerminal {
    pub facts: AndroidReplacementRetentionFacts,
    pub originals: Result<ClosedUnixOriginalResources, AndroidNativeResourceCloseFailure>,
}

impl AndroidNativeResourcePrefix {
    /// Persistent no-replace backup link in this prefix's already held private
    /// .sync-extend marker. Consumes the prefix before effects: no caller can
    /// feed a two-link old file into ordinary capture/CREATE or a new owner.
    pub fn retain_replacement_preimage(self, name: &str, expected: &AndroidRequestTreeEntry,
        retained_component: &str, deadline: Instant)
        -> Result<AndroidReplacementRetention, AndroidReplacementRetentionFailure> {
        let bounded = expected.path.len() <= 4096 && expected.content.as_ref().is_none_or(|value| value.len() <= 64);
        let expected = if bounded { expected.clone() } else { AndroidRequestTreeEntry {
            path: String::new(), directory: expected.directory, identity: expected.identity,
            content: None, length: expected.length } };
        let mut owner = AndroidReplacementRetention { prefix: Some(self), original: None,
            marker: None, name: None, post_link: None, post_gid_blocks: None,
            expected, facts: AndroidReplacementRetentionFacts::default(),
            first: None, deadline, work_end: deadline.checked_sub(Duration::from_secs(5)).unwrap_or(deadline) };
        let result = if bounded { owner.retain(name, retained_component) }
            else { Err(refuse("bounded retention expected description required")) };
        if let Err(error) = result {
            let (reported, retained) = UnixOriginalCloseAttempt::share_error(error);
            owner.first = Some(retained);
            return Err(AndroidReplacementRetentionFailure { error: reported, owner });
        }
        Ok(owner)
    }
}

impl AndroidReplacementRetention {
    pub fn facts(&self) -> &AndroidReplacementRetentionFacts { &self.facts }

    fn retain(&mut self, original_name: &str, retained_component: &str) -> io::Result<()> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining <= Duration::from_secs(5) || remaining > Duration::from_secs(600) {
            return Err(refuse("retention original finite work and close budget required"));
        }
        self.name = Some(link_once::retention_component(retained_component)?);
        self.facts.retained_component = retained_component.to_owned();
        let prefix = self.prefix.as_mut().expect("same consumed prefix");
        // Uses next01's actual full original preimage verification, not a path
        // reader. Its poison is preserved if this preliminary step fails.
        let _ = prefix.read_replacement_preimage(original_name, &self.expected, self.work_end)?;
        self.facts.original_path = self.expected.path.clone();
        self.facts.content_id = self.expected.content.clone();
        self.facts.length = self.expected.length;
        let parent = prefix.target_parent.ok_or_else(|| refuse("retention target parent absent"))?;
        let original_name = component(OsStr::new(original_name))?;
        let original = prefix.originals.iter().position(|entry| matches!(entry.kind, Kind::WorktreeFile)
            && entry.slot.as_ref().is_some_and(|slot| slot.parent == parent && slot.name == original_name))
            .ok_or_else(|| refuse("retention original captured file absent"))?;
        let worktree = prefix.worktree.ok_or_else(|| refuse("retention original worktree absent"))?;
        let marker = prefix.originals.iter().position(|entry| matches!(entry.kind, Kind::PrivateDirectory)
            && entry.slot.as_ref().is_some_and(|slot| slot.parent == worktree && slot.name.as_bytes() == b".sync-extend"))
            .ok_or_else(|| refuse("retention original private marker absent"))?;
        prefix.verify_one(marker)?;
        // This exact marker's writer.lock, not an unrelated flock elsewhere.
        if !prefix.originals.iter().any(|entry| matches!(entry.kind, Kind::Coordination) && entry.locked
            && entry.slot.as_ref().is_some_and(|slot| slot.parent == marker && slot.name.as_bytes() == b"writer.lock")) {
            return Err(refuse("retention exact marker writer exclusion absent"));
        }
        let marker_fd = prefix.originals[marker].file.as_raw_fd();
        let backup = self.name.as_ref().expect("validated dedicated component");
        match observe_slot(marker_fd, backup) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {},
            Err(error) => return Err(error),
            Ok(_) => return Err(refuse("existing retention name refused without adoption or cleanup")),
        }
        self.original = Some(original); self.marker = Some(marker);
        let before = observe_fd(prefix.originals[original].file.as_raw_fd())?;
        let before_metadata = prefix.originals[original].file.metadata()?;
        self.facts.original_identity = Some((before.key.device, before.key.inode));
        let marker_observed = observe_fd(marker_fd)?;
        self.facts.marker_identity = Some((marker_observed.key.device, marker_observed.key.inode));
        prefix.revalidate()?;
        if Instant::now() >= self.work_end { return Err(refuse("retention prelink original deadline")); }
        let mut effect = link_once::LinkFacts::default();
        let linked = link_once::link_original(&prefix.originals[original].file,
            &prefix.originals[marker].file, backup, &mut effect);
        self.facts.link_call_attempted = effect.attempted;
        self.facts.link_call_succeeded = effect.succeeded;
        linked?;
        // Link success is already latched above. A failing fstat/slot/sync/read
        // must retain that fact and both original FDs, never rollback/retry.
        let after = observe_fd(prefix.originals[original].file.as_raw_fd())?;
        let mut expected = before;
        expected.links = 2;
        expected.changed_seconds = after.changed_seconds;
        expected.changed_nanoseconds = after.changed_nanoseconds;
        if after != expected { return Err(refuse("retention original changed during link")); }
        self.post_link = Some(after);
        let metadata = prefix.originals[original].file.metadata()?;
        if before_metadata.gid() != metadata.gid() || before_metadata.blocks() != metadata.blocks() {
            return Err(refuse("retention original group or allocation changed during link"));
        }
        self.post_gid_blocks = Some((metadata.gid(), metadata.blocks()));
        self.verify_slots()?;
        self.facts.two_original_slots_verified = true;
        self.facts.marker_sync_attempted = true;
        self.prefix.as_ref().expect("same prefix").originals[marker].file.sync_all()?;
        self.facts.marker_synced = true;
        self.verify_content()?;
        self.facts.content_verified = true;
        self.verify_current()?;
        self.facts.terminal_verified = true;
        Ok(())
    }

    fn verify_slots(&self) -> io::Result<()> {
        let prefix = self.prefix.as_ref().expect("retained same prefix");
        let old = self.original.ok_or_else(|| refuse("retention original not observed"))?;
        let marker = self.marker.ok_or_else(|| refuse("retention marker not observed"))?;
        let expected = self.post_link.ok_or_else(|| refuse("retention link observation incomplete"))?;
        let original = &prefix.originals[old];
        let slot = original.slot.as_ref().ok_or_else(|| refuse("retention original slot absent"))?;
        let observed = observe_fd(original.file.as_raw_fd())?;
        if observed != expected || observe_slot(prefix.originals[slot.parent].file.as_raw_fd(), &slot.name)? != expected
            || observe_slot(prefix.originals[marker].file.as_raw_fd(), self.name.as_ref().expect("held component"))? != expected
            || file_context(&original.file)? != LABEL {
            return Err(refuse("retention original or either named slot changed"));
        }
        let mount = original.mount.ok_or_else(|| refuse("retention original mount absent"))?;
        if mount_identity::mount_id(original.file.as_raw_fd())? != mount
            || mount_identity::slot_mount_id(prefix.originals[slot.parent].file.as_raw_fd(), &slot.name)? != mount
            || mount_identity::slot_mount_id(prefix.originals[marker].file.as_raw_fd(), self.name.as_ref().expect("held component"))? != mount {
            return Err(refuse("retention original or either slot mount changed"));
        }
        let metadata = original.file.metadata()?;
        if self.post_gid_blocks != Some((metadata.gid(), metadata.blocks())) {
            return Err(refuse("retention original group or allocation changed"));
        }
        Ok(())
    }

    fn verify_content(&self) -> io::Result<()> {
        let prefix = self.prefix.as_ref().expect("retained same prefix");
        let original = self.original.ok_or_else(|| refuse("retention original absent"))?;
        let digest = self.expected.content.as_deref().ok_or_else(|| refuse("retention original content absent"))?;
        super::request_tree::replacement_read::read_preimage_with_links(
            &prefix.originals[original].file, self.expected.identity, self.expected.length, digest, 2, self.work_end)?;
        Ok(())
    }

    fn verify_current(&self) -> io::Result<()> {
        if Instant::now() >= self.work_end { return Err(refuse("retention original work deadline expired")); }
        let prefix = self.prefix.as_ref().expect("retained same prefix");
        if prefix.first_error.is_some() { return Err(refuse("retention original prefix already poisoned")); }
        prefix.security()?;
        if prefix.originals.iter().filter(|entry| entry.locked && !matches!(entry.kind, Kind::Journal)).count() != COORDINATION_LOCKS {
            return Err(refuse("retention original exclusion graph changed"));
        }
        let old = self.original.ok_or_else(|| refuse("retention original absent"))?;
        for index in 0..prefix.originals.len() { if index != old { prefix.verify_one(index)?; } }
        self.verify_slots()?; self.verify_content()?; self.verify_slots()?;
        prefix.security()?;
        if Instant::now() >= self.work_end { return Err(refuse("retention original terminal deadline expired")); }
        Ok(())
    }

    /// Same originals only. Error poisons permanently; facts remain readable.
    pub fn revalidate(&mut self) -> io::Result<()> {
        if self.first.is_some() { return Err(refuse("retention original owner already failed")); }
        self.verify_current().map_err(|error| {
            let (reported, retained) = UnixOriginalCloseAttempt::share_error(error);
            self.first = Some(retained); reported
        })
    }

    pub fn close_retaining(mut self) -> AndroidReplacementRetentionTerminal {
        if self.first.is_none() { let _ = self.revalidate(); }
        let mut prefix = self.prefix.take().expect("consume same prefix once");
        // Never use ordinary prefix revalidation/CREATE's single-link rule to
        // certify this durable unresolved retention. The normal prefix remains
        // inaccessible, and its original close accumulator still closes once.
        let first = self.first.take().unwrap_or_else(|| refuse("persistent old-inode retention requires explicit Journal intent or recovery"));
        if prefix.first_error.is_none() { prefix.first_error = Some(first); }
        // A pre-existing prefix error remains original first. Additional wrapper
        // error is already reported by Failure; no descriptor is retried here.
        let originals = prefix.close_retaining();
        AndroidReplacementRetentionTerminal { facts: self.facts.clone(), originals }
    }
}
