//! Purpose-bound retained preimage and one-shot REPLACE within the SAME VFS.
//! No ordinary-prefix escape, second acquisition, syscall retry or recovery.
use super::super::{AndroidNativeResourcePrefix, AndroidNativeResourceCloseFailure,
    AndroidRequestTreeEntry, AndroidReplacementRetentionFacts, ClosedUnixOriginalResources,
    FileObservation, Kind, UnixOriginalCloseAttempt, COORDINATION_LOCKS, LABEL, EXT4,
    component, observe_fd, observe_slot, file_context, filesystem, mount_identity,
    replacement, request_tree, refuse};
use std::{ffi::{CString, OsStr}, fs::File, io, marker::PhantomData,
    os::{fd::{AsRawFd, FromRawFd}, unix::fs::{FileExt, MetadataExt}}, time::Instant};

/// Descriptive facts from this retained graph, including partial native effects.
/// This clone grants no descriptor, retry, namespace or recovery capability.
#[derive(Debug, Clone, Default)]
pub(super) struct ReplacementCompletionFacts {
    pub stage_attempted: bool,
    pub bytes_written: u64,
    pub file_synced: bool,
    pub file_sync_attempted: bool,
    pub payload_verified: bool,
    pub scratch_link_attempted: bool,
    pub scratch_link_succeeded: bool,
    pub scratch_parent_synced: bool,
    pub scratch_parent_sync_attempted: bool,
    pub exchange_attempted: bool,
    pub exchange_succeeded: bool,
    pub target_parent_synced: bool,
    pub target_parent_sync_attempted: bool,
    pub exchange_marker_synced: bool,
    pub exchange_marker_sync_attempted: bool,
    pub scratch_unlink_attempted: bool,
    pub scratch_unlink_succeeded: bool,
    pub release_marker_synced: bool,
    pub release_marker_sync_attempted: bool,
    pub final_verified: bool,
    pub new_identity: Option<(u64,u64)>,
    pub target_parent_identity: Option<(u64,u64)>,
    pub payload_digest: Option<String>,
    pub payload_bytes: u64,
    pub scratch_component: Option<String>,
}

pub(super) struct OriginalRetention {
    original: usize,
    marker: usize,
    name: Option<CString>,
    before: FileObservation,
    after: Option<FileObservation>,
    gid_blocks: (u32, u64),
    expected: AndroidRequestTreeEntry,
    facts: AndroidReplacementRetentionFacts,
    deadline: Instant,
    work_end: Instant,
    completion: ReplacementCompletionFacts,
    new: Option<usize>,
    new_snapshot: Option<FileObservation>,
    scratch: Option<CString>,
}

impl OriginalRetention {
    pub(super) fn select(prefix: &mut AndroidNativeResourcePrefix, original_name: &str,
        expected: &AndroidRequestTreeEntry, deadline: Instant, work_end: Instant) -> io::Result<Self> {
        if expected.path.len() > 4096 || expected.content.as_ref().is_none_or(|s| s.len() != 64)
            || expected.directory || expected.length > 4 * 1024 * 1024 || Instant::now() >= work_end || work_end >= deadline {
            return Err(refuse("bounded exact replacement preimage required"));
        }
        // This reuses the actual captured-FD reader, its complete snapshot,
        // same caller/namespace and original one-link prefix verification.
        let _ = prefix.read_replacement_preimage(original_name, expected, work_end)?;
        let parent = prefix.target_parent.ok_or_else(|| refuse("retained Journal target parent absent"))?;
        if !prefix.originals[parent].locked { return Err(refuse("retained Journal original parent not locked")); }
        let component = component(OsStr::new(original_name))?;
        let original = prefix.originals.iter().position(|original| matches!(original.kind, Kind::WorktreeFile)
            && original.slot.as_ref().is_some_and(|slot| slot.parent == parent && slot.name == component))
            .ok_or_else(|| refuse("retained Journal selected captured original absent"))?;
        let worktree = prefix.worktree.ok_or_else(|| refuse("retained Journal original worktree absent"))?;
        let marker = prefix.originals.iter().position(|original| matches!(original.kind, Kind::PrivateDirectory)
            && original.slot.as_ref().is_some_and(|slot| slot.parent == worktree && slot.name.as_bytes() == b".sync-extend"))
            .ok_or_else(|| refuse("retained Journal original marker absent"))?;
        if !prefix.originals.iter().any(|original| matches!(original.kind, Kind::Coordination)
            && original.locked && original.slot.as_ref().is_some_and(|slot|
                slot.parent == marker && slot.name.as_bytes() == b"writer.lock")) {
            return Err(refuse("retained Journal exact marker writer exclusion absent"));
        }
        prefix.verify_one(marker)?;
        let file = &prefix.originals[original].file;
        let before = observe_fd(file.as_raw_fd())?;
        let metadata = file.metadata()?;
        let marker_observed = observe_fd(prefix.originals[marker].file.as_raw_fd())?;
        let result = Self { original, marker, name: None, before, after: None,
            gid_blocks: (metadata.gid(), metadata.blocks()), expected: expected.clone(), deadline, work_end,
            completion: Default::default(), new: None, new_snapshot: None, scratch: None,
            facts: AndroidReplacementRetentionFacts {
                original_path: expected.path.clone(), content_id: expected.content.clone(), length: expected.length,
                original_identity: Some(expected.identity),
                marker_identity: Some((marker_observed.key.device, marker_observed.key.inode)),
                ..Default::default()
            } };
        result.verify(prefix)?;
        Ok(result)
    }

    pub(super) fn expected(&self) -> &AndroidRequestTreeEntry { &self.expected }
    pub(super) fn facts(&self) -> AndroidReplacementRetentionFacts { self.facts.clone() }
    pub(super) fn completion(&self) -> ReplacementCompletionFacts { self.completion.clone() }

    fn selected(&self, prefix: &AndroidNativeResourcePrefix) -> io::Result<()> {
        let original = &prefix.originals[self.original];
        if !matches!(original.kind, Kind::WorktreeFile) { return Err(refuse("retained Journal selected kind changed")); }
        let observed = observe_fd(original.file.as_raw_fd())?;
        let expected = match self.after {
            Some(after) if self.facts.link_call_succeeded => after,
            None if !self.facts.link_call_attempted => self.before,
            _ => return Err(refuse("retained Journal link outcome remains unconfirmed")),
        };
        if observed != expected { return Err(refuse("retained Journal original snapshot changed")); }
        let slot = original.slot.as_ref().ok_or_else(|| refuse("retained Journal original slot absent"))?;
        let parent = &prefix.originals[slot.parent].file;
        let user_expected = if self.completion.exchange_succeeded {
            self.new_snapshot.ok_or_else(|| refuse("REPLACE new snapshot absent"))?
        } else { expected };
        if self.completion.exchange_attempted && !self.completion.exchange_succeeded
            || self.completion.scratch_unlink_attempted && !self.completion.scratch_unlink_succeeded {
            return Err(refuse("REPLACE syscall outcome unconfirmed"));
        }
        if observe_slot(parent.as_raw_fd(), &slot.name)? != user_expected {
            return Err(refuse("retained Journal original user slot changed"));
        }
        let mount = original.mount.ok_or_else(|| refuse("retained Journal original mount absent"))?;
        if mount_identity::mount_id(original.file.as_raw_fd())? != mount
            || mount_identity::slot_mount_id(parent.as_raw_fd(), &slot.name)? != mount {
            return Err(refuse("retained Journal original user mount changed"));
        }
        filesystem(&original.file, EXT4)?;
        let metadata = original.file.metadata()?;
        if file_context(&original.file)? != LABEL || (metadata.gid(), metadata.blocks()) != self.gid_blocks {
            return Err(refuse("retained Journal original label/group/allocation changed"));
        }
        if let Some(name) = &self.name {
            let marker = &prefix.originals[self.marker].file;
            if self.facts.link_call_succeeded {
                if observe_slot(marker.as_raw_fd(), name)? != expected
                    || mount_identity::slot_mount_id(marker.as_raw_fd(), name)? != mount {
                    return Err(refuse("retained Journal exact backup slot changed"));
                }
            } else {
                match observe_slot(marker.as_raw_fd(), name) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                    Ok(_) => return Err(refuse("retained Journal prelink backup slot already exists")),
                }
            }
        }
        if let Some(index) = self.new { self.verify_new(prefix, index)?; }
        Ok(())
    }

    pub(super) fn verify(&self, prefix: &AndroidNativeResourcePrefix) -> io::Result<()> {
        if Instant::now() >= self.deadline { return Err(refuse("retained Journal original deadline expired")); }
        if prefix.first_error.is_some() { return Err(refuse("retained Journal original prefix failed")); }
        prefix.security()?;
        if prefix.originals.iter().filter(|original| original.locked
            && !matches!(original.kind, Kind::Journal)).count() != COORDINATION_LOCKS {
            return Err(refuse("retained Journal original coordination graph changed"));
        }
        for index in 0..prefix.originals.len() {
            if index != self.original && self.new != Some(index) { prefix.verify_one(index)?; }
        }
        self.selected(prefix)?;
        prefix.security()?;
        if Instant::now() >= self.deadline { return Err(refuse("retained Journal verification deadline expired")); }
        Ok(())
    }

    pub(super) fn verify_content(&self, prefix: &AndroidNativeResourcePrefix) -> io::Result<()> {
        self.verify(prefix)?;
        let links = if self.completion.scratch_unlink_succeeded { 1 }
            else if self.facts.link_call_succeeded { 2 } else { 1 };
        let _ = request_tree::replacement_read::read_preimage_with_links(
            &prefix.originals[self.original].file, self.expected.identity, self.expected.length,
            self.expected.content.as_deref().ok_or_else(|| refuse("retained Journal original content absent"))?,
            links, self.work_end)?;
        self.verify(prefix)
    }

    pub(super) fn retain_once(&mut self, prefix: &AndroidNativeResourcePrefix, attempt: &str,
        work_end: Instant) -> io::Result<()> {
        if self.facts.link_call_attempted || Instant::now() >= work_end {
            return Err(refuse("retained Journal link already attempted or work deadline expired"));
        }
        self.name = Some(replacement::journal_retention_component(&format!("replacement-preimage-{attempt}"))?);
        self.facts.retained_component = self.name.as_ref().expect("validated component")
            .to_str().map_err(|_| refuse("retention component UTF8"))?.to_owned();
        self.verify_content(prefix)?;
        if Instant::now() >= work_end { return Err(refuse("retained Journal prelink work deadline")); }
        let original = &prefix.originals[self.original].file;
        let marker = &prefix.originals[self.marker].file;
        replacement::link_original_for_journal(original, marker,
            self.name.as_ref().expect("held component"), &mut self.facts)?;
        // Syscall success is already latched in the retained graph. Only the
        // specified link count/ctime transition may change; bytes/mode/mtime,
        // identity, owner/group/allocation and both named slots stay exact.
        let observed = observe_fd(original.as_raw_fd())?;
        require_link_transition(self.before, observed)?;
        self.after = Some(observed);
        self.selected(prefix)?;
        self.facts.two_original_slots_verified = true;
        if Instant::now() >= work_end { return Err(refuse("retained Journal postlink work deadline")); }
        self.facts.marker_sync_attempted = true;
        marker.sync_all()?;
        self.facts.marker_synced = true;
        self.verify_content(prefix)?;
        self.facts.content_verified = true;
        if Instant::now() >= work_end { return Err(refuse("retained Journal retained work deadline")); }
        self.verify(prefix)?;
        self.facts.terminal_verified = true;
        Ok(())
    }

    fn verify_new(&self, prefix: &AndroidNativeResourcePrefix, index: usize) -> io::Result<()> {
        let original = &prefix.originals[index];
        let snapshot = self.new_snapshot.ok_or_else(|| refuse("REPLACE creator snapshot absent"))?;
        let observed = observe_fd(original.file.as_raw_fd())?;
        let metadata = original.file.metadata()?;
        let old_mount = prefix.originals[self.original].mount.ok_or_else(|| refuse("REPLACE old mount absent"))?;
        if !matches!(original.kind, Kind::TargetCreator) || original.slot.is_some()
            || observed != snapshot || !metadata.is_file() || metadata.uid()!=0 || metadata.gid()!=0
            || metadata.mode() & 0o7777 != 0o600 || metadata.len()>self.completion.payload_bytes
            || metadata.blocks().saturating_mul(512)>5*1024*1024
            || original.mount != Some(old_mount) || observed.key.device != self.before.key.device
            || self.completion.new_identity!=Some((observed.key.device,observed.key.inode))
            || observed.key == self.before.key || file_context(&original.file)? != LABEL
            || mount_identity::mount_id(original.file.as_raw_fd())? != old_mount {
            return Err(refuse("REPLACE creator live identity/security/budget/snapshot differs"));
        }
        filesystem(&original.file, EXT4)?;
        let expected_links = u64::from(self.completion.scratch_link_succeeded);
        if metadata.nlink()!=expected_links || self.completion.scratch_link_attempted && !self.completion.scratch_link_succeeded {
            return Err(refuse("REPLACE creator link result unconfirmed"));
        }
        if let Some(scratch)=&self.scratch {
            let marker=&prefix.originals[self.marker].file;
            if self.completion.scratch_unlink_succeeded || !self.completion.scratch_link_succeeded {
                require_absent(marker,scratch)?;
            } else {
                let expected=if self.completion.exchange_succeeded {
                    self.after.ok_or_else(|| refuse("REPLACE old snapshot absent"))?
                } else { snapshot };
                if observe_slot(marker.as_raw_fd(),scratch)? != expected
                    || mount_identity::slot_mount_id(marker.as_raw_fd(),scratch)? != old_mount {
                    return Err(refuse("REPLACE exact scratch slot identity changed"));
                }
            }
        }
        Ok(())
    }

    fn cap_work(&self, prefix:&AndroidNativeResourcePrefix)->io::Result<()> {
        if Instant::now()>=self.work_end {return Err(refuse("REPLACE original work deadline"));}
        self.verify(prefix)
    }

    /// Called only while the same original CAS read lease is live. The bytes
    /// were read through its original actor, never supplied by the product caller.
    pub(super) fn stage_new(&mut self,prefix:&mut AndroidNativeResourcePrefix,
        attempt:&str,bytes:&[u8],digest:&str)->io::Result<()> {
        if self.completion.stage_attempted || !self.facts.terminal_verified
            || bytes.is_empty() || bytes.len()>4*1024*1024 || digest.len()!=64
            || blake3::hash(bytes).to_hex().as_str()!=digest {
            return Err(refuse("REPLACE one verified bounded original CAS stage required"));
        }
        self.verify_content(prefix)?;
        if attempt.len()!=32 || !attempt.bytes().all(|b|b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err(refuse("REPLACE exact lowerhex attempt required"));
        }
        self.scratch=Some(component(OsStr::new(&format!("replacement-stage-{attempt}")))?);
        self.completion.payload_bytes=bytes.len() as u64;
        self.completion.payload_digest=Some(digest.into());
        self.completion.scratch_component=Some(format!("replacement-stage-{attempt}"));
        let parent=prefix.target_parent.ok_or_else(||refuse("REPLACE held target parent absent"))?;
        let parent_observed=observe_fd(prefix.originals[parent].file.as_raw_fd())?;
        self.completion.target_parent_identity=Some((parent_observed.key.device,parent_observed.key.inode));
        require_absent(&prefix.originals[self.marker].file,self.scratch.as_ref().expect("scratch"))?;
        self.completion.stage_attempted=true;
        // SAFETY: held locked parent, fixed dot component, one linkable anonymous
        // original. Register ownership before the first fallible observation.
        let fd=unsafe {libc::openat(prefix.originals[parent].file.as_raw_fd(),c".".as_ptr(),
            libc::O_TMPFILE|libc::O_RDWR|libc::O_CLOEXEC,0o600 as libc::mode_t)};
        if fd<0 {return Err(io::Error::last_os_error());}
        // SAFETY: successful openat returned one fresh, uniquely owned FD.
        let file=unsafe {File::from_raw_fd(fd)};
        let index=prefix.add(file,Kind::TargetCreator,None)?;
        self.new=Some(index);
        self.new_snapshot=Some(observe_fd(prefix.originals[index].file.as_raw_fd())?);
        let key=self.new_snapshot.expect("sampled").key;
        self.completion.new_identity=Some((key.device,key.inode));
        self.cap_work(prefix)?;
        let mut fs=std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: the original ledger owns this live FD; output is writable.
        if unsafe {libc::fstatvfs(prefix.originals[index].file.as_raw_fd(),fs.as_mut_ptr())}!=0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful fstatvfs initialized the complete output.
        let fs=unsafe{fs.assume_init()};
        let free=(fs.f_bavail as u64).checked_mul(fs.f_frsize as u64).ok_or_else(||refuse("REPLACE free overflow"))?;
        if free<bytes.len() as u64+64*1024*1024 {return Err(refuse("REPLACE finite native capacity floor"));}
        // SAFETY: same retained anonymous FD and admitted finite <=4MiB extent.
        if unsafe {libc::fallocate(prefix.originals[index].file.as_raw_fd(),libc::FALLOC_FL_KEEP_SIZE,0,bytes.len() as libc::off_t)}!=0 {
            return Err(io::Error::last_os_error());
        }
        self.new_snapshot=Some(observe_fd(prefix.originals[index].file.as_raw_fd())?);
        let mut offset=0;let mut interrupted=0;
        while offset<bytes.len() {
            self.cap_work(prefix)?;
            match prefix.originals[index].file.write_at(&bytes[offset..(offset+65536).min(bytes.len())],offset as u64) {
                Ok(0)=>return Err(io::Error::new(io::ErrorKind::WriteZero,"REPLACE short write")),
                Ok(count)=>{offset+=count;self.completion.bytes_written=offset as u64;
                    self.new_snapshot=Some(observe_fd(prefix.originals[index].file.as_raw_fd())?);},
                Err(error) if error.kind()==io::ErrorKind::Interrupted && interrupted<16=>{interrupted+=1;},
                Err(error)=>return Err(error),
            }
        }
        self.cap_work(prefix)?;
        self.completion.file_sync_attempted=true;
        prefix.originals[index].file.sync_all()?;self.completion.file_synced=true;
        self.read_new(prefix)?;self.completion.payload_verified=true;
        self.cap_work(prefix)?;
        self.completion.scratch_link_attempted=true;
        // SAFETY: live original new FD and marker FD, exact absent private
        // component; AT_EMPTY_PATH links only this descriptor, with no fallback.
        if unsafe {libc::linkat(prefix.originals[index].file.as_raw_fd(),c"".as_ptr(),
            prefix.originals[self.marker].file.as_raw_fd(),self.scratch.as_ref().expect("scratch").as_ptr(),libc::AT_EMPTY_PATH)}!=0 {
            return Err(io::Error::last_os_error());
        }
        self.completion.scratch_link_succeeded=true;
        self.new_snapshot=Some(link_snapshot(self.new_snapshot.expect("new"),observe_fd(prefix.originals[index].file.as_raw_fd())?,1)?);
        self.cap_work(prefix)?;
        self.completion.scratch_parent_sync_attempted=true;
        prefix.originals[self.marker].file.sync_all()?;self.completion.scratch_parent_synced=true;
        self.read_new(prefix)?;self.cap_work(prefix)
    }

    // Anonymous links0 is legitimate only for this private newly registered
    // descriptor. The ordinary old-file reader retains its links1/2 restriction.
    fn read_new(&self,prefix:&AndroidNativeResourcePrefix)->io::Result<()> {
        self.cap_work(prefix)?;
        let file=&prefix.originals[self.new.ok_or_else(||refuse("REPLACE new absent"))?].file;
        let before=observe_fd(file.as_raw_fd())?;
        let mut bytes=vec![0;self.completion.payload_bytes as usize];let mut offset=0;let mut interrupted=0;
        while offset<bytes.len() {
            self.cap_work(prefix)?;
            let end=(offset+65536).min(bytes.len());
            match file.read_at(&mut bytes[offset..end],offset as u64) {
                Ok(0)=>return Err(refuse("REPLACE new short EOF")),Ok(count)=>offset+=count,
                Err(error) if error.kind()==io::ErrorKind::Interrupted && interrupted<16=>interrupted+=1,
                Err(error)=>return Err(error),
            }
        }
        let mut extra=[0];
        if file.read_at(&mut extra,self.completion.payload_bytes)?!=0 || before!=observe_fd(file.as_raw_fd())?
            || self.completion.payload_digest.as_deref()!=Some(blake3::hash(&bytes).to_hex().as_str()) {
            return Err(refuse("REPLACE new stable snapshot/EOF/digest differs"));
        }
        self.cap_work(prefix)
    }

    /// One exchange and one release of only the attempt-owned scratch old link.
    /// Permanent backup, original FDs and both CAS liabilities remain retained.
    pub(super) fn exchange_release(&mut self,prefix:&AndroidNativeResourcePrefix)->io::Result<()> {
        if !self.completion.scratch_parent_synced || self.completion.exchange_attempted {
            return Err(refuse("REPLACE one fully staged scratch required"));
        }
        self.verify_content(prefix)?;self.read_new(prefix)?;
        let old=&prefix.originals[self.original];
        let slot=old.slot.as_ref().ok_or_else(||refuse("REPLACE original user slot absent"))?;
        let marker=&prefix.originals[self.marker].file;
        let parent=&prefix.originals[slot.parent].file;
        let scratch=self.scratch.as_ref().expect("staged scratch");
        self.cap_work(prefix)?;self.completion.exchange_attempted=true;
        // SAFETY: both exact slots were sampled under the held original locks;
        // no retry or pathname fallback follows any nonzero result.
        if unsafe {libc::syscall(libc::SYS_renameat2,marker.as_raw_fd(),scratch.as_ptr(),parent.as_raw_fd(),slot.name.as_ptr(),libc::RENAME_EXCHANGE)}!=0 {
            return Err(io::Error::last_os_error());
        }
        self.completion.exchange_succeeded=true;
        self.after=Some(link_snapshot(self.after.expect("retained"),observe_fd(old.file.as_raw_fd())?,2)?);
        let new=self.new.expect("staged");
        self.new_snapshot=Some(link_snapshot(self.new_snapshot.expect("staged"),observe_fd(prefix.originals[new].file.as_raw_fd())?,1)?);
        self.cap_work(prefix)?;self.verify_content(prefix)?;self.read_new(prefix)?;
        self.completion.target_parent_sync_attempted=true;
        parent.sync_all()?;self.completion.target_parent_synced=true;
        self.cap_work(prefix)?;
        self.completion.exchange_marker_sync_attempted=true;
        marker.sync_all()?;self.completion.exchange_marker_synced=true;
        self.cap_work(prefix)?;self.verify_content(prefix)?;self.read_new(prefix)?;
        // Exact old backup and exact scratch both still point at this old FD
        // with links2. This is the sole source-authorized namespace release.
        self.completion.scratch_unlink_attempted=true;
        // SAFETY: held marker FD and the exact revalidated attempt-owned old
        // extra link. No directory, permanent backup or arbitrary path is used.
        if unsafe {libc::unlinkat(marker.as_raw_fd(),scratch.as_ptr(),0)}!=0 {return Err(io::Error::last_os_error());}
        self.completion.scratch_unlink_succeeded=true;
        self.after=Some(link_snapshot(self.after.expect("old"),observe_fd(old.file.as_raw_fd())?,1)?);
        self.cap_work(prefix)?;
        self.completion.release_marker_sync_attempted=true;
        marker.sync_all()?;self.completion.release_marker_synced=true;
        self.verify_content(prefix)?;self.read_new(prefix)?;self.cap_work(prefix)?;
        self.completion.final_verified=true;
        Ok(())
    }
}

fn require_absent(parent:&File,name:&CString)->io::Result<()> {
    match observe_slot(parent.as_raw_fd(),name) {
        Err(error) if error.kind()==io::ErrorKind::NotFound=>Ok(()),
        Err(error)=>Err(error),Ok(_)=>Err(refuse("REPLACE exact private scratch must be absent")),
    }
}
fn link_snapshot(before:FileObservation,after:FileObservation,links:u64)->io::Result<FileObservation> {
    let mut expected=before;expected.links=links;
    expected.changed_seconds=after.changed_seconds;expected.changed_nanoseconds=after.changed_nanoseconds;
    if expected!=after {return Err(refuse("REPLACE unexpected metadata across namespace syscall"));}
    Ok(after)
}

pub(super) fn require_link_transition(before: FileObservation, after: FileObservation) -> io::Result<()> {
    let mut expected = before;
    if before.links != 1 { return Err(refuse("retained Journal original links1 required")); }
    expected.links = 2;
    expected.changed_seconds = after.changed_seconds;
    expected.changed_nanoseconds = after.changed_nanoseconds;
    if expected != after { return Err(refuse("retained Journal unexpected link transition")); }
    Ok(())
}

/// Private terminal of the dedicated graph. No ordinary prefix is returned and
/// no synthetic pending error is inserted ahead of an actual close failure.
/// A successful witness means descriptors closed, never intent/history settled.
pub(super) fn close_original_prefix(mut prefix: AndroidNativeResourcePrefix)
    -> Result<ClosedUnixOriginalResources, AndroidNativeResourceCloseFailure> {
    let mut close = UnixOriginalCloseAttempt::new();
    if let Some(first) = prefix.first_error.take() { close.note_error(first); }
    let mut remaining = std::mem::take(&mut prefix.originals);
    while let Some(original) = remaining.pop() {
        close.close_file(original.file);
        if close.has_retained_originals() { break; }
    }
    close.finish().map_err(|failure| AndroidNativeResourceCloseFailure {
        failure, remaining, _same_thread: PhantomData,
    })
}
