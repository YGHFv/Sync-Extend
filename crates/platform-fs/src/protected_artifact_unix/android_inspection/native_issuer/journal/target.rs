//! One original creator and its bounded no-replace final target transition.
//! No path reader, serialized adoption or generation/history permission.
use super::{AndroidJournalOriginals, Kind, Slot, component, refuse};
use std::{cell::Cell, ffi::CString, fs::File, io,
    os::{fd::{AsRawFd, FromRawFd}, unix::fs::MetadataExt}};

/// Historical effects only, including after a later admission/terminal error.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AndroidTargetCreatorFacts {
    pub stage_call_attempted: bool,
    pub reservation_succeeded: bool,
    pub bytes_written: u64,
    pub file_synced: bool,
    pub content_verified: bool,
    pub link_call_attempted: bool,
    pub link_call_succeeded: bool,
    pub slot_verified: bool,
    pub parent_synced: bool,
}

/// Descriptive lineage sampled from the held empty anonymous creator. It is
/// never a descriptor, reopener, publication permit or deserializable issuer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidTargetLineage {
    pub parent_relative: String,
    pub component: String,
    pub root: (u64, u64),
    pub parent: (u64, u64),
    pub creator: (u64, u64),
    pub content_id: String,
    pub length: u32,
}

/// Describes the actually created/synced/read-back anonymous or linked inode. The live
/// original never leaves its graph; this data cannot publish or reopen it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidTargetCreator {
    component: String,
    content_id: String,
    length: u32,
    parent_device: u64,
    parent_inode: u64,
    device: u64,
    inode: u64,
}
impl AndroidTargetCreator {
    pub fn component(&self) -> &str { &self.component }
    pub fn content_id(&self) -> &str { &self.content_id }
    pub fn length(&self) -> u32 { self.length }
    pub fn parent_identity(&self) -> (u64, u64) { (self.parent_device, self.parent_inode) }
    pub fn identity(&self) -> (u64, u64) { (self.device, self.inode) }
}

pub(super) struct TargetOriginal {
    pub(super) parent: usize,
    pub(super) file: usize,
    pub(super) component: String,
    pub(super) name: CString,
    pub(super) facts: Cell<AndroidTargetCreatorFacts>,
}

impl AndroidJournalOriginals {
    pub(super) fn acquire_target_creator(&mut self, component_name: &str) -> io::Result<()> {
        self.prefix.revalidate()?;
        if self.target.is_some() || self.cas.is_none() ||
            matches!(component_name, ".git" | ".sync-extend" | ".sync-tmp") {
            return Err(refuse("one admitted normal target creator required"));
        }
        let name = component(std::ffi::OsStr::new(component_name))?;
        let parent = self.prefix.target_parent.ok_or_else(|| refuse("original target parent absent"))?;
        if !self.prefix.originals[parent].locked { return Err(refuse("original target parent exclusion absent")); }
        self.prefix.verify_one(parent)?;
        match super::super::observe_slot(self.prefix.originals[parent].file.as_raw_fd(), &name) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
            Ok(_) => return Err(refuse("target creator refuses occupied final slot")),
        }
        // SAFETY: live original private parent and fixed relative component.
        // O_TMPFILE without O_EXCL deliberately preserves future linkability;
        // neither this open nor the returned data authorizes any target link.
        let fd = unsafe { libc::openat(self.prefix.originals[parent].file.as_raw_fd(), c".".as_ptr(),
            libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC, 0o600 as libc::mode_t) };
        if fd < 0 { return Err(io::Error::last_os_error()); }
        // SAFETY: successful open returned one fresh owned FD. Register it
        // before any fallible metadata/label/mount observation.
        let file = unsafe { File::from_raw_fd(fd) };
        let index = self.prefix.add(file, Kind::TargetCreator, None)?;
        self.target = Some(TargetOriginal { parent, file: index, component: component_name.into(),
            name, facts: Cell::new(AndroidTargetCreatorFacts::default()) });
        self.verify_target_creator()?;
        self.prefix.verify_all()
    }

    pub(super) fn verify_target_creator(&self) -> io::Result<()> {
        let Some(target) = &self.target else { return Ok(()); };
        let cas = self.cas.as_ref().ok_or_else(|| refuse("target original CAS binding absent"))?;
        if self.prefix.target_parent != Some(target.parent) || !self.prefix.originals[target.parent].locked {
            return Err(refuse("target original parent changed"));
        }
        self.prefix.verify_one(target.parent)?;
        self.prefix.verify_one(target.file)?;
        if !target.facts.get().link_call_succeeded {
            match super::super::observe_slot(self.prefix.originals[target.parent].file.as_raw_fd(), &target.name) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
                Ok(_) => return Err(refuse("original target final slot no longer absent")),
            }
        } else if !target.facts.get().slot_verified {
            return Err(refuse("target link succeeded without complete original slot observation"));
        }
        let metadata = self.prefix.originals[target.file].file.metadata()?;
        let facts = target.facts.get();
        if metadata.len() > u64::from(cas.length) || metadata.blocks().saturating_mul(512) > 5 * 1024 * 1024 ||
            !facts.stage_call_attempted && (metadata.len() != 0 || metadata.blocks() != 0) ||
            facts.content_verified && metadata.len() != u64::from(cas.length) {
            return Err(refuse("original target creator logical/physical bound changed"));
        }
        Ok(())
    }

    pub(super) fn empty_target_lineage(&self) -> io::Result<AndroidTargetLineage> {
        self.verify_target_creator()?;
        let target = self.target.as_ref().ok_or_else(|| refuse("original target creator absent"))?;
        if target.facts.get() != AndroidTargetCreatorFacts::default() {
            return Err(refuse("durable generation must precede original creator write or link"));
        }
        let cas = self.cas.as_ref().ok_or_else(|| refuse("original CAS binding absent"))?;
        let root = self.prefix.worktree.ok_or_else(|| refuse("original worktree root absent"))?;
        let key = |index: usize| self.prefix.originals[index].observed.map(|o| (o.key.device, o.key.inode))
            .ok_or_else(|| refuse("original target lineage incomplete"));
        Ok(AndroidTargetLineage { parent_relative: self.prefix.target_relative.clone(),
            component: target.component.clone(), root: key(root)?, parent: key(target.parent)?,
            creator: key(target.file)?, content_id: cas.content.clone(), length: cas.length })
    }

    pub(super) fn publish_target_original(&mut self) -> io::Result<()> {
        self.verify_target_creator()?;
        let target = self.target.as_ref().ok_or_else(|| refuse("original target creator absent"))?;
        let facts = target.facts.get();
        if !facts.file_synced || !facts.content_verified || facts.link_call_attempted {
            return Err(refuse("one completed original creator required; no target link retry"));
        }
        let file = target.file;
        let parent = target.parent;
        let name = target.name.clone();
        let expected = self.prefix.originals[file].observed.ok_or_else(|| refuse("creator observation absent"))?;
        if expected.links != 0 { return Err(refuse("original target source is not anonymous")); }
        target.facts.set(AndroidTargetCreatorFacts { link_call_attempted: true, ..facts });
        // SAFETY: same retained creator and parent; AT_EMPTY_PATH links this FD
        // once and never replaces an occupied target. No pathname fallback.
        if unsafe { libc::linkat(self.prefix.originals[file].file.as_raw_fd(), c"".as_ptr(),
            self.prefix.originals[parent].file.as_raw_fd(), name.as_ptr(), libc::AT_EMPTY_PATH) } != 0 {
            return Err(io::Error::last_os_error());
        }
        target.facts.set(AndroidTargetCreatorFacts { link_call_succeeded: true, ..target.facts.get() });
        let observed = super::super::observe_fd(self.prefix.originals[file].file.as_raw_fd())?;
        let mut linked = expected;
        linked.links = 1;
        let named = super::super::observe_slot(self.prefix.originals[parent].file.as_raw_fd(), &name)?;
        if !linked.same_object(observed) || !observed.same_object(named) || observed.bytes != u64::from(self.cas.as_ref().expect("bound CAS").length) {
            return Err(refuse("target link actual identity/slot/length differs"));
        }
        let original = &mut self.prefix.originals[file];
        original.kind = Kind::TargetPublished;
        original.observed = Some(observed);
        original.slot = Some(Slot { parent, name });
        let target = self.target.as_ref().expect("same creator");
        target.facts.set(AndroidTargetCreatorFacts { slot_verified: true, ..target.facts.get() });
        self.prefix.verify_one(file)?;
        self.verify_target_creator()?;
        self.prefix.originals[parent].file.sync_all()?;
        let target = self.target.as_ref().expect("same creator");
        target.facts.set(AndroidTargetCreatorFacts { parent_synced: true, ..target.facts.get() });
        Ok(())
    }

    pub(super) fn target_creator_observed(&self) -> Option<AndroidTargetCreator> {
        let target = self.target.as_ref()?;
        let cas = self.cas.as_ref()?;
        let facts = target.facts.get();
        if !(facts.file_synced && facts.content_verified && facts.bytes_written == u64::from(cas.length)) {
            return None;
        }
        let parent = self.prefix.originals[target.parent].observed?;
        let original = self.prefix.originals[target.file].observed?;
        Some(AndroidTargetCreator { component: target.component.clone(), content_id: cas.content.clone(),
            length: cas.length, parent_device: parent.key.device, parent_inode: parent.key.inode,
            device: original.key.device, inode: original.key.inode })
    }
}
