//! One same-prefix CAS key. This module never opens a reconstructed path.
use super::{AndroidJournalOriginals, Kind, Slot, component, open_child, refuse};
use std::{cell::Cell, ffi::CString, fs::File, io,
    os::{fd::{AsRawFd, FromRawFd}, unix::fs::MetadataExt}};

/// Latched syscall/observation facts only. Copying this grants no authority.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AndroidCasPublicationFacts {
    pub link_call_attempted: bool,
    pub link_call_succeeded: bool,
    pub slot_verified: bool,
    pub parent_synced: bool,
    pub content_verified: bool,
}

/// Actual original inode observed at its CAS name and directory-synced. This
/// describes a CAS object only, not generation/history or worktree permission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidCasPublication {
    content_id: String,
    length: u32,
    device: u64,
    inode: u64,
}
impl AndroidCasPublication {
    pub fn content_id(&self) -> &str { &self.content_id }
    pub fn length(&self) -> u32 { self.length }
    pub fn device(&self) -> u64 { self.device }
    pub fn inode(&self) -> u64 { self.inode }
}

pub(super) const MAX: u64 = 4 * 1024 * 1024;
pub(super) struct CasOriginals {
    pub(super) content: String,
    pub(super) length: u32,
    pub(super) root: usize,
    pub(super) objects: usize,
    pub(super) shard: usize,
    pub(super) temporary: usize,
    pub(super) stage: usize,
    pub(super) object: Option<usize>,
    pub(super) name: CString,
    pub(super) stage_attempted: Cell<bool>,
    pub(super) stage_complete: Cell<bool>,
    pub(super) publishable: bool,
    pub(super) publication: Cell<AndroidCasPublicationFacts>,
}

impl AndroidJournalOriginals {
    pub(super) fn acquire_cas(&mut self, content: &str, length: u32) -> io::Result<()> {
        self.acquire_cas_mode(content, length, false)
    }

    pub(super) fn acquire_cas_mode(&mut self, content: &str, length: u32, publishable: bool) -> io::Result<()> {
        self.prefix.revalidate()?;
        if content.len() != 64 || !content.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) ||
            length == 0 || u64::from(length) > MAX {
            return Err(refuse("one bounded BLAKE3 CAS content key required"));
        }
        let state = self.prefix.state.ok_or_else(|| refuse("same original state absent"))?;
        let base = self.prefix.originals[state].slot.as_ref().ok_or_else(|| refuse("same original private base absent"))?.parent;
        // Existing state cas.lock/cas-access.lock plus base exclusion remain
        // held for this entire owner; no additional independently reopened lock.
        let root = self.prefix.child(base, "cas", Kind::PrivateDirectory, true)?;
        let objects = self.prefix.child(root, "objects", Kind::PrivateDirectory, true)?;
        let shard = self.prefix.child(objects, &content[..2], Kind::PrivateDirectory, true)?;
        let temporary = self.prefix.child(root, "tmp", Kind::PrivateDirectory, true)?;
        let name = component(std::ffi::OsStr::new(content))?;
        let object = match open_child(self.prefix.originals[shard].file.as_raw_fd(), &name,
            libc::O_RDONLY | libc::O_NONBLOCK) {
            Ok(file) => {
                let index = self.prefix.add(file, Kind::CasObject, Some(Slot { parent: shard, name: name.clone() }))?;
                self.prefix.verify_one(index)?;
                Some(index)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let file = if publishable {
            // Explicit opt-in only: unlike ordinary anonymous uploads, omit
            // O_EXCL so this one original can later be linked by AT_EMPTY_PATH.
            // Actual linkat success, not root UID or this open, proves support.
            let parent = self.prefix.originals[temporary].file.as_raw_fd();
            // SAFETY: retained private parent, fixed component and mode. A
            // successful open returns one fresh FD registered before inspection.
            let fd = unsafe { libc::openat(parent, c".".as_ptr(),
                libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC, 0o600 as libc::mode_t) };
            if fd < 0 { return Err(io::Error::last_os_error()); }
            // SAFETY: this successful open returned one newly owned FD.
            unsafe { File::from_raw_fd(fd) }
        } else {
            crate::unix_noreplace::create_anonymous_upload_in_original(&self.prefix.originals[temporary].file)?
        };
        let stage = self.prefix.add(file, Kind::CasStage, None)?;
        self.prefix.verify_one(stage)?;
        self.cas = Some(CasOriginals { content: content.to_owned(), length, root, objects, shard,
            temporary, stage, object, name, stage_attempted: Cell::new(false), stage_complete: Cell::new(false),
            publishable, publication: Cell::new(AndroidCasPublicationFacts::default()) });
        self.verify_cas()?;
        self.prefix.verify_all()
    }

    /// Called only after the actor reverified synced stage content under the
    /// original SQL lease. Never overwrite or adopt an occupied CAS name.
    pub(super) fn publish_cas_original(&mut self) -> io::Result<()> {
        let cas = self.cas.as_ref().ok_or_else(|| refuse("original CAS graph absent"))?;
        let facts = cas.publication.get();
        if !cas.publishable || !cas.stage_complete.get() || facts.link_call_attempted || cas.object.is_some() {
            return Err(refuse("CAS publication requires one opt-in completed stage and absent original slot"));
        }
        let stage = cas.stage;
        let shard = cas.shard;
        let name = cas.name.clone();
        let expected = self.prefix.originals[stage].observed.ok_or_else(|| refuse("original CAS stage observation absent"))?;
        if expected.links != 0 { return Err(refuse("CAS publication source must remain anonymous")); }
        cas.publication.set(AndroidCasPublicationFacts { link_call_attempted: true, ..facts });
        // SAFETY: both descriptors remain owned by this same graph; empty source
        // means the original FD itself. linkat cannot replace an occupied name.
        if unsafe { libc::linkat(self.prefix.originals[stage].file.as_raw_fd(), c"".as_ptr(),
            self.prefix.originals[shard].file.as_raw_fd(), name.as_ptr(), libc::AT_EMPTY_PATH) } != 0 {
            return Err(io::Error::last_os_error());
        }
        cas.publication.set(AndroidCasPublicationFacts { link_call_succeeded: true, ..cas.publication.get() });
        // Record kernel success before fallible observations. On any failure the
        // linked original remains in this ledger; no cleanup/retry/adoption.
        let observed = super::super::observe_fd(self.prefix.originals[stage].file.as_raw_fd())?;
        let mut linked_expected = expected;
        linked_expected.links = 1;
        if !linked_expected.same_object(observed) || observed.bytes != u64::from(cas.length) {
            return Err(refuse("CAS linked original identity/length differs"));
        }
        let named = super::super::observe_slot(self.prefix.originals[shard].file.as_raw_fd(), &name)?;
        if !observed.same_object(named) { return Err(refuse("CAS link succeeded but original slot differs")); }
        // This exact successful syscall is the only allowed zero->one link
        // transition. Restore strict original/slot verification immediately.
        let original = &mut self.prefix.originals[stage];
        original.kind = Kind::CasObject;
        original.observed = Some(observed);
        original.slot = Some(Slot { parent: shard, name });
        let cas = self.cas.as_mut().expect("same acquired CAS");
        cas.object = Some(stage);
        cas.publication.set(AndroidCasPublicationFacts { slot_verified: true, ..cas.publication.get() });
        self.prefix.verify_one(stage)?;
        self.verify_cas()?;
        self.prefix.originals[shard].file.sync_all()?;
        let cas = self.cas.as_ref().expect("same acquired CAS");
        cas.publication.set(AndroidCasPublicationFacts { parent_synced: true, ..cas.publication.get() });
        Ok(())
    }

    pub(super) fn cas_publication_observed(&self) -> Option<AndroidCasPublication> {
        let cas = self.cas.as_ref()?;
        let facts = cas.publication.get();
        if !(facts.link_call_succeeded && facts.slot_verified && facts.parent_synced && facts.content_verified) {
            return None;
        }
        let original = self.prefix.originals[cas.stage].observed?;
        Some(AndroidCasPublication { content_id: cas.content.clone(), length: cas.length,
            device: original.key.device, inode: original.key.inode })
    }

    pub(super) fn verify_cas(&self) -> io::Result<()> {
        self.verify_target_creator()?;
        let Some(cas) = &self.cas else { return Ok(()); };
        for index in [cas.root, cas.objects, cas.shard, cas.temporary, cas.stage] {
            self.prefix.verify_one(index)?;
        }
        if let Some(index) = cas.object {
            self.prefix.verify_one(index)?;
            let meta = self.prefix.originals[index].file.metadata()?;
            if meta.len() != u64::from(cas.length) || meta.blocks().saturating_mul(512) > MAX + 1024 * 1024 {
                return Err(refuse("original CAS object length/physical bound changed"));
            }
        } else {
            let parent = self.prefix.originals[cas.shard].file.as_raw_fd();
            match super::super::observe_slot(parent, &cas.name) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
                Ok(_) => return Err(refuse("original absent CAS object slot changed")),
            }
        }
        let stage = self.prefix.originals[cas.stage].file.metadata()?;
        if stage.len() > u64::from(cas.length) || stage.blocks().saturating_mul(512) > MAX + 1024 * 1024 ||
            !cas.stage_attempted.get() && (stage.len() != 0 || stage.blocks() != 0) ||
            cas.stage_complete.get() && stage.len() != u64::from(cas.length) {
            return Err(refuse("original anonymous CAS stage changed"));
        }
        Ok(())
    }
}
