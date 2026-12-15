//! Finite original-FD CAS work on this VFS owner's acquiring thread.
use super::{State, refuse};
use super::super::{AndroidJournalOriginals,
    cas::{CasOriginals, AndroidCasPublication, AndroidCasPublicationFacts}, same_snapshot};
use std::{io, marker::PhantomData, os::{fd::AsRawFd, unix::fs::FileExt}, rc::Rc,
    time::Instant};
mod target_creator;

/// Descriptive completed anonymous bytes, not a published CAS object or lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidCasStage { pub content_id: String, pub length: u32 }

/// Borrowed same-thread actor. No FD, File, raw Connection or owner can escape.
pub struct AndroidCasIo<'a> {
    pub(super) state: Rc<State>,
    pub(super) deadline: Instant,
    pub(super) content: String,
    pub(super) length: u32,
    pub(super) _loan: PhantomData<&'a mut ()>,
}
impl AndroidCasIo<'_> {
    /// Current empty creator lineage from this very graph, not caller input.
    pub fn empty_target_lineage(&mut self) -> io::Result<super::super::target::AndroidTargetLineage> {
        self.guarded(|_, graph, _| graph.empty_target_lineage())
    }

    /// Business caller must have durably reserved its plan first. This method
    /// publishes only the original already verified creator, without replacement.
    /// It grants no SQL commit/Ready/HTTP authority and never accepts a path.
    pub fn publish_target(&mut self) -> io::Result<super::super::target::AndroidTargetCreator> {
        self.state.work().map_err(|error| self.state.note(error))?;
        let result = (|| {
            let mut held = self.state.graph.borrow_mut();
            let graph = held.as_mut().ok_or_else(|| refuse("same original target graph absent"))?;
            self.cap(graph)?;
            let target = graph.target.as_ref().ok_or_else(|| refuse("original target absent"))?;
            let file = target.file;
            self.read_original(graph, file)?;
            graph.publish_target_original()?;
            self.read_original(graph, file)?;
            self.cap(graph)?;
            graph.target_creator_observed().ok_or_else(|| refuse("published target observation absent"))
        })();
        let result = result.map_err(|error| self.state.note(error));
        if let Err(error) = self.state.verify() {
            let error = self.state.note(error);
            if result.is_ok() { return Err(error); }
        }
        result
    }
    pub fn binding(&self) -> (&str, u32) { (&self.content, self.length) }
    /// Latched descriptive fact only, including after the owner is poisoned.
    /// Do not require work()/postverification: those errors cannot erase bytes
    /// which were already synced and read back on this same original.
    pub fn completed_stage(&self) -> Option<AndroidCasStage> {
        let graph = self.state.graph.borrow();
        let cas = graph.as_ref()?.cas.as_ref()?;
        (cas.content == self.content && cas.length == self.length && cas.stage_complete.get())
            .then(|| AndroidCasStage { content_id: self.content.clone(), length: self.length })
    }
    /// May describe partial link effects after error; never a cleanup permit.
    pub fn publication_facts(&self) -> AndroidCasPublicationFacts {
        let graph = self.state.graph.borrow();
        graph.as_ref().and_then(|graph| graph.cas.as_ref()).map(|cas| cas.publication.get()).unwrap_or_default()
    }
    pub fn observed_publication(&self) -> Option<AndroidCasPublication> {
        self.state.graph.borrow().as_ref()?.cas_publication_observed()
    }
    fn cap(&self, graph: &AndroidJournalOriginals) -> io::Result<()> {
        if Instant::now() >= self.deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "original CAS work deadline"));
        }
        graph.verify_vfs_prefix()?;
        graph.verify_cas()
    }
    fn guarded<T>(&mut self, action: impl FnOnce(&Self, &AndroidJournalOriginals, &CasOriginals) -> io::Result<T>) -> io::Result<T> {
        self.state.work().map_err(|error| self.state.note(error))?;
        let result = (|| {
            let graph = self.state.graph.borrow();
            let graph = graph.as_ref().ok_or_else(|| refuse("same original CAS graph absent"))?;
            let cas = graph.cas.as_ref().ok_or_else(|| refuse("original CAS acquisition was not selected"))?;
            if cas.content != self.content || cas.length != self.length { return Err(refuse("original CAS binding changed")); }
            self.cap(graph)?;
            action(self, graph, cas)
        })();
        // Preserve actual IO first, then secondary post-observation failure.
        let result = result.map_err(|error| self.state.note(error));
        if let Err(error) = self.state.verify() {
            let error = self.state.note(error);
            if result.is_ok() { return Err(error); }
        }
        result
    }
    fn read_original(&self, graph: &AndroidJournalOriginals, index: usize) -> io::Result<Vec<u8>> {
        self.read_original_with_fact(graph, index, || {})
    }
    fn read_original_with_fact(&self, graph: &AndroidJournalOriginals, index: usize,
        verified: impl FnOnce()) -> io::Result<Vec<u8>> {
        let file = &graph.prefix.originals[index].file;
        let before = file.metadata()?;
        if before.len() != u64::from(self.length) { return Err(refuse("original CAS content length differs")); }
        let mut bytes = vec![0; self.length as usize];
        let mut offset = 0;
        let mut interrupted = 0;
        while offset < bytes.len() {
            self.cap(graph)?;
            let end = (offset + 65536).min(bytes.len());
            match file.read_at(&mut bytes[offset..end], offset as u64) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "original CAS short content")),
                Ok(count) => offset += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted && interrupted < 16 => { interrupted += 1; }
                Err(error) => return Err(error),
            }
        }
        self.cap(graph)?;
        let mut extra = [0];
        if file.read_at(&mut extra, u64::from(self.length))? != 0 ||
            !same_snapshot(&before, &file.metadata()?) || blake3::hash(&bytes).to_hex().as_str() != self.content {
            return Err(refuse("original CAS EOF/identity/content hash changed"));
        }
        // Byte/snapshot/hash verification really completed; later admission or
        // deadline failure cannot erase that descriptive historical fact.
        verified();
        self.cap(graph)?;
        Ok(bytes)
    }
    /// Missing is descriptive and creates no path/file. Existing bytes are
    /// returned only after actual original pread/EOF/BLAKE3 validation.
    pub fn read(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.guarded(|actor, graph, cas| cas.object.map(|index| actor.read_original(graph, index)).transpose())
    }
    /// Exactly one real anonymous stage. This method performs no namespace
    /// operation; publication requires the distinct explicit opt-in and call.
    pub fn stage(&mut self, bytes: &[u8]) -> io::Result<AndroidCasStage> {
        self.guarded(|actor, graph, cas| {
            if bytes.len() != actor.length as usize || blake3::hash(bytes).to_hex().as_str() != actor.content {
                return Err(refuse("CAS stage input does not match original content binding"));
            }
            if cas.stage_attempted.replace(true) { return Err(refuse("original CAS stage already attempted; no retry")); }
            let file = &graph.prefix.originals[cas.stage].file;
            let mut fs = std::mem::MaybeUninit::<libc::statvfs>::uninit();
            // SAFETY: actual original descriptor, writable output structure.
            if unsafe { libc::fstatvfs(file.as_raw_fd(), fs.as_mut_ptr()) } != 0 { return Err(io::Error::last_os_error()); }
            // SAFETY: successful fstatvfs initialized the structure.
            let fs = unsafe { fs.assume_init() };
            let free = (fs.f_bavail as u64).checked_mul(fs.f_frsize as u64).ok_or_else(|| refuse("CAS free bytes overflow"))?;
            if free < u64::from(actor.length) + 64 * 1024 * 1024 { return Err(refuse("original CAS finite free-space floor")); }
            // SAFETY: KEEP_SIZE reserves only this bounded anonymous original;
            // a failure may have physical effects and is never retried.
            if unsafe { libc::fallocate(file.as_raw_fd(), libc::FALLOC_FL_KEEP_SIZE, 0,
                libc::off_t::from(actor.length)) } != 0 { return Err(io::Error::last_os_error()); }
            actor.cap(graph)?;
            let mut offset = 0;
            let mut interrupted = 0;
            while offset < bytes.len() {
                actor.cap(graph)?;
                let end = (offset + 65536).min(bytes.len());
                match file.write_at(&bytes[offset..end], offset as u64) {
                    Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "original CAS short stage write")),
                    Ok(count) => offset += count,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted && interrupted < 16 => { interrupted += 1; }
                    Err(error) => return Err(error),
                }
            }
            actor.cap(graph)?;
            file.sync_all()?;
            actor.read_original_with_fact(graph, cas.stage, || cas.stage_complete.set(true))?;
            actor.cap(graph)?;
            Ok(AndroidCasStage { content_id: actor.content.clone(), length: actor.length })
        })
    }

    /// Link exactly the synced original stage into its admitted absent CAS
    /// slot, without replacement. Actual link support is learned here only.
    /// No generation/history transaction or worktree permission is issued.
    pub fn publish(&mut self) -> io::Result<AndroidCasPublication> {
        self.state.work().map_err(|error| self.state.note(error))?;
        let result = (|| {
            // This short exclusive graph loan crosses no SQLite call. The SQL
            // lease belongs to the enclosing business scope on this same TID.
            let mut held = self.state.graph.borrow_mut();
            let graph = held.as_mut().ok_or_else(|| refuse("same original CAS graph absent"))?;
            self.cap(graph)?;
            let cas = graph.cas.as_ref().ok_or_else(|| refuse("original CAS acquisition absent"))?;
            if cas.content != self.content || cas.length != self.length ||
                !cas.publishable || !cas.stage_complete.get() || cas.publication.get().link_call_attempted || cas.object.is_some() {
                return Err(refuse("original CAS publication binding/state differs"));
            }
            let stage = cas.stage;
            self.read_original(graph, stage)?;
            graph.publish_cas_original()?;
            self.read_original_with_fact(graph, stage, || {
                let cas = graph.cas.as_ref().expect("same original CAS");
                cas.publication.set(AndroidCasPublicationFacts { content_verified: true, ..cas.publication.get() });
            })?;
            // Facts are latched before final checks, preserving actual effects
            // on deadline/observation failure. They authorize no new operation.
            self.cap(graph)?;
            graph.cas_publication_observed().ok_or_else(|| refuse("actual CAS publication observation absent"))
        })();
        let result = result.map_err(|error| self.state.note(error));
        if let Err(error) = self.state.verify() {
            let error = self.state.note(error);
            if result.is_ok() { return Err(error); }
        }
        result
    }
}
