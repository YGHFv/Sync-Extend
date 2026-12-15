//! Actual original creator IO, nested in the same scoped CAS actor/SQL lease.
use super::AndroidCasIo;
use super::super::super::{refuse, target::{AndroidTargetCreator, AndroidTargetCreatorFacts}};
use std::{io, os::{fd::AsRawFd, unix::fs::FileExt}};

impl AndroidCasIo<'_> {
    /// Historical facts only. No work()/IO admission, so a trailing error cannot
    /// erase an already-synced/read-back original. No live descriptor escapes.
    pub fn target_creator_facts(&self) -> AndroidTargetCreatorFacts {
        let graph = self.state.graph.borrow();
        graph.as_ref().and_then(|graph| graph.target.as_ref())
            .map(|target| target.facts.get()).unwrap_or_default()
    }
    pub fn observed_target_creator(&self) -> Option<AndroidTargetCreator> {
        self.state.graph.borrow().as_ref()?.target_creator_observed()
    }

    /// Copy the actually published CAS original to this owner's one original
    /// anonymous worktree creator, then sync and verify its exact bytes. No
    /// final target name is created and no generation/history row is issued.
    pub fn stage_target_from_cas(&mut self) -> io::Result<AndroidTargetCreator> {
        self.guarded(|actor, graph, cas| {
            // Existing CAS objects are already original held CasObject FDs;
            // newly linked objects acquire that kind only after actual slot
            // verification. Both paths below pread/EOF/hash the actual source.
            // Do not invent this graph's publication facts for a dedup object.
            let source = cas.object.ok_or_else(|| refuse("actual published CAS original absent"))?;
            let target = graph.target.as_ref().ok_or_else(|| refuse("original target creator acquisition absent"))?;
            if target.facts.get().stage_call_attempted {
                return Err(refuse("original target creator already attempted; no retry"));
            }
            // Actual current original content, not caller-provided serialized
            // publication data or a reopened path. Source IO failure has not yet
            // touched the target reservation or bytes.
            let bytes = actor.read_original(graph, source)?;
            target.facts.set(AndroidTargetCreatorFacts { stage_call_attempted: true, ..target.facts.get() });
            let file = &graph.prefix.originals[target.file].file;
            let mut fs = std::mem::MaybeUninit::<libc::statvfs>::uninit();
            // SAFETY: actual retained original descriptor and writable output.
            if unsafe { libc::fstatvfs(file.as_raw_fd(), fs.as_mut_ptr()) } != 0 { return Err(io::Error::last_os_error()); }
            // SAFETY: successful fstatvfs initialized the output.
            let fs = unsafe { fs.assume_init() };
            let free = (fs.f_bavail as u64).checked_mul(fs.f_frsize as u64)
                .ok_or_else(|| refuse("target creator free bytes overflow"))?;
            if free < u64::from(actor.length) + 64 * 1024 * 1024 {
                return Err(refuse("original target creator finite free-space floor"));
            }
            actor.cap(graph)?;
            // SAFETY: same live anonymous creator and admitted <=4MiB extent.
            // A failure may have allocated blocks and is never retried.
            if unsafe { libc::fallocate(file.as_raw_fd(), libc::FALLOC_FL_KEEP_SIZE,
                0, libc::off_t::from(actor.length)) } != 0 { return Err(io::Error::last_os_error()); }
            target.facts.set(AndroidTargetCreatorFacts { reservation_succeeded: true, ..target.facts.get() });
            let mut offset = 0;
            let mut interrupted = 0;
            while offset < bytes.len() {
                actor.cap(graph)?;
                let end = (offset + 65536).min(bytes.len());
                match file.write_at(&bytes[offset..end], offset as u64) {
                    Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "original target creator short write")),
                    Ok(count) => {
                        offset += count;
                        target.facts.set(AndroidTargetCreatorFacts { bytes_written: offset as u64, ..target.facts.get() });
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted && interrupted < 16 => { interrupted += 1; }
                    Err(error) => return Err(error),
                }
            }
            actor.cap(graph)?;
            file.sync_all()?;
            target.facts.set(AndroidTargetCreatorFacts { file_synced: true, ..target.facts.get() });
            actor.read_original_with_fact(graph, target.file, || {
                target.facts.set(AndroidTargetCreatorFacts { content_verified: true, ..target.facts.get() });
            })?;
            // This check still rejects the operation after an expired deadline
            // or changed original, while the actual completion fact survives.
            actor.cap(graph)?;
            graph.target_creator_observed().ok_or_else(|| refuse("actual target creator observation absent"))
        })
    }
}
