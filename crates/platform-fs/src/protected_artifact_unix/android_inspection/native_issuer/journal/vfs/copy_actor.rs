//! Same-Rc file_copy actor and terminal. Neither is a durable SQL intent.
use super::{AndroidJournalSqlite, AndroidJournalSqliteWork, AndroidJournalSqliteClosed,
    AndroidJournalSqliteFailure, State, Connection, Instant, Rc, io, refuse};
use super::super::{AndroidFileCopyBinding, AndroidFileCopyObservation, AndroidFileCopyFacts};

pub struct AndroidFileCopyIo<'a> {
    state: Rc<State>,
    deadline: Instant,
    _loan: std::marker::PhantomData<&'a mut AndroidJournalSqlite>,
}

impl AndroidFileCopyIo<'_> {
    pub fn binding(&self) -> AndroidFileCopyBinding { self.facts().binding }
    pub fn facts(&self) -> AndroidFileCopyFacts {
        self.state.graph.borrow().as_ref().expect("same original file_copy graph")
            .file_copy.as_ref().expect("selected file_copy purpose").facts.clone()
    }
    pub fn lineage(&self)->super::super::AndroidFileCopyLineage{
        self.state.graph.borrow().as_ref().expect("same COPY graph").file_copy.as_ref().expect("COPY purpose").lineage()
    }
    pub fn stage_from_source(&mut self,attempt:&str)->io::Result<AndroidFileCopyObservation>{self.action(|copy,prefix,deadline|copy.stage_from_source(prefix,attempt,deadline))}
    pub fn publish(&mut self)->io::Result<AndroidFileCopyObservation>{self.action(|copy,prefix,deadline|copy.publish(prefix,deadline))}
    /// Read-only physical existing-CAS verification, not a SQL lease or CAS publication.
    /// One optional business call plus bind/stage/publish gives at most four passes.
    pub fn verify_existing_cas(&mut self)->io::Result<()>{
        self.state.work().map_err(|error|self.state.note(error))?;
        let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
            let mut held=self.state.graph.borrow_mut();let graph=held.as_mut().ok_or_else(||refuse("COPY graph consumed"))?;
            let copy=graph.file_copy.as_mut().ok_or_else(||refuse("COPY purpose absent"))?;
            copy.cap(self.deadline)?;copy.verify_existing_cas(&graph.prefix)
        }));
        match result{
            Ok(Ok(()))=>self.state.verify().map_err(|error|self.state.note(error)),
            Ok(Err(error))=>{
                if let Some(copy)=self.state.graph.borrow_mut().as_mut().and_then(|g|g.file_copy.as_mut()){copy.facts.transition=super::super::AndroidFileCopyTransition::Failed;}
                Err(self.state.note(error))
            }
            Err(panic)=>{
                if let Some(copy)=self.state.graph.borrow_mut().as_mut().and_then(|g|g.file_copy.as_mut()){copy.facts.transition=super::super::AndroidFileCopyTransition::Failed;}
                let _=self.state.note(refuse("original COPY CAS read panicked"));std::panic::resume_unwind(panic)
            }
        }
    }
    fn action(&mut self, action: impl FnOnce(&mut super::super::copy::CopyOriginal,
        &mut super::super::AndroidNativeResourcePrefix, Instant) -> io::Result<AndroidFileCopyObservation>)
        -> io::Result<AndroidFileCopyObservation> {
        self.state.work().map_err(|error| self.state.note(error))?;
        let action_result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
            let mut held=self.state.graph.borrow_mut();let graph=held.as_mut().ok_or_else(||refuse("COPY graph consumed"))?;
            let copy=graph.file_copy.as_mut().ok_or_else(||refuse("COPY purpose absent"))?;
            copy.cap(self.deadline)?;action(copy,&mut graph.prefix,self.deadline)
        }));
        let result=match action_result{
            Ok(result)=>result,
            Err(panic)=>{
                if let Some(copy)=self.state.graph.borrow_mut().as_mut().and_then(|g|g.file_copy.as_mut()){copy.facts.transition=super::super::AndroidFileCopyTransition::Failed;}
                let _=self.state.note(refuse("original COPY native action panicked"));std::panic::resume_unwind(panic)
            }
        };
        if result.is_err(){if let Some(copy)=self.state.graph.borrow_mut().as_mut().and_then(|g|g.file_copy.as_mut()){copy.facts.transition=super::super::AndroidFileCopyTransition::Failed;}}
        let result=result.map_err(|error|self.state.note(error));
        if result.is_ok(){if let Err(error)=self.state.verify(){
            if let Some(copy)=self.state.graph.borrow_mut().as_mut().and_then(|g|g.file_copy.as_mut()){copy.facts.transition=super::super::AndroidFileCopyTransition::Failed;}
            return Err(self.state.note(error));}}result
    }
}

/// Owns the exact facts and actual close witness or uncertain original owner.
/// Dropping a failure retains the underlying original graph, never closes it.
pub struct AndroidFileCopyTerminal {
    facts: Option<AndroidFileCopyFacts>,
    closed: Option<AndroidJournalSqliteClosed>,
    failure: Option<AndroidJournalSqliteFailure>,
    retained_owner: Option<AndroidJournalSqlite>,
    retained_acquisition: Option<super::super::AndroidJournalOriginals>,
    acquisition_error: Option<io::Error>,
    acquisition_native_failure: Option<super::AndroidNativeResourceCloseFailure>,
}

impl Drop for AndroidFileCopyTerminal {
    fn drop(&mut self) {
        // A generic caller may abandon a success/error or unwind. Retain the
        // WHOLE terminal: facts, typed closed witness and actual error owners.
        // This intentionally does not perform any new close or native work.
        let _ = Box::leak(Box::new((self.facts.take(), self.closed.take(),
            self.failure.take(), self.retained_owner.take(), self.retained_acquisition.take(),
            self.acquisition_error.take(), self.acquisition_native_failure.take())));
    }
}

impl AndroidFileCopyTerminal {
    pub fn facts(&self) -> Option<&AndroidFileCopyFacts> { self.facts.as_ref() }
    pub fn closed(&self) -> Option<&AndroidJournalSqliteClosed> { self.closed.as_ref() }
    pub fn failure(&self) -> Option<&AndroidJournalSqliteFailure> { self.failure.as_ref() }
    pub fn first_error(&self) -> Option<&io::Error> {
        self.acquisition_error.as_ref().or_else(|| self.failure.as_ref().map(|failure| &failure.first_error))
            .or_else(|| self.acquisition_native_failure.as_ref().map(|failure| &failure.failure.error))
    }
    pub fn acquisition_close_failure(&self) -> Option<&super::AndroidNativeResourceCloseFailure> { self.acquisition_native_failure.as_ref() }
    pub fn later_errors(&self) -> &[io::Error] { self.failure.as_ref().map_or(&[], |failure| failure.later_errors.as_slice()) }
    pub fn omitted_errors(&self) -> usize { self.failure.as_ref().map_or(0, |failure| failure.omitted_errors) }
    pub fn completed(&self) -> bool { self.closed.is_some() && self.first_error().is_none() && self.acquisition_native_failure.is_none() }
}

impl super::super::AndroidJournalOriginals {
    /// Close an acquired file_copy graph before SQLite open, under the original
    /// full deadline. No synthetic refusal is needed to obtain this terminal.
    pub fn close_file_copy_retaining(self) -> AndroidFileCopyTerminal {
        let facts = self.file_copy.as_ref().map(|file_copy| file_copy.facts.clone());
        let mut terminal = AndroidFileCopyTerminal { facts, closed: None, failure: None,
            retained_owner: None, retained_acquisition: Some(self), acquisition_error: None,
            acquisition_native_failure: None };
        let original = terminal.retained_acquisition.as_ref().expect("owned acquired graph");
        let Some(deadline) = original.file_copy_deadline else { return terminal; };
        let mut original = terminal.retained_acquisition.take().expect("owned acquired graph");
        terminal.acquisition_error = original.prefix.first_error.take();
        match super::super::copy::close_prefix(original.prefix, deadline) {
            Ok(originals) => terminal.closed = Some(AndroidJournalSqliteClosed { originals, connections: 0, regions: 0 }),
            Err(failure) => terminal.acquisition_native_failure = Some(failure),
        }
        terminal
    }
}

impl super::super::AndroidJournalAcquireFailure {
    /// Failed pre-VFS acquisition owns its original binding/partial facts,
    /// original refusal and independent actual close witness/uncertain ledger.
    pub fn close_file_copy_retaining(self) -> AndroidFileCopyTerminal {
        let facts = self.original.file_copy.as_ref().map(|file_copy| file_copy.facts.clone());
        let mut terminal = AndroidFileCopyTerminal { facts, closed: None, failure: None,
            retained_owner: None, retained_acquisition: Some(self.original), acquisition_error: Some(self.error),
            acquisition_native_failure: None };
        let original = terminal.retained_acquisition.as_ref().expect("owned acquisition");
        let Some(deadline) = original.file_copy_deadline else { return terminal; };
        let mut original = terminal.retained_acquisition.take().expect("owned acquisition");
        // The original reported error is owned above; its shared prefix view
        // must not turn an independent all-FDs-closed result into a fake Err.
        original.prefix.first_error.take();
        match super::super::copy::close_prefix(original.prefix, deadline) {
            Ok(originals) => terminal.closed = Some(AndroidJournalSqliteClosed { originals, connections: 0, regions: 0 }),
            Err(failure) => terminal.acquisition_native_failure = Some(failure),
        }
        terminal
    }
}

impl AndroidJournalSqliteFailure {
    pub fn file_copy_facts(&self) -> Option<AndroidFileCopyFacts> {
        self.retained.as_ref().and_then(|owner| owner.file_copy_facts())
    }
    /// An open failure may close its acquired children once. A prior terminal
    /// failure remains owned and is NEVER retried.
    pub fn close_file_copy_retaining(mut self) -> AndroidFileCopyTerminal {
        let facts = self.file_copy_facts();
        if self.retained.as_ref().is_some_and(|owner| !owner.terminal_attempted) && facts.is_some() {
            let owner = self.retained.take().expect("same retained owner");
            let state = owner.state.as_ref().expect("same retained state");
            let mut errors = state.errors.borrow_mut();
            errors.insert(0, self.first_error);
            errors.append(&mut self.later_errors);
            drop(errors);
            return owner.close_file_copy_retaining();
        }
        AndroidFileCopyTerminal { facts, closed: None, failure: Some(self), retained_owner: None,
            retained_acquisition: None, acquisition_error: None, acquisition_native_failure: None }
    }
}

impl AndroidJournalSqlite {
    /// Pure observation only, including after state failure. No new IO/clock.
    pub fn file_copy_facts(&self) -> Option<AndroidFileCopyFacts> {
        self.state.as_ref()?.graph.borrow().as_ref()?.file_copy.as_ref().map(|file_copy| file_copy.facts.clone())
    }
    pub fn file_copy_binding(&self) -> Option<AndroidFileCopyBinding> { self.file_copy_facts().map(|facts| facts.binding) }

    pub fn with_file_copy_work_io<T>(&mut self, deadline: Instant,
        action: impl FnOnce(&mut AndroidJournalSqliteWork<'_>, &Connection, &mut AndroidFileCopyIo<'_>) -> io::Result<T>)
        -> io::Result<T> {
        let state = self.state.as_ref().expect("same original state").clone();
        if self.terminal_attempted { return Err(state.note(refuse("file_copy original terminal already attempted"))); }
        {
            let graph = state.graph.borrow();
            let graph = graph.as_ref().ok_or_else(|| refuse("file_copy graph absent"))?;
            if graph.cas.is_some() || graph.target.is_some() || graph.retention.is_some() || graph.directory.is_some() || graph.file_delete_deadline.is_some() || graph.replacement_observation.is_some() {
                return Err(state.note(refuse("file_copy purpose cannot share another native mode")));
            }
            graph.file_copy.as_ref().ok_or_else(|| refuse("file_copy purpose absent"))?.cap(deadline)?;
        }
        let mut actor = AndroidFileCopyIo { state, deadline, _loan: std::marker::PhantomData };
        self.with_work_io(deadline, false, |primary, secondary| action(primary, secondary, &mut actor))
    }

    /// One terminal, including a poisoned graph. Prior errors are never turned
    /// into success; a successful FD witness stays owned alongside those errors.
    pub fn close_file_copy_retaining(self) -> AndroidFileCopyTerminal {
        let facts = self.file_copy_facts();
        // Install the owning root BEFORE any consuming/terminal action. It
        // keeps the graph and facts together if an operation unwinds.
        let mut terminal = AndroidFileCopyTerminal { facts, closed: None, failure: None, retained_owner: Some(self),
            retained_acquisition: None, acquisition_error: None, acquisition_native_failure: None };
        let owner = terminal.retained_owner.as_mut().expect("owned terminal root");
        if terminal.facts.is_none() || owner.terminal_attempted {
            let owner = terminal.retained_owner.take().expect("owned terminal root");
            terminal.failure = Some(owner.failure(refuse("file_copy purpose/once terminal required"), None));
            return terminal;
        }
        let state = owner.state.as_ref().expect("same original file_copy state").clone();
        // This is the only file_copy terminal entry. Do not clear state.errors
        // to sneak through the generic successful cleanup branch.
        owner.terminal_attempted = true;
        let deadline = state.graph.borrow().as_ref().expect("same file_copy graph").file_copy.as_ref().expect("file_copy purpose").deadline;
        let result = owner.close_file_copy_originals(&state, deadline);
        let mut errors = std::mem::take(&mut *state.errors.borrow_mut());
        let omitted = state.omitted_errors.get();
        match result {
            Ok(closed) if errors.is_empty() => { terminal.closed = Some(closed); terminal.retained_owner.take(); }
            Ok(closed) => {
                let first_error = errors.remove(0);
                terminal.closed = Some(closed);
                terminal.failure = Some(AndroidJournalSqliteFailure {
                    first_error, later_errors: errors, omitted_errors: omitted, retained: None, native_close: None,
                    directory_facts: None, directory_custody: None });
                terminal.retained_owner.take();
            }
            Err((error, native)) => {
                // Put prior actual errors back before the close failure. The
                // generic constructor preserves their original encounter order.
                *state.errors.borrow_mut() = errors;
                let owner = terminal.retained_owner.take().expect("same original terminal root");
                terminal.failure = Some(owner.failure(error, native));
            }
        }
        terminal
    }

    fn close_file_copy_originals(&mut self, state: &Rc<State>, deadline: Instant)
        -> Result<AndroidJournalSqliteClosed, (io::Error, Option<super::AndroidNativeResourceCloseFailure>)> {
        // A failed work graph is expected here. Actual callback liveness,
        // connection.close and map/unregister results remain independent gates.
        if let Some(copy)=state.graph.borrow_mut().as_mut().and_then(|g|g.file_copy.as_mut()){copy.closing=true;}
        if !state.failed() { if let Err(error) = state.verify() { let _ = state.note(error); } }
        let mut poisoned = state.failed();
        if poisoned { state.directory_closing.set(true); }
        let cap = || super::super::copy::terminal_cap(deadline).map_err(|error| (error, None));
        cap()?;
        if let Some(raw) = self.pending {
            // SAFETY: exact retained failed-open sqlite3 owner, attempted once.
            let code = unsafe { rusqlite::ffi::sqlite3_close(raw.as_ptr()) };
            if code != rusqlite::ffi::SQLITE_OK { return Err((super::sqlite_error(code), None)); }
            self.pending = None; self.closed_connections += 1;
            cap()?;
        }
        for secondary in [true, false] {
            if state.failed() { poisoned = true; state.directory_closing.set(true); }
            cap()?;
            let slot = if secondary { &mut self.cas } else { &mut self.primary };
            if let Some(connection) = slot.take() {
                match connection.close() {
                    Ok(()) => self.closed_connections += 1,
                    Err((connection, error)) => { *slot = Some(connection); return Err((io::Error::other(error), None)); }
                }
                cap()?;
            }
        }
        // xClose may have consumed a context but left a failed files record.
        // Such a record/Rc is retained, never guessed closed from SQL Ok alone.
        if !state.files.borrow().is_empty() || Rc::strong_count(state) != 3 {
            return Err((refuse("file_copy original callback children remain"), None));
        }
        if state.failed() { poisoned = true; state.directory_closing.set(true); }
        // Healthy close retains the old bounded successful sidecar cleanup.
        // Poison close has a separate, strictly non-mutating namespace path.
        for map in state.mappings.borrow_mut().iter_mut().rev() {
            if let Some(mapping) = map.as_ref() {
                cap()?;
                if !poisoned {
                    // SAFETY: same actual mapping, both connections ended.
                    if unsafe { libc::msync(mapping.address, mapping.bytes, libc::MS_SYNC) } != 0 {
                        return Err((io::Error::last_os_error(), None));
                    }
                    cap()?;
                }
                // SAFETY: both original connections and all callback contexts
                // have ended. No SHM truncate, punch-hole or snapshot adoption.
                if unsafe { libc::munmap(mapping.address, mapping.bytes) } != 0 {
                    return Err((io::Error::last_os_error(), None));
                }
                *map = None; state.unmapped.set(state.unmapped.get() + 1);
                cap()?;
            }
        }
        if !poisoned {
            for class in [1, 3] {
                cap()?;
                if state.with_file(class, |file| Ok(file.metadata()?.len())).map_err(|error| (error, None))? != 0 {
                    return Err((refuse("file_copy close retains hot WAL/rollback"), None));
                }
            }
            cap()?;
            state.with_file(2, |file| file.set_len(0)).map_err(|error| (error, None))?;
            cap()?;
            state.reservations.set(false);
            for (class, maximum) in super::LIMITS.iter().enumerate() {
                cap()?;
                state.with_file(class, |file| {
                    use std::os::fd::AsRawFd;
                    let length = file.metadata()?.len();
                    if length < *maximum {
                        // SAFETY: same original reservation, strictly beyond
                        // logical EOF, exactly the existing healthy algorithm.
                        if unsafe { libc::fallocate(file.as_raw_fd(), libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                            length as libc::off_t, (*maximum - length) as libc::off_t) } != 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    file.sync_all()
                }).map_err(|error| (error, None))?;
                cap()?;
            }
            let mut graph = state.graph.borrow_mut();
            let graph = graph.as_mut().expect("same original graph");
            cap()?;
            graph.snapshot = Some(graph.read_snapshot().map_err(|error| (error, None))?);
            graph.verify_all().map_err(|error| (error, None))?;
            cap()?;
            let parent = graph.prefix.state.expect("original state");
            graph.prefix.originals[parent].file.sync_all().map_err(|error| (error, None))?;
            cap()?;
        }
        if self.registered {
            cap()?;
            // SAFETY: same stable registration, no live callback children.
            let code = unsafe { rusqlite::ffi::sqlite3_vfs_unregister(self.table.as_deref_mut().expect("table")) };
            if code != rusqlite::ffi::SQLITE_OK { return Err((super::sqlite_error(code), None)); }
            self.registered = false;
            cap()?;
        }
        if self.registration_owner {
            cap()?;
            // SAFETY: consume the exact registration Rc once after unregister.
            unsafe { drop(Rc::from_raw(self.table.as_ref().expect("table").pAppData.cast::<State>())) };
            self.registration_owner = false;
        }
        let graph = state.graph.borrow_mut().take().expect("same original graph");
        // Do not pass prior business errors into this independent actual close
        // attempt: the terminal owns them separately, and owns this real witness.
        let mut prefix = graph.prefix;
        if let Some(error) = prefix.first_error.take() { let _ = state.note(error); }
        let originals = match super::super::copy::close_prefix(prefix, deadline) {
            Ok(closed) => closed,
            Err(mut failure) => {
                let actual = std::mem::replace(&mut failure.failure.error, refuse("file_copy close error retained slot"));
                let (reported, retained) = super::UnixOriginalCloseAttempt::share_error(actual);
                failure.failure.error = retained;
                return Err((reported, Some(failure)));
            }
        };
        if let Err(error) = super::super::copy::terminal_cap(deadline) { let _ = state.note(error); }
        self.state = None; self.table = None; self.name = None;
        Ok(AndroidJournalSqliteClosed { originals, connections: self.closed_connections, regions: state.unmapped.get() })
    }
}
