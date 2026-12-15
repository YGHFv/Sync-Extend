//! Retain a durable v2 PENDING owner, then optionally consume that SAME owner
//! through exact native REPLACE, four phases, history COMMIT and original close.
//! No ordinary-prefix escape, retry, recovery adoption or native Ready token.
use super::{AndroidOriginalJournal, AndroidOriginalJournalFailure, AndroidHistorySqlOutcome};
use crate::{JournalError, Result, LocalHistoryCommitReceipt, OriginalNativePhaseChain,
    history_reservation::replace_pending::{Attempt, OriginalBinding, SqlOutcome, PhaseObservation}};
use std::{io, time::{Duration, Instant}};
use sync_extend_core_model::{EntryId, Manifest, Operation, PortablePath,
    persisted_rename::RenameObservationMap};
use sync_extend_platform_fs::{AndroidRequestTreeEntry, AndroidReplacementJournalSqlite,
    AndroidReplacementJournalTerminal, AndroidReplacementRetentionFacts,
    AndroidJournalSqliteFailure, AndroidJournalSqliteClosed, UnixOriginalCloseAttempt};

#[derive(Debug, Clone, Default)]
pub struct AndroidReplacementProgress {
    pub generation: Option<EntryId>,
    pub reservation: AndroidHistorySqlOutcome,
    pub writer_pair_readback: bool,
    pub prelink_intent_readback: bool,
    pub postlink_intent_readback: bool,
    pub retention: AndroidReplacementRetentionFacts,
    pub phases_committed:u32,
    pub phase_outcomes:[AndroidHistorySqlOutcome;4],
    pub history:AndroidHistorySqlOutcome,
    pub history_readback:bool,
    pub stage_attempted:bool,
    pub file_sync_attempted:bool,
    pub file_synced:bool,
    pub scratch_parent_sync_attempted:bool,
    pub scratch_parent_synced:bool,
    pub target_parent_sync_attempted:bool,
    pub exchange_marker_sync_attempted:bool,
    pub release_marker_sync_attempted:bool,
    pub new_payload_verified:bool,
    pub new_payload_bytes:u64,
    pub new_bytes_written:u64,
    pub scratch_link_attempted:bool,
    pub scratch_link_succeeded:bool,
    pub exchange_attempted:bool,
    pub exchange_succeeded:bool,
    pub target_parent_synced:bool,
    pub exchange_marker_synced:bool,
    pub scratch_unlink_attempted:bool,
    pub scratch_unlink_succeeded:bool,
    pub release_marker_synced:bool,
    pub native_final_verified:bool,
    pub new_identity:Option<(u64,u64)>,
    pub originals_closed:bool,
    pub completed:bool,
}

/// The consumed original business owner, schema gates, live issuer/reservation
/// and exact intent remain together. No ordinary Journal/Connection escapes.
#[must_use = "retained pending REPLACE requires explicit original close and future recovery"]
pub struct AndroidReplacementPending {
    business: Option<AndroidOriginalJournal>,
    sqlite: Option<AndroidReplacementJournalSqlite>,
    conversion_failure: Option<AndroidJournalSqliteFailure>,
    component_terminal: Option<AndroidReplacementJournalTerminal>,
    business_terminal: Option<AndroidOriginalJournalFailure>,
    early_closed: Option<AndroidJournalSqliteClosed>,
    attempt: Attempt,
    first: Option<io::Error>,
    later: Vec<io::Error>,
    omitted_errors: usize,
    deadline: Instant,
    terminal_attempted: bool,
    originals_closed: bool,
}

#[must_use = "failure retains the consumed business owner and partial intent/effects"]
pub struct AndroidReplacementFailure {
    pub error: JournalError,
    owner: AndroidReplacementPending,
}
impl std::fmt::Debug for AndroidReplacementFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("AndroidReplacementFailure").field("error", &self.error)
            .field("progress", &self.owner.progress()).finish()
    }
}
impl AndroidReplacementFailure {
    pub fn progress(&self) -> AndroidReplacementProgress { self.owner.progress() }
    pub fn pending_intent(&self) -> Option<&str> { self.owner.pending_intent() }
    pub fn close_retaining(self) -> AndroidReplacementClose { self.owner.close_retaining() }
    pub fn history_receipt(&self)->Option<&LocalHistoryCommitReceipt>{self.owner.attempt.history.as_ref()}
    pub fn phase_chain(&self)->Option<&OriginalNativePhaseChain>{self.owner.attempt.chain.as_ref()}
}

/// Saved original terminal. close_retaining alone preserves PENDING; successful
/// complete_and_close additionally carries the actual history receipt/chain.
/// Progress.completed requires native final readback, history and original close.
#[must_use = "inspect actual close errors separately from retained pending effects"]
pub struct AndroidReplacementClose { owner: AndroidReplacementPending }
impl AndroidReplacementClose {
    pub fn progress(&self) -> AndroidReplacementProgress { self.owner.progress() }
    pub fn pending_intent(&self) -> Option<&str> { self.owner.pending_intent() }
    pub fn first_error(&self) -> Option<&io::Error> { self.owner.first.as_ref() }
    pub fn later_errors(&self) -> &[io::Error] { &self.owner.later }
    pub fn omitted_errors(&self) -> usize { self.owner.omitted_errors }
    pub fn history_receipt(&self)->Option<&LocalHistoryCommitReceipt>{self.owner.attempt.history.as_ref()}
    pub fn phase_chain(&self)->Option<&OriginalNativePhaseChain>{self.owner.attempt.chain.as_ref()}
    pub fn actual_closed_originals(&self) -> Option<&AndroidJournalSqliteClosed> {
        self.owner.early_closed.as_ref().or_else(|| self.owner.component_terminal.as_ref()
            .and_then(|terminal| terminal.originals.as_ref().ok()))
    }
    pub fn original_component_terminal(&self) -> Option<&AndroidReplacementJournalTerminal> {
        self.owner.component_terminal.as_ref()
    }
    pub fn original_conversion_failure(&self) -> Option<&AndroidJournalSqliteFailure> {
        self.owner.conversion_failure.as_ref()
    }
    pub fn original_business_failure(&self) -> Option<&AndroidOriginalJournalFailure> {
        self.owner.business_terminal.as_ref()
    }
}

impl AndroidOriginalJournal {
    /// Exactly one consuming REPLACE attempt. The caller supplies a complete
    /// logical v2 plan and selected old-file description; actual original root,
    /// namespace, old FD and new CAS binding come from the consumed graph.
    ///
    /// A successful result is RETAINED-PENDING, not history/target completion.
    /// It cannot be fed back to CREATE, ordinary prefix or native Ready APIs.
    #[allow(clippy::too_many_arguments)]
    pub fn retain_replacement_pending(self, original_name: &str, expected: &AndroidRequestTreeEntry,
        baseline: &Manifest, planned: &Manifest, operations: &[Operation], timestamp: u64,
        observations: &RenameObservationMap, path: &PortablePath)
        -> std::result::Result<AndroidReplacementPending, AndroidReplacementFailure> {
        let deadline = self.deadline;
        let mut pending = AndroidReplacementPending {
            business: Some(self), sqlite: None, conversion_failure: None,
            component_terminal: None, business_terminal: None, early_closed: None,
            attempt: Attempt::default(), first: None, later: Vec::new(), omitted_errors: 0, deadline,
            terminal_attempted: false, originals_closed: false,
        };
        // Inherit the real pre-existing first error, not a fresh admission label.
        pending.first = pending.business.as_mut().expect("consumed business owner").first.take();
        let result = pending.execute(original_name, expected, baseline, planned, operations,
            timestamp, observations, path);
        match result {
            Ok(()) => Ok(pending),
            Err(error) => {
                pending.note(io::Error::other(error));
                let error = pending.shared_first();
                Err(AndroidReplacementFailure { error, owner: pending })
            }
        }
    }
}

impl AndroidReplacementPending {
    /// Consume this exact live retained owner through one real completion and
    /// one original close. A failure retains partial facts, full COMMIT objects
    /// and the same terminal; it offers no replay or automatic rollback.
    pub fn complete_and_close(mut self)->std::result::Result<AndroidReplacementClose,AndroidReplacementFailure> {
        if self.terminal_attempted {
            if self.first.is_none() {self.note(io::Error::other("Android REPLACE original terminal already attempted"));}
        } else if let Err(error)=self.complete_inner() {self.note(io::Error::other(error));}
        let mut closed=self.close_retaining();
        if closed.owner.first.is_some() {
            let error=closed.owner.shared_first();
            Err(AndroidReplacementFailure{error,owner:closed.owner})
        } else {Ok(closed)}
    }

    fn complete_inner(&mut self)->Result<()> {
        if self.first.is_some() || self.terminal_attempted || self.attempt.history_outcome!=SqlOutcome::NotCalled {
            return Err(JournalError::Invariant("Android REPLACE completion failed/closed/already attempted owner"));
        }
        let business=self.business.as_ref().ok_or(JournalError::Invariant("Android REPLACE business absent"))?;
        if business.construction.is_none() {return Err(JournalError::Invariant("Android REPLACE construction absent"));}
        let issuer=business.history_issuer.clone();let maximum=business.maximum;
        let work_end=self.deadline.checked_sub(Duration::from_secs(5)).unwrap_or(self.deadline);
        let component=self.sqlite.as_mut().ok_or(JournalError::Invariant("Android REPLACE original component absent"))?;
        for sequence in 0..2 {
            let attempt=&mut self.attempt;
            component.with_phase_work(sequence,|primary,cas| {
                crate::JournalBackupImage::with_original_inspection_deadline(work_end,||
                    attempt.append_phase(primary,cas,&issuer,maximum,sequence,None)).map_err(io::Error::other)
            })?;
        }
        let (new_content,_)=component.original_new_cas()?;
        let content:sync_extend_core_model::ContentId=new_content.parse()?;
        // Each lease fences its ENTIRE native action, including readback. Both
        // explicit rollback results must succeed before any following SQL phase.
        component.stage_new_with_lease(|cas,native| original_cas_lease(cas,&content,native))?;
        let staged=completion_observation(component)?;
        let attempt=&mut self.attempt;
        component.with_phase_work(2,|primary,cas| {
            crate::JournalBackupImage::with_original_inspection_deadline(work_end,||
                attempt.append_phase(primary,cas,&issuer,maximum,2,Some(&staged))).map_err(io::Error::other)
        })?;
        component.exchange_with_lease(|cas,native| original_cas_lease(cas,&content,native))?;
        let final_native=completion_observation(component)?;
        let attempt=&mut self.attempt;
        component.with_phase_work(3,|primary,cas| {
            crate::JournalBackupImage::with_original_inspection_deadline(work_end,||
                attempt.append_phase(primary,cas,&issuer,maximum,3,Some(&final_native))).map_err(io::Error::other)
        })?;
        let attempt=&mut self.attempt;
        component.with_history_work(|primary,cas| {
            crate::JournalBackupImage::with_original_inspection_deadline(work_end,||
                attempt.commit_history(primary,cas,&issuer,maximum,&final_native)).map_err(io::Error::other)
        })?;
        let (_,_,_,_,_,_,_,_,_,_,final_verified,_,_)=component.completion_steps();
        if self.attempt.history_outcome!=SqlOutcome::Confirmed || !self.attempt.history_readback
            || self.attempt.history.is_none() || self.attempt.chain.is_none()
            || !final_verified || Instant::now()>=work_end {
            return Err(JournalError::Invariant("Android REPLACE actual completion trailing observation incomplete"));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn execute(&mut self, original_name: &str, expected: &AndroidRequestTreeEntry,
        baseline: &Manifest, planned: &Manifest, operations: &[Operation], timestamp: u64,
        observations: &RenameObservationMap, path: &PortablePath) -> Result<()> {
        let business = self.business.as_mut().expect("same consumed business");
        if self.first.is_some() || business.construction.is_none() || business.history_attempt.is_some() {
            return Err(JournalError::Invariant("Android REPLACE failed/unconfigured/already-attempted business owner"));
        }
        let deadline = business.deadline;
        let work_end = deadline.checked_sub(Duration::from_secs(5)).unwrap_or(deadline);
        if Instant::now() >= work_end {
            return Err(JournalError::Invariant("Android REPLACE original work deadline expired"));
        }
        let original = business.sqlite.take().ok_or(JournalError::Invariant("Android REPLACE original pair absent"))?;
        // All remaining business fields, including the exact history_issuer and
        // captured construction gates, stay in business while its pair moves.
        match original.into_replacement_journal(original_name, expected, deadline) {
            Ok(sqlite) => self.sqlite = Some(sqlite),
            Err(mut failure) => {
                let actual = std::mem::replace(&mut failure.first_error,
                    io::Error::other("shared replacement conversion error slot"));
                let (reported, retained) = UnixOriginalCloseAttempt::share_error(actual);
                failure.first_error = retained;
                self.conversion_failure = Some(failure);
                return Err(reported.into());
            }
        }
        let component = self.sqlite.as_mut().expect("same purpose-bound pair");
        let selected = component.selected_original()
            .ok_or(JournalError::Invariant("Android REPLACE selected original disappeared"))?;
        let (root, namespace) = component.original_scope()?;
        let (new_content, new_length) = component.original_new_cas()?;
        let actual = OriginalBinding { root, namespace, old_path: selected.path,
            old_identity: selected.identity, old_content: selected.content
                .ok_or(JournalError::Invariant("Android REPLACE original content absent"))?,
            old_length: selected.length, new_content, new_length };
        let business = self.business.as_ref().expect("same retained construction/issuer");
        let issuer = business.history_issuer.clone();
        let maximum = business.maximum;
        let attempt = &mut self.attempt;
        // Attempt exists in self before the callback. Actual COMMIT success and
        // live reservation are stored there before any later error or unwind.
        component.with_intent_work(|primary, cas| {
            crate::JournalBackupImage::with_original_inspection_deadline(work_end, || {
                attempt.reserve(primary, cas, &issuer, maximum, baseline, planned,
                    operations, timestamp, observations, path, &actual)
            }).map_err(io::Error::other)
        })?;
        let reservation = self.attempt.reservation.as_ref()
            .ok_or(JournalError::Invariant("Android REPLACE actual writer returned no live reservation"))?;
        if self.attempt.outcome != SqlOutcome::Confirmed || !self.attempt.paired_readback {
            return Err(JournalError::Invariant("Android REPLACE original COMMIT/readback unconfirmed"));
        }
        // The component performs another independent actual paired readback,
        // actual CAS read/EOF/hash, one link, fsync and postlink paired readback.
        component.retain_committed_v2(reservation.exact_json(), reservation.attempt().as_str())?;
        let facts = component.facts();
        if !facts.link_call_succeeded || !facts.two_original_slots_verified || !facts.marker_synced
            || !facts.content_verified || !facts.terminal_verified
            || !component.committed_intent_observed() || !component.retained_intent_observed()
            || Instant::now() >= work_end {
            return Err(JournalError::Invariant("Android REPLACE retained pending final observation incomplete"));
        }
        Ok(())
    }

    pub fn progress(&self) -> AndroidReplacementProgress {
        let terminal = self.component_terminal.as_ref();
        let (stage_attempted,new_payload_verified,scratch_link_succeeded,exchange_attempted,exchange_succeeded,
            target_parent_synced,exchange_marker_synced,scratch_unlink_attempted,scratch_unlink_succeeded,
            release_marker_synced,native_final_verified,file_synced,scratch_parent_synced)=
            self.sqlite.as_ref().map(|s|s.completion_steps()).or_else(||terminal.map(|t|t.completion_steps()))
                .unwrap_or((false,false,false,false,false,false,false,false,false,false,false,false,false));
        let (file_sync_attempted,scratch_parent_sync_attempted,target_parent_sync_attempted,
            exchange_marker_sync_attempted,release_marker_sync_attempted)=self.sqlite.as_ref()
            .map(|s|s.completion_sync_attempts()).or_else(||terminal.map(|t|t.completion_sync_attempts())).unwrap_or_default();
        let (new_identity,_,_,new_payload_bytes,new_bytes_written)=self.sqlite.as_ref().map(|s|s.completion_payload())
            .or_else(||terminal.map(|t|t.completion_payload())).unwrap_or_default();
        let scratch_link_attempted=self.sqlite.as_ref().map_or_else(||
            terminal.is_some_and(|t|t.completion_scratch_link_attempted()),|s|s.completion_scratch_link_attempted());
        AndroidReplacementProgress {
            generation: self.attempt.reservation.as_ref().map(|r| r.attempt().clone()),
            reservation: match self.attempt.outcome {
                SqlOutcome::NotCalled => AndroidHistorySqlOutcome::NotCalled,
                SqlOutcome::CalledNotConfirmed => AndroidHistorySqlOutcome::CalledNotConfirmed,
                SqlOutcome::Confirmed => AndroidHistorySqlOutcome::Confirmed,
            },
            writer_pair_readback: self.attempt.paired_readback,
            prelink_intent_readback: self.sqlite.as_ref().map_or_else(||
                terminal.is_some_and(|t| t.intent_readback), |s| s.committed_intent_observed()),
            postlink_intent_readback: self.sqlite.as_ref().map_or_else(||
                terminal.is_some_and(|t| t.postlink_intent_readback), |s| s.retained_intent_observed()),
            retention: self.sqlite.as_ref().map(|s| s.facts())
                .or_else(|| terminal.map(|t| t.facts.clone())).unwrap_or_default(),
            phases_committed:self.attempt.phases_committed,
            phase_outcomes:self.attempt.phase_outcomes.map(|outcome|match outcome {
                SqlOutcome::NotCalled=>AndroidHistorySqlOutcome::NotCalled,
                SqlOutcome::CalledNotConfirmed=>AndroidHistorySqlOutcome::CalledNotConfirmed,
                SqlOutcome::Confirmed=>AndroidHistorySqlOutcome::Confirmed,
            }),
            history:match self.attempt.history_outcome {
                SqlOutcome::NotCalled=>AndroidHistorySqlOutcome::NotCalled,
                SqlOutcome::CalledNotConfirmed=>AndroidHistorySqlOutcome::CalledNotConfirmed,
                SqlOutcome::Confirmed=>AndroidHistorySqlOutcome::Confirmed,
            },
            history_readback:self.attempt.history_readback,
            stage_attempted,new_payload_verified,new_payload_bytes,new_bytes_written,scratch_link_attempted,
            scratch_link_succeeded,exchange_attempted,exchange_succeeded,
            target_parent_synced,exchange_marker_synced,scratch_unlink_attempted,scratch_unlink_succeeded,
            release_marker_synced,native_final_verified,new_identity,file_sync_attempted,file_synced,
            scratch_parent_sync_attempted,scratch_parent_synced,target_parent_sync_attempted,
            exchange_marker_sync_attempted,release_marker_sync_attempted,originals_closed:self.originals_closed,
            completed:self.first.is_none() && self.originals_closed && self.attempt.history_outcome==SqlOutcome::Confirmed
                && self.attempt.history_readback && self.attempt.chain.is_some() && native_final_verified,
        }
    }
    pub fn pending_intent(&self) -> Option<&str> { self.attempt.intent() }

    /// Same failed/consumed owner can never be rehabilitated or rearmed.
    pub fn observe_pending(&mut self) -> std::result::Result<AndroidReplacementProgress, JournalError> {
        if self.first.is_some() || self.terminal_attempted {
            return Err(JournalError::Invariant("Android REPLACE pending owner failed or closed"));
        }
        let result = self.sqlite.as_mut().ok_or(JournalError::Invariant("Android REPLACE pending graph absent"))?
            .observe_pending();
        match result {
            Ok(_) => Ok(self.progress()),
            Err(error) => { self.note(error); Err(self.shared_first()) }
        }
    }

    fn note(&mut self, error: io::Error) {
        if self.first.is_none() { self.first = Some(error); }
        else if self.later.len() < 16 { self.later.push(error); }
        else { self.omitted_errors = self.omitted_errors.saturating_add(1); }
    }
    fn shared_first(&mut self) -> JournalError {
        let first = self.first.take().expect("retained actual first error");
        let (reported, retained) = UnixOriginalCloseAttempt::share_error(first);
        self.first = Some(retained);
        reported.into()
    }

    pub fn close_retaining(mut self) -> AndroidReplacementClose {
        // A failed completion already owns its one saved terminal. Re-observing
        // it must never fall through to the residual business owner's close.
        if self.terminal_attempted {return AndroidReplacementClose{owner:self};}
        self.terminal_attempted = true;
        if let Some(component) = self.sqlite.take() {
            let mut terminal = component.close_retaining();
            match &mut terminal.originals {
                Ok(_) => {
                    self.originals_closed = true;
                    // Drop captured construction only AFTER actual original
                    // pair/graph close Ok, never on a lower retained failure.
                    if let Some(business) = self.business.as_mut() { drop(business.construction.take()); }
                }
                Err(failure) => {
                    let actual = std::mem::replace(&mut failure.first_error,
                        io::Error::other("shared replacement terminal error slot"));
                    let (reported, retained) = UnixOriginalCloseAttempt::share_error(actual);
                    failure.first_error = retained;
                    self.note(reported);
                }
            }
            if let Some(error) = terminal.terminal_error.take() {
                let (reported, retained) = UnixOriginalCloseAttempt::share_error(error);
                terminal.terminal_error = Some(retained);
                self.note(reported);
            }
            self.component_terminal = Some(terminal);
        } else if let Some(failure) = self.conversion_failure.take() {
            // Only conversion failed before terminal: lower owner enforces its
            // original one-close latch. Keep construction and full failure.
            self.conversion_failure = Some(failure.close_children_retaining());
        } else if let Some(business) = self.business.take() {
            match business.close_retaining() {
                Ok(closed) => { self.originals_closed = true; self.early_closed = Some(closed); }
                Err(mut failure) => {
                    let actual = std::mem::replace(&mut failure.first_error,
                        JournalError::Invariant("shared early replacement close error slot"));
                    let (reported, retained) = UnixOriginalCloseAttempt::share_error(io::Error::other(actual));
                    failure.first_error = retained.into();
                    self.note(reported);
                    self.business_terminal = Some(failure);
                }
            }
        }
        // This is the same absolute original deadline, after actual close and
        // construction release. It is not another work or retry allowance.
        if Instant::now() >= self.deadline {
            self.note(io::Error::new(io::ErrorKind::TimedOut, "Android REPLACE business close exceeded original deadline"));
        }
        AndroidReplacementClose { owner: self }
    }
}

fn completion_observation(component:&AndroidReplacementJournalSqlite)->Result<PhaseObservation> {
    let (root,namespace)=component.original_scope()?;
    let old=component.selected_original().ok_or(JournalError::Invariant("REPLACE selected original absent"))?;
    let (_,payload_verified,scratch_linked,exchange_attempted,_,_,_,_,scratch_released,_,final_verified,
        file_synced,scratch_parent_synced)=component.completion_steps();
    let (new_identity,target_parent,digest,bytes,written)=component.completion_payload();
    if !file_synced || !payload_verified || !scratch_parent_synced
        || !scratch_linked || written!=bytes || exchange_attempted && !final_verified {
        return Err(JournalError::Invariant("REPLACE live staged/final original facts incomplete"));
    }
    Ok(PhaseObservation{root,namespace,old_identity:old.identity,
        new_identity:new_identity.ok_or(JournalError::Invariant("REPLACE actual new identity absent"))?,
        target_parent:target_parent.ok_or(JournalError::Invariant("REPLACE held target parent absent"))?,
        digest:digest.ok_or(JournalError::Invariant("REPLACE actual new digest absent"))?,
        bytes,scratch_absent:final_verified && scratch_released})
}

fn original_cas_lease(cas:&rusqlite::Connection,content:&sync_extend_core_model::ContentId,
    native:&mut dyn FnMut()->io::Result<()>)->io::Result<()> {
    (||->Result<()> {
        let mut lease=rusqlite::Transaction::new_unchecked(cas,rusqlite::TransactionBehavior::Deferred)?;
        lease.set_drop_behavior(rusqlite::DropBehavior::Ignore);
        let work:Result<()>=(|| {
            super::view(&lease).require_cas_access(content)?;
            native()?;
            super::view(&lease).require_cas_access(content)?;
            Ok(())
        })();
        let terminal=lease.rollback().map_err(JournalError::from);
        match (work,terminal) {
            (Err(first),Err(later))=>Err(JournalError::Terminal{first:Box::new(first),later:vec![later]}),
            (Err(first),_)=>Err(first),(_,Err(error))=>Err(error),_=>Ok(()),
        }
    })().map_err(io::Error::other)
}

impl Drop for AndroidReplacementPending {
    fn drop(&mut self) {
        if !self.terminal_attempted || !self.originals_closed {
            // Panic/abandonment/uncertain close retains the exact token, issuer,
            // construction and graph together. No automatic SQL close or link
            // retry/unlink occurs. An explicit terminal owns the same custody.
            let _ = Box::leak(Box::new((self.business.take(), self.sqlite.take(),
                self.conversion_failure.take(), self.component_terminal.take(),
                self.business_terminal.take(), std::mem::take(&mut self.attempt),
                self.first.take(), std::mem::take(&mut self.later))));
        }
    }
}
