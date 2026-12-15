//! Same-thread Android business Journal over its actual primary/CAS originals.
//! Ordinary Journal remains Send-compatible; no Linux/Windows owner is reused.
use crate::{Journal, JournalConnectionConstruction, JournalError, JournalReadView, Result,
    ContentId, DeviceId, Manifest, Operation, SpaceId};
use std::{io, path::Path, time::{Duration, Instant}};
use sync_extend_platform_fs::{AndroidJournalSqlite, AndroidJournalSqliteWork, AndroidCasIo, AndroidCasStage,
    AndroidCasPublication, AndroidCasPublicationFacts, AndroidJournalSqliteFailure, AndroidJournalSqliteClosed,
    AndroidTargetCreator, AndroidTargetCreatorFacts, UnixOriginalCloseAttempt};

const DATABASE: &str = "/data/adb/sync-extend-native/state/journal.sqlite";
mod history;
mod replace_pending;
pub use replace_pending::{AndroidReplacementPending, AndroidReplacementFailure, AndroidReplacementClose,
    AndroidReplacementProgress};
pub use history::{AndroidHistorySqlOutcome, AndroidHistoryTransactionProgress,
    AndroidHistoryTransactionFailure, AndroidHistoryTransactionReceipt};

/// Configured same-thread owner; no native Ready/publication trait is implemented.
/// Both original Connections and their complete close graph stay in sqlite.
#[must_use = "close the actual Android business Journal explicitly"]
pub struct AndroidOriginalJournal {
    sqlite: Option<AndroidJournalSqlite>,
    construction: Option<JournalConnectionConstruction>,
    maximum: usize,
    deadline: Instant,
    first: Option<io::Error>,
    history_issuer: std::sync::Arc<()>,
    history_attempt: Option<history::AndroidHistoryAttempt>,
}

#[must_use = "retain and explicitly settle the original failed Journal"]
pub struct AndroidOriginalJournalFailure {
    pub first_error: JournalError,
    pub later_errors: Vec<JournalError>,
    original: Option<AndroidOriginalJournal>,
    sqlite_failure: Option<AndroidJournalSqliteFailure>,
    closed: Option<AndroidJournalSqliteClosed>,
    history_attempt: Option<history::AndroidHistoryAttempt>,
}
impl std::fmt::Debug for AndroidOriginalJournalFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("AndroidOriginalJournalFailure").field("first", &self.first_error)
            .field("retained_business_owner", &self.original.is_some())
            .field("sqlite_failure", &self.sqlite_failure).field("closed", &self.closed).finish()
    }
}
impl AndroidOriginalJournalFailure {
    pub fn history_transaction_progress(&self) -> Option<&AndroidHistoryTransactionProgress> {
        self.history_attempt.as_ref().map(|attempt| &attempt.progress)
            .or_else(|| self.original.as_ref().and_then(AndroidOriginalJournal::history_transaction_progress))
    }
    pub fn history_transaction_intent(&self) -> Option<&str> {
        self.history_attempt.as_ref().and_then(history::AndroidHistoryAttempt::reservation_json)
            .or_else(|| self.original.as_ref().and_then(AndroidOriginalJournal::history_transaction_intent))
    }
    pub fn history_transaction_committed_history(&self) -> Option<&crate::LocalHistoryCommitReceipt> {
        self.history_attempt.as_ref().and_then(history::AndroidHistoryAttempt::committed_history)
            .or_else(|| self.original.as_ref().and_then(AndroidOriginalJournal::history_transaction_committed_history))
    }
    pub fn history_transaction_phase_chain(&self) -> Option<&crate::OriginalNativePhaseChain> {
        self.history_attempt.as_ref().and_then(history::AndroidHistoryAttempt::phase_chain)
            .or_else(|| self.original.as_ref().and_then(AndroidOriginalJournal::history_transaction_phase_chain))
    }
    pub fn original_sqlite_failure(&self) -> Option<&AndroidJournalSqliteFailure> { self.sqlite_failure.as_ref() }
    pub fn actual_closed_originals(&self) -> Option<&AndroidJournalSqliteClosed> { self.closed.as_ref() }
    /// Only a failed preparation can still hold an unattempted business close.
    /// A SQLite terminal failure is retained without retry by the lower owner.
    pub fn close_children_retaining(mut self) -> Self {
        if self.original.as_ref().is_some_and(|original| original.sqlite.is_some()) {
            let original = self.original.take().expect("unattempted business owner");
            match original.close_retaining() {
                Ok(closed) => self.closed = Some(closed),
                Err(failure) => {
                    self.later_errors.push(failure.first_error);
                    self.later_errors.extend(failure.later_errors);
                    self.original = failure.original;
                    self.sqlite_failure = failure.sqlite_failure;
                    self.closed = failure.closed;
                    self.history_attempt = failure.history_attempt;
                }
            }
        } else if let Some(failure) = self.sqlite_failure.take() {
            self.sqlite_failure = Some(failure.close_children_retaining());
        }
        self
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AndroidIdentityCommit { pub commit_attempted: bool, pub committed: bool }
#[derive(Debug)]
pub struct AndroidIdentityFailure { pub error: JournalError, pub commit: AndroidIdentityCommit }

/// A completed anonymous stage may survive a later SQL fence/terminal failure.
/// The receipt is descriptive only; it cannot publish or recover a live FD.
#[derive(Debug)]
pub struct AndroidCasStageFailure {
    pub error: JournalError,
    pub stage_call_attempted: bool,
    pub completed_stage: Option<AndroidCasStage>,
}

/// Partial namespace effects survive later observation/SQL/terminal failure.
/// These facts cannot authorize retry, cleanup or generation/history commit.
#[derive(Debug)]
pub struct AndroidCasPublicationFailure {
    pub error: JournalError,
    pub publication_call_attempted: bool,
    pub facts: AndroidCasPublicationFacts,
    pub observed_publication: Option<AndroidCasPublication>,
}

/// Original target reservation/write/sync facts survive later fence/terminal
/// failure. The anonymous creator remains in the actual original FD graph.
#[derive(Debug)]
pub struct AndroidTargetCreatorFailure {
    pub error: JournalError,
    pub creator_call_attempted: bool,
    pub facts: AndroidTargetCreatorFacts,
    pub observed_creator: Option<AndroidTargetCreator>,
}

fn view(connection: &rusqlite::Connection) -> JournalReadView<'_> {
    JournalReadView { connection, dav_read_charge_cache: None }
}

impl AndroidOriginalJournal {
    /// Consume the actual VFS pair, configure the real shared business schema,
    /// retain every captured gate and validate the second original connection.
    /// Caller acquires on this same worker thread before calling this function.
    pub fn prepare(sqlite: AndroidJournalSqlite, maximum: usize, deadline: Instant)
        -> std::result::Result<Self, AndroidOriginalJournalFailure> {
        let mut original = Self { sqlite: Some(sqlite), construction: None, maximum, deadline, first: None,
            history_issuer: std::sync::Arc::new(()), history_attempt: None };
        let prepared = (|| -> Result<()> {
            let remaining = deadline.checked_duration_since(Instant::now())
                .ok_or(JournalError::Invariant("Android Journal original preparation deadline expired"))?;
            if remaining > Duration::from_secs(600) || remaining <= Duration::from_secs(5) {
                return Err(JournalError::Invariant("Android Journal needs an original 5..600s bounded deadline"));
            }
            crate::storage_policy::validate(maximum)?;
            let captured = &mut original.construction;
            original.sqlite.as_mut().expect("actual pair").with_work_io(deadline, true, |primary, cas| {
                crate::JournalBackupImage::with_original_inspection_deadline(deadline, || -> Result<_> {
                    // This is the same initializer used by ordinary Journal;
                    // it never owns or swaps the supplied primary connection.
                    *captured = Some(Journal::initialize_connection_fields(Path::new(DATABASE), maximum, primary)?);
                    // Observe the committed real schema through the original
                    // CAS extra, rather than open an independent path reader.
                    crate::backup_image::validate_current_catalog(cas)?;
                    let version: u32 = cas.pragma_query_value(None, "user_version", |row| row.get(0))?;
                    if version != crate::SCHEMA_VERSION {
                        return Err(JournalError::Invariant("original CAS connection did not observe configured schema"));
                    }
                    Ok(())
                }).map_err(io::Error::other)
            }).map_err(JournalError::from)
        })();
        // Capture directly into the owner before CAS/post-loan checks can
        // fail or unwind, retaining its gates through the explicit terminal.
        match prepared {
            Ok(()) => Ok(original),
            Err(error) => {
                let error = original.note(error);
                Err(AndroidOriginalJournalFailure { first_error: error, later_errors: Vec::new(), original: Some(original),
                    sqlite_failure: None, closed: None, history_attempt: None })
            }
        }
    }

    fn note(&mut self, error: JournalError) -> JournalError {
        let (reported, retained) = UnixOriginalCloseAttempt::share_error(io::Error::other(error));
        if self.first.is_none() { self.first = Some(retained); }
        reported.into()
    }
    fn run<T>(&mut self, action: impl FnOnce(&mut AndroidJournalSqliteWork<'_>, &rusqlite::Connection) -> Result<T>) -> Result<T> {
        if self.first.is_some() || self.construction.is_none() {
            return Err(JournalError::Invariant("Android business Journal already failed or unconfigured"));
        }
        // Keep five seconds of the original finite scope for explicit close.
        let work_end = self.deadline.checked_sub(Duration::from_secs(5)).unwrap_or(self.deadline);
        let result = self.sqlite.as_mut().expect("same original pair").with_work_io(work_end, false, |primary, cas| {
            crate::JournalBackupImage::with_original_inspection_deadline(work_end, || action(primary, cas))
                .map_err(io::Error::other)
        });
        result.map_err(|error| self.note(error.into()))
    }

    pub fn state(&mut self, key: &str) -> Result<Option<String>> {
        self.run(|primary, _| view(primary).audited_state(key))
    }
    /// Uses the actual extra connection retained at original VFS acquisition.
    pub fn cas_state(&mut self, key: &str) -> Result<Option<String>> {
        self.run(|_, cas| view(cas).audited_state(key))
    }
    pub fn current(&mut self, space: &SpaceId) -> Result<Option<Manifest>> {
        self.run(|primary, _| view(primary).current(space))
    }
    pub fn operations(&mut self, space: &SpaceId) -> Result<Vec<Operation>> {
        self.run(|primary, _| view(primary).operations(space))
    }
    /// One actual primary read snapshot for CREATE admission. The original
    /// graph excludes other cooperative writers. No path Journal/connection is
    /// opened, no generation issuer reconstructed, no callback receives SQL.
    /// Legacy remote completion histories remain conservatively unsupported by
    /// this narrow Android caller rather than bypass their recovery contracts.
    pub fn read_create_baseline(&mut self, space: &SpaceId) -> Result<(Manifest,DeviceId)> {
        let maximum=self.maximum;
        self.run(|primary,_| {
            if !primary.is_autocommit(){return Err(JournalError::Invariant("Android CREATE primary not idle"));}
            let version:i64=primary.pragma_query_value(Some("main"),"data_version",|row|row.get(0))?;
            let mut tx=rusqlite::Transaction::new_unchecked(primary,rusqlite::TransactionBehavior::Deferred)?;
            tx.set_drop_behavior(rusqlite::DropBehavior::Ignore);
            let work=(|| -> Result<(Manifest,DeviceId)> {
                let _:i64=tx.query_row("SELECT count(*) FROM main.sqlite_schema",[],|row|row.get(0))?;
                let original=view(&tx);
                let inventory=original.audit_local_commit_capacity(space,crate::storage_policy::capacity_limits(maximum)?)?;
                crate::storage_policy::receive::tree_gate(&inventory)?;
                crate::storage_policy::receive::completion_gate(&inventory)?;
                if !inventory.report.coverage_gaps().is_empty()||!inventory.report.within_accounted_limits()||
                    inventory.rows.iter().any(|row|row.table().starts_with("remote_"))||
                    original.audited_state(crate::history_reservation::KEY)?.is_some()||
                    original.audited_state("space_id")?.as_deref()!=Some(space.as_str())||
                    original.audited_state("worktree")?.as_deref()!=Some("/data/adb/sync-extend-native/worktree") {
                    return Err(JournalError::Invariant("Android CREATE idle identity or recovery gate"));
                }
                let device=original.audited_state("device_id")?.ok_or(JournalError::Invariant("Android CREATE device missing"))?.parse()?;
                let manifest=original.current(space)?.ok_or(JournalError::Invariant("Android CREATE baseline missing"))?;
                if manifest.entries.len()>=maximum{return Err(JournalError::Invariant("Android CREATE entry capacity"));}
                Ok((manifest,device))
            })();
            let terminal=tx.rollback().map_err(JournalError::from);
            match (work,terminal) {
                (Err(first),Err(later))=>Err(JournalError::Terminal{first:Box::new(first),later:vec![later]}),
                (Err(first),_)=>Err(first),(_,Err(error))=>Err(error),(Ok(value),Ok(()))=>{
                    let after:i64=primary.pragma_query_value(Some("main"),"data_version",|row|row.get(0))?;
                    if after!=version||!primary.is_autocommit(){return Err(JournalError::Invariant("Android CREATE baseline generation changed"));}
                    Ok(value)
                }
            }
        })
    }
    /// Exact existing-file admission and its persisted prior observation from
    /// one original primary read snapshot. No connection or live issuer escapes.
    /// CREATE's independent reader and its capacity predicates stay unchanged.
    pub fn read_replacement_baseline(&mut self, space: &SpaceId)
        -> Result<(Manifest, DeviceId, sync_extend_core_model::persisted_rename::RenameObservationMap)> {
        let maximum = self.maximum;
        self.run(|primary, _| {
            if !primary.is_autocommit() {
                return Err(JournalError::Invariant("Android REPLACE primary not idle"));
            }
            let version: i64 = primary.pragma_query_value(Some("main"), "data_version", |row| row.get(0))?;
            let mut tx = rusqlite::Transaction::new_unchecked(primary, rusqlite::TransactionBehavior::Deferred)?;
            tx.set_drop_behavior(rusqlite::DropBehavior::Ignore);
            let work = (|| -> Result<_> {
                let _: i64 = tx.query_row("SELECT count(*) FROM main.sqlite_schema", [], |row| row.get(0))?;
                let original = view(&tx);
                let inventory = original.audit_local_commit_capacity(space, crate::storage_policy::capacity_limits(maximum)?)?;
                crate::storage_policy::receive::tree_gate(&inventory)?;
                crate::storage_policy::receive::completion_gate(&inventory)?;
                if !inventory.report.coverage_gaps().is_empty() || !inventory.report.within_accounted_limits()
                    || inventory.rows.iter().any(|row| row.table().starts_with("remote_"))
                    || original.audited_state(crate::history_reservation::KEY)?.is_some()
                    || original.audited_state("space_id")?.as_deref() != Some(space.as_str())
                    || original.audited_state("worktree")?.as_deref() != Some("/data/adb/sync-extend-native/worktree") {
                    return Err(JournalError::Invariant("Android REPLACE idle identity or recovery gate"));
                }
                let device = original.audited_state("device_id")?
                    .ok_or(JournalError::Invariant("Android REPLACE device missing"))?.parse()?;
                let manifest = original.current(space)?
                    .ok_or(JournalError::Invariant("Android REPLACE baseline missing"))?;
                if manifest.entries.len() > maximum {
                    return Err(JournalError::Invariant("Android REPLACE entry capacity"));
                }
                let prior = crate::rename_observation::audit_observation(&tx, space, maximum)?
                    .ok_or(JournalError::Invariant("Android REPLACE persisted prior absent"))?;
                prior.validate(&manifest, maximum)?;
                Ok((manifest, device, prior))
            })();
            let terminal = tx.rollback().map_err(JournalError::from);
            match (work, terminal) {
                (Err(first), Err(later)) => Err(JournalError::Terminal { first: Box::new(first), later: vec![later] }),
                (Err(first), _) => Err(first), (_, Err(error)) => Err(error),
                (Ok(value), Ok(())) => {
                    let after: i64 = primary.pragma_query_value(Some("main"), "data_version", |row| row.get(0))?;
                    if after != version || !primary.is_autocommit() {
                        return Err(JournalError::Invariant("Android REPLACE baseline generation changed"));
                    }
                    Ok(value)
                }
            }
        })
    }
    /// Real durable GC/retirement fence audit on the original CAS extra.
    /// This check is not a CAS file lease or permission to call legacy Cas.
    pub fn require_cas_access(&mut self, content: &ContentId) -> Result<()> {
        self.run(|_, cas| view(cas).require_cas_access(content))
    }

    fn cas_action<T>(&mut self, content: &ContentId,
        action: impl FnOnce(&mut AndroidCasIo<'_>) -> std::io::Result<T>) -> Result<T> {
        if self.first.is_some() || self.construction.is_none() {
            return Err(JournalError::Invariant("Android business CAS already failed or unconfigured"));
        }
        let work_end = self.deadline.checked_sub(Duration::from_secs(5)).unwrap_or(self.deadline);
        let result = self.sqlite.as_mut().expect("same original pair").with_cas_work_io(work_end, |_primary, cas, actor| {
            crate::JournalBackupImage::with_original_inspection_deadline(work_end, || -> Result<T> {
                if actor.binding().0 != content.as_str() {
                    return Err(JournalError::Invariant("original CAS content binding differs"));
                }
                // The original extra's read transaction is the finite SQL
                // lease. Original cas/cas-access exclusions remain held too.
                // No Fn+Send callback, path reader or ordinary Cas is created.
                let mut lease = rusqlite::Transaction::new_unchecked(cas, rusqlite::TransactionBehavior::Deferred)?;
                // A failed terminal must not be retried by Transaction::drop.
                // On unwind the same Connection retains its live transaction
                // and the outer original owner records the panic/retains it.
                lease.set_drop_behavior(rusqlite::DropBehavior::Ignore);
                let work: Result<T> = (|| {
                    view(&lease).require_cas_access(content)?;
                    let value = action(actor)?;
                    view(&lease).require_cas_access(content)?;
                    Ok(value)
                })();
                // This lease changed no SQL bytes: explicitly end its actual
                // read transaction even on work failure, preserving first.
                let terminal = lease.rollback().map_err(JournalError::from);
                match (work, terminal) {
                    (Err(first), Err(later)) => Err(JournalError::Terminal { first: Box::new(first), later: vec![later] }),
                    (Err(first), Ok(())) => Err(first),
                    (Ok(_), Err(error)) => Err(error),
                    (Ok(value), Ok(())) => Ok(value),
                }
            }).map_err(io::Error::other)
        });
        result.map_err(|error| self.note(error.into()))
    }

    pub fn read_cas_object(&mut self, content: &ContentId) -> Result<Option<Vec<u8>>> {
        self.cas_action(content, |actor| actor.read())
    }

    /// One anonymous CAS tmp original, retained through this Journal's explicit
    /// close. Success proves synced verified bytes, not a visible CAS object.
    pub fn stage_cas_object(&mut self, content: &ContentId, bytes: &[u8])
        -> std::result::Result<AndroidCasStage, AndroidCasStageFailure> {
        let mut attempted = false;
        let mut completed = None;
        let result = self.cas_action(content, |actor| {
            attempted = true;
            let result = actor.stage(bytes);
            // Capture the latch even when actor cap()/guarded postverify failed
            // after actual sync/readback. No work() or IO needed for this fact.
            completed = actor.completed_stage();
            result
        });
        result.map_err(|error| AndroidCasStageFailure { error, stage_call_attempted: attempted,
            completed_stage: completed })
    }

    /// Publish one already-synced opt-in CAS stage through the actual original
    /// FD and original absent shard slot, inside the same CAS SQL fence lease.
    /// This creates no worktree entry, generation row or history permission.
    pub fn publish_cas_object(&mut self, content: &ContentId)
        -> std::result::Result<AndroidCasPublication, AndroidCasPublicationFailure> {
        let mut attempted = false;
        let mut facts = AndroidCasPublicationFacts::default();
        let mut observed = None;
        let result = self.cas_action(content, |actor| {
            attempted = true;
            let result = actor.publish();
            facts = actor.publication_facts();
            observed = actor.observed_publication();
            result
        });
        result.map_err(|error| AndroidCasPublicationFailure { error,
            publication_call_attempted: attempted, facts, observed_publication: observed })
    }

    /// Prepare this owner's original anonymous worktree payload from its actual
    /// published CAS original. The same extra Connection fences the full copy;
    /// no generation/history commit or visible worktree name is created here.
    pub fn stage_target_from_cas(&mut self, content: &ContentId)
        -> std::result::Result<AndroidTargetCreator, AndroidTargetCreatorFailure> {
        let mut attempted = false;
        let mut facts = AndroidTargetCreatorFacts::default();
        let mut observed = None;
        let result = self.cas_action(content, |actor| {
            attempted = true;
            let result = actor.stage_target_from_cas();
            facts = actor.target_creator_facts();
            observed = actor.observed_target_creator();
            result
        });
        result.map_err(|error| AndroidTargetCreatorFailure { error,
            creator_call_attempted: attempted, facts, observed_creator: observed })
    }

    fn identity(&mut self, storage: bool, space: &SpaceId, device: &DeviceId, root: &str)
        -> std::result::Result<AndroidIdentityCommit, AndroidIdentityFailure> {
        let facts = crate::identity_operations::IdentityCommitFacts::default();
        let maximum = self.maximum;
        let result = self.run(|primary, cas| {
            if storage { view(primary).initialize_storage_shared(maximum, Some(&facts), space, device)?; }
            else { view(primary).initialize_identity_shared(maximum, Some(&facts), space,
                &[("space_id", space.as_str()), ("device_id", device.as_str()), ("worktree", root)])?; }
            // Same committed identity must be seen by the held CAS connection.
            if view(cas).audited_state("space_id")?.as_deref() != Some(space.as_str()) ||
                view(cas).audited_state("device_id")?.as_deref() != Some(device.as_str()) {
                return Err(JournalError::Invariant("original CAS identity differs after actual commit"));
            }
            Ok(())
        });
        let commit = AndroidIdentityCommit { commit_attempted: facts.attempted.get(), committed: facts.committed.get() };
        result.map(|()| commit).map_err(|error| AndroidIdentityFailure { error, commit })
    }
    pub fn initialize(&mut self, space: &SpaceId, device: &DeviceId, root: &str)
        -> std::result::Result<AndroidIdentityCommit, AndroidIdentityFailure> {
        self.identity(false, space, device, root)
    }
    pub fn initialize_storage(&mut self, space: &SpaceId, device: &DeviceId)
        -> std::result::Result<AndroidIdentityCommit, AndroidIdentityFailure> {
        self.identity(true, space, device, "")
    }

    pub fn close_retaining(mut self) -> std::result::Result<AndroidJournalSqliteClosed, AndroidOriginalJournalFailure> {
        let sqlite = self.sqlite.take().expect("same original Android pair");
        let closed = sqlite.close_retaining();
        // Captured business registration gates remain owned through the actual
        // connection terminal; no ordinary Journal is manufactured to drop them.
        let construction = self.construction.take();
        match closed {
            Ok(closed) => {
                drop(construction);
                match self.first.take() {
                    None => Ok(closed),
                    Some(first) => Err(AndroidOriginalJournalFailure { first_error: first.into(),
                        later_errors: Vec::new(), original: None, sqlite_failure: None, closed: Some(closed),
                        history_attempt: self.history_attempt.take() }),
                }
            }
            Err(mut failure) => {
                // Keep gate captures with the failed lower original graph.
                self.construction = construction;
                let actual = std::mem::replace(&mut failure.first_error, io::Error::other("shared original close error slot"));
                let (reported, retained) = UnixOriginalCloseAttempt::share_error(actual);
                failure.first_error = retained;
                let (first, later_errors) = match self.first.take() {
                    Some(first) => (first.into(), vec![reported.into()]),
                    None => (reported.into(), Vec::new()),
                };
                Err(AndroidOriginalJournalFailure { first_error: first, later_errors, original: Some(self),
                    sqlite_failure: Some(failure), closed: None, history_attempt: None })
            }
        }
    }
}

impl Drop for AndroidOriginalJournal {
    fn drop(&mut self) {
        if self.sqlite.is_some() || self.construction.is_some() {
            let _ = Box::leak(Box::new((self.sqlite.take(), self.construction.take(), self.first.take(), self.history_attempt.take())));
        }
    }
}

impl AndroidOriginalJournal {
    /// Fresh quiescent original-pair inspection only. No business owner/schema
    /// initializer or issuer is constructed; persisted JSON never becomes a token.
    /// captured is set inside the real loan before rollback/VFS-tail can fail.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_replacement_pending_on_original(sqlite:&mut AndroidJournalSqlite,
        space:&SpaceId,attempt:&sync_extend_core_model::EntryId,digest:&ContentId,
        path:&sync_extend_core_model::PortablePath,maximum:usize,deadline:Instant,
        captured:&mut Option<(Option<crate::OriginalLocalHistoryAttemptDiagnostic>,u32,Option<u32>)>,
        scope_mismatch:&mut bool) -> Result<()> {
        let remaining=deadline.saturating_duration_since(Instant::now());
        if remaining<=Duration::from_secs(5) || remaining>Duration::from_secs(600) {
            return Err(JournalError::Invariant("Android pending fresh inspection finite deadline"));
        }
        let work_end=deadline.checked_sub(Duration::from_secs(5)).expect("admitted reserve");
        sqlite.with_work_io(work_end,false,|primary,cas| {
            crate::JournalBackupImage::with_original_inspection_deadline(work_end,|| {
                let result=crate::history_reservation::replace_pending::inspect_reentry_pair(primary,cas,
                    space,attempt,digest,path,maximum,work_end,captured);
                if let Err(error)=&result {
                    *scope_mismatch=crate::history_reservation::replace_pending::reentry_scope_mismatch(error);
                }
                result
            }).map_err(io::Error::other)
        }).map_err(JournalError::from)
    }
}

fn native_observation_scope_matches(plan:&crate::history_reservation::replace_pending::NativeObservationPlan,
    scope:&sync_extend_platform_fs::AndroidReplacementObservationScope)->bool {
    scope.root.0!=0 && scope.root.1!=0 && scope.target_parent.0==scope.root.0 && scope.target_parent.1!=0
        && scope.namespace.0!=0 && scope.namespace.1!=0
        && ContentId::hash(format!("inode:{}:{}",scope.root.0,scope.root.1).as_bytes())==plan.root_identity
        && ContentId::hash(format!("android-original-request-namespace:{}:{}",scope.namespace.0,scope.namespace.1).as_bytes())==plan.namespace_epoch
        && plan.new_parent_key.map_or(true,|parent|parent==scope.target_parent)
}

fn native_slot_safe_value(slot:&sync_extend_platform_fs::AndroidReplacementSlotObservation)->serde_json::Value {
    use sync_extend_platform_fs::AndroidReplacementSlotObservation as Slot;
    match slot {Slot::Unobserved=>serde_json::json!({"state":"UNOBSERVED"}),
        Slot::Absent=>serde_json::json!({"state":"ABSENT"}),
        Slot::Present{file,links}=>serde_json::json!({"state":"PRESENT","identity":file.identity,
            "content_digest":file.content,"length":file.length,"links":links})}
}

fn native_slots_safe_value(slots:&sync_extend_platform_fs::AndroidReplacementSlotObservations)->serde_json::Value {
    serde_json::json!({"user":native_slot_safe_value(&slots.user),"backup":native_slot_safe_value(&slots.backup),
        "scratch":native_slot_safe_value(&slots.scratch)})
}

/// Only current descriptive shapes. No result revives an issuer, certifies an
/// old syscall, boot continuity, durability, or authorizes a recovery action.
fn classify_native_observation(plan:&crate::history_reservation::replace_pending::NativeObservationPlan,
    slots:&sync_extend_platform_fs::AndroidReplacementSlotObservations)->(&'static str,&'static str) {
    use sync_extend_platform_fs::{AndroidReplacementSlotObservation as Slot,AndroidRequestTreeEntry};
    const BAD:&str="NATIVE_SCOPE_MISMATCH_OR_UNRESOLVED";
    let roles=[&slots.user,&slots.backup,&slots.scratch];
    let present:Vec<(&AndroidRequestTreeEntry,u64)>=roles.iter().filter_map(|slot|match slot {
        Slot::Present{file,links}=>Some((file,*links)),_=>None}).collect();
    for (file,links) in &present {
        if file.directory || !(1..=2).contains(links) || file.content.is_none()
            || present.iter().filter(|(other,_)|other.identity==file.identity).count() as u64!=*links
            || present.iter().any(|(other,other_links)|other.identity==file.identity
                && (other.length!=file.length || other.content!=file.content || other_links!=links)) {
            return (BAD,"MISMATCH");
        }
    }
    let old=|slot:&Slot|match slot {Slot::Present{file,..}=>!file.directory
        && file.content.as_deref()==Some(plan.old_digest.as_str()) && file.length==plan.old_length
        && ContentId::hash(format!("inode:{}:{}",file.identity.0,file.identity.1).as_bytes())==plan.old_physical,_=>false};
    let new=|slot:&Slot|match slot {Slot::Present{file,..}=>!file.directory
        && file.content.as_deref()==Some(plan.new_digest.as_str()) && file.length==plan.new_length
        && ContentId::hash(format!("inode:{}:{}",file.identity.0,file.identity.1).as_bytes())!=plan.old_physical,_=>false};
    let one=|slot:&Slot|matches!(slot,Slot::Present{links:1,..});
    let absent=|slot:&Slot|matches!(slot,Slot::Absent);
    let pair=|left:&Slot,right:&Slot|match (left,right){
        (Slot::Present{file:a,links:2},Slot::Present{file:b,links:2})=>a.identity==b.identity,
        _=>false};
    let candidate=present.iter().find(|(file,_)|file.content.as_deref()==Some(plan.new_digest.as_str())
        && file.length==plan.new_length).map(|(file,_)|file.identity);
    let binding=match (plan.new_file_key,candidate) {
        (Some(expected),Some(actual)) if expected==actual=>"VALIDATED_PHASE2_KEY_MATCH",
        (Some(_),_)=>return (BAD,"MISMATCH"),
        (None,Some(_))=>"CONTENT_ONLY_NEW_CANDIDATE",
        (None,None)=>"NO_NEW_FILE_OBSERVED",
    };
    // Only the actual held-parent user name may be the selected public path.
    if let Slot::Present{file,..}=&slots.user {if file.path!=plan.path.as_str(){return (BAD,"MISMATCH");}}
    let classification=if old(&slots.user) && one(&slots.user) && absent(&slots.backup) && absent(&slots.scratch) {
        "FRESH_OLD_ONLY_NO_BACKUP_OBSERVED"
    } else if old(&slots.user) && old(&slots.backup) && pair(&slots.user,&slots.backup) && absent(&slots.scratch) {
        "FRESH_OLD_AND_PREIMAGE_PAIR_OBSERVED"
    } else if old(&slots.user) && old(&slots.backup) && pair(&slots.user,&slots.backup) && new(&slots.scratch) && one(&slots.scratch) {
        "FRESH_OLD_PAIR_AND_NEW_SCRATCH_OBSERVED"
    } else if new(&slots.user) && one(&slots.user) && old(&slots.backup) && old(&slots.scratch) && pair(&slots.backup,&slots.scratch) {
        "FRESH_NEW_USER_AND_OLD_PAIR_OBSERVED"
    } else if new(&slots.user) && one(&slots.user) && old(&slots.backup) && one(&slots.backup) && absent(&slots.scratch) {
        "FRESH_NEW_USER_AND_PREIMAGE_OBSERVED"
    } else {BAD};
    // A real Phase2 prefix constrains the current descriptive shape. The
    // original writer linked/synced the permanent backup before phase0;
    // staging follows phase1 and exchange/release follow phase2. A syscall
    // may have run after the last committed phase, but never an earlier one.
    // Zero phases and legacy Phase1 do not establish this Android ordering.
    if plan.phase_version==Some(2) {
        let compatible=match plan.phase_count {
            0=>true,
            1=>classification=="FRESH_OLD_AND_PREIMAGE_PAIR_OBSERVED",
            2=>matches!(classification,"FRESH_OLD_AND_PREIMAGE_PAIR_OBSERVED"
                |"FRESH_OLD_PAIR_AND_NEW_SCRATCH_OBSERVED"),
            3=>matches!(classification,"FRESH_OLD_PAIR_AND_NEW_SCRATCH_OBSERVED"
                |"FRESH_NEW_USER_AND_OLD_PAIR_OBSERVED"|"FRESH_NEW_USER_AND_PREIMAGE_OBSERVED"),
            4=>classification=="FRESH_NEW_USER_AND_PREIMAGE_OBSERVED",
            _=>false,
        };
        if !compatible{return (BAD,"MISMATCH");}
    }
    (classification,binding)
}

impl AndroidOriginalJournal {
    /// Fresh exact-slot native observation, separate from the frozen SQL-only
    /// diagnostic. The caller owns the same graph through its once-close.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_replacement_pending_native_on_original(sqlite:&mut AndroidJournalSqlite,
        space:&SpaceId,attempt:&sync_extend_core_model::EntryId,digest:&ContentId,
        path:&sync_extend_core_model::PortablePath,maximum:usize,deadline:Instant,
        captured:&mut Option<serde_json::Value>,scope_mismatch:&mut bool)->Result<()> {
        use crate::history_reservation::replace_pending as reader;
        let remaining=deadline.saturating_duration_since(Instant::now());
        if remaining<=Duration::from_secs(5) || remaining>Duration::from_secs(600) {
            return Err(JournalError::Invariant("Android native observation original finite deadline"));
        }
        let work_end=deadline.checked_sub(Duration::from_secs(5)).expect("admitted original close reserve");
        let mut before=None;
        let before_result=sqlite.with_work_io(work_end,false,|primary,cas| {
            crate::JournalBackupImage::with_original_inspection_deadline(work_end,|| {
                let result=reader::read_native_observation_pair(primary,cas,space,attempt,digest,path,maximum,work_end,&mut before);
                if let Some(snapshot)=before.as_ref(){*captured=Some(snapshot.safe_facts());}
                if let Err(error)=&result{*scope_mismatch=reader::reentry_scope_mismatch(error);}
                result
            }).map_err(io::Error::other)
        }).map_err(JournalError::from);
        before_result?;
        let before=before.ok_or(JournalError::Invariant("Android native observation before snapshot absent"))?;
        let Some(plan)=before.plan.as_ref() else {
            if let Some(facts)=captured.as_mut(){facts["raw_generations_equal"]=true.into();}
            return Ok(()); // No matching KEY: no native observation is attempted.
        };
        let scope=sqlite.replacement_observation_scope();
        let scope_matches=scope.as_ref().is_some_and(|scope|native_observation_scope_matches(plan,scope));
        if let Some(facts)=captured.as_mut(){facts["native_scope_matches"]=scope_matches.into();}
        if !scope_matches {
            *scope_mismatch=true;
            if let Some(facts)=captured.as_mut(){facts["native_match"]="NATIVE_SCOPE_MISMATCH_OR_UNRESOLVED".into();}
            return Err(JournalError::Invariant("Android pending inspection explicit scope mismatch"));
        }
        let name=path.as_str().rsplit('/').next().ok_or(JournalError::Invariant("Android native observation selected component absent"))?;
        let native=sqlite.observe_replacement_slots(attempt.as_str(),name,work_end);
        // Pure latched getter even when the action poisoned the same graph.
        let slots=sqlite.replacement_slot_observations();
        if let Some(facts)=captured.as_mut(){facts["native_slots"]=native_slots_safe_value(&slots);}
        native.map_err(JournalError::from)?;
        if let Some(facts)=captured.as_mut(){facts["native_slots_stable"]=true.into();}
        if slots.scope!=scope || !slots.scope.as_ref().is_some_and(|scope|native_observation_scope_matches(plan,scope)) {
            *scope_mismatch=true;
            if let Some(facts)=captured.as_mut(){facts["native_scope_matches"]=false.into();facts["native_match"]="NATIVE_SCOPE_MISMATCH_OR_UNRESOLVED".into();}
            return Err(JournalError::Invariant("Android pending inspection explicit scope mismatch"));
        }
        let (classification,binding)=classify_native_observation(plan,&slots);
        if let Some(facts)=captured.as_mut(){facts["native_match"]=classification.into();facts["new_identity_binding"]=binding.into();}
        let mut after=None;
        let after_result=sqlite.with_work_io(work_end,false,|primary,cas| {
            crate::JournalBackupImage::with_original_inspection_deadline(work_end,|| {
                let result=reader::read_native_observation_pair(primary,cas,space,attempt,digest,path,maximum,work_end,&mut after);
                if let Err(error)=&result{*scope_mismatch=reader::reentry_scope_mismatch(error);}
                result
            }).map_err(io::Error::other)
        }).map_err(JournalError::from);
        // A semantic mismatch was already observed before the later SQL
        // collection. Keep it first if that collection/terminal also fails.
        let mut first=if classification=="NATIVE_SCOPE_MISMATCH_OR_UNRESOLVED" {
            Some(JournalError::Invariant("Android native observation semantic mismatch"))
        } else {None};
        let after_ok=after_result.is_ok();let mut later=Vec::new();
        if let Err(error)=after_result {if first.is_some(){later.push(error)}else{first=Some(error)}}
        let equal=after_ok && after.as_ref().is_some_and(|after|before.same_generation(after));
        if let Some(facts)=captured.as_mut(){facts["raw_generations_equal"]=equal.into();}
        if after_ok && (!equal || Instant::now()>=work_end) {
            let error=JournalError::Invariant("Android native observation original SQL generation changed");
            if first.is_some(){later.push(error)}else{first=Some(error)}
        }
        match first {Some(first) if !later.is_empty()=>Err(JournalError::Terminal{first:Box::new(first),later}),
            Some(first)=>Err(first),None=>Ok(())}
    }
}

mod directory;
pub use directory::{AndroidDirectoryJournal,AndroidDirectoryClose,AndroidDirectoryFailure,AndroidDirectoryProgress};
mod file_delete;
pub use file_delete::{AndroidFileDeleteJournal,AndroidFileDeleteClose,AndroidFileDeleteFailure,AndroidFileDeleteProgress};

mod file_copy;
pub use file_copy::{AndroidFileCopyJournal,AndroidFileCopyClose,AndroidFileCopyFailure,AndroidFileCopyProgress};