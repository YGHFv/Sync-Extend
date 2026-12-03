//! Consuming ordinary snapshot pruning under the actual original Journal.
//! This terminal retires one current snapshot reference set, not an immutable
//! source hold. It cannot write a generation frame or authorize CAS deletion.
use super::*;
use crate::{JournalStorageColumnValue, SnapshotPruning};
use sync_extend_core_model::ContentId;
use sync_extend_platform_fs::{UnixOriginalCloseAttempt, UnixOriginalResourceCloseFailure};

pub(super) fn pruning_sql(context: AuthContext<'_>) -> Authorization {
    match context.action {
        AuthAction::Insert { table_name: "snapshot_prunings" | "deletion_retention_clock" }
        | AuthAction::Update { table_name: "deletion_retention_clock", .. }
        | AuthAction::Delete { table_name: "snapshot_objects" }
            if context.database_name == Some("main") && context.accessor.is_none() => Authorization::Allow,
        _ => restricted(context),
    }
}

/// The actual same live Journal and original closed-member permits remain
/// owned here. No Clone/serde/public constructor or writable Journal escapes.
pub struct PrunedOriginalUnixSnapshot<'n> {
    pub(super) original: Option<OriginalUnixRestoredJournal<'n>>,
    pub(super) history: Option<OriginalUnixHistoryRetention<'n>>,
    pub(super) pruning: SnapshotPruning,
    pub(super) before: Vec<JournalStoredRow>,
    pub(super) after: Vec<JournalStoredRow>,
    pub(super) minimum_days: u32,
}
impl<'n> PrunedOriginalUnixSnapshot<'n> {
    pub fn pruning(&self) -> &SnapshotPruning { &self.pruning }
    pub fn before_rows(&self) -> &[JournalStoredRow] { &self.before }
    pub fn after_rows(&self) -> &[JournalStoredRow] { &self.after }
    pub fn before_rows_digest(&self) -> ContentId { local_commit::rows_digest(&self.before) }
    pub fn after_rows_digest(&self) -> ContentId { local_commit::rows_digest(&self.after) }
    /// Actual closure only. This does not create a source-retirement or
    /// next-generation permit from the descriptive pruning row.
    pub fn close_retaining(mut self) -> std::result::Result<
        ClosedOriginalUnixSnapshotPruning, OriginalUnixSnapshotPruningFailure<'n>,
    > {
        let mut history = self.history.take().expect("same original member custody retained");
        if let Err(error) = history.close_transferred_members() {
            return Err(OriginalUnixSnapshotPruningFailure { error, later_errors: Vec::new(),
                original: self.original.take(), history: Some(history), original_close: None,
                member_close: None, actual_closed_descriptors: 0 });
        }
        let original = self.original.take().expect("same native pruning Journal retained");
        match original.close_retaining() {
            Ok(closed) => {
                let mut close = UnixOriginalCloseAttempt::new();
                close.append_result(Ok(closed));
                history.append_closed_prefix(&mut close);
                match close.finish() {
                    Ok(resources) => Ok(ClosedOriginalUnixSnapshotPruning {
                        resources, pruning: self.pruning,
                        before: local_commit::rows_digest(&self.before), after: local_commit::rows_digest(&self.after),
                    }),
                    Err(failure) => {
                        let (error, failure) = failure.into_error_pair();
                        Err(OriginalUnixSnapshotPruningFailure {
                            error: error.into(), later_errors: Vec::new(), original: None, history: Some(history),
                            original_close: None, member_close: Some(failure), actual_closed_descriptors: 0,
                        })
                    }
                }
            },
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                Err(OriginalUnixSnapshotPruningFailure {
                    error, later_errors: Vec::new(), original: None, history: Some(history),
                    original_close: Some(failure), member_close: None, actual_closed_descriptors: 0,
                })
            },
        }
    }
}

/// Opaque actual SQL/native terminal. Its descriptive digests cannot recreate
/// the old connection, source-family authority or any descriptor.
pub struct ClosedOriginalUnixSnapshotPruning {
    resources: ClosedUnixOriginalResources,
    pruning: SnapshotPruning,
    before: ContentId,
    after: ContentId,
}
impl ClosedOriginalUnixSnapshotPruning {
    pub fn pruning(&self) -> &SnapshotPruning { &self.pruning }
    pub fn before_rows_digest(&self) -> &ContentId { &self.before }
    pub fn after_rows_digest(&self) -> &ContentId { &self.after }
    pub fn actual_closed_descriptors(&self) -> usize { self.resources.actual_closed_descriptors() }
    pub fn into_resources(self) -> ClosedUnixOriginalResources { self.resources }
}

pub struct OriginalUnixSnapshotPruningFailure<'n> {
    pub error: JournalError,
    pub later_errors: Vec<JournalError>,
    original: Option<OriginalUnixRestoredJournal<'n>>,
    history: Option<OriginalUnixHistoryRetention<'n>>,
    original_close: Option<OriginalUnixRestoredJournalFailure<'n>>,
    member_close: Option<UnixOriginalResourceCloseFailure>,
    actual_closed_descriptors: usize,
}
impl std::fmt::Debug for OriginalUnixSnapshotPruningFailure<'_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("OriginalUnixSnapshotPruningFailure")
            .field("error", &self.error).field("later_errors", &self.later_errors)
            .field("actual_closed_descriptors", &self.actual_closed_descriptors())
            .field("has_retained_originals", &self.has_retained_originals()).finish()
    }
}
impl OriginalUnixSnapshotPruningFailure<'_> {
    pub fn into_error_pair(mut self) -> (JournalError, Self) {
        let first = std::mem::replace(&mut self.error, JournalError::Invariant("shared original pruning error retained"));
        let later = std::mem::take(&mut self.later_errors);
        let original = std::sync::Arc::new(if later.is_empty() { first } else {
            JournalError::Terminal { first: Box::new(first), later }
        });
        self.error = JournalError::SharedOriginal(std::sync::Arc::clone(&original));
        (JournalError::SharedOriginal(original), self)
    }
    pub fn actual_closed_descriptors(&self) -> usize {
        self.actual_closed_descriptors
            + self.history.as_ref().map_or(0, OriginalUnixHistoryRetention::actual_closed_descriptors)
            + self.original_close.as_ref().map_or(0, OriginalUnixRestoredJournalFailure::actual_closed_descriptors)
            + self.member_close.as_ref().map_or(0, |failure| failure.actual_closed_descriptors)
    }
    pub fn has_retained_originals(&self) -> bool {
        self.original.is_some()
            || self.history.as_ref().is_some_and(OriginalUnixHistoryRetention::has_retained_originals)
            || self.original_close.as_ref().is_some_and(OriginalUnixRestoredJournalFailure::has_retained_originals)
            || self.member_close.as_ref().is_some_and(|failure| failure.retained_parent_scopes() != 0)
    }
    pub fn pending_history_release(&self) -> bool {
        self.history.as_ref().is_some_and(|history| !history.is_released())
    }
    /// Retry only actual retained terminals. A caller that supplied an active
    /// history token must first recover that same live release owner; this
    /// failure never invents release SQL or a fresh time/VM allowance.
    pub fn close_remaining(mut self) -> Self {
        if self.pending_history_release() {
            // A pruning call supplied with an active/partially failed token
            // cannot invent release SQL. It can still drain those very same
            // native children while leaving every persisted SQL pin active.
            // This cleanup needs no replacement observation/time allowance.
            self.later_errors.push(JournalError::Invariant("pruning failure keeps the active SQL pin while closing original native children"));
            if let Some(history)=self.history.as_mut(){
                if let Err(error)=history.close_failed_transfer_members(){self.later_errors.push(error);}
                if history.has_retained_originals(){return self;}
            }
        }
        if let Some(history) = self.history.as_mut() {
            if let Err(error) = history.close_transferred_members() { self.later_errors.push(error); }
            if history.has_retained_originals() { return self; }
        }
        if let Some(original) = self.original.take() {
            match original.close_retaining() {
                Ok(closed) => self.actual_closed_descriptors += closed.actual_closed_descriptors(),
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    self.later_errors.push(error); self.original_close = Some(failure);
                },
            }
        } else if let Some(failure) = self.original_close.take() {
            self.original_close = Some(failure.close_remaining());
        }
        if let Some(failure) = self.member_close.take() { self.member_close = Some(failure.close_remaining()); }
        // History contains only original successful member-close permits here.
        // It remains owned, so a SQL/native error can never be promoted to Ok.
        self
    }
}
impl Drop for OriginalUnixSnapshotPruningFailure<'_> {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() { let _ = Box::leak(Box::new(original)); }
        if let Some(history) = self.history.take() { let _ = Box::leak(Box::new(history)); }
        if let Some(failure) = self.original_close.take() { let _ = Box::leak(Box::new(failure)); }
        if let Some(failure) = self.member_close.take() { failure.retain_until_process_exit(); }
    }
}

impl<'n> OriginalUnixRestoredJournal<'n> {
    pub fn verify_retirement_target(&mut self, intent: &SnapshotPruning, minimum_days: u32) -> Result<()> {
        self.check_execution()?;
        let bounds = self.bounds;
        let budget = self.original_retention_control_budget()?;
        budget.with_scope(|| {
            let call = local_commit::LocalCall::begin_with(
                self.journal.as_mut().ok_or(JournalError::Invariant("retirement preflight Journal absent"))?, bounds, pruning_sql)?;
            let checked = (|| -> Result<()> {
                let tx = Transaction::new_unchecked(&call.journal.connection, TransactionBehavior::Immediate)?;
                let prior = self.recovery.as_ref().and_then(|prefix| prefix.pruning.as_ref().map(|(pruning, _, _)| pruning));
                let result = crate::snapshot_pruning::require_pruning_protections(call.journal, prior.unwrap_or(intent), minimum_days, bounds.capacity.max_rows as usize, prior.is_some());
                finish_journal_result(result.map(|_| ()), [tx.rollback().map_err(JournalError::from)])
            })();
            call.finish(checked)?;
            budget.check()
        })
    }
    /// Consume this actual Journal and its already released original members
    /// into one new ordinary snapshot-pruning transaction. The existing real
    /// policy/clock/causal/current/pending-owner checks run inside IMMEDIATE.
    /// Immutable native source holds and all source bytes remain unchanged.
    pub fn prune_original_snapshot(
        mut self, history: OriginalUnixHistoryRetention<'n>, intent: SnapshotPruning, minimum_days: u32,
    ) -> std::result::Result<PrunedOriginalUnixSnapshot<'n>, OriginalUnixSnapshotPruningFailure<'n>> {
        let result = (|| -> Result<_> {
            let budget = self.original_retention_control_budget()?;
            budget.with_scope(|| -> Result<_> {
                self.verify()?;
                self.poisoned = true;
                if intent.space_id != self.space { return Err(JournalError::Invariant("native pruning space differs")); }
                let loan = self.io.as_ref().ok_or(JournalError::Invariant("native pruning IO absent"))?.session_loan()?;
                history.verify_snapshot_pruning_custody(&loan)?;
                let mapping = history.snapshot_pruning_mapping();
                if mapping.retirement_request.as_ref().is_some_and(|request| request.snapshot != intent.snapshot_id || request.minimum_days != minimum_days) {
                    return Err(JournalError::Invariant("retirement target differs from original request"));
                }
                let journal = self.journal.as_ref().ok_or(JournalError::Invariant("native pruning Journal absent"))?;
                let record = crate::unix_recovered_retention::audit(&journal.connection)?.into_iter()
                    .find(|record| record.mapping == *mapping)
                    .ok_or(JournalError::Invariant("native pruning exact retained mapping absent"))?;
                if record.release.is_none() { return Err(JournalError::Invariant("native pruning actual release absent")); }
                if let Some((pruning, before, after)) = self.recovery.as_mut().and_then(|prefix| prefix.pruning.take()) {
                    if pruning.snapshot_id != intent.snapshot_id || pruning.baseline_root != intent.baseline_root {
                        return Err(JournalError::Invariant("recovered pruning target differs"));
                    }
                    return Ok((pruning, before, after));
                }
                for row in self.expected.iter().filter(|row| row.table() == "snapshot_objects"
                    && row.primary_key().first().map(String::as_str) == Some(intent.snapshot_id.as_str())) {
                    let id = row.columns().iter().find(|column| column.name == "content_id")
                        .ok_or(JournalError::Invariant("native pruning content column absent"))?;
                    let JournalStorageColumnValue::Text(id) = &id.value else {
                        return Err(JournalError::Invariant("native pruning content column type"));
                    };
                    let id: ContentId = id.parse()?;
                    if !mapping.pins.contains_key(&id) {
                        return Err(JournalError::Invariant("native pruning snapshot lacks actual original member custody"));
                    }
                }
                drop(loan);
                self.require_snapshot_pruning_physical(&intent, minimum_days)?;
                budget.check()?;
                let call = local_commit::LocalCall::begin_with(
                    self.journal.as_mut().expect("same native pruning Journal"), self.bounds, pruning_sql)?;
                let applied = call.journal.prune_snapshot_with_original_rows(
                    &intent, self.bounds.max_entries, minimum_days, Some(self.bounds.capacity), Some(&self.expected), true);
                let (pruning, before, after) = call.finish(applied)?;
                if before != self.expected || before.is_empty() || after.is_empty()
                    || local_commit::rows_digest(&before) == local_commit::rows_digest(&after)
                { return Err(JournalError::Invariant("native pruning actual complete transaction rows differ")); }
                let actual = self.audit_rows()?;
                if actual != after { return Err(JournalError::Invariant("native pruning post-commit complete rows differ")); }
                let loan = self.io.as_ref().expect("same actual pruning IO").session_loan()?;
                history.verify_snapshot_pruning_custody(&loan)?;
                budget.check()?;
                Ok((pruning, before, after))
            })
        })();
        match result {
            Ok((pruning, before, after)) => {
                if self.recovery.as_ref().is_none_or(|prefix| prefix.retirement.is_none()) { self.expected = after.clone(); }
                self.poisoned = false;
                Ok(PrunedOriginalUnixSnapshot { original: Some(self), history: Some(history), pruning, before, after, minimum_days })
            },
            Err(error) => {
                self.poisoned = true;
                Err(OriginalUnixSnapshotPruningFailure {
                    error, later_errors: Vec::new(), original: Some(self), history: Some(history),
                    original_close: None, member_close: None, actual_closed_descriptors: 0,
                })
            },
        }
    }
}
