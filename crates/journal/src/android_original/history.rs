//! A complete callable original-FD generation -> namespace -> history bridge.
//! All effects stay with the original business owner, including on unwind.
use super::{AndroidOriginalJournal, view};
use crate::{JournalError, Result, LocalHistoryCommitReceipt, OriginalLocalHistoryReservation,
    OriginalNativePhaseChain};
use std::{io, sync::Arc, time::{Instant, Duration}};
use sync_extend_core_model::{ContentId, EntryId, Manifest, Operation, PortablePath, SnapshotId,
    persisted_rename::RenameObservationMap};
use sync_extend_platform_fs::{AndroidTargetCreator, AndroidTargetCreatorFacts};

/// A failed/pending call does not prove rollback or absence. Only Confirmed
/// records a successful actual shared SQL COMMIT, before outer loan checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AndroidHistorySqlOutcome { #[default] NotCalled, CalledNotConfirmed, Confirmed }

#[derive(Debug, Clone, Default)]
pub struct AndroidHistoryTransactionProgress {
    pub generation: Option<EntryId>,
    pub reservation: AndroidHistorySqlOutcome,
    pub phases_committed: u32,
    pub creator: AndroidTargetCreatorFacts,
    pub observed_target: Option<AndroidTargetCreator>,
    pub history: AndroidHistorySqlOutcome,
}

#[derive(Debug)]
pub struct AndroidHistoryTransactionFailure {
    pub error: JournalError,
    pub progress: AndroidHistoryTransactionProgress,
}

/// Descriptive history completion only. No Ready/HTTP/native-write issuer.
#[derive(Debug)]
pub struct AndroidHistoryTransactionReceipt {
    generation: EntryId,
    snapshot: SnapshotId,
    history_evidence: ContentId,
}
impl AndroidHistoryTransactionReceipt {
    pub fn generation(&self) -> &EntryId { &self.generation }
    pub fn snapshot(&self) -> &SnapshotId { &self.snapshot }
    pub fn history_evidence(&self) -> &ContentId { &self.history_evidence }
}

pub(super) struct AndroidHistoryAttempt {
    pub(super) progress: AndroidHistoryTransactionProgress,
    reservation: Option<OriginalLocalHistoryReservation>,
    history: Option<LocalHistoryCommitReceipt>,
    phase_chain: Option<OriginalNativePhaseChain>,
    pending_intent: Option<String>,
}
impl AndroidHistoryAttempt {
    fn new() -> Self { Self { progress: Default::default(), reservation: None, history: None, phase_chain: None, pending_intent: None } }
    pub(super) fn reservation_json(&self) -> Option<&str> {
        self.reservation.as_ref().map(|r| r.exact_json()).or(self.pending_intent.as_deref())
    }
    pub(super) fn committed_history(&self) -> Option<&LocalHistoryCommitReceipt> { self.history.as_ref() }
    pub(super) fn phase_chain(&self) -> Option<&OriginalNativePhaseChain> { self.phase_chain.as_ref() }
}

impl AndroidOriginalJournal {
    /// Historical recovery evidence remains readable even after the owner is
    /// poisoned; it never recreates an issuer or authorizes another attempt.
    pub fn history_transaction_progress(&self) -> Option<&AndroidHistoryTransactionProgress> {
        self.history_attempt.as_ref().map(|attempt| &attempt.progress)
    }
    pub fn history_transaction_intent(&self) -> Option<&str> {
        self.history_attempt.as_ref().and_then(AndroidHistoryAttempt::reservation_json)
    }
    pub fn history_transaction_committed_history(&self) -> Option<&LocalHistoryCommitReceipt> {
        self.history_attempt.as_ref().and_then(AndroidHistoryAttempt::committed_history)
    }
    pub fn history_transaction_phase_chain(&self) -> Option<&OriginalNativePhaseChain> {
        self.history_attempt.as_ref().and_then(AndroidHistoryAttempt::phase_chain)
    }

    /// Reserve the exact generation/history plan durably, stage from the actual
    /// original CAS, link once into the held absent target slot, fsync its parent,
    /// persist actual phase evidence and commit history/refs atomically through
    /// the existing shared SQL. Caller supplies the logical CREATE plan only.
    ///
    /// One attempt per actual owner, no retry/adoption/HTTP integration. Existing
    /// target staging APIs must not have touched this creator before this call.
    #[allow(clippy::too_many_arguments)]
    pub fn create_target_with_history(&mut self, baseline: &Manifest, planned: &Manifest,
        operations: &[Operation], timestamp: u64, planned_observations: &RenameObservationMap,
        future_path: &PortablePath) -> std::result::Result<AndroidHistoryTransactionReceipt, AndroidHistoryTransactionFailure> {
        if self.first.is_some() || self.construction.is_none() || self.history_attempt.is_some() {
            return Err(AndroidHistoryTransactionFailure { error: JournalError::Invariant("Android original generation already attempted or owner failed"),
                progress: self.history_attempt.as_ref().map(|a| a.progress.clone()).unwrap_or_default() });
        }
        // Install custody before loan/callback/unwind. No local Some(token) may
        // be dropped when a successful SQL/IO action fails its outer verification.
        self.history_attempt = Some(AndroidHistoryAttempt::new());
        let attempt = self.history_attempt.as_mut().expect("installed original attempt");
        let issuer: Arc<()> = self.history_issuer.clone();
        let maximum = self.maximum;
        let work_end = self.deadline.checked_sub(Duration::from_secs(5)).unwrap_or(self.deadline);
        let result = self.sqlite.as_mut().expect("same original pair").with_cas_work_io(work_end, |primary, cas, actor| {
            crate::JournalBackupImage::with_original_inspection_deadline(work_end, || -> Result<AndroidHistoryTransactionReceipt> {
                let actual = actor.empty_target_lineage()?;
                let content: ContentId = actual.content_id.parse()?;
                let root_identity = ContentId::hash(format!("inode:{}:{}", actual.root.0, actual.root.1).as_bytes());
                if planned_observations.scope.local_root_identity != root_identity {
                    return Err(JournalError::Invariant("Android observations do not bind original worktree root"));
                }
                // This graph's actual root is fixed; do not adopt a foreign
                // database worktree string, even if a manifest was forged for it.
                if view(primary).audited_state("worktree")?.as_deref() != Some("/data/adb/sync-extend-native/worktree") {
                    return Err(JournalError::Invariant("Android original Journal worktree differs"));
                }
                view(cas).require_cas_access(&content)?;
                attempt.progress.reservation = AndroidHistorySqlOutcome::CalledNotConfirmed;
                let reservation = crate::history_reservation::reserve_on_original(primary, &issuer, maximum,
                    baseline, planned, operations, timestamp, planned_observations, future_path, maximum, 4,
                    Some(crate::history_reservation::android::lineage(&actual)?), Some(&mut attempt.pending_intent))?;
                attempt.progress.generation = Some(reservation.attempt().clone());
                attempt.reservation = Some(reservation);
                attempt.progress.reservation = AndroidHistorySqlOutcome::Confirmed;
                let reservation = attempt.reservation.as_ref().expect("durable original reservation");
                // Prove the CAS extra observes the committed original intent.
                if view(cas).audited_state(crate::history_reservation::KEY)?.as_deref() != Some(reservation.exact_json()) {
                    return Err(JournalError::Invariant("original CAS did not observe durable generation intent"));
                }
                for sequence in 0..=2 {
                    // Each actual prewrite sample must still be the original
                    // completely empty creator, not merely caller metadata.
                    if actor.empty_target_lineage()? != actual {
                        return Err(JournalError::Invariant("original empty creator changed before staging"));
                    }
                    crate::history_reservation::android::append(primary, &issuer, maximum, reservation, sequence, &actual, None)?;
                    attempt.progress.phases_committed = sequence + 1;
                }
                // The held CAS extra's read lease fences the entire target copy
                // and link. Original cas/cas-access locks are held too. No graph
                // RefCell loan is held across any SQLite call.
                let mut lease = rusqlite::Transaction::new_unchecked(cas, rusqlite::TransactionBehavior::Deferred)?;
                lease.set_drop_behavior(rusqlite::DropBehavior::Ignore);
                let native: Result<()> = (|| {
                    view(&lease).require_cas_access(&content)?;
                    let staged = actor.stage_target_from_cas();
                    attempt.progress.creator = actor.target_creator_facts();
                    attempt.progress.observed_target = actor.observed_target_creator();
                    staged?;
                    let published = actor.publish_target();
                    attempt.progress.creator = actor.target_creator_facts();
                    attempt.progress.observed_target = actor.observed_target_creator();
                    published?;
                    view(&lease).require_cas_access(&content)?;
                    Ok(())
                })();
                let terminal = lease.rollback().map_err(JournalError::from);
                match (native, terminal) {
                    (Err(first), Err(later)) => return Err(JournalError::Terminal { first: Box::new(first), later: vec![later] }),
                    (Err(first), _) => return Err(first),
                    (_, Err(error)) => return Err(error),
                    _ => {}
                }
                let published = attempt.progress.observed_target.as_ref().ok_or(JournalError::Invariant("actual target publication absent"))?;
                crate::history_reservation::android::append(primary, &issuer, maximum, reservation, 3, &actual,
                    Some((published, attempt.progress.creator)))?;
                attempt.progress.phases_committed = 4;
                let mut observations = planned_observations.clone();
                let target = observations.entries.iter_mut().find(|record| record.observed.path == *future_path)
                    .ok_or(JournalError::Invariant("planned CREATE observation absent"))?;
                target.observed.physical_identity = ContentId::hash(format!("inode:{}:{}", published.identity().0, published.identity().1).as_bytes());
                if !target.observed.single_link { return Err(JournalError::Invariant("Android final target requires one actual link")); }
                attempt.progress.history = AndroidHistorySqlOutcome::CalledNotConfirmed;
                let (history, chain) = crate::history_reservation::commit_on_original(primary, &issuer, maximum,
                    Some(&baseline.root()?), planned, operations, timestamp, Some((&observations, maximum)), Some(reservation))?;
                // Capture actual committed receipt before every trailing audit.
                let receipt = AndroidHistoryTransactionReceipt { generation: reservation.attempt().clone(),
                    snapshot: history.snapshot().clone(), history_evidence: history.evidence_digest().clone() };
                attempt.history = Some(history);
                attempt.phase_chain = chain;
                attempt.progress.history = AndroidHistorySqlOutcome::Confirmed;
                if attempt.phase_chain.is_none() || view(cas).audited_state(crate::history_reservation::KEY)?.is_some()
                    || view(cas).current(&planned.space_id)?.as_ref() != Some(planned) || Instant::now() >= work_end {
                    return Err(JournalError::Invariant("Android history committed but original terminal audit failed"));
                }
                Ok(receipt)
            }).map_err(io::Error::other)
        });
        result.map_err(|error| {
            let error = self.note(error.into());
            AndroidHistoryTransactionFailure { error, progress: self.history_attempt.as_ref().expect("retained original attempt").progress.clone() }
        })
    }
}
