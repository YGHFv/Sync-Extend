//! Bounded metadata observations borrow the same original connection. These
//! owned values contain neither a SQL callback nor a native opening right.
use super::*;
use sync_extend_core_model::{operation_batch::OperationBatch, DeviceId};
use sync_extend_core_model::{ContentId, Operation};
use sync_extend_platform_fs::{OriginalUnixSqliteSessionBinding, SealedUnixNativeFile};
use crate::ReceiveOutcome;
use serde::{Deserialize, Serialize};

/// Describes an operation admitted by this same live IO session. Neither this
/// receipt nor a decoded copy can recreate the nonserializable native binding.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MetadataIntent {
    pub(super) tag: String,
    pub(super) space: sync_extend_core_model::SpaceId,
    pub(super) keys: [(u64, u64, u32); 7],
    pub(super) turn: u32,
    pub(super) before: ContentId,
    pub(super) after: ContentId,
    pub(super) operation: sync_extend_core_model::OperationId,
    pub(super) input: ContentId,
    pub(super) bytes: u64,
    pub(super) outcome: String,
}
pub(super) fn decode_intent(bytes: &[u8]) -> Result<MetadataIntent> {
    if bytes.len() > 4096 { return Err(JournalError::Invariant("Unix metadata intent bounded decode")); }
    Ok(serde_json::from_slice(bytes)?)
}

pub struct PreparedOriginalUnixMetadataReceive {
    binding: OriginalUnixSqliteSessionBinding,
    before: ContentId,
    after: ContentId,
    root: sync_extend_core_model::SnapshotId,
    turn: u32,
    operation: Operation,
    outcome: ReceiveOutcome,
    intent: Vec<u8>,
    transition: super::ordered::OriginalUnixTransitionRecord,
    maximum_storage_entries: usize,
}
impl PreparedOriginalUnixMetadataReceive {
    pub fn durable_intent_bytes(&self) -> &[u8] { &self.intent }
    pub fn outcome(&self) -> ReceiveOutcome { self.outcome }
}

fn receive_sql(context: AuthContext<'_>) -> Authorization {
    match context.action {
        AuthAction::Insert { table_name: "operations" | "receive_cursors" }
            if context.database_name == Some("main") => Authorization::Allow,
        AuthAction::Update { table_name: "operations", column_name: "state" }
        | AuthAction::Update { table_name: "receive_cursors", column_name: "contiguous_seq" }
            if context.database_name == Some("main") => Authorization::Allow,
        _ => restricted(context),
    }
}

/// Explicitly closes the memory-only planner. A failed close keeps its exact
/// registered callbacks; it never substitutes another database connection.
pub(super) struct Memory(pub(super) Option<rusqlite::Connection>);
impl Memory {
    pub(super) fn close<T>(mut self, result: Result<T>) -> Result<T> {
        close_prepared_connection(self.0.take().expect("same owned memory").into(), result)
    }
}
impl Drop for Memory {
    fn drop(&mut self) {
        if let Some(original) = self.0.take() {
            drop(super::planner_close::PlannerMemory::from_owner(original.into()));
        }
    }
}
pub(super) struct Planner(pub(super) Option<Journal>);
impl Planner {
    pub(super) fn close<T>(mut self, result: Result<T>) -> Result<T> {
        super::planner_close::PlannerMemory::from_journal(self.0.take().expect("same owned planner")).finish(result)
    }
}
impl Drop for Planner {
    fn drop(&mut self) {
        if let Some(original) = self.0.take() {
            drop(super::planner_close::PlannerMemory::from_journal(original));
        }
    }
}

pub(super) fn close_prepared_connection<T>(connection: crate::journal_connection_owner::JournalConnectionOwner,
    work: Result<T>) -> Result<T> {
    super::planner_close::PlannerMemory::from_owner(connection).finish(work)
}

pub(super) fn planning_rows(journal: &Journal, space: &sync_extend_core_model::SpaceId,
    bounds: NodeInspectionBounds, charge: &mut planner::PlannerCharge) -> Result<Vec<JournalStoredRow>> {
    let read = Transaction::new_unchecked(&journal.connection, TransactionBehavior::Deferred)?;
    let rows = crate::backup_image::audit_archived_capacity(&read, space, bounds).and_then(|audited| {
        charge.audited(&audited.rows)?;
        Ok(audited.rows)
    });
    finish_journal_result(rows, [read.rollback().map_err(JournalError::from)])
}

impl<'namespace> OriginalUnixRestoredJournal<'namespace> {
    pub fn prepare_metadata_receive(&mut self, operation: &Operation, maximum_storage_entries: usize) -> Result<PreparedOriginalUnixMetadataReceive> {
        let started = Instant::now();
        self.verify()?;
        operation.validate()?;
        if operation.payload.space_id != self.space || self.next_local_turn >= 4096
            || maximum_storage_entries == 0 || maximum_storage_entries > sync_extend_core_model::limits::MAX_ENTRIES {
            return Err(JournalError::Invariant("original Unix metadata input scope"));
        }
        let (input, bytes) = crate::backup_image::native_history_persistence::bounded_digest(operation, 1024 * 1024)?;
        let before = local_commit::rows_digest(&self.expected);
        let space = self.space.clone();
        let bounds = self.bounds;
        let (before, after, root, outcome) = self.plan_original(maximum_storage_entries, |planner, charge| {
            let before = before.clone();
            let planned_before = planning_rows(planner, &space, bounds, charge)?;
            if before != local_commit::rows_digest(&planned_before) {
                return Err(JournalError::Invariant("Unix metadata planner exact before"));
            }
            let root = planner.current(&space)?.ok_or(JournalError::Invariant("Unix metadata current manifest absent"))?.root()?;
            charge.reserve_archived(bounds, 2)?;
            let outcome = planner.receive_archived_metadata(operation, bounds)?;
            let planned_after = planning_rows(planner, &space, bounds, charge)?;
            let after = local_commit::rows_digest(&planned_after);
            if (outcome == ReceiveOutcome::Duplicate) != (before == after)
                || planner.current(&space)?.ok_or(JournalError::Invariant("Unix metadata current manifest lost"))?.root()? != root {
                return Err(JournalError::Invariant("Unix metadata duplicate exact rows"));
            }
            Ok((before, after, root, outcome))
        })?;
        let loan = self.io.as_ref().expect("same original IO").session_loan()?;
        let intent = serde_json::to_vec(&MetadataIntent {
            tag: "sync-extend.original-unix-metadata-intent.v2".into(), space: self.space.clone(),
            keys: loan.observed_keys()?.map(|key| (key.device, key.inode, key.uid)), turn: self.next_local_turn,
            before: before.clone(), after: after.clone(), operation: operation.op_id.clone(), input, bytes,
            outcome: match outcome { ReceiveOutcome::Duplicate => "duplicate", ReceiveOutcome::Pending => "pending", ReceiveOutcome::Received => "received" }.into(),
        })?;
        if intent.len() > 4096 || started.elapsed() >= self.bounds.max_query_time {
            return Err(JournalError::Invariant("Unix metadata preparation bound"));
        }
        let binding = loan.binding()?;
        let transition = self.reserve_transition(super::ordered::OriginalUnixTransitionInput::Receive {
            operation: operation.op_id.clone(), outcome: match outcome {
                ReceiveOutcome::Duplicate => "duplicate", ReceiveOutcome::Pending => "pending", ReceiveOutcome::Received => "received",
            }.into(),
        }, &intent)?;
        let prepared = PreparedOriginalUnixMetadataReceive { binding, before, after, root,
            turn: self.next_local_turn, operation: operation.clone(), outcome, intent, transition,
            maximum_storage_entries: self.bounds.max_entries.min(maximum_storage_entries) };
        self.verify()?;
        Ok(prepared)
    }

    /// Exact duplicates require no creator and consume no ordered turn.
    pub fn receive_prepared_metadata(&mut self, prepared: PreparedOriginalUnixMetadataReceive,
        intent: Option<&SealedUnixNativeFile<'_>>) -> Result<ReceiveOutcome> {
        self.receive_prepared_metadata_inner(prepared, intent)
    }

    /// This nonduplicate loan starts only after the actual native receive has
    /// matched every planned row. It exposes no SQL or subsequent receive, and
    /// does not acknowledge the receive until the original receipt is sealed.
    pub fn receive_prepared_metadata_scoped<'owner>(&'owner mut self,
        prepared: PreparedOriginalUnixMetadataReceive, intent: &SealedUnixNativeFile<'_>)
        -> Result<OriginalUnixCommittedReceive<'owner, 'namespace>> {
        if prepared.outcome == ReceiveOutcome::Duplicate {
            return Err(JournalError::Invariant("Unix duplicate cannot create a committed receive loan"));
        }
        let root = prepared.root.clone();
        let outcome = self.receive_prepared_metadata_inner(prepared, Some(intent))?;
        let rows = local_commit::rows_digest(&self.expected);
        let turn = self.next_local_turn;
        Ok(OriginalUnixCommittedReceive { owner: self, root, rows, turn, outcome, finished: false })
    }

    fn receive_prepared_metadata_inner(&mut self, prepared: PreparedOriginalUnixMetadataReceive,
        intent: Option<&SealedUnixNativeFile<'_>>) -> Result<ReceiveOutcome> {
        self.verify()?;
        let loan = self.io.as_ref().expect("same original IO").session_loan()?;
        loan.verify_binding(&prepared.binding)?;
        if prepared.turn != self.next_local_turn || local_commit::rows_digest(&self.expected) != prepared.before {
            return Err(JournalError::Invariant("Unix metadata prepared baseline changed"));
        }
        if prepared.outcome == ReceiveOutcome::Duplicate {
            if intent.is_some() || prepared.before != prepared.after {
                return Err(JournalError::Invariant("Unix duplicate cannot consume intent"));
            }
            return Ok(ReceiveOutcome::Duplicate);
        }
        let intent = intent.ok_or(JournalError::Invariant("Unix metadata original sealed intent required"))?;
        loan.verify_durable_intent(intent, &prepared.intent)?;
        self.poisoned = true;
        let journal = self.journal.as_mut().expect("same original Journal");
        journal.set_max_storage_entries(journal.max_storage_entries().min(prepared.maximum_storage_entries))?;
        let call = local_commit::LocalCall::begin_with(journal, self.bounds, receive_sql)?;
        let result = call.journal.receive_original_metadata(&prepared.operation, self.bounds);
        let outcome = call.finish(result)?;
        let actual = self.audit_rows()?;
        if outcome != prepared.outcome || local_commit::rows_digest(&actual) != prepared.after {
            return Err(JournalError::Invariant("Unix metadata exact planned native result"));
        }
        self.io.as_ref().expect("same original IO").session_loan()?.verify_durable_intent(intent, &prepared.intent)?;
        self.complete_transition(prepared.transition, &actual)?;
        self.expected = actual;
        self.next_local_turn += 1;
        self.poisoned = false;
        Ok(outcome)
    }

    pub fn original_metadata_device(&mut self) -> Result<DeviceId> {
        self.verify()?;
        let call = OriginalInspectionCall::begin(
            &mut self.journal.as_mut().expect("verified original Journal").connection,
            self.bounds,
        )?;
        let identity = (|| {
            let view = JournalReadView { connection: &call.connection, dav_read_charge_cache: None };
            if view.state("space_id")?.as_deref() != Some(self.space.as_str()) {
                return Err(JournalError::Invariant("original Unix metadata exact space"));
            }
            view.state("device_id")?.ok_or(JournalError::Invariant("original Unix metadata device absent"))?
                .parse().map_err(Into::into)
        })();
        let device = call.finish(identity)?;
        self.verify()?;
        Ok(device)
    }

    pub fn original_metadata_cursor(&mut self, device: &DeviceId) -> Result<u64> {
        self.verify()?;
        let call = OriginalInspectionCall::begin(
            &mut self.journal.as_mut().expect("verified original Journal").connection,
            self.bounds,
        )?;
        let cursor = crate::cursor(&call.connection, &self.space, device);
        let cursor = call.finish(cursor)?;
        self.verify()?;
        Ok(cursor)
    }

    pub fn original_metadata_batch(&mut self, after_sequence: u64) -> Result<OperationBatch> {
        let device = self.original_metadata_device()?;
        if after_sequence > i64::MAX as u64 {
            return Err(JournalError::Invariant("original Unix metadata sequence range"));
        }
        self.invalidate_audit();
        let call = OriginalInspectionCall::begin(
            &mut self.journal.as_mut().expect("verified original Journal").connection,
            self.bounds,
        )?;
        let batch = (|| {
            let transaction = Transaction::new_unchecked(&call.connection, TransactionBehavior::Deferred)?;
            let batch = crate::operation_batch::own_batch(
                &JournalReadView { connection: &call.connection, dav_read_charge_cache: None },
                &self.space, &device, after_sequence,
            );
            transaction.rollback()?;
            batch
        })();
        let batch = call.finish(batch)?;
        self.verify()?;
        Ok(batch)
    }
}

/// Only a successful exact nonduplicate receive can construct this mutable
/// original-owner loan. Root/rows/outcome are observations, never SQL authority.
pub struct OriginalUnixCommittedReceive<'owner, 'namespace> {
    owner: &'owner mut OriginalUnixRestoredJournal<'namespace>,
    root: sync_extend_core_model::SnapshotId,
    rows: ContentId,
    turn: u32,
    outcome: ReceiveOutcome,
    finished: bool,
}
impl OriginalUnixCommittedReceive<'_, '_> {
    pub fn root(&self) -> &sync_extend_core_model::SnapshotId { &self.root }

    pub fn receipt_bytes(&self) -> Result<&[u8]> {
        self.owner.io.as_ref().ok_or(JournalError::Invariant("committed receive original IO absent"))?.session_loan()?.verify()?;
        self.owner.completed_transition.as_deref().ok_or(JournalError::Invariant("committed receive original receipt absent"))
    }

    pub fn finish(mut self, receipt: &SealedUnixNativeFile<'_>) -> Result<(ReceiveOutcome, super::OriginalUnixJournalObservation)> {
        let loan = self.owner.io.as_ref().ok_or(JournalError::Invariant("committed receive original IO absent"))?.session_loan()?;
        loan.verify_durable_intent(receipt, self.owner.completed_transition.as_deref()
            .ok_or(JournalError::Invariant("committed receive original receipt absent"))?)?;
        let keys = loan.observed_keys()?;
        if self.owner.poisoned || self.owner.poisoned || self.owner.next_local_turn != self.turn {
            return Err(JournalError::Invariant("committed receive original terminal failed"));
        }
        self.owner.completed_transition = None;
        self.finished = true;
        Ok((self.outcome, super::OriginalUnixJournalObservation { keys, root: self.root.clone(), rows: self.rows.clone(), local_turns: self.turn }))
    }
}
impl Drop for OriginalUnixCommittedReceive<'_, '_> {
    fn drop(&mut self) {
        if !self.finished { self.owner.poisoned = true; }
    }
}
