//! A private hint from the complete live suffix preflight, never write authority.
//! Every actual transaction still performs its original complete audits. Only a
//! fully verified planned commit can bind the remaining hints to its new state.
use super::*;
use std::collections::VecDeque;
use sync_extend_core_model::ContentId;
use sync_extend_platform_fs::OriginalUnixSqliteReadStability;

impl OriginalUnixRestoredJournal<'_> {
    pub(super) fn invalidate_audit(&mut self) {
        // Only an inert planner hint exists here. Every verify still reads all
        // actual catalog, typed rows and capacities through audit_state.
        self.forwarded_plan = None;
    }
}

pub(super) struct PlanStamp {
    connection: crate::journal_connection_owner::JournalConnectionIdentity,
    generation: SqlGeneration,
    native: OriginalUnixSqliteReadStability,
    expected: ContentId,
    turn: u32,
    bounds: NodeInspectionBounds,
}
impl PlanStamp {
    pub(super) fn capture(original: &mut OriginalUnixRestoredJournal<'_>) -> Result<Self> {
        let connection = original
            .journal
            .as_ref()
            .ok_or(JournalError::Invariant(
                "original forwarded plan Journal absent",
            ))?
            .connection
            .identity()?;
        let generation = SqlGeneration::capture_for_plan(original)?;
        let native = original
            .io
            .as_ref()
            .ok_or(JournalError::Invariant("original forwarded plan IO absent"))?
            .session_loan()?
            .observe_read_stability()?;
        Ok(Self {
            connection,
            generation,
            native,
            expected: local_commit::rows_digest(&original.expected),
            turn: original.next_local_turn,
            bounds: original.bounds,
        })
    }

    pub(super) fn unchanged(&self, original: &mut OriginalUnixRestoredJournal<'_>) -> Result<bool> {
        let connection = &original
            .journal
            .as_ref()
            .ok_or(JournalError::Invariant(
                "original forwarded plan Journal absent",
            ))?
            .connection;
        if !self.connection.matches(connection)
            || original.poisoned
            || self.bounds != original.bounds
            || self.turn != original.next_local_turn
            || self.expected != local_commit::rows_digest(&original.expected)
            || self.generation != SqlGeneration::capture_for_plan(original)?
        {
            return Ok(false);
        }
        Ok(original
            .io
            .as_ref()
            .ok_or(JournalError::Invariant("original forwarded plan IO absent"))?
            .session_loan()?
            .read_stability_unchanged(&self.native)?)
    }
}

pub(super) struct ForwardedStep {
    pub(super) index: usize,
    pub(super) turn: u32,
    pub(super) before: ContentId,
    pub(super) after: ContentId,
    // Includes the complete signed envelope, exact baseline and next manifest.
    pub(super) input: ContentId,
}

// No Clone/serde, Connection, native owner, callback, opening or closing right.
pub(super) struct ForwardedPlan {
    stamp: PlanStamp,
    approved_origin: [u8; 32],
    approved_forwarder: [u8; 32],
    maximum_storage_entries: usize,
    steps: VecDeque<ForwardedStep>,
}
impl ForwardedPlan {
    pub(super) fn new(
        stamp: PlanStamp,
        approved_origin: [u8; 32],
        approved_forwarder: [u8; 32],
        maximum_storage_entries: usize,
        steps: Vec<ForwardedStep>,
    ) -> Self {
        Self {
            stamp,
            approved_origin,
            approved_forwarder,
            maximum_storage_entries,
            steps: steps.into(),
        }
    }

    pub(super) fn after(
        &self,
        original: &mut OriginalUnixRestoredJournal<'_>,
        approved_origin: &[u8; 32],
        approved_forwarder: &[u8; 32],
        maximum_storage_entries: usize,
        index: usize,
        before: &ContentId,
        input: &ContentId,
    ) -> Result<Option<ContentId>> {
        if original.poisoned
            || &self.approved_origin != approved_origin
            || &self.approved_forwarder != approved_forwarder
            || self.maximum_storage_entries != maximum_storage_entries
        {
            return Ok(None);
        }
        let Some(step) = self.steps.front() else {
            return Ok(None);
        };
        if step.index != index
            || step.turn != original.next_local_turn
            || &step.before != before
            || &step.input != input
            || !self.stamp.unchanged(original)?
        {
            return Ok(None);
        }
        Ok(Some(step.after.clone()))
    }

    pub(super) fn unchanged(&self, original: &mut OriginalUnixRestoredJournal<'_>) -> Result<bool> {
        Ok(!original.poisoned && self.stamp.unchanged(original)?)
    }

    pub(super) fn matches_result(
        &self,
        original: &mut OriginalUnixRestoredJournal<'_>,
        index: usize,
        turn: u32,
        before: &ContentId,
        after: &ContentId,
        input: &ContentId,
    ) -> Result<bool> {
        let Some(step) = self.steps.front() else {
            return Ok(false);
        };
        Ok(step.index == index
            && step.turn == turn
            && &step.before == before
            && &step.after == after
            && &step.input == input
            && self.unchanged(original)?)
    }

    /// Called only after the actual restricted write and its complete all-table
    /// receipt matched the preflight result, with no retention-clock mutation.
    pub(super) fn advance(
        mut self,
        mut stamp: PlanStamp,
        rows: ContentId,
        turn: u32,
    ) -> Option<Self> {
        let completed = self.steps.pop_front()?;
        let next = self.steps.front()?;
        if completed.after != rows
            || completed.turn.checked_add(1) != Some(turn)
            || completed.index.checked_add(1) != Some(next.index)
            || next.before != rows
            || next.turn != turn
        {
            return None;
        }
        stamp.expected = rows;
        stamp.turn = turn;
        self.stamp = stamp;
        Some(self)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct SqlGeneration {
    connection: usize,
    changes: u64,
    data: u64,
    schema: u64,
    temp_schema: u64,
    user: u64,
}
impl SqlGeneration {
    fn read(connection: &rusqlite::Connection) -> Result<Self> {
        if !connection.is_autocommit() {
            return Err(JournalError::Invariant("original audit witness requires autocommit"));
        }
        Ok(Self {
            connection: std::ptr::from_ref(connection) as usize,
            changes: connection.total_changes(),
            data: connection.pragma_query_value(Some("main"), "data_version", |row| crate::sql_u64(row, 0))?,
            schema: connection.pragma_query_value(Some("main"), "schema_version", |row| crate::sql_u64(row, 0))?,
            temp_schema: connection.pragma_query_value(Some("temp"), "schema_version", |row| crate::sql_u64(row, 0))?,
            user: connection.pragma_query_value(Some("main"), "user_version", |row| crate::sql_u64(row, 0))?,
        })
    }
    pub(super) fn capture(original: &mut OriginalUnixRestoredJournal<'_>) -> Result<Self> {
        let connection = &mut original.journal.as_mut()
            .ok_or(JournalError::Invariant("original audit witness Journal absent"))?.connection;
        let call = OriginalInspectionCall::begin(connection, original.bounds)?;
        let result = Self::read(&call.connection);
        call.finish(result)
    }

    // The owning wrapper moves out of the node during each lexical commit
    // loan. A planner stamp binds the actual SQLite connection, not the Rust
    // wrapper's movable address; the native Weak session binding is also held.
    pub(super) fn capture_for_plan(original: &mut OriginalUnixRestoredJournal<'_>) -> Result<Self> {
        let mut generation = Self::capture(original)?;
        let connection = &original.journal.as_ref()
            .ok_or(JournalError::Invariant("original forwarded plan Journal absent"))?.connection;
        generation.connection = connection.identity()?.address();
        Ok(generation)
    }
}
