//! The actual private planning connection is closed outside its SQL work cap.
use super::*;
use crate::journal_connection_owner::JournalConnectionOwner;
use rusqlite::Connection;
use std::sync::Mutex;

/// A failed explicit close retains the same actual memory connection. It grants
/// no original-session, native close, pathname reopen, or planning authority.
pub struct OriginalUnixPlannerCloseFailure {
    pub error: Box<JournalError>,
    pub later_errors: Vec<JournalError>,
    original: Mutex<Option<JournalConnectionOwner>>,
}
// The actual owner/error graph must satisfy ordinary source-chain bounds.
// No unsafe marker can hide a non-Send connection callback or work meter.
const _: fn() = || {
    fn require_send_sync<T: Send + Sync>() {}
    require_send_sync::<OriginalUnixPlannerCloseFailure>();
    require_send_sync::<JournalError>();
};
impl std::fmt::Debug for OriginalUnixPlannerCloseFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("OriginalUnixPlannerCloseFailure")
            .field("error", &self.error)
            .field("later_errors", &self.later_errors)
            .field("connection_retained", &self.has_retained_connection())
            .finish()
    }
}
impl std::fmt::Display for OriginalUnixPlannerCloseFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{}; later planning cleanup failures: {:?}", self.error, self.later_errors)
    }
}
impl std::error::Error for OriginalUnixPlannerCloseFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error.as_ref())
    }
}
impl OriginalUnixPlannerCloseFailure {
    pub fn has_retained_connection(&self) -> bool {
        self.original
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(JournalConnectionOwner::is_present)
    }
    pub fn later_errors(&self) -> &[JournalError] {
        &self.later_errors
    }
    /// Retry only a connection still held after a real close refusal, once.
    /// The original first error and every ordered later error remain retained.
    pub fn close_remaining(mut self) -> Self {
        let slot = self.original.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(original) = slot.as_mut() {
            match original.close_original_in_place() {
                Ok(()) => *slot = None,
                Err(error) => self.later_errors.push(error.into()),
            }
        }
        self
    }
}
impl Drop for OriginalUnixPlannerCloseFailure {
    fn drop(&mut self) {
        let slot = self.original.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(original) = slot.take() {
            // A failure Drop never retries an explicit close or invokes the
            // connection owner's ordinary fallback close on this live slot.
            let _ = Box::leak(Box::new(original));
        }
    }
}

enum PlannerConnection {
    Raw(Connection),
    Unprepared(JournalConnectionOwner),
    Prepared(Box<Journal>),
}

/// Constructed before the shared work scope. That scope only borrows this owner
/// and returns immutable predictions; all terminals run after the scope ends.
pub(super) struct PlannerMemory {
    original: Option<PlannerConnection>,
    finished: bool,
}
impl PlannerMemory {
    pub(super) fn from_owner(original: JournalConnectionOwner) -> Self {
        Self { original: Some(PlannerConnection::Unprepared(original)), finished: false }
    }
    pub(super) fn from_journal(original: Journal) -> Self {
        Self { original: Some(PlannerConnection::Prepared(Box::new(original))), finished: false }
    }

    pub(super) fn open() -> Result<Self> {
        Ok(Self {
            original: Some(PlannerConnection::Raw(Connection::open_in_memory()?)),
            finished: false,
        })
    }
    pub(super) fn raw(&mut self) -> Result<&mut Connection> {
        match self.original.as_mut() {
            Some(PlannerConnection::Raw(original)) => Ok(original),
            _ => Err(JournalError::Invariant("same raw planning memory required")),
        }
    }
    pub(super) fn prepare(&mut self, max_entries: usize) -> Result<()> {
        let connection = match self.original.take() {
            Some(PlannerConnection::Raw(connection)) => connection,
            other => {
                self.original = other;
                return Err(JournalError::Invariant("planning memory already prepared"));
            }
        };
        match Journal::from_original_planning_memory_retaining(
            connection, std::path::Path::new(":memory:"), max_entries,
        ) {
            Ok(journal) => {
                self.original = Some(PlannerConnection::Prepared(Box::new(journal)));
                Ok(())
            }
            Err((connection, error)) => {
                self.original = Some(PlannerConnection::Unprepared(connection));
                Err(error)
            }
        }
    }
    pub(super) fn journal(&mut self) -> Result<&mut Journal> {
        match self.original.as_mut() {
            Some(PlannerConnection::Prepared(journal)) => Ok(journal),
            _ => Err(JournalError::Invariant("same prepared planning Journal required")),
        }
    }
    fn take_owner(&mut self) -> Option<JournalConnectionOwner> {
        self.original.take().map(|original| match original {
            PlannerConnection::Raw(connection) => connection.into(),
            PlannerConnection::Unprepared(connection) => connection,
            PlannerConnection::Prepared(journal) => {
                // This memory-only retaining constructor installed no native
                // loans. Keep the same connection and all callback-owned state.
                let Journal { connection, .. } = *journal;
                connection
            }
        })
    }
    pub(super) fn finish<T>(mut self, result: Result<T>) -> Result<T> {
        self.finished = true;
        let (value, mut first) = match result {
            Ok(value) => (Some(value), None),
            Err(error) => (None, Some(error)),
        };
        let mut later = Vec::new();
        let mut original = self.take_owner().expect("actual planning connection retained until terminal");
        // Clearing the exhausted SQL hook precedes independent rollback/close.
        // Both are attempted even when setup, planning or hook cleanup failed.
        for error in clear_and_rollback(&mut original) {
            push_journal_error(&mut first, &mut later, error);
        }
        if let Err(error) = original.close_original_in_place() {
            push_journal_error(&mut first, &mut later, error.into());
            return Err(JournalError::OriginalUnixPlannerClose(Box::new(
                OriginalUnixPlannerCloseFailure {
                    error: Box::new(first.expect("actual planning close refusal recorded")),
                    later_errors: later,
                    original: Mutex::new(Some(original)),
                },
            )));
        }
        match terminal_journal_error(first, later) {
            Some(error) => Err(error),
            None => Ok(value.expect("successful planning prediction retained")),
        }
    }
}

fn clear_and_rollback(original: &mut JournalConnectionOwner) -> Vec<JournalError> {
    let mut errors = Vec::new();
    if let Err(error) = original.progress_handler(0, None::<fn() -> bool>) {
        errors.push(error.into());
    }
    if !original.is_autocommit() {
        if let Err(error) = original.execute_batch("ROLLBACK") {
            errors.push(error.into());
        }
    }
    errors
}

impl Drop for PlannerMemory {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        if let Some(mut original) = self.take_owner() {
            let mut later_errors = clear_and_rollback(&mut original);
            if let Err(error) = original.close_original_in_place() {
                later_errors.push(error.into());
                let failure = OriginalUnixPlannerCloseFailure {
                    error: Box::new(JournalError::Invariant("planning cancelled before explicit finish")),
                    later_errors,
                    original: Mutex::new(Some(original)),
                };
                let _ = Box::leak(Box::new(failure));
            } else if !later_errors.is_empty() {
                let error = JournalError::Terminal {
                    first: Box::new(JournalError::Invariant("planning cancelled before explicit finish")),
                    later: later_errors,
                };
                let _ = Box::leak(Box::new(error));
            }
        }
    }
}
