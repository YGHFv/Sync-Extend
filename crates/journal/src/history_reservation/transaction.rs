//! Explicit terminals for the shared reservation/history SQL, including Android.
//! A failed COMMIT is not retried by Drop; the same owner must close/retain it.
use crate::{JournalError, Result};

pub(super) fn run<T>(connection: &rusqlite::Connection,
    action: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T>) -> Result<T> {
    let mut tx = rusqlite::Transaction::new_unchecked(connection, rusqlite::TransactionBehavior::Immediate)?;
    tx.set_drop_behavior(rusqlite::DropBehavior::Ignore);
    match action(&tx) {
        Ok(value) => { tx.commit()?; Ok(value) }
        Err(first) => match tx.rollback() {
            Ok(()) => Err(first),
            Err(later) => Err(JournalError::Terminal { first: Box::new(first), later: vec![later.into()] }),
        },
    }
}

/// Keep all readback checks on one SQLite snapshot and report rollback errors.
pub(super) fn read<T>(
    connection: &rusqlite::Connection,
    action: impl FnOnce(&rusqlite::Connection) -> Result<T>,
) -> Result<T> {
    let mut tx = connection.unchecked_transaction()?;
    tx.set_drop_behavior(rusqlite::DropBehavior::Ignore);
    let value = action(&tx);
    match (value, tx.rollback()) {
        (value, Ok(())) => value,
        (Ok(_), Err(error)) => Err(error.into()),
        (Err(first), Err(later)) => Err(JournalError::Terminal {
            first: Box::new(first),
            later: vec![later.into()],
        }),
    }
}
