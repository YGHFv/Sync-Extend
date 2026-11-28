//! Complete retirement arithmetic in one private immutable SQL read phase.
//! No native grant, unchecked owner or phase token leaves this module.
use super::{disposal, invalid, owner, payload, terminal};
use crate::{JournalError, Result};
use rusqlite::Connection;
use std::{cell::Cell, marker::PhantomData, rc::Rc, thread::ThreadId};
use sync_extend_core_model::tree_storage_capacity::TreeStorageCharge;

thread_local! {
    static ACTIVE: Cell<bool> = const { Cell::new(false) };
    static REENTERED: Cell<bool> = const { Cell::new(false) };
}

#[derive(Eq, PartialEq)]
struct Generation {
    connection: usize,
    changes: u64,
    data: u64,
    schema: u64,
    temp_schema: u64,
    user: u64,
}
impl Generation {
    fn capture(connection: &Connection) -> Result<Self> {
        if connection.is_autocommit() { return Err(invalid()); }
        Ok(Self {
            connection: std::ptr::from_ref(connection) as usize,
            changes: connection.total_changes(),
            data: connection.pragma_query_value(Some("main"), "data_version", |row| crate::sql_u64(row, 0))?,
            schema: connection.pragma_query_value(Some("main"), "schema_version", |row| crate::sql_u64(row, 0))?,
            temp_schema: connection.pragma_query_value(Some("temp"), "schema_version", |row| crate::sql_u64(row, 0))?,
            user: connection.pragma_query_value(Some("main"), "user_version", |row| crate::sql_u64(row, 0))?,
        })
    }
}

// Family entry points can require this token but cannot construct it. The only
// constructor and orchestration stay below; callers never supply callbacks.
pub(super) struct ReadPhase<'connection> {
    connection: &'connection Connection,
    generation: Generation,
    thread: ThreadId,
    _entry: ReadEntry,
    _single_thread: PhantomData<Rc<()>>,
}
impl ReadPhase<'_> {
    pub(super) fn connection(&self) -> Result<&Connection> {
        if self.thread != std::thread::current().id() || REENTERED.get()
            || !ACTIVE.get() || self.generation != Generation::capture(self.connection)? {
            return Err(invalid());
        }
        Ok(self.connection)
    }
}
struct ReadEntry;
impl Drop for ReadEntry {
    fn drop(&mut self) { ACTIVE.set(false); }
}

pub(crate) struct Charges {
    pub(crate) retirement: TreeStorageCharge,
    pub(crate) owner: TreeStorageCharge,
    pub(crate) payload: TreeStorageCharge,
    pub(crate) disposal: TreeStorageCharge,
    pub(crate) terminal: TreeStorageCharge,
}

pub(crate) fn read(connection: &Connection) -> Result<Charges> {
    if ACTIVE.get() { REENTERED.set(true); return Err(invalid()); }
    // This fixed sequence has no consumer callback or Connection export. SQL
    // has already passed complete catalog validation in capacity_snapshot.
    // A reentrant phase poisons this observation; SQL generation changes or
    // an ended transaction are refused before dependent reads and at terminal.
    REENTERED.set(false);
    ACTIVE.set(true);
    let entry = ReadEntry;
    let generation = Generation::capture(connection)?;
    let phase = ReadPhase { connection, generation, thread: std::thread::current().id(), _entry: entry, _single_thread: PhantomData };
    let work = (|| -> Result<Charges> {
        let admissions = super::audit(phase.connection()?)?;
        let owners = owner::audit_in_phase(&phase, &admissions)?;
        let payloads = payload::audit_in_phase(&phase, &admissions, &owners)?;
        let disposals = disposal::audit_in_phase(&phase, &admissions, &owners, &payloads)?;
        let terminals = terminal::audit_in_phase(&phase, &admissions, &owners, &payloads, &disposals)?;
        terminal::validate_releases_in_phase(&phase, &admissions, &owners, &terminals, &disposals)?;
        let retirement = super::charge(&admissions)?;
        let owner = owner::outstanding_in_phase(&phase)?;
        let payload = payload::outstanding_in_phase(&phase, &payloads, &disposals, owner.rows)?;
        let disposal = disposal::outstanding_in_phase(&phase, &disposals, &payloads, owner.rows)?;
        let terminal = terminal::outstanding_in_phase(&phase, &terminals, &disposals, owner.rows)?;
        Ok(Charges { retirement, owner, payload, disposal, terminal })
    })();
    // Observe the actual SQL generation even if a reentry refusal is already
    // sticky, so an ordinary error never skips its terminal SQL checks.
    let terminal = Generation::capture(connection).and_then(|actual| {
        if actual != phase.generation || phase.thread != std::thread::current().id()
            || REENTERED.get() || !ACTIVE.get() { Err(invalid()) } else { Ok(()) }
    });
    match (work, terminal) {
        (Ok(charges), Ok(())) => Ok(charges),
        (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
        (Err(first), Err(terminal)) => Err(JournalError::RetirementCapacityRead {
            first: Box::new(first), terminal: Box::new(terminal),
        }),
    }
}
