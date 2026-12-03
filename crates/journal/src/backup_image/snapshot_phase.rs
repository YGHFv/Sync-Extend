//! Private reuse of inert source decoding during one held SQL read snapshot.
//! The live Transaction borrow, not an address/cookie/digest, owns the phase.
use super::native_history_persistence::PersistedNativeHistorySource;
use crate::{JournalError, Result};
use rusqlite::{Connection, Transaction};
use std::{cell::RefCell, rc::Rc};
use sync_extend_core_model::ContentId;

thread_local! {
    static PHASES: RefCell<Vec<Rc<RefCell<State>>>> = const { RefCell::new(Vec::new()) };
}

#[derive(Eq, PartialEq)]
struct Generation {
    main_schema: i64,
    temp_schema: i64,
    user_version: i64,
    changes: u64,
}
fn check_transaction(connection: &Connection) -> Result<()> {
    super::inspection_deadline::OriginalStorageControlBudget::check_enclosing()?;
    if connection.is_autocommit() {
        return Err(JournalError::Invariant("source read phase lost its owned transaction"));
    }
    Ok(())
}
impl Generation {
    fn read(connection: &Connection) -> Result<Self> {
        check_transaction(connection)?;
        let mut databases = connection.prepare("PRAGMA database_list")?;
        let mut rows = databases.query([])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            if !matches!(name.as_str(), "main" | "temp") {
                return Err(JournalError::Invariant("source read phase attached database"));
            }
        }
        Ok(Self {
            main_schema: connection.pragma_query_value(Some("main"), "schema_version", |row| row.get(0))?,
            temp_schema: connection.pragma_query_value(Some("temp"), "schema_version", |row| row.get(0))?,
            user_version: connection.pragma_query_value(Some("main"), "user_version", |row| row.get(0))?,
            changes: connection.total_changes(),
        })
    }
}

struct State {
    connection: usize,
    generation: Option<Generation>,
    // At most one bounded source image is retained per live phase. This is an
    // inspected descriptive value, never a proof issuer or a native owner.
    source: Option<(ContentId, Rc<PersistedNativeHistorySource>)>,
    invalid: bool,
}

pub(crate) struct SnapshotReadPhase<'scope, 'connection> {
    transaction: &'scope Transaction<'connection>,
    state: Rc<RefCell<State>>,
}
impl<'scope, 'connection> SnapshotReadPhase<'scope, 'connection> {
    // Only fixed internal SELECT-only audits call this constructor. They keep
    // this borrow until finish, then explicitly roll back. No arbitrary SQL
    // callback, transaction control, DDL, ATTACH or writer runs in the phase.
    pub(crate) fn begin(transaction: &'scope Transaction<'connection>) -> Result<Self> {
        let connection: &Connection = transaction;
        check_transaction(connection)?;
        let state = Rc::new(RefCell::new(State {
            connection: connection as *const Connection as usize,
            // A cache-unused audit needs no extra pin or generation SQL.
            // The actual Transaction remains borrowed throughout the phase.
            generation: None,
            source: None,
            invalid: false,
        }));
        PHASES.with(|phases| phases.borrow_mut().push(state.clone()));
        Ok(Self { transaction, state })
    }

    pub(crate) fn finish(self) -> Result<()> {
        let connection: &Connection = self.transaction;
        let checked = self.state.borrow_mut().check(connection);
        checked
    }
}
impl Drop for SnapshotReadPhase<'_, '_> {
    fn drop(&mut self) {
        self.state.borrow_mut().invalid = true;
        self.state.borrow_mut().source = None;
        PHASES.with(|phases| {
            let mut phases = phases.borrow_mut();
            if phases.last().is_some_and(|state| Rc::ptr_eq(state, &self.state)) {
                phases.pop();
            } else {
                // Cancellation/order bugs cannot leave a usable witness.
                for state in phases.iter() {
                    let mut state = state.borrow_mut();
                    state.invalid = true;
                    state.source = None;
                }
                phases.retain(|state| !Rc::ptr_eq(state, &self.state));
            }
        });
    }
}
impl State {
    fn check(&mut self, connection: &Connection) -> Result<()> {
        let actual = if self.generation.is_some() {
            Generation::read(connection).map(Some)
        } else {
            check_transaction(connection).map(|()| None)
        };
        if self.invalid || actual.as_ref().is_ok_and(|actual| actual != &self.generation) {
            self.invalid = true;
            self.source = None;
            return Err(JournalError::Invariant("source read phase SQL generation changed"));
        }
        match actual {
            Ok(_) => Ok(()),
            Err(error) => {
                self.invalid = true;
                self.source = None;
                Err(error)
            }
        }
    }

    fn activate(&mut self, connection: &Connection) -> Result<()> {
        self.check(connection)?;
        if self.generation.is_none() {
            // Before the first source decode, pin the actual main snapshot
            // with the original fixed read and record its real SQL generation.
            let initialized = (|| -> Result<Generation> {
                let _: i64 = connection.query_row(
                    "SELECT count(*) FROM main.sqlite_schema", [], |row| row.get(0),
                )?;
                Generation::read(connection)
            })();
            match initialized {
                Ok(generation) => self.generation = Some(generation),
                Err(error) => {
                    self.invalid = true;
                    self.source = None;
                    return Err(error);
                }
            }
        }
        Ok(())
    }
}

fn active(connection: &Connection) -> Option<Rc<RefCell<State>>> {
    let key = connection as *const Connection as usize;
    PHASES.with(|phases| phases.borrow().iter().rev()
        .find(|state| state.borrow().connection == key).cloned())
}

pub(super) fn source(
    connection: &Connection,
    expected: &ContentId,
) -> Result<Option<Rc<PersistedNativeHistorySource>>> {
    let Some(state) = active(connection) else { return Ok(None); };
    let mut state = state.borrow_mut();
    state.activate(connection)?;
    Ok(state.source.as_ref().filter(|(digest, _)| digest == expected)
        .map(|(_, source)| source.clone()))
}

pub(super) fn remember(
    connection: &Connection,
    expected: &ContentId,
    source: &Rc<PersistedNativeHistorySource>,
) -> Result<()> {
    let Some(state) = active(connection) else { return Ok(()); };
    let mut state = state.borrow_mut();
    state.check(connection)?;
    if state.generation.is_none() {
        state.invalid = true;
        return Err(JournalError::Invariant("source read phase not initialized before decode"));
    }
    if state.source.is_none() {
        state.source = Some((expected.clone(), Rc::clone(source)));
    }
    Ok(())
}
