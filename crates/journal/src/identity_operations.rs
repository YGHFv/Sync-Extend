//! Shared original identity SQL and complete history audits. No owner authority.
use crate::*;
use std::cell::Cell;

#[derive(Default)]
pub(crate) struct IdentityCommitFacts {
    pub(crate) attempted:Cell<bool>,
    pub(crate) committed:Cell<bool>,
}
fn commit(tx:Transaction<'_>,facts:Option<&IdentityCommitFacts>)->Result<()>{
    if let Some(facts)=facts{facts.attempted.set(true)}
    tx.commit()?;
    if let Some(facts)=facts{facts.committed.set(true)}
    Ok(())
}
impl JournalReadView<'_>{
    pub(crate) fn audited_state(&self,key:&str)->Result<Option<String>>{
        let _original_state_snapshot = if self.connection.is_autocommit() {
            Some(Transaction::new_unchecked(
                self.connection,
                rusqlite::TransactionBehavior::Deferred,
            )?)
        } else {
            None
        };
        history_reservation::validate_cancellation_connection(self.connection)?;
        history_reservation::validate_native_liability_connection(self.connection)?;
        history_reservation::validate_native_phase_connection(self.connection)?;
        self.state(key)
        }
    pub(crate) fn initialize_storage_shared(&self,maximum:usize,commits:Option<&IdentityCommitFacts>,
        space:&SpaceId,device:&DeviceId)->Result<()>{
        if self.audited_state("worktree")?.is_some() {
            return Err(JournalError::Invariant(
                "client identity cannot become a storage identity",
            ));
        }
        self.initialize_identity_shared(maximum,commits,
            space,
            &[
                ("space_id", space.as_str()),
                ("device_id", device.as_str()),
                ("storage_role", "storage-v1"),
            ],
        )
        }
    pub(crate) fn initialize_identity_shared(&self,maximum:usize,commits:Option<&IdentityCommitFacts>,
        space:&SpaceId,identity:&[(&str,&str)])->Result<()>{
        let bounds = storage_policy::capacity_limits(maximum)?;
        if identity
            .iter()
            .any(|(_, value)| value.len() > MAX_OPERATION_BYTES)
        {
            return Err(JournalError::Invariant("local root metadata limit"));
        }
        let tx =
            Transaction::new_unchecked(self.connection, rusqlite::TransactionBehavior::Immediate)?;
        let view = self;
        let before = view.audit_history_capacity(space, bounds)?;
        let mut present = 0;
        for &(key, value) in identity {
            let old: Option<String> = tx
                .query_row("SELECT value FROM local_state WHERE key=?1", [key], |row| {
                    row.get(0)
                })
                .optional()?;
            if old.as_deref().is_some_and(|old| old != value) {
                return Err(JournalError::Invariant("local identity/root mismatch"));
            }
            present += usize::from(old.is_some());
        }
        if present == identity.len() {
            commit(tx,commits)?;
            return Ok(());
        }
        if present != 0 || before.rows.iter().any(|row| row.table() == "local_state") {
            return Err(JournalError::Invariant("incomplete local identity"));
        }
        storage_policy::history::within(&before.report)?;
        for &(key, value) in identity {
            if tx.execute(
                "INSERT OR IGNORE INTO local_state VALUES (?1, ?2)",
                params![key, value],
            )? != 1
            {
                return Err(JournalError::Invariant("local identity changed"));
            }
        }
        let after = view.audit_history_capacity(space, bounds)?;
        storage_policy::history::initialized(&before, &after, identity)?;
        storage_policy::history::within(&after.report)?;
        commit(tx,commits)?;
        Ok(())
        }
}
