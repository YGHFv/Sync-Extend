//! Shared receive projection and actual commit observations. No owner authority.
use crate::*;
use std::cell::Cell;

/// Counters distinguish earlier actual commits from an uncertain later commit.
/// These are local observations, never a page-wide atomicity certificate.
#[derive(Default)]
pub(crate) struct ReceiveCommitFacts {
    pub(crate) attempts:Cell<u64>,
    pub(crate) committed:Cell<u64>,
    pub(crate) may_have_committed:Cell<bool>,
}
pub(crate) fn commit(tx:Transaction<'_>,facts:Option<&ReceiveCommitFacts>)->Result<()>{
    if let Some(facts)=facts {
        let attempts=facts.attempts.get().checked_add(1)
            .ok_or(JournalError::Invariant("receive commit fact overflow"))?;
        facts.attempts.set(attempts);
        facts.may_have_committed.set(true);
    }
    tx.commit()?;
    if let Some(facts)=facts {
        // committed <= attempts; addition cannot overflow after checked attempt.
        facts.committed.set(facts.committed.get()+1);
        facts.may_have_committed.set(false);
    }
    Ok(())
}
impl JournalReadView<'_> {
    pub(crate) fn receive_shared(&self,maximum:usize,commits:Option<&ReceiveCommitFacts>,
        op:&Operation,storage:bool,archived_planning:Option<(NodeInspectionBounds,bool)>)
        ->Result<ReceiveOutcome>{
        op.validate()?;
        let json = serde_json::to_string(op)?;
        if json.len() > MAX_OPERATION_BYTES || op.payload.origin_seq > i64::MAX as u64 {
            return Err(JournalError::Invariant("operation resource limit"));
        }
        let bounds = storage_policy::capacity_limits(maximum)?;
        let tx =
            Transaction::new_unchecked(self.connection, rusqlite::TransactionBehavior::Immediate)?;
        let view = self;
        let before = if let Some((bounds, planning)) = archived_planning {
            if planning { backup_image::audit_archived_capacity(&tx, &op.payload.space_id, bounds)? }
            else { JournalReadView { connection: &tx, dav_read_charge_cache: None }
                .audit_original_provenance_capacity(&op.payload.space_id, bounds.max_entries, bounds.capacity)? }
        } else if storage {
            view.audit_storage_receive_capacity(&op.payload.space_id, bounds)?
        } else {
            view.audit_receive_capacity(&op.payload.space_id, bounds)?
        };
        storage_policy::receive::tree_gate(&before)?;
        if let Some(existing) = tx
            .query_row(
                "SELECT payload FROM operations WHERE op_id=?1",
                [op.op_id.as_str()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            if existing != json {
                return Err(JournalError::Invariant("operation ID collision"));
            }
            commit(tx,commits)?;
            return Ok(ReceiveOutcome::Duplicate);
        }
        storage_policy::receive::completion_gate(&before)?;
        let pending: i64 = tx.query_row(
            "SELECT count(*) FROM operations WHERE state='pending'",
            [],
            |r| r.get(0),
        )?;
        if pending >= MAX_PENDING_OPS as i64 {
            return Err(JournalError::Invariant("pending queue full"));
        }
        let projection = storage_policy::receive::project(&before, op, &json)?;
        tx.execute(
            "INSERT INTO operations VALUES (?1,?2,?3,?4,?5,'pending')",
            params![
                op.op_id.as_str(),
                op.payload.space_id.as_str(),
                op.payload.origin_device_id.as_str(),
                sql_integer(op.payload.origin_seq)?,
                json
            ],
        )?;
        promote_pending(&tx, &projection)?;
        let state: String = tx.query_row(
            "SELECT state FROM operations WHERE op_id=?1",
            [op.op_id.as_str()],
            |r| r.get(0),
        )?;
        let after = if let Some((bounds, planning)) = archived_planning {
            if planning { backup_image::audit_archived_capacity(&tx, &op.payload.space_id, bounds)? }
            else { JournalReadView { connection: &tx, dav_read_charge_cache: None }
                .audit_original_provenance_capacity(&op.payload.space_id, bounds.max_entries, bounds.capacity)? }
        } else if storage {
            view.audit_storage_receive_capacity(&op.payload.space_id, bounds)?
        } else {
            view.audit_receive_capacity(&op.payload.space_id, bounds)?
        };
        let outcome = projection.receipt(&before, &after, op, &json, &state)?;
        commit(tx,commits)?;
        Ok(outcome)
    }
}
