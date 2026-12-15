//! One existing phase SQL writer shared by original Linux and Android loans.
use super::{OriginalLocalHistoryReservation, Stored, phase_evidence::{Phase, PREFIX}};
use crate::{JournalError, Result};
use rusqlite::{OptionalExtension, params};
use sync_extend_core_model::ContentId;

pub(super) fn append(connection: &rusqlite::Connection, issuer: &std::sync::Arc<()>, instance_max: usize,
    reservation: &OriginalLocalHistoryReservation, phase: Phase, max: usize) -> Result<String> {
    append_captured(connection,issuer,instance_max,reservation,phase,max,None)
}
pub(super) fn append_captured(connection:&rusqlite::Connection,issuer:&std::sync::Arc<()>,instance_max:usize,
    reservation:&OriginalLocalHistoryReservation,mut phase:Phase,max:usize,captured:Option<&mut Option<String>>)->Result<String> {
        if !std::sync::Arc::ptr_eq(issuer, &reservation.issuer) {
            return Err(JournalError::Invariant(
                "original native phase requires original live Journal issuer",
            ));
        }
        let stored: Stored = serde_json::from_str(reservation.exact_json())?;
        stored.validate(max)?;

        if phase.attempt != stored.attempt || phase.sequence > 3 {
            return Err(JournalError::Invariant(
                "original native phase scope or budget",
            ));
        }

        let mut original_issued_phases = reservation
            .original_issued_phases
            .lock()
            .map_err(|_| JournalError::Invariant("original live native phase lock poisoned"))?;
        if original_issued_phases.len() != phase.sequence as usize {
            return Err(JournalError::Invariant(
                "original native append live sequence differs",
            ));
        }
        crate::storage_policy::validate(max)?;
        let bounds = crate::storage_policy::capacity_limits(instance_max.min(max))?;
        let exact_json = super::transaction::run(connection, |tx| {
        super::liability::verify_pending_connection(&tx, reservation.exact_json())?;
        super::phase_chain::verify_live_prefix(&tx, reservation, &original_issued_phases)?;

        let before = crate::JournalReadView { connection, dav_read_charge_cache: None }
            .audit_local_commit_capacity(&stored.baseline.space_id, bounds)?;
        super::verify_original_capacity_context(reservation.exact_json(), &before.rows)?;
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM local_state WHERE substr(key,1,?1)=?2",
            params![
                i64::try_from(format!("{PREFIX}{}.", stored.attempt).len())
                    .map_err(|_| JournalError::Invariant("original phase SQLite integer bound"))?,
                format!("{PREFIX}{}.", stored.attempt)
            ],
            |row| row.get(0),
        )?;
        if count != i64::from(phase.sequence) {
            return Err(JournalError::Invariant(
                "original native phase sequence is not contiguous",
            ));
        }
        let previous: Option<String> = if phase.sequence == 0 {
            None
        } else {
            tx.query_row(
                "SELECT value FROM local_state WHERE key=?1",
                [format!(
                    "{PREFIX}{}.{:04}",
                    stored.attempt,
                    phase.sequence - 1
                )],
                |row| row.get(0),
            )
            .optional()?
        };
        phase.predecessor = previous
            .as_ref()
            .map(|json| ContentId::hash(json.as_bytes()));
        let exact_json = serde_json::to_string(&phase)?;
        if exact_json.len() as u64 > stored.phase_record_limit()? {
            return Err(JournalError::Invariant(
                "original native phase actual byte bound",
            ));
        }
        super::phase_evidence::validate(
            &format!("{PREFIX}{}.{:04}", stored.attempt, phase.sequence),
            &exact_json,
            &stored,
            previous.as_deref().map(serde_json::from_str).transpose()?.as_ref(),
            previous.as_deref(),
        )?;
        tx.execute(
            "INSERT INTO local_state VALUES (?1,?2)",
            params![
                format!("{PREFIX}{}.{:04}", stored.attempt, phase.sequence),
                exact_json
            ],
        )?;
        super::phase_chain::advance(&tx, &stored, &phase, &exact_json)?;
        let after = crate::JournalReadView { connection, dav_read_charge_cache: None }
            .audit_local_commit_capacity(&stored.baseline.space_id, bounds)?;
        if !after.report.within_accounted_limits()
            || after.rows.len() != before.rows.len() + 1
            || before
                .rows
                .iter()
                .filter(|row| !super::phase_chain::is_cursor_row(row, &stored.attempt))
                .any(|row| {
                    !after.rows.iter().any(|current| {
                        row.table() == current.table()
                            && row.primary_key() == current.primary_key()
                            && row.columns() == current.columns()
                    })
                })
        {
            return Err(JournalError::Invariant(
                "original native phase collateral rows or capacity",
            ));
        }
        Ok(exact_json)
        })?;
        let exact_json = if let Some(capture)=captured {
            *capture=Some(exact_json); // real COMMIT result owned before clone/tail
            capture.as_ref().expect("captured original committed bytes").clone()
        } else { exact_json };
        original_issued_phases.push(exact_json.clone());
        Ok(exact_json)
}
