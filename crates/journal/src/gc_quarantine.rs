use crate::{
    CasAccessGuard, GcExecutionAudit, GcExecutionState, GcState, Journal, JournalError, Result,
    check_storage_metadata_limit,
};
use rusqlite::{Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sync_extend_core_model::*;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcQuarantineIntent {
    pub format_version: u32,
    pub execution_id: EntryId,
    pub plan_id: EntryId,
    pub tmp_identity: ContentId,
    pub owner_identity: ContentId,
    pub prepared_at_watermark_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GcQuarantineState {
    Prepared,
    Quarantined,
    RestorePending,
    Restored,
    Deleted,
}

impl GcQuarantineState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Quarantined => "quarantined",
            Self::RestorePending => "restore_pending",
            Self::Restored => "restored",
            Self::Deleted => "deleted",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct GcQuarantineAudit {
    pub intent: GcQuarantineIntent,
    pub state: GcQuarantineState,
    pub deletion_authorized: bool,
    pub sweep_available: bool,
    pub gc_enabled: bool,
}

impl Journal {
    /// Read the complete GC recovery graph in one original SQLite snapshot.
    /// This is an observation only: no clock, fence or execution is issued.
    /// The nested public inspectors each include their own capacity preflight;
    /// recovery needs their union once, before any subsequent recovery writes.
    pub fn audit_gc_recovery(&self, space: &SpaceId, max_entries: usize) -> Result<()> {
        if !self.connection.is_autocommit() {
            return Err(JournalError::Invariant("GC recovery requires its own read snapshot"));
        }
        let transaction =
            Transaction::new_unchecked(&self.connection, TransactionBehavior::Deferred)?;
        self.check_storage_metadata_limit(max_entries)?;
        let view = self.read_view();
        let marks = view.gc_marks(space)?;
        let authorizations = view.gc_authorizations(space, &marks)?;
        let executions = view.gc_executions(&authorizations)?;
        let quarantines = view.audit_gc_quarantines(&executions)?;
        view.audit_gc_disposals(&quarantines, &executions)?;
        // No retained rows or authority escape the owned read transaction.
        transaction.rollback()?;
        Ok(())
    }

    pub fn recheck_gc_execution_authority<E>(
        &self,
        space: &SpaceId,
        id: &EntryId,
        max: usize,
        now: impl Fn() -> std::result::Result<u64, E>,
    ) -> std::result::Result<(), E>
    where
        E: From<JournalError>,
    {
        let e = self.selected_gc_execution(space, id, max)?;
        self.require_gc_execution_live(&e, now()?, max)?;
        // Caller retains SQLite writer exclusion: authority cannot change, but
        // a bounded metadata audit may itself cross the fixed deadline.
        let time = now()?;
        self.gc_observe_clock(time, max)?;
        if time >= e.intent.authorization.expires_at_ms {
            return Err(JournalError::Invariant("GC execution authority expired").into());
        }
        Ok(())
    }
    pub fn gc_quarantines(
        &self,
        space: &SpaceId,
        max_entries: usize,
    ) -> Result<Vec<GcQuarantineAudit>> {
        let executions = self.gc_executions(space, max_entries)?;
        self.audit_gc_quarantines(&executions, max_entries)
    }

    pub(crate) fn audit_gc_quarantines(
        &self,
        executions: &[GcExecutionAudit],
        max_entries: usize,
    ) -> Result<Vec<GcQuarantineAudit>> {
        let audits = self.read_view().audit_gc_quarantines(executions)?;
        self.audit_gc_disposals(&audits, executions, max_entries)?;
        Ok(audits)
    }

    fn selected_gc_execution(
        &self,
        space: &SpaceId,
        id: &EntryId,
        max: usize,
    ) -> Result<GcExecutionAudit> {
        self.gc_executions(space, max)?
            .into_iter()
            .find(|e| e.intent.execution_id == *id)
            .ok_or(JournalError::Invariant("unknown GC execution"))
    }

    fn require_gc_execution_live(&self, e: &GcExecutionAudit, now: u64, max: usize) -> Result<()> {
        if e.state != GcExecutionState::Fenced || now >= e.intent.authorization.expires_at_ms {
            return Err(JournalError::Invariant(
                "GC execution authority expired or terminal",
            ));
        }
        let audit = self
            .gc_authorizations(&e.intent.authorization.mark.space_id, max)?
            .into_iter()
            .find(|a| a.intent.authorization_id == e.intent.authorization.authorization_id)
            .ok_or(JournalError::Invariant(
                "GC execution authorization missing",
            ))?;
        if audit.revoked_at_ms.is_some() {
            return Err(JournalError::Invariant("GC execution revoked"));
        }
        self.require_gc_preflight(
            &e.intent.authorization.mark.space_id,
            &e.intent.authorization.mark.mark_id,
            now,
            max,
        )?;
        Ok(())
    }

    pub fn prepare_gc_quarantine<T, E>(
        &self,
        space: &SpaceId,
        id: &EntryId,
        max: usize,
        now: impl Fn() -> std::result::Result<u64, E>,
        inspect: impl FnOnce(&GcExecutionAudit, u64) -> std::result::Result<(T, GcQuarantineIntent), E>,
    ) -> std::result::Result<(Option<(CasAccessGuard, T)>, GcQuarantineAudit), E>
    where
        E: From<JournalError>,
    {
        let mut coordination = self.acquire_cas_coordination()?;
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(JournalError::from)?;
        if let Some(old) = self
            .gc_quarantines(space, max)?
            .into_iter()
            .find(|q| q.intent.execution_id == *id)
        {
            tx.commit().map_err(JournalError::from)?;
            return Ok((None, old));
        }
        let e = self.selected_gc_execution(space, id, max)?;
        self.require_gc_execution_live(&e, now()?, max)?;
        let watermark: i64 = self
            .connection
            .query_row(
                "SELECT observed_at_ms FROM gc_clock WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(JournalError::from)?;
        let (guards, intent) = inspect(&e, watermark as u64)?;
        if intent.execution_id != *id
            || intent.format_version != FORMAT_VERSION
            || intent.prepared_at_watermark_ms != watermark as u64
        {
            return Err(JournalError::Invariant("invalid quarantine observation").into());
        }
        coordination.try_exclusive()?;
        self.require_gc_execution_live(&e, now()?, max)?;
        self.insert_gc_quarantine(&tx, &intent, max)?;
        let q = self.gc_quarantines(space, max)?.into_iter().find(|q| q.intent.execution_id == *id)
            .ok_or(JournalError::Invariant("quarantine disappeared"))?;
        tx.commit().map_err(JournalError::from)?;
        Ok((Some((coordination, guards)), q))
    }

    pub(crate) fn insert_gc_quarantine(&self, tx: &Transaction<'_>, intent: &GcQuarantineIntent, max: usize) -> Result<()> {
        let json = serde_json::to_string(intent)?;
        check_storage_metadata_limit(tx, max, 1, json.len() as u64)?;
        tx.execute(
            "INSERT INTO gc_quarantines VALUES (?1,?2,?3,?4,'prepared')",
            params![
                intent.execution_id.as_str(),
                intent.plan_id.as_str(),
                json,
                ContentId::hash(json.as_bytes()).as_str()
            ],
        )
        .map_err(JournalError::from)?;
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn plan_recovered_custody_step(&self, step: &crate::RecoveredGcCustody, max: usize) -> Result<()> {
        let space = &step.execution.authorization.mark.space_id;
        let id = &step.execution.execution_id;
        let tx = self.connection.unchecked_transaction()?;
        let before = self.selected_gc_execution(space, id, max)?;
        if before.intent != step.execution || step.quarantine.execution_id != *id || step.quarantine.format_version != FORMAT_VERSION {
            return Err(JournalError::Invariant("recovered custody execution binding"));
        }
        use crate::RecoveredGcCustodyPhase as Phase;
        if step.phase.is_restoration() {
            self.audit_gc_owners(space,max)?;
            self.gc_observe_clock(step.observed_at_ms,max)?;
        } else {self.recheck_gc_execution_authority(space, id, max, || Ok::<_,JournalError>(step.observed_at_ms))?;}
        if !step.phase.is_restoration() && step.disposal.is_some() != matches!(step.phase,Phase::PrepareDisposal|Phase::Dispose) {
            return Err(JournalError::Invariant("recovered disposition receipt family"));
        }
        match step.phase {
            Phase::PrepareRestore|Phase::Restore => {
                let q=self.gc_quarantines(space,max)?.into_iter().find(|q|q.intent.execution_id==*id).ok_or(JournalError::Invariant("recovered restoration quarantine missing"))?;
                let disposal=self.gc_disposals(space,max)?.into_iter().find(|d|d.intent.execution_id==*id);
                if !before.content_fenced || q.intent!=step.quarantine || disposal.map(|d|d.intent)!=step.disposal {return Err(JournalError::Invariant("recovered restoration binding differs"));}
                let (prior,next)=if step.phase==Phase::PrepareRestore {(GcQuarantineState::Quarantined,GcQuarantineState::RestorePending)}else{(GcQuarantineState::RestorePending,GcQuarantineState::Restored)};
                if q.state!=prior || tx.execute("UPDATE gc_quarantines SET state=?1 WHERE execution_id=?2 AND state=?3",params![next.as_str(),id.as_str(),prior.as_str()])?!=1 {return Err(JournalError::Invariant("recovered restoration phase differs"));}
                if step.phase==Phase::Restore {
                    tx.execute("INSERT INTO gc_execution_aborts SELECT ?1,observed_at_ms FROM gc_clock WHERE singleton=1",[id.as_str()])?;
                    tx.execute("INSERT INTO gc_disposal_restorations SELECT d.execution_id,c.observed_at_ms FROM gc_disposals d JOIN gc_clock c ON c.singleton=1 WHERE d.execution_id=?1",[id.as_str()])?;
                }
                self.gc_disposals(space,max)?;
            }
            crate::RecoveredGcCustodyPhase::Prepare => {
                if step.quarantine.prepared_at_watermark_ms != step.observed_at_ms { return Err(JournalError::Invariant("recovered quarantine preparation clock")); }
                self.insert_gc_quarantine(&tx, &step.quarantine, max)?;
            }
            crate::RecoveredGcCustodyPhase::Quarantine => {
                let prior = self.gc_quarantines(space,max)?.into_iter().find(|row| row.intent.execution_id == *id).ok_or(JournalError::Invariant("recovered quarantine missing"))?;
                if prior.intent != step.quarantine || prior.state != GcQuarantineState::Prepared { return Err(JournalError::Invariant("recovered quarantine original plan differs")); }
                if tx.execute("UPDATE gc_quarantines SET state='quarantined' WHERE execution_id=?1 AND state='prepared'",[id.as_str()])? != 1 { return Err(JournalError::Invariant("recovered quarantine terminal count")); }
            }
            Phase::PrepareDisposal | Phase::Dispose => {
                let q=self.gc_quarantines(space,max)?.into_iter().find(|q|q.intent.execution_id==*id).ok_or(JournalError::Invariant("recovered disposition quarantine missing"))?;
                let d=step.disposal.as_ref().ok_or(JournalError::Invariant("recovered disposition intent missing"))?;
                if q.state!=GcQuarantineState::Quarantined || q.intent!=step.quarantine || d.execution_id!=*id || d.quarantine!=q.intent {
                    return Err(JournalError::Invariant("recovered disposition original quarantine differs"));
                }
                if step.phase==Phase::PrepareDisposal {
                    if d.admitted_at_ms!=step.observed_at_ms {return Err(JournalError::Invariant("recovered disposition admission time differs"));}
                    Self::insert_gc_disposal(&tx,d,max)?;
                } else {
                    let prior=self.gc_disposals(space,max)?.into_iter().find(|d|d.intent.execution_id==*id).ok_or(JournalError::Invariant("recovered disposition preparation missing"))?;
                    if prior.state!=crate::GcDisposalState::DeletePending || prior.intent!=*d {return Err(JournalError::Invariant("recovered disposition exact predecessor differs"));}
                    if tx.execute("INSERT INTO gc_execution_deletions SELECT ?1,observed_at_ms FROM gc_clock WHERE singleton=1",[id.as_str()])?!=1 {return Err(JournalError::Invariant("recovered disposition deletion count"));}
                }
                self.gc_disposals(space,max)?;
            }
        }
        self.gc_quarantines(space,max)?;
        tx.commit()?;
        Ok(())
    }

    /// Inspect under shared admission, then apply one guarded step under exclusive
    /// CAS and SQLite exclusion. Caller retains native guards through commit.
    pub fn with_gc_quarantine_step<T, E>(
        &self,
        space: &SpaceId,
        id: &EntryId,
        policy: (usize, bool),
        now: impl Fn() -> std::result::Result<u64, E>,
        inspect: impl FnOnce(&GcExecutionAudit, &GcQuarantineAudit) -> std::result::Result<T, E>,
        apply: impl FnOnce(&T, &GcQuarantineAudit, bool) -> std::result::Result<GcQuarantineState, E>,
    ) -> std::result::Result<(Option<(CasAccessGuard, T)>, GcQuarantineAudit), E>
    where
        E: From<JournalError>,
    {
        let (max, restore) = policy;
        let mut coordination = self.acquire_cas_coordination()?;
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(JournalError::from)?;
        let old = self
            .gc_quarantines(space, max)?
            .into_iter()
            .find(|q| q.intent.execution_id == *id)
            .ok_or(JournalError::Invariant("unknown GC quarantine"))?;
        if matches!(
            old.state,
            GcQuarantineState::Restored | GcQuarantineState::Deleted
        ) {
            tx.commit().map_err(JournalError::from)?;
            return Ok((None, old));
        }
        let e = self.selected_gc_execution(space, id, max)?;
        self.audit_gc_owners(space, max)?;
        let guards = inspect(&e, &old)?;
        coordination.try_exclusive()?;
        let revoked: bool = self
            .connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM gc_revocations WHERE authorization_id=?1)",
                [e.intent.authorization.authorization_id.as_str()],
                |r| r.get(0),
            )
            .map_err(JournalError::from)?;
        let mark = self
            .gc_marks(space, max)?
            .into_iter()
            .find(|m| m.intent.mark_id == e.intent.authorization.mark.mark_id)
            .ok_or(JournalError::Invariant("GC quarantine mark missing"))?;
        let restoring = if restore
            || old.state == GcQuarantineState::RestorePending
            || revoked
            || mark.state != GcState::Marked
        {
            true
        } else {
            let time = now()?;
            self.gc_observe_clock(time, max)?;
            time >= e.intent.authorization.expires_at_ms
        };
        let next = apply(&guards, &old, restoring)?;
        if (restoring
            && old.state != GcQuarantineState::RestorePending
            && next != GcQuarantineState::RestorePending)
            || (!restoring
                && old.state == GcQuarantineState::Prepared
                && next != GcQuarantineState::Quarantined)
            || (old.state == GcQuarantineState::RestorePending
                && next != GcQuarantineState::Restored)
            || (old.state == GcQuarantineState::Quarantined && !restoring && next != old.state)
        {
            return Err(JournalError::Invariant("invalid GC quarantine recovery step").into());
        }
        if next != old.state {
            tx.execute(
                "UPDATE gc_quarantines SET state=?1 WHERE execution_id=?2 AND state=?3",
                params![next.as_str(), id.as_str(), old.state.as_str()],
            )
            .map_err(JournalError::from)?;
            if next == GcQuarantineState::Restored {
                tx.execute("INSERT INTO gc_execution_aborts SELECT ?1,observed_at_ms FROM gc_clock WHERE singleton=1",[id.as_str()]).map_err(JournalError::from)?;
                tx.execute(
                    "INSERT INTO gc_disposal_restorations SELECT d.execution_id,c.observed_at_ms FROM gc_disposals d JOIN gc_clock c ON c.singleton=1 WHERE d.execution_id=?1",
                    [id.as_str()],
                ).map_err(JournalError::from)?;
            }
        }
        let q = self
            .gc_quarantines(space, max)?
            .into_iter()
            .find(|q| q.intent.execution_id == *id)
            .ok_or(JournalError::Invariant("quarantine disappeared"))?;
        tx.commit().map_err(JournalError::from)?;
        Ok((Some((coordination, guards)), q))
    }
}

impl crate::JournalReadView<'_> {
    pub(crate) fn audit_gc_quarantines(
        &self,
        executions: &[GcExecutionAudit],
    ) -> Result<Vec<GcQuarantineAudit>> {
        let mut statement = self.connection.prepare(
            "SELECT execution_id,plan_id,CASE WHEN length(CAST(intent AS BLOB))<=2048 THEN intent ELSE '' END,intent_hash,state FROM gc_quarantines ORDER BY execution_id",
        )?;
        let rows = statement.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        let mut audits = Vec::new();
        for row in rows {
            let (id, plan, json, hash, state) = row?;
            let intent: GcQuarantineIntent = serde_json::from_str(&json)?;
            let execution = executions
                .iter()
                .find(|e| e.intent.execution_id.as_str() == id)
                .ok_or(JournalError::Invariant("orphan GC quarantine"))?;
            let watermark: i64 = self.connection.query_row(
                "SELECT observed_at_ms FROM gc_clock WHERE singleton=1",
                [],
                |r| r.get(0),
            )?;
            let state = match state.as_str() {
                "prepared" => GcQuarantineState::Prepared,
                "quarantined" if execution.state == GcExecutionState::Deleted => {
                    GcQuarantineState::Deleted
                }
                "quarantined" => GcQuarantineState::Quarantined,
                "restore_pending" => GcQuarantineState::RestorePending,
                "restored" => GcQuarantineState::Restored,
                _ => return Err(JournalError::Invariant("invalid GC quarantine state")),
            };
            if intent.format_version != FORMAT_VERSION
                || intent.execution_id.as_str() != id
                || intent.plan_id.as_str() != plan
                || ContentId::hash(json.as_bytes()).as_str() != hash
                || intent.prepared_at_watermark_ms < execution.intent.admitted_at_ms
                || intent.prepared_at_watermark_ms >= execution.intent.authorization.expires_at_ms
                || intent.prepared_at_watermark_ms > watermark as u64
                || execution
                    .aborted_at_watermark_ms
                    .is_some_and(|time| time < intent.prepared_at_watermark_ms)
                || (state == GcQuarantineState::Restored)
                    != (execution.state == GcExecutionState::Aborted)
                || (state == GcQuarantineState::Deleted)
                    != (execution.state == GcExecutionState::Deleted)
            {
                return Err(JournalError::Invariant("GC quarantine integrity mismatch"));
            }
            audits.push(GcQuarantineAudit {
                intent,
                state,
                deletion_authorized: false,
                sweep_available: false,
                gc_enabled: false,
            });
        }
        Ok(audits)
    }
}
