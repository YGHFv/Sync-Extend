//! One original traffic mutation body for ordinary and sealed service owners.
use super::*;
use std::cell::Cell;
use rusqlite::{Connection,Transaction};

#[derive(Default)]
pub(super) struct CommitFacts {pub(super) attempted:Cell<bool>,pub(super) committed:Cell<bool>}
pub(super) struct TrafficOperations<'a> {
    pub(super) connection:&'a Connection,
    pub(super) gate:&'a issuance::TrafficGate,
    pub(super) page_gate:&'a issuance::PageGate,
    pub(super) reference_gate:&'a reference::ReferenceGate,
    pub(super) query_budget:&'a guard::QueryBudget,
    pub(super) audit_original:&'a dyn Fn(&StorageNodeConfig,&DeviceId)->Result<(u64,usize)>,
    pub(super) verify_original:&'a dyn Fn()->Result<()>,
    pub(super) commits:Option<&'a CommitFacts>,
}
impl<'a> TrafficOperations<'a> {
    // Ordinary call sites construct their borrowed closures in with_ordinary;
    // a context never owns/raw-extracts a Connection or outlives its SQL loan.
    pub(super) fn with_ordinary<R>(ledger:&StorageTrafficLedger,operation:impl FnOnce(&TrafficOperations<'_>)->R)->R{
        let audit=|config:&StorageNodeConfig,device:&DeviceId|ledger.audit(config,device);
        let verify=||ledger.verify_native();
        operation(&TrafficOperations{connection:&ledger.connection,gate:&ledger.gate,page_gate:&ledger.page_gate,
            reference_gate:&ledger.reference_gate,query_budget:&ledger.query_budget,
            audit_original:&audit,verify_original:&verify,commits:None})
    }
    pub(super) fn audit(&self,config:&StorageNodeConfig,device:&DeviceId)->Result<(u64,usize)>{(self.audit_original)(config,device)}
    pub(super) fn verify_native(&self)->Result<()>{(self.verify_original)()}
    fn commit(&self,transaction:Transaction<'_>)->Result<()>{
        if let Some(facts)=self.commits{facts.attempted.set(true);}
        transaction.commit()?;
        if let Some(facts)=self.commits{facts.committed.set(true);}
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn charge(
        &self,
        config: &StorageNodeConfig,
        device: &DeviceId,
        request: &ContentId,
        chunk: &ContentId,
        direction: &str,
        bytes: u64,
        at: u64,
    ) -> Result<()> {
        config.validate()?;
        if !config.enabled
            || !matches!(direction, "ingress" | "egress")
            || (direction == "ingress" && at >= config.expires_at_ms)
            || bytes > config.max_request_bytes
        {
            return Err(JournalError::Invariant(
                "storage traffic expired/invalid charge",
            ));
        }
        let tx =
            rusqlite::Transaction::new_unchecked(self.connection, TransactionBehavior::Immediate)?;
        let (before, count) = self.audit(config, device)?;
        let old: Option<u64> = tx
            .query_row(
                "SELECT bytes FROM traffic WHERE request=?1 AND content=?2 AND direction=?3",
                params![request.as_str(), chunk.as_str(), direction],
                |row| sql_nonnegative(row.get::<_, i64>(0)?, 0),
            )
            .optional()?;
        if let Some(old) = old {
            if old != bytes {
                return Err(JournalError::Invariant("traffic retry charge differs"));
            }
            self.commit(tx)?;
            return Ok(());
        }
        if count >= config.max_metadata_entries
            || before
                .checked_add(bytes)
                .is_none_or(|sum| sum > config.max_traffic_bytes)
        {
            return Err(JournalError::Invariant("storage traffic quota exhausted"));
        }
        *self
            .gate
            .lock()
            .map_err(|_| JournalError::Invariant("storage traffic gate poisoned"))? = Some((
            request.to_string(),
            chunk.to_string(),
            direction.to_owned(),
            bytes,
            at,
        ));
        let outcome = tx.execute(
            "INSERT INTO traffic VALUES(?1,?2,?3,?4,?5)",
            params![
                request.as_str(),
                chunk.as_str(),
                direction,
                crate::sql_integer(bytes)?,
                crate::sql_integer(at)?
            ],
        );
        *self
            .gate
            .lock()
            .map_err(|_| JournalError::Invariant("storage traffic gate poisoned"))? = None;
        if outcome? != 1 {
            return Err(JournalError::Invariant("storage traffic exact insert"));
        }
        let (after, rows) = self.audit(config, device)?;
        if after != before + bytes || rows != count + 1 {
            return Err(JournalError::Invariant(
                "storage traffic exact postwrite receipt",
            ));
        }
        self.commit(tx)?;
        Ok(())
    }

    pub(super) fn retain_page(
        &self,
        config: &StorageNodeConfig,
        device: &DeviceId,
        envelope: &ForwardedPageEnvelope,
        at: u64,
    ) -> Result<ContentId> {
        config.admits(
            &envelope.origin.device_id,
            &envelope.forwarder.device_id,
            at,
        )?;
        StorageTrafficLedger::approved_envelope(config, device, envelope)?;
        let id = envelope
            .signed_page
            .page
            .storage_id()
            .map_err(|_| JournalError::Invariant("storage page stable identity"))?;
        let json = serde_json::to_string(envelope)?;
        if json.len() > 2 * 1024 * 1024 {
            return Err(JournalError::Invariant("storage page envelope bytes"));
        }
        let digest = ContentId::hash(json.as_bytes());
        let tx =
            rusqlite::Transaction::new_unchecked(self.connection, TransactionBehavior::Immediate)?;
        self.audit(config, device)?;
        let old: Option<String> = tx
            .query_row(
                "SELECT envelope FROM pages WHERE storage_id=?1",
                [id.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(old) = old {
            let prior: ForwardedPageEnvelope = serde_json::from_str(&old)?;
            // A new channel envelope must preserve the exact independently signed page.
            if prior
                .signed_page
                .page
                .storage_id()
                .map_err(|_| JournalError::Invariant("storage prior page identity"))?
                != id
                || prior.signed_page.page.operations != envelope.signed_page.page.operations
                || prior.origin.public_key != envelope.origin.public_key
                || prior.receiver.public_key != envelope.receiver.public_key
            {
                return Err(JournalError::Invariant("storage page collision"));
            }
            self.commit(tx)?;
            return Ok(id);
        }
        let (_, count) = self.audit(config, device)?;
        let bytes: u64 = tx.query_row(
            "SELECT COALESCE(SUM(length(CAST(envelope AS BLOB))),0) FROM
             (SELECT envelope FROM pages UNION ALL SELECT envelope FROM snapshots)",
            [],
            |row| sql_nonnegative(row.get::<_, i64>(0)?, 0),
        )?;
        if count >= config.max_metadata_entries
            || bytes
                .checked_add(json.len() as u64)
                .is_none_or(|sum| sum > config.max_metadata_entries as u64 * 1024)
        {
            return Err(JournalError::Invariant(
                "storage durable page metadata quota",
            ));
        }
        *self
            .page_gate
            .lock()
            .map_err(|_| JournalError::Invariant("storage page gate poisoned"))? =
            Some((id.to_string(), digest.to_string(), at));
        let outcome = tx.execute(
            "INSERT INTO pages VALUES(?1,?2,?3,?4)",
            params![id.as_str(), json, digest.as_str(), crate::sql_integer(at)?],
        );
        *self
            .page_gate
            .lock()
            .map_err(|_| JournalError::Invariant("storage page gate poisoned"))? = None;
        if outcome? != 1 {
            return Err(JournalError::Invariant("storage durable page exact insert"));
        }
        self.audit(config, device)?;
        self.commit(tx)?;
        Ok(id)
    }

    pub(super) fn retain_snapshot(
        &self,
        config: &StorageNodeConfig,
        device: &DeviceId,
        envelope: &ForwardedSnapshotEnvelope,
        at: u64,
    ) -> Result<ContentId> {
        config.admits(
            &envelope.origin.device_id,
            &envelope.forwarder.device_id,
            at,
        )?;
        StorageTrafficLedger::approved_snapshot(config, device, envelope)?;
        let id = envelope
            .report_id()
            .map_err(|_| JournalError::Invariant("storage snapshot durable identity"))?;
        let json = serde_json::to_string(envelope)?;
        if json.len() > 8 * 1024 * 1024 + 128 * 1024 {
            return Err(JournalError::Invariant("storage snapshot metadata bytes"));
        }
        let digest = ContentId::hash(json.as_bytes());
        let tx =
            rusqlite::Transaction::new_unchecked(self.connection, TransactionBehavior::Immediate)?;
        let (_, count) = self.audit(config, device)?;
        let old: Option<String> = tx
            .query_row(
                "SELECT envelope FROM snapshots WHERE storage_id=?1",
                [id.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(old) = old {
            let prior: ForwardedSnapshotEnvelope = serde_json::from_str(&old)?;
            if prior.signed_report != envelope.signed_report {
                return Err(JournalError::Invariant(
                    "storage snapshot identity collision",
                ));
            }
            self.commit(tx)?;
            return Ok(id);
        }
        let bytes: u64 = tx.query_row(
            "SELECT COALESCE(SUM(length(CAST(envelope AS BLOB))),0) FROM
             (SELECT envelope FROM pages UNION ALL SELECT envelope FROM snapshots)",
            [],
            |row| sql_nonnegative(row.get::<_, i64>(0)?, 0),
        )?;
        if count >= config.max_metadata_entries
            || bytes
                .checked_add(json.len() as u64)
                .is_none_or(|sum| sum > config.max_metadata_entries as u64 * 1024)
        {
            return Err(JournalError::Invariant(
                "storage snapshot aggregate metadata quota",
            ));
        }
        *self
            .page_gate
            .lock()
            .map_err(|_| JournalError::Invariant("storage snapshot gate poisoned"))? =
            Some((id.to_string(), digest.to_string(), at));
        let outcome = tx.execute(
            "INSERT INTO snapshots VALUES(?1,?2,?3,?4)",
            params![id.as_str(), json, digest.as_str(), crate::sql_integer(at)?],
        );
        *self
            .page_gate
            .lock()
            .map_err(|_| JournalError::Invariant("storage snapshot gate poisoned"))? = None;
        if outcome? != 1 {
            return Err(JournalError::Invariant("storage snapshot exact insert"));
        }
        self.audit(config, device)?;
        self.commit(tx)?;
        Ok(id)
    }
    pub(super) fn record_reference(&self,config:&StorageNodeConfig,device:&DeviceId,requested:u64,
        deadline:std::time::Instant,output:&mut StorageCoverageReferenceRecord)->Result<()>{
        let result = (|| -> Result<()> {
            if requested == 0 || requested > i64::MAX as u64 {
                return Err(JournalError::Invariant("storage reference range"));
            }
            self.audit(config, device)?;
            if std::time::Instant::now() >= deadline {
                output.status = "deadline_expired";
                return Err(JournalError::Invariant(
                    "storage reference deadline before transaction",
                ));
            }
            let tx = rusqlite::Transaction::new_unchecked(
                self.connection,
                TransactionBehavior::Immediate,
            )?;
            let old = reference::read(&tx, config.space_id.as_str(), device.as_str())?;
            output.prior_reference_ms = old;
            if old.is_some_and(|value| requested < value) {
                output.status = "reference_rollback";
                return Err(JournalError::Invariant(
                    "caller reference is below durable high-water mark",
                ));
            }
            if old == Some(requested) {
                tx.rollback()?;
                output.admitted = true;
                output.status = "reference_equal_idempotent";
                return Ok(());
            }
            if old.is_none() {
                tx.execute_batch(journal_sql!("storage-coverage-reference.sql"))?;
            }
            reference::arm(
                self.reference_gate,
                config.space_id.as_str(),
                device.as_str(),
                requested,
            )?;
            let changed = if old.is_none() {
                tx.execute(
                    "INSERT INTO coverage_reference VALUES(1,?1,?2,?3)",
                    params![
                        config.space_id.as_str(),
                        device.as_str(),
                        crate::sql_integer(requested)?
                    ],
                )?
            } else {
                tx.execute("UPDATE coverage_reference SET reference_ms=?1 WHERE singleton=1 AND reference_ms=?2",
                    params![crate::sql_integer(requested)?,crate::sql_integer(old.expect("existing reference"))?])?
            };
            if changed != 1 {
                return Err(JournalError::Invariant(
                    "storage reference exact mutation count",
                ));
            }
            reference::consumed(self.reference_gate)?;
            self.verify_native()?;
            if std::time::Instant::now() >= deadline {
                output.status = "deadline_expired";
                return Err(JournalError::Invariant(
                    "storage reference deadline before commit",
                ));
            }
            output.may_have_committed = true;
            self.commit(tx)?;
            output.committed = true;
            output.may_have_committed = false;
            self.verify_native()?;
            if reference::read(self.connection, config.space_id.as_str(), device.as_str())? != Some(requested)
            {
                return Err(JournalError::Invariant(
                    "storage reference post-commit changed",
                ));
            }
            output.admitted = true;
            output.status = "reference_committed";
            Ok(())
        })();
        if let Ok(mut gate) = self.reference_gate.lock() {
            *gate = None;
        }
        if let Err(error) = &result {
            output.error = Some(error.to_string());
        }
        result
    }
}
