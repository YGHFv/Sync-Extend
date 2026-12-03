//! Independently signed forwarding provenance; current approvals are supplied separately.
use crate::{
    Journal, JournalError, RemotePublicationProof, Result,
    storage_inventory::reader::{ColumnKind, ColumnSpec, TableSpec},
};
use rusqlite::{
    Connection, OptionalExtension, Transaction, TransactionBehavior, params, types::Value,
};
use std::collections::BTreeMap;
use sync_extend_core_model::{ContentId, SpaceId};
use sync_extend_transport::ForwardedPageEnvelope;

const fn c(name: &'static str, kind: ColumnKind, pk: usize) -> ColumnSpec {
    ColumnSpec {
        name,
        kind,
        primary_key: pk,
        not_null: true,
        default: None,
    }
}
pub(crate) const TABLES: &[TableSpec] = &[TableSpec {
    name: "forwarded_page_inbox",
    columns: &[
        c("request_id", ColumnKind::Text(64), 1),
        c("space_id", ColumnKind::Text(32), 0),
        c("origin_device_id", ColumnKind::Text(64), 0),
        c("forwarding_device_id", ColumnKind::Text(64), 0),
        c("receiver_device_id", ColumnKind::Text(64), 0),
        c("after_sequence", ColumnKind::Integer, 0),
        c("last_sequence", ColumnKind::Integer, 0),
        c("tip_sequence", ColumnKind::Integer, 0),
        c("envelope_hash", ColumnKind::Text(64), 0),
        c("envelope", ColumnKind::Text(crate::MAX_OPERATION_BYTES), 0),
    ],
}];

fn invalid() -> JournalError {
    JournalError::Invariant("forwarded inbox independent identity/signature/provenance")
}

/// Exact encodings verified for this immutable input. Each audit still reads
/// the real tables, compares every column, and checks all inbox memberships.
pub(crate) struct VerifiedRows<'a> {
    envelope: &'a ForwardedPageEnvelope,
    page: Vec<Value>,
    proofs: BTreeMap<String, (RemotePublicationProof, Vec<Value>)>,
}

impl<'a> VerifiedRows<'a> {
    pub(crate) fn new(envelope: &'a ForwardedPageEnvelope) -> Result<Self> {
        let page = values(envelope)?;
        let mut proofs = BTreeMap::new();
        for signed in &envelope.signed_page.page.operations {
            let proof = RemotePublicationProof {
                public_key: envelope.origin.public_key,
                operation: signed.operation.clone(),
                signature: signed.signature.clone(),
            };
            let columns = crate::original_provenance::columns(&proof)?;
            if proofs.insert(proof.operation.op_id.to_string(), (proof, columns)).is_some() {
                return Err(invalid());
            }
        }
        Ok(Self { envelope, page, proofs })
    }

    pub(crate) fn proof_row(&self, id: &str) -> Option<&(RemotePublicationProof, Vec<Value>)> {
        self.proofs.get(id)
    }

    pub(crate) fn envelope(&self) -> &'a ForwardedPageEnvelope {
        self.envelope
    }

    pub(crate) fn inbox_columns(&self) -> &[Value] {
        &self.page
    }
}

pub(crate) fn values(envelope: &ForwardedPageEnvelope) -> Result<Vec<Value>> {
    let signed = &envelope.signed_page;
    let page = &signed.page;
    signed
        .verify(
            &envelope.origin,
            &envelope.forwarder,
            &envelope.receiver,
            &page.channel_binding,
            page.after_sequence,
        )
        .map_err(|_| invalid())?;
    if page.operations.is_empty() {
        return Err(invalid());
    }
    let bytes = serde_json::to_string(envelope)?;
    if bytes.len() > crate::MAX_OPERATION_BYTES {
        return Err(JournalError::Invariant(
            "forwarded inbox envelope byte bound",
        ));
    }
    let last = page.operations.last().ok_or_else(invalid)?;
    Ok(vec![
        Value::Text(page.request_id().map_err(|_| invalid())?.to_string()),
        Value::Text(page.space_id.to_string()),
        Value::Text(page.origin_device.to_string()),
        Value::Text(page.forwarding_device.to_string()),
        Value::Text(page.receiver_device.to_string()),
        Value::Integer(crate::sql_integer(page.after_sequence)?),
        Value::Integer(crate::sql_integer(last.operation.payload.origin_seq)?),
        Value::Integer(crate::sql_integer(page.tip_sequence)?),
        Value::Text(ContentId::hash(bytes.as_bytes()).to_string()),
        Value::Text(bytes),
    ])
}

pub(crate) fn validate_schema(connection: &Connection) -> Result<()> {
    type Object = (String, String, String, Option<String>);
    fn objects(connection: &Connection) -> Result<Vec<Object>> {
        Ok(connection
            .prepare_cached(
                "SELECT type,name,tbl_name,sql FROM main.sqlite_schema
                 WHERE instr(name,'forwarded_page_inbox')=1 OR tbl_name='forwarded_page_inbox'
                 ORDER BY type,name",
            )?
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?
            .collect::<rusqlite::Result<_>>()?)
    }
    let shadow: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema
         WHERE instr(name,'forwarded_page_inbox')=1 OR tbl_name='forwarded_page_inbox')",
        [],
        |row| row.get(0),
    )?;
    static EXPECTED: std::sync::OnceLock<Vec<Object>> = std::sync::OnceLock::new();
    if EXPECTED.get().is_none() {
        let expected = Connection::open_in_memory()?;
        expected.execute_batch(journal_sql!("migration-056.sql"))?;
        let definitions = objects(&expected)?;
        let _ = EXPECTED.set(definitions);
    }
    let expected = EXPECTED.get().ok_or(crate::JournalError::Invariant(
        "compiled reference catalog absent",
    ))?;
    if shadow || objects(connection)? != *expected {
        return Err(JournalError::Invariant(
            "forwarded inbox schema/trigger/index/TEMP",
        ));
    }
    Ok(())
}

pub(crate) fn audit(connection: &Connection) -> Result<Vec<ForwardedPageEnvelope>> {
    let proofs = crate::original_provenance::audit(connection)?;
    audit_with_proofs(connection, &proofs, None)
}

pub(super) fn audit_with_proofs(connection: &Connection, proofs: &[RemotePublicationProof], verified: Option<&VerifiedRows<'_>>) -> Result<Vec<ForwardedPageEnvelope>> {
    validate_schema(connection)?;
    crate::storage_inventory::reader::preflight(
        connection,
        TABLES,
        crate::limits::MAX_ENTRIES,
        crate::limits::MAX_ENTRIES as u64 * 1024,
    )?;
    let mut statement = connection.prepare_cached(
        "SELECT request_id,space_id,origin_device_id,forwarding_device_id,receiver_device_id,after_sequence,
         last_sequence,tip_sequence,envelope_hash,envelope FROM main.forwarded_page_inbox
         ORDER BY request_id",
    )?;
    let rows = statement
        .query_map([], |row| {
            (0..10)
                .map(|i| row.get::<_, Value>(i))
                .collect::<rusqlite::Result<Vec<_>>>()
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut result = Vec::new();
    for row in rows {
        let Value::Text(json) = &row[9] else {
            return Err(invalid());
        };
        let envelope = match verified.filter(|verified| verified.page == row) {
            Some(verified) => verified.envelope.clone(),
            None => {
                let envelope: ForwardedPageEnvelope = serde_json::from_str(json)?;
                if values(&envelope)? != row { return Err(invalid()); }
                envelope
            }
        };
        for signed in &envelope.signed_page.page.operations {
            let original = RemotePublicationProof {
                public_key: envelope.origin.public_key,
                operation: signed.operation.clone(),
                signature: signed.signature.clone(),
            };
            if !proofs.contains(&original) {
                return Err(invalid());
            }
        }
        result.push(envelope);
    }
    Ok(result)
}

impl Journal {
    /// Current approval is supplied independently; persisted wire keys never approve themselves.
    pub fn retain_forwarded_page(
        &self,
        envelope: &ForwardedPageEnvelope,
        approved_origin: &[u8; 32],
        approved_forwarder: &[u8; 32],
    ) -> Result<bool> {
        if &envelope.origin.public_key != approved_origin
            || &envelope.forwarder.public_key != approved_forwarder
        {
            return Err(invalid());
        }
        let values = values(envelope)?;
        let page = &envelope.signed_page.page;
        let bounds = self.writer_capacity_limits(self.max_storage_entries)?;
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        if self.state("space_id")?.as_deref() != Some(page.space_id.as_str())
            || self.state("device_id")?.as_deref() != Some(page.receiver_device.as_str())
        {
            return Err(invalid());
        }
        let before = self.read_view().audit_original_provenance_capacity(
            &page.space_id,
            crate::limits::MAX_ENTRIES,
            bounds,
        )?;
        let retained = crate::original_provenance::audit(&self.connection)?;
        for signed in &page.operations {
            if !retained.contains(&RemotePublicationProof {
                public_key: *approved_origin,
                operation: signed.operation.clone(),
                signature: signed.signature.clone(),
            }) {
                return Err(invalid());
            }
        }
        let existing: Option<String> = tx
            .query_row(
                "SELECT envelope FROM main.forwarded_page_inbox WHERE request_id=?1",
                [page.request_id().map_err(|_| invalid())?.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        let Value::Text(json) = &values[9] else {
            return Err(invalid());
        };
        if let Some(old) = existing {
            if &old != json {
                return Err(invalid());
            }
            tx.commit()?;
            return Ok(false);
        }
        let bytes: u64 = values
            .iter()
            .map(|v| match v {
                Value::Text(s) => s.len() as u64,
                Value::Integer(_) => 8,
                _ => 0,
            })
            .sum();
        let prior = before.report.accounted_total();
        if !before.report.within_accounted_limits()
            || prior
                .rows
                .checked_add(1)
                .is_none_or(|n| n > bounds.max_rows)
            || prior
                .logical_bytes
                .checked_add(bytes)
                .is_none_or(|n| n > bounds.max_logical_bytes)
        {
            return Err(JournalError::Invariant(
                "original inbox preeffect current/peak capacity",
            ));
        }
        let _permit = self.original_operation_issuance.permit(values.clone())?;
        if tx.execute(
            "INSERT INTO main.forwarded_page_inbox VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            rusqlite::params_from_iter(&values),
        )? != 1
        {
            return Err(invalid());
        }
        let after = self.read_view().audit_original_provenance_capacity(
            &page.space_id,
            crate::limits::MAX_ENTRIES,
            bounds,
        )?;
        let old: BTreeMap<_, _> = before
            .rows
            .iter()
            .map(|r| {
                (
                    (r.table().to_owned(), r.primary_key().to_vec()),
                    r.fingerprint(),
                )
            })
            .collect();
        let mut next: BTreeMap<_, _> = after
            .rows
            .iter()
            .map(|r| {
                (
                    (r.table().to_owned(), r.primary_key().to_vec()),
                    r.fingerprint(),
                )
            })
            .collect();
        let key = (
            "forwarded_page_inbox".to_owned(),
            vec![page.request_id().map_err(|_| invalid())?.to_string()],
        );
        if next.remove(&key).is_none()
            || next != old
            || after.report.accounted_total().rows != prior.rows + 1
            || after.report.accounted_total().logical_bytes != prior.logical_bytes + bytes
            || !after.report.within_accounted_limits()
        {
            return Err(JournalError::Invariant(
                "original inbox exact allmain postwrite",
            ));
        }
        tx.commit()?;
        Ok(true)
    }

    /// Read only a bounded page set. Callers must recheck approval and native state before retry.
    pub fn forwarded_pages(
        &self,
        space: &SpaceId,
        max: usize,
    ) -> Result<Vec<ForwardedPageEnvelope>> {
        if max == 0 || max > crate::limits::MAX_ENTRIES {
            return Err(JournalError::Invariant("original inbox list bound"));
        }
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Deferred)?;
        let bounds = self.writer_capacity_limits(self.max_storage_entries)?;
        self.read_view().audit_original_provenance_capacity(
            space,
            crate::limits::MAX_ENTRIES,
            bounds,
        )?;
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM (SELECT 1 FROM main.forwarded_page_inbox
             WHERE space_id=?1 LIMIT ?2)",
            params![space.as_str(), max as i64 + 1],
            |row| row.get(0),
        )?;
        if count > max as i64 {
            return Err(JournalError::Invariant(
                "original inbox listing requires backpressure",
            ));
        }
        let receiver = self.state("device_id")?.ok_or_else(invalid)?;
        let result = audit(&self.connection)?;
        if result.iter().any(|e| {
            e.signed_page.page.space_id != *space || e.receiver.device_id.as_str() != receiver
        }) {
            return Err(invalid());
        }
        tx.commit()?;
        Ok(result)
    }
}
