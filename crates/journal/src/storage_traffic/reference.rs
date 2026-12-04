//! A caller reference high-water mark on the same owned traffic connection.
use super::*;
use rusqlite::Connection;

pub(super) type ReferenceGate = Arc<Mutex<Option<(String, String, u64)>>>;

#[derive(serde::Serialize)]
pub struct StorageCoverageReferenceRecord {
    pub requested_reference_ms: u64,
    pub prior_reference_ms: Option<u64>,
    pub admitted: bool,
    pub committed: bool,
    pub may_have_committed: bool,
    pub status: &'static str,
    pub error: Option<String>,
}

pub(super) fn install(connection: &Connection) -> Result<ReferenceGate> {
    let gate = Arc::new(Mutex::new(None));
    let held = Arc::clone(&gate);
    connection.create_scalar_function(
        "sync_storage_reference_issue",
        3,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_INNOCUOUS,
        move |context| {
            let actual = (
                context.get::<String>(0)?,
                context.get::<String>(1)?,
                sql_nonnegative(context.get::<i64>(2)?, 2)?,
            );
            let mut value = held.lock().map_err(|_| rusqlite::Error::InvalidQuery)?;
            if value.as_ref() == Some(&actual) {
                *value = None;
                Ok(true)
            } else {
                Ok(false)
            }
        },
    )?;
    Ok(gate)
}

fn schema(connection: &Connection) -> Result<Vec<(String, String, String, Option<String>)>> {
    let mut query = connection.prepare(
        "SELECT CASE WHEN length(CAST(type AS BLOB))<=64 THEN type ELSE '' END,
        CASE WHEN length(CAST(name AS BLOB))<=256 THEN name ELSE '' END,
        CASE WHEN length(CAST(tbl_name AS BLOB))<=256 THEN tbl_name ELSE '' END,
        CASE WHEN length(CAST(sql AS BLOB))<=65536 THEN sql ELSE NULL END
        FROM sqlite_schema ORDER BY type,name LIMIT 65",
    )?;
    let rows = query
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

pub(super) fn schema_version(connection: &Connection) -> Result<u32> {
    let version = connection.pragma_query_value(None, "user_version", |r| r.get::<_, u32>(0))?;
    if version != 1 && version != 2 {
        return Err(JournalError::Invariant(
            "storage traffic exact schema version",
        ));
    }
    let expected = Connection::open_in_memory()?;
    expected.execute_batch(journal_sql!("storage-traffic-schema.sql"))?;
    if version == 2 {
        expected.execute_batch(journal_sql!("storage-coverage-reference.sql"))?;
    }
    let wanted = schema(&expected)?;
    if wanted.is_empty() || wanted.len() > 64 || schema(connection)? != wanted {
        return Err(JournalError::Invariant(
            "storage traffic exact schema changed",
        ));
    }
    Ok(version)
}

pub(super) fn read(connection: &Connection, space: &str, device: &str) -> Result<Option<u64>> {
    if schema_version(connection)? == 1 {
        return Ok(None);
    }
    let rows=connection.prepare("SELECT singleton,CASE WHEN length(CAST(space AS BLOB))<=64 THEN space ELSE '' END,CASE WHEN length(CAST(device AS BLOB))<=64 THEN device ELSE '' END,reference_ms FROM coverage_reference LIMIT 2")?
        .query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    match rows.as_slice() {
        [(1, s, d, value)] if s == space && d == device && *value > 0 => Ok(Some(*value as u64)),
        _ => Err(JournalError::Invariant(
            "storage reference exact singleton/identity",
        )),
    }
}

pub(super) fn arm(gate: &ReferenceGate, space: &str, device: &str, value: u64) -> Result<()> {
    *gate
        .lock()
        .map_err(|_| JournalError::Invariant("storage reference permit poisoned"))? =
        Some((space.to_owned(), device.to_owned(), value));
    Ok(())
}
pub(super) fn consumed(gate: &ReferenceGate) -> Result<()> {
    if gate
        .lock()
        .map_err(|_| JournalError::Invariant("storage reference permit poisoned"))?
        .is_some()
    {
        return Err(JournalError::Invariant(
            "storage reference permit not consumed",
        ));
    }
    Ok(())
}

impl StorageTrafficLedger {
    /// Commits before returning any reference-conditioned observation. Equal values
    /// are idempotent. Caller time is never independent real-time evidence.
    pub fn record_coverage_reference(
        &mut self,
        config: &StorageNodeConfig,
        device: &DeviceId,
        requested: u64,
        deadline: std::time::Instant,
    ) -> StorageCoverageReferenceRecord {
        let mut output = StorageCoverageReferenceRecord {
            requested_reference_ms: requested,
            prior_reference_ms: None,
            admitted: false,
            committed: false,
            may_have_committed: false,
            status: "reference_record_failure",
            error: None,
        };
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
                &self.connection,
                TransactionBehavior::Immediate,
            )?;
            let old = read(&tx, config.space_id.as_str(), device.as_str())?;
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
            arm(
                &self.reference_gate,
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
            consumed(&self.reference_gate)?;
            self.verify_native()?;
            if std::time::Instant::now() >= deadline {
                output.status = "deadline_expired";
                return Err(JournalError::Invariant(
                    "storage reference deadline before commit",
                ));
            }
            output.may_have_committed = true;
            tx.commit()?;
            output.committed = true;
            output.may_have_committed = false;
            self.verify_native()?;
            if read(&self.connection, config.space_id.as_str(), device.as_str())? != Some(requested)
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
        if let Err(error) = result {
            output.error = Some(error.to_string());
        }
        output
    }
}
