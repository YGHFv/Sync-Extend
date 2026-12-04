//! Consume a verified traffic image into a freshly created native ledger.
//! The image supplies rows, never a connection, file, or replacement authority.
use super::*;
use crate::{JournalStorageColumnValue as V, NodeInspectionBounds};
use crate::backup_image::inspection_deadline;
use rusqlite::{Connection, MAIN_DB, types::Value};

fn schema(connection: &Connection) -> Result<Vec<(String, String, String, Option<String>)>> {
    Ok(connection
        .prepare("SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name")?
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?
        .collect::<rusqlite::Result<_>>()?)
}

fn sql_value(value: &V) -> Result<Value> {
    Ok(match value {
        V::Null => Value::Null,
        V::Text(value) => Value::Text(value.clone()),
        V::Integer(value) => Value::Integer(crate::sql_integer(*value)?),
        V::Bytes(value) => Value::Blob(value.clone()),
    })
}

fn insert_statement(table: &str) -> Result<&'static str> {
    match table {
        "traffic" => Ok("INSERT INTO traffic VALUES(?1,?2,?3,?4,?5)"),
        "pages" => Ok("INSERT INTO pages VALUES(?1,?2,?3,?4)"),
        "snapshots" => Ok("INSERT INTO snapshots VALUES(?1,?2,?3,?4)"),
        "coverage_reference" => Ok("INSERT INTO coverage_reference VALUES(?1,?2,?3,?4)"),
        _ => Err(JournalError::Invariant(
            "unknown Storage traffic restore family",
        )),
    }
}

impl StorageTrafficLedger {
    /// Import only into a fresh owner ledger whose immutable owner already
    /// matches `config` and `device`. All admitted rows are re-verified and
    /// inserted under their existing one-use SQL issuance triggers. A failed
    /// call leaves the caller's actual ledger and its close graph available.
    pub fn restore_verified_image(
        &mut self,
        image: &VerifiedStorageTrafficImage,
        config: &StorageNodeConfig,
        device: &DeviceId,
        bounds: NodeInspectionBounds,
    ) -> Result<()> {
        config.validate()?;
        bounds.validate()?;
        self.verify_native()?;

        let maximum = usize::try_from(guard::max_file_bytes(config)?)
            .map_err(|_| JournalError::Invariant("Storage traffic restore size conversion"))?;
        let checked = VerifiedStorageTrafficImage::verify(
            image.bytes().to_vec(),
            image.digest(),
            maximum.min(256 * 1024 * 1024),
            config,
            device,
            bounds,
        )?;
        if checked.rows_digest() != image.rows_digest()
            || checked.charged_bytes() != image.charged_bytes()
        {
            return Err(JournalError::Invariant(
                "Storage traffic restore image audit changed",
            ));
        }

        let mut source = Connection::open_in_memory()?;
        inspection_deadline::install_memory(&mut source)?;
        source.deserialize_read_exact(
            MAIN_DB,
            std::io::Cursor::new(checked.bytes()),
            checked.bytes().len(),
            true,
        )?;
        bounds.configure_planning_connection(&mut source)?;
        let expected_schema = schema(&source)?;
        let source_version=reference::schema_version(&source)?;
        let target_version=reference::schema_version(&self.connection)?;
        let expected_rows = capture::values(&source, config.max_metadata_entries)?;

        let owner_rows = expected_rows
            .iter()
            .find(|(table, _)| table == "owner")
            .ok_or(JournalError::Invariant("Storage traffic restore owner absent"))?;
        if owner_rows.1.len() != 1 {
            return Err(JournalError::Invariant(
                "Storage traffic restore requires one target owner",
            ));
        }
        let current_rows = capture::values(&self.connection, config.max_metadata_entries)?;
        let current_owner = current_rows
            .iter()
            .find(|(table, _)| table == "owner")
            .ok_or(JournalError::Invariant("fresh Storage traffic owner absent"))?;
        if current_owner != owner_rows
            || current_rows.iter().any(|(table, rows)| table != "owner" && !rows.is_empty())
            || target_version!=1
        {
            return Err(JournalError::Invariant(
                "Storage traffic restore target is not a fresh matching ledger",
            ));
        }

        let (traffic_gate, page_gate) = (&self.gate, &self.page_gate);
        let transaction = self.connection.unchecked_transaction()?;
        let result = (|| -> Result<()> {
            if source_version==2 {transaction.execute_batch(journal_sql!("storage-coverage-reference.sql"))?;}
            for (table, rows) in &expected_rows {
                if table == "owner" {
                    continue;
                }
                let sql = insert_statement(table)?;
                for row in rows {
                    inspection_deadline::check()?;
                    match (table.as_str(), row.as_slice()) {
                        (
                            "traffic",
                            [
                                V::Text(request),
                                V::Text(content),
                                V::Text(direction),
                                V::Integer(bytes),
                                V::Integer(at),
                            ],
                        ) => {
                            *traffic_gate.lock().map_err(|_| {
                                JournalError::Invariant("Storage traffic restore permit poisoned")
                            })? = Some((
                                request.clone(),
                                content.clone(),
                                direction.clone(),
                                *bytes,
                                *at,
                            ));
                        }
                        (
                            "pages" | "snapshots",
                            [V::Text(id), V::Text(_), V::Text(hash), V::Integer(at)],
                        ) => {
                            *page_gate.lock().map_err(|_| {
                                JournalError::Invariant("Storage page restore permit poisoned")
                            })? = Some((id.clone(), hash.clone(), *at));
                        }
                        ("coverage_reference",[V::Integer(1),V::Text(space),V::Text(device),V::Integer(value)]) => {
                            reference::arm(&self.reference_gate,space,device,*value)?;
                        }
                        _ => {
                            return Err(JournalError::Invariant(
                                "Storage traffic restore exact row columns",
                            ));
                        }
                    }
                    let values = row.iter().map(sql_value).collect::<Result<Vec<_>>>()?;
                    if transaction.execute(sql, rusqlite::params_from_iter(values))? != 1 {
                        return Err(JournalError::Invariant(
                            "Storage traffic restore exact insert count",
                        ));
                    }
                    reference::consumed(&self.reference_gate)?;
                    if traffic_gate.lock().map_err(|_| {
                        JournalError::Invariant("Storage traffic restore permit poisoned")
                    })?.is_some()
                        || page_gate.lock().map_err(|_| {
                            JournalError::Invariant("Storage page restore permit poisoned")
                        })?.is_some()
                    {
                        return Err(JournalError::Invariant(
                            "Storage traffic restore one-use permit was not consumed",
                        ));
                    }
                }
            }
            Ok(())
        })();
        // A failed row must not leave a permit armed for any later operation.
        if let Ok(mut permit) = traffic_gate.lock() {
            *permit = None;
        }
        if let Ok(mut permit) = page_gate.lock() {
            *permit = None;
        }
        if let Ok(mut permit)=self.reference_gate.lock(){*permit=None;}
        result?;
        transaction.commit()?;

        let actual_rows = capture::values(&self.connection, config.max_metadata_entries)?;
        if actual_rows != expected_rows || schema(&self.connection)? != expected_schema {
            return Err(JournalError::Invariant(
                "Storage traffic restored complete rows/schema differ",
            ));
        }
        let (charged, _) = self.audit(config, device)?;
        if charged != checked.charged_bytes() {
            return Err(JournalError::Invariant(
                "Storage traffic restored cumulative charges differ",
            ));
        }
        self.verify_native()?;
        Ok(())
    }
}
