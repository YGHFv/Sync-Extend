//! Bounded read-only session observations, not native permission or a certificate.
use crate::{Journal, JournalError, Result};
use rusqlite::params;
use sync_extend_core_model::{Operation, SpaceId};

pub struct OriginalSessionOperationObservation {
    pub operation: Operation,
    pub materialized: bool,
}

impl Journal {
    pub fn original_session_history(
        &self,
        space: &SpaceId,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<Vec<OriginalSessionOperationObservation>> {
        if !(1..=8192).contains(&max_rows)
            || !(1..=64 * 1024 * 1024).contains(&max_bytes)
            || self.state("space_id")?.as_deref() != Some(space.as_str())
        {
            return Err(JournalError::Invariant(
                "supported session history identity/bounds",
            ));
        }
        let mut q = self.connection.prepare(
            "SELECT CASE WHEN length(CAST(payload AS BLOB))<=1048576 THEN payload ELSE NULL END,state
             FROM operations WHERE space_id=?1 ORDER BY origin_device_id,origin_seq LIMIT ?2")?;
        let mut rows = q.query(params![space.as_str(), (max_rows + 1) as i64])?;
        let mut result = Vec::new();
        let mut used = 0usize;
        while let Some(row) = rows.next()? {
            if result.len() == max_rows {
                return Err(JournalError::Invariant(
                    "supported session history row bound",
                ));
            }
            let json: String = row.get(0)?;
            used = used
                .checked_add(json.len())
                .filter(|n| *n <= max_bytes)
                .ok_or(JournalError::Invariant(
                    "supported session history byte bound",
                ))?;
            let state: String = row.get(1)?;
            let operation: Operation = serde_json::from_str(&json)?;
            operation.validate()?;
            if operation.payload.space_id != *space {
                return Err(JournalError::Invariant(
                    "supported session history foreign operation",
                ));
            }
            result.push(OriginalSessionOperationObservation {
                operation,
                materialized: state == "materialized",
            });
        }
        Ok(result)
    }
}
