//! One real-clock observation shared by original-memory planning and live SQL.
//! This private value is neither serialized authority nor a replacement clock.
use super::*;
use crate::{JournalStoredRow, JournalStorageColumnValue, storage_capacity::CapacitySnapshot};

/// Constructed only from a complete audit of the actual original connection.
/// The original owner keeps the same value through prediction and live commit;
/// a digest can bind its intent but cannot reconstruct this owned observation.
pub(crate) struct OriginalCommitRetention {
    space: SpaceId,
    before: ContentId,
    now: Option<ClockRecord>,
}

fn rows_digest(rows: &[JournalStoredRow]) -> Result<ContentId> {
    let mut hash = blake3::Hasher::new();
    hash.update(b"sync-extend.original-retention-complete-baseline.v1");
    hash.update(&(rows.len() as u64).to_le_bytes());
    for row in rows {
        crate::backup_image::inspection_deadline::check()?;
        hash.update(row.fingerprint().as_str().as_bytes());
    }
    Ok(ContentId::from_hasher(&hash))
}

fn text<'a>(row: &'a JournalStoredRow, name: &str) -> Result<&'a str> {
    match row.columns().iter().find(|column| column.name == name).map(|column| &column.value) {
        Some(JournalStorageColumnValue::Text(value)) => Ok(value),
        _ => Err(invalid("original retention audited text column absent")),
    }
}

/// Only an already fully audited row set is accepted by the original caller.
/// Recheck the exact record spellings/columns here so the clock is never chosen
/// from an unchecked numeric policy hint or from the operation's timestamp.
pub(crate) fn audited_policy_days(rows: &[JournalStoredRow], space: &SpaceId) -> Result<u32> {
    let mut previous = None;
    let mut revision = 0u64;
    let mut observed = 0u64;
    let mut minimum_days = 0;
    for row in rows.iter().filter(|row| row.table() == "deletion_retention_policies") {
        crate::backup_image::inspection_deadline::check()?;
        if text(row, "space_id")? != space.as_str() {
            return Err(invalid("original retention audited policy foreign space"));
        }
        let record: PolicyRecord = decode(text(row, "record")?, text(row, "record_hash")?)?;
        revision = revision.checked_add(1).ok_or(invalid("original retention policy revision overflow"))?;
        if record.format_version != FORMAT_VERSION || record.space_id != *space
            || record.revision != revision || record.previous != previous
            || record.observed_at_ms == 0 || record.observed_at_ms < observed
            || policy_columns(&record)? != row.columns()
        {
            return Err(invalid("original retention audited policy chain differs"));
        }
        retention_milliseconds(u64::from(record.minimum_days))?;
        previous = Some(text(row, "record_hash")?.parse()?);
        observed = record.observed_at_ms;
        minimum_days = record.minimum_days;
    }
    Ok(minimum_days)
}

impl OriginalCommitRetention {
    pub(crate) fn capture(rows: &[JournalStoredRow], space: &SpaceId) -> Result<Self> {
        let minimum_days = audited_policy_days(rows, space)?;
        let now = if minimum_days == 0 {
            // Preserve default0: no clock observation or metadata write.
            None
        } else {
            let mut prior = None;
            for row in rows.iter().filter(|row| row.table() == "deletion_retention_clock") {
                crate::backup_image::inspection_deadline::check()?;
                let record: ClockRecord = decode(text(row, "record")?, text(row, "record_hash")?)?;
                if prior.is_some() || record.format_version != FORMAT_VERSION
                    || record.space_id != *space || record.clock_revision != DELETION_CLOCK_REVISION
                    || record.watermark_ms == 0 || clock_columns(&record)? != row.columns()
                {
                    return Err(invalid("original retention audited clock differs"));
                }
                prior = Some(record);
            }
            let prior = prior.ok_or(invalid("original nonzero retention clock missing"))?;
            let observed = u64::try_from(local_now_ms()?).map_err(|_| {
                JournalError::RetentionClockUncertain("original retention observation time unknown")
            })?;
            if observed < prior.watermark_ms {
                return Err(JournalError::RetentionClockUncertain("local retention clock moved backwards"));
            }
            Some(ClockRecord {
                format_version: FORMAT_VERSION,
                space_id: space.clone(),
                clock_revision: prior.clock_revision,
                watermark_ms: observed,
            })
        };
        Ok(Self { space: space.clone(), before: rows_digest(rows)?, now })
    }

    pub(crate) fn intent_digest(&self) -> Result<ContentId> {
        Ok(ContentId::hash(&serde_json::to_vec(&(
            "sync-extend.original-retention-observation.v1", &self.space, &self.before, &self.now,
        ))?))
    }

    /// Called inside the actual ordinary IMMEDIATE transaction, before history
    /// SQL. This rebinds policy, revision, watermark and every other original
    /// row atomically; memory prediction cannot advance the original clock.
    pub(crate) fn verify_before(&self, space: &SpaceId, rows: &[JournalStoredRow]) -> Result<()> {
        if self.space != *space || rows_digest(rows)? != self.before {
            return Err(invalid("original retention complete live baseline changed"));
        }
        Ok(())
    }

    pub(crate) fn enabled(&self) -> bool { self.now.is_some() }

    pub(crate) fn apply_in_transaction(
        &self,
        journal: &Journal,
        tx: &Transaction<'_>,
        manifest: &Manifest,
        before_retention: &CapacitySnapshot,
    ) -> Result<()> {
        let Some(now) = self.now.as_ref() else { return Ok(()); };
        if manifest.space_id != self.space || tx.is_autocommit() {
            return Err(invalid("original retention same commit transaction required"));
        }
        let current = journal.read_view().current(&self.space)?
            .ok_or(invalid("original retention committed current missing"))?;
        if current != *manifest {
            return Err(invalid("original retention actual current differs"));
        }
        let max_entries = before_retention.report.limits().max_rows as usize;
        let observations = pending_observations(
            tx, &self.space, Some(&current), now,
            DeletionObservationBasis::LocalEffectiveCommit, max_entries,
        )?;
        let mut changes = capacity::Changes::new();
        changes.insert(
            ("deletion_retention_clock".into(), vec![self.space.to_string()]),
            clock_columns(now)?,
        );
        for observation in &observations {
            changes.insert(
                ("deletion_retention_observations".into(), vec![
                    self.space.to_string(), observation.operation_id.to_string(),
                ]),
                observation_columns(observation)?,
            );
        }
        let projection = capacity::Projection::new(before_retention, changes)?;
        journal.write_retention_clock(tx, now)?;
        journal.write_observations(tx, &observations)?;
        let after = journal.read_view().audit_local_commit_capacity(
            &self.space, before_retention.report.limits(),
        )?;
        projection.verify(&after)
    }
}
