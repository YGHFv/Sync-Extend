//! One SELECT-only semantic reader for live traffic and untrusted standalone images.
use super::*;
use crate::NodeInspectionBounds;
use crate::backup_image::inspection_deadline;
use rusqlite::{Connection, MAIN_DB};

pub(super) struct TrafficRead<'a> {
    connection: &'a Connection,
    native: Option<&'a StorageTrafficLedger>,
    service_budget:Option<&'a guard::QueryBudget>,
    service_verify:Option<&'a dyn Fn()->Result<()>>,
}
impl<'a> TrafficRead<'a> {
    pub(super) fn native(ledger: &'a StorageTrafficLedger) -> Self {
        Self {
            connection: &ledger.connection,
            native: Some(ledger),
            service_budget:None,
            service_verify:None,
        }
    }
    #[cfg(target_os="linux")]
    pub(super) fn service(connection:&'a Connection,query:&'a guard::QueryBudget,verify:&'a dyn Fn()->Result<()>)->Self{
        Self{connection,native:None,service_budget:Some(query),service_verify:Some(verify)}
    }
    fn require_work_remaining(&self) -> Result<()> {
        inspection_deadline::check()?;
        if let Some(native) = self.native {
            native.require_work_remaining()?;
        }
        if let Some(budget)=self.service_budget{guard::require_query_remaining(budget)?;}
        Ok(())
    }
    fn verify_native(&self) -> Result<()> {
        if let Some(native) = self.native {
            native.verify_native()?;
        }
        if let Some(verify)=self.service_verify{verify()?;}
        self.require_work_remaining()
    }
    fn begin_query(&self, config: &StorageNodeConfig, device: &DeviceId) -> Result<usize> {
        if let Some(native) = self.native {
            return native.begin_query(config, device);
        }
        if let Some(budget)=self.service_budget{
            config.validate()?;guard::reset_query(budget,config)?;self.verify_native()?;
        }
        guard::validate_read_policy(self.connection, config, device, &|| {
            self.require_work_remaining()
        })
    }
    pub(super) fn audit(
        &self,
        config: &StorageNodeConfig,
        device: &DeviceId,
    ) -> Result<(u64, usize)> {
        let expected_count = self.begin_query(config, device)?;
        let mut total = 0u64;
        let pages = self.pages_inner(config, device)?;
        let snapshots = self.snapshots_inner(config, device)?;
        let mut snapshot_requests = std::collections::BTreeMap::<
            ContentId,
            std::collections::BTreeMap<ContentId, u32>,
        >::new();
        for envelope in &snapshots {
            self.require_work_remaining()?;
            let request = envelope
                .storage_id()
                .map_err(|_| JournalError::Invariant("storage snapshot traffic owner identity"))?;
            let chunks = snapshot_requests.entry(request).or_default();
            for chunk in envelope
                .signed_report
                .report
                .manifest
                .entries
                .values()
                .filter_map(|entry| entry.content.as_ref())
                .flat_map(|file| &file.chunks)
            {
                self.require_work_remaining()?;
                if chunks
                    .insert(chunk.content_id.clone(), chunk.length)
                    .is_some_and(|prior| prior != chunk.length)
                {
                    return Err(JournalError::Invariant(
                        "storage snapshot traffic chunk lengths",
                    ));
                }
            }
        }
        let mut count = pages.len() + snapshots.len();
        let mut statement = self.connection.prepare(
            "SELECT
             CASE WHEN length(CAST(request AS BLOB))<=64 THEN request ELSE '' END,
             CASE WHEN length(CAST(content AS BLOB))<=64 THEN content ELSE '' END,
             CASE WHEN length(CAST(direction AS BLOB))<=16 THEN direction ELSE '' END,
             bytes,at_ms FROM traffic ORDER BY request,content,direction",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            self.require_work_remaining()?;
            let request: String = row.get(0)?;
            let content: String = row.get(1)?;
            let direction: String = row.get(2)?;
            let bytes: u64 = sql_nonnegative(row.get::<_, i64>(3)?, 3)?;
            let at: u64 = sql_nonnegative(row.get::<_, i64>(4)?, 4)?;
            if request.parse::<ContentId>().is_err()
                || content.parse::<ContentId>().is_err()
                || !matches!(direction.as_str(), "ingress" | "egress")
                || bytes > config.max_request_bytes
                || (direction == "ingress" && at >= config.expires_at_ms)
            {
                return Err(JournalError::Invariant("storage traffic entry differs"));
            }
            // Snapshot charges use stable content ownership while report rows
            // preserve separate signed observation times. Page/standalone ledger
            // callers retain their existing exact charge contract.
            let request_id = request
                .parse::<ContentId>()
                .map_err(|_| JournalError::Invariant("storage traffic request encoding"))?;
            let content_id = content
                .parse::<ContentId>()
                .map_err(|_| JournalError::Invariant("storage traffic content encoding"))?;
            if let Some(chunks) = snapshot_requests.get(&request_id) {
                if chunks.get(&content_id).copied().map(u64::from) != Some(bytes) {
                    return Err(JournalError::Invariant(
                        "storage snapshot charge outside retained scope",
                    ));
                }
            }
            total = total
                .checked_add(bytes)
                .ok_or(JournalError::Invariant("storage traffic sum overflow"))?;
            count += 1;
            if total > config.max_traffic_bytes || count > config.max_metadata_entries {
                return Err(JournalError::Invariant("storage traffic bounds exceeded"));
            }
        }
        if count != expected_count {
            return Err(JournalError::Invariant(
                "storage traffic audited row count differs",
            ));
        }
        self.verify_native()?;
        self.require_work_remaining()?;
        Ok((total, count))
    }
    pub(super) fn pages_inner(
        &self,
        config: &StorageNodeConfig,
        device: &DeviceId,
    ) -> Result<Vec<ForwardedPageEnvelope>> {
        let mut statement = self.connection.prepare(
            "SELECT CASE WHEN length(CAST(storage_id AS BLOB))<=64 THEN storage_id ELSE '' END,
             CASE WHEN length(CAST(envelope AS BLOB))<=2097152 THEN envelope ELSE '' END,
             CASE WHEN length(CAST(envelope_hash AS BLOB))<=64 THEN envelope_hash ELSE '' END,
             retained_at_ms FROM pages ORDER BY storage_id",
        )?;
        let mut rows = statement.query([])?;
        let mut result = Vec::new();
        let mut bytes = 0u64;
        while let Some(row) = rows.next()? {
            self.require_work_remaining()?;
            let id: String = row.get(0)?;
            let json: String = row.get(1)?;
            let digest: String = row.get(2)?;
            let at: u64 = sql_nonnegative(row.get::<_, i64>(3)?, 3)?;
            bytes = bytes
                .checked_add(json.len() as u64)
                .ok_or(JournalError::Invariant("storage page byte sum"))?;
            if result.len() >= config.max_metadata_entries
                || bytes > config.max_metadata_entries as u64 * 1024
                || json.is_empty()
                || at >= config.expires_at_ms
                || ContentId::hash(json.as_bytes()).as_str() != digest
            {
                return Err(JournalError::Invariant("storage page ledger bounds/hash"));
            }
            let envelope: ForwardedPageEnvelope = serde_json::from_str(&json)?;
            StorageTrafficLedger::approved_envelope(config, device, &envelope)?;
            if envelope
                .signed_page
                .page
                .storage_id()
                .map_err(|_| JournalError::Invariant("storage durable page identity"))?
                .as_str()
                != id
            {
                return Err(JournalError::Invariant(
                    "storage durable page identity changed",
                ));
            }
            self.require_work_remaining()?;
            result.push(envelope);
        }
        self.verify_native()?;
        Ok(result)
    }
    pub(super) fn snapshots_inner(
        &self,
        config: &StorageNodeConfig,
        device: &DeviceId,
    ) -> Result<Vec<ForwardedSnapshotEnvelope>> {
        let mut statement = self.connection.prepare(
            "SELECT CASE WHEN length(CAST(storage_id AS BLOB))<=64 THEN storage_id ELSE '' END,
             CASE WHEN length(CAST(envelope AS BLOB))<=8519680 THEN envelope ELSE '' END,
             CASE WHEN length(CAST(envelope_hash AS BLOB))<=64 THEN envelope_hash ELSE '' END,
             retained_at_ms
             FROM snapshots ORDER BY storage_id",
        )?;
        let mut rows = statement.query([])?;
        let mut result = Vec::new();
        let mut bytes = 0u64;
        while let Some(row) = rows.next()? {
            self.require_work_remaining()?;
            let id: String = row.get(0)?;
            let json: String = row.get(1)?;
            let digest: String = row.get(2)?;
            let at: u64 = sql_nonnegative(row.get::<_, i64>(3)?, 3)?;
            bytes = bytes
                .checked_add(json.len() as u64)
                .ok_or(JournalError::Invariant("storage snapshot bytes sum"))?;
            if result.len() >= config.max_metadata_entries
                || bytes > config.max_metadata_entries as u64 * 1024
                || json.is_empty()
                || at >= config.expires_at_ms
                || ContentId::hash(json.as_bytes()).as_str() != digest
            {
                return Err(JournalError::Invariant(
                    "storage snapshot ledger bounds/hash",
                ));
            }
            let envelope: ForwardedSnapshotEnvelope = serde_json::from_str(&json)?;
            StorageTrafficLedger::approved_snapshot(config, device, &envelope)?;
            if envelope
                .report_id()
                .map_err(|_| JournalError::Invariant("storage snapshot durable ID"))?
                .as_str()
                != id
            {
                return Err(JournalError::Invariant(
                    "storage snapshot durable identity changed",
                ));
            }
            self.require_work_remaining()?;
            result.push(envelope);
        }
        self.verify_native()?;
        Ok(result)
    }
}

/// Immutable audited traffic data; no live Connection, path or writer authority.
pub struct VerifiedStorageTrafficImage {
    bytes: Vec<u8>,
    digest: ContentId,
    rows_digest: ContentId,
    charged_bytes: u64,
    pages: Vec<ForwardedPageEnvelope>,
    snapshots: Vec<ForwardedSnapshotEnvelope>,
}
impl VerifiedStorageTrafficImage {
    pub fn verify(
        bytes: Vec<u8>,
        expected: &ContentId,
        maximum: usize,
        config: &StorageNodeConfig,
        device: &DeviceId,
        bounds: NodeInspectionBounds,
    ) -> Result<Self> {
        bounds.validate()?;
        config.validate()?;
        if maximum < 512
            || maximum > 256 * 1024 * 1024
            || bytes.len() < 512
            || bytes.len() > maximum
            || bytes.len() as u64 > guard::max_file_bytes(config)?
            || ContentId::hash(&bytes) != *expected
            || bytes.get(..16) != Some(b"SQLite format 3\0")
            || bytes.get(18..20) != Some(&[1, 1])
        {
            return Err(JournalError::Invariant(
                "Storage traffic standalone image bound/header/digest",
            ));
        }
        let deadline = std::time::Instant::now()
            .checked_add(bounds.max_query_time)
            .ok_or(JournalError::Invariant(
                "Storage traffic inspection deadline overflow",
            ))?;
        let budget = crate::OriginalStorageControlBudget::new(
            deadline,
            bounds.max_vm_instructions.min(100_000_000),
        )?;
        let (rows_digest, charged_bytes, pages, snapshots) =
            budget.with_scope(|| -> Result<_> {
                let mut connection = Connection::open_in_memory()?;
                inspection_deadline::install_memory(&mut connection)?;
                connection.deserialize_read_exact(
                    MAIN_DB,
                    std::io::Cursor::new(&bytes),
                    bytes.len(),
                    true,
                )?;
                bounds.configure_planning_connection(&mut connection)?;
                let messages = connection
                    .prepare("PRAGMA integrity_check")?
                    .query_map([], |row| row.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                if messages != ["ok"]
                    || connection
                        .prepare("PRAGMA foreign_key_check")?
                        .query([])?
                        .next()?
                        .is_some()
                {
                    return Err(JournalError::Invariant(
                        "Storage traffic image integrity/foreign keys",
                    ));
                }
                let transaction = connection.unchecked_transaction()?;
                let reader = TrafficRead {
                    connection: &transaction,
                    native: None,
                    service_budget:None,
                    service_verify:None,
                };
                let (charged_bytes, _) = reader.audit(config, device)?;
                let pages = reader.pages_inner(config, device)?;
                let snapshots = reader.snapshots_inner(config, device)?;
                let rows = super::capture::values(&transaction, config.max_metadata_entries)?;
                let digest = ContentId::hash(&serde_json::to_vec(&rows)?);
                transaction.rollback()?;
                budget.check()?;
                Ok((digest, charged_bytes, pages, snapshots))
            })?;
        Ok(Self {
            bytes,
            digest: expected.clone(),
            rows_digest,
            charged_bytes,
            pages,
            snapshots,
        })
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn digest(&self) -> &ContentId {
        &self.digest
    }
    pub fn rows_digest(&self) -> &ContentId {
        &self.rows_digest
    }
    pub fn charged_bytes(&self) -> u64 {
        self.charged_bytes
    }
    pub fn pages(&self) -> &[ForwardedPageEnvelope] {
        &self.pages
    }
    pub fn snapshots(&self) -> &[ForwardedSnapshotEnvelope] {
        &self.snapshots
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}
