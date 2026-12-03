//! Size-only refusal before native creators; no prediction, intent or authority.
use super::*;
use serde::Serialize;
use sync_extend_core_model::{
    DeviceId, EntryId, EntryKind, FileManifest, PortablePath, VersionVector,
    MAX_PORTABLE_ENTRY_METADATA_BYTES,
};

// These descriptions serialize only actual immutable request fields. There is
// deliberately no metadata value, Operation, Manifest clone, or prepared token.
#[derive(Serialize)]
struct EntryDimensions<'a> {
    entry_id: &'a EntryId,
    path: &'a PortablePath,
    kind: EntryKind,
    content: &'a FileManifest,
}
#[derive(Serialize)]
struct PutDimensions<'a> {
    r#type: &'static str,
    entry: &'a EntryDimensions<'a>,
}
#[derive(Serialize)]
struct PayloadDimensions<'a> {
    format_version: u32,
    space_id: &'a SpaceId,
    origin_device_id: &'a DeviceId,
    origin_seq: u64,
    causal: &'a VersionVector,
    change: PutDimensions<'a>,
    created_at_ms: u64,
}

fn encoded<T: Serialize>(value: &T) -> Result<u64> {
    crate::backup_image::native_history_persistence::bounded_digest(
        value,
        local_commit::MAX_INPUT_BYTES,
    )
    .map(|(_, bytes)| bytes)
}

// Same SQLite record bound as record_bytes: header varint, one worst serial
// varint per real column, payload, then worst rowid serial type and integer.
fn record(columns: u64, payload: u64) -> Result<u64> {
    add(add(9, mul(columns, 9)?)?, add(payload, 17)?)
}

impl OriginalUnixRestoredJournal<'_> {
    /// Reject an impossible new root-file request before CAS/worktree creation.
    /// Metadata is not yet observable. Reserve its existing schema-enforced
    /// complete JSON byte maximum; actual captured metadata, ordinary planning
    /// and fresh physical checks remain mandatory after creation and at commit.
    /// Successful return grants no reservation, prepared commit or write right.
    #[allow(clippy::too_many_arguments)]
    pub fn preflight_root_file_creation(
        &mut self,
        baseline: &Manifest,
        entry_id: &EntryId,
        path: &PortablePath,
        content: &FileManifest,
        device: &DeviceId,
        timestamp: u64,
    ) -> Result<()> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        let started = Instant::now();
        let budget = planner::planning_budget(started, self.bounds)?;
        let checked = budget.with_scope(|| -> Result<()> {
            self.verify()?;
            self.poisoned = true;
            baseline.validate()?;
            content.validate()?;
            crate::sql_integer(timestamp)?;
            if baseline.space_id != self.space
                || baseline.entries.len() >= self.bounds.max_entries
                || self.next_local_turn >= 4096
                || path.as_str().contains('/')
                || baseline.entries.contains_key(entry_id)
                || baseline.tombstones.contains_key(entry_id)
                || baseline.entries.values().any(|old| old.path.collision_key() == path.collision_key())
            {
                return Err(JournalError::Invariant("original Unix creation description scope"));
            }
            let root = baseline.root()?;
            let current = self.expected.iter().find(|row| row.table() == "current_manifests"
                && row.columns().iter().any(|column| column.name == "snapshot_id"
                    && matches!(&column.value, JournalStorageColumnValue::Text(id) if id == root.as_str())));
            if current.is_none() {
                return Err(JournalError::Invariant("original Unix creation description baseline differs"));
            }
            // A read-only real-clock precheck refuses an already backwards or
            // unknown clock before any native creator. The later complete
            // planning call owns its one observation through live commit.
            let retention = crate::deletion_retention::original_commit::OriginalCommitRetention::capture(
                &self.expected, &self.space,
            )?;
            let sequence = baseline.version_vector.get(device).checked_add(1)
                .ok_or(JournalError::Invariant("original Unix creation sequence overflow"))?;
            crate::sql_integer(sequence)?;
            let entry = EntryDimensions { entry_id, path, kind: EntryKind::File, content };
            // PortableEntryMetadata::validate serializes the entire actual
            // value and enforces this bound. It includes JSON UTF8 escaping,
            // signed/unsigned integer widths and all optional fields, rather
            // than assuming a particular timestamp or fabricated metadata.
            let metadata = add(count(b",\"metadata\":".len())?, count(MAX_PORTABLE_ENTRY_METADATA_BYTES)?)?;
            let entry_bytes = add(encoded(&entry)?, metadata)?;
            // Add a map member (quoted real entry ID, colon and possible comma).
            // Replacing/inserting the origin vector member is bounded by adding
            // its entire quoted device ID, colon, u64 decimal width and comma.
            let snapshot = add(add(encoded(baseline)?, add(add(encoded(entry_id)?, 2)?, entry_bytes)?)?,
                add(encoded(device)?, 22)?)?;
            let payload = PayloadDimensions {
                format_version: sync_extend_core_model::FORMAT_VERSION,
                space_id: &self.space, origin_device_id: device, origin_seq: sequence,
                causal: &baseline.version_vector,
                change: PutDimensions { r#type: "put", entry: &entry },
                created_at_ms: timestamp,
            };
            // The two hash strings are fixed64 lowercase ASCII hex (66 JSON
            // bytes each). Count the exact outer Operation punctuation/keys.
            let outer = count(b"{\"op_id\":,\"payload_hash\":,\"payload\":}".len())?;
            let operation = add(add(add(encoded(&payload)?, metadata)?, outer)?, 132)?;
            if snapshot > count(crate::MAX_OPERATION_BYTES)?
                || operation > count(crate::MAX_OPERATION_BYTES)?
                || add(snapshot, operation)? > (sync_extend_core_model::limits::MAX_ENTRIES as u64) * 1024
            {
                return Err(JournalError::Invariant("original Unix creation encoded input bound"));
            }
            let mut changes = mutations(&self.expected, &self.expected, baseline, &[])?;
            let pins = add(changes[2].events, count(content.chunks.len())?)?;
            if pins > count(sync_extend_core_model::limits::MAX_CHUNKS)? {
                return Err(JournalError::Invariant("original Unix creation complete chunk bound"));
            }
            changes[0].events = 1;
            changes[0].record = changes[0].record.max(record(6, add(operation, 180)?)?);
            changes[1].record = changes[1].record.max(record(6, add(snapshot, 124)?)?);
            changes[2].events = pins;
            changes[2].record = changes[2].record.max(record(2, 128)?);
            changes[3].record = changes[3].record.max(record(2, 96)?);
            changes[4].events = 1;
            changes[4].record = changes[4].record.max(record(3, 104)?);
            changes[5].events = mul(pins, count(self.expected.iter().filter(|row| row.table() == "gc_marks").count())?)?;
            if retention.enabled() {
                // Before actual metadata exists, reserve each schema-enforced
                // complete record maximum. Existing observations remain
                // immutable; reserving every current tombstone also covers an
                // older current whose deletion age is still unknown.
                changes[7].record = changes[7].record.max(record(5, 4096 + 32 + 8 + 8 + 64)?);
                changes[8].events = count(baseline.tombstones.len())?;
                changes[8].record = changes[8].record.max(record(8, 4096 + 32 + 64 + 32 + 64 + 8 + 8 + 64)?);
            }
            self.require_physical_mutations(changes)?;
            budget.check()
        });
        if checked.is_ok() {
            self.poisoned = false;
        }
        checked
    }
}
