//! Actual ordered outcomes. Old v1 local intents remain byte-for-byte stable;
//! these separately versioned receipts bind successful live native effects.
use super::*;
use serde::{Deserialize, Serialize};
use sync_extend_core_model::{ContentId, DeviceId, Operation, OperationId, SnapshotId};

pub const MAX_RECEIPT_BYTES: usize = 64 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalUnixOperationRange {
    pub device: DeviceId,
    pub first: u64,
    pub count: u32,
}
pub(super) fn operation_ranges(operations: &[Operation]) -> Result<Vec<OriginalUnixOperationRange>> {
    let mut ranges: Vec<OriginalUnixOperationRange> = Vec::new();
    for operation in operations {
        if let Some(prior) = ranges.last_mut() {
            if prior.device == operation.payload.origin_device_id
                && prior.first.checked_add(u64::from(prior.count)) == Some(operation.payload.origin_seq) {
                prior.count = prior.count.checked_add(1).ok_or(JournalError::Invariant("Unix local operation range exhausted"))?;
                continue;
            }
        }
        ranges.push(OriginalUnixOperationRange { device: operation.payload.origin_device_id.clone(), first: operation.payload.origin_seq, count: 1 });
    }
    Ok(ranges)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OriginalUnixTransitionInput {
    OriginalReceivedCompactPrefixV6 { request: ContentId, index: u32, expected: SnapshotId,
        root: SnapshotId, plan: ContentId, ready: ContentId, native: ContentId },
    OriginalReceivedRelocationV1 { request: ContentId, expected: SnapshotId, root: SnapshotId,
        plan: ContentId, ready: ContentId, native: ContentId },
    OriginalReceivedSubtreeV5 { request: ContentId, expected: SnapshotId, root: SnapshotId,
        plan: ContentId, ready: ContentId, native: ContentId },
    OriginalReceivedPrefixV4 { request: ContentId, index: u32, expected: SnapshotId,
        root: SnapshotId, plan: ContentId, ready: ContentId, native: ContentId },
    OriginalReceivedStep { request: ContentId, index: u32, expected: SnapshotId, root: SnapshotId },
    OriginalReceivedStepV2 { request: ContentId, index: u32, expected: SnapshotId, root: SnapshotId,
        plan: ContentId, native: ContentId },
    Local {
        expected: Option<SnapshotId>,
        root: SnapshotId,
        operations: Vec<OriginalUnixOperationRange>,
        timestamp: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retention: Option<ContentId>,
    },
    ForwardedFileStep { request: ContentId, index: u32, expected: SnapshotId, root: SnapshotId },
    ForwardedSubtree { request: ContentId, expected: SnapshotId, root: SnapshotId, native: Option<ContentId>,
        envelope: ContentId, source: sync_extend_core_model::PortablePath, destination: Option<sync_extend_core_model::PortablePath> },
    ForwardedFile { request: ContentId, expected: SnapshotId, root: SnapshotId },
    ForwardedPut { request: ContentId, expected: SnapshotId, root: SnapshotId },
    Receive {
        operation: OperationId,
        outcome: String,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalUnixTransitionRecord {
    pub tag: String,
    pub space: SpaceId,
    pub keys: [(u64, u64, u32); 7],
    pub turn: u32,
    pub before: ContentId,
    pub after: ContentId,
    pub intent: ContentId,
    pub input: OriginalUnixTransitionInput,
}

impl OriginalUnixRestoredJournal<'_> {
    pub(super) fn reserve_transition(&self, input: OriginalUnixTransitionInput, intent: &[u8]) -> Result<OriginalUnixTransitionRecord> {
        if self.completed_transition.is_some() {
            return Err(JournalError::Invariant("Unix prior completed transition not retained"));
        }
        let keys = self.io.as_ref().expect("same original IO").session_loan()?.observed_keys()?
            .map(|key| (key.device, key.inode, key.uid));
        let record = OriginalUnixTransitionRecord {
            tag: "sync-extend.original-unix-ordered-transition.v2".into(),
            space: self.space.clone(), keys, turn: self.next_local_turn,
            before: local_commit::rows_digest(&self.expected), after: ContentId::hash(&[]),
            intent: ContentId::hash(intent), input,
        };
        // A digest always has the same encoded size, so the actual after hash
        // cannot enlarge the receipt after a native mutation has begun.
        if serde_json::to_vec(&record)?.len() > MAX_RECEIPT_BYTES {
            return Err(JournalError::Invariant("Unix complete transition receipt byte budget"));
        }
        Ok(record)
    }

    pub(super) fn complete_transition(&mut self, mut record: OriginalUnixTransitionRecord,
        actual: &[JournalStoredRow]) -> Result<()> {
        if record.turn != self.next_local_turn || record.before != local_commit::rows_digest(&self.expected)
            || self.completed_transition.is_some() {
            return Err(JournalError::Invariant("Unix complete transition exact baseline"));
        }
        record.after = local_commit::rows_digest(actual);
        let bytes = serde_json::to_vec(&record)?;
        if bytes.len() > MAX_RECEIPT_BYTES {
            return Err(JournalError::Invariant("Unix actual transition receipt exceeded reservation"));
        }
        self.completed_transition = Some(bytes);
        Ok(())
    }

    /// The owner must sync these bytes through its same original creator before
    /// another operation can prepare. No receipt grants a native session.
    pub fn completed_original_transition(&mut self) -> Result<&[u8]> {
        self.verify()?;
        self.completed_transition.as_deref().ok_or(JournalError::Invariant("Unix completed native transition absent"))
    }

    pub fn acknowledge_completed_original_transition(&mut self, receipt: &sync_extend_platform_fs::SealedUnixNativeFile<'_>) -> Result<()> {
        self.verify()?;
        let bytes = self.completed_transition.as_ref().ok_or(JournalError::Invariant("Unix completed transition ack absent"))?;
        self.io.as_ref().expect("same actual IO").session_loan()?.verify_durable_intent(receipt, bytes)?;
        self.completed_transition = None;
        Ok(())
    }

    pub fn verify_original_transition_input(&mut self, record: &OriginalUnixTransitionRecord, intent: &[u8]) -> Result<()> {
        self.verify()?;
        let call = OriginalInspectionCall::begin(&mut self.journal.as_mut().expect("same Journal").connection, self.bounds)?;
        let inspected = verify_transition_input(&call.connection, &self.space, self.bounds, record, intent);
        call.finish(inspected)?;
        self.verify()
    }
}

// Shared SELECT-only input audit: a live owner supplies its original bounded
// call; immutable closed captures supply their registered-image audit scope.
pub(super) fn verify_transition_input(connection: &rusqlite::Connection, space: &SpaceId,
    bounds: NodeInspectionBounds, record: &OriginalUnixTransitionRecord, intent: &[u8]) -> Result<()> {
        if record.tag != "sync-extend.original-unix-ordered-transition.v2" || record.space != *space
            || record.intent != ContentId::hash(intent) || intent.len() > 4096
            || serde_json::to_vec(record)?.len() > MAX_RECEIPT_BYTES {
            return Err(JournalError::Invariant("Unix ordered receipt original intent binding"));
        }
            let operation = |id: &OperationId| -> Result<sync_extend_core_model::Operation> {
                let json: String = connection.query_row("SELECT CASE WHEN length(CAST(payload AS BLOB))<=1048576 THEN payload ELSE NULL END FROM operations WHERE op_id=?1 AND space_id=?2",
                    [id.as_str(), space.as_str()], |row| row.get(0))?;
                if json.len() > 1024 * 1024 { return Err(JournalError::Invariant("Unix ordered operation byte bound")); }
                let operation: sync_extend_core_model::Operation = serde_json::from_str(&json)?;
                operation.validate()?;
                if operation.op_id != *id || operation.payload.space_id != *space {
                    return Err(JournalError::Invariant("Unix ordered operation exact identity"));
                }
                Ok(operation)
            };
            match &record.input {
                OriginalUnixTransitionInput::OriginalReceivedCompactPrefixV6 { .. } => {
                    super::original::compact_prefix::commit::verify_transition(connection, record, intent)?;
                }
                OriginalUnixTransitionInput::OriginalReceivedRelocationV1 { .. } => {
                    super::original::relocation::verify_transition(connection, record, intent)?;
                }
                OriginalUnixTransitionInput::OriginalReceivedSubtreeV5 { .. } => {
                    super::original::subtree::verify_transition(connection, record, intent)?;
                }
                OriginalUnixTransitionInput::OriginalReceivedPrefixV4 { .. } => {
                    super::original::prefix::verify_transition(connection, record, intent)?;
                }
                OriginalUnixTransitionInput::OriginalReceivedStep { request, index, expected, root }
                | OriginalUnixTransitionInput::OriginalReceivedStepV2 { request, index, expected, root, .. } => {
                    super::original::verify_transition(connection, record, intent, request, *index, expected, root)?;
                }
                OriginalUnixTransitionInput::Local { expected, root, operations, timestamp, retention } => {
                    type V1 = (String, SpaceId, [(u64,u64,u32);7], u32, ContentId, ContentId, u64, u64);
                    let wrapped: Option<(String, sync_extend_core_model::EntryId, ContentId, Vec<u8>)> = serde_json::from_slice(intent).ok();
                    let legacy = match &wrapped {
                        Some((tag, _, _, bytes)) if tag == "sync-extend.original-unix-collection-intent.v1" => bytes.as_slice(),
                        _ => intent,
                    };
                    type V2 = (String, SpaceId, [(u64,u64,u32);7], u32, ContentId, ContentId, u64, u64, ContentId);
                    let v1: V1 = if let Some(retention) = retention {
                        let v2: V2 = serde_json::from_slice(legacy)?;
                        if v2.0 != "sync-extend.original-unix-local-intent.v2" || &v2.8 != retention {
                            return Err(JournalError::Invariant("Unix local v2 exact real observation digest"));
                        }
                        ("sync-extend.original-unix-local-intent.v1".into(), v2.1, v2.2, v2.3, v2.4, v2.5, v2.6, v2.7)
                    } else { serde_json::from_slice(legacy)? };
                    if v1.0 != "sync-extend.original-unix-local-intent.v1" || v1.1 != record.space
                        || v1.2 != record.keys || v1.3 != record.turn || v1.4 != record.before || v1.7 != *timestamp {
                        return Err(JournalError::Invariant("Unix ordered exact legacy local intent"));
                    }
                    let manifest = JournalReadView { connection, dav_read_charge_cache: None }.snapshot(space, root)?;
                    let mut replay = Vec::new();
                    let mut replay_bytes = 0u64;
                    for range in operations {
                        let last = range.first.checked_add(u64::from(range.count)).and_then(|value| value.checked_sub(1))
                            .filter(|_| range.first > 0 && range.count > 0 && replay.len().saturating_add(range.count as usize) <= bounds.max_entries)
                            .ok_or(JournalError::Invariant("Unix ordered operation range bound"))?;
                        let mut query = connection.prepare("SELECT length(CAST(payload AS BLOB)),CASE WHEN length(CAST(payload AS BLOB))<=1048576 THEN payload ELSE NULL END FROM operations WHERE space_id=?1 AND origin_device_id=?2 AND origin_seq>=?3 AND origin_seq<=?4 ORDER BY origin_seq LIMIT ?5")?;
                        let mut rows = query.query(rusqlite::params![space.as_str(), range.device.as_str(), crate::sql_integer(range.first)?, crate::sql_integer(last)?, crate::sql_integer(u64::from(range.count) + 1)?])?;
                        for index in 0..range.count {
                            let row = rows.next()?.ok_or(JournalError::Invariant("Unix ordered operation range missing"))?;
                            let length = crate::sql_u64(row, 0)?;
                            replay_bytes = replay_bytes.checked_add(length)
                                .filter(|total| length <= 1024 * 1024 && *total <= 32 * 1024 * 1024)
                                .ok_or(JournalError::Invariant("Unix ordered aggregate operation byte bound"))?;
                            let json: String = row.get(1)?;
                            if json.len() as u64 != length { return Err(JournalError::Invariant("Unix ordered operation byte bound")); }
                            let actual: Operation = serde_json::from_str(&json)?; actual.validate()?;
                            if actual.payload.space_id != *space || actual.payload.origin_device_id != range.device
                                || actual.payload.origin_seq != range.first + u64::from(index) {
                                return Err(JournalError::Invariant("Unix ordered operation range identity"));
                            }
                            replay.push(actual);
                        }
                        if rows.next()?.is_some() { return Err(JournalError::Invariant("Unix ordered operation range excess")); }
                    }
                    let operations = replay;
                    let (digest, bytes) = crate::backup_image::native_history_persistence::bounded_digest(
                        &(expected, &manifest, &operations, timestamp), 32 * 1024 * 1024)?;
                    if digest != v1.5 || bytes != v1.6 { return Err(JournalError::Invariant("Unix original local input differs")); }
                }
                OriginalUnixTransitionInput::ForwardedFile { request, expected, root }
                | OriginalUnixTransitionInput::ForwardedPut { request, expected, root } => {
                    super::forwarded::verify_input(connection, record, intent, request, expected, root, 0, false, None)?;
                }
                OriginalUnixTransitionInput::ForwardedFileStep { request, index, expected, root } => {
                    super::forwarded::verify_input(connection, record, intent, request, expected, root, *index as usize, false, None)?;
                }
                OriginalUnixTransitionInput::ForwardedSubtree { request, expected, root, native, .. } => {
                    super::forwarded::verify_input(connection, record, intent, request, expected, root, 0, true, native.as_ref())?;
                }
                OriginalUnixTransitionInput::Receive { operation: id, outcome } => {
                    let metadata = super::metadata::decode_intent(intent)?;
                    let operation = operation(id)?;
                    let (digest, bytes) = crate::backup_image::native_history_persistence::bounded_digest(&operation, 1024 * 1024)?;
                    if metadata.tag != "sync-extend.original-unix-metadata-intent.v2" || metadata.space != record.space
                        || metadata.keys != record.keys || metadata.turn != record.turn || metadata.before != record.before
                        || metadata.after != record.after || metadata.operation != *id || metadata.outcome != *outcome
                        || metadata.input != digest || metadata.bytes != bytes || !matches!(outcome.as_str(), "pending" | "received") {
                        return Err(JournalError::Invariant("Unix original metadata input differs"));
                    }
                }
            }
            Ok(())
}
