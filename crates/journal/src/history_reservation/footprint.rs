//! Persisted native byte/entry plan; no physical reservation or native authority.
use super::Stored;
use crate::{JournalError, Result};
use serde::{Deserialize, Serialize};
use sync_extend_core_model::{ContentId, EntryKind, Manifest, PortablePath};

pub(super) const INTENT_LIMIT: u64 = 16 * 1024 * 1024;
const PAYLOAD_LIMIT: u64 = 64 * 1024 * 1024;
const RECORD_LIMIT: u64 = 4096;
const RECORD_COUNT: u64 = 8;

#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalNativeCreateFootprint {
    pub format_version: u32,
    pub target_path: PortablePath,
    pub payload_digest: ContentId,
    pub payload_bytes: u64,
    pub max_intent_bytes: u64,
    pub max_phase_record_bytes: u64,
    pub phase_record_count: u64,
    pub metadata_peak_bytes: u64,
    pub native_peak_bytes: u64,
    pub native_peak_entries: u64,
}

impl OriginalNativeCreateFootprint {
    /// The same bounded workload charged by the native history reservation.
    /// Provides preflight accounting only; it does not reserve storage.
    #[cfg(target_os = "linux")]
    pub fn plan_linux(
        baseline: &Manifest,
        manifest: &Manifest,
        path: &PortablePath,
        replacement: bool,
    ) -> Result<Self> {
        Self::plan_native(baseline, manifest, path, if replacement { 2 } else { 3 })
    }

    pub(super) fn plan_native(
        baseline: &Manifest,
        manifest: &Manifest,
        path: &PortablePath,
        version: u32,
    ) -> Result<Self> {
        let mut footprint = Self::plan(manifest, path)?;
        if matches!(version, 2 | 3 | 4) {
            footprint.format_version = version;
            footprint.phase_record_count = 14;
            footprint.metadata_peak_bytes = INTENT_LIMIT
                .checked_mul(4)
                .and_then(|bytes| bytes.checked_add(RECORD_LIMIT * footprint.phase_record_count))
                .ok_or(JournalError::Invariant(
                    "daemon native terminal metadata peak overflow",
                ))?;
            footprint.native_peak_bytes = footprint
                .metadata_peak_bytes
                .checked_add(footprint.payload_bytes)
                .ok_or(JournalError::Invariant(
                    "daemon native terminal peak overflow",
                ))?;
            footprint.native_peak_entries = 2 + footprint.phase_record_count;
        }
        if version == 2 {
            let prior = baseline
                .entries
                .values()
                .find(|entry| entry.path == *path)
                .and_then(|entry| entry.content.as_ref())
                .ok_or(JournalError::Invariant(
                    "replacement native footprint prior file absent",
                ))?;
            if prior.length > PAYLOAD_LIMIT {
                return Err(JournalError::Invariant(
                    "replacement retained original byte limit",
                ));
            }
            footprint.native_peak_bytes = footprint
                .native_peak_bytes
                .checked_add(prior.length)
                .ok_or(JournalError::Invariant("replacement native peak overflow"))?;
            footprint.native_peak_entries += 2;
        } else if !matches!(version, 1 | 3 | 4) {
            return Err(JournalError::Invariant("original native footprint version"));
        }
        Ok(footprint)
    }
    pub(super) fn plan(manifest: &Manifest, path: &PortablePath) -> Result<Self> {
        let entry = manifest
            .entries
            .values()
            .find(|entry| entry.path == *path)
            .ok_or(JournalError::Invariant(
                "original native footprint target absent",
            ))?;
        let content = entry.content.as_ref().ok_or(JournalError::Invariant(
            "original native footprint file content absent",
        ))?;
        if entry.kind != EntryKind::File || content.length > PAYLOAD_LIMIT {
            return Err(JournalError::Invariant(
                "original native footprint file byte limit",
            ));
        }
        let metadata_peak_bytes = RECORD_LIMIT
            .checked_mul(RECORD_COUNT)
            .and_then(|bytes| bytes.checked_add(INTENT_LIMIT))
            .ok_or(JournalError::Invariant(
                "original native metadata footprint overflow",
            ))?;
        let native_peak_bytes =
            metadata_peak_bytes
                .checked_add(content.length)
                .ok_or(JournalError::Invariant(
                    "original native footprint overflow",
                ))?;
        Ok(Self {
            format_version: 1,
            target_path: path.clone(),
            payload_digest: content.content_id.clone(),
            payload_bytes: content.length,
            max_intent_bytes: INTENT_LIMIT,
            max_phase_record_bytes: RECORD_LIMIT,
            phase_record_count: RECORD_COUNT,
            metadata_peak_bytes,
            native_peak_bytes,
            native_peak_entries: 2 + RECORD_COUNT,
        })
    }

    pub(super) fn validate(&self, stored: &Stored) -> Result<()> {
        if *self
            != Self::plan_native(
                &stored.baseline,
                &stored.planned,
                &stored.future_path,
                stored.version,
            )?
        {
            return Err(JournalError::Invariant(
                "original native footprint differs from full manifest",
            ));
        }
        Ok(())
    }
}

impl super::OriginalLocalHistoryReservation {
    /// Recompute against the full original live reservation. This is a
    /// descriptive budget projection; available disk blocks are not reserved.
    pub fn original_native_create_footprint(&self) -> Result<OriginalNativeCreateFootprint> {
        let stored: Stored = serde_json::from_str(&self.exact_json)?;
        stored.validate(sync_extend_core_model::limits::MAX_ENTRIES)?;
        if stored.attempt != self.attempt || serde_json::to_string(&stored)? != self.exact_json {
            return Err(JournalError::Invariant(
                "original live native footprint attempt differs",
            ));
        }
        Ok(stored.native_footprint.ok_or(JournalError::Invariant("file footprint absent"))?)
    }
}

/// Directory-only accounting. It grants no disk reservation or FD authority.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalNativeDirectoryFootprint {
    pub format_version: u32,
    pub target_path: PortablePath,
    pub max_intent_bytes: u64,
    pub max_phase_record_bytes: u64,
    pub phase_record_count: u64,
    pub max_directory_logical_bytes: u64,
    pub max_directory_allocated_bytes: u64,
    pub max_future_observation_extra_bytes: u64,
    pub metadata_peak_bytes: u64,
    pub native_peak_bytes: u64,
    pub native_peak_entries: u64,
}
impl OriginalNativeDirectoryFootprint {
    pub fn plan(path: &PortablePath) -> Result<Self> {
        if path.as_str().len() > 4096 { return Err(JournalError::Invariant("directory path byte limit")); }
        let metadata = INTENT_LIMIT.checked_mul(4).and_then(|v|v.checked_add(4*4096+65536))
            .ok_or(JournalError::Invariant("directory footprint overflow"))?;
        Ok(Self { format_version:5, target_path:path.clone(), max_intent_bytes:INTENT_LIMIT,
            max_phase_record_bytes:4096, phase_record_count:4, max_directory_logical_bytes:1048576,
            max_directory_allocated_bytes:1048576, max_future_observation_extra_bytes:65536,
            metadata_peak_bytes:metadata, native_peak_bytes:metadata.checked_add(1048576)
                .ok_or(JournalError::Invariant("directory peak overflow"))?, native_peak_entries:8 })
    }
}

/// Retained old-file and two-name DELETE responsibility; no new CAS payload.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalNativeDeleteFootprint {
    pub format_version:u32, pub target_path:PortablePath,
    pub payload_digest:ContentId, pub payload_bytes:u64,
    pub max_old_allocated_bytes:u64, pub retained_names:u64,
    pub max_intent_bytes:u64, pub max_phase_record_bytes:u64, pub phase_record_count:u64,
    pub metadata_peak_bytes:u64, pub native_peak_bytes:u64, pub native_peak_entries:u64,
}
impl OriginalNativeDeleteFootprint {
    pub fn plan(baseline:&Manifest,path:&PortablePath)->Result<Self> {
        let entry=baseline.entries.values().find(|e|e.path==*path)
            .ok_or(JournalError::Invariant("delete footprint old entry absent"))?;
        let file=entry.content.as_ref().ok_or(JournalError::Invariant("delete footprint old content absent"))?;
        file.validate()?;
        if entry.kind!=EntryKind::File || entry.metadata.is_some() || file.length>4*1024*1024 || path.as_str().len()>4096 {
            return Err(JournalError::Invariant("delete footprint regular bounded old file"));
        }
        let metadata=INTENT_LIMIT.checked_mul(4).and_then(|n|n.checked_add(4*4096+65536))
            .ok_or(JournalError::Invariant("delete metadata overflow"))?;
        let native=metadata.checked_add(file.length).and_then(|n|n.checked_add(4*1024*1024+65536))
            .ok_or(JournalError::Invariant("delete native responsibility overflow"))?;
        Ok(Self {format_version:6,target_path:path.clone(),payload_digest:file.content_id.clone(),payload_bytes:file.length,
            max_old_allocated_bytes:4*1024*1024,retained_names:2,max_intent_bytes:INTENT_LIMIT,
            max_phase_record_bytes:4096,phase_record_count:4,metadata_peak_bytes:metadata,native_peak_bytes:native,native_peak_entries:8})
    }
}

/// COPY owns a new inode plus immutable source/CAS responsibility; never zero-space.
#[derive(Debug,Clone,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalNativeCopyFootprint {
    pub format_version:u32,pub source_path:PortablePath,pub target_path:PortablePath,
    pub source_entry_id:sync_extend_core_model::EntryId,pub destination_entry_id:sync_extend_core_model::EntryId,
    pub payload_digest:ContentId,pub payload_bytes:u64,pub source_read_pass_limit:u64,
    pub max_source_allocated_bytes:u64,pub max_new_allocated_bytes:u64,pub max_intent_bytes:u64,
    pub max_phase_record_bytes:u64,pub phase_record_count:u64,pub max_future_observation_extra_bytes:u64,
    pub metadata_peak_bytes:u64,pub native_peak_bytes:u64,pub native_peak_entries:u64,
}
impl OriginalNativeCopyFootprint {
    pub fn plan(baseline:&Manifest,source_id:&sync_extend_core_model::EntryId,target:&PortablePath,dest_id:&sync_extend_core_model::EntryId)->Result<Self> {
        let f=super::file_copy::source_file(baseline,source_id)?;
        let e=baseline.entries.get(source_id).ok_or(JournalError::Invariant("copy footprint source absent"))?;
        if e.path.as_str().len()>4096 || target.as_str().len()>4096 {return Err(JournalError::Invariant("copy footprint path bound"));}
        let metadata=INTENT_LIMIT.checked_mul(4).and_then(|n|n.checked_add(4*4096+65536)).ok_or(JournalError::Invariant("copy metadata overflow"))?;
        let native=metadata.checked_add(f.length).and_then(|n|n.checked_add(4*1024*1024+5*1024*1024+65536)).ok_or(JournalError::Invariant("copy native peak overflow"))?;
        Ok(Self {format_version:7,source_path:e.path.clone(),target_path:target.clone(),source_entry_id:source_id.clone(),destination_entry_id:dest_id.clone(),
            payload_digest:f.content_id.clone(),payload_bytes:f.length,source_read_pass_limit:4,max_source_allocated_bytes:4*1024*1024,
            max_new_allocated_bytes:5*1024*1024,max_intent_bytes:INTENT_LIMIT,max_phase_record_bytes:4096,phase_record_count:4,
            max_future_observation_extra_bytes:65536,metadata_peak_bytes:metadata,native_peak_bytes:native,native_peak_entries:10})
    }
}