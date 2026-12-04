//! Explicit bounded content observations; caller timestamps never certify freshness.
use super::*;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};
use sync_extend_core_model::{FileManifest, SnapshotId};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageCoverageRequest {
    pub format_version: u32,
    pub reference_time_ms: u64,
    pub deadline_ms: u64,
    pub max_origins: usize,
    pub max_reports: usize,
    pub max_metadata_bytes: u64,
    pub max_file_layouts: u64,
    pub max_chunk_occurrences: u64,
    pub max_unique_chunks: u64,
    pub max_content_bytes: u64,
    pub max_layout_bytes: u64,
    pub origins: Vec<StorageCoverageOrigin>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageCoverageOrigin {
    pub origin: PeerIdentity,
    pub snapshot_id: SnapshotId,
    pub max_age_ms: u64,
    pub retain_until_ms: u64,
    pub report_ids: Vec<ContentId>,
}

impl StorageCoverageRequest {
    pub fn validate(&self) -> Result<()> {
        let mut origins = BTreeSet::new();
        let mut reports = BTreeSet::new();
        if self.format_version != 1
            || self.reference_time_ms == 0
            || self.reference_time_ms > i64::MAX as u64
            || !(1..=300_000).contains(&self.deadline_ms)
            || !(1..=64).contains(&self.max_origins)
            || !(1..=64).contains(&self.max_reports)
            || self.origins.is_empty()
            || self.origins.len() > self.max_origins
            || !(1..=16_777_216).contains(&self.max_metadata_bytes)
            || !(1..=65_536).contains(&self.max_file_layouts)
            || !(1..=262_144).contains(&self.max_chunk_occurrences)
            || !(1..=65_536).contains(&self.max_unique_chunks)
            || !(1..=1_073_741_824).contains(&self.max_content_bytes)
            || !(1..=4_294_967_296).contains(&self.max_layout_bytes)
        {
            return Err(ReconcileError::Invariant(
                "finite explicit storage coverage bounds required",
            ));
        }
        for origin in &self.origins {
            origin
                .origin
                .validate()
                .map_err(|_| ReconcileError::Invariant("coverage origin identity"))?;
            if !origins.insert(origin.origin.device_id.clone())
                || origin.max_age_ms == 0
                || origin.max_age_ms > i64::MAX as u64
                || origin.retain_until_ms > i64::MAX as u64
                || origin.report_ids.is_empty()
                || origin.report_ids.len() > 8
            {
                return Err(ReconcileError::Invariant(
                    "unique bounded coverage origins and exact reports required",
                ));
            }
            for id in &origin.report_ids {
                if !reports.insert(id.clone()) || reports.len() > self.max_reports {
                    return Err(ReconcileError::Invariant(
                        "unique bounded coverage report IDs required",
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Default, Serialize)]
pub struct StorageCoverageWork {
    selected_metadata_bytes: u64,
    file_layouts: u64,
    chunk_occurrences: u64,
    unique_chunks: u64,
    unique_content_bytes: u64,
    layout_hash_bytes: u64,
    actual_chunk_reads: u64,
    actual_verified_chunk_bytes: u64,
    actual_verified_file_layouts: u64,
    actual_layout_hash_bytes: u64,
}

#[derive(Serialize)]
pub struct StorageCoverageCandidate {
    origin: PeerIdentity,
    expected_snapshot: SnapshotId,
    expected_report: ContentId,
    retained_forwarder: Option<PeerIdentity>,
    storage_id: Option<ContentId>,
    owner_id: Option<EntryId>,
    reported_at_ms: Option<u64>,
    conditional_age_ms: Option<u64>,
    caller_time_condition: &'static str,
    caller_retention_condition: &'static str,
    status: &'static str,
    content_verified: bool,
    verified_file_layouts: u64,
}

#[derive(Serialize)]
pub struct StorageCoverageReport {
    format_version: u32,
    pub completed: bool,
    pub operational_error: Option<String>,
    error_kind: Option<&'static str>,
    content_coverage: bool,
    space_id: SpaceId,
    storage_device: DeviceId,
    storage_policy_fingerprint: Option<ContentId>,
    role: sync_extend_core_model::storage_node::StorageRole,
    observed_system_time_ms: Option<u64>,
    final_observed_system_time_ms: Option<u64>,
    reference_time_ms: u64,
    reference_source: &'static str,
    freshness_verified: bool,
    time_requirement_met: Option<bool>,
    persistent_reference_clock_enforced: bool,
    retained_reports_scanned: usize,
    metadata_scan_scope: &'static str,
    cas_work_admitted: bool,
    work: StorageCoverageWork,
    candidates: Vec<StorageCoverageCandidate>,
    elapsed_ms: u128,
    deadline_scope: &'static str,
    backup_complete: bool,
    native_applied: bool,
    restorable_backup_certified: bool,
    deletion_authority: bool,
}

struct Failure {
    kind: &'static str,
    detail: String,
}
type Checked<T> = std::result::Result<T, Failure>;
fn local(error: impl std::fmt::Display) -> Failure {
    Failure {
        kind: "native_or_local_state_failure",
        detail: error.to_string(),
    }
}
fn tick(deadline: Instant) -> Checked<()> {
    if Instant::now() >= deadline {
        Err(Failure {
            kind: "deadline_expired",
            detail: "storage coverage absolute deadline expired".into(),
        })
    } else {
        Ok(())
    }
}
fn add(value: &mut u64, count: u64, maximum: u64) -> Checked<()> {
    *value = value
        .checked_add(count)
        .filter(|v| *v <= maximum)
        .ok_or_else(|| Failure {
            kind: "work_budget_exceeded",
            detail: "storage coverage selected work budget exceeded before CAS read".into(),
        })?;
    Ok(())
}

struct Selected {
    index: usize,
    envelope: ForwardedSnapshotEnvelope,
    files: Vec<FileManifest>,
}
enum Bytes {
    Verified(Vec<u8>),
    Missing,
    Corrupt,
}

impl StorageNode {
    /// Explicit durable caller-reference admission, independent of content success.
    pub fn record_snapshot_coverage_reference(
        &mut self,
        request: &StorageCoverageRequest,
        started: Instant,
    ) -> Result<sync_extend_journal::StorageCoverageReferenceRecord> {
        request.validate()?;
        self.verify_storage()?;
        let deadline = started
            .checked_add(Duration::from_millis(request.deadline_ms))
            .ok_or(ReconcileError::Invariant(
                "storage coverage record deadline overflow",
            ))?;
        Ok(self.traffic.record_coverage_reference(
            &self.config,
            &self.device,
            request.reference_time_ms,
            deadline,
        ))
    }
    /// Observes existing exact reports and protected content. It never receives,
    /// repairs owners, records freshness, or issues a new storage receipt.
    pub fn snapshot_coverage_observation(
        &self,
        request: &StorageCoverageRequest,
        started: Instant,
    ) -> StorageCoverageReport {
        let mut report = StorageCoverageReport {
            format_version: 1,
            completed: false,
            operational_error: None,
            error_kind: None,
            content_coverage: false,
            space_id: self.config.space_id.clone(),
            storage_device: self.device.clone(),
            storage_policy_fingerprint: None,
            role: self.config.role,
            observed_system_time_ms: None,
            final_observed_system_time_ms: None,
            reference_time_ms: request.reference_time_ms,
            reference_source: "caller_supplied_reference",
            freshness_verified: false,
            time_requirement_met: None,
            persistent_reference_clock_enforced: false,
            retained_reports_scanned: 0,
            metadata_scan_scope: "existing node acquisition and complete retained-ledger metadata audit use configured native/query bounds; selected budgets additionally cover chosen reports and CAS work",
            cas_work_admitted: false,
            work: StorageCoverageWork::default(),
            candidates: Vec::new(),
            elapsed_ms: 0,
            deadline_scope: "one monotonic invocation deadline; synchronous filesystem/SQLite/issuer work cannot be physically preempted",
            backup_complete: false,
            native_applied: false,
            restorable_backup_certified: false,
            deletion_authority: false,
        };
        let checked = self.coverage_inner(request, started, &mut report);
        report.elapsed_ms = started.elapsed().as_millis();
        match checked {
            Ok(()) => report.completed = true,
            Err(error) => {
                report.error_kind = Some(error.kind);
                report.operational_error = Some(error.detail);
            }
        }
        report
    }

    fn coverage_inner(
        &self,
        request: &StorageCoverageRequest,
        started: Instant,
        report: &mut StorageCoverageReport,
    ) -> Checked<()> {
        request.validate().map_err(|e| Failure {
            kind: "invalid_plan",
            detail: e.to_string(),
        })?;
        let deadline = started + Duration::from_millis(request.deadline_ms);
        tick(deadline)?;
        self.verify_storage().map_err(local)?;
        tick(deadline)?;
        report.storage_policy_fingerprint = Some(self.config.fingerprint().map_err(local)?);
        let observed = now_ms().map_err(local)?;
        report.observed_system_time_ms = Some(observed);
        let policy_status = if !self.config.enabled {
            Some("storage_policy_disabled")
        } else if observed >= self.config.expires_at_ms {
            Some("storage_policy_expired_at_observed_system_clock")
        } else if self.config.role != sync_extend_core_model::storage_node::StorageRole::Full {
            Some("staging_role")
        } else {
            None
        };
        let retained = self
            .traffic
            .snapshots(&self.config, &self.device)
            .map_err(local)?;
        report.retained_reports_scanned = retained.len();
        let identity = self.transport_identity().map_err(local)?;
        let mut exact_reports = BTreeMap::new();
        for envelope in retained {
            tick(deadline)?;
            let id = envelope.report_id().map_err(local)?;
            if exact_reports.insert(id, envelope).is_some() {
                return Err(local("duplicate exact retained report identity"));
            }
        }
        let mut selected = Vec::new();
        let mut chunks = BTreeMap::<ContentId, ChunkRef>::new();
        for expected in &request.origins {
            for id in &expected.report_ids {
                tick(deadline)?;
                let index = report.candidates.len();
                let mut item = StorageCoverageCandidate {
                    origin: expected.origin.clone(),
                    expected_snapshot: expected.snapshot_id.clone(),
                    expected_report: id.clone(),
                    retained_forwarder: None,
                    storage_id: None,
                    owner_id: None,
                    reported_at_ms: None,
                    conditional_age_ms: None,
                    caller_time_condition: "exact_report_unavailable",
                    caller_retention_condition: if expected.retain_until_ms
                        < request.reference_time_ms
                    {
                        "caller_retention_interval_not_satisfied"
                    } else {
                        "caller_retention_interval_requested_only_not_enforced"
                    },
                    status: "exact_report_missing",
                    content_verified: false,
                    verified_file_layouts: 0,
                };
                if self.verify_approved_key(&expected.origin, false).is_err() {
                    item.status = "origin_not_approved";
                    report.candidates.push(item);
                    continue;
                }
                let Some(envelope) = exact_reports.get(id) else {
                    report.candidates.push(item);
                    continue;
                };
                item.retained_forwarder = Some(envelope.forwarder.clone());
                item.reported_at_ms = Some(envelope.signed_report.report.reported_at_ms);
                let at = envelope.signed_report.report.reported_at_ms;
                item.conditional_age_ms = request.reference_time_ms.checked_sub(at);
                item.caller_time_condition = match item.conditional_age_ms {
                    None => "reported_after_caller_reference",
                    Some(age) if age > expected.max_age_ms => "older_than_caller_max_age",
                    Some(_) => "within_caller_conditions_not_freshness_proof",
                };
                if envelope.origin != expected.origin
                    || envelope.signed_report.report.snapshot_id != expected.snapshot_id
                {
                    item.status = "wrong_origin_or_snapshot";
                    report.candidates.push(item);
                    continue;
                }
                if self.verify_approved_key(&envelope.forwarder, true).is_err()
                    || envelope
                        .verify(
                            &expected.origin,
                            &envelope.forwarder,
                            identity.peer_identity(),
                            &envelope.channel_binding,
                        )
                        .is_err()
                {
                    item.status = "invalid_signature_or_scope";
                    report.candidates.push(item);
                    continue;
                }
                let serialized = serde_json::to_vec(envelope).map_err(local)?;
                add(
                    &mut report.work.selected_metadata_bytes,
                    serialized.len() as u64,
                    request.max_metadata_bytes,
                )?;
                let files = envelope
                    .signed_report
                    .report
                    .manifest
                    .entries
                    .values()
                    .filter_map(|entry| entry.content.clone())
                    .collect::<Vec<_>>();
                for file in &files {
                    tick(deadline)?;
                    file.validate().map_err(local)?;
                    add(&mut report.work.file_layouts, 1, request.max_file_layouts)?;
                    add(
                        &mut report.work.layout_hash_bytes,
                        file.length,
                        request.max_layout_bytes,
                    )?;
                    for chunk in &file.chunks {
                        tick(deadline)?;
                        add(
                            &mut report.work.chunk_occurrences,
                            1,
                            request.max_chunk_occurrences,
                        )?;
                        match chunks.get(&chunk.content_id) {
                            Some(prior) if prior != chunk => {
                                return Err(local("coverage conflicting chunk lengths"));
                            }
                            Some(_) => (),
                            None => {
                                add(&mut report.work.unique_chunks, 1, request.max_unique_chunks)?;
                                add(
                                    &mut report.work.unique_content_bytes,
                                    u64::from(chunk.length),
                                    request.max_content_bytes,
                                )?;
                                chunks.insert(chunk.content_id.clone(), chunk.clone());
                            }
                        }
                    }
                }
                item.storage_id = Some(envelope.storage_id().map_err(local)?);
                item.owner_id = if files.is_empty() {
                    None
                } else {
                    Some(
                        item.storage_id.as_ref().unwrap().as_str()[..32]
                            .parse()
                            .map_err(local)?,
                    )
                };
                item.status = policy_status.unwrap_or("content_not_yet_verified");
                report.candidates.push(item);
                selected.push(Selected {
                    index,
                    envelope: envelope.clone(),
                    files,
                });
            }
        }
        // All selected metadata/layout/duplicate hash work is admitted globally
        // before even opening a CAS content read.
        tick(deadline)?;
        report.cas_work_admitted = true;
        let _session = self.cas.acquire_session().map_err(local)?;
        let mut eligible = BTreeSet::new();
        for chosen in &selected {
            tick(deadline)?;
            let item = &mut report.candidates[chosen.index];
            if item.status != "content_not_yet_verified" {
                continue;
            }
            if let Some(status) = self
                .coverage_protection(chosen, item.owner_id.as_ref())
                .map_err(local)?
            {
                item.status = status;
                continue;
            }
            for file in &chosen.files {
                for chunk in &file.chunks {
                    eligible.insert(chunk.content_id.clone());
                }
            }
        }
        let mut bytes = BTreeMap::new();
        for id in eligible {
            tick(deadline)?;
            report.work.actual_chunk_reads += 1;
            let value = match self.cas.read(&chunks[&id]) {
                Ok(data) => {
                    report.work.actual_verified_chunk_bytes += data.len() as u64;
                    Bytes::Verified(data)
                }
                Err(sync_extend_cas::CasError::Io(error))
                    if error.kind() == std::io::ErrorKind::NotFound =>
                {
                    Bytes::Missing
                }
                Err(sync_extend_cas::CasError::Integrity) => Bytes::Corrupt,
                Err(error) => return Err(local(error)),
            };
            tick(deadline)?;
            bytes.insert(id, value);
        }
        for chosen in &selected {
            tick(deadline)?;
            let item = &mut report.candidates[chosen.index];
            if item.status != "content_not_yet_verified" {
                continue;
            }
            'files: for file in &chosen.files {
                let mut hash = blake3::Hasher::new();
                for chunk in &file.chunks {
                    tick(deadline)?;
                    match bytes.get(&chunk.content_id) {
                        Some(Bytes::Verified(data)) => {
                            hash.update(data);
                            report.work.actual_layout_hash_bytes += data.len() as u64;
                        }
                        Some(Bytes::Missing) => {
                            item.status = "missing_chunk";
                            break 'files;
                        }
                        Some(Bytes::Corrupt) => {
                            item.status = "corrupt_chunk";
                            break 'files;
                        }
                        None => {
                            return Err(local(
                                "coverage admitted content missing from bounded cache",
                            ));
                        }
                    }
                }
                if ContentId::from_hasher(&hash) != file.content_id {
                    item.status = "invalid_file_layout";
                    break;
                }
                item.verified_file_layouts += 1;
                report.work.actual_verified_file_layouts += 1;
            }
            if item.status == "content_not_yet_verified" {
                if let Some(status) = self
                    .coverage_protection(chosen, item.owner_id.as_ref())
                    .map_err(local)?
                {
                    item.status = status;
                } else {
                    item.status = "content_verified_freshness_unproven";
                    item.content_verified = true;
                }
            }
        }
        self.verify_storage().map_err(local)?;
        tick(deadline)?;
        let final_observed = now_ms().map_err(local)?;
        report.final_observed_system_time_ms = Some(final_observed);
        // This is only an observed system-clock policy gate, not a trusted
        // freshness clock. Do not publish successes across observed expiry or
        // a backward clock change during this invocation.
        let final_policy_failure = if final_observed < observed {
            Some("observed_system_clock_regressed")
        } else if final_observed >= self.config.expires_at_ms {
            Some("storage_policy_expired_at_final_observed_system_clock")
        } else {
            None
        };
        if let Some(status) = final_policy_failure {
            for item in &mut report.candidates {
                if item.content_verified {
                    item.content_verified = false;
                    item.status = status;
                }
            }
        }
        report.content_coverage = request.origins.iter().all(|expected| {
            report
                .candidates
                .iter()
                .any(|item| item.origin == expected.origin && item.content_verified)
        });
        Ok(())
    }

    fn coverage_protection(
        &self,
        chosen: &Selected,
        expected_owner: Option<&EntryId>,
    ) -> Result<Option<&'static str>> {
        for (device, sequence) in &chosen
            .envelope
            .signed_report
            .report
            .manifest
            .version_vector
            .0
        {
            if self.journal.cursor(&self.config.space_id, device)? < *sequence {
                return Ok(Some("prefix_incomplete"));
            }
        }
        if let Some(expected) = expected_owner {
            let owners = self
                .journal
                .reference_reservations(&self.config.space_id, self.config.max_metadata_entries)?;
            let Some(owner) = owners
                .iter()
                .find(|owner| &owner.intent.owner_id == expected)
            else {
                return Ok(Some("restore_owner_missing"));
            };
            if owner.state != "reserved"
                || owner.intent.scope.kind != ReferenceOwnerKind::Restore
                || owner.intent.scope.space_id != self.config.space_id
                || owner.intent.scope.target_device.is_some()
                || owner.intent.scope.files != chosen.files
                || owner.intent.created_at_ms != 0
            {
                return Ok(Some("restore_owner_mismatch"));
            }
        } else if !chosen.files.is_empty() {
            return Ok(Some("restore_owner_missing"));
        }
        let protected = self
            .journal
            .protected_objects()?
            .into_iter()
            .collect::<BTreeSet<_>>();
        if chosen
            .files
            .iter()
            .flat_map(|file| &file.chunks)
            .any(|chunk| !protected.contains(&chunk.content_id))
        {
            return Ok(Some("protected_pin_missing"));
        }
        Ok(None)
    }
}
