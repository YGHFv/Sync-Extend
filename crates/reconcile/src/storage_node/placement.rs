//! One local, explicit-order capacity choice and actual transfer on borrowed
//! acquired owners. No network claim, reopening, retry, disposal or scheduler.
use super::*;
use std::{collections::BTreeSet, time::{Duration, Instant}};
use sync_extend_platform_fs::LinuxStorageCloseBudget;
use sync_extend_transport::{ForwardStoreState, SnapshotStorageHandoffEvidence,
    SnapshotStorageHandoffPolicy};

/// Every bound is explicit. Order is supplied by the operator, not a default
/// ranking policy. The caller retains the original owners and must close them.
pub struct SnapshotPlacementBounds {
    pub budget: LinuxStorageCloseBudget,
    pub max_candidates: usize,
    pub max_unique_bytes: u64,
    pub capacity_max_age: Duration,
}

#[derive(Clone, Debug, Default)]
pub struct SnapshotPlacementFacts {
    pub capacity_observations: usize,
    pub selected_target: Option<DeviceId>,
    pub target_receive_attempted: bool,
    pub transferred_chunks: usize,
    pub transferred_bytes: u64,
    pub complete_signed_receipt_verified: bool,
    pub handoff_attempted: bool,
    /// None after entering handoff means commit is unknown, not absent.
    pub handed_off: Option<bool>,
}

#[derive(Debug)]
pub struct SnapshotPlacementFailure {
    pub first: ReconcileError,
    pub facts: SnapshotPlacementFacts,
}
impl std::fmt::Display for SnapshotPlacementFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "one-shot placement failed; original effects retained: {}", self.first)
    }
}
impl std::error::Error for SnapshotPlacementFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(&self.first) }
}

pub struct SnapshotPlacementOutcome {
    pub policy: SnapshotStorageHandoffPolicy,
    pub evidence: SnapshotStorageHandoffEvidence,
    pub facts: SnapshotPlacementFacts,
}

fn check(bounds: &SnapshotPlacementBounds) -> Result<()> {
    if bounds.budget.remaining().is_zero() {
        return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,
            "original placement invocation deadline").into());
    }
    Ok(())
}

fn fits(physical: u64, missing: u64, maximum: u64) -> bool {
    physical.checked_add(missing).is_some_and(|sum| sum <= maximum)
}

fn sample_is_current(sampled: Instant, maximum: Duration) -> bool {
    sampled.elapsed() <= maximum
}

fn missing_original(result: sync_extend_cas::Result<Vec<u8>>) -> Result<bool> {
    match result {
        Ok(_) => Ok(false),
        Err(sync_extend_cas::CasError::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(first) => Err(first.into()),
    }
}

fn retain_read_close<T>(work: Result<T>, close: Result<()>) -> Result<T> {
    match (work, close) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(first), Ok(())) => Err(first),
        (Ok(_), Err(close)) => Err(close),
        (Err(first), Err(close)) => Err(ReconcileError::Terminal {
            first: Box::new(first), later: vec![close],
        }),
    }
}

fn choose_current_candidate(
    count: usize,
    max_age: Duration,
    mut observe: impl FnMut(usize) -> Result<(u64, u64, u64, Instant)>,
) -> Result<(usize, Instant)> {
    if count == 0 || count > 1024 || max_age.is_zero() {
        return Err(ReconcileError::Invariant("placement candidate bounds"));
    }
    for index in 0..count {
        let (physical, missing, maximum, sampled) = observe(index)?;
        if fits(physical, missing, maximum) {
            if !sample_is_current(sampled, max_age) {
                return Err(ReconcileError::Invariant("placement capacity sample expired"));
            }
            return Ok((index, sampled));
        }
    }
    Err(ReconcileError::ResourceLimit("no explicit target has current policy capacity"))
}

impl StorageNode {
    // Strictly successful receipt reads never collapse IO/integrity/close
    // failure into MetadataOnly. Close the actual access guard once and retain
    // the first operation error with the actual later close result.
    pub(super) fn strict_placement_receipt_chunk(&self, chunk: &ChunkRef) -> Result<()> {
        self.verify_storage()?;
        let guard = self.journal.acquire_cas_access(&chunk.content_id)?;
        let work = self.cas.read(chunk).map(|_| ()).map_err(ReconcileError::from);
        let closed = guard.close_linux_storage_original().map_err(ReconcileError::from);
        retain_read_close(work, closed)?;
        self.verify_storage()
    }

    /// Transfer one exact retained snapshot to the first currently fitting
    /// target in an explicit ordered, finite candidate list, then hand off its
    /// source owner. Each target is an already acquired full-FD node on this
    /// thread. The binding is an explicit local invocation binding, not a TLS
    /// channel claim. Ordinary remote pull remains a separate product route.
    pub fn place_retained_snapshot_local_once(
        &self,
        storage_id: &ContentId,
        report_id: &ContentId,
        targets: &mut [(&mut StorageNode, ContentId)],
        not_before_ms: u64,
        bounds: &SnapshotPlacementBounds,
    ) -> std::result::Result<SnapshotPlacementOutcome, SnapshotPlacementFailure> {
        let mut facts = SnapshotPlacementFacts::default();
        let result = (|| -> Result<_> {
            check(bounds)?;
            if bounds.max_candidates == 0 || bounds.max_candidates > 1024
                || targets.is_empty() || targets.len() > bounds.max_candidates
                || bounds.max_unique_bytes == 0 || bounds.max_unique_bytes > i64::MAX as u64
                || bounds.capacity_max_age.is_zero()
                || bounds.capacity_max_age > bounds.budget.remaining()
                || not_before_ms == 0 || not_before_ms > i64::MAX as u64
                || not_before_ms > now_ms()?
            { return Err(ReconcileError::Invariant("explicit bounded local placement policy")); }
            let owner = self.linux_storage_owner.as_ref().ok_or(
                ReconcileError::Invariant("placement requires original acquired source"))?;
            owner.bind_parent_close_budget(bounds.budget)?;
            self.verify_storage()?;
            let retained = self.traffic.snapshots(&self.config, &self.device)?.into_iter()
                .find(|item| item.storage_id().ok().as_ref() == Some(storage_id)
                    && item.report_id().ok().as_ref() == Some(report_id))
                .ok_or(ReconcileError::Invariant("exact retained placement snapshot absent"))?;
            let source = self.transport_identity()?.peer_identity().clone();
            retained.verify(&retained.origin, &retained.forwarder, &source,
                &retained.channel_binding)?;
            self.verify_approved_key(&retained.origin, false)?;
            let mut chunks = BTreeMap::new();
            for file in retained.signed_report.report.manifest.entries.values()
                .filter_map(|entry| entry.content.as_ref()) {
                for chunk in &file.chunks {
                    check(bounds)?;
                    if chunks.insert(chunk.content_id.clone(), chunk.clone())
                        .is_some_and(|old| old != *chunk) {
                        return Err(ReconcileError::Invariant("placement conflicting chunk lengths"));
                    }
                }
            }
            let bytes = chunks.values().try_fold(0u64, |sum, chunk| {
                sum.checked_add(u64::from(chunk.length)).ok_or(
                    ReconcileError::ResourceLimit("placement unique byte sum"))
            })?;
            if chunks.is_empty() || bytes > bounds.max_unique_bytes
                || chunks.len() > sync_extend_transport::MAX_ORIGINAL_CONTENT_CHUNKS {
                return Err(ReconcileError::ResourceLimit("placement exact snapshot bounds"));
            }
            // Validate the entire candidate set before choosing/mutating one.
            let mut devices = BTreeSet::new();
            for (target, _) in targets.iter() {
                check(bounds)?;
                let target_owner = target.linux_storage_owner.as_ref().ok_or(
                    ReconcileError::Invariant("placement requires acquired target"))?;
                target_owner.bind_parent_close_budget(bounds.budget)?;
                target.verify_storage()?;
                if target.config.space_id != self.config.space_id
                    || target.device.as_str() <= self.device.as_str()
                    || !devices.insert(target.device.clone()) {
                    return Err(ReconcileError::Invariant("placement same space unique acyclic targets"));
                }
                let peer = target.transport_identity()?.peer_identity().clone();
                self.verify_forwarding_peer(&peer)?;
                target.verify_forwarding_peer(&source)?;
                target.verify_approved_key(&retained.origin, false)?;
                target.config.admits(&retained.origin.device_id, &source.device_id, now_ms()?)?;
            }
            let (index, sampled) = choose_current_candidate(targets.len(),
                bounds.capacity_max_age, |index| {
                let (target, _) = &targets[index];
                check(bounds)?;
                target.verify_storage()?;
                let sampled = Instant::now();
                let mut reserved = target.reserved_chunks()?;
                for (id, chunk) in &chunks {
                    if reserved.insert(id.clone(), chunk.clone()).is_some_and(|old| old != *chunk) {
                        return Err(ReconcileError::Invariant("placement reservation length differs"));
                    }
                }
                let mut missing = 0u64;
                for chunk in reserved.values() {
                    check(bounds)?;
                    if missing_original(target.cas.read(chunk))? {
                        missing = missing.checked_add(u64::from(chunk.length)).ok_or(
                            ReconcileError::ResourceLimit("placement missing byte sum"))?;
                    }
                }
                let physical = target.physical_bytes()?;
                facts.capacity_observations += 1;
                Ok((physical, missing, target.config.max_stored_bytes, sampled))
            })?;
            let (target, binding) = &mut targets[index];
            facts.selected_target = Some(target.device.clone());
            check(bounds)?;
            if !sample_is_current(sampled, bounds.capacity_max_age) {
                return Err(ReconcileError::Invariant("placement capacity sample expired"));
            }
            let peer = target.transport_identity()?.peer_identity().clone();
            // Sign this exact retained report, not an independently selected
            // latest report. Existing envelope/current-policy checks still run.
            let envelope = ForwardedSnapshotEnvelope::sign(&self.transport_identity()?,
                &retained.origin, &peer, binding.clone(), retained.signed_report.clone())?;
            check(bounds)?;
            if !sample_is_current(sampled, bounds.capacity_max_age) {
                return Err(ReconcileError::Invariant("placement capacity sample expired"));
            }
            facts.target_receive_attempted = true;
            let received = target.receive_forwarded_snapshot(&envelope, &retained.origin,
                &source, binding)?;
            for chunk in chunks.values() {
                check(bounds)?;
                // Admission remains before source egress/read/charging.
                target.admit_snapshot_chunk(&received, chunk)?;
                let data = self.read_snapshot_chunk(&retained.origin, &peer, &envelope,
                    binding, chunk)?;
                target.ingest_snapshot_chunk(&received, chunk, &data)?;
                facts.transferred_chunks += 1;
                facts.transferred_bytes += u64::from(chunk.length);
            }
            check(bounds)?;
            let signed_receipt = target.stored_snapshot_receipt_mode(&received, true)?;
            signed_receipt.verify(&peer, &envelope)?;
            if signed_receipt.receipt.state != ForwardStoreState::ContentClosed {
                return Err(ReconcileError::Invariant("placement complete signed receipt required"));
            }
            facts.complete_signed_receipt_verified = true;
            let evidence = SnapshotStorageHandoffEvidence { envelope, signed_receipt };
            let policy = SnapshotStorageHandoffPolicy {
                format_version: FORMAT_VERSION, space_id: self.config.space_id.clone(),
                storage_device: self.device.clone(), storage_id: storage_id.clone(),
                required_storage_targets: BTreeSet::from([target.device.clone()]), not_before_ms,
            };
            check(bounds)?;
            self.verify_storage()?; target.verify_storage()?;
            facts.handoff_attempted = true;
            let committed = self.handoff_retained_snapshot_storage(&policy,
                std::slice::from_ref(&evidence))?;
            facts.handed_off = Some(committed);
            // A failed tail retains the actual commit fact and borrowed owners.
            check(bounds)?;
            self.verify_storage()?; target.verify_storage()?;
            Ok((policy, evidence))
        })();
        match result {
            Ok((policy, evidence)) => Ok(SnapshotPlacementOutcome { policy, evidence, facts }),
            Err(first) => Err(SnapshotPlacementFailure { first, facts }),
        }
    }
}

// Exact-all-target replication is a separate operation. The earlier one-target
// operation and its tests above remain the complete original source prefix.
pub struct SnapshotReplicaBounds {
    pub budget: LinuxStorageCloseBudget,
    pub max_targets: usize,
    pub max_unique_bytes: u64,
    pub max_total_transfer_bytes: u64,
    pub capacity_max_age: Duration,
    pub max_evidence_bytes: usize,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct SnapshotReplicaTargetProgress {
    pub device: Option<DeviceId>,
    pub stage: &'static str,
    pub capacity_observations: usize,
    pub receive_attempted: bool,
    pub receive_returned: bool,
    pub current_chunk: Option<ContentId>,
    pub admission_attempted: bool,
    pub admission_returned: bool,
    pub read_attempted: bool,
    pub read_returned: bool,
    pub ingest_attempted: bool,
    pub ingest_returned: bool,
    pub transferred_chunks: usize,
    pub transferred_bytes: u64,
    pub receipt_call_attempted: bool,
    pub receipt_returned: bool,
    pub signature_verified: bool,
    pub content_closed: bool,
    pub post_receipt_verified: bool,
}
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct SnapshotReplicaProgress {
    pub targets: Vec<SnapshotReplicaTargetProgress>,
    pub total_transferred_bytes: u64,
    pub handoff_attempted: bool,
    pub handed_off: Option<bool>,
    pub post_handoff_verified: bool,
}
struct ReplicaSlot {
    envelope: Option<ForwardedSnapshotEnvelope>,
    received: Option<StorageReceivedSnapshot>,
    receipt: Option<sync_extend_transport::SignedStorageSnapshotReceipt>,
}
struct ReplicaCustody {
    progress: SnapshotReplicaProgress,
    retained: Option<ForwardedSnapshotEnvelope>,
    policy: Option<SnapshotStorageHandoffPolicy>,
    slots: Vec<ReplicaSlot>,
    evidence: Vec<SnapshotStorageHandoffEvidence>,
    first: Option<ReconcileError>,
}
// This heap is deliberately retained through ordinary Err drop and unwind.
// Borrowed original nodes are owned by the caller, never closed here.
struct ReplicaRoot(std::mem::ManuallyDrop<Box<ReplicaCustody>>);
impl ReplicaRoot {
    fn new() -> Self {
        Self(std::mem::ManuallyDrop::new(Box::new(ReplicaCustody {
            progress: SnapshotReplicaProgress::default(), retained: None, policy: None,
            slots: Vec::new(), evidence: Vec::new(), first: None,
        })))
    }
}
#[must_use = "retain the original complete all-target terminal"]
pub struct SnapshotReplicaOutcome { root: ReplicaRoot }
#[must_use = "retain all successful and unknown original target effects"]
pub struct SnapshotReplicaFailure { root: ReplicaRoot }
macro_rules! replica_getters {
    ($ty:ty) => { impl $ty {
        pub fn progress(&self) -> &SnapshotReplicaProgress { &self.root.0.progress }
        pub fn policy(&self) -> Option<&SnapshotStorageHandoffPolicy> { self.root.0.policy.as_ref() }
        pub fn evidence(&self) -> &[SnapshotStorageHandoffEvidence] { &self.root.0.evidence }
        pub fn original_envelope(&self, index: usize) -> Option<&ForwardedSnapshotEnvelope> {
            self.root.0.slots.get(index).and_then(|s| s.envelope.as_ref())
        }
        pub fn original_received(&self, index: usize) -> Option<&StorageReceivedSnapshot> {
            self.root.0.slots.get(index).and_then(|s| s.received.as_ref())
        }
        pub fn original_receipt(&self, index: usize) -> Option<&sync_extend_transport::SignedStorageSnapshotReceipt> {
            self.root.0.slots.get(index).and_then(|s| s.receipt.as_ref())
        }
        pub fn first_error(&self) -> Option<&ReconcileError> { self.root.0.first.as_ref() }
    }};
}
replica_getters!(SnapshotReplicaOutcome);
replica_getters!(SnapshotReplicaFailure);
impl std::fmt::Debug for SnapshotReplicaFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("SnapshotReplicaFailure").field("progress", self.progress())
            .field("first", &self.first_error()).finish()
    }
}
impl std::fmt::Display for SnapshotReplicaFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "explicit all-target replication incomplete: {}; original evidence and partial effects retained; no retry or deletion",
            self.first_error().expect("actual first failure"))
    }
}
impl std::error::Error for SnapshotReplicaFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.first_error().map(|e| e as &(dyn std::error::Error + 'static))
    }
}

fn replica_clock(bounds: &SnapshotReplicaBounds) -> Result<()> {
    if bounds.budget.remaining().is_zero() {
        return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,
            "all-target original placement deadline").into());
    }
    Ok(())
}
fn replica_bounds(bounds: &SnapshotReplicaBounds, count: usize, not_before_ms: u64) -> Result<()> {
    replica_clock(bounds)?;
    if !(2..=8).contains(&bounds.max_targets) || !(2..=bounds.max_targets).contains(&count)
        || bounds.max_unique_bytes == 0 || bounds.max_unique_bytes > i64::MAX as u64
        || bounds.max_total_transfer_bytes == 0 || bounds.max_total_transfer_bytes > i64::MAX as u64
        || bounds.max_unique_bytes.checked_mul(count as u64)
            .is_none_or(|n| n > bounds.max_total_transfer_bytes)
        || bounds.capacity_max_age.is_zero() || bounds.capacity_max_age > bounds.budget.remaining()
        || bounds.max_evidence_bytes == 0 || bounds.max_evidence_bytes > 16 * 1024 * 1024
        || not_before_ms == 0 || not_before_ms > i64::MAX as u64 || not_before_ms > now_ms()? {
        return Err(ReconcileError::Invariant("explicit all-target bounds and aggregate ceilings"));
    }
    Ok(())
}
struct ReplicaCountWriter { used: usize, maximum: usize }
impl std::io::Write for ReplicaCountWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.used = self.used.checked_add(bytes.len()).filter(|n| *n <= self.maximum)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData,
                "all-target evidence byte cap"))?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}
fn replica_encoded_len(value: &impl serde::Serialize, maximum: usize) -> Result<usize> {
    let mut counter = ReplicaCountWriter { used: 0, maximum };
    serde_json::to_writer(&mut counter, value)?;
    Ok(counter.used)
}
fn replica_evidence_ceiling(report: usize, count: usize) -> Result<usize> {
    // Three bounded 16KiB peer certificates as u8 JSON arrays plus identities,
    // forwarding signature/field overhead; fixed receipt signature is 64 bytes.
    report.checked_add(262144).and_then(|n| n.checked_mul(count.checked_add(1)?))
        .and_then(|n| n.checked_add(count.checked_mul(4096)?))
        .and_then(|n| n.checked_add(65536))
        .ok_or(ReconcileError::ResourceLimit("all-target evidence responsibility overflow"))
}
fn replica_peer_set(source: &DeviceId, targets: &[DeviceId]) -> Result<BTreeSet<DeviceId>> {
    if !(2..=8).contains(&targets.len()) { return Err(ReconcileError::Invariant("all-target exact count")); }
    let mut set = BTreeSet::new();
    for target in targets {
        if target.as_str() <= source.as_str() || !set.insert(target.clone()) {
            return Err(ReconcileError::Invariant("all-target distinct non-source acyclic devices"));
        }
    }
    Ok(set)
}
fn replica_capacity_current(physical: u64, missing: u64, maximum: u64,
    sampled: Instant, age: Duration) -> Result<()> {
    if !fits(physical, missing, maximum) {
        return Err(ReconcileError::ResourceLimit("required replica target has no current policy capacity"));
    }
    if !sample_is_current(sampled, age) {
        return Err(ReconcileError::Invariant("required replica capacity sample expired"));
    }
    Ok(())
}
fn replica_target_loop<T>(targets: &mut [T], mut step: impl FnMut(usize, &mut T) -> Result<()>) -> Result<()> {
    for (index, target) in targets.iter_mut().enumerate() { step(index, target)?; }
    Ok(())
}
fn replica_handoff_capture(progress: &mut SnapshotReplicaProgress,
    call: impl FnOnce() -> Result<bool>) -> Result<()> {
    progress.handoff_attempted = true;
    let actual = call()?;
    progress.handed_off = Some(actual);
    Ok(())
}

impl StorageNode {
    /// Copy one exact retained report to ALL explicit targets. Never call the
    /// single-target method in a loop: that would hand off the source too early.
    pub fn replicate_retained_snapshot_local_all(&self, storage_id: &ContentId,
        report_id: &ContentId, targets: &mut [(&mut StorageNode, ContentId)],
        not_before_ms: u64, bounds: &SnapshotReplicaBounds)
        -> std::result::Result<SnapshotReplicaOutcome, SnapshotReplicaFailure> {
        let mut root = ReplicaRoot::new();
        let work = (|| -> Result<()> {
            replica_bounds(bounds, targets.len(), not_before_ms)?;
            let c: &mut ReplicaCustody = &mut root.0;
            c.slots.try_reserve_exact(targets.len()).map_err(|_| ReconcileError::ResourceLimit("replica slot allocation"))?;
            c.progress.targets.try_reserve_exact(targets.len()).map_err(|_| ReconcileError::ResourceLimit("replica progress allocation"))?;
            c.evidence.try_reserve_exact(targets.len()).map_err(|_| ReconcileError::ResourceLimit("replica evidence allocation"))?;
            for _ in 0..targets.len() {
                c.slots.push(ReplicaSlot { envelope: None, received: None, receipt: None });
                c.progress.targets.push(SnapshotReplicaTargetProgress { stage: "UNATTEMPTED", ..Default::default() });
            }
            let owner = self.linux_storage_owner.as_ref().ok_or(
                ReconcileError::Invariant("replica requires acquired original source"))?;
            owner.bind_parent_close_budget(bounds.budget)?;
            self.verify_storage()?;
            c.retained = Some(self.traffic.snapshots(&self.config, &self.device)?.into_iter()
                .find(|r| r.storage_id().ok().as_ref() == Some(storage_id)
                    && r.report_id().ok().as_ref() == Some(report_id))
                .ok_or(ReconcileError::Invariant("replica exact retained source report absent"))?);
            let retained = c.retained.as_ref().expect("captured retained report");
            let source = self.transport_identity()?.peer_identity().clone();
            retained.verify(&retained.origin, &retained.forwarder, &source, &retained.channel_binding)?;
            self.verify_approved_key(&retained.origin, false)?;
            self.verify_approved_key(&retained.forwarder, true)?;
            let mut devices = Vec::new();
            devices.try_reserve_exact(targets.len()).map_err(|_| ReconcileError::ResourceLimit("replica device allocation"))?;
            let mut bindings = BTreeSet::new();
            // The ENTIRE exact set and all current approvals precede receive.
            for (index, (target, binding)) in targets.iter().enumerate() {
                replica_clock(bounds)?;
                let owner = target.linux_storage_owner.as_ref().ok_or(
                    ReconcileError::Invariant("replica requires acquired original target"))?;
                owner.bind_parent_close_budget(bounds.budget)?;
                target.verify_storage()?;
                if target.config.space_id != self.config.space_id || !bindings.insert(binding.clone()) {
                    return Err(ReconcileError::Invariant("replica same space distinct bindings"));
                }
                let peer = target.transport_identity()?.peer_identity().clone();
                self.verify_forwarding_peer(&peer)?;
                target.verify_forwarding_peer(&source)?;
                target.verify_approved_key(&retained.origin, false)?;
                target.config.admits(&retained.origin.device_id, &source.device_id, now_ms()?)?;
                c.progress.targets[index].device = Some(peer.device_id.clone());
                devices.push(peer.device_id);
            }
            let required = replica_peer_set(&self.device, &devices)?;
            c.policy = Some(SnapshotStorageHandoffPolicy { format_version: FORMAT_VERSION,
                space_id: self.config.space_id.clone(), storage_device: self.device.clone(),
                storage_id: storage_id.clone(), required_storage_targets: required, not_before_ms });
            c.policy.as_ref().expect("actual policy").validate()?;
            let mut chunks = BTreeMap::new();
            for file in retained.signed_report.report.manifest.entries.values().filter_map(|e| e.content.as_ref()) {
                for chunk in &file.chunks {
                    replica_clock(bounds)?;
                    if chunks.insert(chunk.content_id.clone(), chunk.clone()).is_some_and(|old| old != *chunk) {
                        return Err(ReconcileError::Invariant("replica conflicting original chunk lengths"));
                    }
                }
            }
            let bytes = chunks.values().try_fold(0u64, |sum, chunk| sum.checked_add(u64::from(chunk.length))
                .ok_or(ReconcileError::ResourceLimit("replica unique byte sum")))?;
            if chunks.is_empty() || bytes > bounds.max_unique_bytes
                || chunks.len() > sync_extend_transport::MAX_ORIGINAL_CONTENT_CHUNKS
                || bytes.checked_mul(targets.len() as u64).is_none_or(|n| n > bounds.max_total_transfer_bytes) {
                return Err(ReconcileError::ResourceLimit("replica actual exact snapshot and total bounds"));
            }
            let report_bytes = replica_encoded_len(&retained.signed_report, bounds.max_evidence_bytes)?;
            if replica_evidence_ceiling(report_bytes, targets.len())? > bounds.max_evidence_bytes {
                return Err(ReconcileError::ResourceLimit("replica conservative evidence responsibility"));
            }
            // Every clone/sign and actual envelope byte check precedes effects.
            for (index, (target, binding)) in targets.iter().enumerate() {
                replica_clock(bounds)?;
                let peer = target.transport_identity()?.peer_identity().clone();
                c.slots[index].envelope = Some(ForwardedSnapshotEnvelope::sign(&self.transport_identity()?,
                    &retained.origin, &peer, binding.clone(), retained.signed_report.clone())?);
                replica_encoded_len(c.slots[index].envelope.as_ref().expect("original envelope"),
                    report_bytes.checked_add(262144).ok_or(ReconcileError::ResourceLimit("replica envelope cap"))?)?;
            }
            let all_progress = &mut c.progress;
            let all_slots = &mut c.slots;
            let all_evidence = &mut c.evidence;
            replica_target_loop(targets, |index, (target, binding)| {
                replica_clock(bounds)?;
                if bounds.capacity_max_age > bounds.budget.remaining() {
                    return Err(ReconcileError::Invariant("replica current age exceeds original remaining budget"));
                }
                self.verify_storage()?; target.verify_storage()?;
                let peer = target.transport_identity()?.peer_identity().clone();
                self.verify_forwarding_peer(&peer)?; target.verify_forwarding_peer(&source)?;
                target.verify_approved_key(&retained.origin, false)?;
                target.config.admits(&retained.origin.device_id, &source.device_id, now_ms()?)?;
                let progress = &mut all_progress.targets[index];
                let slot = &mut all_slots[index];
                progress.stage = "CAPACITY_OBSERVATION";
                let sampled = Instant::now();
                let mut reserved = target.reserved_chunks()?;
                for (id, chunk) in &chunks {
                    if reserved.insert(id.clone(), chunk.clone()).is_some_and(|old| old != *chunk) {
                        return Err(ReconcileError::Invariant("replica reservation conflicting lengths"));
                    }
                }
                let mut missing = 0u64;
                for chunk in reserved.values() {
                    replica_clock(bounds)?;
                    if missing_original(target.cas.read(chunk))? {
                        missing = missing.checked_add(u64::from(chunk.length))
                            .ok_or(ReconcileError::ResourceLimit("replica actual missing byte sum"))?;
                    }
                }
                let physical = target.physical_bytes()?;
                progress.capacity_observations += 1;
                replica_capacity_current(physical, missing, target.config.max_stored_bytes,
                    sampled, bounds.capacity_max_age)?;
                replica_clock(bounds)?;
                if !sample_is_current(sampled, bounds.capacity_max_age) {
                    return Err(ReconcileError::Invariant("replica last pre-receive capacity expired"));
                }
                progress.stage = "RECEIVE_CALLED"; progress.receive_attempted = true;
                slot.received = Some(target.receive_forwarded_snapshot(slot.envelope.as_ref().expect("offered original"),
                    &retained.origin, &source, binding)?);
                progress.receive_returned = true;
                replica_clock(bounds)?;
                for chunk in chunks.values() {
                    replica_clock(bounds)?;
                    progress.current_chunk = Some(chunk.content_id.clone());
                    progress.admission_attempted = false; progress.admission_returned = false;
                    progress.read_attempted = false; progress.read_returned = false;
                    progress.ingest_attempted = false; progress.ingest_returned = false;
                    progress.stage = "CHUNK_ADMISSION_CALLED"; progress.admission_attempted = true;
                    target.admit_snapshot_chunk(slot.received.as_ref().expect("actual received"), chunk)?;
                    progress.admission_returned = true;
                    replica_clock(bounds)?;
                    progress.stage = "CHUNK_READ_CALLED"; progress.read_attempted = true;
                    let data = self.read_snapshot_chunk(&retained.origin, &peer,
                        slot.envelope.as_ref().expect("original offered report"), binding, chunk)?;
                    progress.read_returned = true;
                    replica_clock(bounds)?;
                    let next = all_progress.total_transferred_bytes.checked_add(u64::from(chunk.length))
                        .filter(|n| *n <= bounds.max_total_transfer_bytes)
                        .ok_or(ReconcileError::ResourceLimit("replica actual cumulative transfer cap"))?;
                    progress.stage = "CHUNK_INGEST_CALLED"; progress.ingest_attempted = true;
                    target.ingest_snapshot_chunk(slot.received.as_ref().expect("actual received"), chunk, &data)?;
                    progress.ingest_returned = true;
                    progress.transferred_chunks += 1; progress.transferred_bytes += u64::from(chunk.length);
                    all_progress.total_transferred_bytes = next;
                    replica_clock(bounds)?;
                }
                progress.stage = "STRICT_RECEIPT_CALLED"; progress.receipt_call_attempted = true;
                slot.receipt = Some(target.stored_snapshot_receipt_mode(slot.received.as_ref().expect("actual received"), true)?);
                progress.receipt_returned = true;
                let receipt = slot.receipt.as_ref().expect("captured actual signed receipt");
                if receipt.signature.len() != 64 { return Err(ReconcileError::Invariant("replica original receipt signature size")); }
                replica_encoded_len(receipt, 4096)?;
                receipt.verify(&peer, slot.envelope.as_ref().expect("original offered report"))?;
                progress.signature_verified = true;
                if receipt.receipt.state != ForwardStoreState::ContentClosed {
                    return Err(ReconcileError::Invariant("replica required target content is not closed"));
                }
                progress.content_closed = true;
                all_evidence.push(SnapshotStorageHandoffEvidence { envelope: slot.envelope.as_ref().expect("original envelope").clone(),
                    signed_receipt: receipt.clone() });
                replica_clock(bounds)?; self.verify_storage()?; target.verify_storage()?;
                progress.post_receipt_verified = true; progress.stage = "COMPLETE";
                Ok(())
            })?;
            if c.evidence.len() != targets.len() || c.progress.targets.iter().any(|p| !p.post_receipt_verified) {
                return Err(ReconcileError::Invariant("replica every explicit target must complete"));
            }
            replica_clock(bounds)?; self.verify_storage()?;
            self.verify_approved_key(&retained.origin, false)?;
            self.verify_approved_key(&retained.forwarder, true)?;
            for (target, _) in targets.iter() {
                target.verify_storage()?;
                self.verify_forwarding_peer(target.transport_identity()?.peer_identity())?;
                target.verify_forwarding_peer(&source)?;
                target.verify_approved_key(&retained.origin, false)?;
                target.config.admits(&retained.origin.device_id, &source.device_id, now_ms()?)?;
            }
            // The real protocol validates exact ALL-target evidence and same
            // report. Count the full record without constructing JSON Values.
            let record = sync_extend_transport::SnapshotStorageHandoffRecord {
                policy: c.policy.as_ref().expect("full required policy").clone(),
                retained: retained.clone(), evidence: c.evidence.clone(), handed_off_at_ms: now_ms()?,
            };
            record.validate()?; replica_encoded_len(&record, bounds.max_evidence_bytes)?;
            replica_clock(bounds)?;
            replica_handoff_capture(&mut c.progress, ||
                self.handoff_retained_snapshot_storage(c.policy.as_ref().expect("exact policy"), &c.evidence))?;
            replica_clock(bounds)?; self.verify_storage()?;
            for (target, _) in targets.iter() { target.verify_storage()?; }
            c.progress.post_handoff_verified = true;
            Ok(())
        })();
        match work {
            Ok(()) => Ok(SnapshotReplicaOutcome { root }),
            Err(first) => { root.0.first = Some(first); Err(SnapshotReplicaFailure { root }) }
        }
    }
}

// Fixed-set persistent rounds. The complete earlier one-shot and all-target
// implementations remain above; no old writer is called as a resume shortcut.
pub use sync_extend_journal::ReplicaScheduleDescriptor as SnapshotReplicaSchedulePlan;
use sync_extend_journal::{ReplicaScheduleDescription,ReplicaScheduleCommitCapture,
    ReplicaScheduleMutation,ReplicaSchedulePeerState,ReplicaScheduleHandoffState};
pub struct SnapshotReplicaRoundBounds {
    pub budget:LinuxStorageCloseBudget,
    pub max_targets_this_round:usize,
}
/// Invocation estimates only: blocking work may still fail the original clock.
/// This policy never changes the durable v1 descriptor or grants more time.
#[derive(Clone,Copy,Debug)]
struct ScheduleTiming {
    begin:Duration,target:Duration,finish:Duration,yield_reserve:Duration,
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum ScheduleAdmission { Work, Yield }
impl ScheduleTiming {
    fn validate(self)->Result<()> {
        let max=Duration::from_millis(60000);
        if [self.begin,self.target,self.finish,self.yield_reserve].iter().any(|d|d.is_zero()||*d>max)
            || [self.begin,self.target,self.finish].iter().any(|d|d.checked_add(self.yield_reserve).is_none_or(|sum|sum>max)) {
            return Err(ReconcileError::Invariant("explicit invocation timing estimates and yield reserve"));
        }Ok(())
    }
    fn require_begin(self,remaining:Duration)->Result<()> {
        self.validate()?;
        if remaining<=self.begin.checked_add(self.yield_reserve).ok_or(ReconcileError::ResourceLimit("schedule timing sum"))? {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"insufficient original work for BeginRound and Yield").into());
        }Ok(())
    }
    fn admit(self,remaining:Duration,unit:Duration)->Result<ScheduleAdmission> {
        self.validate()?;
        if remaining<=self.yield_reserve {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"insufficient original work to persist Yield").into());
        }
        let required=unit.checked_add(self.yield_reserve).ok_or(ReconcileError::ResourceLimit("schedule timing sum"))?;
        Ok(if remaining<=required {ScheduleAdmission::Yield}else{ScheduleAdmission::Work})
    }
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum ScheduleTransfer { Confirmed, TimeYieldBeforeArm }
#[derive(Clone,Debug,serde::Serialize)]
pub struct SnapshotReplicaSchedulePeerStatus {
    pub device:DeviceId,pub state:&'static str,pub reserved_payload_bytes:u64,
    pub attempts:u32,pub recheck_bytes:u64,pub rechecks:u32,
}
#[derive(Clone,Debug,serde::Serialize)]
pub struct SnapshotReplicaScheduleStatus {
    pub schedule_id:EntryId,pub generation:u64,pub round:u32,
    pub status:&'static str,pub schedule_complete:bool,pub round_business_complete:bool,
    pub automatic_next_round_allowed:bool,pub prior_original_close:&'static str,
    pub prior_output:&'static str,pub total_reserved_payload_bytes:u64,
    pub peers:Vec<SnapshotReplicaSchedulePeerStatus>,
}
struct ScheduleCustody {
    plan:SnapshotReplicaSchedulePlan,
    timing:Option<ScheduleTiming>,
    description:Option<ReplicaScheduleDescription>,
    captures:Vec<ReplicaScheduleCommitCapture>,
    retained:Option<ForwardedSnapshotEnvelope>,slots:Vec<ReplicaSlot>,prior_slots:Vec<ReplicaSlot>,
    evidence:Vec<SnapshotStorageHandoffEvidence>,
    policy:Option<SnapshotStorageHandoffPolicy>,
    durable_handoff:Option<sync_extend_transport::SnapshotStorageHandoffRecord>,
    handoff_return:Option<bool>,handoff_attempted:bool,
    progress:SnapshotReplicaProgress,
    status:Option<SnapshotReplicaScheduleStatus>,first:Option<ReconcileError>,
}
struct ScheduleRoot(std::mem::ManuallyDrop<Box<ScheduleCustody>>);
impl ScheduleRoot {
    fn new(plan:&SnapshotReplicaSchedulePlan)->Self {
        Self(std::mem::ManuallyDrop::new(Box::new(ScheduleCustody {
            plan:plan.clone(),timing:None,description:None,captures:Vec::new(),retained:None,
            slots:Vec::new(),prior_slots:Vec::new(),evidence:Vec::new(),policy:None,durable_handoff:None,
            handoff_return:None,handoff_attempted:false,progress:SnapshotReplicaProgress::default(),
            status:None,first:None,
        })))
    }
}
#[must_use="retain original SQL Results, receipts and actual handoff return"]
pub struct SnapshotReplicaScheduleOutcome { root:ScheduleRoot }
#[must_use="retain all persistent/unknown and original returned effects"]
pub struct SnapshotReplicaScheduleFailure { root:ScheduleRoot }
macro_rules! schedule_getters {
    ($ty:ty)=>{impl $ty {
        pub fn status(&self)->Option<&SnapshotReplicaScheduleStatus>{self.root.0.status.as_ref()}
        pub fn original_target_receipt(&self,index:usize)->Option<&sync_extend_transport::SignedStorageSnapshotReceipt>{
            self.root.0.slots.get(index).and_then(|slot|slot.receipt.as_ref())
        }
        pub fn original_handoff_return(&self)->Option<bool>{self.root.0.handoff_return}
        pub fn first_error(&self)->Option<&ReconcileError>{self.root.0.first.as_ref()}
        pub fn original_commits(&self)->&[ReplicaScheduleCommitCapture]{&self.root.0.captures}
        pub fn original_progress(&self)->&SnapshotReplicaProgress{&self.root.0.progress}
    }};
}
schedule_getters!(SnapshotReplicaScheduleOutcome);
schedule_getters!(SnapshotReplicaScheduleFailure);
impl std::fmt::Debug for SnapshotReplicaScheduleFailure {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.debug_struct("SnapshotReplicaScheduleFailure").field("status",&self.status())
            .field("first",&self.first_error()).finish()
    }
}
impl std::fmt::Display for SnapshotReplicaScheduleFailure {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.write_str("persistent replica round failed; actual SQL, signed receipts, first/later originals retained; no automatic retry")
    }
}
impl std::error::Error for SnapshotReplicaScheduleFailure {
    fn source(&self)->Option<&(dyn std::error::Error+'static)>{
        // Preserve the original COMMIT error itself when that is the actual
        // unknown boundary; the separate descriptive outer error is not a replacement.
        for capture in &self.root.0.captures {
            if let Some(Err(error))=&capture.actual_commit{return Some(error);}
        }
        self.first_error().map(|error|error as &(dyn std::error::Error+'static))
    }
}
fn schedule_cap(budget:LinuxStorageCloseBudget)->Result<()> {
    if budget.remaining().is_zero(){return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"original persistent replica work deadline").into());}Ok(())
}
fn schedule_status(d:&ReplicaScheduleDescription,state:&'static str,business:bool)->SnapshotReplicaScheduleStatus {
    SnapshotReplicaScheduleStatus {
        schedule_id:d.descriptor.schedule_id.clone(),generation:d.header.generation,round:d.header.round,
        status:state,schedule_complete:d.header.handoff==ReplicaScheduleHandoffState::Confirmed,
        round_business_complete:business,automatic_next_round_allowed:false,
        prior_original_close:"UNKNOWN_NOT_PROVED_BY_DURABLE_YIELD_OR_FRESH_GRAPH",
        prior_output:"UNKNOWN_NOT_PROVED_BY_NEW_INVOCATION",
        total_reserved_payload_bytes:d.header.total_reserved_payload_bytes,
        peers:d.peers.iter().enumerate().map(|(index,peer)|SnapshotReplicaSchedulePeerStatus {
            device:d.descriptor.targets[index].device.clone(),state:match peer.state {
                ReplicaSchedulePeerState::Unattempted=>"UNATTEMPTED",
                ReplicaSchedulePeerState::Armed=>"TARGET_ARMED_EFFECT_UNKNOWN",
                ReplicaSchedulePeerState::Confirmed=>"TARGET_CONFIRMED_REQUIRES_CURRENT_CONTENT_RECHECK",
            },reserved_payload_bytes:peer.reserved_payload_bytes,attempts:peer.attempts,
            recheck_bytes:peer.recheck_bytes,rechecks:peer.rechecks,
        }).collect(),
    }
}
fn schedule_transition(source:&StorageNode,c:&mut ScheduleCustody,mutation:ReplicaScheduleMutation,
    budget:LinuxStorageCloseBudget)->Result<()> {
    schedule_cap(budget)?;
    let expected=c.description.as_ref().ok_or(ReconcileError::Invariant("schedule description absent"))?.expectation();
    // Allocate/capture the complete original result slot BEFORE entering SQL.
    c.captures.push(ReplicaScheduleCommitCapture::default());
    let capture=c.captures.last_mut().expect("actual original SQL slot");
    let result=source.journal.transition_replica_schedule(&c.plan.schedule_id,&expected,mutation,now_ms()?,capture);
    if let Some(committed)=capture.committed.as_ref(){c.description=Some(committed.description.clone());}
    let returned=result?;c.description=Some(returned);
    schedule_cap(budget)?;source.verify_storage()
}
fn schedule_clean_yield_boundary(c:&ScheduleCustody)->Result<()> {
    let d=c.description.as_ref().ok_or(ReconcileError::Invariant("schedule description absent at Yield"))?;
    if c.first.is_some() || c.handoff_attempted || !d.header.round_open
        || d.header.handoff!=ReplicaScheduleHandoffState::NotArmed
        || d.peers.iter().any(|p|p.state==ReplicaSchedulePeerState::Armed) {
        return Err(ReconcileError::Invariant("Yield requires a clean unarmed original boundary"));
    }Ok(())
}
fn schedule_yield(source:&StorageNode,c:&mut ScheduleCustody,budget:LinuxStorageCloseBudget,state:&'static str)->Result<()> {
    schedule_clean_yield_boundary(c)?;schedule_cap(budget)?;
    if let Some(t)=c.timing {let _=t.admit(budget.remaining(),Duration::ZERO)?;}
    schedule_transition(source,c,ReplicaScheduleMutation::Yield,budget)?;
    c.status=Some(schedule_status(c.description.as_ref().unwrap(),state,true));Ok(())
}
fn schedule_time_admission(c:&ScheduleCustody,budget:LinuxStorageCloseBudget,finish:bool)->Result<ScheduleAdmission> {
    schedule_clean_yield_boundary(c)?;schedule_cap(budget)?;
    match c.timing {
        Some(t)=>t.admit(budget.remaining(),if finish {t.finish}else{t.target}),
        None=>Ok(ScheduleAdmission::Work),
    }
}
struct ScheduleBytes { bytes:Vec<u8>,maximum:usize }
impl std::io::Write for ScheduleBytes {
    fn write(&mut self,b:&[u8])->std::io::Result<usize>{
        if self.bytes.len().checked_add(b.len()).is_none_or(|n|n>self.maximum){
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData,"persistent schedule canonical byte cap"));}
        self.bytes.extend_from_slice(b);Ok(b.len())
    }
    fn flush(&mut self)->std::io::Result<()>{Ok(())}
}
fn schedule_json<T:serde::Serialize>(value:&T,maximum:usize)->Result<String>{
    replica_encoded_len(value,maximum)?;
    let mut out=ScheduleBytes{bytes:Vec::new(),maximum};serde_json::to_writer(&mut out,value)?;
    String::from_utf8(out.bytes).map_err(|_|ReconcileError::Invariant("schedule canonical UTF8"))
}
fn schedule_decode<T:serde::de::DeserializeOwned+serde::Serialize>(raw:&str,maximum:usize)->Result<T>{
    if raw.is_empty()||raw.len()>maximum{return Err(ReconcileError::ResourceLimit("schedule opaque evidence cap"));}
    let value:T=serde_json::from_str(raw)?;
    if schedule_json(&value,maximum)?!=raw{return Err(ReconcileError::Invariant("schedule canonical complete evidence"));}Ok(value)
}
fn schedule_binding(node:&StorageNode,device:&DeviceId,image:[u64;2],fingerprint:&ContentId,
    budget:LinuxStorageCloseBudget)->Result<()> {
    schedule_cap(budget)?;
    let owner=node.linux_storage_owner.as_ref().ok_or(ReconcileError::Invariant("schedule requires actual Linux owner"))?;
    owner.bind_parent_close_budget(budget)?;let actual=owner.observation()?;
    if node.device!=*device||[actual.backing_image.device,actual.backing_image.inode]!=image||actual.policy_fingerprint!=*fingerprint {
        return Err(ReconcileError::Invariant("schedule current device/image/owner policy differs"));
    }
    node.verify_storage()?;schedule_cap(budget)
}
fn schedule_context(source:&StorageNode,c:&mut ScheduleCustody,targets:&mut[(&mut StorageNode,ContentId)],
    budget:LinuxStorageCloseBudget)->Result<(BTreeMap<ContentId,ChunkRef>,u64)> {
    c.plan.validate()?;schedule_cap(budget)?;
    if targets.len()!=c.plan.targets.len()||source.config.space_id!=c.plan.space_id{
        return Err(ReconcileError::Invariant("schedule whole explicit peer set and space required"));}
    schedule_binding(source,&c.plan.source_device,c.plan.source_image_key,&c.plan.source_config_fingerprint,budget)?;
    c.prior_slots.try_reserve_exact(32).map_err(|_|ReconcileError::ResourceLimit("schedule returned original slots"))?;
    c.slots.try_reserve_exact(targets.len()).map_err(|_|ReconcileError::ResourceLimit("schedule slots"))?;
    c.progress.targets.try_reserve_exact(targets.len()).map_err(|_|ReconcileError::ResourceLimit("schedule progress"))?;
    c.evidence.try_reserve_exact(targets.len()).map_err(|_|ReconcileError::ResourceLimit("schedule evidence slots"))?;
    // Worst case begin + 8*(ARM+confirm) + 8 rechecks + ARM + confirm + yield.
    c.captures.try_reserve_exact(32).map_err(|_|ReconcileError::ResourceLimit("schedule original SQL slots"))?;
    c.retained=Some(source.traffic.snapshots(&source.config,&source.device)?.into_iter()
        .find(|row|row.storage_id().ok().as_ref()==Some(&c.plan.storage_id)&&row.report_id().ok().as_ref()==Some(&c.plan.report_id))
        .ok_or(ReconcileError::Invariant("schedule exact retained source report absent"))?);
    let retained=c.retained.as_ref().expect("rooted retained source");let source_peer=source.transport_identity()?.peer_identity().clone();
    retained.verify(&retained.origin,&retained.forwarder,&source_peer,&retained.channel_binding)?;
    source.verify_approved_key(&retained.origin,false)?;source.verify_approved_key(&retained.forwarder,true)?;
    let mut devices=Vec::new();let mut bindings=BTreeSet::new();
    for (index,(target,binding)) in targets.iter().enumerate(){
        let spec=&c.plan.targets[index];
        if *binding!=spec.local_binding||target.config.space_id!=c.plan.space_id||!bindings.insert(binding.clone()){
            return Err(ReconcileError::Invariant("schedule exact peer binding/space"));}
        schedule_binding(target,&spec.device,spec.image_key,&spec.config_fingerprint,budget)?;
        let peer=target.transport_identity()?.peer_identity().clone();source.verify_forwarding_peer(&peer)?;
        target.verify_forwarding_peer(&source_peer)?;target.verify_approved_key(&retained.origin,false)?;
        target.config.admits(&retained.origin.device_id,&source_peer.device_id,now_ms()?)?;
        devices.push(spec.device.clone());c.slots.push(ReplicaSlot{envelope:None,received:None,receipt:None});
        c.progress.targets.push(SnapshotReplicaTargetProgress{device:Some(spec.device.clone()),stage:"UNATTEMPTED",..Default::default()});
    }
    // Sum the actual acquired owners' original config budgets/image lengths,
    // then revalidate same-FD identity. Public SDK cannot bypass CLI aggregates.
    use std::os::unix::fs::MetadataExt;
    let mut image_total=0u64;let mut metadata_total=0u64;
    for node in std::iter::once(source).chain(targets.iter().map(|(node,_)|&**node)) {
        schedule_cap(budget)?;let owner=node.linux_storage_owner.as_ref().unwrap();
        let observation=owner.observation()?;let config=owner.service_config()?;
        let image=std::fs::symlink_metadata(&config.backing_image)?;
        if !image.is_file()||image.file_type().is_symlink()||image.nlink()!=1||
            [image.dev(),image.ino()]!=[observation.backing_image.device,observation.backing_image.inode]{
            return Err(ReconcileError::Invariant("schedule acquired original image size identity"));}
        image_total=image_total.checked_add(image.len()).ok_or(ReconcileError::ResourceLimit("schedule image aggregate"))?;
        metadata_total=metadata_total.checked_add(observation.metadata.total_physical_budget)
            .ok_or(ReconcileError::ResourceLimit("schedule metadata aggregate"))?;
        owner.verify()?;
    }
    if image_total>c.plan.max_total_image_bytes||metadata_total>c.plan.max_total_metadata_bytes{
        return Err(ReconcileError::ResourceLimit("schedule acquired image/metadata aggregate caps"));}
    c.policy=Some(SnapshotStorageHandoffPolicy{format_version:FORMAT_VERSION,space_id:c.plan.space_id.clone(),
        storage_device:source.device.clone(),storage_id:c.plan.storage_id.clone(),
        required_storage_targets:replica_peer_set(&source.device,&devices)?,not_before_ms:c.plan.not_before_ms});
    let mut chunks=BTreeMap::new();
    for file in retained.signed_report.report.manifest.entries.values().filter_map(|entry|entry.content.as_ref()){
        for chunk in &file.chunks{schedule_cap(budget)?;
            if chunks.insert(chunk.content_id.clone(),chunk.clone()).is_some_and(|prior|prior!=*chunk){
                return Err(ReconcileError::Invariant("schedule conflicting exact chunk lengths"));}}
    }
    let bytes=chunks.values().try_fold(0u64,|sum,chunk|sum.checked_add(u64::from(chunk.length))
        .ok_or(ReconcileError::ResourceLimit("schedule actual unique bytes")))?;
    if bytes>c.plan.max_unique_bytes||chunks.len()>sync_extend_transport::MAX_ORIGINAL_CONTENT_CHUNKS{
        return Err(ReconcileError::ResourceLimit("schedule exact unique content cap"));}
    let ceiling=replica_evidence_ceiling(replica_encoded_len(&retained.signed_report,c.plan.max_evidence_bytes)?,targets.len())?;
    if ceiling>c.plan.max_evidence_bytes{return Err(ReconcileError::ResourceLimit("schedule all evidence responsibility"));}
    if bytes.checked_mul(targets.len() as u64).is_none_or(|total|total>c.plan.max_total_reserved_payload_bytes){
        return Err(ReconcileError::ResourceLimit("schedule actual exact all-target responsibility"));}
    for spec in &c.plan.targets{
        if bytes>spec.max_reserved_payload_bytes||bytes>spec.max_peer_recheck_bytes{
            return Err(ReconcileError::ResourceLimit("schedule fixed independent peer charge responsibility"));}}
    schedule_cap(budget)?;Ok((chunks,bytes))
}

fn schedule_finish(mut root:ScheduleRoot,result:Result<()>)->std::result::Result<SnapshotReplicaScheduleOutcome,SnapshotReplicaScheduleFailure>{
    match result{Ok(())=>Ok(SnapshotReplicaScheduleOutcome{root}),Err(first)=>{
        if let Some(d)=root.0.description.as_ref(){
            let state=if d.peers.iter().any(|p|p.state==ReplicaSchedulePeerState::Armed){"BLOCKED_TARGET_EFFECT_UNKNOWN"}
                else if d.header.handoff==ReplicaScheduleHandoffState::Armed{"HANDOFF_ARMED_ORIGINAL_RETURN_RETAINED"}
                else{"FAILED_LATEST_COMMITTED_PREFIX_RETAINED"};
            root.0.status=Some(schedule_status(d,state,false));
        }
        root.0.first=Some(first);Err(SnapshotReplicaScheduleFailure{root})}}
}
fn schedule_verify_evidence(source:&StorageNode,c:&ScheduleCustody,index:usize,
    target:&StorageNode,e:&SnapshotStorageHandoffEvidence)->Result<()> {
    let retained=c.retained.as_ref().ok_or(ReconcileError::Invariant("schedule retained missing"))?;
    let peer=target.transport_identity()?.peer_identity().clone();
    source.verify_forwarding_peer(&peer)?;target.verify_forwarding_peer(source.transport_identity()?.peer_identity())?;
    target.verify_approved_key(&retained.origin,false)?;
    e.envelope.verify(&retained.origin,source.transport_identity()?.peer_identity(),&peer,&c.plan.targets[index].local_binding)?;
    if e.envelope.signed_report!=retained.signed_report||e.envelope.receiver.device_id!=c.plan.targets[index].device{
        return Err(ReconcileError::Invariant("schedule whole exact report and required target"));}
    e.signed_receipt.verify(&peer,&e.envelope)?;
    if e.signed_receipt.receipt.state!=ForwardStoreState::ContentClosed||e.signed_receipt.signature.len()!=64{
        return Err(ReconcileError::Invariant("schedule original signed ContentClosed receipt required"));}Ok(())
}
fn schedule_load_peer(source:&StorageNode,c:&mut ScheduleCustody,index:usize,target:&StorageNode)->Result<()> {
    let d=c.description.as_ref().expect("rooted description");let p=&d.peers[index];
    let envelope:ForwardedSnapshotEnvelope=schedule_decode(p.envelope_json.as_deref()
        .ok_or(ReconcileError::Invariant("schedule confirmed envelope missing"))?,c.plan.max_evidence_bytes)?;
    // Preserve the earlier actual received/receipt owner instead of dropping
    // it when reloading durable original evidence or sampling a fresh receipt.
    let previous=std::mem::replace(&mut c.slots[index],ReplicaSlot{envelope:Some(envelope),received:None,receipt:None});
    c.prior_slots.push(previous);
    let receipt:sync_extend_transport::SignedStorageSnapshotReceipt=schedule_decode(p.receipt_json.as_deref()
        .ok_or(ReconcileError::Invariant("schedule confirmed receipt missing"))?,c.plan.max_evidence_bytes)?;
    c.slots[index].receipt=Some(receipt);
    let e=SnapshotStorageHandoffEvidence {envelope:c.slots[index].envelope.as_ref().unwrap().clone(),
        signed_receipt:c.slots[index].receipt.as_ref().unwrap().clone()};
    schedule_verify_evidence(source,c,index,target,&e)
}
fn schedule_current_peer(source:&StorageNode,c:&mut ScheduleCustody,index:usize,target:&StorageNode,
    bytes:u64,budget:LinuxStorageCloseBudget)->Result<()> {
    schedule_load_peer(source,c,index,target)?;
    schedule_transition(source,c,ReplicaScheduleMutation::ReserveRecheck{index,payload_bytes:bytes},budget)?;
    schedule_cap(budget)?;
    c.slots[index].received=Some(target.schedule_readonly_received(c.slots[index].envelope.as_ref().unwrap())?);
    // Both the returned original received handle and the original fresh receipt
    // are rooted before any clock, signature, serialization or SQL tail.
    let fresh=target.stored_snapshot_receipt_mode(c.slots[index].received.as_ref().unwrap(),true)?;
    if let Some(original)=c.slots[index].receipt.replace(fresh){
        c.prior_slots.push(ReplicaSlot{envelope:None,received:None,receipt:Some(original)});
    }
    c.progress.targets[index].receipt_returned=true;
    schedule_cap(budget)?;
    let e=SnapshotStorageHandoffEvidence{envelope:c.slots[index].envelope.as_ref().unwrap().clone(),
        signed_receipt:c.slots[index].receipt.as_ref().unwrap().clone()};
    schedule_verify_evidence(source,c,index,target,&e)?;
    target.verify_storage()?;source.verify_storage()?;schedule_cap(budget)?;
    c.progress.targets[index].post_receipt_verified=true;c.progress.targets[index].content_closed=true;
    c.progress.targets[index].stage="FRESH_READONLY_CONTENT_CLOSED";Ok(())
}
fn schedule_transfer(source:&StorageNode,c:&mut ScheduleCustody,index:usize,target:&mut StorageNode,
    chunks:&BTreeMap<ContentId,ChunkRef>,bytes:u64,budget:LinuxStorageCloseBudget)->Result<ScheduleTransfer> {
    schedule_cap(budget)?;target.verify_storage()?;source.verify_storage()?;
    let retained=c.retained.as_ref().expect("retained exact report");
    let peer=target.transport_identity()?.peer_identity().clone();let source_peer=source.transport_identity()?.peer_identity().clone();
    let binding=c.plan.targets[index].local_binding.clone();
    c.slots[index].envelope=Some(ForwardedSnapshotEnvelope::sign(&source.transport_identity()?,&retained.origin,
        &peer,binding.clone(),retained.signed_report.clone())?);
    let sampled=Instant::now();let mut reserved=target.reserved_chunks()?;
    for (id,chunk) in chunks{if reserved.insert(id.clone(),chunk.clone()).is_some_and(|old|old!=*chunk){
        return Err(ReconcileError::Invariant("schedule current capacity conflicting chunk"));}}
    let mut missing=0u64;
    for chunk in reserved.values(){schedule_cap(budget)?;if missing_original(target.cas.read(chunk))?{
        missing=missing.checked_add(u64::from(chunk.length)).ok_or(ReconcileError::ResourceLimit("schedule capacity sum"))?;}}
    let age=Duration::from_millis(c.plan.capacity_max_age_ms);
    replica_capacity_current(target.physical_bytes()?,missing,target.config.max_stored_bytes,sampled,age)?;
    c.progress.targets[index].capacity_observations+=1;
    // Capacity scanning may exhaust the earlier admission. Recheck immediately
    // before ARM, conservatively retaining the complete target estimate.
    if schedule_time_admission(c,budget,false)?==ScheduleAdmission::Yield {
        return Ok(ScheduleTransfer::TimeYieldBeforeArm);
    }
    // The actual snapshot charge and ARM commit precede the FIRST receive.
    schedule_transition(source,c,ReplicaScheduleMutation::ArmTarget{index,payload_bytes:bytes},budget)?;
    schedule_cap(budget)?;
    if !sample_is_current(sampled,age){return Err(ReconcileError::Invariant("schedule last pre-receive capacity expired"));}
    c.progress.targets[index].stage="RECEIVE_CALLED";c.progress.targets[index].receive_attempted=true;
    c.slots[index].received=Some(target.receive_forwarded_snapshot(c.slots[index].envelope.as_ref().unwrap(),
        &c.retained.as_ref().unwrap().origin,&source_peer,&binding)?);
    c.progress.targets[index].receive_returned=true;schedule_cap(budget)?;
    for chunk in chunks.values(){
        schedule_cap(budget)?;let progress=&mut c.progress.targets[index];progress.current_chunk=Some(chunk.content_id.clone());
        progress.admission_attempted=true;progress.admission_returned=false;progress.read_attempted=false;
        progress.read_returned=false;progress.ingest_attempted=false;progress.ingest_returned=false;
        target.admit_snapshot_chunk(c.slots[index].received.as_ref().unwrap(),chunk)?;
        c.progress.targets[index].admission_returned=true;schedule_cap(budget)?;
        c.progress.targets[index].read_attempted=true;
        let data=source.read_snapshot_chunk(&c.retained.as_ref().unwrap().origin,&peer,
            c.slots[index].envelope.as_ref().unwrap(),&binding,chunk)?;
        c.progress.targets[index].read_returned=true;schedule_cap(budget)?;
        c.progress.targets[index].ingest_attempted=true;
        target.ingest_snapshot_chunk(c.slots[index].received.as_ref().unwrap(),chunk,&data)?;
        c.progress.targets[index].ingest_returned=true;c.progress.targets[index].transferred_chunks+=1;
        c.progress.targets[index].transferred_bytes+=u64::from(chunk.length);
        c.progress.total_transferred_bytes=c.progress.total_transferred_bytes.checked_add(u64::from(chunk.length))
            .ok_or(ReconcileError::ResourceLimit("schedule actual byte sum"))?;schedule_cap(budget)?;
    }
    c.progress.targets[index].receipt_call_attempted=true;
    c.slots[index].receipt=Some(target.stored_snapshot_receipt_mode(c.slots[index].received.as_ref().unwrap(),true)?);
    c.progress.targets[index].receipt_returned=true;schedule_cap(budget)?;
    let e=SnapshotStorageHandoffEvidence {envelope:c.slots[index].envelope.as_ref().unwrap().clone(),
        signed_receipt:c.slots[index].receipt.as_ref().unwrap().clone()};
    schedule_verify_evidence(source,c,index,target,&e)?;
    target.verify_storage()?;source.verify_storage()?;schedule_cap(budget)?;
    let envelope_json=schedule_json(&e.envelope,c.plan.max_evidence_bytes)?;
    let receipt_json=schedule_json(&e.signed_receipt,4096)?;
    schedule_transition(source,c,ReplicaScheduleMutation::ConfirmTarget{index,envelope_json,receipt_json},budget)?;
    c.progress.targets[index].post_receipt_verified=true;c.progress.targets[index].content_closed=true;
    c.progress.targets[index].stage="TARGET_CONFIRMED";Ok(ScheduleTransfer::Confirmed)
}
fn schedule_durable_handoff(source:&StorageNode,c:&mut ScheduleCustody,targets:&[(&mut StorageNode,ContentId)],
    budget:LinuxStorageCloseBudget)->Result<()> {
    schedule_cap(budget)?;
    let raw=source.journal.replica_schedule_handoff_record(&c.plan.schedule_id)?
        .ok_or(ReconcileError::Invariant("BLOCKED_HANDOFF_UNKNOWN_NO_DURABLE_RECORD"))?;
    c.durable_handoff=Some(schedule_decode(&raw,c.plan.max_evidence_bytes)?);
    let record=c.durable_handoff.as_ref().unwrap();record.validate()?;
    if Some(&record.policy)!=c.policy.as_ref()||Some(&record.retained)!=c.retained.as_ref()||record.evidence.len()!=targets.len(){
        return Err(ReconcileError::Invariant("schedule original durable handoff complete scope differs"));}
    for (index,(target,_)) in targets.iter().enumerate(){
        schedule_cap(budget)?;schedule_load_peer(source,c,index,target)?;
        let record=c.durable_handoff.as_ref().unwrap();
        let stored=SnapshotStorageHandoffEvidence{envelope:c.slots[index].envelope.as_ref().unwrap().clone(),signed_receipt:c.slots[index].receipt.as_ref().unwrap().clone()};
        let actual=record.evidence.iter().find(|e|e.envelope.receiver.device_id==c.plan.targets[index].device)
            .ok_or(ReconcileError::Invariant("schedule durable exact required evidence missing"))?;
        if actual!=&stored{return Err(ReconcileError::Invariant("schedule durable evidence differs from confirmed original"));}
        schedule_verify_evidence(source,c,index,target,actual)?;
    }
    c.durable_handoff.as_ref().unwrap().clone().verify_current(&source.config,source.transport_identity()?.peer_identity())?;
    schedule_cap(budget)?;
    if c.description.as_ref().unwrap().header.handoff==ReplicaScheduleHandoffState::Armed{
        schedule_transition(source,c,ReplicaScheduleMutation::ConfirmHandoff{record_json:raw},budget)?;
    }
    c.status=Some(schedule_status(c.description.as_ref().unwrap(),"HANDOFF_CONFIRMED_BY_DURABLE_RECORD",true));
    Ok(())
}
impl StorageNode {
    pub fn init_snapshot_replica_schedule(&self,plan:&SnapshotReplicaSchedulePlan,
        targets:&mut[(&mut StorageNode,ContentId)],budget:LinuxStorageCloseBudget)
        ->std::result::Result<SnapshotReplicaScheduleOutcome,SnapshotReplicaScheduleFailure>{
        let mut root=ScheduleRoot::new(plan);
        let work=(||->Result<()>{
            schedule_context(self,&mut root.0,targets,budget)?;schedule_cap(budget)?;
            root.0.captures.push(ReplicaScheduleCommitCapture::default());
            let c:&mut ScheduleCustody=&mut root.0;
            let result=self.journal.initialize_replica_schedule(&c.plan,now_ms()?,c.captures.last_mut().unwrap());
            if let Some(commit)=c.captures.last().unwrap().committed.as_ref(){c.description=Some(commit.description.clone());}
            c.description=Some(result?);c.status=Some(schedule_status(c.description.as_ref().unwrap(),"INITIALIZED_NO_TRANSFER",true));
            schedule_cap(budget)?;self.verify_storage()
        })();schedule_finish(root,work)
    }
    pub fn snapshot_replica_schedule_status(&self,id:&EntryId,budget:LinuxStorageCloseBudget)->Result<SnapshotReplicaScheduleStatus>{
        schedule_cap(budget)?;self.verify_storage()?;
        let d=self.journal.read_replica_schedule(id)?.ok_or(ReconcileError::Invariant("schedule absent"))?;
        schedule_binding(self,&d.descriptor.source_device,d.descriptor.source_image_key,&d.descriptor.source_config_fingerprint,budget)?;
        let state=if d.header.handoff==ReplicaScheduleHandoffState::Confirmed{"HANDOFF_CONFIRMED_DESCRIPTION_ONLY"}
            else if d.header.handoff==ReplicaScheduleHandoffState::Armed{"HANDOFF_ARMED_REQUIRES_READONLY_DURABLE_RECORD"}
            else if d.peers.iter().any(|peer|peer.state==ReplicaSchedulePeerState::Armed){"BLOCKED_TARGET_EFFECT_UNKNOWN"}
            else{"PENDING_EXPLICIT_ROUND"};
        schedule_cap(budget)?;Ok(schedule_status(&d,state,false))
    }
    pub fn run_snapshot_replica_schedule_round(&self,plan:&SnapshotReplicaSchedulePlan,
        targets:&mut[(&mut StorageNode,ContentId)],expected_generation:u64,bounds:&SnapshotReplicaRoundBounds)
        ->std::result::Result<SnapshotReplicaScheduleOutcome,SnapshotReplicaScheduleFailure>{
        self.run_schedule_round_inner(plan,targets,expected_generation,bounds,None)
    }
    /// Explicit estimates admit a clean pre-ARM Yield; no estimate guarantees
    /// completion or extends the original budget. Legacy count mode is separate.
    #[allow(clippy::too_many_arguments)]
    pub fn run_snapshot_replica_schedule_round_with_timing(&self,plan:&SnapshotReplicaSchedulePlan,
        targets:&mut[(&mut StorageNode,ContentId)],expected_generation:u64,bounds:&SnapshotReplicaRoundBounds,
        begin_round_estimate:Duration,target_unit_estimate:Duration,finish_estimate:Duration,
        yield_commit_and_tail_reserve:Duration)
        ->std::result::Result<SnapshotReplicaScheduleOutcome,SnapshotReplicaScheduleFailure>{
        self.run_schedule_round_inner(plan,targets,expected_generation,bounds,Some(ScheduleTiming{
            begin:begin_round_estimate,target:target_unit_estimate,finish:finish_estimate,yield_reserve:yield_commit_and_tail_reserve}))
    }
    fn run_schedule_round_inner(&self,plan:&SnapshotReplicaSchedulePlan,
        targets:&mut[(&mut StorageNode,ContentId)],expected_generation:u64,bounds:&SnapshotReplicaRoundBounds,timing:Option<ScheduleTiming>)
        ->std::result::Result<SnapshotReplicaScheduleOutcome,SnapshotReplicaScheduleFailure>{
        let mut root=ScheduleRoot::new(plan);let budget=bounds.budget;
        root.0.timing=timing;
        let work=(||->Result<()>{
            if let Some(t)=root.0.timing {t.validate()?;}
            schedule_context(self,&mut root.0,targets,budget)?;
            let c:&mut ScheduleCustody=&mut root.0;
            c.description=Some(self.journal.read_replica_schedule(&plan.schedule_id)?.ok_or(ReconcileError::Invariant("schedule not initialized"))?);
            let d=c.description.as_ref().unwrap();c.status=Some(schedule_status(d,"ROUND_ADMISSION",false));
            if d.descriptor!=*plan||d.header.generation!=expected_generation||!(1..=8).contains(&bounds.max_targets_this_round){
                return Err(ReconcileError::Invariant("schedule exact immutable plan/generation/round bound"));}
            if d.header.handoff!=ReplicaScheduleHandoffState::NotArmed{
                return schedule_durable_handoff(self,c,targets,budget);
            }
            if d.peers.iter().any(|peer|peer.state==ReplicaSchedulePeerState::Armed){
                c.status=Some(schedule_status(d,"BLOCKED_TARGET_EFFECT_UNKNOWN",false));
                return Err(ReconcileError::Invariant("BLOCKED_TARGET_EFFECT_UNKNOWN"));
            }
            let (chunks,bytes)={
                let retained=c.retained.as_ref().unwrap();let mut chunks=BTreeMap::new();
                for file in retained.signed_report.report.manifest.entries.values().filter_map(|e|e.content.as_ref()){
                    for chunk in &file.chunks{chunks.insert(chunk.content_id.clone(),chunk.clone());}}
                let bytes=chunks.values().try_fold(0u64,|sum,chunk|sum.checked_add(u64::from(chunk.length))
                    .ok_or(ReconcileError::ResourceLimit("schedule unique sum")))?;(chunks,bytes)
            };
            // Validate original complete signed evidence/current peer approvals
            // of every already-confirmed peer BEFORE any new target is armed.
            for (index,(target,_)) in targets.iter().enumerate(){
                if c.description.as_ref().unwrap().peers[index].state==ReplicaSchedulePeerState::Confirmed{
                    schedule_cap(budget)?;schedule_load_peer(self,c,index,target)?;
                }
            }
            if let Some(t)=c.timing {t.require_begin(budget.remaining())?;}
            schedule_transition(self,c,ReplicaScheduleMutation::BeginRound{nonce:EntryId::random()?,max_targets:bounds.max_targets_this_round as u32},budget)?;
            let mut processed=0usize;
            for (index,(target,_)) in targets.iter_mut().enumerate(){
                if c.description.as_ref().unwrap().peers[index].state==ReplicaSchedulePeerState::Unattempted{
                    if processed==bounds.max_targets_this_round{break;}
                    if schedule_time_admission(c,budget,false)?==ScheduleAdmission::Yield {
                        return schedule_yield(self,c,budget,"YIELDED_TIME_BEFORE_TARGET_ARM");
                    }
                    match schedule_transfer(self,c,index,target,&chunks,bytes,budget)? {
                        ScheduleTransfer::TimeYieldBeforeArm=>return schedule_yield(self,c,budget,"YIELDED_TIME_BEFORE_TARGET_ARM"),
                        ScheduleTransfer::Confirmed=>processed+=1,
                    }
                }
            }
            if c.description.as_ref().unwrap().peers.iter().any(|peer|peer.state==ReplicaSchedulePeerState::Unattempted){
                return schedule_yield(self,c,budget,"YIELDED_PENDING_REQUIRED_TARGETS");
            }
            // All required targets, including this round's new ones, are now
            // freshly rechecked with their own durable read budget BEFORE handoff.
            if schedule_time_admission(c,budget,true)?==ScheduleAdmission::Yield {
                return schedule_yield(self,c,budget,"YIELDED_TIME_BEFORE_HANDOFF");
            }
            for (index,(target,_)) in targets.iter_mut().enumerate(){schedule_current_peer(self,c,index,target,bytes,budget)?;}
            for index in 0..targets.len(){c.evidence.push(SnapshotStorageHandoffEvidence{
                envelope:c.slots[index].envelope.as_ref().unwrap().clone(),signed_receipt:c.slots[index].receipt.as_ref().unwrap().clone()});}
            let record=sync_extend_transport::SnapshotStorageHandoffRecord{policy:c.policy.as_ref().unwrap().clone(),
                retained:c.retained.as_ref().unwrap().clone(),evidence:c.evidence.clone(),handed_off_at_ms:now_ms()?};
            record.validate()?;replica_encoded_len(&record,c.plan.max_evidence_bytes)?;
            schedule_transition(self,c,ReplicaScheduleMutation::ArmHandoff,budget)?;
            schedule_cap(budget)?;c.handoff_attempted=true;c.progress.handoff_attempted=true;
            let actual=self.handoff_retained_snapshot_storage(c.policy.as_ref().unwrap(),&c.evidence)?;
            c.handoff_return=Some(actual);c.progress.handed_off=Some(actual);
            schedule_cap(budget)?;
            schedule_durable_handoff(self,c,targets,budget)?;
            c.progress.post_handoff_verified=true;
            Ok(())
        })();schedule_finish(root,work)
    }
}
