//! One finite local placement on actual same-thread, same-namespace owners.
//! Slots retain live originals on unwind; only explicit terminals certify close.
use std::{collections::BTreeSet, error::Error, fmt, path::{Path, PathBuf}, sync::Arc,
    time::{Duration, Instant}};
use serde::Deserialize;
use sync_extend_core_model::ContentId;
use sync_extend_platform_fs::LinuxStorageCloseBudget;
use sync_extend_reconcile::{ClosedLinuxStorageNodeLoan, LinuxStorageOwner,
    LinuxStorageOwnerConfig, LinuxStorageOwnerTerminal, SnapshotPlacementBounds,
    SnapshotPlacementFacts, SnapshotPlacementOutcome, StorageNode};
use crate::storage::owner_acquire::RetainedPreServiceStorage;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    config: PathBuf,
    local_binding: ContentId,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    format_version: u32,
    storage_id: ContentId,
    report_id: ContentId,
    targets: Vec<Target>,
    max_candidates: usize,
    max_unique_bytes: u64,
    capacity_max_age_ms: u64,
    not_before_ms: u64,
    max_total_image_bytes: u64,
    max_total_metadata_bytes: u64,
    max_output_bytes: usize,
}

/// Each live graph has exactly one slot before any fallible follow-up. No
/// destructor closes or certifies it. Existing typed failures own partial graphs.
struct Graph {
    node: Option<StorageNode>,
    owner: Option<Arc<LinuxStorageOwner>>,
    closed: Option<(ClosedLinuxStorageNodeLoan, LinuxStorageOwnerTerminal)>,
    failure: Option<RetainedPreServiceStorage>,
}
impl Graph {
    fn live(node: StorageNode, owner: Arc<LinuxStorageOwner>) -> Self {
        Self { node: Some(node), owner: Some(owner), closed: None, failure: None }
    }
    fn close(&mut self, budget: LinuxStorageCloseBudget) {
        match (self.node.take(), self.owner.take()) {
        (Some(node), Some(owner)) => {
            match RetainedPreServiceStorage::finish_operation(Ok(()), node, owner, budget) {
                Ok(((), node, owner)) => self.closed = Some((node, owner)),
                Err(failure) => self.failure = Some(failure),
            }
        }
        (node, owner) => { self.node = node; self.owner = owner; }
        }
    }
    fn report(&self, index: usize) -> serde_json::Value {
        serde_json::json!({"index":index,
            "actual_closed_originals":self.closed.as_ref().map(|(_, owner)|owner.observation()),
            "actual_close_failure":self.failure.as_ref().map(|failure|failure.report()),
            "live_node_retained":self.node.is_some(),"live_owner_retained":self.owner.is_some()})
    }
}
impl Drop for Graph {
    fn drop(&mut self) {
        if self.node.is_some() || self.owner.is_some() {
            let _ = Box::leak(Box::new((self.node.take(), self.owner.take())));
        }
    }
}

/// Real first cause and signed/commit facts remain owned across close/output
/// errors. A stored failure is not replaced by an observer's generic summary.
struct Failure {
    first: Option<Box<dyn Error>>,
    first_close: Option<usize>,
    phase: &'static str,
    graphs: Vec<Graph>,
    facts: SnapshotPlacementFacts,
    outcome: Option<SnapshotPlacementOutcome>,
    input_closed_descriptors: usize,
}
impl Failure {
    fn cause(&self) -> &(dyn Error + 'static) {
        if let Some(first) = &self.first { return first.as_ref(); }
        self.graphs[self.first_close.expect("actual first close failure")]
            .failure.as_ref().expect("retained exact close failure")
    }
}
impl fmt::Display for Failure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "local placement phase {} failed: {}; facts {:?}; original terminals {}; signed_outcome_retained {}; no automatic retry or deletion",
            self.phase, self.cause(), self.facts,
            serde_json::Value::Array(self.graphs.iter().enumerate()
                .map(|(index, graph)|graph.report(index)).collect()), self.outcome.is_some())
    }
}
impl fmt::Debug for Failure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, out) }
}
impl Error for Failure {
    fn source(&self) -> Option<&(dyn Error + 'static)> { Some(self.cause()) }
}

fn close_all(graphs: &mut [Graph], budget: LinuxStorageCloseBudget) -> Option<usize> {
    let mut first = None;
    // Targets in reverse acquisition order, source last. Every close still uses
    // the SAME acquiring thread and tightened original deadline, including after
    // another independent graph's close refused. No graph is reopened/retried.
    for index in (0..graphs.len()).rev() {
        graphs[index].close(budget);
        if graphs[index].failure.is_some() && first.is_none() { first = Some(index); }
    }
    first
}

fn path_is_normal(path: &Path) -> bool {
    path.is_absolute() && path.to_str().is_some_and(|text| text.len() <= 4096
        && !text.contains('\0') && !text.contains("//")
        && !text.split('/').any(|part| part == "." || part == ".."))
}

fn read_config(path: &Path, budget: LinuxStorageCloseBudget, closes: &mut usize)
    -> Result<LinuxStorageOwnerConfig> {
    if !path_is_normal(path) { return Err("explicit normalized absolute local config required".into()); }
    let (bytes, closed) = crate::storage_migration_cli::read_input_closed(path, 65_536, budget)?;
    *closes = closes.checked_add(closed.actual_closed_descriptors())
        .ok_or("local placement input close count overflow")?;
    let config: LinuxStorageOwnerConfig = serde_json::from_slice(&bytes)?;
    config.validate(false)?;
    if config.format_version != 2 || config.expected_device.is_none() {
        return Err("local placement reopens explicit v2 inside-CAS owners only".into());
    }
    super::check_owner_invocation(budget)?;
    Ok(config)
}

fn preflight(configs: &[LinuxStorageOwnerConfig], plan: &Plan,
    budget: LinuxStorageCloseBudget) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let source = &configs[0];
    let now_ms = u64::try_from(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?.as_millis())?;
    if plan.not_before_ms > now_ms {
        return Err("local placement not-before must be satisfied before acquisition".into());
    }
    let source_device = source.expected_device.as_ref().expect("validated source identity");
    let mut devices = BTreeSet::new();
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut identities = BTreeSet::new();
    let mut image_bytes = 0u64;
    let mut metadata_bytes = 0u64;
    for (index, config) in configs.iter().enumerate() {
        super::check_owner_invocation(budget)?;
        let device = config.expected_device.as_ref().expect("validated peer identity");
        if config.storage.space_id != source.storage.space_id || !devices.insert(device.clone())
            || (index != 0 && device.as_str() <= source_device.as_str()) {
            return Err("local placement requires same space, unique acyclic explicit devices".into());
        }
        for path in [&config.storage.data_dir, &config.backing_image, &config.mount_root] {
            if roots.iter().any(|prior| prior.starts_with(path) || path.starts_with(prior)) {
                return Err("all local owner roots must be distinct and nonnested".into());
            }
            let metadata = std::fs::symlink_metadata(path)?;
            if metadata.file_type().is_symlink() || !identities.insert((metadata.dev(), metadata.ino())) {
                return Err("local owner original objects must be distinct and nonsymlink".into());
            }
            roots.push(path.clone());
        }
        let image = std::fs::symlink_metadata(&config.backing_image)?;
        if !image.is_file() || image.nlink() != 1
            || !(16 * 1024 * 1024..=16 * 1024 * 1024 * 1024).contains(&image.len()) {
            return Err("local peer requires its own bounded preformatted original image".into());
        }
        image_bytes = image_bytes.checked_add(image.len()).ok_or("local image byte sum overflow")?;
        metadata_bytes = metadata_bytes.checked_add(config.metadata_limits.total_physical)
            .ok_or("local metadata byte sum overflow")?;
    }
    if image_bytes > plan.max_total_image_bytes || metadata_bytes > plan.max_total_metadata_bytes {
        return Err("explicit aggregate local image/metadata budget exceeded".into());
    }
    super::check_owner_invocation(budget)
}

fn open_node(owner: LinuxStorageOwner, config: &LinuxStorageOwnerConfig,
    budget: LinuxStorageCloseBudget) -> Result<Graph> {
    if let Err(error) = owner.bind_parent_close_budget(budget).and_then(|()|owner.observation().map(|_|())) {
        return Err(Box::new(RetainedPreServiceStorage::owner_refused(error.into(), owner, budget)
            .close_remaining(budget)));
    }
    let owner = Arc::new(owner);
    match StorageNode::open_with_linux_storage_owner_retaining(
        config.storage.clone(), Arc::clone(&owner), budget) {
        Ok(node) => Ok(Graph::live(node, owner)),
        Err(failure) => Err(Box::new(RetainedPreServiceStorage::node_refused(failure, owner, budget)
            .close_remaining(budget))),
    }
}

pub(super) fn run(source_config: &Path, plan_path: &Path, entered: Instant,
    owner_timeout_ms: u64) -> Result<()> {
    // entered was sampled once by the existing before-threads command caller.
    let budget = LinuxStorageCloseBudget::from_deadline(
        entered + Duration::from_millis(owner_timeout_ms), Duration::from_millis(40));
    super::check_owner_invocation(budget)?;
    if !path_is_normal(plan_path) { return Err("explicit normalized absolute local plan required".into()); }
    let (bytes, input_closed) = crate::storage_migration_cli::read_input_closed(plan_path, 65_536, budget)?;
    let plan: Plan = serde_json::from_slice(&bytes)?;
    if plan.format_version != 1 || plan.targets.is_empty() || plan.targets.len() > 8
        || plan.max_candidates == 0 || plan.max_candidates > 8 || plan.targets.len() > plan.max_candidates
        || plan.max_unique_bytes == 0 || plan.max_unique_bytes > i64::MAX as u64
        || plan.capacity_max_age_ms == 0
        || Duration::from_millis(plan.capacity_max_age_ms) > budget.remaining()
        || plan.not_before_ms == 0 || plan.not_before_ms > i64::MAX as u64
        || plan.max_total_image_bytes == 0 || plan.max_total_metadata_bytes == 0
        || plan.max_output_bytes == 0 || plan.max_output_bytes > 16 * 1024 * 1024 {
        return Err("explicit finite local placement plan bounds required".into());
    }
    let mut closes = input_closed.actual_closed_descriptors();
    let mut configs = vec![read_config(source_config, budget, &mut closes)?];
    let mut config_paths = BTreeSet::from([source_config.to_path_buf()]);
    let mut bindings = BTreeSet::new();
    for target in &plan.targets {
        if !config_paths.insert(target.config.clone()) || !bindings.insert(target.local_binding.clone()) {
            return Err("unique explicit local target config paths and invocation bindings required".into());
        }
        configs.push(read_config(&target.config, budget, &mut closes)?);
    }
    preflight(&configs, &plan, budget)?;
    let mut graphs = Vec::with_capacity(configs.len());
    let mut facts = SnapshotPlacementFacts::default();
    let acquired = (|| -> Result<()> {
        let source = LinuxStorageOwner::reopen_existing_retaining(configs[0].clone(), budget)
            .map_err(|failure| Box::new(failure.close_remaining_with_budget(budget)) as Box<dyn Error>)?;
        graphs.push(open_node(source, &configs[0], budget)?);
        for config in &configs[1..] {
            super::check_owner_invocation(budget)?;
            let peer = graphs[0].owner.as_ref().expect("original source still owned")
                .reopen_peer_existing_with_parent_budget(config.clone(), budget)
                .map_err(|failure| Box::new(failure.close_remaining_with_budget(budget)) as Box<dyn Error>)?;
            graphs.push(open_node(peer, config, budget)?);
        }
        Ok(())
    })();
    if let Err(first) = acquired {
        let first_close = close_all(&mut graphs, budget);
        return Err(Box::new(Failure { first: Some(first), first_close, phase: "acquisition",
            graphs, facts, outcome: None, input_closed_descriptors: closes }));
    }
    let bounds = SnapshotPlacementBounds { budget, max_candidates: plan.max_candidates,
        max_unique_bytes: plan.max_unique_bytes,
        capacity_max_age: Duration::from_millis(plan.capacity_max_age_ms) };
    let operation: Result<SnapshotPlacementOutcome> = sync_extend_journal::JournalBackupImage::with_original_inspection_deadline(
        budget.deadline(), || -> Result<SnapshotPlacementOutcome> {
            let (source, targets) = graphs.split_at_mut(1);
            let source = source[0].node.as_ref().expect("same source node");
            let mut targets: Vec<_> = targets.iter_mut().zip(plan.targets.iter())
                .map(|(graph, target)|(graph.node.as_mut().expect("same acquired target"), target.local_binding.clone()))
                .collect();
            match source.place_retained_snapshot_local_once(&plan.storage_id, &plan.report_id,
                &mut targets, plan.not_before_ms, &bounds) {
                Ok(outcome) => Ok(outcome),
                Err(failure) => { facts = failure.facts.clone(); Err(Box::new(failure)) }
            }
        });
    let (outcome, first) = match operation {
        Ok(outcome) => { facts = outcome.facts.clone(); (Some(outcome), None) }
        Err(first) => (None, Some(first)),
    };
    let first_close = close_all(&mut graphs, budget);
    let mut terminal = Failure { first, first_close, phase: "placement_or_close", graphs,
        facts, outcome, input_closed_descriptors: closes };
    if terminal.first.is_some() || terminal.first_close.is_some() { return Err(Box::new(terminal)); }
    if terminal.graphs.iter().any(|graph|graph.closed.is_none()) {
        terminal.first = Some("actual original local graph terminal missing".into());
        return Err(Box::new(terminal));
    }
    let output = (|| -> Result<()> {
        use std::io::Write;
        super::check_owner_invocation(budget)?;
        let outcome = terminal.outcome.as_ref().expect("actual placement outcome");
        let value = serde_json::json!({"operation":"snapshot_place_local_once",
            "storage_id":plan.storage_id,"report_id":plan.report_id,
            "selected_target":outcome.facts.selected_target,
            "capacity_observations":outcome.facts.capacity_observations,
            "target_receive_attempted":outcome.facts.target_receive_attempted,
            "transferred_chunks":outcome.facts.transferred_chunks,
            "transferred_bytes":outcome.facts.transferred_bytes,
            "complete_signed_receipt_verified":outcome.facts.complete_signed_receipt_verified,
            "handoff_attempted":outcome.facts.handoff_attempted,
            "handed_off":outcome.facts.handed_off,
            "policy":outcome.policy,"evidence":outcome.evidence,
            "input_closed_descriptors":terminal.input_closed_descriptors,
            "original_graphs":terminal.graphs.iter().enumerate().map(|(i,g)|g.report(i)).collect::<Vec<_>>(),
            "physical_deletion_executed":false,"remote_capacity_certified":false,
            "automatic_balancing_started":false,"D6_default_selected":false});
        let mut bytes = serde_json::to_vec_pretty(&value)?;
        bytes.push(b'\n');
        if bytes.len() > plan.max_output_bytes { return Err("explicit local placement output limit exceeded after committed effects".into()); }
        let stdout = std::io::stdout();
        let mut output = stdout.lock();
        output.write_all(&bytes)?;
        output.flush()?;
        super::check_owner_invocation(budget)
    })();
    if let Err(first) = output {
        terminal.first = Some(first); terminal.phase = "output_or_tail";
        return Err(Box::new(terminal));
    }
    Ok(())
}

// Additive successor: the old single-once body above is unchanged. Its failed
// terminal must survive main's print-and-drop, including closed witnesses and
// signed evidence, rather than relying only on Graph's live-resource Drop.
impl Drop for Failure {
    fn drop(&mut self) {
        if self.first.is_some() || self.first_close.is_some() {
            let retained = (self.first.take(), self.first_close, self.phase,
                std::mem::take(&mut self.graphs), std::mem::take(&mut self.facts),
                self.outcome.take(), self.input_closed_descriptors);
            let _ = Box::leak(Box::new(retained));
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanJob {
    storage_id: ContentId,
    report_id: ContentId,
    max_unique_bytes: u64,
    not_before_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinitePlan {
    format_version: u32,
    targets: Vec<Target>,
    jobs: Vec<PlanJob>,
    max_jobs: usize,
    max_candidates: usize,
    max_total_work_bytes: u64,
    capacity_max_age_ms: u64,
    max_total_image_bytes: u64,
    max_total_metadata_bytes: u64,
    max_output_bytes: usize,
}
impl FinitePlan {
    fn validate(&self, now_ms: u64, remaining: Duration) -> Result<()> {
        if self.format_version != 1 || !(1..=8).contains(&self.max_jobs)
            || self.jobs.is_empty() || self.jobs.len() > self.max_jobs
            || !(1..=8).contains(&self.max_candidates) || self.targets.is_empty()
            || self.targets.len() > self.max_candidates
            || self.max_total_work_bytes == 0 || self.max_total_work_bytes > i64::MAX as u64
            || self.capacity_max_age_ms == 0
            || Duration::from_millis(self.capacity_max_age_ms) > remaining
            || self.max_total_image_bytes == 0 || self.max_total_metadata_bytes == 0
            || self.max_output_bytes == 0 || self.max_output_bytes > 16 * 1024 * 1024 {
            return Err("explicit finite placement plan bounds required".into());
        }
        let mut storages = BTreeSet::new();
        let mut pairs = BTreeSet::new();
        let mut work = 0u64;
        for job in &self.jobs {
            if job.max_unique_bytes == 0 || job.max_unique_bytes > i64::MAX as u64
                || job.not_before_ms == 0 || job.not_before_ms > i64::MAX as u64
                || job.not_before_ms > now_ms
                || !storages.insert(job.storage_id.clone())
                || !pairs.insert((job.storage_id.clone(), job.report_id.clone())) {
                return Err("distinct exact snapshot owners and satisfied explicit job bounds required".into());
            }
            work = work.checked_add(job.max_unique_bytes).ok_or("placement work ceiling sum overflow")?;
            if work > self.max_total_work_bytes {
                return Err("placement aggregate work ceiling exceeded before acquisition".into());
            }
        }
        Ok(())
    }
    fn preflight_bridge(&self) -> Plan {
        let first = &self.jobs[0];
        Plan { format_version: 1, storage_id: first.storage_id.clone(),
            report_id: first.report_id.clone(), targets: Vec::new(),
            max_candidates: self.max_candidates, max_unique_bytes: first.max_unique_bytes,
            capacity_max_age_ms: self.capacity_max_age_ms, not_before_ms: first.not_before_ms,
            max_total_image_bytes: self.max_total_image_bytes,
            max_total_metadata_bytes: self.max_total_metadata_bytes,
            max_output_bytes: self.max_output_bytes }
    }
}

enum JobSlot<T, E> {
    Unattempted,
    // Unwind between entry and result capture remains UNKNOWN, never absent.
    Attempted,
    Finished(std::result::Result<T, E>),
}

/// Production loop, also exercised directly by tests. Store the complete owned
/// callback result before any later clock check, output or next invocation.
fn plan_job_loop<T, E>(slots: &mut [JobSlot<T, E>],
    mut before: impl FnMut(usize) -> Result<()>,
    mut call: impl FnMut(usize) -> std::result::Result<T, E>) -> Result<Option<usize>> {
    for (index, slot) in slots.iter_mut().enumerate() {
        before(index)?;
        *slot = JobSlot::Attempted;
        let result = call(index);
        let failed = result.is_err();
        *slot = JobSlot::Finished(result);
        if failed { return Ok(Some(index)); }
    }
    Ok(None)
}

struct PlanCustody {
    plan: Option<FinitePlan>,
    graphs: Vec<Graph>,
    jobs: Vec<JobSlot<SnapshotPlacementOutcome, Box<dyn Error>>>,
    input_witnesses: Vec<sync_extend_platform_fs::ClosedUnixOriginalResources>,
    input_closed_descriptors: usize,
    first: Option<Box<dyn Error>>,
    first_job: Option<usize>,
    first_close: Option<usize>,
    phase: &'static str,
    output_attempted: bool,
    output_completed: bool,
}

/// ManuallyDrop is deliberately established BEFORE the first input open. Every
/// return and unwind keeps the ENTIRE original custody at process exit, without
/// allocation in Drop, implicit close, another output, or an invented terminal.
/// main only receives an Error view; dropping that view cannot drop the ledger.
struct PlanTerminal(std::mem::ManuallyDrop<Box<PlanCustody>>);
impl PlanTerminal {
    fn new() -> Self {
        Self(std::mem::ManuallyDrop::new(Box::new(PlanCustody { plan: None, graphs: Vec::new(),
            jobs: Vec::new(), input_witnesses: Vec::new(), input_closed_descriptors: 0,
            first: None, first_job: None, first_close: None, phase: "input_preflight",
            output_attempted: false, output_completed: false })))
    }
    fn cause(&self) -> &(dyn Error + 'static) {
        if let Some(first) = &self.0.first { return first.as_ref(); }
        if let Some(index) = self.0.first_job {
            if let JobSlot::Finished(Err(first)) = &self.0.jobs[index] { return first.as_ref(); }
        }
        self.0.graphs[self.0.first_close.expect("actual first close failure")]
            .failure.as_ref().expect("retained original close error")
    }
}
impl fmt::Display for PlanTerminal {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "finite local placement failed in {}; first {}; original per-job results and graphs retained until process exit; output_attempted {}; output_completed {}; no retry",
            self.0.phase, self.cause(), self.0.output_attempted, self.0.output_completed)
    }
}
impl fmt::Debug for PlanTerminal {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, out) }
}
impl Error for PlanTerminal {
    fn source(&self) -> Option<&(dyn Error + 'static)> { Some(self.cause()) }
}

fn plan_read_config(path: &Path, budget: LinuxStorageCloseBudget,
    custody: &mut PlanCustody) -> Result<LinuxStorageOwnerConfig> {
    if !path_is_normal(path) { return Err("explicit normalized absolute local config required".into()); }
    let (bytes, closed) = crate::storage_migration_cli::read_input_closed(path, 65_536, budget)?;
    let count = closed.actual_closed_descriptors();
    custody.input_witnesses.push(closed);
    custody.input_closed_descriptors = custody.input_closed_descriptors.checked_add(count)
        .ok_or("placement input close count overflow")?;
    let config: LinuxStorageOwnerConfig = serde_json::from_slice(&bytes)?;
    config.validate(false)?;
    if config.format_version != 2 || config.expected_device.is_none() {
        return Err("finite placement requires explicit v2 inside-CAS owner identities".into());
    }
    super::check_owner_invocation(budget)?;
    Ok(config)
}

struct PlanCapWriter { bytes: Vec<u8>, maximum: usize }
impl std::io::Write for PlanCapWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let end = self.bytes.len().checked_add(bytes.len())
            .filter(|end| *end <= self.maximum)
            .ok_or_else(|| std::io::Error::other("whole placement output cap exceeded"))?;
        self.bytes.try_reserve_exact(end - self.bytes.len())
            .map_err(std::io::Error::other)?;
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

struct JobView<'a> { index: usize, job: &'a PlanJob,
    slot: &'a JobSlot<SnapshotPlacementOutcome, Box<dyn Error>> }
impl serde::Serialize for JobView<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("index", &self.index)?;
        map.serialize_entry("storage_id", &self.job.storage_id)?;
        map.serialize_entry("report_id", &self.job.report_id)?;
        match self.slot {
            JobSlot::Unattempted => map.serialize_entry("state", "UNATTEMPTED")?,
            JobSlot::Attempted => map.serialize_entry("state", "ATTEMPTED_TERMINAL_UNKNOWN")?,
            JobSlot::Finished(Err(error)) => {
                map.serialize_entry("state", "FAILED_OR_PARTIAL")?;
                if let Some(failure) = error.downcast_ref::<sync_extend_reconcile::SnapshotPlacementFailure>() {
                    serialize_plan_facts(&mut map, &failure.facts)?;
                }
            }
            JobSlot::Finished(Ok(outcome)) => {
                map.serialize_entry("state", "COMPLETED")?;
                serialize_plan_facts(&mut map, &outcome.facts)?;
                map.serialize_entry("policy", &outcome.policy)?;
                map.serialize_entry("evidence", &outcome.evidence)?;
            }
        }
        map.end()
    }
}
fn serialize_plan_facts<M: serde::ser::SerializeMap>(map: &mut M, facts: &SnapshotPlacementFacts)
    -> std::result::Result<(), M::Error> {
    map.serialize_entry("selected_target", &facts.selected_target)?;
    map.serialize_entry("capacity_observations", &facts.capacity_observations)?;
    map.serialize_entry("target_receive_attempted", &facts.target_receive_attempted)?;
    map.serialize_entry("transferred_chunks", &facts.transferred_chunks)?;
    map.serialize_entry("transferred_bytes", &facts.transferred_bytes)?;
    map.serialize_entry("complete_signed_receipt_verified", &facts.complete_signed_receipt_verified)?;
    map.serialize_entry("handoff_attempted", &facts.handoff_attempted)?;
    map.serialize_entry("handed_off", &facts.handed_off)
}
struct JobsView<'a>(&'a PlanCustody);
impl serde::Serialize for JobsView<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let plan = self.0.plan.as_ref().expect("validated finite plan");
        let mut seq = serializer.serialize_seq(Some(plan.jobs.len()))?;
        for (index, (job, slot)) in plan.jobs.iter().zip(&self.0.jobs).enumerate() {
            seq.serialize_element(&JobView { index, job, slot })?;
        }
        seq.end()
    }
}
struct GraphsView<'a>(&'a [Graph]);
struct ClosedGraphView<'a> { index: usize, graph: &'a Graph }
impl serde::Serialize for ClosedGraphView<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let (_, owner) = self.graph.closed.as_ref()
            .ok_or_else(|| <S::Error as serde::ser::Error>::custom("actual closed graph required"))?;
        let mut map = serializer.serialize_map(Some(5))?;
        map.serialize_entry("index", &self.index)?;
        map.serialize_entry("actual_closed_originals", &owner.observation())?;
        map.serialize_entry("actual_close_failure", &Option::<()>::None)?;
        map.serialize_entry("live_node_retained", &self.graph.node.is_some())?;
        map.serialize_entry("live_owner_retained", &self.graph.owner.is_some())?;
        map.end()
    }
}
impl serde::Serialize for GraphsView<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for (index, graph) in self.0.iter().enumerate() {
            seq.serialize_element(&ClosedGraphView { index, graph })?;
        }
        seq.end()
    }
}
#[derive(serde::Serialize)]
struct PlanOutput<'a> {
    operation: &'static str,
    batch_all_jobs_completed: bool,
    jobs: JobsView<'a>,
    original_graphs: GraphsView<'a>,
    input_closed_descriptors: usize,
    physical_deletion_executed: bool,
    remote_capacity_certified: bool,
    automatic_balancing_started: bool,
    #[serde(rename = "D6_default_selected")]
    d6_default_selected: bool,
}

fn serialize_plan_output(value: &impl serde::Serialize, maximum: usize) -> Result<Vec<u8>> {
    use std::io::Write;
    let mut output = PlanCapWriter { bytes: Vec::new(), maximum };
    // Serializes borrowed evidence directly; no json! or intermediate full Value.
    serde_json::to_writer(&mut output, value)?;
    output.write_all(b"\n")?;
    Ok(output.bytes)
}

pub(super) fn run_plan(source_config: &Path, plan_path: &Path, entered: Instant,
    owner_timeout_ms: u64) -> Result<()> {
    let mut terminal = PlanTerminal::new();
    let budget = LinuxStorageCloseBudget::from_deadline(
        entered + Duration::from_millis(owner_timeout_ms), Duration::from_millis(40));
    let work = (|| -> Result<()> {
        super::check_owner_invocation(budget)?;
        if !(1..=60_000).contains(&owner_timeout_ms) || !path_is_normal(plan_path) {
            return Err("explicit original owner budget and absolute finite plan required".into());
        }
        // Every allocation that could grow a terminal slot precedes acquisition.
        terminal.0.input_witnesses.try_reserve_exact(10)?;
        let (bytes, closed) = crate::storage_migration_cli::read_input_closed(plan_path, 65_536, budget)?;
        terminal.0.input_closed_descriptors = closed.actual_closed_descriptors();
        terminal.0.input_witnesses.push(closed);
        terminal.0.plan = Some(serde_json::from_slice(&bytes)?);
        let now_ms = u64::try_from(std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?.as_millis())?;
        let custody: &mut PlanCustody = &mut terminal.0;
        let plan = custody.plan.as_ref().expect("parsed finite plan");
        plan.validate(now_ms, budget.remaining())?;
        custody.graphs.try_reserve_exact(plan.targets.len() + 1)?;
        custody.jobs.try_reserve_exact(plan.jobs.len())?;
        for _ in &plan.jobs { custody.jobs.push(JobSlot::Unattempted); }
        let mut configs = Vec::new();
        configs.try_reserve_exact(plan.targets.len() + 1)?;
        let mut borrowed = Vec::new();
        borrowed.try_reserve_exact(plan.targets.len())?;
        configs.push(plan_read_config(source_config, budget, custody)?);
        let plan = custody.plan.as_ref().expect("parsed finite plan");
        let mut paths = BTreeSet::from([source_config.to_path_buf()]);
        let mut bindings = BTreeSet::new();
        // Borrow only target identity here; read function also owns input close
        // witnesses. No target graph or job has started during this preflight.
        for index in 0..plan.targets.len() {
            let target = &custody.plan.as_ref().expect("finite plan").targets[index];
            let path = target.config.clone();
            if !paths.insert(path.clone()) || !bindings.insert(target.local_binding.clone()) {
                return Err("distinct explicit target paths and local bindings required".into());
            }
            configs.push(plan_read_config(&path, budget, custody)?);
        }
        let bridge = custody.plan.as_ref().expect("finite plan").preflight_bridge();
        preflight(&configs, &bridge, budget)?;
        custody.phase = "acquisition";
        super::check_owner_invocation(budget)?;
        let source = LinuxStorageOwner::reopen_existing_retaining(configs[0].clone(), budget)
            .map_err(|failure| Box::new(failure.close_remaining_with_budget(budget)) as Box<dyn Error>)?;
        custody.graphs.push(open_node(source, &configs[0], budget)?);
        for config in &configs[1..] {
            super::check_owner_invocation(budget)?;
            let peer = custody.graphs[0].owner.as_ref().expect("same live source")
                .reopen_peer_existing_with_parent_budget(config.clone(), budget)
                .map_err(|failure| Box::new(failure.close_remaining_with_budget(budget)) as Box<dyn Error>)?;
            custody.graphs.push(open_node(peer, config, budget)?);
        }
        custody.phase = "jobs";
        let plan = custody.plan.as_ref().expect("finite plan");
        let (source, targets) = custody.graphs.split_at_mut(1);
        for (graph, target) in targets.iter_mut().zip(&plan.targets) {
            borrowed.push((graph.node.as_mut().expect("same live target"),
                target.local_binding.clone()));
        }
        let source = source[0].node.as_ref().expect("same live source");
        custody.first_job = plan_job_loop(&mut custody.jobs,
            |_| {
                super::check_owner_invocation(budget)?;
                if Duration::from_millis(plan.capacity_max_age_ms) > budget.remaining() {
                    return Err("finite placement current capacity age exceeds remaining original budget".into());
                }
                Ok(())
            },
            |index| -> Result<SnapshotPlacementOutcome> {
                let job = &plan.jobs[index];
                let bounds = SnapshotPlacementBounds { budget, max_candidates: plan.max_candidates,
                    max_unique_bytes: job.max_unique_bytes,
                    capacity_max_age: Duration::from_millis(plan.capacity_max_age_ms) };
                sync_extend_journal::JournalBackupImage::with_original_inspection_deadline(
                    budget.deadline(), || -> Result<SnapshotPlacementOutcome> {
                        source.place_retained_snapshot_local_once(&job.storage_id, &job.report_id,
                                &mut borrowed, job.not_before_ms, &bounds)
                            .map_err(|failure| Box::new(failure) as Box<dyn Error>)
                    })
            })?;
        Ok(())
    })();
    if let Err(first) = work { terminal.0.first = Some(first); }
    terminal.0.first_close = close_all(&mut terminal.0.graphs, budget);
    if terminal.0.first.is_some() || terminal.0.first_job.is_some() || terminal.0.first_close.is_some() {
        return Err(Box::new(terminal));
    }
    let all_jobs = terminal.0.jobs.iter().all(|slot| matches!(slot, JobSlot::Finished(Ok(_))));
    if !all_jobs || terminal.0.graphs.is_empty()
        || terminal.0.graphs.iter().any(|graph| graph.closed.is_none()) {
        terminal.0.first = Some("actual expected placement jobs or closed original graphs missing".into());
        return Err(Box::new(terminal));
    }
    terminal.0.phase = "output_or_tail";
    let output = (|| -> Result<()> {
        use std::io::Write;
        super::check_owner_invocation(budget)?;
        let custody: &PlanCustody = &terminal.0;
        let bytes = serialize_plan_output(&PlanOutput {
            operation: "snapshot_place_local_plan", batch_all_jobs_completed: true,
            jobs: JobsView(custody), original_graphs: GraphsView(&custody.graphs),
            input_closed_descriptors: custody.input_closed_descriptors,
            physical_deletion_executed: false, remote_capacity_certified: false,
            automatic_balancing_started: false, d6_default_selected: false,
        }, custody.plan.as_ref().expect("finite plan").max_output_bytes)?;
        super::check_owner_invocation(budget)?;
        terminal.0.output_attempted = true;
        let stdout = std::io::stdout();
        let mut output = stdout.lock();
        output.write_all(&bytes)?;
        super::check_owner_invocation(budget)?;
        output.flush()?;
        terminal.0.output_completed = true;
        super::check_owner_invocation(budget)
    })();
    if let Err(first) = output { terminal.0.first = Some(first); return Err(Box::new(terminal)); }
    Ok(())
}

// A distinct explicit-all action. Entire original placement05 text above is
// retained, including its failed-terminal Drop and original two plan schemas.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplicaPlan {
    format_version: u32,
    storage_id: ContentId,
    report_id: ContentId,
    targets: Vec<Target>,
    max_targets: usize,
    max_unique_bytes: u64,
    max_total_transfer_bytes: u64,
    capacity_max_age_ms: u64,
    not_before_ms: u64,
    max_evidence_bytes: usize,
    max_total_image_bytes: u64,
    max_total_metadata_bytes: u64,
    max_output_bytes: usize,
}
impl ReplicaPlan {
    fn validate(&self, now: u64, remaining: Duration) -> Result<()> {
        if self.format_version != 1 || !(2..=8).contains(&self.max_targets)
            || !(2..=self.max_targets).contains(&self.targets.len())
            || self.max_unique_bytes == 0 || self.max_unique_bytes > i64::MAX as u64
            || self.max_total_transfer_bytes == 0 || self.max_total_transfer_bytes > i64::MAX as u64
            || self.max_unique_bytes.checked_mul(self.targets.len() as u64)
                .is_none_or(|n| n > self.max_total_transfer_bytes)
            || self.capacity_max_age_ms == 0 || Duration::from_millis(self.capacity_max_age_ms) > remaining
            || self.not_before_ms == 0 || self.not_before_ms > i64::MAX as u64 || self.not_before_ms > now
            || self.max_evidence_bytes == 0 || self.max_evidence_bytes > 16 * 1024 * 1024
            || self.max_total_image_bytes == 0 || self.max_total_metadata_bytes == 0
            || self.max_output_bytes == 0 || self.max_output_bytes > 16 * 1024 * 1024 {
            return Err("explicit all-target replica plan bounds and total responsibility required".into());
        }
        let mut paths = BTreeSet::new(); let mut bindings = BTreeSet::new();
        for target in &self.targets {
            if !path_is_normal(&target.config) || !paths.insert(target.config.clone())
                || !bindings.insert(target.local_binding.clone()) {
                return Err("all-target paths and local bindings must be distinct and normalized".into());
            }
        }
        Ok(())
    }
    fn preflight_bridge(&self) -> Plan {
        Plan { format_version: 1, storage_id: self.storage_id.clone(), report_id: self.report_id.clone(),
            targets: Vec::new(), max_candidates: self.max_targets, max_unique_bytes: self.max_unique_bytes,
            capacity_max_age_ms: self.capacity_max_age_ms, not_before_ms: self.not_before_ms,
            max_total_image_bytes: self.max_total_image_bytes, max_total_metadata_bytes: self.max_total_metadata_bytes,
            max_output_bytes: self.max_output_bytes }
    }
}
struct ReplicaCliCustody {
    plan: Option<ReplicaPlan>,
    graphs: Vec<Graph>,
    input_witnesses: Vec<sync_extend_platform_fs::ClosedUnixOriginalResources>,
    input_closed_descriptors: usize,
    replication: Option<std::result::Result<sync_extend_reconcile::SnapshotReplicaOutcome,
        sync_extend_reconcile::SnapshotReplicaFailure>>,
    first: Option<Box<dyn Error>>,
    later: Vec<Box<dyn Error>>,
    first_close: Option<usize>,
    phase: &'static str,
    output_attempted: bool,
    output_completed: bool,
}
struct ReplicaCliTerminal(std::mem::ManuallyDrop<Box<ReplicaCliCustody>>);
impl ReplicaCliTerminal {
    fn new() -> Self {
        Self(std::mem::ManuallyDrop::new(Box::new(ReplicaCliCustody {
            plan: None, graphs: Vec::new(), input_witnesses: Vec::new(), input_closed_descriptors: 0,
            replication: None, first: None, later: Vec::new(), first_close: None,
            phase: "input_preflight", output_attempted: false, output_completed: false,
        })))
    }
    fn cause(&self) -> &(dyn Error + 'static) {
        if let Some(first) = &self.0.first { return first.as_ref(); }
        if let Some(Err(first)) = &self.0.replication { return first; }
        self.0.graphs[self.0.first_close.expect("actual original first close failure")]
            .failure.as_ref().expect("owned original failed close")
    }
}
impl fmt::Display for ReplicaCliTerminal {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "all-target replication failed in {}: {}; complete lower receipts/errors/input and graph terminals retained; output_attempted {}; output_completed {}; no retry",
            self.0.phase, self.cause(), self.0.output_attempted, self.0.output_completed)
    }
}
impl fmt::Debug for ReplicaCliTerminal {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, out) }
}
impl Error for ReplicaCliTerminal {
    fn source(&self) -> Option<&(dyn Error + 'static)> { Some(self.cause()) }
}
fn replica_decode_retained<T: serde::de::DeserializeOwned, C>(bytes: &[u8], closed: C,
    witnesses: &mut Vec<C>, total: &mut usize, count: usize) -> Result<T> {
    witnesses.push(closed);
    *total = total.checked_add(count).ok_or("replica input close count overflow")?;
    Ok(serde_json::from_slice(bytes)?)
}
fn replica_read_config(path: &Path, budget: LinuxStorageCloseBudget, custody: &mut ReplicaCliCustody)
    -> Result<LinuxStorageOwnerConfig> {
    if !path_is_normal(path) { return Err("replica normalized absolute config required".into()); }
    let (bytes, closed) = crate::storage_migration_cli::read_input_closed(path, 65_536, budget)?;
    let count = closed.actual_closed_descriptors();
    // Store the ACTUAL closed object before count arithmetic, parse, validation
    // or another input. The old count-only read_config is intentionally unused.
    let config: LinuxStorageOwnerConfig = replica_decode_retained(&bytes, closed,
        &mut custody.input_witnesses, &mut custody.input_closed_descriptors, count)?;
    config.validate(false)?;
    if config.format_version != 2 || config.expected_device.is_none() {
        return Err("replica explicit v2 original owner identities required".into());
    }
    super::check_owner_invocation(budget)?;
    Ok(config)
}
#[derive(serde::Serialize)]
struct ReplicaOutput<'a> {
    operation: &'static str,
    storage_id: &'a ContentId,
    report_id: &'a ContentId,
    replicas_completed: bool,
    progress: &'a sync_extend_reconcile::SnapshotReplicaProgress,
    policy: &'a sync_extend_transport::SnapshotStorageHandoffPolicy,
    evidence: &'a [sync_extend_transport::SnapshotStorageHandoffEvidence],
    original_graphs: GraphsView<'a>,
    input_closed_descriptors: usize,
    physical_deletion_executed: bool,
    remote_capacity_certified: bool,
    automatic_balancing_started: bool,
    #[serde(rename = "D6_default_selected")]
    d6_default_selected: bool,
}

pub(super) fn run_replicas(source_config: &Path, plan_path: &Path, entered: Instant,
    owner_timeout_ms: u64) -> Result<()> {
    // Own EVERYTHING before the first original input open. Drop is retention,
    // never a second close or a success witness, including after outer Err drop.
    let mut terminal = ReplicaCliTerminal::new();
    let budget = LinuxStorageCloseBudget::from_deadline(
        entered + Duration::from_millis(owner_timeout_ms), Duration::from_millis(40));
    let work = (|| -> Result<()> {
        super::check_owner_invocation(budget)?;
        if !(1..=60_000).contains(&owner_timeout_ms) || !path_is_normal(plan_path) {
            return Err("replica original bounded deadline and absolute plan required".into());
        }
        terminal.0.input_witnesses.try_reserve_exact(10)?;
        terminal.0.graphs.try_reserve_exact(9)?;
        terminal.0.later.try_reserve_exact(4)?;
        let (bytes, closed) = crate::storage_migration_cli::read_input_closed(plan_path, 65_536, budget)?;
        let count = closed.actual_closed_descriptors();
        let c: &mut ReplicaCliCustody = &mut terminal.0;
        c.plan = Some(replica_decode_retained(&bytes, closed, &mut c.input_witnesses,
            &mut c.input_closed_descriptors, count)?);
        let custody: &mut ReplicaCliCustody = &mut terminal.0;
        let plan = custody.plan.as_ref().expect("original parsed replica plan");
        let now = u64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_millis())?;
        plan.validate(now, budget.remaining())?;
        let target_count = plan.targets.len();
        let mut configs = Vec::new(); configs.try_reserve_exact(target_count + 1)?;
        let mut borrowed = Vec::new(); borrowed.try_reserve_exact(target_count)?;
        configs.push(replica_read_config(source_config, budget, custody)?);
        for index in 0..target_count {
            let path = custody.plan.as_ref().expect("finite replica plan").targets[index].config.clone();
            if path == source_config { return Err("replica target config equals source".into()); }
            configs.push(replica_read_config(&path, budget, custody)?);
        }
        preflight(&configs, &custody.plan.as_ref().expect("original plan").preflight_bridge(), budget)?;
        custody.phase = "acquisition";
        super::check_owner_invocation(budget)?;
        let source = LinuxStorageOwner::reopen_existing_retaining(configs[0].clone(), budget)
            .map_err(|failure| Box::new(failure.close_remaining_with_budget(budget)) as Box<dyn Error>)?;
        custody.graphs.push(open_node(source, &configs[0], budget)?);
        for config in &configs[1..] {
            super::check_owner_invocation(budget)?;
            let peer = custody.graphs[0].owner.as_ref().expect("original live source")
                .reopen_peer_existing_with_parent_budget(config.clone(), budget)
                .map_err(|failure| Box::new(failure.close_remaining_with_budget(budget)) as Box<dyn Error>)?;
            custody.graphs.push(open_node(peer, config, budget)?);
        }
        custody.phase = "all_target_replication";
        let plan = custody.plan.as_ref().expect("actual replica plan");
        let captured = &mut custody.replication;
        let (source, targets) = custody.graphs.split_at_mut(1);
        for (graph, target) in targets.iter_mut().zip(&plan.targets) {
            borrowed.push((graph.node.as_mut().expect("same original target"), target.local_binding.clone()));
        }
        let source = source[0].node.as_ref().expect("same original source");
        let bounds = sync_extend_reconcile::SnapshotReplicaBounds { budget, max_targets: plan.max_targets,
            max_unique_bytes: plan.max_unique_bytes, max_total_transfer_bytes: plan.max_total_transfer_bytes,
            capacity_max_age: Duration::from_millis(plan.capacity_max_age_ms), max_evidence_bytes: plan.max_evidence_bytes };
        sync_extend_journal::JournalBackupImage::with_original_inspection_deadline(
            budget.deadline(), || -> Result<()> {
                // Capture actual complete lower Result BEFORE returning through
                // any enclosing deadline/TLS tail, error view or close operation.
                *captured = Some(source.replicate_retained_snapshot_local_all(
                    &plan.storage_id, &plan.report_id, &mut borrowed, plan.not_before_ms, &bounds));
                Ok(())
            })?;
        Ok(())
    })();
    if let Err(first) = work {
        if matches!(&terminal.0.replication, Some(Err(_))) {
            terminal.0.later.push(first);
        } else { terminal.0.first = Some(first); }
    }
    terminal.0.first_close = close_all(&mut terminal.0.graphs, budget);
    if terminal.0.first.is_some() || matches!(&terminal.0.replication, Some(Err(_)))
        || terminal.0.first_close.is_some() { return Err(Box::new(terminal)); }
    if terminal.0.replication.is_none() || terminal.0.graphs.is_empty()
        || terminal.0.graphs.iter().any(|g| g.closed.is_none()) {
        terminal.0.first = Some("replica original result or closed graph missing".into());
        return Err(Box::new(terminal));
    }
    terminal.0.phase = "output_or_tail";
    let output = (|| -> Result<()> {
        use std::io::Write;
        super::check_owner_invocation(budget)?;
        let c: &ReplicaCliCustody = &terminal.0;
        let outcome = c.replication.as_ref().and_then(|r| r.as_ref().ok()).expect("actual lower outcome");
        let plan = c.plan.as_ref().expect("actual plan");
        if !outcome.progress().post_handoff_verified || outcome.progress().handed_off.is_none()
            || outcome.progress().targets.len() != plan.targets.len()
            || outcome.evidence().len() != plan.targets.len()
            || outcome.progress().targets.iter().any(|p| !p.post_receipt_verified) {
            return Err("replica all exact targets and original handoff return required".into());
        }
        let bytes = serialize_plan_output(&ReplicaOutput { operation: "snapshot_replicate_local_all",
            storage_id: &plan.storage_id, report_id: &plan.report_id, replicas_completed: true,
            progress: outcome.progress(), policy: outcome.policy().ok_or("replica exact policy missing")?,
            evidence: outcome.evidence(), original_graphs: GraphsView(&c.graphs), input_closed_descriptors: c.input_closed_descriptors,
            physical_deletion_executed: false, remote_capacity_certified: false, automatic_balancing_started: false,
            d6_default_selected: false }, plan.max_output_bytes)?;
        super::check_owner_invocation(budget)?;
        terminal.0.output_attempted = true;
        let stdout = std::io::stdout(); let mut output = stdout.lock();
        output.write_all(&bytes)?;
        super::check_owner_invocation(budget)?;
        output.flush()?;
        terminal.0.output_completed = true;
        super::check_owner_invocation(budget)
    })();
    if let Err(first) = output { terminal.0.first = Some(first); return Err(Box::new(terminal)); }
    Ok(())
}

// Persistent explicit rounds. Plan bytes and each actual SQL capture precede
// every tail; this root holds full original graphs/results through output.
/// These estimates are invocation input, never part of the durable v1 plan.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleTimingInput {
    format_version:u32,begin_round_estimate_ms:u64,target_unit_estimate_ms:u64,
    finish_estimate_ms:u64,yield_commit_and_tail_reserve_ms:u64,
}
impl ScheduleTimingInput {
    fn validate(&self)->Result<()> {
        let reserve=self.yield_commit_and_tail_reserve_ms;
        if self.format_version!=1 || !(1..=60000).contains(&reserve)
            || [self.begin_round_estimate_ms,self.target_unit_estimate_ms,self.finish_estimate_ms].iter()
                .any(|n|!(1..=60000).contains(n)||n.checked_add(reserve).is_none_or(|sum|sum>60000)) {
            return Err("explicit per-invocation timing estimates and Yield reserve required".into());
        }Ok(())
    }
}
fn schedule_timing_mode(input:&ScheduleInput,is_round:bool)->Result<()> {
    if !is_round && input.round_timing.is_some() {
        return Err("round_timing is accepted only for an explicit round invocation".into());
    }Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleTargetInput {
    config:PathBuf,expected_device:sync_extend_core_model::DeviceId,image_key:[u64;2],config_fingerprint:ContentId,
    local_binding:ContentId,max_reserved_payload_bytes:u64,max_target_attempts:u32,
    max_peer_recheck_bytes:u64,max_peer_rechecks:u32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleInput {
    format_version:u32,schedule_id:sync_extend_core_model::EntryId,space_id:sync_extend_core_model::SpaceId,
    source_device:sync_extend_core_model::DeviceId,source_image_key:[u64;2],source_config_fingerprint:ContentId,
    storage_id:ContentId,report_id:ContentId,targets:Vec<ScheduleTargetInput>,
    max_unique_bytes:u64,max_total_reserved_payload_bytes:u64,period_start_ms:u64,period_end_ms:u64,
    not_before_ms:u64,max_rounds:u32,max_schedule_rows:usize,max_schedule_record_bytes:usize,
    max_schedule_family_bytes:u64,max_evidence_bytes:usize,capacity_max_age_ms:u64,
    max_total_image_bytes:u64,max_total_metadata_bytes:u64,max_output_bytes:usize,
    #[serde(default)]
    round_timing:Option<ScheduleTimingInput>,
}
struct ScheduleCliCustody {
    input:Option<ScheduleInput>,configs:Vec<LinuxStorageOwnerConfig>,descriptor:Option<sync_extend_reconcile::SnapshotReplicaSchedulePlan>,graphs:Vec<Graph>,witnesses:Vec<sync_extend_platform_fs::ClosedUnixOriginalResources>,
    input_closes:usize,result:Option<std::result::Result<sync_extend_reconcile::SnapshotReplicaScheduleOutcome,
        sync_extend_reconcile::SnapshotReplicaScheduleFailure>>,
    status:Option<sync_extend_reconcile::SnapshotReplicaScheduleStatus>,first:Option<Box<dyn Error>>,later:Vec<Box<dyn Error>>,
    first_close:Option<usize>,phase:&'static str,output_attempted:bool,output_completed:bool,
}
struct ScheduleCliRoot(std::mem::ManuallyDrop<Box<ScheduleCliCustody>>);
impl ScheduleCliRoot {
    fn new()->Self{Self(std::mem::ManuallyDrop::new(Box::new(ScheduleCliCustody{input:None,configs:Vec::new(),descriptor:None,graphs:Vec::new(),
        witnesses:Vec::new(),input_closes:0,result:None,status:None,first:None,later:Vec::new(),first_close:None,
        phase:"input",output_attempted:false,output_completed:false})))}
}

fn schedule_input_descriptor(p:&ScheduleInput)->Result<sync_extend_journal::ReplicaScheduleDescriptor> {
    use sync_extend_journal::ReplicaScheduleDescriptor;
    let targets=p.targets.iter().map(|t|sync_extend_journal::ReplicaScheduleTarget{device:t.expected_device.clone(),image_key:t.image_key,
        local_binding:t.local_binding.clone(),config_fingerprint:t.config_fingerprint.clone(),
        max_reserved_payload_bytes:t.max_reserved_payload_bytes,max_target_attempts:t.max_target_attempts,
        max_peer_recheck_bytes:t.max_peer_recheck_bytes,max_peer_rechecks:t.max_peer_rechecks}).collect();
    let descriptor=ReplicaScheduleDescriptor{format_version:1,schedule_id:p.schedule_id.clone(),space_id:p.space_id.clone(),
        source_device:p.source_device.clone(),source_config_fingerprint:p.source_config_fingerprint.clone(),source_image_key:p.source_image_key,
        storage_id:p.storage_id.clone(),report_id:p.report_id.clone(),targets,max_unique_bytes:p.max_unique_bytes,
        max_total_reserved_payload_bytes:p.max_total_reserved_payload_bytes,period_start_ms:p.period_start_ms,
        period_end_ms:p.period_end_ms,not_before_ms:p.not_before_ms,max_rounds:p.max_rounds,max_schedule_rows:p.max_schedule_rows,
        max_schedule_record_bytes:p.max_schedule_record_bytes,max_schedule_family_bytes:p.max_schedule_family_bytes,
        max_evidence_bytes:p.max_evidence_bytes,capacity_max_age_ms:p.capacity_max_age_ms,
        max_total_image_bytes:p.max_total_image_bytes,max_total_metadata_bytes:p.max_total_metadata_bytes,max_output_bytes:p.max_output_bytes};
    descriptor.validate()?;
    Ok(descriptor)
}
fn schedule_input_validate(p:&ScheduleInput,now:u64,remaining:Duration)->Result<()> {
    if let Some(t)=&p.round_timing {t.validate()?;}
    if p.format_version!=1||!(2..=8).contains(&p.targets.len())||p.max_total_image_bytes==0||p.max_total_metadata_bytes==0||
        Duration::from_millis(p.capacity_max_age_ms)>remaining||p.not_before_ms>now{return Err("explicit persistent schedule input bounds".into());}
    schedule_input_descriptor(p)?;
    let mut paths=BTreeSet::new();let mut bindings=BTreeSet::new();
    for target in &p.targets {if !path_is_normal(&target.config)||!paths.insert(target.config.clone())||!bindings.insert(target.local_binding.clone()){
        return Err("persistent schedule exact unique normalized target inputs".into());}}
    Ok(())
}
fn schedule_capture_input<T:serde::de::DeserializeOwned>(path:&Path,max:usize,budget:LinuxStorageCloseBudget,
    root:&mut ScheduleCliCustody)->Result<T>{
    if !path_is_normal(path){return Err("persistent schedule absolute plan path required".into());}
    let(bytes,closed)=crate::storage_migration_cli::read_input_closed(path,max,budget)?;
    let count=closed.actual_closed_descriptors();root.witnesses.push(closed);
    root.input_closes=root.input_closes.checked_add(count).ok_or("input close count overflow")?;
    Ok(serde_json::from_slice(&bytes)?)
}
fn schedule_plan_from_live(input:&ScheduleInput,graphs:&[Graph])->Result<sync_extend_reconcile::SnapshotReplicaSchedulePlan>{
    use sync_extend_journal::{ReplicaScheduleDescriptor,ReplicaScheduleTarget};
    if graphs.len()!=input.targets.len()+1{return Err("persistent schedule whole original graph set".into());}
    let source=graphs[0].owner.as_ref().ok_or("source original owner absent")?.observation()?;
    if source.backing_image.device!=input.source_image_key[0]||source.backing_image.inode!=input.source_image_key[1]||
        source.scope!="linux-storage-only-full-journal-fd-inside-cas-v2"||source.worktree.is_some()||source.policy_fingerprint!=input.source_config_fingerprint {
        return Err("persistent schedule exact current source device/image/policy".into());}
    let mut targets=Vec::new();
    for(i,t)in input.targets.iter().enumerate(){
        let o=graphs[i+1].owner.as_ref().ok_or("target original owner absent")?.observation()?;
        if o.backing_image.device!=t.image_key[0]||o.backing_image.inode!=t.image_key[1]||
            o.scope!="linux-storage-only-full-journal-fd-inside-cas-v2"||o.worktree.is_some()||o.policy_fingerprint!=t.config_fingerprint{return Err("persistent schedule exact current target device/image/policy".into());}
        targets.push(ReplicaScheduleTarget{device:t.expected_device.clone(),image_key:t.image_key,local_binding:t.local_binding.clone(),
            config_fingerprint:o.policy_fingerprint,max_reserved_payload_bytes:t.max_reserved_payload_bytes,
            max_target_attempts:t.max_target_attempts,max_peer_recheck_bytes:t.max_peer_recheck_bytes,max_peer_rechecks:t.max_peer_rechecks});
    }
    let descriptor=ReplicaScheduleDescriptor{format_version:input.format_version,schedule_id:input.schedule_id.clone(),space_id:input.space_id.clone(),
        source_device:input.source_device.clone(),source_config_fingerprint:source.policy_fingerprint,source_image_key:input.source_image_key,
        storage_id:input.storage_id.clone(),report_id:input.report_id.clone(),targets,max_unique_bytes:input.max_unique_bytes,
        max_total_reserved_payload_bytes:input.max_total_reserved_payload_bytes,period_start_ms:input.period_start_ms,period_end_ms:input.period_end_ms,
        not_before_ms:input.not_before_ms,max_rounds:input.max_rounds,max_schedule_rows:input.max_schedule_rows,
        max_schedule_record_bytes:input.max_schedule_record_bytes,max_schedule_family_bytes:input.max_schedule_family_bytes,
        max_evidence_bytes:input.max_evidence_bytes,capacity_max_age_ms:input.capacity_max_age_ms,
        max_total_image_bytes:input.max_total_image_bytes,max_total_metadata_bytes:input.max_total_metadata_bytes,max_output_bytes:input.max_output_bytes};
    descriptor.validate()?;Ok(descriptor)
}

impl fmt::Display for ScheduleCliRoot {
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{
        write!(f,"persistent replica invocation failed in {}; actual lower SQL/receipt/handoff results and whole original graph/close/output owners retained; no automatic retry",self.0.phase)
    }
}
impl fmt::Debug for ScheduleCliRoot {fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{fmt::Display::fmt(self,f)}}
impl Error for ScheduleCliRoot {
    fn source(&self)->Option<&(dyn Error+'static)>{
        if let Some(error)=self.0.first.as_ref(){return Some(error.as_ref());}
        if let Some(Err(error))=self.0.result.as_ref(){return Some(error);}
        self.0.first_close.and_then(|index|self.0.graphs[index].failure.as_ref().map(|failure|failure as &(dyn Error+'static)))
    }
}
fn schedule_cli_config(path:&Path,budget:LinuxStorageCloseBudget,c:&mut ScheduleCliCustody)->Result<LinuxStorageOwnerConfig>{
    let config:LinuxStorageOwnerConfig=schedule_capture_input(path,65536,budget,c)?;
    config.validate(false)?;
    if config.format_version!=2||config.expected_device.is_none(){return Err("persistent rounds require explicit existing v2 original owners".into());}
    super::check_owner_invocation(budget)?;Ok(config)
}
fn schedule_configs_match(c:&ScheduleCliCustody)->Result<()> {
    let p=c.input.as_ref().ok_or("actual schedule input absent")?;
    if c.configs.len()!=p.targets.len()+1{return Err("exact schedule configs absent".into());}
    for(index,config)in c.configs.iter().enumerate(){
        let(device,key,fp)=if index==0 {(&p.source_device,p.source_image_key,&p.source_config_fingerprint)}else{
            let target=&p.targets[index-1];(&target.expected_device,target.image_key,&target.config_fingerprint)};
        if config.expected_device.as_ref()!=Some(device)||config.storage.space_id!=p.space_id||config.owner_config_fingerprint()?!=*fp{
            return Err("schedule original config device/space/fingerprint differs".into());}
        use std::os::unix::fs::MetadataExt;
        let actual=std::fs::symlink_metadata(&config.backing_image)?;
        if actual.file_type().is_symlink()||[actual.dev(),actual.ino()]!=key{return Err("schedule original named image identity differs".into());}
    }Ok(())
}
fn schedule_cli_bridge(p:&ScheduleInput)->Plan {
    Plan{format_version:1,storage_id:p.storage_id.clone(),report_id:p.report_id.clone(),targets:Vec::new(),
        max_candidates:p.targets.len(),max_unique_bytes:p.max_unique_bytes,capacity_max_age_ms:p.capacity_max_age_ms,
        not_before_ms:p.not_before_ms,max_total_image_bytes:p.max_total_image_bytes,
        max_total_metadata_bytes:p.max_total_metadata_bytes,max_output_bytes:p.max_output_bytes}
}
#[derive(serde::Serialize)]
struct ScheduleCliSummary<'a> {
    operation:&'static str,status:&'a sync_extend_reconcile::SnapshotReplicaScheduleStatus,
    current_original_graphs_closed:bool,original_graph_count:usize,input_closed_descriptors:usize,
    original_handoff_return:Option<bool>,physical_deletion_executed:bool,remote_backup_complete:bool,
    automatic_next_round_allowed:bool,prior_original_close:&'static str,prior_output:&'static str,
}
/// Every returned lower owner and input-close witness is rooted before any
/// enclosing inspection deadline tail. Same original full clock closes once.
pub(super) fn run_schedule(source_config:&Path,plan_path:Option<&Path>,round:Option<(u64,usize)>,
    status_request:Option<(&str,usize)>,entered:Instant,owner_timeout_ms:u64)->Result<()> {
    let mut root=ScheduleCliRoot::new();
    let budget=LinuxStorageCloseBudget::from_deadline(entered+Duration::from_millis(owner_timeout_ms),Duration::from_millis(40));
    let mut output_cap=0usize;
    let work=(||->Result<()> {
        super::check_owner_invocation(budget)?;
        if !(1..=60000).contains(&owner_timeout_ms){return Err("persistent round original finite owner timeout".into());}
        root.0.later.try_reserve_exact(4)?;root.0.graphs.try_reserve_exact(9)?;root.0.witnesses.try_reserve_exact(10)?;root.0.configs.try_reserve_exact(9)?;
        if let Some((id,cap))=status_request {
            if plan_path.is_some()||round.is_some()||cap==0||cap>1048576{return Err("explicit status output bound required".into());}
            let id:sync_extend_core_model::EntryId=id.parse()?;output_cap=cap;
            let config=schedule_cli_config(source_config,budget,&mut root.0)?;root.0.configs.push(config);
            root.0.phase="status_acquisition";
            let owner=LinuxStorageOwner::reopen_existing_retaining(root.0.configs[0].clone(),budget)
                .map_err(|failure|Box::new(failure.close_remaining_with_budget(budget))as Box<dyn Error>)?;
            let graph=open_node(owner,&root.0.configs[0],budget)?;root.0.graphs.push(graph);
            let c:&mut ScheduleCliCustody=&mut root.0;
            sync_extend_journal::JournalBackupImage::with_original_inspection_deadline(budget.deadline(),||->Result<()> {
                c.status=Some(c.graphs[0].node.as_ref().unwrap().snapshot_replica_schedule_status(&id,budget)?);Ok(())
            })?;
            return Ok(());
        }
        let plan_path=plan_path.ok_or("exact schedule plan required")?;
        root.0.input=Some(schedule_capture_input(plan_path,65536,budget,&mut root.0)?);
        schedule_timing_mode(root.0.input.as_ref().unwrap(),round.is_some())?;
        let now=u64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_millis())?;
        schedule_input_validate(root.0.input.as_ref().unwrap(),now,budget.remaining())?;
        output_cap=root.0.input.as_ref().unwrap().max_output_bytes;
        let config=schedule_cli_config(source_config,budget,&mut root.0)?;root.0.configs.push(config);
        let count=root.0.input.as_ref().unwrap().targets.len();
        let mut names=BTreeSet::from([source_config.to_path_buf()]);
        for index in 0..count {
            let path=root.0.input.as_ref().unwrap().targets[index].config.clone();
            if !names.insert(path.clone()){return Err("schedule source/target config paths must be distinct".into());}
            let config=schedule_cli_config(&path,budget,&mut root.0)?;root.0.configs.push(config);
        }
        // Actual preacquire image lengths + aggregate declared metadata limits,
        // distinct nonsymlink objects/non-nested roots use the mature full gate.
        preflight(&root.0.configs,&schedule_cli_bridge(root.0.input.as_ref().unwrap()),budget)?;
        schedule_configs_match(&root.0)?;root.0.phase="original_acquisition";
        let owner=LinuxStorageOwner::reopen_existing_retaining(root.0.configs[0].clone(),budget)
            .map_err(|failure|Box::new(failure.close_remaining_with_budget(budget))as Box<dyn Error>)?;
        let graph = open_node(owner, &root.0.configs[0], budget)?;
        root.0.graphs.push(graph);
        for index in 1..root.0.configs.len(){
            super::check_owner_invocation(budget)?;
            let peer=root.0.graphs[0].owner.as_ref().unwrap().reopen_peer_existing_with_parent_budget(root.0.configs[index].clone(),budget)
                .map_err(|failure|Box::new(failure.close_remaining_with_budget(budget))as Box<dyn Error>)?;
            let graph = open_node(peer, &root.0.configs[index], budget)?;
            root.0.graphs.push(graph);
        }
        root.0.descriptor=Some(schedule_plan_from_live(root.0.input.as_ref().unwrap(),&root.0.graphs)?);
        // Re-run lengths/metadata budgets after actual acquisition, then verify
        // live same-FD owner image/policy expectations in the SDK as well.
        preflight(&root.0.configs,&schedule_cli_bridge(root.0.input.as_ref().unwrap()),budget)?;
        schedule_configs_match(&root.0)?;root.0.phase="persistent_business";
        let c:&mut ScheduleCliCustody=&mut root.0;let descriptor=c.descriptor.as_ref().unwrap();
        let(source,targets)=c.graphs.split_at_mut(1);let mut borrowed=Vec::new();borrowed.try_reserve_exact(count)?;
        for(graph,spec)in targets.iter_mut().zip(&descriptor.targets){borrowed.push((graph.node.as_mut().unwrap(),spec.local_binding.clone()));}
        let source=source[0].node.as_ref().unwrap();let captured=&mut c.result;
        let timing=c.input.as_ref().unwrap().round_timing.as_ref();
        sync_extend_journal::JournalBackupImage::with_original_inspection_deadline(budget.deadline(),||->Result<()> {
            *captured=Some(match round {
                Some((expected,max))=>{
                    let bounds=sync_extend_reconcile::SnapshotReplicaRoundBounds{budget,max_targets_this_round:max};
                    match timing {
                        Some(t)=>source.run_snapshot_replica_schedule_round_with_timing(descriptor,&mut borrowed,expected,&bounds,
                            Duration::from_millis(t.begin_round_estimate_ms),Duration::from_millis(t.target_unit_estimate_ms),
                            Duration::from_millis(t.finish_estimate_ms),Duration::from_millis(t.yield_commit_and_tail_reserve_ms)),
                        None=>source.run_snapshot_replica_schedule_round(descriptor,&mut borrowed,expected,&bounds),
                    }
                },
                None=>source.init_snapshot_replica_schedule(descriptor,&mut borrowed,budget),
            });Ok(())
        })?;
        if let Some(Ok(outcome))=&c.result {c.status=outcome.status().cloned();}
        Ok(())
    })();
    if let Err(error)=work{
        if matches!(&root.0.result,Some(Err(_))){root.0.later.push(error);}else{root.0.first=Some(error);}
    }
    root.0.phase="original_reverse_close";root.0.first_close=close_all(&mut root.0.graphs,budget);
    if root.0.first.is_some()||matches!(root.0.result,Some(Err(_)))||root.0.first_close.is_some(){return Err(Box::new(root));}
    if root.0.graphs.is_empty()||root.0.graphs.iter().any(|graph|graph.closed.is_none())||root.0.status.is_none(){
        root.0.first=Some("persistent round actual result or original close witness missing".into());return Err(Box::new(root));}
    root.0.phase="output";
    let output=(||->Result<()> {
        use std::io::Write;
        super::check_owner_invocation(budget)?;
        let c:&ScheduleCliCustody=&root.0;
        let status=c.status.as_ref().unwrap();
        if status_request.is_none()&&!status.round_business_complete{return Err("persistent round not at a confirmed business boundary".into());}
        let handoff=c.result.as_ref().and_then(|result|result.as_ref().ok()).and_then(|owner|owner.original_handoff_return());
        let bytes=serialize_plan_output(&ScheduleCliSummary{operation:if status_request.is_some(){"snapshot_replica_schedule_status"}
            else if round.is_some(){"snapshot_replica_schedule_round"}else{"snapshot_replica_schedule_init"},status,
            current_original_graphs_closed:true,original_graph_count:c.graphs.len(),input_closed_descriptors:c.input_closes,
            original_handoff_return:handoff,physical_deletion_executed:false,remote_backup_complete:false,
            automatic_next_round_allowed:false,prior_original_close:"UNKNOWN_NOT_PROVED_BY_THIS_INVOCATION",
            prior_output:"UNKNOWN_NOT_PROVED_BY_THIS_INVOCATION"},output_cap)?;
        super::check_owner_invocation(budget)?;root.0.output_attempted=true;
        let stdout=std::io::stdout();let mut writer=stdout.lock();writer.write_all(&bytes)?;
        super::check_owner_invocation(budget)?;writer.flush()?;super::check_owner_invocation(budget)?;
        root.0.output_completed=true;Ok(())
    })();
    if let Err(error)=output{root.0.first=Some(error);return Err(Box::new(root));}Ok(())
}
