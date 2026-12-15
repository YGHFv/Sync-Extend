//! A single empty directory on the authenticated caller's retained Android graph.
//! Descriptions never issue native capabilities; every terminal keeps its real owner.
use crate::{ReconcileError, Result, WebDavCommit};
use std::{io::{self, Write}, mem::ManuallyDrop, time::{Duration, Instant}};
use sync_extend_core_model::{Change, ContentId, DeviceId, Entry, EntryId, EntryKind,
    Manifest, Operation, OperationPayload, PortablePath, SnapshotId, SpaceId, FORMAT_VERSION,
    limits::LocalLimits, persisted_rename::RenameObservationMap};
use sync_extend_journal::{AndroidDirectoryJournal, AndroidDirectoryHistoryPlan,
    AndroidDirectoryClose, AndroidDirectorySqlOutcome};
use sync_extend_platform_fs::{AndroidNativeResourcePrefix, AndroidNativeResourceCloseFailure,
    AndroidJournalOriginals, AndroidJournalSqlite, AndroidDirectoryTerminal,
    AndroidRequestTree, ClosedUnixOriginalResources};

enum PrefixTerminal {
    Closed(ClosedUnixOriginalResources),
    Failed(AndroidNativeResourceCloseFailure),
}
/// Installed before acquisition/native work. ManuallyDrop retains the entire
/// heap, including success witnesses and errors, on unwind or generic Err drop.
struct CustodyRoot(ManuallyDrop<Box<DirectoryCustody>>);
struct DirectoryCustody {
    prefix: Option<AndroidNativeResourcePrefix>,
    prefix_terminal: Option<PrefixTerminal>,
    native_terminal: Option<AndroidDirectoryTerminal>,
    graph: Option<AndroidJournalOriginals>,
    sqlite: Option<AndroidJournalSqlite>,
    journal: Option<AndroidDirectoryJournal>,
    terminal: Option<AndroidDirectoryClose>,
    baseline_tree: Option<AndroidRequestTree>,
    expected_roots: Option<(SnapshotId, SnapshotId)>,
    error: Option<ReconcileError>,
    error_from_terminal: bool,
    output_errors: Vec<io::Error>,
    omitted_output_errors: usize,
    committed: Option<WebDavCommit>,
    status: u16,
    phase: &'static str,
}
impl CustodyRoot {
    fn new(prefix: Option<AndroidNativeResourcePrefix>) -> Self {
        Self(ManuallyDrop::new(Box::new(DirectoryCustody { prefix,
            prefix_terminal: None, native_terminal: None, graph: None, sqlite: None,
            journal: None, terminal: None,
            baseline_tree: None, expected_roots: None, error: None, error_from_terminal: false,
            output_errors: Vec::with_capacity(8), omitted_output_errors: 0,
            committed: None, status: 503, phase: "admission" })))
    }
    fn close_prefix(&mut self, deadline: Instant) {
        if let Some(prefix) = self.0.prefix.take() {
            self.0.prefix_terminal = Some(match prefix.close_directory_retaining(deadline) {
                Ok(closed) => PrefixTerminal::Closed(closed),
                Err(failure) => PrefixTerminal::Failed(failure),
            });
        }
    }
    fn close_journal(&mut self) {
        if let Some(journal) = self.0.journal.take() {
            self.0.terminal = Some(journal.close_retaining());
        }
        if let Some(sqlite) = self.0.sqlite.take() {
            self.0.native_terminal = Some(sqlite.close_directory_retaining());
        }
        if let Some(graph) = self.0.graph.take() {
            self.0.native_terminal = Some(graph.close_directory_retaining());
        }
    }
    fn fail(mut self, error: ReconcileError, deadline: Instant) -> AndroidSingleDirectoryFailure {
        if self.0.error.is_none() { self.0.error = Some(error); }
        self.close_journal();
        self.close_prefix(deadline);
        self.capture_commit();
        AndroidSingleDirectoryFailure { root: self }
    }
    fn capture_commit(&mut self) {
        let custody = &mut **self.0;
        let Some(terminal) = &custody.terminal else { return; };
        if terminal.progress().history == AndroidDirectorySqlOutcome::Confirmed {
            if let (Some(attempt), Some(receipt)) =
                (&terminal.progress().attempt, terminal.committed_history()) {
                custody.committed = Some(WebDavCommit { transaction_id: attempt.clone(),
                    snapshot_id: receipt.snapshot().clone(), local_committed: true,
                    remote_backup_complete: false });
            }
        }
    }
    fn actual_closed(&self) -> bool {
        self.0.terminal.as_ref().is_some_and(|t| t.actual_originals_closed())
            || self.0.native_terminal.as_ref().is_some_and(|t| t.closed().is_some())
            || matches!(self.0.prefix_terminal.as_ref(), Some(PrefixTerminal::Closed(_)))
    }
    fn retain_output_error(&mut self, error: io::Error) {
        if self.0.output_errors.len() < 8 { self.0.output_errors.push(error); }
        else { std::mem::forget(error); self.0.omitted_output_errors = self.0.omitted_output_errors.saturating_add(1); }
    }
    fn first_error(&self) -> Option<&(dyn std::error::Error + 'static)> {
        let original = || self.0.terminal.as_ref().and_then(|t| t.first_error())
            .or_else(|| self.0.native_terminal.as_ref().and_then(|t| t.first_error())
                .map(|e| e as &(dyn std::error::Error + 'static)))
            .or_else(|| match self.0.prefix_terminal.as_ref() {
                Some(PrefixTerminal::Failed(failure)) =>
                    Some(&failure.original_failure().error as &(dyn std::error::Error + 'static)),
                _ => None,
            });
        let local = || self.0.error.as_ref().map(|e| e as &(dyn std::error::Error + 'static));
        if self.0.error_from_terminal { original().or_else(local) }
        else { local().or_else(original) }
    }
}

#[must_use = "retain the exact history receipt and original close terminal"]
pub struct AndroidSingleDirectoryClosed { root: CustodyRoot }
#[must_use = "retain the partial effects, actual errors and uncertain original owners"]
pub struct AndroidSingleDirectoryFailure { root: CustodyRoot }

/// Fixed redacted projection: no paths, credentials, intent bytes, inode names
/// or exception text. It borrows no evidence buffers and is bounded before IO.
#[derive(serde::Serialize)]
pub struct AndroidSingleDirectorySummary {
    schema: &'static str,
    status: &'static str,
    phase: &'static str,
    reservation: &'static str,
    phases: [&'static str; 4],
    history: &'static str,
    mkdir_attempted: bool,
    mkdir_confirmed: bool,
    publish_attempted: bool,
    publish_confirmed: bool,
    native_verified: bool,
    postcommit_verified: bool,
    close_attempted: bool,
    originals_closed: bool,
    partial_or_unknown: bool,
    output_failed: bool,
}
fn outcome(value: AndroidDirectorySqlOutcome) -> &'static str {
    match value {
        AndroidDirectorySqlOutcome::NotCalled => "NOT_CALLED",
        AndroidDirectorySqlOutcome::CalledNotConfirmed => "UNKNOWN",
        AndroidDirectorySqlOutcome::Confirmed => "CONFIRMED",
    }
}
fn summary(root: &CustodyRoot, success: bool) -> AndroidSingleDirectorySummary {
    let progress = root.0.terminal.as_ref().map(|t| t.progress());
    let native = progress.and_then(|p| p.native.as_ref())
        .or_else(|| root.0.native_terminal.as_ref().and_then(|t| t.facts()));
    let output_failed = !root.0.output_errors.is_empty() || root.0.omitted_output_errors != 0;
    AndroidSingleDirectorySummary {
        schema: "sync-extend-android-single-directory/v1",
        status: if success && !output_failed { "COMPLETE" } else { "PARTIAL_OR_UNKNOWN" },
        phase: root.0.phase,
        reservation: progress.map_or("NOT_CALLED", |p| outcome(p.reservation)),
        phases: progress.map_or(["NOT_CALLED"; 4], |p| p.phase_outcomes.map(outcome)),
        history: progress.map_or("NOT_CALLED", |p| outcome(p.history)),
        mkdir_attempted: native.is_some_and(|n| n.mkdir_attempted),
        mkdir_confirmed: native.is_some_and(|n| n.mkdir_succeeded),
        publish_attempted: native.is_some_and(|n| n.publish_attempted),
        publish_confirmed: native.is_some_and(|n| n.publish_succeeded),
        native_verified: native.is_some_and(native_complete),
        postcommit_verified: progress.is_some_and(|p| p.postcommit_verified),
        close_attempted: progress.is_some_and(|p| p.close_attempted)
            || root.0.prefix_terminal.is_some() || root.0.native_terminal.is_some(),
        originals_closed: root.actual_closed(), partial_or_unknown: !success || output_failed,
        output_failed,
    }
}
struct SummaryBuffer { bytes: [u8; 2049], used: usize }
impl Write for SummaryBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let end = self.used.checked_add(bytes.len())
            .filter(|end| *end <= 2048)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "directory summary bound"))?;
        self.bytes[self.used..end].copy_from_slice(bytes); self.used = end; Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}
fn fence(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(io::Error::new(io::ErrorKind::TimedOut, "directory original deadline"))
    } else { Ok(()) }
}
fn write_summary(value: &AndroidSingleDirectorySummary, writer: &mut impl Write,
    deadline: Instant) -> io::Result<()> {
    fence(deadline)?;
    let mut buffer = SummaryBuffer { bytes: [0; 2049], used: 0 };
    serde_json::to_writer(&mut buffer, value).map_err(io::Error::other)?;
    buffer.bytes[buffer.used] = b'\n'; buffer.used += 1;
    fence(deadline)?;
    writer.write_all(&buffer.bytes[..buffer.used])?;
    fence(deadline)?;
    writer.flush()?;
    fence(deadline)
}
macro_rules! terminal_methods {
    ($type:ty, $success:expr) => {
        impl $type {
            pub fn summary(&self) -> AndroidSingleDirectorySummary { summary(&self.root, $success) }
            pub fn write_summary(&self, writer: &mut impl Write, deadline: Instant) -> io::Result<()> {
                write_summary(&self.summary(), writer, deadline)
            }
            pub fn retain_output_failure(mut self, error: io::Error) -> Self {
                self.root.retain_output_error(error); self
            }
            pub fn committed(&self) -> Option<&WebDavCommit> { self.root.0.committed.as_ref() }
            pub fn actual_originals_closed(&self) -> bool { self.root.actual_closed() }
            pub fn journal_terminal(&self) -> Option<&AndroidDirectoryClose> { self.root.0.terminal.as_ref() }
            pub fn status(&self) -> u16 { self.root.0.status }
            pub fn first_error(&self) -> Option<&(dyn std::error::Error + 'static)> { self.root.first_error() }
            pub fn native_terminal(&self) -> Option<&AndroidDirectoryTerminal> { self.root.0.native_terminal.as_ref() }
            pub fn output_errors(&self) -> &[io::Error] { &self.root.0.output_errors }
            pub fn omitted_output_errors(&self) -> usize { self.root.0.omitted_output_errors }
        }
        impl std::fmt::Debug for $type {
            fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.debug_struct(stringify!($type)).field("originals_closed", &self.root.actual_closed()).finish()
            }
        }
    };
}
terminal_methods!(AndroidSingleDirectoryClosed, true);
terminal_methods!(AndroidSingleDirectoryFailure, false);
impl std::fmt::Display for AndroidSingleDirectoryFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("directory operation incomplete; original terminal retained")
    }
}
impl std::error::Error for AndroidSingleDirectoryFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { self.first_error() }
}

fn native_complete(n: &sync_extend_platform_fs::AndroidDirectoryFacts) -> bool {
    n.mkdir_succeeded && n.stage_open_succeeded && n.stage_synced && n.stage_marker_synced
        && n.stage_parent_transition_verified && n.publish_succeeded
        && n.publish_parent_transition_verified && n.stage_absent && n.final_verified
        && n.final_directory_synced && n.target_synced && n.final_marker_synced
        && n.published.as_ref().is_some_and(|p| p.empty && p.links == 2
            && p.logical_bytes <= 1024*1024 && p.allocated_bytes <= 1024*1024)
}
fn verify_prior(baseline: &Manifest, prior: &RenameObservationMap, tree: &AndroidRequestTree) -> Result<()> {
    prior.validate(baseline, 128)?;
    if baseline.entries.len() != tree.entries.len() || tree.entries.len() > 127
        || prior.scope.local_root_identity != ContentId::hash(format!("inode:{}:{}", tree.root.0, tree.root.1).as_bytes())
        || prior.scope.platform_epoch != ContentId::hash(format!("android-original-request-namespace:{}:{}", tree.namespace.0, tree.namespace.1).as_bytes()) {
        return Err(ReconcileError::Unstable);
    }
    for entry in baseline.entries.values() {
        let native = tree.entries.iter().find(|n| n.path == entry.path.as_str()).ok_or(ReconcileError::Unstable)?;
        let record = prior.entries.iter().find(|p| p.entry_id == entry.entry_id).ok_or(ReconcileError::Unstable)?;
        if entry.metadata.is_some() || record.observed.local_metadata.is_some()
            || (entry.kind == EntryKind::Directory) != native.directory
            || record.observed.physical_identity != ContentId::hash(format!("inode:{}:{}", native.identity.0, native.identity.1).as_bytes())
            || (entry.kind == EntryKind::File && !record.observed.single_link)
            || match &entry.content {
                Some(content) => native.content.as_deref() != Some(content.content_id.as_str()) || native.length != content.length,
                None => native.content.is_some() || native.length != 0,
            } { return Err(ReconcileError::Unstable); }
    }
    Ok(())
}
fn plan(baseline: Manifest, device: DeviceId, prior: RenameObservationMap,
    space: &SpaceId, path: &PortablePath, expected: &SnapshotId, limits: &LocalLimits)
    -> Result<AndroidDirectoryHistoryPlan> {
    baseline.validate()?;
    prior.validate(&baseline, limits.max_storage_entries)?;
    if &baseline.space_id != space || &baseline.root()? != expected
        || baseline.entries.len() >= limits.max_scan_entries
        || baseline.entries.len() >= limits.max_storage_entries || baseline.entries.len() >= 128
        || baseline.entries.values().any(|e| e.path.collision_key() == path.collision_key()) {
        return Err(ReconcileError::Invariant("directory baseline, capacity or destination refused"));
    }
    if let Some(parent) = path.parent() {
        if !baseline.entries.values().any(|e| e.path == parent && e.kind == EntryKind::Directory) {
            return Err(ReconcileError::Invariant("directory parent must already exist"));
        }
    }
    let id = EntryId::random()?;
    if baseline.entries.contains_key(&id) || baseline.tombstones.contains_key(&id) {
        return Err(ReconcileError::Invariant("directory fresh entry collision"));
    }
    let entry = Entry { entry_id: id.clone(), path: path.clone(), kind: EntryKind::Directory,
        content: None, metadata: None };
    let sequence = baseline.version_vector.get(&device).checked_add(1)
        .ok_or(ReconcileError::Invariant("directory sequence overflow"))?;
    let timestamp = crate::now_ms()?;
    let operation = Operation::new(OperationPayload { format_version: FORMAT_VERSION,
        space_id: space.clone(), origin_device_id: device.clone(), origin_seq: sequence,
        causal: baseline.version_vector.clone(), change: Change::Put { entry: entry.clone() },
        created_at_ms: timestamp })?;
    let mut planned = baseline.clone(); planned.entries.insert(id, entry);
    planned.version_vector.observe(device.clone(), sequence); planned.validate()?;
    Ok(AndroidDirectoryHistoryPlan { baseline, planned, operation, timestamp,
        original_device: device, prior, target_path: path.clone() })
}
fn admitted(limits: &LocalLimits, deadline: Instant) -> bool {
    let remaining = deadline.saturating_duration_since(Instant::now());
    limits.validate().is_ok() && limits.max_storage_entries > 0
        && limits.max_storage_entries <= sync_extend_core_model::limits::MAX_ENTRIES
        && remaining > Duration::from_secs(5) && remaining <= Duration::from_secs(600)
}

pub fn create_android_single_directory(prefix: AndroidNativeResourcePrefix, space: &SpaceId,
    path: &PortablePath, expected: &SnapshotId, limits: &LocalLimits, deadline: Instant)
    -> std::result::Result<AndroidSingleDirectoryClosed, AndroidSingleDirectoryFailure> {
    create_android_single_directory_checked(prefix, space, path, expected, limits, deadline, |_| Ok(()))
}
/// The authenticated gateway supplies its existing manifest conditions and
/// lock admission. Both calls see this owner's actual unchanged SQL baseline.
/// A refused status is retained with the original graph and close terminal.
#[allow(clippy::too_many_arguments)]
pub fn create_android_single_directory_checked(prefix: AndroidNativeResourcePrefix, space: &SpaceId,
    path: &PortablePath, expected: &SnapshotId, limits: &LocalLimits, deadline: Instant,
    mut admit: impl FnMut(&Manifest) -> std::result::Result<(), u16>)
    -> std::result::Result<AndroidSingleDirectoryClosed, AndroidSingleDirectoryFailure> {
    run(CustodyRoot::new(Some(prefix)), space, path, expected, limits, deadline, &mut admit)
}
pub fn create_android_directory_once(space: &SpaceId, path: &PortablePath,
    expected: &SnapshotId, limits: &LocalLimits, deadline: Instant)
    -> std::result::Result<AndroidSingleDirectoryClosed, AndroidSingleDirectoryFailure> {
    let mut root = CustodyRoot::new(None);
    if !admitted(limits, deadline) {
        return Err(root.fail(ReconcileError::Invariant("directory original finite budget"), deadline));
    }
    root.0.phase = "prefix";
    let parent = path.parent();
    match AndroidNativeResourcePrefix::acquire(std::path::Path::new(parent.as_ref().map_or("", |p| p.as_str()))) {
        Ok(prefix) => root.0.prefix = Some(prefix),
        Err(failure) => {
            root.0.prefix_terminal = Some(match failure.close_directory_retaining(deadline) {
                Ok(closed) => PrefixTerminal::Closed(closed), Err(failure) => PrefixTerminal::Failed(failure),
            });
            root.0.error_from_terminal = true;
            return Err(root.fail(ReconcileError::Invariant("directory prefix acquisition failed"), deadline));
        }
    }
    run(root, space, path, expected, limits, deadline, &mut |_| Ok(()))
}
#[allow(clippy::too_many_arguments)]
fn run(mut root: CustodyRoot, space: &SpaceId, path: &PortablePath, expected: &SnapshotId,
    limits: &LocalLimits, deadline: Instant,
    admit: &mut impl FnMut(&Manifest) -> std::result::Result<(), u16>)
    -> std::result::Result<AndroidSingleDirectoryClosed, AndroidSingleDirectoryFailure> {
    if !admitted(limits, deadline) || root.0.prefix.as_ref().expect("owned prefix").request_target_parent()
        != path.parent().as_ref().map_or("", |p| p.as_str()) {
        return Err(root.fail(ReconcileError::Invariant("directory original finite admission"), deadline));
    }
    let work_end = deadline.checked_sub(Duration::from_secs(5)).expect("admitted close reserve");
    root.0.phase = "native_baseline";
    match root.0.prefix.as_mut().expect("owned prefix").capture_request_tree(work_end) {
        Ok(tree) => root.0.baseline_tree = Some(tree),
        Err(error) => return Err(root.fail(error.into(), deadline)),
    }
    let tree = root.0.baseline_tree.as_ref().expect("captured baseline");
    let total = tree.entries.iter().try_fold(0u64, |total, e| total.checked_add(e.length));
    if tree.entries.len() >= 128 || tree.entries.len() >= limits.max_scan_entries
        || tree.entries.len() >= limits.max_storage_entries
        || tree.entries.iter().filter(|e| !e.directory).count() > limits.max_scan_chunks
        || total.is_none_or(|total| total > limits.max_scan_bytes || total > 64*1024*1024)
        || tree.entries.iter().any(|e| e.path.to_uppercase() == path.collision_key()) {
        return Err(root.fail(ReconcileError::ResourceLimit("directory native inventory or destination"), deadline));
    }
    if let Err(error) = fence(work_end) { return Err(root.fail(error.into(), deadline)); }
    root.0.phase = "original_graph";
    let component = path.as_str().rsplit('/').next().expect("portable target component");
    match AndroidJournalOriginals::acquire_with_directory(
        root.0.prefix.take().expect("owned prefix"), component, deadline) {
        Ok(graph) => root.0.graph = Some(graph),
        Err(failure) => {
            root.0.native_terminal = Some(failure.close_directory_retaining());
            root.0.error_from_terminal = true;
            return Err(root.fail(ReconcileError::Invariant("directory original acquisition failed"), deadline));
        }
    }
    // These consuming native owners retain themselves on unwind. Every
    // returned error is immediately rooted before any deadline/output tail.
    if let Err(error) = fence(work_end) { return Err(root.fail(error.into(), deadline)); }
    root.0.phase = "sqlite";
    match AndroidJournalSqlite::open(root.0.graph.take().expect("owned original graph")) {
        Ok(sqlite) => root.0.sqlite = Some(sqlite),
        Err(failure) => {
            root.0.native_terminal = Some(failure.close_directory_retaining());
            root.0.error_from_terminal = true;
            return Err(root.fail(ReconcileError::Invariant("directory SQLite open failed"), deadline));
        }
    }
    if let Err(error) = fence(work_end) { return Err(root.fail(error.into(), deadline)); }
    root.0.phase = "journal";
    match AndroidDirectoryJournal::prepare(root.0.sqlite.take().expect("owned original SQLite"), limits.max_storage_entries, deadline) {
        Ok(owner) => root.0.journal = Some(owner),
        Err(failure) => {
            root.0.terminal = Some(failure.close_retaining());
            root.0.error_from_terminal = true;
            return Err(root.fail(ReconcileError::Invariant("directory Journal preparation failed"), deadline));
        }
    }
    root.0.phase = "baseline";
    let work = (|| -> Result<AndroidDirectoryHistoryPlan> {
        fence(work_end)?;
        let (baseline, device, prior) = root.0.journal.as_mut().expect("owned Journal").read_baseline(space)?;
        verify_prior(&baseline, &prior, root.0.baseline_tree.as_ref().expect("original baseline tree"))?;
        if let Err(status) = admit(&baseline) {
            root.0.status = if (400..=599).contains(&status) { status } else { 503 };
            return Err(ReconcileError::Invariant("directory original manifest condition refused"));
        }
        let plan = plan(baseline, device, prior, space, path, expected, limits)?;
        // Repeat the complete SQL generation after planning, before intent or
        // native effects. No map entry for a future inode is ever created here.
        if root.0.journal.as_mut().expect("owned Journal").read_baseline(space)?
            != (plan.baseline.clone(), plan.original_device.clone(), plan.prior.clone()) {
            return Err(ReconcileError::Unstable);
        }
        if let Err(status) = admit(&plan.baseline) {
            root.0.status = if (400..=599).contains(&status) { status } else { 503 };
            return Err(ReconcileError::Invariant("directory final original manifest condition refused"));
        }
        fence(work_end)?;
        Ok(plan)
    })();
    let plan = match work { Ok(plan) => plan, Err(error) => return Err(root.fail(error, deadline)) };
    let roots = match (plan.baseline.root(), plan.planned.root()) {
        (Ok(before), Ok(after)) => (before, after),
        _ => return Err(root.fail(ReconcileError::Unstable, deadline)),
    };
    root.0.expected_roots = Some(roots);
    root.0.phase = "completion";
    root.0.terminal = Some(match root.0.journal.take().expect("owned Journal").complete_and_close(plan) {
        Ok(terminal) => terminal, Err(failure) => failure.close_retaining(),
    });
    root.capture_commit();
    let terminal = root.0.terminal.as_ref().expect("actual terminal");
    let progress = terminal.progress();
    let receipt_matches = terminal.committed_history().is_some_and(|receipt| {
        let (before, after) = root.0.expected_roots.as_ref().expect("original roots");
        receipt.baseline() == Some(before) && receipt.snapshot() == after
    });
    let complete = progress.reservation == AndroidDirectorySqlOutcome::Confirmed
        && progress.phase_outcomes == [AndroidDirectorySqlOutcome::Confirmed; 4]
        && progress.history == AndroidDirectorySqlOutcome::Confirmed && progress.postcommit_verified
        && progress.close_attempted && terminal.actual_originals_closed()
        && progress.native.as_ref().is_some_and(native_complete)
        && terminal.phase_chain().is_some() && receipt_matches
        && terminal.first_error().is_none() && terminal.later_errors().is_empty()
        && terminal.omitted_errors() == 0
        && terminal.native_terminal().is_some_and(|t| t.completed() && t.first_error().is_none()
            && t.later_errors().is_empty() && t.omitted_errors() == 0)
        && Instant::now() < deadline;
    if complete {
        root.0.status = 201; root.0.phase = "complete";
        Ok(AndroidSingleDirectoryClosed { root })
    } else {
        root.0.error_from_terminal = true;
        Err(root.fail(ReconcileError::Invariant("directory original completion incomplete"), deadline))
    }
}
