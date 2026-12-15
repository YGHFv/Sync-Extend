//! Remove one regular-file user name while retaining its old bytes and history.
//! Descriptions never issue native capabilities; every terminal keeps its real owner.
use crate::{ReconcileError, Result, WebDavCommit};
use std::{io::{self, Write}, mem::ManuallyDrop, time::{Duration, Instant}};
use sync_extend_core_model::{Change, ContentId, DeviceId, Entry, EntryId, EntryKind,
    Manifest, Operation, OperationPayload, PortablePath, SnapshotId, SpaceId, FORMAT_VERSION,
    limits::LocalLimits, persisted_rename::RenameObservationMap};
use sync_extend_journal::{AndroidFileDeleteJournal, AndroidFileDeleteHistoryPlan,
    AndroidFileDeleteClose, AndroidFileDeleteSqlOutcome};
use sync_extend_platform_fs::{AndroidNativeResourcePrefix, AndroidNativeResourceCloseFailure,
    AndroidJournalOriginals, AndroidJournalSqlite, AndroidFileDeleteTerminal,
    AndroidRequestTree, ClosedUnixOriginalResources};

enum PrefixTerminal {
    Closed(ClosedUnixOriginalResources),
    Failed(AndroidNativeResourceCloseFailure),
}

/// Installed before acquisition/native work. ManuallyDrop retains the entire
/// heap, including success witnesses and errors, on unwind or generic Err drop.
struct CustodyRoot(ManuallyDrop<Box<DeleteCustody>>);
struct DeleteCustody {
    prefix: Option<AndroidNativeResourcePrefix>,
    prefix_terminal: Option<PrefixTerminal>,
    native_terminal: Option<AndroidFileDeleteTerminal>,
    graph: Option<AndroidJournalOriginals>,
    sqlite: Option<AndroidJournalSqlite>,
    journal: Option<AndroidFileDeleteJournal>,
    terminal: Option<AndroidFileDeleteClose>,
    baseline_tree: Option<AndroidRequestTree>,
    baseline: Option<(Manifest, DeviceId, RenameObservationMap)>,
    second_baseline: Option<(Manifest, DeviceId, RenameObservationMap)>,
    plan: Option<AndroidFileDeleteHistoryPlan>,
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
        Self(ManuallyDrop::new(Box::new(DeleteCustody { prefix,
            prefix_terminal: None, native_terminal: None, graph: None, sqlite: None,
            journal: None, terminal: None,
            baseline_tree: None, baseline: None, second_baseline: None, plan: None,
            expected_roots: None, error: None, error_from_terminal: false,
            output_errors: Vec::with_capacity(8), omitted_output_errors: 0,
            committed: None, status: 503, phase: "admission" })))
    }
    fn close_prefix(&mut self, deadline: Instant) {
        if let Some(prefix) = self.0.prefix.take() {
            self.0.prefix_terminal = Some(match prefix.close_file_delete_retaining(deadline) {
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
            self.0.native_terminal = Some(sqlite.close_file_delete_retaining());
        }
        if let Some(graph) = self.0.graph.take() {
            self.0.native_terminal = Some(graph.close_file_delete_retaining());
        }
    }
    fn fail(mut self, error: ReconcileError, deadline: Instant) -> AndroidSingleDeleteFailure {
        if self.0.error.is_none() { self.0.error = Some(error); }
        self.close_journal();
        self.close_prefix(deadline);
        self.capture_commit();
        AndroidSingleDeleteFailure { root: self }
    }
    fn capture_commit(&mut self) {
        let custody = &mut **self.0;
        let Some(terminal) = &custody.terminal else { return; };
        if terminal.progress().history == AndroidFileDeleteSqlOutcome::Confirmed {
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
pub struct AndroidSingleDeleteClosed { root: CustodyRoot }
#[must_use = "retain the partial effects, actual errors and uncertain original owners"]
pub struct AndroidSingleDeleteFailure { root: CustodyRoot }

/// Fixed redacted projection: no paths, credentials, intent bytes, inode names
/// or exception text. It borrows no evidence buffers and is bounded before IO.
#[derive(serde::Serialize)]
pub struct AndroidSingleDeleteSummary {
    schema: &'static str,
    status: &'static str,
    phase: &'static str,
    reservation: &'static str,
    phases: [&'static str; 4],
    history: &'static str,
    preserve_attempted: bool,
    preserve_confirmed: bool,
    remove_attempted: bool,
    remove_confirmed: bool,
    source_absent: bool,
    preimages_retained: bool,
    native_verified: bool,
    postcommit_verified: bool,
    close_attempted: bool,
    originals_closed: bool,
    partial_or_unknown: bool,
    output_failed: bool,
    remote_backup_complete: bool,
}
fn outcome(value: AndroidFileDeleteSqlOutcome) -> &'static str {
    match value {
        AndroidFileDeleteSqlOutcome::NotCalled => "NOT_CALLED",
        AndroidFileDeleteSqlOutcome::CalledNotConfirmed => "UNKNOWN",
        AndroidFileDeleteSqlOutcome::Confirmed => "CONFIRMED",
    }
}
fn summary(root: &CustodyRoot, success: bool) -> AndroidSingleDeleteSummary {
    let progress = root.0.terminal.as_ref().map(|t| t.progress());
    let native = progress.and_then(|p| p.native.as_ref())
        .or_else(|| root.0.native_terminal.as_ref().and_then(|t| t.facts()));
    let output_failed = !root.0.output_errors.is_empty() || root.0.omitted_output_errors != 0;
    AndroidSingleDeleteSummary {
        schema: "sync-extend-android-single-delete/v1",
        status: if success && !output_failed { "COMPLETE" } else { "PARTIAL_OR_UNKNOWN" },
        phase: root.0.phase,
        reservation: progress.map_or("NOT_CALLED", |p| outcome(p.reservation)),
        phases: progress.map_or(["NOT_CALLED"; 4], |p| p.phase_outcomes.map(outcome)),
        history: progress.map_or("NOT_CALLED", |p| outcome(p.history)),
        preserve_attempted: native.is_some_and(|n| n.link_attempted),
        preserve_confirmed: native.is_some_and(|n| n.link_succeeded),
        remove_attempted: native.is_some_and(|n| n.rename_attempted),
        remove_confirmed: native.is_some_and(|n| n.rename_succeeded),
        source_absent: native.is_some_and(|n| n.user_absent),
        preimages_retained: native.is_some_and(|n| n.retained_slots_verified),
        native_verified: native.is_some_and(native_complete),
        postcommit_verified: progress.is_some_and(|p| p.postcommit_verified),
        close_attempted: progress.is_some_and(|p| p.close_attempted)
            || root.0.prefix_terminal.is_some() || root.0.native_terminal.is_some(),
        originals_closed: root.actual_closed(), partial_or_unknown: !success || output_failed,
        output_failed,
        remote_backup_complete: false,
    }
}
struct SummaryBuffer { bytes: [u8; 2049], used: usize }
impl Write for SummaryBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let end = self.used.checked_add(bytes.len())
            .filter(|end| *end <= 2048)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "delete summary bound"))?;
        self.bytes[self.used..end].copy_from_slice(bytes); self.used = end; Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}
fn fence(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(io::Error::new(io::ErrorKind::TimedOut, "delete original deadline"))
    } else { Ok(()) }
}
fn write_summary(value: &AndroidSingleDeleteSummary, writer: &mut impl Write,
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
            pub fn summary(&self) -> AndroidSingleDeleteSummary { summary(&self.root, $success) }
            pub fn write_summary(&self, writer: &mut impl Write, deadline: Instant) -> io::Result<()> {
                write_summary(&self.summary(), writer, deadline)
            }
            pub fn retain_output_failure(mut self, error: io::Error) -> Self {
                self.root.retain_output_error(error); self
            }
            pub fn committed(&self) -> Option<&WebDavCommit> { self.root.0.committed.as_ref() }
            pub fn actual_originals_closed(&self) -> bool { self.root.actual_closed() }
            pub fn journal_terminal(&self) -> Option<&AndroidFileDeleteClose> { self.root.0.terminal.as_ref() }
            pub fn status(&self) -> u16 { self.root.0.status }
            pub fn first_error(&self) -> Option<&(dyn std::error::Error + 'static)> { self.root.first_error() }
            pub fn native_terminal(&self) -> Option<&AndroidFileDeleteTerminal> { self.root.0.native_terminal.as_ref() }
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
terminal_methods!(AndroidSingleDeleteClosed, true);
terminal_methods!(AndroidSingleDeleteFailure, false);
impl std::fmt::Display for AndroidSingleDeleteFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("delete operation incomplete; original terminal retained")
    }
}
impl std::error::Error for AndroidSingleDeleteFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { self.first_error() }
}

fn native_complete(n: &sync_extend_platform_fs::AndroidFileDeleteFacts) -> bool {
    n.transition == sync_extend_platform_fs::AndroidFileDeleteTransition::RemovedObserved
        && n.link_attempted && n.link_succeeded && n.preserve_slots_verified
        && n.preserve_parents_verified && n.preserve_membership_verified && n.preserve_content_verified
        && n.preserve_file_sync_attempted && n.preserve_file_synced
        && n.preserve_marker_sync_attempted && n.preserve_marker_synced
        && n.rename_attempted && n.rename_succeeded && n.user_absent
        && n.retained_slots_verified && n.remove_parents_verified && n.remove_membership_verified && n.final_content_verified
        && n.final_file_sync_attempted && n.final_file_synced
        && n.target_sync_attempted && n.target_synced
        && n.final_marker_sync_attempted && n.final_marker_synced && n.final_verified
        && n.before.mount.is_some() && n.content_reads.len() == 4
        && n.content_reads.iter().all(|read| read.verified && read.eof_observed
            && read.bytes_read == n.binding.original.length
            && read.digest.as_deref() == n.binding.original.content.as_deref())
        && !n.preserve_memberships_after.is_empty() && !n.remove_memberships_after.is_empty()
        && n.preserve_memberships_after.iter().chain(n.remove_memberships_after.iter())
            .all(|m| m.eof_observed && m.stable)
        && n.preimage_component.as_ref().zip(n.retained_component.as_ref())
            .is_some_and(|(a,b)| a != b && a != &n.binding.target_component && b != &n.binding.target_component)
        && n.preserved.as_ref().is_some_and(|p| p.identity == n.binding.original.identity
            && p.parent == n.binding.target_parent && p.links == 2
            && p.mount == n.before.mount
            && p.logical_bytes == n.binding.original.length && p.allocated_bytes <= 4*1024*1024)
        && n.removed.as_ref().is_some_and(|p| p.identity == n.binding.original.identity
            && p.parent == n.binding.marker && p.links == 2
            && p.mount == n.before.mount
            && p.logical_bytes == n.binding.original.length && p.allocated_bytes <= 4*1024*1024)
}
fn verify_prior(baseline: &Manifest, prior: &RenameObservationMap, tree: &AndroidRequestTree) -> Result<()> {
    prior.validate(baseline, 128)?;
    if baseline.entries.len() != tree.entries.len() || tree.entries.len() > 128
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
    space: &SpaceId, entry_id: &EntryId, path: &PortablePath, expected: &SnapshotId, limits: &LocalLimits)
    -> Result<AndroidFileDeleteHistoryPlan> {
    baseline.validate()?;
    prior.validate(&baseline, limits.max_storage_entries)?;
    if &baseline.space_id != space || &baseline.root()? != expected
        || baseline.entries.len() > limits.max_scan_entries
        || baseline.entries.len() > limits.max_storage_entries || baseline.entries.len() > 128 {
        return Err(ReconcileError::Invariant("delete exact baseline or inventory limit refused"));
    }
    let entry = baseline.entries.get(entry_id).ok_or(ReconcileError::Unstable)?;
    let old = entry.content.as_ref().ok_or(ReconcileError::Unstable)?;
    if entry.path != *path || entry.kind != EntryKind::File || entry.metadata.is_some()
        || old.length > 4*1024*1024 || old.length > limits.max_file_bytes
        || old.chunks.len() > limits.max_scan_chunks
        || baseline.tombstones.contains_key(entry_id) {
        return Err(ReconcileError::Invariant("delete exact ordinary old file required"));
    }
    let sequence = baseline.version_vector.get(&device).checked_add(1)
        .ok_or(ReconcileError::Invariant("delete sequence overflow"))?;
    let timestamp = crate::now_ms()?;
    let operation = Operation::new(OperationPayload { format_version: FORMAT_VERSION,
        space_id: space.clone(), origin_device_id: device.clone(), origin_seq: sequence,
        causal: baseline.version_vector.clone(), change: Change::Delete { entry_id: entry_id.clone() },
        created_at_ms: timestamp })?;
    let mut planned = baseline.clone(); planned.entries.remove(entry_id);
    planned.tombstones.insert(entry_id.clone(), operation.op_id.clone());
    planned.version_vector.observe(device.clone(), sequence); planned.validate()?;
    Ok(AndroidFileDeleteHistoryPlan { baseline, planned, operation, timestamp,
        original_device: device, prior, target_path: path.clone(), entry_id: entry_id.clone() })
}
fn admitted(limits: &LocalLimits, deadline: Instant) -> bool {
    let remaining = deadline.saturating_duration_since(Instant::now());
    limits.validate().is_ok() && limits.max_storage_entries > 0
        && limits.max_storage_entries <= sync_extend_core_model::limits::MAX_ENTRIES
        && remaining > Duration::from_secs(5) && remaining <= Duration::from_secs(600)
}

pub fn delete_android_single_file(prefix: AndroidNativeResourcePrefix, space: &SpaceId,
    entry_id: &EntryId, path: &PortablePath, expected: &SnapshotId, limits: &LocalLimits, deadline: Instant)
    -> std::result::Result<AndroidSingleDeleteClosed, AndroidSingleDeleteFailure> {
    delete_android_single_file_checked(prefix, space, entry_id, path, expected, limits, deadline, |_| Ok(()))
}
/// The authenticated gateway supplies its existing manifest conditions and
/// lock admission. Both calls see this owner's actual unchanged SQL baseline.
/// A refused status is retained with the original graph and close terminal.
#[allow(clippy::too_many_arguments)]
pub fn delete_android_single_file_checked(prefix: AndroidNativeResourcePrefix, space: &SpaceId,
    entry_id: &EntryId, path: &PortablePath, expected: &SnapshotId, limits: &LocalLimits, deadline: Instant,
    mut admit: impl FnMut(&Manifest) -> std::result::Result<(), u16>)
    -> std::result::Result<AndroidSingleDeleteClosed, AndroidSingleDeleteFailure> {
    run(CustodyRoot::new(Some(prefix)), space, entry_id, path, expected, limits, deadline, &mut admit)
}
pub fn delete_android_file_once(space: &SpaceId, entry_id: &EntryId, path: &PortablePath,
    expected: &SnapshotId, limits: &LocalLimits, deadline: Instant)
    -> std::result::Result<AndroidSingleDeleteClosed, AndroidSingleDeleteFailure> {
    let mut root = CustodyRoot::new(None);
    if !admitted(limits, deadline) {
        return Err(root.fail(ReconcileError::Invariant("delete original finite budget"), deadline));
    }
    root.0.phase = "prefix";
    let parent = path.parent();
    match AndroidNativeResourcePrefix::acquire(std::path::Path::new(parent.as_ref().map_or("", |p| p.as_str()))) {
        Ok(prefix) => root.0.prefix = Some(prefix),
        Err(failure) => {
            root.0.prefix_terminal = Some(match failure.close_file_delete_retaining(deadline) {
                Ok(closed) => PrefixTerminal::Closed(closed), Err(failure) => PrefixTerminal::Failed(failure),
            });
            root.0.error_from_terminal = true;
            return Err(root.fail(ReconcileError::Invariant("delete prefix acquisition failed"), deadline));
        }
    }
    run(root, space, entry_id, path, expected, limits, deadline, &mut |_| Ok(()))
}
#[allow(clippy::too_many_arguments)]
fn run(mut root: CustodyRoot, space: &SpaceId, entry_id: &EntryId, path: &PortablePath, expected: &SnapshotId,
    limits: &LocalLimits, deadline: Instant,
    admit: &mut impl FnMut(&Manifest) -> std::result::Result<(), u16>)
    -> std::result::Result<AndroidSingleDeleteClosed, AndroidSingleDeleteFailure> {
    if !admitted(limits, deadline) || root.0.prefix.as_ref().expect("owned prefix").request_target_parent()
        != path.parent().as_ref().map_or("", |p| p.as_str()) {
        return Err(root.fail(ReconcileError::Invariant("delete original finite admission"), deadline));
    }
    let work_end = deadline.checked_sub(Duration::from_secs(5)).expect("admitted close reserve");
    root.0.phase = "native_baseline";
    match root.0.prefix.as_mut().expect("owned prefix").capture_request_tree(work_end) {
        Ok(tree) => root.0.baseline_tree = Some(tree),
        Err(error) => return Err(root.fail(error.into(), deadline)),
    }
    let tree = root.0.baseline_tree.as_ref().expect("captured baseline");
    let total = tree.entries.iter().try_fold(0u64, |total, e| total.checked_add(e.length));
    if tree.entries.len() > 128 || tree.entries.len() > limits.max_scan_entries
        || tree.entries.len() > limits.max_storage_entries
        || tree.entries.iter().filter(|e| !e.directory).count() > limits.max_scan_chunks
        || tree.entries.iter().any(|e| e.length > limits.max_file_bytes)
        || total.is_none_or(|total| total > limits.max_scan_bytes || total > 64*1024*1024) {
        return Err(root.fail(ReconcileError::ResourceLimit("delete native inventory"), deadline));
    }
    let selected = match tree.entries.iter().find(|e| e.path == path.as_str()).cloned() {
        Some(entry) if !entry.directory && entry.length <= 4*1024*1024 && entry.content.is_some() => entry,
        Some(_) => { root.0.status=405; return Err(root.fail(ReconcileError::Invariant("delete ordinary file required"), deadline)); }
        None => { root.0.status=404; return Err(root.fail(ReconcileError::Invariant("delete target absent"), deadline)); }
    };
    if let Err(error) = fence(work_end) { return Err(root.fail(error.into(), deadline)); }
    root.0.phase = "original_graph";
    let component = path.as_str().rsplit('/').next().expect("portable target component");
    match AndroidJournalOriginals::acquire_with_file_delete(
        root.0.prefix.take().expect("owned prefix"), component, &selected, deadline) {
        Ok(graph) => root.0.graph = Some(graph),
        Err(failure) => {
            root.0.native_terminal = Some(failure.close_file_delete_retaining());
            root.0.error_from_terminal = true;
            return Err(root.fail(ReconcileError::Invariant("delete original acquisition failed"), deadline));
        }
    }
    // These consuming native owners retain themselves on unwind. Every
    // returned error is immediately rooted before any deadline/output tail.
    if let Err(error) = fence(work_end) { return Err(root.fail(error.into(), deadline)); }
    root.0.phase = "sqlite";
    match AndroidJournalSqlite::open(root.0.graph.take().expect("owned original graph")) {
        Ok(sqlite) => root.0.sqlite = Some(sqlite),
        Err(failure) => {
            root.0.native_terminal = Some(failure.close_file_delete_retaining());
            root.0.error_from_terminal = true;
            return Err(root.fail(ReconcileError::Invariant("delete SQLite open failed"), deadline));
        }
    }
    if let Err(error) = fence(work_end) { return Err(root.fail(error.into(), deadline)); }
    root.0.phase = "journal";
    match AndroidFileDeleteJournal::prepare(root.0.sqlite.take().expect("owned original SQLite"), limits.max_storage_entries, deadline) {
        Ok(owner) => root.0.journal = Some(owner),
        Err(failure) => {
            root.0.terminal = Some(failure.close_retaining());
            root.0.error_from_terminal = true;
            return Err(root.fail(ReconcileError::Invariant("delete Journal preparation failed"), deadline));
        }
    }
    root.0.phase = "baseline";
    let work = (|| -> Result<()> {
        fence(work_end)?;
        root.0.baseline = Some(root.0.journal.as_mut().expect("owned Journal").read_baseline(space)?);
        let custody = &mut **root.0;
        let (baseline, device, prior) = custody.baseline.as_ref().expect("actual original baseline");
        verify_prior(baseline, prior, custody.baseline_tree.as_ref().expect("original baseline tree"))?;
        if let Err(status) = admit(baseline) {
            custody.status = if (400..=599).contains(&status) { status } else { 503 };
            return Err(ReconcileError::Invariant("delete original manifest condition refused"));
        }
        if &baseline.root()? != expected || baseline.entries.get(entry_id).is_none_or(|e| e.path != *path) {
            custody.status=412;
            return Err(ReconcileError::Invariant("delete expected snapshot or entry binding differs"));
        }
        custody.plan = Some(plan(baseline.clone(), device.clone(), prior.clone(), space, entry_id, path, expected, limits)?);
        // Repeat the complete SQL generation after planning, before intent or
        // native effects. No map entry for a future inode is ever created here.
        custody.second_baseline = Some(custody.journal.as_mut().expect("owned Journal").read_baseline(space)?);
        if custody.second_baseline.as_ref() != custody.baseline.as_ref() {
            return Err(ReconcileError::Unstable);
        }
        if let Err(status) = admit(&custody.plan.as_ref().expect("original plan").baseline) {
            custody.status = if (400..=599).contains(&status) { status } else { 503 };
            return Err(ReconcileError::Invariant("delete final original manifest condition refused"));
        }
        fence(work_end)?;
        Ok(())
    })();
    if let Err(error) = work { return Err(root.fail(error, deadline)); }
    let plan = root.0.plan.as_ref().expect("rooted original plan");
    let roots = match (plan.baseline.root(), plan.planned.root()) {
        (Ok(before), Ok(after)) => (before, after),
        _ => return Err(root.fail(ReconcileError::Unstable, deadline)),
    };
    root.0.expected_roots = Some(roots);
    root.0.phase = "completion";
    let plan = root.0.plan.take().expect("original plan transferred once to journal custody");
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
    let complete = progress.reservation == AndroidFileDeleteSqlOutcome::Confirmed
        && progress.phase_outcomes == [AndroidFileDeleteSqlOutcome::Confirmed; 4]
        && progress.history == AndroidFileDeleteSqlOutcome::Confirmed && progress.postcommit_verified
        && progress.close_attempted && terminal.actual_originals_closed()
        && progress.native.as_ref().is_some_and(native_complete)
        && terminal.phase_chain().is_some() && receipt_matches
        && terminal.first_error().is_none() && terminal.later_errors().is_empty()
        && terminal.omitted_errors() == 0
        && terminal.native_terminal().is_some_and(|t| t.completed() && t.first_error().is_none()
            && t.later_errors().is_empty() && t.omitted_errors() == 0)
        && Instant::now() < deadline;
    if complete {
        root.0.status = 204; root.0.phase = "complete";
        Ok(AndroidSingleDeleteClosed { root })
    } else {
        root.0.error_from_terminal = true;
        Err(root.fail(ReconcileError::Invariant("delete original completion incomplete"), deadline))
    }
}
