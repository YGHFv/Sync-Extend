//! Copy one held-source regular file to a new inode without overwriting any name.
//! Descriptions never issue native capabilities; every terminal keeps its real owner.
use crate::{ReconcileError, Result, WebDavCommit};
use std::{io::{self, Write}, mem::ManuallyDrop, time::{Duration, Instant}};
use sync_extend_core_model::{Change, ContentId, DeviceId, Entry, EntryId, EntryKind,
    Manifest, Operation, OperationPayload, PortablePath, SnapshotId, SpaceId, FORMAT_VERSION,
    limits::LocalLimits, persisted_rename::RenameObservationMap};
use sync_extend_journal::{AndroidFileCopyJournal, AndroidFileCopyHistoryPlan,
    AndroidFileCopyClose, AndroidFileCopySqlOutcome};
use sync_extend_platform_fs::{AndroidNativeResourcePrefix, AndroidNativeResourceCloseFailure,
    AndroidJournalOriginals, AndroidJournalSqlite, AndroidFileCopyTerminal,
    AndroidRequestTree, ClosedUnixOriginalResources};

enum PrefixTerminal {
    Closed(ClosedUnixOriginalResources),
    Failed(AndroidNativeResourceCloseFailure),
}

/// Installed before acquisition/native work. ManuallyDrop retains the entire
/// heap, including success witnesses and errors, on unwind or generic Err drop.
struct CustodyRoot(ManuallyDrop<Box<CopyCustody>>);
struct CopyCustody {
    prefix: Option<AndroidNativeResourcePrefix>,
    prefix_terminal: Option<PrefixTerminal>,
    native_terminal: Option<AndroidFileCopyTerminal>,
    graph: Option<AndroidJournalOriginals>,
    sqlite: Option<AndroidJournalSqlite>,
    journal: Option<AndroidFileCopyJournal>,
    terminal: Option<AndroidFileCopyClose>,
    baseline_tree: Option<AndroidRequestTree>,
    baseline: Option<(Manifest, DeviceId, RenameObservationMap)>,
    second_baseline: Option<(Manifest, DeviceId, RenameObservationMap)>,
    plan: Option<AndroidFileCopyHistoryPlan>,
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
        Self(ManuallyDrop::new(Box::new(CopyCustody { prefix,
            prefix_terminal: None, native_terminal: None, graph: None, sqlite: None,
            journal: None, terminal: None,
            baseline_tree: None, baseline: None, second_baseline: None, plan: None,
            expected_roots: None, error: None, error_from_terminal: false,
            output_errors: Vec::with_capacity(8), omitted_output_errors: 0,
            committed: None, status: 503, phase: "admission" })))
    }
    fn close_prefix(&mut self, deadline: Instant) {
        if let Some(prefix) = self.0.prefix.take() {
            self.0.prefix_terminal = Some(match prefix.close_file_copy_retaining(deadline) {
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
            self.0.native_terminal = Some(sqlite.close_file_copy_retaining());
        }
        if let Some(graph) = self.0.graph.take() {
            self.0.native_terminal = Some(graph.close_file_copy_retaining());
        }
    }
    fn fail(mut self, error: ReconcileError, deadline: Instant) -> AndroidSingleCopyFailure {
        if self.0.error.is_none() { self.0.error = Some(error); }
        self.close_journal();
        self.close_prefix(deadline);
        self.capture_commit();
        AndroidSingleCopyFailure { root: self }
    }
    fn capture_commit(&mut self) {
        let custody = &mut **self.0;
        let Some(terminal) = &custody.terminal else { return; };
        if terminal.progress().history == AndroidFileCopySqlOutcome::Confirmed {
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
pub struct AndroidSingleCopyClosed { root: CustodyRoot }
#[must_use = "retain the partial effects, actual errors and uncertain original owners"]
pub struct AndroidSingleCopyFailure { root: CustodyRoot }

/// Fixed redacted projection: no paths, credentials, intent bytes, inode names
/// or exception text. It borrows no evidence buffers and is bounded before IO.
#[derive(serde::Serialize)]
pub struct AndroidSingleCopySummary {
    schema: &'static str,
    status: &'static str,
    phase: &'static str,
    reservation: &'static str,
    phases: [&'static str; 4],
    history: &'static str,
    open_attempted:bool,
    open_confirmed:bool,
    stage_confirmed:bool,
    publish_attempted:bool,
    publish_confirmed:bool,
    destination_present:bool,
    source_unchanged:bool,
    new_inode_verified:bool,
    native_verified: bool,
    postcommit_verified: bool,
    close_attempted: bool,
    originals_closed: bool,
    partial_or_unknown: bool,
    output_failed: bool,
    existing_cas_only:bool,
    remote_backup_complete: bool,
}
fn outcome(value: AndroidFileCopySqlOutcome) -> &'static str {
    match value {
        AndroidFileCopySqlOutcome::NotCalled => "NOT_CALLED",
        AndroidFileCopySqlOutcome::CalledNotConfirmed => "UNKNOWN",
        AndroidFileCopySqlOutcome::Confirmed => "CONFIRMED",
    }
}
fn summary(root: &CustodyRoot, success: bool) -> AndroidSingleCopySummary {
    let progress = root.0.terminal.as_ref().map(|t| t.progress());
    let native = progress.and_then(|p| p.native.as_ref())
        .or_else(|| root.0.native_terminal.as_ref().and_then(|t| t.facts()));
    let output_failed = !root.0.output_errors.is_empty() || root.0.omitted_output_errors != 0;
    AndroidSingleCopySummary {
        schema: "sync-extend-android-single-copy/v1",
        status: if success && !output_failed { "COMPLETE" } else { "PARTIAL_OR_UNKNOWN" },
        phase: root.0.phase,
        reservation: progress.map_or("NOT_CALLED", |p| outcome(p.reservation)),
        phases: progress.map_or(["NOT_CALLED"; 4], |p| p.phase_outcomes.map(outcome)),
        history: progress.map_or("NOT_CALLED", |p| outcome(p.history)),
        open_attempted:native.is_some_and(|n|n.open_attempted),
        open_confirmed:native.is_some_and(|n|n.open_succeeded),
        stage_confirmed:native.is_some_and(|n|n.stage_content_verified&&n.stage_source_verified&&n.stage_synced),
        publish_attempted:native.is_some_and(|n|n.link_attempted),
        publish_confirmed:native.is_some_and(|n|n.link_succeeded),
        destination_present:native.is_some_and(|n|n.slot_verified),
        source_unchanged:native.is_some_and(|n|n.final_source_verified),
        new_inode_verified:native.is_some_and(|n|n.published.as_ref().is_some_and(|p|p.identity!=n.binding.source.identity&&p.links==1)),
        native_verified: native.is_some_and(native_complete),
        postcommit_verified: progress.is_some_and(|p| p.postcommit_verified),
        close_attempted: progress.is_some_and(|p| p.close_attempted)
            || root.0.prefix_terminal.is_some() || root.0.native_terminal.is_some(),
        originals_closed: root.actual_closed(), partial_or_unknown: !success || output_failed,
        output_failed,
        existing_cas_only:true,
        remote_backup_complete: false,
    }
}
struct SummaryBuffer { bytes: [u8; 2049], used: usize }
impl Write for SummaryBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let end = self.used.checked_add(bytes.len())
            .filter(|end| *end <= 2048)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "copy summary bound"))?;
        self.bytes[self.used..end].copy_from_slice(bytes); self.used = end; Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}
fn fence(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(io::Error::new(io::ErrorKind::TimedOut, "copy original deadline"))
    } else { Ok(()) }
}
fn write_summary(value: &AndroidSingleCopySummary, writer: &mut impl Write,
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
            pub fn summary(&self) -> AndroidSingleCopySummary { summary(&self.root, $success) }
            pub fn write_summary(&self, writer: &mut impl Write, deadline: Instant) -> io::Result<()> {
                write_summary(&self.summary(), writer, deadline)
            }
            pub fn retain_output_failure(mut self, error: io::Error) -> Self {
                self.root.retain_output_error(error); self
            }
            pub fn committed(&self) -> Option<&WebDavCommit> { self.root.0.committed.as_ref() }
            pub fn actual_originals_closed(&self) -> bool { self.root.actual_closed() }
            pub fn journal_terminal(&self) -> Option<&AndroidFileCopyClose> { self.root.0.terminal.as_ref() }
            pub fn status(&self) -> u16 { self.root.0.status }
            pub fn first_error(&self) -> Option<&(dyn std::error::Error + 'static)> { self.root.first_error() }
            pub fn native_terminal(&self) -> Option<&AndroidFileCopyTerminal> { self.root.0.native_terminal.as_ref() }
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
terminal_methods!(AndroidSingleCopyClosed, true);
terminal_methods!(AndroidSingleCopyFailure, false);
impl std::fmt::Display for AndroidSingleCopyFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("copy operation incomplete; original terminal retained")
    }
}
impl std::error::Error for AndroidSingleCopyFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { self.first_error() }
}

fn native_complete(n:&sync_extend_platform_fs::AndroidFileCopyFacts)->bool {
    let reads=|rs:&[sync_extend_platform_fs::AndroidFileCopyContentRead],count:usize|rs.len()==count&&rs.iter().all(|r|
        r.verified&&r.eof_observed&&r.bytes_read==n.binding.source.length&&r.digest.as_deref()==n.binding.source.content.as_deref());
    n.transition==sync_extend_platform_fs::AndroidFileCopyTransition::PublishedObserved
        &&n.open_attempted&&n.open_succeeded&&n.bytes_written==n.binding.source.length
        &&(if n.binding.source.length==0 {!n.reservation_attempted&&!n.reservation_succeeded}else{n.reservation_attempted&&n.reservation_succeeded})
        &&n.stage_sync_attempted&&n.stage_synced&&n.stage_content_verified&&n.stage_source_verified
        &&n.link_attempted&&n.link_succeeded&&n.slot_verified&&n.final_file_sync_attempted&&n.final_file_synced
        &&n.parent_sync_attempted&&n.parent_synced&&n.final_source_verified&&n.final_destination_verified
        &&n.final_membership_verified&&n.final_verified
        &&(if n.binding.source.length==0 {!n.cas_required&&!n.cas_open_attempted&&!n.cas_open_succeeded&&n.cas_identity.is_none()&&n.cas_reads.is_empty()}
            else {n.cas_required&&n.cas_open_attempted&&n.cas_open_succeeded&&n.cas_verified&&n.cas_identity.is_some()&&reads(&n.cas_reads,4)})
        &&reads(&n.source_reads,4)&&reads(&n.destination_reads,3)
        &&n.staged.as_ref().zip(n.published.as_ref()).is_some_and(|(a,b)|a.identity==b.identity&&a.identity!=n.binding.source.identity
            &&b.identity.0==n.binding.root.0&&b.identity.1!=0&&a.mount.is_some()&&a.mount==b.mount&&b.parent==n.binding.target_parent
            &&b.links==1&&b.logical_bytes==n.binding.source.length&&b.allocated_bytes.is_some_and(|v|v<=5*1024*1024))
        &&!n.stage_memberships_after.is_empty()&&!n.publish_memberships_after.is_empty()
        &&n.stage_memberships_after.iter().chain(&n.publish_memberships_after).all(|m|m.eof_observed&&m.stable)
}fn verify_prior(baseline: &Manifest, prior: &RenameObservationMap, tree: &AndroidRequestTree) -> Result<()> {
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
fn plan(baseline:Manifest,device:DeviceId,prior:RenameObservationMap,space:&SpaceId,entry_id:&EntryId,
    path:&PortablePath,destination:&PortablePath,expected:&SnapshotId,limits:&LocalLimits)->Result<AndroidFileCopyHistoryPlan> {
    baseline.validate()?;prior.validate(&baseline,limits.max_storage_entries)?;
    let count=baseline.entries.len().checked_add(1).ok_or(ReconcileError::Unstable)?;
    if &baseline.space_id!=space||&baseline.root()?!=expected||count>limits.max_scan_entries||count>limits.max_storage_entries||count>128 {
        return Err(ReconcileError::Invariant("copy exact baseline/inventory refused"));
    }
    let entry=baseline.entries.get(entry_id).ok_or(ReconcileError::Unstable)?;
    let f=entry.content.as_ref().ok_or(ReconcileError::Unstable)?;f.validate()?;
    if entry.path!=*path||entry.kind!=EntryKind::File||entry.metadata.is_some()||f.length>4*1024*1024||f.length>limits.max_file_bytes
        ||f.chunks.len()>limits.max_scan_chunks||baseline.tombstones.contains_key(entry_id)
        ||(f.length==0&&(!f.chunks.is_empty()||f.content_id!=ContentId::hash(b"")))
        ||(f.length>0&&(f.chunks.len()!=1||u64::from(f.chunks[0].length)!=f.length||f.chunks[0].content_id!=f.content_id))
        ||path.collision_key()==destination.collision_key()||baseline.entries.values().any(|e|e.path.collision_key()==destination.collision_key()) {
        return Err(ReconcileError::Invariant("copy requires distinct absent destination and existing single-chunk CAS source"));
    }
    let destination_entry_id=sync_extend_journal::android_copy_destination_entry_id(space,expected,entry_id,path,destination,&f.content_id)?;
    if baseline.entries.contains_key(&destination_entry_id)||baseline.tombstones.contains_key(&destination_entry_id)||&destination_entry_id==entry_id {
        return Err(ReconcileError::Invariant("copy deterministic destination ID collision"));
    }
    let mut copied=entry.clone();copied.entry_id=destination_entry_id.clone();copied.path=destination.clone();copied.metadata=None;
    let original_bytes=baseline.entries.values().filter_map(|e|e.content.as_ref()).try_fold(0u64,|n,f|n.checked_add(f.length))
        .ok_or(ReconcileError::Invariant("copy original content byte overflow"))?;
    let final_bytes=original_bytes.checked_add(f.length).ok_or(ReconcileError::Invariant("copy final content byte overflow"))?;
    let old_chunks=baseline.entries.values().filter_map(|e|e.content.as_ref()).try_fold(0usize,|n,f|n.checked_add(f.chunks.len()))
        .ok_or(ReconcileError::Invariant("copy original chunk count overflow"))?;
    let final_chunks=old_chunks.checked_add(f.chunks.len()).ok_or(ReconcileError::Invariant("copy final chunk count overflow"))?;
    if final_bytes>limits.max_scan_bytes||final_bytes>64*1024*1024||final_chunks>limits.max_scan_chunks {
        return Err(ReconcileError::ResourceLimit("copy final inventory bytes/chunks"));
    }
    let sequence=baseline.version_vector.get(&device).checked_add(1).ok_or(ReconcileError::Invariant("copy sequence overflow"))?;
    let timestamp=crate::now_ms()?;
    let operation=Operation::new(OperationPayload {format_version:FORMAT_VERSION,space_id:space.clone(),origin_device_id:device.clone(),
        origin_seq:sequence,causal:baseline.version_vector.clone(),change:Change::Put{entry:copied.clone()},created_at_ms:timestamp})?;
    let mut planned=baseline.clone();planned.entries.insert(destination_entry_id.clone(),copied);
    planned.version_vector.observe(device.clone(),sequence);planned.validate()?;
    Ok(AndroidFileCopyHistoryPlan {baseline,planned,operation,timestamp,original_device:device,prior,
        source_entry_id:entry_id.clone(),destination_entry_id,source_path:path.clone(),target_path:destination.clone()})
}
fn admitted(limits: &LocalLimits, deadline: Instant) -> bool {
    let remaining = deadline.saturating_duration_since(Instant::now());
    limits.validate().is_ok() && limits.max_storage_entries > 0
        && limits.max_storage_entries <= sync_extend_core_model::limits::MAX_ENTRIES
        && remaining > Duration::from_secs(5) && remaining <= Duration::from_secs(600)
}

pub fn copy_android_single_file(prefix: AndroidNativeResourcePrefix, space: &SpaceId,
    entry_id: &EntryId, path: &PortablePath, destination: &PortablePath, expected: &SnapshotId, limits: &LocalLimits, deadline: Instant)
    -> std::result::Result<AndroidSingleCopyClosed, AndroidSingleCopyFailure> {
    copy_android_single_file_checked(prefix, space, entry_id, path, destination, expected, limits, deadline, |_| Ok(()))
}
/// The authenticated gateway supplies its existing manifest conditions and
/// lock admission. Both calls see this owner's actual unchanged SQL baseline.
/// A refused status is retained with the original graph and close terminal.
#[allow(clippy::too_many_arguments)]
pub fn copy_android_single_file_checked(prefix: AndroidNativeResourcePrefix, space: &SpaceId,
    entry_id: &EntryId, path: &PortablePath, destination: &PortablePath, expected: &SnapshotId, limits: &LocalLimits, deadline: Instant,
    mut admit: impl FnMut(&Manifest) -> std::result::Result<(), u16>)
    -> std::result::Result<AndroidSingleCopyClosed, AndroidSingleCopyFailure> {
    run(CustodyRoot::new(Some(prefix)), space, entry_id, path, destination, expected, limits, deadline, &mut admit)
}
pub fn copy_android_file_once(space: &SpaceId, entry_id: &EntryId, path: &PortablePath, destination: &PortablePath,
    expected: &SnapshotId, limits: &LocalLimits, deadline: Instant)
    -> std::result::Result<AndroidSingleCopyClosed, AndroidSingleCopyFailure> {
    let mut root = CustodyRoot::new(None);
    if !admitted(limits, deadline) {
        return Err(root.fail(ReconcileError::Invariant("copy original finite budget"), deadline));
    }
    root.0.phase = "prefix";
    let parent = destination.parent();
    match AndroidNativeResourcePrefix::acquire(std::path::Path::new(parent.as_ref().map_or("", |p| p.as_str()))) {
        Ok(prefix) => root.0.prefix = Some(prefix),
        Err(failure) => {
            root.0.prefix_terminal = Some(match failure.close_file_copy_retaining(deadline) {
                Ok(closed) => PrefixTerminal::Closed(closed), Err(failure) => PrefixTerminal::Failed(failure),
            });
            root.0.error_from_terminal = true;
            return Err(root.fail(ReconcileError::Invariant("copy prefix acquisition failed"), deadline));
        }
    }
    run(root, space, entry_id, path, destination, expected, limits, deadline, &mut |_| Ok(()))
}
#[allow(clippy::too_many_arguments)]
fn run(mut root: CustodyRoot, space: &SpaceId, entry_id: &EntryId, path: &PortablePath, destination: &PortablePath, expected: &SnapshotId,
    limits: &LocalLimits, deadline: Instant,
    admit: &mut impl FnMut(&Manifest) -> std::result::Result<(), u16>)
    -> std::result::Result<AndroidSingleCopyClosed, AndroidSingleCopyFailure> {
    if !admitted(limits, deadline) || root.0.prefix.as_ref().expect("owned prefix").request_target_parent()
        != destination.parent().as_ref().map_or("", |p| p.as_str()) {
        return Err(root.fail(ReconcileError::Invariant("copy original finite admission"), deadline));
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
        return Err(root.fail(ReconcileError::ResourceLimit("copy native inventory"), deadline));
    }
    let selected = match tree.entries.iter().find(|e| e.path == path.as_str()).cloned() {
        Some(entry) if !entry.directory && entry.length <= 4*1024*1024 && entry.content.is_some() => entry,
        Some(_) => { root.0.status=405; return Err(root.fail(ReconcileError::Invariant("copy ordinary file required"), deadline)); }
        None => { root.0.status=404; return Err(root.fail(ReconcileError::Invariant("copy target absent"), deadline)); }
    };
    if let Err(error) = fence(work_end) { return Err(root.fail(error.into(), deadline)); }
    root.0.phase = "original_graph";
    let component = destination.as_str().rsplit('/').next().expect("portable target component");
    match AndroidJournalOriginals::acquire_with_file_copy(
        root.0.prefix.take().expect("owned prefix"), &selected, component, deadline) {
        Ok(graph) => root.0.graph = Some(graph),
        Err(failure) => {
            root.0.native_terminal = Some(failure.close_file_copy_retaining());
            root.0.error_from_terminal = true;
            return Err(root.fail(ReconcileError::Invariant("copy original acquisition failed"), deadline));
        }
    }
    // These consuming native owners retain themselves on unwind. Every
    // returned error is immediately rooted before any deadline/output tail.
    if let Err(error) = fence(work_end) { return Err(root.fail(error.into(), deadline)); }
    root.0.phase = "sqlite";
    match AndroidJournalSqlite::open(root.0.graph.take().expect("owned original graph")) {
        Ok(sqlite) => root.0.sqlite = Some(sqlite),
        Err(failure) => {
            root.0.native_terminal = Some(failure.close_file_copy_retaining());
            root.0.error_from_terminal = true;
            return Err(root.fail(ReconcileError::Invariant("copy SQLite open failed"), deadline));
        }
    }
    if let Err(error) = fence(work_end) { return Err(root.fail(error.into(), deadline)); }
    root.0.phase = "journal";
    match AndroidFileCopyJournal::prepare(root.0.sqlite.take().expect("owned original SQLite"), limits.max_storage_entries, deadline) {
        Ok(owner) => root.0.journal = Some(owner),
        Err(failure) => {
            root.0.terminal = Some(failure.close_retaining());
            root.0.error_from_terminal = true;
            return Err(root.fail(ReconcileError::Invariant("copy Journal preparation failed"), deadline));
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
            return Err(ReconcileError::Invariant("copy original manifest condition refused"));
        }
        if &baseline.root()? != expected || baseline.entries.get(entry_id).is_none_or(|e| e.path != *path) {
            custody.status=412;
            return Err(ReconcileError::Invariant("copy expected snapshot or entry binding differs"));
        }
        custody.plan = Some(plan(baseline.clone(), device.clone(), prior.clone(), space, entry_id, path, destination, expected, limits)?);
        // Repeat the complete SQL generation after planning, before intent or
        // native effects. No map entry for a future inode is ever created here.
        custody.second_baseline = Some(custody.journal.as_mut().expect("owned Journal").read_baseline(space)?);
        if custody.second_baseline.as_ref() != custody.baseline.as_ref() {
            return Err(ReconcileError::Unstable);
        }
        if let Err(status) = admit(&custody.plan.as_ref().expect("original plan").baseline) {
            custody.status = if (400..=599).contains(&status) { status } else { 503 };
            return Err(ReconcileError::Invariant("copy final original manifest condition refused"));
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
    let complete = progress.reservation == AndroidFileCopySqlOutcome::Confirmed
        && progress.phase_outcomes == [AndroidFileCopySqlOutcome::Confirmed; 4]
        && progress.history == AndroidFileCopySqlOutcome::Confirmed && progress.postcommit_verified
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
        Ok(AndroidSingleCopyClosed { root })
    } else {
        root.0.error_from_terminal = true;
        Err(root.fail(ReconcileError::Invariant("copy original completion incomplete"), deadline))
    }
}
