//! One existing-file REPLACE on the caller's authenticated, same-thread graph.
//! No ordinary LocalSpace, reconstructed issuer, retry or native Ready escape.
use crate::{ReconcileError, Result, WebDavCommit};
use std::{io::{self, Read}, time::{Duration, Instant}};
use sync_extend_core_model::{ContentId, SpaceId, PortablePath, Manifest, EntryKind,
    FileManifest, ChunkRef, Change, Operation, OperationPayload, FORMAT_VERSION,
    limits::LocalLimits, persisted_rename::RenameObservationMap};
use sync_extend_journal::{AndroidOriginalJournal, AndroidOriginalJournalFailure,
    AndroidReplacementProgress, AndroidReplacementClose, AndroidReplacementFailure,
    AndroidHistorySqlOutcome};
use sync_extend_platform_fs::{AndroidNativeResourcePrefix, AndroidNativeResourceCloseFailure,
    AndroidJournalOriginals, AndroidJournalSqlite, AndroidJournalSqliteFailure, AndroidJournalSqliteClosed,
    AndroidRequestTree, AndroidCasPublicationFacts, ClosedUnixOriginalResources, UnixOriginalCloseAttempt};

#[derive(Debug, Default)]
pub struct AndroidSingleReplaceFacts {
    pub body_verified: bool,
    pub existing_cas_verified: bool,
    pub cas_stage_attempted: bool,
    pub cas_stage_completed: bool,
    pub cas_publication: AndroidCasPublicationFacts,
    pub progress: Option<AndroidReplacementProgress>,
}
/// Each value retains the real original close result, including failed owners.
pub enum AndroidSingleReplaceCustody {
    PrefixClosed(ClosedUnixOriginalResources),
    PrefixFailed(AndroidNativeResourceCloseFailure),
    SqliteFailed(AndroidJournalSqliteFailure),
    JournalFailed(AndroidOriginalJournalFailure),
    JournalClosed(AndroidJournalSqliteClosed),
    Replacement(AndroidReplacementClose),
}
impl std::fmt::Debug for AndroidSingleReplaceCustody {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("AndroidSingleReplaceCustody").field("actual_closed", &self.actual_closed()).finish()
    }
}
impl AndroidSingleReplaceCustody {
    fn actual_closed(&self) -> bool {
        match self {
            Self::PrefixClosed(_) | Self::JournalClosed(_) => true,
            Self::JournalFailed(failure) => failure.actual_closed_originals().is_some(),
            Self::Replacement(terminal) => terminal.actual_closed_originals().is_some(),
            _ => false,
        }
    }
}
#[derive(Debug)]
#[must_use = "retain every original partial effect, receipt and close failure"]
pub struct AndroidSingleReplaceFailure {
    pub status: u16,
    pub phase: &'static str,
    pub error: ReconcileError,
    pub facts: AndroidSingleReplaceFacts,
    pub committed: Option<WebDavCommit>,
    pub custody: AndroidSingleReplaceCustody,
}
impl AndroidSingleReplaceFailure {
    pub fn actual_originals_closed(&self) -> bool { self.custody.actual_closed() }
}
#[must_use = "keep the actual replacement receipt and closed original graph"]
pub struct AndroidSingleReplaceClosed {
    pub committed: WebDavCommit,
    pub facts: AndroidSingleReplaceFacts,
    pub originals: AndroidReplacementClose,
}
impl std::fmt::Debug for AndroidSingleReplaceClosed {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("AndroidSingleReplaceClosed").field("committed", &self.committed)
            .field("facts", &self.facts).finish()
    }
}
fn prefix_failure(prefix: AndroidNativeResourcePrefix, error: ReconcileError,
    phase: &'static str, status: u16, facts: AndroidSingleReplaceFacts) -> AndroidSingleReplaceFailure {
    let (status, custody) = match prefix.close_retaining() {
        Ok(closed) => (status, AndroidSingleReplaceCustody::PrefixClosed(closed)),
        Err(failure) => (503, AndroidSingleReplaceCustody::PrefixFailed(failure)),
    };
    AndroidSingleReplaceFailure { status, phase, error, facts, committed: None, custody }
}

/// Compare the entire real SQL prior against every captured native original.
/// The map is descriptive; only the prefix's retained originals grant IO.
fn verify_prior(baseline: &Manifest, prior: &RenameObservationMap, tree: &AndroidRequestTree) -> Result<()> {
    prior.validate(baseline, 128)?;
    if baseline.entries.len() != tree.entries.len() || tree.entries.len() > 128
        || prior.scope.local_root_identity != ContentId::hash(format!("inode:{}:{}", tree.root.0, tree.root.1).as_bytes())
        || prior.scope.platform_epoch != ContentId::hash(format!("android-original-request-namespace:{}:{}", tree.namespace.0, tree.namespace.1).as_bytes()) {
        return Err(ReconcileError::Unstable);
    }
    for entry in baseline.entries.values() {
        if entry.metadata.is_some() {
            return Err(ReconcileError::Invariant("Android REPLACE metadata projection unavailable"));
        }
        let native = tree.entries.iter().find(|actual| actual.path == entry.path.as_str()).ok_or(ReconcileError::Unstable)?;
        let record = prior.entries.iter().find(|record| record.entry_id == entry.entry_id).ok_or(ReconcileError::Unstable)?;
        if (entry.kind == EntryKind::Directory) != native.directory
            || record.observed.physical_identity != ContentId::hash(format!("inode:{}:{}", native.identity.0, native.identity.1).as_bytes())
            || (entry.kind == EntryKind::File && !record.observed.single_link) || record.observed.local_metadata.is_some()
            || match &entry.content {
                Some(content) => native.content.as_deref() != Some(content.content_id.as_str()) || native.length != content.length,
                None => native.content.is_some(),
            } {
            return Err(ReconcileError::Unstable);
        }
    }
    Ok(())
}
fn inventory_within_limits(tree: &AndroidRequestTree, old_length: u64, length: u32, limits: &LocalLimits) -> bool {
    if tree.entries.len() > 128 || tree.entries.len() > limits.max_scan_entries
        || tree.entries.len() > limits.max_storage_entries
        || tree.entries.iter().filter(|entry| !entry.directory).count() > limits.max_scan_chunks {
        return false;
    }
    let Some(total) = tree.entries.iter().try_fold(0u64, |total, entry| total.checked_add(entry.length)) else { return false; };
    let Some(planned) = total.checked_sub(old_length).and_then(|remaining| remaining.checked_add(u64::from(length))) else { return false; };
    total <= limits.max_scan_bytes && planned <= limits.max_scan_bytes && planned <= 64*1024*1024
}
fn committed(terminal: &AndroidReplacementClose) -> Option<WebDavCommit> {
    let progress = terminal.progress();
    if progress.history != AndroidHistorySqlOutcome::Confirmed { return None; }
    Some(WebDavCommit { transaction_id: progress.generation?,
        snapshot_id: terminal.history_receipt()?.snapshot().clone(),
        local_committed: true, remote_backup_complete: false })
}
fn replacement_failure(mut failure: AndroidReplacementFailure, phase: &'static str,
    mut facts: AndroidSingleReplaceFacts) -> AndroidSingleReplaceFailure {
    // Preserve the actual Journal error as source in both the caller and the
    // original owner, before consuming the one permitted close/observation.
    let original = std::mem::replace(&mut failure.error,
        sync_extend_journal::JournalError::Invariant("shared original replacement error slot"));
    let (reported, retained) = UnixOriginalCloseAttempt::share_error(io::Error::other(original));
    failure.error = retained.into();
    let terminal = failure.close_retaining();
    facts.progress = Some(terminal.progress());
    let committed = committed(&terminal);
    AndroidSingleReplaceFailure { status: 503, phase, error: reported.into(), facts, committed,
        custody: AndroidSingleReplaceCustody::Replacement(terminal) }
}

/// The trusted caller authenticates and authorizes first. Conditions are
/// evaluated against the actual original SQL generation before CAS effects and
/// again before consuming the business owner. One body, one old ID, one plan,
/// one original absolute6..600s deadline including explicit original close.
#[allow(clippy::too_many_arguments)]
pub fn replace_android_single_file(mut prefix: AndroidNativeResourcePrefix, reader: &mut impl Read,
    space: &SpaceId, path: &PortablePath, length: u32, limits: &LocalLimits, deadline: Instant,
    mut admit: impl FnMut(&Manifest) -> std::result::Result<(), u16>)
    -> std::result::Result<AndroidSingleReplaceClosed, AndroidSingleReplaceFailure> {
    let mut facts = AndroidSingleReplaceFacts::default();
    let maximum = limits.max_storage_entries;
    let remaining = deadline.checked_duration_since(Instant::now()).unwrap_or_default();
    if limits.validate().is_err() || !(1..=4*1024*1024).contains(&length)
        || u64::from(length) > limits.max_file_bytes || u64::from(length) > limits.max_staging_bytes
        || u64::from(length).saturating_mul(17).saturating_add(32) > limits.max_internal_worktree_bytes
        || prefix.request_target_parent() != path.parent().as_ref().map_or("", |parent| parent.as_str())
        || maximum == 0 || maximum > sync_extend_core_model::limits::MAX_ENTRIES
        || remaining <= Duration::from_secs(5) || remaining > Duration::from_secs(600) {
        return Err(prefix_failure(prefix, ReconcileError::Invariant("Android REPLACE original budget"), "admission", 413, facts));
    }
    let work_end = deadline.checked_sub(Duration::from_secs(5)).expect("admitted original reserve");
    let before = match prefix.capture_request_tree(work_end) {
        Ok(value) => value, Err(error) => return Err(prefix_failure(prefix, error.into(), "native_baseline", 503, facts)),
    };
    let selected = match before.entries.iter().find(|entry| entry.path == path.as_str()) {
        Some(entry) if !entry.directory => entry.clone(),
        Some(_) => return Err(prefix_failure(prefix, ReconcileError::Invariant("Android REPLACE file required"), "native_target", 405, facts)),
        None => return Err(prefix_failure(prefix, ReconcileError::Invariant("Android REPLACE existing target required"), "native_target", 409, facts)),
    };
    if !inventory_within_limits(&before, selected.length, length, limits) {
        return Err(prefix_failure(prefix, ReconcileError::ResourceLimit("Android REPLACE finite native inventory"), "native_limits", 507, facts));
    }
    let upload = match prefix.receive_upload(reader, length, work_end) {
        Ok(value) => value, Err(error) => {
            let status = if error.kind() == io::ErrorKind::UnexpectedEof { 400 } else { 503 };
            return Err(prefix_failure(prefix, error.into(), "body", status, facts));
        }
    };
    facts.body_verified = true;
    match prefix.capture_request_tree(work_end) {
        Ok(after) if after == before => {},
        Ok(_) => return Err(prefix_failure(prefix, ReconcileError::Unstable, "native_baseline_after_body", 409, facts)),
        Err(error) => return Err(prefix_failure(prefix, error.into(), "native_baseline_after_body", 503, facts)),
    }
    let graph = match AndroidJournalOriginals::acquire_with_cas_publication(prefix, upload.content_id(), length) {
        Ok(value) => value, Err(mut failure) => {
            let (reported, retained) = UnixOriginalCloseAttempt::share_error(std::mem::replace(&mut failure.error,
                io::Error::other("shared original acquisition error slot")));
            failure.error = retained;
            let custody = match failure.close_retaining() {
                Ok(closed) => AndroidSingleReplaceCustody::PrefixClosed(closed),
                Err(failure) => AndroidSingleReplaceCustody::PrefixFailed(failure),
            };
            return Err(AndroidSingleReplaceFailure { status: 503, phase: "original_graph", error: reported.into(),
                facts, committed: None, custody });
        }
    };
    let sqlite = match AndroidJournalSqlite::open(graph) {
        Ok(value) => value, Err(mut failure) => {
            let (reported, retained) = UnixOriginalCloseAttempt::share_error(std::mem::replace(&mut failure.first_error,
                io::Error::other("shared original SQLite error slot")));
            failure.first_error = retained;
            return Err(AndroidSingleReplaceFailure { status: 503, phase: "original_sqlite", error: reported.into(), facts,
                committed: None, custody: AndroidSingleReplaceCustody::SqliteFailed(failure.close_children_retaining()) });
        }
    };
    let mut owner = match AndroidOriginalJournal::prepare(sqlite, maximum, deadline) {
        Ok(value) => value, Err(mut failure) => {
            let original = std::mem::replace(&mut failure.first_error,
                sync_extend_journal::JournalError::Invariant("shared original business error slot"));
            let (reported, retained) = UnixOriginalCloseAttempt::share_error(io::Error::other(original));
            failure.first_error = retained.into();
            return Err(AndroidSingleReplaceFailure { status: 503, phase: "original_business", error: reported.into(), facts,
                committed: None, custody: AndroidSingleReplaceCustody::JournalFailed(failure.close_children_retaining()) });
        }
    };
    let mut phase = "baseline";
    let mut status = 503;
    let work = (|| -> Result<_> {
        let (baseline, device, prior) = owner.read_replacement_baseline(space)?;
        verify_prior(&baseline, &prior, &before)?;
        phase = "http_preconditions";
        if let Err(code) = admit(&baseline) { status = code; return Err(ReconcileError::Invariant("Android REPLACE request precondition refused")); }
        let old = baseline.entries.values().find(|entry| entry.path == *path)
            .ok_or(ReconcileError::Invariant("Android REPLACE SQL existing target absent"))?;
        if old.kind != EntryKind::File || old.metadata.is_some()
            || baseline.entries.values().any(|entry| entry.entry_id != old.entry_id && entry.path.collision_key() == path.collision_key()) {
            status = 409; return Err(ReconcileError::Invariant("Android REPLACE exact existing file required"));
        }
        let content_id: ContentId = upload.content_id().parse()?;
        let content = FileManifest { format_version: FORMAT_VERSION, chunking: "fastcdc-2020-v1".into(),
            hash_algorithm: "blake3".into(), compression: "none".into(), content_id: content_id.clone(),
            length: u64::from(length), chunks: vec![ChunkRef { content_id: content_id.clone(), length }] };
        content.validate()?;
        if old.content.as_ref().is_some_and(|previous| previous.content_id == content_id) {
            status = 409; return Err(ReconcileError::Invariant("Android REPLACE unchanged content refused"));
        }
        let mut entry = old.clone(); entry.content = Some(content);
        let sequence = baseline.version_vector.get(&device).checked_add(1)
            .ok_or(ReconcileError::Invariant("Android REPLACE sequence overflow"))?;
        let timestamp = crate::now_ms()?;
        let operation = Operation::new(OperationPayload { format_version: FORMAT_VERSION, space_id: space.clone(),
            origin_device_id: device.clone(), origin_seq: sequence, causal: baseline.version_vector.clone(),
            change: Change::Put { entry: entry.clone() }, created_at_ms: timestamp })?;
        let mut planned = baseline.clone(); planned.entries.insert(old.entry_id.clone(), entry.clone());
        planned.version_vector.observe(device.clone(), sequence); planned.validate()?;
        let mut observations = prior.clone(); observations.scope.prior_snapshot = planned.root()?;
        let target = observations.entries.iter_mut().find(|record| record.entry_id == old.entry_id)
            .ok_or(ReconcileError::Unstable)?;
        target.observed.content = entry.content;
        target.observed.physical_identity = ContentId::hash(b"unpublished Android REPLACE planned placeholder");
        observations.validate(&planned, 128)?;
        if owner.read_replacement_baseline(space)? != (baseline.clone(), device.clone(), prior.clone()) { return Err(ReconcileError::Unstable); }
        if let Err(code) = admit(&baseline) { status = code; return Err(ReconcileError::Invariant("Android REPLACE final pre-CAS condition refused")); }
        phase = "cas"; status = 503;
        match owner.read_cas_object(&content_id)? {
            Some(bytes) => {
                if bytes != upload.bytes() { return Err(ReconcileError::Unstable); }
                facts.existing_cas_verified = true;
            }
            None => {
                facts.cas_stage_attempted = true;
                match owner.stage_cas_object(&content_id, upload.bytes()) {
                    Ok(_) => facts.cas_stage_completed = true,
                    Err(failure) => { facts.cas_stage_completed = failure.completed_stage.is_some(); return Err(failure.error.into()); }
                }
                match owner.publish_cas_object(&content_id) {
                    Ok(_) => facts.cas_publication = AndroidCasPublicationFacts { link_call_attempted: true, link_call_succeeded: true,
                        slot_verified: true, parent_synced: true, content_verified: true },
                    Err(failure) => { facts.cas_publication = failure.facts; return Err(failure.error.into()); }
                }
                if owner.read_cas_object(&content_id)?.as_deref() != Some(upload.bytes()) { return Err(ReconcileError::Unstable); }
            }
        }
        phase = "final_conditions";
        if owner.read_replacement_baseline(space)? != (baseline.clone(), device, prior) { return Err(ReconcileError::Unstable); }
        if let Err(code) = admit(&baseline) { status = code; return Err(ReconcileError::Invariant("Android REPLACE final condition refused")); }
        if Instant::now() >= work_end { return Err(ReconcileError::Invariant("Android REPLACE original work deadline")); }
        Ok((baseline, planned, operation, timestamp, observations))
    })();
    let (baseline, planned, operation, timestamp, observations) = match work {
        Ok(plan) => plan, Err(error) => {
            if facts.cas_stage_attempted || facts.cas_publication.link_call_attempted { status = 503; }
            let custody = match owner.close_retaining() {
                Ok(closed) => AndroidSingleReplaceCustody::JournalClosed(closed),
                Err(failure) => { status = 503; AndroidSingleReplaceCustody::JournalFailed(failure) },
            };
            if Instant::now() >= deadline { status = 503; }
            return Err(AndroidSingleReplaceFailure { status, phase, error, facts, committed: None, custody });
        }
    };
    let component = path.as_str().rsplit('/').next().expect("nonempty portable target");
    let pending = match owner.retain_replacement_pending(component, &selected, &baseline, &planned,
        &[operation], timestamp, &observations, path) {
        Ok(pending) => pending, Err(failure) => return Err(replacement_failure(failure, "retained_pending", facts)),
    };
    let terminal = match pending.complete_and_close() {
        Ok(terminal) => terminal, Err(failure) => return Err(replacement_failure(failure, "completion", facts)),
    };
    let progress = terminal.progress();
    let receipt_matches = match (baseline.root(), planned.root(), terminal.history_receipt()) {
        (Ok(before), Ok(after), Some(receipt)) => receipt.baseline() == Some(&before) && receipt.snapshot() == &after,
        _ => false,
    };
    let result = committed(&terminal);
    let successful = progress.completed && progress.native_final_verified && progress.history_readback
        && progress.history == AndroidHistorySqlOutcome::Confirmed && progress.originals_closed
        && terminal.actual_closed_originals().is_some() && terminal.phase_chain().is_some() && receipt_matches
        && terminal.first_error().is_none() && terminal.later_errors().is_empty() && terminal.omitted_errors() == 0
        && Instant::now() < deadline;
    facts.progress = Some(progress);
    match result {
        Some(result) if successful => Ok(AndroidSingleReplaceClosed { committed: result, facts, originals: terminal }),
        committed => Err(AndroidSingleReplaceFailure { status: 503, phase: "completion_terminal",
            error: ReconcileError::Invariant("Android REPLACE original completion/receipt/close incomplete"),
            facts, committed, custody: AndroidSingleReplaceCustody::Replacement(terminal) }),
    }
}

// Fresh process inspection is deliberately separate from same-owner PUT.
// It observes quiescent business SQL only; VFS acquire/reserve/SHM/close may
// perform their existing native bookkeeping. No historical payload is changed.
type InspectionProjection=(Option<sync_extend_journal::OriginalLocalHistoryAttemptDiagnostic>,u32,Option<u32>);
#[derive(Debug,Default)]
struct InspectionOutputFailures { first:Option<io::Error>,later:Vec<io::Error>,omitted:usize }
impl InspectionOutputFailures {
    fn retain(&mut self,error:io::Error) {
        if self.first.is_none(){self.first=Some(error)}
        else if self.later.len()<4{self.later.push(error)}else{std::mem::forget(error);self.omitted=self.omitted.saturating_add(1)}
    }
}
#[must_use="retain the fresh inspection terminal through bounded output and flush"]
pub struct AndroidReplacementInspectionClosed {
    observation:InspectionProjection,
    originals:AndroidJournalSqliteClosed,
    output:InspectionOutputFailures,
}
#[must_use="retain original observation/error/partial fresh graph custody; do not retry"]
pub struct AndroidReplacementInspectionFailure {
    pub error:io::Error,
    phase:&'static str,
    hot_journal:bool,
    observation:Option<InspectionProjection>,
    custody:Option<AndroidSingleReplaceCustody>,
    output:InspectionOutputFailures,
}
fn inspection_summary(observation:Option<&InspectionProjection>,phase:&str,hot:bool,
    closed:bool,failed:bool,output:&InspectionOutputFailures)->serde_json::Value {
    let status=if hot{"HOT_JOURNAL_RECOVERY_REQUIRED"}else if phase=="scope_mismatch"{"SCOPE_MISMATCH"}else if failed{"INSPECTION_REFUSED_OR_TERMINAL_UNKNOWN"}
        else if observation.is_some_and(|v|v.0.is_none()){"NO_MATCHING_PENDING_OBSERVED"}else{"PENDING_OBSERVATION_ONLY"};
    let purpose=match observation.and_then(|v|v.2){Some(2)=>"ANDROID_REPLACE_PHASE_PREFIX_OBSERVED",
        Some(1)=>"LEGACY_V2_PHASE_PREFIX",_=>"UNKNOWN"};
    serde_json::json!({"status":status,"phase":phase,"fresh_originals_closed":closed,
        "observation_captured":observation.is_some(),"pending":observation.and_then(|v|v.0.as_ref()),
        "persisted_phase_count":observation.map(|v|v.1),"persisted_phase_version":observation.and_then(|v|v.2),
        "stored_change":if observation.is_some_and(|v|v.0.is_some()){Some("REPLACE")}else{None},
        "android_phase_purpose":purpose,"native_slot_evidence":"UNOBSERVED","historical_outcome":"UNKNOWN",
        "restart_adoption_available":false,"mutation_authority":false,"cleanup_authority":false,
        "business_sql_written":false,"historical_payload_recovery_performed":false,
        "fresh_VFS_bookkeeping_may_write":true,"hot_sidecar_index_and_bytes":"UNAVAILABLE",
        "output_error_retained":output.first.is_some(),"later_output_errors":output.later.len(),
        "omitted_output_errors":output.omitted})
}
impl AndroidReplacementInspectionClosed {
    pub fn summary(&self)->serde_json::Value {
        inspection_summary(Some(&self.observation),"fresh_closed",false,true,self.output.first.is_some(),&self.output)
    }
    pub fn retain_output_failure(mut self,error:io::Error)->Self {self.output.retain(error);self}
    pub fn actual_closed_originals(&self)->&AndroidJournalSqliteClosed {&self.originals}
    pub fn output_error(&self)->Option<&io::Error>{self.output.first.as_ref()}
    pub fn later_output_errors(&self)->&[io::Error]{&self.output.later}
}
impl AndroidReplacementInspectionFailure {
    pub fn summary(&self)->serde_json::Value {
        inspection_summary(self.observation.as_ref(),self.phase,self.hot_journal,
            self.custody.as_ref().is_some_and(AndroidSingleReplaceCustody::actual_closed),true,&self.output)
    }
    pub fn retain_output_failure(mut self,error:io::Error)->Self {self.output.retain(error);self}
    pub fn original_custody(&self)->Option<&AndroidSingleReplaceCustody>{self.custody.as_ref()}
    pub fn output_error(&self)->Option<&io::Error>{self.output.first.as_ref()}
    pub fn later_output_errors(&self)->&[io::Error]{&self.output.later}
}
fn inspect_failure(error:io::Error,phase:&'static str,hot_journal:bool,
    observation:Option<InspectionProjection>,custody:Option<AndroidSingleReplaceCustody>)->AndroidReplacementInspectionFailure {
    AndroidReplacementInspectionFailure{error,phase,hot_journal,observation,custody,output:Default::default()}
}

/// One explicit fresh process diagnostic on the existing provisioned root.
/// This never adopts persisted JSON into an issuer or calls prepare/PUT/history.
/// NO_MATCHING_PENDING_OBSERVED is a successful observation, not completion.
pub fn inspect_android_replacement_pending(space:&SpaceId,attempt:&sync_extend_core_model::EntryId,
    intent_digest:&ContentId,path:&PortablePath,limits:&LocalLimits,deadline:Instant)
    ->std::result::Result<AndroidReplacementInspectionClosed,AndroidReplacementInspectionFailure> {
    let remaining=deadline.saturating_duration_since(Instant::now());
    if limits.validate().is_err() || limits.max_storage_entries==0
        || limits.max_storage_entries>sync_extend_core_model::limits::MAX_ENTRIES
        || remaining<=Duration::from_secs(5) || remaining>Duration::from_secs(600) {
        return Err(inspect_failure(io::Error::new(io::ErrorKind::InvalidInput,"fresh inspection finite bounds"),
            "admission",false,None,None));
    }
    let parent=path.parent();
    let prefix=match AndroidNativeResourcePrefix::acquire(std::path::Path::new(parent.as_ref().map_or("",|p|p.as_str()))) {
        Ok(prefix)=>prefix,Err(mut failure)=>{
            let (error,retained)=UnixOriginalCloseAttempt::share_error(std::mem::replace(&mut failure.error,
                io::Error::other("shared fresh inspection acquisition error")));
            failure.error=retained;
            let custody=match failure.close_retaining(){Ok(closed)=>AndroidSingleReplaceCustody::PrefixClosed(closed),
                Err(failure)=>AndroidSingleReplaceCustody::PrefixFailed(failure)};
            return Err(inspect_failure(error,"fresh_prefix",false,None,Some(custody)));
        }
    };
    if deadline.saturating_duration_since(Instant::now())<=Duration::from_secs(5) {
        let custody=match prefix.close_retaining(){Ok(closed)=>AndroidSingleReplaceCustody::PrefixClosed(closed),
            Err(failure)=>AndroidSingleReplaceCustody::PrefixFailed(failure)};
        return Err(inspect_failure(io::Error::new(io::ErrorKind::TimedOut,"fresh prefix exhausted original work deadline"),
            "fresh_prefix_deadline",false,None,Some(custody)));
    }
    let graph=match AndroidJournalOriginals::acquire(prefix) {
        Ok(graph)=>graph,Err(mut failure)=>{
            // Capture the existing typed cause BEFORE consuming the original graph.
            let hot=failure.requires_hot_journal_recovery();
            let (error,retained)=UnixOriginalCloseAttempt::share_error(std::mem::replace(&mut failure.error,
                io::Error::other("shared fresh inspection Journal acquisition error")));
            failure.error=retained;
            let custody=match failure.close_retaining(){Ok(closed)=>AndroidSingleReplaceCustody::PrefixClosed(closed),
                Err(failure)=>AndroidSingleReplaceCustody::PrefixFailed(failure)};
            return Err(inspect_failure(error,"fresh_journal",hot,None,Some(custody)));
        }
    };
    if deadline.saturating_duration_since(Instant::now())<=Duration::from_secs(5) {
        let custody=match graph.close_retaining(){Ok(closed)=>AndroidSingleReplaceCustody::PrefixClosed(closed),
            Err(failure)=>AndroidSingleReplaceCustody::PrefixFailed(failure)};
        return Err(inspect_failure(io::Error::new(io::ErrorKind::TimedOut,"fresh Journal exhausted original work deadline"),
            "fresh_journal_deadline",false,None,Some(custody)));
    }
    let mut sqlite=match AndroidJournalSqlite::open(graph) {
        Ok(sqlite)=>sqlite,Err(mut failure)=>{
            let (error,retained)=UnixOriginalCloseAttempt::share_error(std::mem::replace(&mut failure.first_error,
                io::Error::other("shared fresh inspection SQLite open error")));
            failure.first_error=retained;
            return Err(inspect_failure(error,"fresh_sqlite",false,None,
                Some(AndroidSingleReplaceCustody::SqliteFailed(failure.close_children_retaining()))));
        }
    };
    let mut observation=None;let mut scope_mismatch=false;
    let work=if deadline.saturating_duration_since(Instant::now())<=Duration::from_secs(5) {
        Err(sync_extend_journal::JournalError::Io(io::Error::new(io::ErrorKind::TimedOut,
            "fresh SQLite exhausted original work deadline")))
    } else {AndroidOriginalJournal::inspect_replacement_pending_on_original(&mut sqlite,space,attempt,
        intent_digest,path,limits.max_storage_entries,deadline,&mut observation,&mut scope_mismatch)};
    // Exactly one terminal attempt, even after a poisoned read/tail. The failure
    // owns every retained original and is never fed back into close again.
    let terminal=sqlite.close_retaining();
    match (work,terminal) {
        (Ok(()),Ok(originals)) if observation.is_some() && Instant::now()<deadline=>
            Ok(AndroidReplacementInspectionClosed{observation:observation.expect("captured real pair"),originals,output:Default::default()}),
        (work,terminal)=>{
            let mut first=work.err().map(io::Error::other);
            let custody=match terminal {Ok(closed)=>AndroidSingleReplaceCustody::JournalClosed(closed),
                Err(mut failure)=>{
                    if first.is_none() {
                        let (reported,retained)=UnixOriginalCloseAttempt::share_error(std::mem::replace(
                            &mut failure.first_error,io::Error::other("shared fresh inspection close error")));
                        failure.first_error=retained;first=Some(reported);
                    }
                    AndroidSingleReplaceCustody::SqliteFailed(failure)
                }};
            let error=first.unwrap_or_else(||io::Error::new(io::ErrorKind::TimedOut,"fresh inspection terminal/deadline incomplete"));
            Err(inspect_failure(error,if scope_mismatch{"scope_mismatch"}else{"observation_or_close"},false,observation,Some(custody)))
        }
    }
}

// Fresh native observations are a separate explicit route. The accepted SQL-only
// inspection entry above never reads worktree, backup or scratch payloads.
#[must_use="retain this fresh native observation terminal through its sole output"]
pub struct AndroidReplacementNativeObservationClosed {
    observation:serde_json::Value,
    originals:AndroidJournalSqliteClosed,
    output:InspectionOutputFailures,
}
#[must_use="retain real first error, captured facts and partial original graph; never retry"]
pub struct AndroidReplacementNativeObservationFailure {
    pub error:io::Error,
    phase:&'static str,
    hot_journal:bool,
    observation:Option<serde_json::Value>,
    custody:Option<AndroidSingleReplaceCustody>,
    output:InspectionOutputFailures,
}
fn native_observe_summary(observation:Option<&serde_json::Value>,phase:&str,hot:bool,
    closed:bool,failed:bool,output:&InspectionOutputFailures)->serde_json::Value {
    let no_match=observation.is_some_and(|value|value.get("pending").is_some_and(serde_json::Value::is_null));
    let stable=!failed && observation.is_some_and(|value|value.get("native_slots_stable").and_then(serde_json::Value::as_bool)==Some(true));
    let status=if hot {"HOT_JOURNAL_RECOVERY_REQUIRED"}
        else if phase=="scope_mismatch" {"SCOPE_MISMATCH"}
        else if failed {"NATIVE_OBSERVATION_REFUSED_OR_TERMINAL_UNKNOWN"}
        else if no_match {"NO_MATCHING_PENDING_OBSERVED"} else {"NATIVE_OBSERVATION_ONLY"};
    serde_json::json!({"format_version":1,"status":status,"phase":phase,
        "fresh_originals_closed":closed,"observation_captured":observation.is_some(),
        "observation":observation,"native_slot_evidence":if stable {"STABLE_FRESH_OBSERVATION"}else{"UNOBSERVED_OR_PARTIAL"},
        "historical_outcome":"UNKNOWN","historical_boot_continuity":"UNKNOWN",
        "restart_adoption_available":false,"mutation_authority":false,"cleanup_authority":false,
        "business_sql_written":false,"native_payload_written":false,
        "historical_payload_recovery_performed":false,"fresh_VFS_bookkeeping_may_write":true,
        "hot_sidecar_index_and_bytes":"UNAVAILABLE","output_error_retained":output.first.is_some(),
        "later_output_errors":output.later.len(),"omitted_output_errors":output.omitted})
}
impl AndroidReplacementNativeObservationClosed {
    pub fn summary(&self)->serde_json::Value {
        native_observe_summary(Some(&self.observation),"fresh_closed",false,true,self.output.first.is_some(),&self.output)
    }
    pub fn retain_output_failure(mut self,error:io::Error)->Self {self.output.retain(error);self}
    pub fn actual_closed_originals(&self)->&AndroidJournalSqliteClosed {&self.originals}
    pub fn output_error(&self)->Option<&io::Error>{self.output.first.as_ref()}
    pub fn later_output_errors(&self)->&[io::Error]{&self.output.later}
}
impl AndroidReplacementNativeObservationFailure {
    pub fn summary(&self)->serde_json::Value {
        native_observe_summary(self.observation.as_ref(),self.phase,self.hot_journal,
            self.custody.as_ref().is_some_and(AndroidSingleReplaceCustody::actual_closed),true,&self.output)
    }
    pub fn retain_output_failure(mut self,error:io::Error)->Self {self.output.retain(error);self}
    pub fn original_custody(&self)->Option<&AndroidSingleReplaceCustody>{self.custody.as_ref()}
    pub fn output_error(&self)->Option<&io::Error>{self.output.first.as_ref()}
    pub fn later_output_errors(&self)->&[io::Error]{&self.output.later}
}
fn native_observe_failure(error:io::Error,phase:&'static str,hot_journal:bool,
    observation:Option<serde_json::Value>,custody:Option<AndroidSingleReplaceCustody>)->AndroidReplacementNativeObservationFailure {
    AndroidReplacementNativeObservationFailure{error,phase,hot_journal,observation,custody,output:Default::default()}
}

/// One explicitly selected fresh SQL/native/SQL observation on the same graph.
/// Existing native bookkeeping may write; no historical payload or namespace is changed.
pub fn observe_android_replacement_pending_native(space:&SpaceId,attempt:&sync_extend_core_model::EntryId,
    intent_digest:&ContentId,path:&PortablePath,limits:&LocalLimits,deadline:Instant)
    ->std::result::Result<AndroidReplacementNativeObservationClosed,AndroidReplacementNativeObservationFailure> {
    let remaining=deadline.saturating_duration_since(Instant::now());
    if limits.validate().is_err() || limits.max_storage_entries==0
        || limits.max_storage_entries>sync_extend_core_model::limits::MAX_ENTRIES
        || remaining<=Duration::from_secs(5) || remaining>Duration::from_secs(600) {
        return Err(native_observe_failure(io::Error::new(io::ErrorKind::InvalidInput,"fresh native observation finite bounds"),
            "admission",false,None,None));
    }
    let parent=path.parent();
    let prefix=match AndroidNativeResourcePrefix::acquire(std::path::Path::new(parent.as_ref().map_or("",|p|p.as_str()))) {
        Ok(prefix)=>prefix,Err(mut failure)=>{
            let (error,retained)=UnixOriginalCloseAttempt::share_error(std::mem::replace(&mut failure.error,
                io::Error::other("shared fresh native observation acquisition error")));
            failure.error=retained;
            let custody=match failure.close_retaining(){Ok(closed)=>AndroidSingleReplaceCustody::PrefixClosed(closed),
                Err(failure)=>AndroidSingleReplaceCustody::PrefixFailed(failure)};
            return Err(native_observe_failure(error,"fresh_prefix",false,None,Some(custody)));
        }
    };
    if deadline.saturating_duration_since(Instant::now())<=Duration::from_secs(5) {
        let custody=match prefix.close_retaining(){Ok(closed)=>AndroidSingleReplaceCustody::PrefixClosed(closed),
            Err(failure)=>AndroidSingleReplaceCustody::PrefixFailed(failure)};
        return Err(native_observe_failure(io::Error::new(io::ErrorKind::TimedOut,"fresh prefix exhausted original work deadline"),
            "fresh_prefix_deadline",false,None,Some(custody)));
    }
    let graph=match AndroidJournalOriginals::acquire(prefix) {
        Ok(graph)=>graph,Err(mut failure)=>{
            // Capture the existing typed cause BEFORE consuming the original graph.
            let hot=failure.requires_hot_journal_recovery();
            let (error,retained)=UnixOriginalCloseAttempt::share_error(std::mem::replace(&mut failure.error,
                io::Error::other("shared fresh native observation Journal acquisition error")));
            failure.error=retained;
            let custody=match failure.close_retaining(){Ok(closed)=>AndroidSingleReplaceCustody::PrefixClosed(closed),
                Err(failure)=>AndroidSingleReplaceCustody::PrefixFailed(failure)};
            return Err(native_observe_failure(error,"fresh_journal",hot,None,Some(custody)));
        }
    };
    if deadline.saturating_duration_since(Instant::now())<=Duration::from_secs(5) {
        let custody=match graph.close_retaining(){Ok(closed)=>AndroidSingleReplaceCustody::PrefixClosed(closed),
            Err(failure)=>AndroidSingleReplaceCustody::PrefixFailed(failure)};
        return Err(native_observe_failure(io::Error::new(io::ErrorKind::TimedOut,"fresh Journal exhausted original work deadline"),
            "fresh_journal_deadline",false,None,Some(custody)));
    }
    let mut sqlite=match AndroidJournalSqlite::open(graph) {
        Ok(sqlite)=>sqlite,Err(mut failure)=>{
            let (error,retained)=UnixOriginalCloseAttempt::share_error(std::mem::replace(&mut failure.first_error,
                io::Error::other("shared fresh native observation SQLite open error")));
            failure.first_error=retained;
            return Err(native_observe_failure(error,"fresh_sqlite",false,None,
                Some(AndroidSingleReplaceCustody::SqliteFailed(failure.close_children_retaining()))));
        }
    };
    let mut observation=None;let mut scope_mismatch=false;
    let work=if deadline.saturating_duration_since(Instant::now())<=Duration::from_secs(5) {
        Err(sync_extend_journal::JournalError::Io(io::Error::new(io::ErrorKind::TimedOut,
            "fresh SQLite exhausted original work deadline")))
    } else {AndroidOriginalJournal::observe_replacement_pending_native_on_original(&mut sqlite,space,attempt,
        intent_digest,path,limits.max_storage_entries,deadline,&mut observation,&mut scope_mismatch)};
    // Exactly one terminal attempt, even after a poisoned read/tail. The failure
    // owns every retained original and is never fed back into close again.
    let terminal=sqlite.close_retaining();
    match (work,terminal) {
        (Ok(()),Ok(originals)) if observation.as_ref().is_some_and(|value| {
            value.get("pending").is_some_and(serde_json::Value::is_null) ||
                value.get("pending").is_some_and(serde_json::Value::is_object) &&
                ["native_slots_stable","raw_generations_equal","native_scope_matches"].iter().all(|key|
                    value.get(*key).and_then(serde_json::Value::as_bool)==Some(true))
        }) && Instant::now()<deadline=>
            Ok(AndroidReplacementNativeObservationClosed{observation:observation.expect("captured real pair"),originals,output:Default::default()}),
        (work,terminal)=>{
            let mut first=work.err().map(io::Error::other);
            let custody=match terminal {Ok(closed)=>AndroidSingleReplaceCustody::JournalClosed(closed),
                Err(mut failure)=>{
                    if first.is_none() {
                        let (reported,retained)=UnixOriginalCloseAttempt::share_error(std::mem::replace(
                            &mut failure.first_error,io::Error::other("shared fresh native observation close error")));
                        failure.first_error=retained;first=Some(reported);
                    }
                    AndroidSingleReplaceCustody::SqliteFailed(failure)
                }};
            let error=first.unwrap_or_else(||io::Error::new(if Instant::now()>=deadline{io::ErrorKind::TimedOut}else{io::ErrorKind::InvalidData},"fresh native observation terminal/deadline incomplete"));
            Err(native_observe_failure(error,if scope_mismatch{"scope_mismatch"}else{"observation_or_close"},false,observation,Some(custody)))
        }
    }
}
