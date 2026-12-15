//! Descriptor-bound Linux LocalWorktree recovery. Historical generation frames
//! are checked by the native owner; JSON never grants a writer or namespace.
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};
use sync_extend_core_model::{
    deployment::DeploymentCollectionLimits,
    limits::LocalLimits,
    operation_batch::{MAX_OPERATION_BATCH, MAX_OPERATION_BATCH_BYTES},
    ContentId, DeviceId, SpaceId,
};
use sync_extend_journal::{
    JournalCapacityLimits, NodeInspectionBounds, TreeRestoreInventoryLimits,
};
use sync_extend_platform_fs::{
    OriginalUnixNamespace, UnixOriginalCloseAttempt, UnixProtectedArtifactSource,
};
use sync_extend_reconcile::{
    ArchiveBounds, FramedNodeArchive, OriginalUnixForwardedOutcome, OriginalUnixForwardedRequest,
    OriginalUnixRestoreFailure, ReconcileError, UnixGenerationReacquireFailure,
    UnixNodeRestoreBounds, VerifiedNodeStateArchive,
};
use sync_extend_transport::ForwardedPageEnvelope;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const DESCRIPTOR_LIMIT: usize = 256 * 1024;
mod prepare;
pub use prepare::run as prepare_descriptor;

#[derive(Clone, Subcommand)]
pub enum Action {
    /// Verify immutable archive state and prepare every restore allocation; no target CREATE.
    Inspect,
    /// Restore to existing empty private roots, then close the actual first generation.
    Restore,
    /// Reacquire the exact closed generation and close its actual successor.
    Resume,
    /// Adopt the exact clean stopped ordinary source into generation zero.
    AdoptOriginal {
        #[arg(long)]
        request: ContentId,
    },
    /// Resume one exact pending v2 adoption and actually close generation zero.
    ResumeAdoption {
        #[arg(long)]
        request: ContentId,
    },
    /// Apply one already-received original page_request_id and close its actual owner.
    OriginalPage {
        #[arg(long)]
        request: ContentId,
        /// Explicit compact v6 distinct nonempty file-Put page protocol.
        #[arg(long)]
        compact_prefix: bool,
    },
    /// Resume this page_request_id from its signed original native plan/witness.
    ResumeOriginalPage {
        #[arg(long)]
        request: ContentId,
    },
    /// Apply or resume one exact signed forwarded page through its prepared native owner.
    ForwardPage {
        #[arg(long)]
        request: PathBuf,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ForwardRequest {
    version: u32,
    envelope: BoundedSource,
    contents: Vec<ContentSource>,
    maximum_steps: usize,
    subtree: Option<DeploymentCollectionLimits>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoundedSource {
    path: PathBuf,
    digest: ContentId,
    bytes: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContentSource {
    content: ContentId,
    source: BoundedSource,
}
struct ForwardInputs {
    envelope: ForwardedPageEnvelope,
    contents: BTreeMap<ContentId, Vec<u8>>,
    maximum_steps: usize,
    subtree: Option<DeploymentCollectionLimits>,
    request_digest: ContentId,
}

fn read_forward_source(
    path: &Path,
    maximum: usize,
    descriptor: &Descriptor,
    sources: &mut Vec<UnixProtectedArtifactSource>,
) -> Result<Vec<u8>> {
    if !normalized(path)
        || !independent(path, &descriptor.data)
        || !independent(path, &descriptor.worktree)
    {
        return Err("forwarded inputs must be normalized and outside native target roots".into());
    }
    // Keep the original even when alias checking or reading fails, so the common
    // terminal path attempts and accounts for its actual close exactly once.
    sources.push(UnixProtectedArtifactSource::open_original(
        path, maximum, true,
    )?);
    let current = sources.len() - 1;
    if sources[..current]
        .iter()
        .any(|source| source.key() == sources[current].key())
    {
        return Err("forwarded inputs must name distinct original files".into());
    }
    Ok(sources[current].read_bounded()?)
}

fn load_forward(
    path: &Path,
    descriptor: &Descriptor,
    limits: &LocalLimits,
    sources: &mut Vec<UnixProtectedArtifactSource>,
) -> Result<ForwardInputs> {
    limits.validate()?;
    let start = sources.len();
    let bytes = read_forward_source(path, DESCRIPTOR_LIMIT, descriptor, sources)?;
    let request_digest = ContentId::hash(&bytes);
    let request: ForwardRequest = serde_json::from_slice(&bytes)?;
    if request.version != 1
        || request.contents.len() > MAX_OPERATION_BATCH
        || !(1..=MAX_OPERATION_BATCH).contains(&request.maximum_steps)
        || request.envelope.bytes == 0
        || request.envelope.bytes > MAX_OPERATION_BATCH_BYTES as u64
    {
        return Err("bounded forwarded request/envelope/steps required".into());
    }
    let maximum = descriptor
        .restore
        .maximum_total_bytes
        .min(limits.max_staging_bytes)
        .min(128 * 1024 * 1024);
    let file_maximum = descriptor
        .restore
        .maximum_file_bytes
        .min(limits.max_file_bytes)
        .min(maximum);
    // Check the entire allocation budget before opening or allocating content.
    let mut total = 0u64;
    for content in &request.contents {
        total = total
            .checked_add(content.source.bytes)
            .filter(|value| *value <= maximum)
            .ok_or("bounded forwarded aggregate content bytes")?;
        if content.source.bytes > file_maximum || content.source.digest != content.content {
            return Err("exact bounded forwarded content source required".into());
        }
    }
    let envelope_bytes = read_forward_source(
        &request.envelope.path,
        usize::try_from(request.envelope.bytes)?,
        descriptor,
        sources,
    )?;
    if envelope_bytes.len() as u64 != request.envelope.bytes
        || ContentId::hash(&envelope_bytes) != request.envelope.digest
    {
        return Err("original forwarded envelope digest/length differs".into());
    }
    let envelope: ForwardedPageEnvelope = serde_json::from_slice(&envelope_bytes)?;
    let mut contents = BTreeMap::new();
    let mut digests = vec![request_digest.clone(), request.envelope.digest];
    for content in request.contents {
        let bytes = read_forward_source(
            &content.source.path,
            usize::try_from(content.source.bytes.max(1))?,
            descriptor,
            sources,
        )?;
        if bytes.len() as u64 != content.source.bytes || ContentId::hash(&bytes) != content.content
        {
            return Err("original forwarded content digest/length differs".into());
        }
        digests.push(content.content.clone());
        if contents.insert(content.content, bytes).is_some() {
            return Err("duplicate forwarded content input".into());
        }
    }
    for (source, expected) in sources[start..].iter().zip(digests) {
        if ContentId::hash(&source.read_bounded()?) != expected {
            return Err("original forwarded request input changed".into());
        }
    }
    Ok(ForwardInputs {
        envelope,
        contents,
        maximum_steps: request.maximum_steps,
        subtree: request.subtree,
        request_digest,
    })
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    version: u32,
    archive: PathBuf,
    archive_digest: ContentId,
    archive_bounds: ArchiveBounds,
    expected_space: SpaceId,
    expected_device: DeviceId,
    expected_namespace: NamespaceKey,
    data: PathBuf,
    worktree: PathBuf,
    inspection: Inspection,
    restore: RestoreBounds,
    max_content_hash_bytes: u64,
    native_history: bool,
    generation: Option<Generation>,
    previous_descriptor_digest: Option<ContentId>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NamespaceKey {
    device: u64,
    inode: u64,
    uid: u32,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Generation {
    number: u32,
    record: PathBuf,
    digest: ContentId,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inspection {
    max_entries: usize,
    inventory_max_rows: usize,
    inventory_max_logical_bytes: u64,
    max_rows: u64,
    max_logical_bytes: u64,
    max_vm_instructions: u64,
    max_query_time_secs: u64,
}
impl Inspection {
    fn bounds(self) -> NodeInspectionBounds {
        NodeInspectionBounds {
            max_entries: self.max_entries,
            capacity: JournalCapacityLimits {
                inventory: TreeRestoreInventoryLimits {
                    max_rows: self.inventory_max_rows,
                    max_logical_bytes: self.inventory_max_logical_bytes,
                },
                max_rows: self.max_rows,
                max_logical_bytes: self.max_logical_bytes,
            },
            max_vm_instructions: self.max_vm_instructions,
            max_query_time: Duration::from_secs(self.max_query_time_secs),
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreBounds {
    maximum_creations: usize,
    maximum_file_bytes: u64,
    maximum_total_bytes: u64,
    maximum_journal_bytes: usize,
    journal_sidecar_bytes: u64,
}
impl RestoreBounds {
    fn bounds(self) -> UnixNodeRestoreBounds {
        UnixNodeRestoreBounds {
            maximum_creations: self.maximum_creations,
            maximum_file_bytes: self.maximum_file_bytes,
            maximum_total_bytes: self.maximum_total_bytes,
            maximum_journal_bytes: self.maximum_journal_bytes,
            journal_sidecar_bytes: self.journal_sidecar_bytes,
        }
    }
}

fn normalized(path: &Path) -> bool {
    path.to_str().is_some_and(|s| {
        s.starts_with('/')
            && s.len() <= 32_768
            && s.split('/')
                .skip(1)
                .all(|p| !p.is_empty() && p != "." && p != ".." && !p.contains(['\\', '\0']))
    })
}
fn independent(a: &Path, b: &Path) -> bool {
    !a.starts_with(b) && !b.starts_with(a)
}

impl Descriptor {
    fn validate(&self, descriptor: &Path) -> Result<()> {
        if self.version != 1
            || self.expected_namespace.inode == 0
            || ![descriptor, &self.archive, &self.data, &self.worktree]
                .into_iter()
                .all(normalized)
            || !independent(&self.data, &self.worktree)
            || !independent(descriptor, &self.data)
            || !independent(descriptor, &self.worktree)
            || !independent(&self.archive, &self.data)
            || !independent(&self.archive, &self.worktree)
            || descriptor == self.archive
        {
            return Err("explicit independent normalized Unix recovery inputs required".into());
        }
        self.archive_bounds.validate()?;
        self.inspection.bounds().validate()?;
        if self.max_content_hash_bytes == 0 || self.max_content_hash_bytes > 256 * 1024 * 1024 {
            return Err("bounded Unix recovery content hashing required".into());
        }
        if let Some(generation) = &self.generation {
            if generation.number >= 64
                || generation.record
                    != self
                        .data
                        .join(format!("unix-generation-{:04}.frames", generation.number))
            {
                return Err("exact Unix generation record path required".into());
            }
        }
        Ok(())
    }
}

/// The typed first error is preserved as source. Later close failures remain
/// typed and ordered, including cases where input closure also fails.
#[derive(Debug)]
struct Failures {
    first: Box<dyn Error>,
    later: Vec<Box<dyn Error>>,
}
impl fmt::Display for Failures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.first)?;
        for error in &self.later {
            write!(f, "; later: {error}")?;
        }
        Ok(())
    }
}
impl Error for Failures {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.first.as_ref())
    }
}

#[derive(Debug)]
struct NativeFailure {
    error: ReconcileError,
    actual_closed_descriptors: usize,
    retained_originals: bool,
    journal_failures: usize,
    io_failures: usize,
}
impl fmt::Display for NativeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}; native_closed=false, actual_closed_descriptors={}, retained_originals={}, journal_failures={}, io_failures={}; borrowed native input custody retained until process exit",
            self.error, self.actual_closed_descriptors, self.retained_originals, self.journal_failures, self.io_failures)
    }
}
impl Error for NativeFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.error)
    }
}

fn restore_failure(failure: OriginalUnixRestoreFailure<'_, '_>) -> NativeFailure {
    let mut failure = failure.close_remaining();
    let report = NativeFailure {
        actual_closed_descriptors: failure.actual_closed_descriptors(),
        retained_originals: failure.has_retained_originals(),
        journal_failures: failure.journal_failures().len(),
        io_failures: failure.io_failures().len(),
        error: std::mem::replace(
            &mut failure.error,
            ReconcileError::Invariant("consumed recovery error slot"),
        ),
    };
    // Its destructor retains the actual failed owners, never an implicit close.
    drop(failure);
    report
}
fn resume_failure(failure: UnixGenerationReacquireFailure<'_, '_>) -> NativeFailure {
    let mut failure = failure.close_remaining();
    let report = NativeFailure {
        actual_closed_descriptors: failure.actual_closed_descriptors(),
        retained_originals: failure.has_retained_originals(),
        journal_failures: failure.journal_failures().len(),
        io_failures: failure.io_failures().len(),
        error: std::mem::replace(
            &mut failure.error,
            ReconcileError::Invariant("consumed recovery error slot"),
        ),
    };
    drop(failure);
    report
}

fn verify_closed_generation(generation: &Generation) -> Result<usize> {
    // The native frame codec has a fixed 1 MiB limit. This re-observation checks
    // the exact recorded successor path, including a Pending outcome whose public
    // typed witness currently exposes only its generation and digest.
    let source = UnixProtectedArtifactSource::open_original(&generation.record, 1024 * 1024, true)?;
    let verification = (|| -> Result<()> {
        if ContentId::hash(&source.read_bounded()?) != generation.digest {
            return Err("actual closed successor record digest differs".into());
        }
        Ok(())
    })();
    match (verification, source.close_retaining()) {
        (Ok(()), Ok(closed)) => Ok(closed.actual_closed_descriptors()),
        (Err(error), Ok(_)) => Err(error),
        (Ok(()), Err(failure)) => Err(failure.close_remaining().retain_and_report().into()),
        (Err(first), Err(failure)) => Err(Box::new(Failures {
            first,
            later: vec![failure.close_remaining().retain_and_report().into()],
        })),
    }
}

fn native(
    descriptor: &Descriptor,
    archive: Box<VerifiedNodeStateArchive>,
    action: Action,
    descriptor_digest: &ContentId,
    limits: &LocalLimits,
    forward: Option<ForwardInputs>,
) -> Result<Value> {
    // Stable allocations also preserve referents if a lower-level typed failure
    // retains an original node. This command never moves work onto another thread.
    let namespace = Box::new(OriginalUnixNamespace::acquire_current()?);
    let expected = &descriptor.expected_namespace;
    let mut entered_native = false;
    let operation = (|| -> Result<(usize, Generation, Option<Value>)> {
        let key = namespace.observed_key()?;
        if key.device != expected.device || key.inode != expected.inode || key.uid != expected.uid {
            return Err("current original namespace differs from descriptor".into());
        }
        namespace.verify_current()?;
        match action {
            Action::Restore => {
                if descriptor.generation.is_some() {
                    return Err("restore requires no prior generation".into());
                }
                let prepared = if descriptor.native_history {
                    archive.prepare_unix_restore_with_native_history(
                        &descriptor.data,
                        &descriptor.worktree,
                        descriptor.inspection.bounds(),
                        descriptor.restore.bounds(),
                    )?
                } else {
                    archive.prepare_unix_restore(
                        &descriptor.data,
                        &descriptor.worktree,
                        descriptor.inspection.bounds(),
                        descriptor.restore.bounds(),
                    )?
                };
                entered_native = true;
                let node = prepared
                    .restore_originals(&namespace)
                    .map_err(restore_failure)?;
                let closed = node
                    .close_with_generation_record()
                    .map_err(restore_failure)?;
                let (path, digest) = closed
                    .generation_record()
                    .ok_or("closed generation record absent")?;
                Ok((
                    closed.actual_closed_descriptors(),
                    Generation {
                        number: 0,
                        record: path.to_path_buf(),
                        digest: digest.clone(),
                    },
                    None,
                ))
            }
            Action::Resume => {
                let generation = descriptor
                    .generation
                    .as_ref()
                    .ok_or("resume requires exact prior generation")?;
                entered_native = true;
                let node = archive
                    .reacquire_unix_generation(
                        &namespace,
                        &descriptor.data,
                        &descriptor.worktree,
                        generation.number,
                        &generation.digest,
                        descriptor.inspection.bounds(),
                        descriptor.restore.bounds(),
                    )
                    .map_err(resume_failure)?;
                let closed = node.close_next_generation().map_err(resume_failure)?;
                Ok((
                    closed.actual_closed_descriptors(),
                    Generation {
                        number: closed.generation(),
                        record: closed.path().to_path_buf(),
                        digest: closed.digest().clone(),
                    },
                    None,
                ))
            }
            Action::AdoptOriginal { request } => {
                if descriptor.generation.is_some() || descriptor.native_history {return Err("ordinary adoption requires its exact clean archive and no prior generation/native history".into());}
                entered_native=true;
                let deadline=std::time::Instant::now()+Duration::from_secs(60);
                let admitted=archive.admit_received_ordinary_unix_node_until(&namespace,&descriptor.data,&descriptor.worktree,
                    &request,descriptor.inspection.bounds(),descriptor.restore.bounds(),deadline).map_err(resume_failure)?;
                let closed=admitted.adopt().map_err(resume_failure)?;
                Ok((closed.actual_closed_descriptors(),Generation {number:closed.generation(),record:closed.path().to_path_buf(),digest:closed.digest().clone()},
                    Some(json!({"state":"adopted","page_request_id":request,"applied":false}))))
            }
            Action::ResumeAdoption { request } => {
                if descriptor.generation.is_some() || descriptor.native_history {return Err("pending adoption requires its exact original archive and no prior generation/native history".into());}
                entered_native = true;
                let deadline = std::time::Instant::now() + Duration::from_secs(60);
                let pending = archive.resume_received_ordinary_unix_adoption_until(&namespace, &descriptor.data, &descriptor.worktree,
                    &request, descriptor.inspection.bounds(), descriptor.restore.bounds(), deadline).map_err(resume_failure)?;
                let closed = pending.resume().map_err(resume_failure)?;
                Ok((closed.actual_closed_descriptors(), Generation {number: closed.generation(), record: closed.path().to_path_buf(), digest: closed.digest().clone()},
                    Some(json!({"state":"adopted","page_request_id":request,"applied":false,"resumed_adoption":true}))))
            }
            Action::OriginalPage { request, compact_prefix } => {
                let generation=descriptor.generation.as_ref().ok_or("original page requires exact closed generation")?;
                entered_native=true;
                let deadline=std::time::Instant::now()+Duration::from_secs(60);
                let node=archive.reacquire_unix_generation_until(&namespace,&descriptor.data,&descriptor.worktree,
                    generation.number,&generation.digest,descriptor.inspection.bounds(),descriptor.restore.bounds(),deadline).map_err(resume_failure)?;
                let completed=if compact_prefix { node.apply_received_original_compact_page(&request,limits) }
                    else { node.apply_received_original_page(&request,limits) }.map_err(resume_failure)?;
                let closed=completed.closed;
                Ok((closed.actual_closed_descriptors(),Generation { number:closed.generation(),record:closed.path().to_path_buf(),digest:closed.digest().clone() },
                    Some(json!({"state":"applied","page_request_id":request,"signature_domain":"original","compact_prefix":compact_prefix,"receipt":completed.receipt}))))
            }
            Action::ResumeOriginalPage { request } => {
                let generation = descriptor.generation.as_ref().ok_or("original recovery requires its exact closed predecessor generation")?;
                entered_native = true;
                let deadline = std::time::Instant::now() + Duration::from_secs(60);
                let pending = archive.resume_received_original_page_until(&namespace, &descriptor.data, &descriptor.worktree,
                    generation.number, &generation.digest, &request, descriptor.inspection.bounds(), descriptor.restore.bounds(), limits, deadline)
                    .map_err(resume_failure)?;
                let completed = pending.resume().map_err(resume_failure)?;
                let closed = completed.closed;
                Ok((closed.actual_closed_descriptors(), Generation { number: closed.generation(), record: closed.path().to_path_buf(), digest: closed.digest().clone() },
                    Some(json!({"state":"applied","page_request_id":request,"signature_domain":"original","resumed_original":true,"receipt":completed.receipt}))))
            }
            Action::ForwardPage { .. } => {
                let generation = descriptor
                    .generation
                    .as_ref()
                    .ok_or("forwarded page requires an exact closed generation")?;
                let input = forward
                    .as_ref()
                    .ok_or("retained original forwarded inputs required")?;
                let prepared = OriginalUnixForwardedRequest::prepare(
                    &archive,
                    generation.number,
                    &generation.digest,
                    &input.envelope,
                    &input.contents,
                    limits,
                    input.maximum_steps,
                )?;
                let prepared = match &input.subtree {
                    Some(policy) => prepared.with_subtree_policy(policy)?,
                    None => prepared,
                };
                entered_native = true;
                match prepared
                    .apply(
                        &archive,
                        &namespace,
                        &descriptor.data,
                        &descriptor.worktree,
                        descriptor.inspection.bounds(),
                        descriptor.restore.bounds(),
                    )
                    .map_err(resume_failure)?
                {
                    OriginalUnixForwardedOutcome::Applied { receipt, closed } => Ok((
                        closed.actual_closed_descriptors(),
                        Generation {
                            number: closed.generation(),
                            record: closed.path().to_path_buf(),
                            digest: closed.digest().clone(),
                        },
                        Some(
                            json!({"state":"applied", "request_digest":input.request_digest, "receipt":receipt}),
                        ),
                    )),
                    OriginalUnixForwardedOutcome::Pending { closed } => Ok((
                        closed.actual_closed_descriptors(),
                        Generation {
                            number: closed.generation(),
                            record: descriptor
                                .data
                                .join(format!("unix-generation-{:04}.frames", closed.generation())),
                            digest: closed.digest().clone(),
                        },
                        Some(json!({"state":"pending", "request_digest":input.request_digest})),
                    )),
                }
            }
            Action::Inspect => {
                unreachable!("immutable inspection handled before namespace acquisition")
            }
        }
    })();
    match operation {
        Err(error) => {
            // A failed node may still borrow both allocations. Keep these actual
            // referents, even when its cleanup reports no remaining descriptors.
            // No fabricated namespace-close witness is returned on this branch.
            if entered_native {
                std::mem::forget(namespace);
                std::mem::forget(archive);
                Err(error)
            } else {
                match (*namespace).close_retaining() {
                    Ok(_) => Err(error),
                    Err(failure) => {
                        let (later, retained) = failure.close_remaining().into_error_pair();
                        drop(retained);
                        Err(Box::new(Failures {
                            first: error,
                            later: vec![later.into()],
                        }))
                    }
                }
            }
        }
        Ok((node_closed, generation, forwarded)) => {
            let record_verification = verify_closed_generation(&generation);
            let namespace_closed: Result<usize> = match (*namespace).close_retaining() {
                Ok(closed) => Ok(closed.actual_closed_descriptors()),
                Err(failure) => {
                    let (error, retained) = failure.close_remaining().into_error_pair();
                    drop(retained); // Typed namespace failure retains actual custody.
                    Err(error.into())
                }
            };
            let (record_closed, namespace_closed) = match (record_verification, namespace_closed) {
                (Ok(record), Ok(namespace)) => (record, namespace),
                (Err(error), Ok(_)) | (Ok(_), Err(error)) => return Err(error),
                (Err(first), Err(later)) => {
                    return Err(Box::new(Failures {
                        first,
                        later: vec![later],
                    }))
                }
            };
            let mut next = descriptor.clone();
            next.generation = Some(generation);
            next.previous_descriptor_digest = Some(descriptor_digest.clone());
            let mut result = json!({"native_closed":true, "node_closed_descriptors":node_closed,
                "generation_record_closed_descriptors":record_closed,
                "namespace_closed_descriptors":namespace_closed, "next_descriptor":next});
            if let Some(forwarded) = forwarded {
                result["forwarded"] = forwarded;
            }
            Ok(result)
        }
    }
}

pub fn run(path: &Path, action: Action, limits: LocalLimits) -> Result<()> {
    let mut sources = Vec::new();
    let operation = (|| -> Result<Value> {
        if !normalized(path) {
            return Err("normalized absolute Unix descriptor path required".into());
        }
        sources.push(UnixProtectedArtifactSource::open_original(
            path,
            DESCRIPTOR_LIMIT,
            true,
        )?);
        let descriptor_bytes = sources[0].read_bounded()?;
        let descriptor_digest = ContentId::hash(&descriptor_bytes);
        let descriptor: Descriptor = serde_json::from_slice(&descriptor_bytes)?;
        descriptor.validate(path)?;
        let maximum = usize::try_from(descriptor.archive_bounds.archive_bytes)?;
        sources.push(UnixProtectedArtifactSource::open_original(
            &descriptor.archive,
            maximum,
            true,
        )?);
        if sources[0].key() == sources[1].key() {
            return Err("descriptor and archive must be distinct originals".into());
        }
        let archive_bytes = sources[1].read_bounded()?;
        let framed = FramedNodeArchive::verify_framing(
            archive_bytes,
            &descriptor.archive_digest,
            descriptor.archive_bounds,
        )?;
        let archive = Box::new(framed.verify_node_state(
            descriptor.archive_bounds,
            descriptor.inspection.bounds(),
            descriptor.max_content_hash_bytes,
        )?);
        if archive.space() != &descriptor.expected_space
            || archive.device() != &descriptor.expected_device
        {
            return Err("Unix recovery archive identity differs".into());
        }
        let forward = if let Action::ForwardPage { request } = &action {
            Some(load_forward(request, &descriptor, &limits, &mut sources)?)
        } else {
            None
        };
        // Re-read the retained originals before opening a target writer. A
        // pathname replacement or same-length source rewrite is rejected.
        if sources[0].read_bounded()? != descriptor_bytes
            || ContentId::hash(&sources[1].read_bounded()?) != descriptor.archive_digest
        {
            return Err("original Unix recovery input changed".into());
        }
        let mut value = if matches!(action, Action::Inspect) {
            let prepared = if descriptor.native_history {
                archive.prepare_unix_restore_with_native_history(
                    &descriptor.data,
                    &descriptor.worktree,
                    descriptor.inspection.bounds(),
                    descriptor.restore.bounds(),
                )?
            } else {
                archive.prepare_unix_restore(
                    &descriptor.data,
                    &descriptor.worktree,
                    descriptor.inspection.bounds(),
                    descriptor.restore.bounds(),
                )?
            };
            json!({"inspected":true, "native_closed":false, "target_created":false, "namespace_verified":false,
                "required_bytes":prepared.required_bytes(), "archive_digest":archive.digest()})
        } else {
            native(
                &descriptor,
                archive,
                action,
                &descriptor_digest,
                &limits,
                forward,
            )?
        };
        value["descriptor_digest"] = json!(descriptor_digest);
        Ok(value)
    })();
    let mut close = UnixOriginalCloseAttempt::new();
    for source in sources.into_iter().rev() {
        close.append_result(source.close_retaining());
    }
    match (operation, close.finish()) {
        (Ok(mut value), Ok(closed)) => {
            value["input_closed_descriptors"] = json!(closed.actual_closed_descriptors());
            println!("{}", serde_json::to_string_pretty(&value)?);
            Ok(())
        }
        (Err(error), Ok(_)) => Err(error),
        (Ok(_), Err(failure)) => Err(failure.close_remaining().retain_and_report().into()),
        (Err(first), Err(failure)) => Err(Box::new(Failures {
            first,
            later: vec![failure.close_remaining().retain_and_report().into()],
        })),
    }
}
