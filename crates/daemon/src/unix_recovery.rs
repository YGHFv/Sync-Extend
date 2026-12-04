//! Bounded Unix recovery actions dispatched before services or worker threads.
mod capture;
mod forwarded;
mod install;
mod restore;
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use std::{
    error::Error,
    fmt, io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use sync_extend_core_model::{ContentId, DeviceId, SpaceId};
use sync_extend_journal::{
    JournalCapacityLimits, NodeInspectionBounds, TreeRestoreInventoryLimits,
};
use sync_extend_platform_fs::{UnixOriginalCloseAttempt, UnixProtectedArtifactSource};
use sync_extend_reconcile::{ArchiveBounds, ExplicitOriginalConfigMapping, FramedNodeArchive};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const MAX_REQUEST: usize = 256 * 1024;
const MAX_ARCHIVE: usize = 64 * 1024 * 1024;
const MAX_HASH: u64 = 64 * 1024 * 1024;

#[derive(Subcommand)]
pub(super) enum Action {
    /// Checkpoint and close an ordinary WAL writer with an existing scan baseline.
    /// Explicitly run scan first on a newly joined ordinary data directory.
    StopOriginal {
        #[arg(long)]
        request: PathBuf,
    },
    /// Check a signed forwarded page and the requested prefix before opening a writer.
    PrepareForwardedPage(forwarded::PreparePage),
    /// Inspect Storage archive framing, content digests, and section sizes offline.
    InspectStorageFrame {
        #[arg(long)]
        archive: PathBuf,
        #[arg(long)]
        digest: ContentId,
        #[arg(long)]
        max_bytes: u64,
        #[arg(long)]
        max_sections: usize,
        #[arg(long)]
        max_metadata_bytes: usize,
        #[arg(long, default_value_t = 60_000, value_parser = clap::value_parser!(u64).range(1..=60000))]
        timeout_ms: u64,
    },
    /// Restore an ordinary archive into fresh empty roots, then close generation0.
    RestoreStopped {
        #[arg(long)]
        request: PathBuf,
    },
    /// Reacquire the stopped generation from its verified receipt and close its successor.
    ResumeStopped {
        #[arg(long)]
        request: PathBuf,
        #[command(flatten)]
        previous: restore::PreviousGeneration,
    },
    /// Pin the stopped generation's original CAS members until an explicit successor release.
    RetainStopped {
        #[arg(long)]
        request: PathBuf,
        #[command(flatten)]
        previous: restore::PreviousGeneration,
    },
    /// Release one exact mapping after verifying its original members in a later generation.
    ReleaseStopped {
        #[arg(long)]
        request: PathBuf,
        #[command(flatten)]
        previous: restore::PreviousGeneration,
        #[arg(long)]
        retention_id: sync_extend_core_model::EntryId,
        #[arg(long)]
        mapping_digest: ContentId,
    },
    /// Retire an eligible archived snapshot's exact source hold and collect its unprotected objects.
    RetireSnapshotStopped {
        #[arg(long)]
        request: PathBuf,
        #[command(flatten)]
        previous: restore::PreviousGeneration,
        #[arg(long)]
        snapshot: sync_extend_core_model::SnapshotId,
        #[arg(long)]
        minimum_days: u32,
    },
    /// Capture an ordinary, clean stopped node without modifying source state.
    CaptureStopped {
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Verify an archive and summarize a pure explicit config mapping.
    MapConfigPreview {
        #[arg(long)]
        request: PathBuf,
    },
    /// Install an approved mapping as a new private configuration file.
    InstallConfig {
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        mapped_config_digest: ContentId,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectionRequest {
    max_entries: usize,
    inventory_max_rows: usize,
    inventory_max_logical_bytes: u64,
    max_rows: u64,
    max_logical_bytes: u64,
    max_vm_instructions: u64,
    max_query_ms: u64,
}

impl InspectionRequest {
    fn bounds(&self, remaining: Duration) -> Result<NodeInspectionBounds> {
        let bounds = NodeInspectionBounds {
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
            max_query_time: Duration::from_millis(self.max_query_ms).min(remaining),
        };
        bounds.validate()?;
        Ok(bounds)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    format_version: u32,
    archive: PathBuf,
    archive_digest: ContentId,
    archive_bounds: ArchiveBounds,
    space: SpaceId,
    device: DeviceId,
    inspection: InspectionRequest,
    max_content_hash_bytes: u64,
    config_name: String,
    original_data: PathBuf,
    new_data: PathBuf,
    new_worktree: PathBuf,
    /// Original plus mapped payload bytes; not a total parsing-memory budget.
    max_combined_bytes: usize,
    timeout_ms: u64,
}

#[derive(Serialize)]
struct Preview {
    format_version: u32,
    archive_digest: ContentId,
    original_config_digest: ContentId,
    mapped_config_digest: ContentId,
    archive_bytes: usize,
    original_config_bytes: usize,
    mapped_config_bytes: usize,
    target_created: bool,
    install_authority: bool,
    namespace_verified: bool,
}

/// Preserve the work error and the complete first/later native close chain.
#[derive(Debug)]
struct OperationAndCloseFailure {
    first: Box<dyn Error>,
    close: io::Error,
}

impl fmt::Display for OperationAndCloseFailure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "{}; original resource close: {}",
            self.first, self.close
        )
    }
}

impl Error for OperationAndCloseFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.first.as_ref())
    }
}

fn normal_absolute(path: &Path) -> Result<()> {
    let spelling = path.to_str().ok_or("UTF8 original input/root required")?;
    if !path.is_absolute()
        || spelling.len() > 32_768
        || spelling.contains(['\\', '\0'])
        || spelling
            .split('/')
            .skip(1)
            .any(|part| part.is_empty() || matches!(part, "." | ".."))
    {
        return Err("normalized absolute original input/root required".into());
    }
    Ok(())
}

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| "Unix recovery deadline expired".into())
}

fn reread(source: &UnixProtectedArtifactSource, bytes: &[u8], deadline: Instant) -> Result<()> {
    remaining(deadline)?;
    if source.read_bounded_until(deadline)? != bytes {
        return Err("original recovery input bytes changed".into());
    }
    remaining(deadline)?;
    Ok(())
}

struct PreparedMapping {
    summary: Preview,
    mapping: ExplicitOriginalConfigMapping,
    deadline: Instant,
    input_closed_descriptors: usize,
}

fn prepare_mapping(request_path: &Path, output: Option<&Path>) -> Result<PreparedMapping> {
    normal_absolute(request_path)?;
    if let Some(path) = output {
        normal_absolute(path)?;
    }
    // This single origin is established before either original input is read.
    // The descriptor's requested budget narrows this initial 60-second bound.
    let started = Instant::now();
    let initial_deadline = started + Duration::from_millis(60_000);
    let mut invocation_deadline = initial_deadline;
    let descriptor = UnixProtectedArtifactSource::open_original(request_path, MAX_REQUEST, true)?;
    let mut archive_source = None;
    let work = (|| -> Result<(Preview, ExplicitOriginalConfigMapping)> {
        remaining(initial_deadline)?;
        let descriptor_bytes = descriptor.read_bounded_until(initial_deadline)?;
        remaining(initial_deadline)?;
        let request: Request = serde_json::from_slice(&descriptor_bytes)
            .map_err(|_| "invalid explicit config preview request encoding")?;
        if request.format_version != 1
            || !(1..=60_000).contains(&request.timeout_ms)
            || request.archive_bounds.archive_bytes > MAX_ARCHIVE as u64
            || request.max_content_hash_bytes == 0
            || request.max_content_hash_bytes > MAX_HASH
        {
            return Err(
                "explicit preview version, client byte bounds and deadline required".into(),
            );
        }
        let deadline = started + Duration::from_millis(request.timeout_ms);
        invocation_deadline = deadline;
        remaining(deadline)?;
        request.archive_bounds.validate()?;
        normal_absolute(&request.archive)?;
        normal_absolute(&request.original_data)?;
        normal_absolute(&request.new_data)?;
        normal_absolute(&request.new_worktree)?;
        for input in [request_path, request.archive.as_path()] {
            for target in [&request.new_data, &request.new_worktree] {
                if input.starts_with(target) || target.starts_with(input) {
                    return Err("preview inputs and target roots must be independent".into());
                }
            }
        }
        reread(&descriptor, &descriptor_bytes, deadline)?;
        archive_source = Some(UnixProtectedArtifactSource::open_original(
            &request.archive,
            usize::try_from(request.archive_bounds.archive_bytes)?,
            true,
        )?);
        let source = archive_source.as_ref().expect("opened original archive");
        if source.key() == descriptor.key() {
            return Err("preview request and archive must be distinct original inputs".into());
        }
        remaining(deadline)?;
        let archive_bytes = source.read_bounded_until(deadline)?;
        reread(source, &archive_bytes, deadline)?;
        let framing = FramedNodeArchive::verify_framing_until(
            archive_bytes.clone(),
            &request.archive_digest,
            request.archive_bounds,
            deadline,
        )?;
        let inspection = request.inspection.bounds(remaining(deadline)?)?;
        let verified = framing.verify_node_state(
            request.archive_bounds,
            inspection,
            request.max_content_hash_bytes,
        )?;
        remaining(deadline)?;
        if verified.space() != &request.space || verified.device() != &request.device {
            return Err("preview archive space/device mismatch".into());
        }
        if let Some(path) = output {
            for protected in [
                request_path,
                &request.archive,
                &request.original_data,
                verified.original_worktree(),
                &request.new_data,
                &request.new_worktree,
            ] {
                if path.starts_with(protected) || protected.starts_with(path) {
                    return Err("config output must be independent of inputs and node roots".into());
                }
            }
        }
        let mapping = verified.map_explicit_original_config(
            &request.config_name,
            &request.original_data,
            &request.new_data,
            &request.new_worktree,
            request.max_combined_bytes,
        )?;
        let result = Preview {
            format_version: 1,
            archive_digest: mapping.archive_digest().clone(),
            original_config_digest: mapping.original_digest().clone(),
            mapped_config_digest: mapping.mapped_digest().clone(),
            archive_bytes: archive_bytes.len(),
            original_config_bytes: mapping.original_bytes().len(),
            mapped_config_bytes: mapping.mapped_bytes().len(),
            target_created: false,
            install_authority: false,
            namespace_verified: false,
        };
        reread(&descriptor, &descriptor_bytes, deadline)?;
        reread(source, &archive_bytes, deadline)?;
        remaining(deadline)?;
        Ok((result, mapping))
    })();
    // No `?` may bypass the typed close of either successfully acquired input.
    let mut close = UnixOriginalCloseAttempt::new();
    if let Some(source) = archive_source {
        close.append_result(source.close_retaining());
    }
    close.append_result(descriptor.close_retaining());
    let terminal = close
        .finish()
        .map_err(|failure| failure.close_remaining().retain_and_report());
    match (work, terminal) {
        (Ok((summary, mapping)), Ok(closed)) => {
            remaining(invocation_deadline)?;
            Ok(PreparedMapping {
                summary,
                mapping,
                deadline: invocation_deadline,
                input_closed_descriptors: closed.actual_closed_descriptors(),
            })
        }
        (Err(error), Ok(_closed)) => Err(error),
        (Ok(_), Err(error)) => Err(Box::new(error)),
        (Err(first), Err(close)) => Err(Box::new(OperationAndCloseFailure { first, close })),
    }
}

pub(super) fn run(action: &Action) -> Result<()> {
    match action {
        Action::StopOriginal {request} => stop_original(request),
        Action::PrepareForwardedPage(request) => super::print(&request.inspect()?),
        Action::InspectStorageFrame {
            archive,
            digest,
            max_bytes,
            max_sections,
            max_metadata_bytes,
            timeout_ms,
        } => {
            let deadline = Instant::now() + Duration::from_millis(*timeout_ms);
            normal_absolute(archive)?;
            let bounds = ArchiveBounds {
                sections: *max_sections,
                metadata_bytes: *max_metadata_bytes,
                archive_bytes: *max_bytes,
            };
            bounds.validate()?;
            let maximum = usize::try_from(*max_bytes)?;
            let source = UnixProtectedArtifactSource::open_original(archive, maximum, true)?;
            let work = (|| -> Result<_> {
                let bytes = source.read_bounded_until(deadline)?;
                let frame =
                    FramedNodeArchive::verify_framing_until(bytes, digest, bounds, deadline)?;
                frame.storage_frame_summary().map_err(Into::into)
            })();
            let close = source
                .close_retaining()
                .map_err(|failure| failure.close_remaining().retain_and_report());
            match (work, close) {
                (Ok(summary), Ok(closed)) => {
                    remaining(deadline)?;
                    super::print(
                        &serde_json::json!({"storage_frame":summary,"input_closed_descriptors":closed.actual_closed_descriptors()}),
                    )
                }
                (Err(error), Ok(_)) => Err(error),
                (Ok(_), Err(error)) => Err(error.into()),
                (Err(first), Err(close)) => {
                    Err(Box::new(OperationAndCloseFailure { first, close }))
                }
            }
        }
        Action::RestoreStopped { request } => super::print(&restore::run(request, None, None)?),
        Action::ResumeStopped { request, previous } => {
            super::print(&restore::run(request, Some(previous), None)?)
        }
        Action::RetainStopped { request, previous } => super::print(&restore::run(request, Some(previous), Some(restore::Retention::Retain))?),
        Action::ReleaseStopped { request, previous, retention_id, mapping_digest } => super::print(&restore::run(request, Some(previous), Some(restore::Retention::Release(retention_id, mapping_digest)))?),
        Action::RetireSnapshotStopped { request, previous, snapshot, minimum_days } => super::print(&restore::run(request, Some(previous), Some(restore::Retention::Retire(snapshot, *minimum_days)))?),
        Action::CaptureStopped { request, output } => super::print(&capture::run(request, output)?),
        Action::MapConfigPreview { request } => {
            super::print(&prepare_mapping(request, None)?.summary)
        }
        Action::InstallConfig {
            request,
            output,
            mapped_config_digest,
        } => super::print(&install::run(request, output, mapped_config_digest)?),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StopOriginalRequest {
    version:u32,data_dir:PathBuf,page_request_id:ContentId,maximum_content_bytes:u64,
    maximum_operations:usize,inspection:InspectionRequest,timeout_ms:u64,
}
fn stop_original(path:&Path)->Result<()> {
    normal_absolute(path)?;
    let started=Instant::now();
    let initial=started+Duration::from_secs(60);
    let source=UnixProtectedArtifactSource::open_original(path,MAX_REQUEST,true)?;
    let prepared=(||->Result<_> {
        let bytes=source.read_bounded_until(initial)?;
        let request:StopOriginalRequest=serde_json::from_slice(&bytes)?;
        normal_absolute(&request.data_dir)?;
        if request.version!=1 || !(1..=60000).contains(&request.timeout_ms) || path.starts_with(&request.data_dir) {
            return Err("explicit bounded ordinary stop request required outside data root".into());
        }
        let deadline=started+Duration::from_millis(request.timeout_ms);
        let inspection=request.inspection.bounds(remaining(deadline)?)?;
        reread(&source,&bytes,deadline)?;
        Ok((request,inspection,deadline))
    })();
    // The request's real input descriptor closes before the writer is opened.
    let closed=source.close_retaining().map_err(|failure|failure.close_remaining().retain_and_report())?;
    let (request,inspection,deadline)=prepared?;
    let local=sync_extend_reconcile::LocalSpace::open(&request.data_dir)?;
    match local.stop_for_original_native_adoption_until(&request.page_request_id,
        sync_extend_reconcile::OriginalNativeInputBounds {maximum_operations:request.maximum_operations,maximum_content_bytes:request.maximum_content_bytes},inspection,deadline) {
        Ok(stopped)=>super::print(&serde_json::json!({"state":"ordinary_stopped","journal_mode":"delete","received_input":stopped.page().summary()?,"input_closed_descriptors":closed.actual_closed_descriptors(),"applied":false})),
        Err(failure)=>{
            let error=failure.to_string();
            match failure.close_remaining() {Ok(())=>Err(error.into()),Err(failure)=>Err(failure.into())}
        }
    }
}
