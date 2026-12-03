//! Capture sources through retained original FDs; preserve every failed prefix.
use super::*;
use sync_extend_platform_fs::{
    OriginalUnixNamespace, OriginalUnixNamespaceCloseFailure, SealedUnixProtectedArtifact,
    UnixProtectedArtifactCreator, UnixProtectedArtifactParent,
};
use sync_extend_reconcile::{
    capture_clean_stopped_unix_node, capture_clean_stopped_unix_node_with_config,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureRequest {
    format_version: u32,
    source_data: PathBuf,
    source_worktree: PathBuf,
    explicit_config: Option<PathBuf>,
    archive_bounds: ArchiveBounds,
    inspection: InspectionRequest,
    max_content_hash_bytes: u64,
    timeout_ms: u64,
}

#[derive(Serialize)]
pub(super) struct CaptureResult {
    format_version: u32,
    archive_digest: ContentId,
    archive_bytes: usize,
    original_journal_digest: ContentId,
    exported_journal_digest: ContentId,
    standalone_header_normalized: bool,
    source_closed_descriptors: usize,
    output_input_closed_descriptors: usize,
    namespace_closed_descriptors: usize,
    archive_output_created: bool,
    stopped_capture_performed: bool,
    target_created: bool,
    install_authority: bool,
    namespace_verified: bool,
}

#[derive(Debug)]
struct Failures {
    first: Box<dyn Error>,
    later: Vec<Box<dyn Error>>,
}
impl fmt::Display for Failures {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}", self.first)?;
        for later in &self.later {
            write!(out, "; later cleanup: {later}")?;
        }
        Ok(())
    }
}
impl Error for Failures {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.first.as_ref())
    }
}

/// The reported chain and actual retained namespace owner stay together.
#[derive(Debug)]
struct NamespaceCloseFailure {
    error: io::Error,
    _original: OriginalUnixNamespaceCloseFailure,
}
impl fmt::Display for NamespaceCloseFailure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "capture namespace close: {}", self.error)
    }
}
impl Error for NamespaceCloseFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.error)
    }
}

fn independent(left: &Path, right: &Path) -> bool {
    !left.starts_with(right) && !right.starts_with(left)
}

pub(super) fn run(path: &Path, output: &Path) -> Result<CaptureResult> {
    normal_absolute(path)?;
    normal_absolute(output)?;
    if !independent(path, output) {
        return Err("independent capture input/output required".into());
    }
    // One monotonic origin covers descriptor reads, source acquisition, every
    // inspection, final revalidation, output creation and all typed closes.
    let started = Instant::now();
    let initial_deadline = started + Duration::from_millis(60_000);
    let mut deadline = initial_deadline;
    let input = UnixProtectedArtifactSource::open_original(path, MAX_REQUEST, true)?;
    let mut namespace = None;
    let mut parent = None;
    let mut creator: Option<UnixProtectedArtifactCreator> = None;
    let mut sealed: Option<SealedUnixProtectedArtifact> = None;
    let mut close = UnixOriginalCloseAttempt::new();
    let operation = (|| -> Result<CaptureResult> {
        remaining(initial_deadline)?;
        let bytes = input.read_bounded()?;
        remaining(initial_deadline)?;
        let request: CaptureRequest = serde_json::from_slice(&bytes)
            .map_err(|_| "invalid stopped capture request encoding")?;
        if request.format_version != 1
            || !(1..=60_000).contains(&request.timeout_ms)
            || request.archive_bounds.archive_bytes > MAX_ARCHIVE as u64
            || request.max_content_hash_bytes == 0
            || request.max_content_hash_bytes > MAX_HASH
        {
            return Err("capture version, client byte bounds and deadline required".into());
        }
        deadline = started + Duration::from_millis(request.timeout_ms);
        remaining(deadline)?;
        request.archive_bounds.validate()?;
        normal_absolute(&request.source_data)?;
        normal_absolute(&request.source_worktree)?;
        if !independent(&request.source_data, &request.source_worktree)
            || [&request.source_data, &request.source_worktree]
                .into_iter()
                .any(|root| !independent(path, root) || !independent(output, root))
        {
            return Err("independent clean stopped capture roots and input/output required".into());
        }
        let inspection = request.inspection.bounds(remaining(deadline)?)?;
        reread(&input, &bytes, deadline)?;
        namespace = Some(OriginalUnixNamespace::acquire_current()?);
        let owner = namespace
            .as_ref()
            .ok_or("actual capture namespace absent")?;
        // The failure has no borrowed lifetime: every namespace loan has been
        // consumed through typed close, retaining static uncertain parents.
        let captured = if let Some(config) = &request.explicit_config {
            normal_absolute(config)?;
            if !independent(config, path) || !independent(config, output) {
                return Err(
                    "independent original config, capture request and output required".into(),
                );
            }
            capture_clean_stopped_unix_node_with_config(
                owner,
                &request.source_data,
                &request.source_worktree,
                config,
                request.archive_bounds,
                inspection,
                request.max_content_hash_bytes,
                deadline,
            )
        } else {
            capture_clean_stopped_unix_node(
                owner,
                &request.source_data,
                &request.source_worktree,
                request.archive_bounds,
                inspection,
                request.max_content_hash_bytes,
                deadline,
            )
        }
        .map_err(|failure| Box::new(failure.close_remaining()) as Box<dyn Error>)?;
        reread(&input, &bytes, deadline)?;
        let archive = captured.archive();
        let output_parent = output.parent().ok_or("capture output parent absent")?;
        let name = output
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("UTF8 archive output leaf required")?;
        // No output parent or creator is acquired until real source Closed.
        remaining(deadline)?;
        parent = Some(UnixProtectedArtifactParent::open_private(output_parent)?);
        let held = parent.as_ref().ok_or("actual output parent absent")?;
        held.require_absent(name)?;
        match held.create_new(name) {
            Ok(value) => creator = Some(value),
            Err(failure) => {
                if let Some(created) = failure.original_created {
                    close.append_result(created.close_retaining());
                }
                return Err(failure.error.into());
            }
        }
        remaining(deadline)?;
        creator
            .as_mut()
            .ok_or("actual archive creator absent")?
            .write_and_sync(archive.bytes())?;
        remaining(deadline)?;
        match creator
            .take()
            .ok_or("actual archive creator absent")?
            .seal(archive.bytes())
        {
            Ok(value) => sealed = Some(value),
            Err(failure) => {
                creator = Some(failure.original_creator);
                return Err(failure.error.into());
            }
        }
        reread(&input, &bytes, deadline)?;
        owner.verify_current()?;
        remaining(deadline)?;
        Ok(CaptureResult {
            format_version: 1,
            archive_digest: archive.digest().clone(),
            archive_bytes: archive.bytes().len(),
            original_journal_digest: captured.original_journal_digest().clone(),
            exported_journal_digest: captured.exported_journal_digest().clone(),
            standalone_header_normalized: captured.standalone_header_normalized(),
            source_closed_descriptors: captured.actual_closed_descriptors(),
            output_input_closed_descriptors: 0,
            namespace_closed_descriptors: 0,
            archive_output_created: true,
            stopped_capture_performed: true,
            target_created: false,
            install_authority: false,
            namespace_verified: true,
        })
    })();
    // Complete every independent close even after work or deadline failure.
    if let Some(value) = sealed {
        close.append_result(value.close_retaining());
    }
    if let Some(value) = creator {
        close.append_result(value.close_retaining());
    }
    if let Some(value) = parent {
        close.append_result(value.close_retaining());
    }
    close.append_result(input.close_retaining());
    let resource_close = close
        .finish()
        .map_err(|failure| Box::<dyn Error>::from(failure.close_remaining().retain_and_report()));
    let namespace_close = match namespace {
        Some(value) => value.close_retaining().map_err(|failure| {
            let (error, original) = failure.close_remaining().into_error_pair();
            Box::new(NamespaceCloseFailure {
                error,
                _original: original,
            }) as Box<dyn Error>
        }),
        None => Ok(UnixOriginalCloseAttempt::new()
            .finish()
            .expect("empty close")),
    };
    let mut first = None;
    let mut later = Vec::new();
    let value = match operation {
        Ok(value) => Some(value),
        Err(error) => {
            first = Some(error);
            None
        }
    };
    let mut resource_count = 0;
    let mut namespace_count = 0;
    for result in [
        resource_close.map(|closed| resource_count = closed.actual_closed_descriptors()),
        namespace_close.map(|closed| namespace_count = closed.actual_closed_descriptors()),
        remaining(deadline).map(|_| ()),
    ] {
        if let Err(error) = result {
            if first.is_none() {
                first = Some(error);
            } else {
                later.push(error);
            }
        }
    }
    if let Some(first) = first {
        return Err(Box::new(Failures { first, later }));
    }
    let mut value = value.ok_or("capture returned no result")?;
    value.output_input_closed_descriptors = resource_count;
    value.namespace_closed_descriptors = namespace_count;
    Ok(value)
}
