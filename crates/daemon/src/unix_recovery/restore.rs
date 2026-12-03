//! One bounded ordinary restore, holding both original inputs until typed close.
//! Borrowed failure owners remain in the archive/namespace lexical lifetime.
use super::*;
use sync_extend_platform_fs::{
    ClosedUnixOriginalResources, OriginalUnixNamespace, OriginalUnixNamespaceCloseFailure,
    UnixOriginalResourceCloseFailure,
};
use sync_extend_reconcile::{
    ClosedOriginalUnixRestore, OriginalUnixRestoreFailure, ReconcileError, UnixNodeRestoreBounds,
};

const MAX_RESTORE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_CREATIONS: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreBoundsRequest {
    maximum_creations: usize,
    maximum_file_bytes: u64,
    maximum_total_bytes: u64,
    maximum_journal_bytes: usize,
    journal_sidecar_bytes: u64,
}
impl RestoreBoundsRequest {
    fn bounds(&self) -> Result<UnixNodeRestoreBounds> {
        if self.maximum_creations == 0
            || self.maximum_creations > MAX_CREATIONS
            || self.maximum_file_bytes == 0
            || self.maximum_file_bytes > MAX_ARCHIVE as u64
            || self.maximum_total_bytes == 0
            || self.maximum_total_bytes > MAX_RESTORE_BYTES
            || self.maximum_journal_bytes > MAX_ARCHIVE
            || self.journal_sidecar_bytes > MAX_ARCHIVE as u64
        {
            return Err("explicit bounded restore client allocations required".into());
        }
        // The library additionally validates Journal minima, sidecar alignment,
        // complete allocation totals and every creation before original effects.
        Ok(UnixNodeRestoreBounds {
            maximum_creations: self.maximum_creations,
            maximum_file_bytes: self.maximum_file_bytes,
            maximum_total_bytes: self.maximum_total_bytes,
            maximum_journal_bytes: self.maximum_journal_bytes,
            journal_sidecar_bytes: self.journal_sidecar_bytes,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreRequest {
    format_version: u32,
    archive: PathBuf,
    archive_digest: ContentId,
    archive_bounds: ArchiveBounds,
    space: SpaceId,
    device: DeviceId,
    inspection: InspectionRequest,
    max_content_hash_bytes: u64,
    new_data: PathBuf,
    new_worktree: PathBuf,
    restore_bounds: RestoreBoundsRequest,
    timeout_ms: u64,
}

#[derive(Serialize)]
pub(super) struct RestoreResult {
    format_version: u32,
    archive_digest: ContentId,
    archive_bytes: usize,
    generation: u32,
    generation_record: PathBuf,
    generation_record_digest: ContentId,
    runtime_closed_descriptors: usize,
    input_closed_descriptors: usize,
    namespace_closed_descriptors: usize,
    target_created: bool,
    restore_performed: bool,
    namespace_verified: bool,
    config_installed: bool,
    service_started: bool,
    restart_authority: bool,
}

#[derive(Default)]
struct Inputs {
    request: Option<UnixProtectedArtifactSource>,
    archive: Option<UnixProtectedArtifactSource>,
}
impl Inputs {
    fn close_all(
        &mut self,
    ) -> std::result::Result<ClosedUnixOriginalResources, UnixOriginalResourceCloseFailure> {
        let mut close = UnixOriginalCloseAttempt::new();
        if let Some(source) = self.archive.take() {
            close.append_result(source.close_retaining());
        }
        if let Some(source) = self.request.take() {
            close.append_result(source.close_retaining());
        }
        close
            .finish()
            .map_err(UnixOriginalResourceCloseFailure::close_remaining)
    }
}

#[derive(Debug)]
struct Failures {
    first: Box<dyn Error>,
    later: Vec<Box<dyn Error>>,
}
impl fmt::Display for Failures {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}", self.first)?;
        for error in &self.later {
            write!(out, "; later terminal: {error}")?;
        }
        Ok(())
    }
}
impl Error for Failures {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.first.as_ref())
    }
}
fn note(
    first: &mut Option<Box<dyn Error>>,
    later: &mut Vec<Box<dyn Error>>,
    error: Box<dyn Error>,
) {
    if first.is_none() {
        *first = Some(error);
    } else {
        later.push(error);
    }
}

/// The typed error includes real UnixClosedPrefix witnesses. This structure is
/// only a failure diagnostic; it cannot issue Closed or reconstruct an owner.
#[derive(Debug)]
struct DrainedRuntimeFailure {
    error: ReconcileError,
    actual_closed_descriptors: usize,
    original_close: Option<UnixOriginalResourceCloseFailure>,
}
impl fmt::Display for DrainedRuntimeFailure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "{}; runtime retained=false; actual_closed_descriptors={}",
            self.error, self.actual_closed_descriptors
        )?;
        if let Some(close) = &self.original_close {
            write!(out, "; typed close: {close:?}")?;
        }
        Ok(())
    }
}
impl Error for DrainedRuntimeFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.error)
    }
}
#[derive(Debug)]
struct NamespaceFailure {
    error: io::Error,
    original: OriginalUnixNamespaceCloseFailure,
}
impl fmt::Display for NamespaceFailure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "restore namespace close: {}; actual_closed_descriptors={}; retained={}",
            self.error,
            self.original.actual_closed_descriptors(),
            self.original.retains_original_namespace()
        )
    }
}
impl Error for NamespaceFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.error)
    }
}

#[derive(Debug)]
struct InputFailure {
    error: io::Error,
    original: UnixOriginalResourceCloseFailure,
}
impl fmt::Display for InputFailure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "restore input close: {}; actual_closed_descriptors={}; retained_parent_scopes={}",
            self.error,
            self.original.actual_closed_descriptors,
            self.original.retained_parent_scopes()
        )
    }
}
impl Error for InputFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.error)
    }
}

/// A failed invocation keeps every completed phase's actual typed witness.
/// No scalar count is promoted into a Closed value.
struct FinalFailure {
    first: Box<dyn Error>,
    later: Vec<Box<dyn Error>>,
    runtime: Option<ClosedOriginalUnixRestore>,
    inputs: Option<ClosedUnixOriginalResources>,
    namespace: Option<ClosedUnixOriginalResources>,
}
impl fmt::Display for FinalFailure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}", self.first)?;
        for error in &self.later {
            write!(out, "; later terminal: {error}")?;
        }
        write!(
            out,
            "; actual Closed prefixes: runtime={}, inputs={}, namespace={}",
            self.runtime
                .as_ref()
                .map_or(0, ClosedOriginalUnixRestore::actual_closed_descriptors),
            self.inputs
                .as_ref()
                .map_or(0, ClosedUnixOriginalResources::actual_closed_descriptors),
            self.namespace
                .as_ref()
                .map_or(0, ClosedUnixOriginalResources::actual_closed_descriptors)
        )
    }
}
impl fmt::Debug for FinalFailure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, out)
    }
}
impl Error for FinalFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.first.as_ref())
    }
}

fn independent(left: &Path, right: &Path) -> bool {
    !left.starts_with(right) && !right.starts_with(left)
}
fn revalidate(inputs: &Inputs, request: &[u8], archive: &[u8], deadline: Instant) -> Result<()> {
    for (source, bytes) in [
        (
            inputs
                .request
                .as_ref()
                .ok_or("actual restore request absent")?,
            request,
        ),
        (
            inputs
                .archive
                .as_ref()
                .ok_or("actual restore archive absent")?,
            archive,
        ),
    ] {
        remaining(deadline)?;
        if source.read_bounded_until(deadline)? != bytes {
            return Err("original restore input bytes changed".into());
        }
        remaining(deadline)?;
    }
    Ok(())
}

fn runtime_failure(
    failure: OriginalUnixRestoreFailure<'_, '_>,
    prefix: Option<Box<dyn Error>>,
    inputs: &mut Inputs,
) -> Box<dyn Error> {
    let mut failure = failure.close_remaining();
    let actual_closed_descriptors = failure.actual_closed_descriptors();
    if failure.has_retained_originals() {
        // This branch does not escape a borrow as a static fake close. The
        // failure, archive and namespace remain live on the caller's stack.
        // Independent original inputs still receive both actual typed closes.
        let input_close = inputs.close_all();
        if let Some(first) = &prefix {
            eprintln!("syncd: restore refused: {first}");
        }
        eprintln!("syncd: restore retained failure: {}; runtime_actual_closed_descriptors={actual_closed_descriptors}; runtime_retained=true; namespace_retained=true; namespace_closed=false", failure.error);
        match &input_close {
            Ok(closed) => eprintln!(
                "syncd: restore input actual_closed_descriptors={}",
                closed.actual_closed_descriptors()
            ),
            Err(close) => {
                eprintln!("syncd: restore input typed close failed: {}; actual_closed_descriptors={}; uncertain_close_attempts={}; retained_parent_scopes={}", close.error, close.actual_closed_descriptors, close.uncertain_close_attempts, close.retained_parent_scopes());
                for later in close.later_errors() {
                    eprintln!("syncd: restore input later typed close: {later}");
                }
            }
        }
        // Neither process exit nor the eventual OS descriptor cleanup is Closed.
        // No borrowed owner is dropped or converted into a numeric certificate.
        std::process::exit(1);
    }
    let error = std::mem::replace(
        &mut failure.error,
        ReconcileError::Invariant("consumed drained restore diagnostic slot"),
    );
    let original_close = failure.original_close.take();
    // The getter proved there are no actual borrowed owners in this shell.
    // Its first/later diagnostics and typed Closed prefixes remain in error.
    drop(failure);
    let runtime: Box<dyn Error> = Box::new(DrainedRuntimeFailure {
        error,
        actual_closed_descriptors,
        original_close,
    });
    match prefix {
        Some(first) => Box::new(Failures {
            first,
            later: vec![runtime],
        }),
        None => runtime,
    }
}

pub(super) fn run(path: &Path) -> Result<RestoreResult> {
    normal_absolute(path)?;
    let started = Instant::now();
    let mut deadline = started + Duration::from_millis(60_000);
    let mut inputs = Inputs::default();
    inputs.request = Some(UnixProtectedArtifactSource::open_original(
        path,
        MAX_REQUEST,
        true,
    )?);
    let mut namespace = None;
    let operation = (|| -> Result<(RestoreResult, ClosedOriginalUnixRestore)> {
        let descriptor_bytes = inputs
            .request
            .as_ref()
            .ok_or("actual restore request absent")?
            .read_bounded_until(deadline)?;
        remaining(deadline)?;
        let request: RestoreRequest = serde_json::from_slice(&descriptor_bytes)
            .map_err(|_| "invalid stopped restore request encoding")?;
        if request.format_version != 1
            || !(1..=60_000).contains(&request.timeout_ms)
            || request.archive_bounds.archive_bytes > MAX_ARCHIVE as u64
            || request.max_content_hash_bytes == 0
            || request.max_content_hash_bytes > MAX_HASH
        {
            return Err("restore version, client byte bounds and deadline required".into());
        }
        deadline = started + Duration::from_millis(request.timeout_ms);
        remaining(deadline)?;
        request.archive_bounds.validate()?;
        normal_absolute(&request.archive)?;
        normal_absolute(&request.new_data)?;
        normal_absolute(&request.new_worktree)?;
        if !independent(&request.new_data, &request.new_worktree)
            || [path, request.archive.as_path()].into_iter().any(|source| {
                [&request.new_data, &request.new_worktree]
                    .into_iter()
                    .any(|root| !independent(source, root))
            })
        {
            return Err("independent restore roots and original inputs required".into());
        }
        // Canonical policy is persisted by native-history preparation. It must
        // remain the request's exact value; actual SQL inherits the absolute cap.
        let inspection = request.inspection.bounds(Duration::MAX)?;
        let restore_bounds = request.restore_bounds.bounds()?;
        inputs.archive = Some(UnixProtectedArtifactSource::open_original(
            &request.archive,
            usize::try_from(request.archive_bounds.archive_bytes)?,
            true,
        )?);
        let source = inputs
            .archive
            .as_ref()
            .ok_or("actual restore archive absent")?;
        if source.key()
            == inputs
                .request
                .as_ref()
                .ok_or("actual restore request absent")?
                .key()
        {
            return Err("restore request and archive must be distinct original inputs".into());
        }
        let archive_bytes = source.read_bounded_until(deadline)?;
        revalidate(&inputs, &descriptor_bytes, &archive_bytes, deadline)?;
        let archive = FramedNodeArchive::verify_framing_until(
            archive_bytes.clone(),
            &request.archive_digest,
            request.archive_bounds,
            deadline,
        )?
        .verify_node_state(
            request.archive_bounds,
            inspection,
            request.max_content_hash_bytes,
        )?;
        remaining(deadline)?;
        if archive.space() != &request.space || archive.device() != &request.device {
            return Err("restore archive space/device mismatch".into());
        }
        // Config remains refused by immutable planning before namespace/roots.
        let plan = archive.prepare_unix_restore_with_native_history_until(
            &request.new_data,
            &request.new_worktree,
            inspection,
            restore_bounds,
            deadline,
        )?;
        revalidate(&inputs, &descriptor_bytes, &archive_bytes, deadline)?;
        namespace = Some(OriginalUnixNamespace::acquire_current()?);
        let owner = namespace
            .as_ref()
            .ok_or("actual restore namespace absent")?;
        remaining(deadline)?;
        let restored = match plan.restore_originals(owner) {
            Ok(restored) => restored,
            Err(failure) => return Err(runtime_failure(failure, None, &mut inputs)),
        };
        let revalidated = revalidate(&inputs, &descriptor_bytes, &archive_bytes, deadline)
            .and_then(|()| {
                owner.verify_current()?;
                remaining(deadline)?;
                Ok(())
            });
        if let Err(first) = revalidated {
            return match restored.close_retaining() {
                Ok(closed) => Err(Box::new(FinalFailure {
                    first,
                    later: Vec::new(),
                    runtime: Some(closed),
                    inputs: None,
                    namespace: None,
                })),
                Err(failure) => Err(runtime_failure(failure, Some(first), &mut inputs)),
            };
        }
        let closed = match restored.close_with_generation_record() {
            Ok(closed) => closed,
            Err(failure) => return Err(runtime_failure(failure, None, &mut inputs)),
        };
        let observed = (|| -> Result<RestoreResult> {
            revalidate(&inputs, &descriptor_bytes, &archive_bytes, deadline)?;
            owner.verify_current()?;
            let (record, digest) = closed
                .generation_record()
                .ok_or("actual closed generation record absent")?;
            remaining(deadline)?;
            Ok(RestoreResult {
                format_version: 1,
                archive_digest: closed.archive_digest().clone(),
                archive_bytes: archive_bytes.len(),
                generation: 0,
                generation_record: record.into(),
                generation_record_digest: digest.clone(),
                runtime_closed_descriptors: closed.actual_closed_descriptors(),
                input_closed_descriptors: 0,
                namespace_closed_descriptors: 0,
                target_created: true,
                restore_performed: true,
                namespace_verified: true,
                config_installed: false,
                service_started: false,
                restart_authority: false,
            })
        })();
        match observed {
            Ok(result) => Ok((result, closed)),
            Err(first) => Err(Box::new(FinalFailure {
                first,
                later: Vec::new(),
                runtime: Some(closed),
                inputs: None,
                namespace: None,
            })),
        }
    })();
    let mut first = None;
    let mut later = Vec::new();
    let mut value = match operation {
        Ok(value) => Some(value),
        Err(error) => {
            note(&mut first, &mut later, error);
            None
        }
    };
    let mut input_closed = None;
    match inputs.close_all() {
        Ok(closed) => input_closed = Some(closed),
        Err(close) => {
            let (error, original) = close.into_error_pair();
            note(
                &mut first,
                &mut later,
                Box::new(InputFailure { error, original }),
            );
        }
    }
    let mut namespace_closed = None;
    if let Some(owner) = namespace {
        match owner.close_retaining() {
            Ok(closed) => namespace_closed = Some(closed),
            Err(failure) => {
                let (error, original) = failure.close_remaining().into_error_pair();
                note(
                    &mut first,
                    &mut later,
                    Box::new(NamespaceFailure { error, original }),
                );
            }
        }
    }
    if let Err(error) = remaining(deadline) {
        note(&mut first, &mut later, error);
    }
    if let Some(first) = first {
        return Err(Box::new(FinalFailure {
            first,
            later,
            runtime: value.take().map(|(_, closed)| closed),
            inputs: input_closed,
            namespace: namespace_closed,
        }));
    }
    let (mut value, _runtime_closed) = value.take().ok_or("restore returned no result")?;
    value.input_closed_descriptors = input_closed
        .as_ref()
        .ok_or("actual input Closed absent")?
        .actual_closed_descriptors();
    value.namespace_closed_descriptors = namespace_closed
        .as_ref()
        .ok_or("actual namespace Closed absent")?
        .actual_closed_descriptors();
    Ok(value)
}
