use super::*;
use sync_extend_platform_fs::UnixProtectedArtifactParent;

#[derive(Serialize)]
pub(super) struct InstalledConfig {
    format_version: u32,
    archive_digest: ContentId,
    original_config_digest: ContentId,
    mapped_config_digest: ContentId,
    mapped_config_bytes: usize,
    installed_config: PathBuf,
    input_closed_descriptors: usize,
    output_closed_descriptors: usize,
}

pub(super) fn run(request: &Path, output: &Path, expected: &ContentId) -> Result<InstalledConfig> {
    // Finish both original input closes before acquiring the output parent.
    let prepared = prepare_mapping(request, Some(output))?;
    if prepared.mapping.mapped_digest() != expected {
        return Err("approved mapped config digest differs".into());
    }
    let deadline = prepared.deadline;
    let bytes = prepared.mapping.mapped_bytes();
    let parent_path = output.parent().ok_or("config output parent absent")?;
    let leaf = output
        .file_name()
        .and_then(|leaf| leaf.to_str())
        .ok_or("UTF8 config output leaf required")?;
    remaining(deadline)?;
    let parent = UnixProtectedArtifactParent::open_private(parent_path)?;
    let mut creator = None;
    let mut sealed = None;
    let mut close = UnixOriginalCloseAttempt::new();
    let work = (|| -> Result<()> {
        remaining(deadline)?;
        parent.require_absent(leaf)?;
        remaining(deadline)?;
        match parent.create_new(leaf) {
            Ok(file) => creator = Some(file),
            Err(failure) => {
                if let Some(original) = failure.original_created {
                    close.append_result(original.close_retaining());
                }
                return Err(failure.error.into());
            }
        }
        remaining(deadline)?;
        creator
            .as_mut()
            .ok_or("original config creator absent")?
            .write_and_sync(bytes)?;
        remaining(deadline)?;
        match creator
            .take()
            .ok_or("original config creator absent")?
            .seal(bytes)
        {
            Ok(file) => sealed = Some(file),
            Err(failure) => {
                creator = Some(failure.original_creator);
                return Err(failure.error.into());
            }
        }
        remaining(deadline)?;
        Ok(())
    })();
    if let Some(file) = sealed {
        close.append_result(file.close_retaining());
    }
    if let Some(file) = creator {
        close.append_result(file.close_retaining());
    }
    close.append_result(parent.close_retaining());
    let terminal = close
        .finish()
        .map_err(|failure| failure.close_remaining().retain_and_report());
    let closed = match (work, terminal) {
        (Ok(()), Ok(closed)) => closed,
        (Err(first), Ok(_)) => return Err(first),
        (Ok(()), Err(close)) => return Err(close.into()),
        (Err(first), Err(close)) => return Err(Box::new(OperationAndCloseFailure { first, close })),
    };
    remaining(deadline)?;
    Ok(InstalledConfig {
        format_version: 1,
        archive_digest: prepared.summary.archive_digest,
        original_config_digest: prepared.summary.original_config_digest,
        mapped_config_digest: prepared.summary.mapped_config_digest,
        mapped_config_bytes: bytes.len(),
        installed_config: output.into(),
        input_closed_descriptors: prepared.input_closed_descriptors,
        output_closed_descriptors: closed.actual_closed_descriptors(),
    })
}
