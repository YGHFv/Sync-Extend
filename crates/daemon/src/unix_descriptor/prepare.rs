//! Build a usable descriptor from actual original archive bytes and namespace.
//! This imports an already exported archive; it never certifies stopped capture.
use super::*;
use sync_extend_platform_fs::{
    SealedUnixProtectedArtifact, UnixProtectedArtifactCreator, UnixProtectedArtifactParent,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u32,
    archive: PathBuf,
    archive_bounds: ArchiveBounds,
    data: PathBuf,
    worktree: PathBuf,
    inspection: Inspection,
    restore: RestoreBounds,
    max_content_hash_bytes: u64,
    native_history: bool,
    #[serde(default)]
    ordinary_adoption:bool,
}

pub fn run(path: &Path, output: &Path) -> Result<()> {
    let mut sources = Vec::new();
    let mut namespace = None;
    let mut parent = None;
    let mut creator: Option<UnixProtectedArtifactCreator> = None;
    let mut sealed: Option<SealedUnixProtectedArtifact> = None;
    let mut close = UnixOriginalCloseAttempt::new();
    let operation = (|| -> Result<Value> {
        if !normalized(path) || !normalized(output) || path == output {
            return Err("independent normalized prepare request/output required".into());
        }
        sources.push(UnixProtectedArtifactSource::open_original(
            path,
            DESCRIPTOR_LIMIT,
            true,
        )?);
        let request_bytes = sources[0].read_bounded()?;
        let request: Request = serde_json::from_slice(&request_bytes)?;
        if request.version != 1 {
            return Err("unsupported Unix prepare request version".into());
        }
        request.archive_bounds.validate()?;
        request.inspection.bounds().validate()?;
        if ![&request.archive, &request.data, &request.worktree]
            .into_iter()
            .all(|p| normalized(p))
            || !independent(&request.data, &request.worktree)
            || [&request.data, &request.worktree].into_iter().any(|root| {
                !independent(path, root)
                    || !independent(output, root)
                    || !independent(&request.archive, root)
            })
            || request.archive == path
            || request.archive == output
            || request.max_content_hash_bytes == 0
            || request.max_content_hash_bytes > 256 * 1024 * 1024
        {
            return Err("bounded independent archive/target/prepare paths required".into());
        }
        sources.push(UnixProtectedArtifactSource::open_original(
            &request.archive,
            usize::try_from(request.archive_bounds.archive_bytes)?,
            true,
        )?);
        if sources[0].key() == sources[1].key() {
            return Err("prepare request and archive original files alias".into());
        }
        let bytes = sources[1].read_bounded()?;
        let digest = ContentId::hash(&bytes);
        let archive = FramedNodeArchive::verify_framing(bytes, &digest, request.archive_bounds)?
            .verify_node_state(
                request.archive_bounds,
                request.inspection.bounds(),
                request.max_content_hash_bytes,
            )?;
        // Validate every restore allocation before generating an apparently
        // usable descriptor, without obtaining a target writer or creating it.
        let required_bytes=if request.ordinary_adoption {
            if request.native_history {return Err("ordinary adoption cannot claim restored native history".into());}
            archive.ordinary_unix_adoption_required_bytes(&request.data,&request.worktree,request.inspection.bounds(),request.restore.bounds())?
        } else {
        let prepared = if request.native_history {
            archive.prepare_unix_restore_with_native_history(
                &request.data,
                &request.worktree,
                request.inspection.bounds(),
                request.restore.bounds(),
            )?
        } else {
            archive.prepare_unix_restore(
                &request.data,
                &request.worktree,
                request.inspection.bounds(),
                request.restore.bounds(),
            )?
        };
        let required_bytes = prepared.required_bytes();
        drop(prepared);
        required_bytes
        };
        namespace = Some(OriginalUnixNamespace::acquire_current()?);
        let observed = namespace
            .as_ref()
            .ok_or("actual original namespace absent")?
            .observed_key()?;
        let descriptor = Descriptor {
            version: 1,
            archive: request.archive,
            archive_digest: digest,
            archive_bounds: request.archive_bounds,
            expected_space: archive.space().clone(),
            expected_device: archive.device().clone(),
            expected_namespace: NamespaceKey {
                device: observed.device,
                inode: observed.inode,
                uid: observed.uid,
            },
            data: request.data,
            worktree: request.worktree,
            inspection: request.inspection,
            restore: request.restore,
            max_content_hash_bytes: request.max_content_hash_bytes,
            native_history: request.native_history,
            generation: None,
            previous_descriptor_digest: None,
        };
        descriptor.validate(output)?;
        let descriptor_bytes = serde_json::to_vec_pretty(&descriptor)?;
        if descriptor_bytes.len() > DESCRIPTOR_LIMIT {
            return Err("generated Unix descriptor exceeds fixed input limit".into());
        }
        // Same original-FD byte checks run immediately before the output CREATE.
        if sources[0].read_bounded()? != request_bytes
            || ContentId::hash(&sources[1].read_bounded()?) != descriptor.archive_digest
        {
            return Err("original Unix prepare input changed".into());
        }
        let output_parent = output.parent().ok_or("descriptor output parent absent")?;
        let name = output
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("UTF8 descriptor output leaf required")?;
        parent = Some(UnixProtectedArtifactParent::open_private(output_parent)?);
        let held_parent = parent.as_ref().ok_or("actual output parent absent")?;
        held_parent.require_absent(name)?;
        match held_parent.create_new(name) {
            Ok(original) => creator = Some(original),
            Err(failure) => {
                if let Some(created) = failure.original_created {
                    close.append_result(created.close_retaining());
                }
                return Err(failure.error.into());
            }
        }
        creator
            .as_mut()
            .ok_or("actual descriptor creator absent")?
            .write_and_sync(&descriptor_bytes)?;
        match creator
            .take()
            .ok_or("actual descriptor creator absent")?
            .seal(&descriptor_bytes)
        {
            Ok(original) => sealed = Some(original),
            Err(failure) => {
                creator = Some(failure.original_creator);
                return Err(failure.error.into());
            }
        }
        namespace
            .as_ref()
            .ok_or("actual namespace absent")?
            .verify_current()?;
        Ok(
            json!({"descriptor":output, "descriptor_digest":ContentId::hash(&descriptor_bytes),
            "archive_digest":descriptor.archive_digest, "space":descriptor.expected_space,
            "device":descriptor.expected_device, "required_bytes":required_bytes,
            "target_created":false, "namespace_verified":true,
            "stopped_capture_performed":false}),
        )
    })();
    if let Some(original) = sealed {
        close.append_result(original.close_retaining());
    }
    if let Some(original) = creator {
        close.append_result(original.close_retaining());
    }
    if let Some(original) = parent {
        close.append_result(original.close_retaining());
    }
    let namespace_close = namespace.map(|original| original.close_retaining());
    for source in sources.into_iter().rev() {
        close.append_result(source.close_retaining());
    }
    let ordinary_close = close.finish().map_err(|failure| -> Box<dyn Error> {
        failure.close_remaining().retain_and_report().into()
    });
    let namespace_close = match namespace_close {
        Some(Ok(closed)) => Ok(closed.actual_closed_descriptors()),
        Some(Err(failure)) => {
            let (error, retained) = failure.close_remaining().into_error_pair();
            drop(retained);
            Err(Box::<dyn Error>::from(error))
        }
        None => Ok(0),
    };
    // Preserve the operation's first error and every independent actual-close
    // failure. An output left by a failed write is never deleted or reused here.
    let mut first = None;
    let value = match operation {
        Ok(value) => Some(value),
        Err(error) => {
            first = Some(error);
            None
        }
    };
    let mut later = Vec::new();
    let mut resource_count = 0;
    let mut namespace_count = 0;
    for result in [
        ordinary_close.map(|c| {
            resource_count = c.actual_closed_descriptors();
        }),
        namespace_close.map(|c| {
            namespace_count = c;
        }),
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
    let mut value = value.ok_or("descriptor preparation returned no result")?;
    value["actual_closed_descriptors"] = json!(resource_count);
    value["namespace_closed_descriptors"] = json!(namespace_count);
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}
