//! A single actual file is a separate native root; no directory is invented.
use super::super::super::observe_fd;
use super::*;

pub(super) struct FileRoot {
    before: FileObservation,
    source: PathBuf,
    destination: PathBuf,
}
pub(super) struct RootReference<'a, 'n> {
    pub namespace: &'a NamespaceLoan<'n>,
    pub path: PathBuf,
    pub parent: UnixProtectedArtifactKey,
    pub observation: FileObservation,
}

fn file_original<'a, 'n>(
    members: &'a Members<'n>,
) -> io::Result<(
    &'a NamespaceLoan<'n>,
    &'a Arc<AnchoredParent>,
    &'a CString,
    &'a File,
    FileObservation,
    bool,
)> {
    if !members.directories.is_empty() || members.observed.len() + members.sealed.len() != 1 {
        return Err(refuse("exactly one actual file root required"));
    }
    if let Some(file) = members.observed.first() {
        file.verify()?;
        Ok((
            &file.namespace,
            file.parent
                .as_ref()
                .ok_or_else(|| refuse("actual file parent absent"))?,
            &file.component,
            file.original
                .as_ref()
                .ok_or_else(|| refuse("actual file absent"))?,
            file.captured,
            false,
        ))
    } else {
        let file = &members.sealed[0];
        file.verify()?;
        Ok((
            &file.original.namespace,
            &file.original.original.parent,
            &file.original.original.component,
            &file.original.original.file,
            file.captured,
            true,
        ))
    }
}

pub(super) fn root_reference<'a, 'n>(
    members: &'a Members<'n>,
) -> io::Result<RootReference<'a, 'n>> {
    if let Some(root) = members.directories.first() {
        root.verify()?;
        let anchors = &root.original.original.directories;
        let last = anchors
            .last()
            .ok_or_else(|| refuse("actual directory root absent"))?;
        return Ok(RootReference {
            namespace: &root.namespace,
            path: root.path().to_path_buf(),
            parent: root.parent_key()?,
            observation: observe_fd(last.file.as_raw_fd())?,
        });
    }
    let (namespace, parent, name, file, before, _) = file_original(members)?;
    if observe_fd(file.as_raw_fd())? != before {
        return Err(refuse("actual file root changed"));
    }
    Ok(RootReference {
        namespace,
        path: parent
            .path
            .join(name.to_str().map_err(|_| refuse("UTF8 root component"))?),
        parent: parent.key()?,
        observation: before,
    })
}

pub(super) fn prepare(
    members: &Members<'_>,
    namespace: &NamespaceLoan<'_>,
    target: &Arc<AnchoredParent>,
    name: &str,
    maximum_members: usize,
    maximum_parent_fds: usize,
    occupied: Option<&Members<'_>>,
) -> Result<Prepared, PrefixFailure> {
    if maximum_members == 0
        || maximum_members > 4096
        || maximum_parent_fds == 0
        || maximum_parent_fds > 262144
    {
        return Err(refuse("bounded original file root admission required").into());
    }
    let (source_namespace, parent, component_name, file, before, _) = file_original(members)?;
    namespace.verify_current()?;
    target.verify()?;
    parent.verify()?;
    let source = parent.path.join(
        component_name
            .to_str()
            .map_err(|_| refuse("UTF8 file root"))?,
    );
    let destination = component(OsStr::new(name))?;
    let mount = mount_identity::mount_id(file.as_raw_fd())?;
    let descriptors = parent
        .directories
        .len()
        .checked_add(target.directories.len())
        .and_then(|n| n.checked_add(1))
        .ok_or_else(|| refuse("actual file root descriptors overflow"))?;
    if !source_namespace.same_original(namespace)
        || before.links != 1
        || before.mode & libc::S_IFMT != libc::S_IFREG
        || observe_fd(file.as_raw_fd())? != before
        || observe_slot(parent.fd()?, component_name)? != before
        || mount != mount_identity::mount_id(target.fd()?)?
        || parent.key()?.device != target.key()?.device
        || descriptors > maximum_parent_fds
    {
        return Err(refuse("same held namespace/file/source-slot/target/budget required").into());
    }
    let occupied_destination = match observe_slot(target.fd()?, &destination) {
        Err(error) if error.kind() == io::ErrorKind::NotFound && occupied.is_none() => None,
        Err(error) => return Err(error.into()),
        Ok(actual) if occupied.is_some() => {
            let held = root_reference(occupied.unwrap())?;
            if !held.namespace.same_original(namespace)
                || actual != held.observation
                || actual.key == before.key
                || held.parent != target.key()?
                || held.path != target.path.join(name)
                || mount_identity::slot_mount_id(target.fd()?, &destination)? != mount
            {
                return Err(refuse("actual distinct occupied file/tree root required").into());
            }
            Some(actual.key)
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "original file destination exists",
            )
            .into());
        }
    };
    Ok(Prepared {
        deadline: None,
        file_root: Some(FileRoot {
            before,
            source,
            destination: target.path.join(name),
        }),
        parents: Vec::new(),
        observed_parents: Vec::new(),
        sealed_parents: Vec::new(),
        root_index: 0,
        source_parent: parent.fd()?,
        source_name: component_name.clone(),
        target_fd: target.fd()?,
        destination,
        listings: Vec::new(),
        uses: Vec::new(),
        occupied_destination,
    })
}

pub(super) fn binding(
    members: &Members<'_>,
    prepared: &Prepared,
    namespace: &NamespaceLoan<'_>,
    target: &AnchoredParent,
) -> io::Result<OriginalUnixSubtreeBinding> {
    let (_, parent, _, _, actual, fresh) = file_original(members)?;
    let root = prepared
        .file_root
        .as_ref()
        .ok_or_else(|| refuse("actual admitted file root absent"))?;
    if actual != root.before {
        return Err(refuse("same admitted file root capture required"));
    }
    Ok(OriginalUnixSubtreeBinding {
        namespace: described_key(namespace.key()?),
        directories: Vec::new(),
        files: vec![OriginalUnixSubtreeFileBinding {
            path: root.source.clone(),
            identity: described_key(actual.key),
            parent: None,
            bytes: actual.bytes,
            mode: actual.mode,
            links: actual.links,
            modified: (actual.modified_seconds, actual.modified_nanoseconds),
            changed: (actual.changed_seconds, actual.changed_nanoseconds),
            fresh,
        }],
        target_ancestors: described_ancestors(target),
        source_path: root.source.clone(),
        destination_path: root.destination.clone(),
        held_and_prepared_descriptors: parent.directories.len() + target.directories.len() + 1,
        occupied_destination: prepared.occupied_destination.map(described_key),
        root_file_ancestors: described_ancestors(parent),
    })
}

pub(super) fn execute<'n>(
    mut batch: OriginalUnixSubtree<'n>,
    mut prepared: Prepared,
    namespace: &NamespaceLoan<'_>,
    target: &Arc<AnchoredParent>,
) -> Result<OriginalUnixSubtree<'n>, OriginalUnixSubtreeFailure<'n>> {
    let mut renamed = false;
    let mut previous = None;
    let result = (|| -> io::Result<()> {
        let members = batch
            .members
            .as_ref()
            .ok_or_else(|| refuse("actual file batch absent"))?;
        let (source_namespace, parent, name, file, before, _) = file_original(members)?;
        let root = prepared
            .file_root
            .as_ref()
            .ok_or_else(|| refuse("same prepared file root absent"))?;
        namespace.verify_current()?;
        target.verify()?;
        parent.verify()?;
        if !source_namespace.same_original(namespace)
            || before != root.before
            || parent.fd()? != prepared.source_parent
            || name != &prepared.source_name
            || target.fd()? != prepared.target_fd
            || observe_fd(file.as_raw_fd())? != before
            || observe_slot(parent.fd()?, name)? != before
            || mount_identity::mount_id(file.as_raw_fd())?
                != mount_identity::mount_id(target.fd()?)?
        {
            return Err(refuse("actual admitted file root changed before rename"));
        }
        match observe_slot(target.fd()?, &prepared.destination) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "retained target slot not vacant",
                ));
            }
        }
        // SAFETY: owning actual namespace, original parents, file and exact
        // names remain retained. NOREPLACE cannot remove an occupied target.
        if unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                prepared.source_parent,
                prepared.source_name.as_ptr(),
                prepared.target_fd,
                prepared.destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        renamed = true;
        // Transfer the real parent/name immediately, before every fallible
        // durability check. A failed postcondition never fabricates rollback.
        let members = batch.members.as_mut().unwrap();
        let (file, captured) = if let Some(file) = members.observed.first_mut() {
            previous = Some(std::mem::replace(
                file.parent.as_mut().unwrap(),
                Arc::clone(target),
            ));
            std::mem::swap(&mut file.component, &mut prepared.destination);
            (file.original.as_ref().unwrap(), &mut file.captured)
        } else {
            let file = &mut members.sealed[0];
            previous = Some(std::mem::replace(
                &mut file.original.original.parent,
                Arc::clone(target),
            ));
            std::mem::swap(
                &mut file.original.original.component,
                &mut prepared.destination,
            );
            (&file.original.original.file, &mut file.captured)
        };
        previous
            .as_ref()
            .unwrap()
            .directories
            .last()
            .unwrap()
            .file
            .sync_all()?;
        target.directories.last().unwrap().file.sync_all()?;
        let actual = observe_fd(file.as_raw_fd())?;
        if !actual.same_object(root.before)
            || actual.bytes != root.before.bytes
            || actual.modified_seconds != root.before.modified_seconds
            || actual.modified_nanoseconds != root.before.modified_nanoseconds
        {
            return Err(refuse("actual relocated file capture differs"));
        }
        *captured = actual;
        file_original(members)?;
        namespace.verify_current()?;
        target.verify()?;
        Ok(())
    })();
    let mut close = UnixOriginalCloseAttempt::new();
    if let Some(parent) = previous {
        if let Ok(parent) = Arc::try_unwrap(parent) {
            parent.close_into_attempt(&mut close);
        }
    }
    let terminal = close.finish().err();
    let result = merge_close(result.map_err(Into::into), terminal);
    match result {
        Ok(()) => Ok(batch),
        Err(mut failure) => {
            batch.close_failures.append(&mut failure.terminal);
            Err(OriginalUnixSubtreeFailure {
                error: failure.error,
                renamed,
                original: batch,
            })
        }
    }
}
