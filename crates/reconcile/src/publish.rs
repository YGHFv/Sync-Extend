use crate::{
    check_ancestors,
    fault::checkpoint,
    filesystem::{
        metadata_matches_observed, physical_identity, platform_metadata_for_apply, ObservedFile,
    },
    now_ms, LocalSpace, ReconcileError, Result,
};
use same_file::Handle;
use serde::Serialize;
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use sync_extend_cas::{is_reparse, sync_directory};
use sync_extend_core_model::*;
use sync_extend_journal::{PublicationIntent, PublicationState};

#[derive(Serialize)]
pub struct PublishResult {
    pub transaction_id: EntryId,
    pub requested_path: PortablePath,
    pub published_path: PortablePath,
    pub conflict_copy: bool,
    pub snapshot_id: SnapshotId,
    pub local_committed: bool,
    pub remote_backup_complete: bool,
}

impl LocalSpace {
    pub fn publish_file(&mut self, source: &Path, path: PortablePath) -> Result<PublishResult> {
        self.recover()?;
        let (source, observed) = self.observe_source(source)?;
        self.scan_without_recovery()?;
        let (content, metadata) = self.import_observed_source_with_metadata(&source, observed)?;
        let id = self.begin_content_with_metadata(path, content, metadata, None)?;
        self.recover_transaction(&id)?;
        self.publication_result(&id)
    }

    pub(crate) fn import_source(&self, source: &Path) -> Result<FileManifest> {
        let (source, observed) = self.observe_source(source)?;
        self.import_observed_source(&source, observed)
    }

    pub(crate) fn observe_source(&self, source: &Path) -> Result<(PathBuf, ObservedFile)> {
        check_ancestors(source)?;
        let metadata = fs::symlink_metadata(source)?;
        if !metadata.is_file() || metadata.file_type().is_symlink() || is_reparse(&metadata) {
            return Err(ReconcileError::Invariant(
                "publication source must be a regular file",
            ));
        }
        let source = fs::canonicalize(source)?;
        if source.starts_with(&self.data_dir) {
            return Err(ReconcileError::Invariant(
                "cannot publish internal data or device secrets",
            ));
        }
        if source.components().any(|component| {
            component.as_os_str().to_str().is_some_and(|part| {
                [".sync-extend", ".sync-tmp", ".git"]
                    .iter()
                    .any(|reserved| part.eq_ignore_ascii_case(reserved))
            })
        }) {
            return Err(ReconcileError::Invariant(
                "cannot publish internal worktree metadata",
            ));
        }
        let observed = ObservedFile::open(&source)?;
        if observed.metadata.len() > self.limits.max_file_bytes {
            return Err(ReconcileError::ResourceLimit("file bytes"));
        }
        if observed.metadata.len() > self.limits.max_staging_bytes {
            return Err(ReconcileError::ResourceLimit("publication staging bytes"));
        }
        Ok((source, observed))
    }

    pub(crate) fn import_observed_source(
        &self,
        source: &Path,
        observed: ObservedFile,
    ) -> Result<FileManifest> {
        Ok(self
            .import_observed_source_with_metadata(source, observed)?
            .0)
    }

    pub(crate) fn import_observed_source_with_metadata(
        &self,
        source: &Path,
        observed: ObservedFile,
    ) -> Result<(FileManifest, Option<PortableEntryMetadata>)> {
        checkpoint("after_publish_source_open");
        let metadata = observed.portable.clone();
        let content = self.cas.import_bounded(
            &observed.file,
            observed.metadata.len(),
            self.limits.max_scan_chunks,
        )?;
        observed.verify(source)?;
        if content.length != observed.metadata.len()
            || observed.metadata.modified()? != observed.file.metadata()?.modified()?
            || !file_matches(source, &content)?
        {
            return Err(ReconcileError::Unstable);
        }
        Ok((content, metadata))
    }

    pub fn restore_file(
        &mut self,
        snapshot: &SnapshotId,
        path: PortablePath,
    ) -> Result<PublishResult> {
        self.journal.retained_snapshot(&self.space_id, snapshot)?;
        self.recover()?;
        self.scan_without_recovery()?;
        let source = self.journal.snapshot(&self.space_id, snapshot)?;
        let source_entry = source
            .entries
            .values()
            .find(|entry| entry.path == path)
            .ok_or(ReconcileError::Invariant(
                "source snapshot does not contain this file",
            ))?;
        let content = source_entry
            .content
            .clone()
            .ok_or(ReconcileError::Invariant(
                "source snapshot does not contain this file",
            ))?;
        self.cas.verify(&content)?;
        let id = self.begin_content_with_metadata(
            path,
            content,
            source_entry.metadata.clone(),
            Some(snapshot.clone()),
        )?;
        self.recover_transaction(&id)?;
        self.publication_result(&id)
    }

    fn begin_content(
        &mut self,
        path: PortablePath,
        content: FileManifest,
        source: Option<SnapshotId>,
    ) -> Result<EntryId> {
        self.begin_content_with_metadata(path, content, None, source)
    }

    fn begin_content_with_metadata(
        &mut self,
        path: PortablePath,
        content: FileManifest,
        metadata: Option<PortableEntryMetadata>,
        source: Option<SnapshotId>,
    ) -> Result<EntryId> {
        self.begin_content_selected_slot_with_metadata(
            path,
            content,
            metadata,
            source,
            EntryId::random()?,
            EntryId::random()?,
            false,
            false,
        )
    }

    pub(crate) fn begin_content_with_ids(
        &mut self,
        path: PortablePath,
        content: FileManifest,
        source: Option<SnapshotId>,
        id: EntryId,
        entry_id: EntryId,
    ) -> Result<EntryId> {
        self.begin_content_selected(path, content, source, id, entry_id, false)
    }

    pub(crate) fn begin_content_selected(
        &mut self,
        path: PortablePath,
        content: FileManifest,
        source: Option<SnapshotId>,
        id: EntryId,
        entry_id: EntryId,
        native_only: bool,
    ) -> Result<EntryId> {
        self.begin_content_selected_slot(path, content, source, id, entry_id, native_only, false)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn begin_content_selected_slot(
        &mut self,
        path: PortablePath,
        content: FileManifest,
        source: Option<SnapshotId>,
        id: EntryId,
        entry_id: EntryId,
        native_only: bool,
        require_absent: bool,
    ) -> Result<EntryId> {
        self.begin_content_selected_slot_with_metadata(
            path,
            content,
            None,
            source,
            id,
            entry_id,
            native_only,
            require_absent,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn begin_content_selected_slot_with_metadata(
        &mut self,
        path: PortablePath,
        content: FileManifest,
        metadata: Option<PortableEntryMetadata>,
        source: Option<SnapshotId>,
        id: EntryId,
        entry_id: EntryId,
        native_only: bool,
        require_absent: bool,
    ) -> Result<EntryId> {
        self.verify_root()?;
        self.check_publication_limits(&content)?;
        self.parent_for(&path)?;
        self.cas.verify(&content)?;
        let manifest = self
            .manifest()?
            .ok_or(ReconcileError::Invariant("missing scanned baseline"))?;
        let requested_baseline = manifest
            .entries
            .values()
            .find(|entry| entry.path == path)
            .cloned();
        let occupied = requested_baseline.is_some() || self.occupied(&path)?;
        if require_absent && occupied {
            return Err(ReconcileError::Invariant(
                "requested publication slot became occupied",
            ));
        }
        let target_path = if occupied {
            self.conflict_path(&path, &id, 0)?
        } else {
            path.clone()
        };
        let root_identity = Some(physical_identity(&self.worktree)?);
        let parent_identity = Some(physical_identity(&self.parent_for(&target_path)?)?);
        let timestamp = now_ms()?;
        let completion = sync_extend_journal::PublicationCompletion::new(
            &manifest,
            &self.device_id,
            Entry {
                entry_id: entry_id.clone(),
                path: target_path.clone(),
                kind: EntryKind::File,
                content: Some(content.clone()),
                metadata,
            },
            timestamp,
        )?;
        let intent = PublicationIntent {
            format_version: FORMAT_VERSION,
            transaction_id: id.clone(),
            space_id: self.space_id.clone(),
            entry_id,
            requested_path: path,
            target_path,
            content,
            baseline_root: manifest.root()?,
            requested_baseline,
            source_snapshot: source,
            created_at_ms: timestamp,
            attempt: 0,
            root_identity,
            parent_identity,
            completion: Some(completion),
            native_only,
            remote: None,
        };
        self.journal.begin_publication(&intent)?;
        checkpoint("after_intent");
        Ok(id)
    }

    pub fn recover(&mut self) -> Result<Vec<PublishResult>> {
        self.journal.require_no_remote_rename(&self.space_id)?;
        self.journal.require_no_remote_delete(&self.space_id)?;
        self.journal.require_no_remote_replace(&self.space_id)?;
        let prepared_tree = self
            .journal
            .tree_restore_preparations(&self.space_id, self.limits.max_storage_entries)?
            .iter()
            .any(|p| p.writer_gate_held);
        self.journal
            .original_disposals(&self.space_id, self.limits.max_storage_entries)?;
        self.verify_root()?;
        self.journal
            .audit_gc_recovery(&self.space_id, self.limits.max_storage_entries)?;
        self.verify_root()?;
        self.journal
            .check_snapshot_prunings(&self.space_id, self.limits.max_storage_entries)?;
        if prepared_tree {
            return Ok(Vec::new());
        }
        self.recover_mutations()?;
        self.require_no_mutation()?;
        let publications = self.journal.outstanding_publications(&self.space_id)?;
        let mut results = Vec::new();
        for publication in publications {
            let id = publication.intent.transaction_id;
            self.recover_transaction(&id)?;
            results.push(self.publication_result(&id)?);
        }
        Ok(results)
    }

    pub(crate) fn publication_result(&self, id: &EntryId) -> Result<PublishResult> {
        let publication = self.journal.publication(id)?;
        Ok(PublishResult {
            transaction_id: id.clone(),
            conflict_copy: publication.intent.target_path != publication.intent.requested_path,
            requested_path: publication.intent.requested_path,
            published_path: publication.intent.target_path,
            snapshot_id: publication
                .committed_snapshot
                .ok_or(ReconcileError::Invariant("publication not committed"))?,
            local_committed: true,
            remote_backup_complete: false,
        })
    }

    pub(crate) fn recover_transaction(&mut self, id: &EntryId) -> Result<()> {
        loop {
            self.verify_root()?;
            let publication = self.journal.publication(id)?;
            self.journal.require_legacy_publication(id)?;
            let intent = publication.intent;
            if intent.space_id != self.space_id {
                return Err(ReconcileError::Invariant(
                    "publication belongs to another space",
                ));
            }
            let parent = self.parent_for(&intent.target_path)?;
            if intent.root_identity.as_ref() != Some(&physical_identity(&self.worktree)?)
                || intent.parent_identity.as_ref() != Some(&physical_identity(&parent)?)
            {
                return Err(ReconcileError::Invariant(
                    "persisted publication directory identity changed or missing",
                ));
            }
            let parent_identity = Handle::from_path(&parent)?;
            let root_identity = Handle::from_path(&self.worktree)?;
            let target = self.worktree.join(intent.target_path.as_str());
            let directory = parent.join(".sync-tmp").join(id.as_str());
            let payload = directory.join(format!("payload-{}", intent.attempt));
            if publication.state == PublicationState::Committed {
                self.cleanup(&intent, &directory)?;
                checkpoint("after_cleanup");
                self.journal.mark_publication_cleaned(id)?;
                return Ok(());
            }
            self.check_publication_limits(&intent.content)?;
            self.cas.verify(&intent.content)?;
            if let Some(completion) = &intent.completion {
                let owned = payload.try_exists()?
                    && same_owned_file(
                        &Handle::from_path(&payload)?,
                        &payload,
                        &target,
                        &intent.content,
                    )?;
                if self.occupied(&intent.target_path)? && !owned {
                    self.retarget(&intent)?;
                    continue;
                }
                let mut observed = self.stable_scan()?;
                if owned {
                    observed.remove(&intent.target_path);
                }
                // Content-only copies acquire their local metadata from the prepared
                // payload. Older Published transactions still own the same hard link.
                let admitted = completion.manifest.entries.get(&intent.entry_id).ok_or(
                    ReconcileError::Invariant("publication completion entry missing"),
                )?;
                let staged_metadata = if publication.state != PublicationState::Preparing
                    && admitted.metadata.is_none()
                    && payload.try_exists()?
                {
                    let staged = ObservedFile::open(&payload)?;
                    if owned {
                        staged.identity.verify(&target)?;
                    }
                    if observed_matches_content(&staged, &payload, &intent.content)? {
                        staged.portable
                    } else {
                        None
                    }
                } else {
                    None
                };
                if self.refresh_publication_observations(&intent, &observed, staged_metadata)? {
                    // Reload the durable plan before any staging or target effect.
                    continue;
                }
            }
            if publication.state == PublicationState::Preparing
                && !directory.join("owner").try_exists()?
            {
                self.reserve_internal_worktree(32)?;
            }
            ensure_temp_directory(
                &directory,
                id,
                publication.state == PublicationState::Preparing,
                intent.attempt,
            )?;
            staging_bytes(&directory, self.limits.max_staging_bytes)?;
            match publication.state {
                PublicationState::Preparing => {
                    prepare_payload(
                        self,
                        &directory,
                        &payload,
                        &intent,
                        self.limits.max_staging_bytes,
                    )?;
                    checkpoint("after_temp");
                    self.journal.advance_publication(
                        id,
                        PublicationState::Preparing,
                        PublicationState::Ready,
                    )?;
                    checkpoint("after_ready");
                }
                PublicationState::Ready => {
                    if !payload.try_exists()? {
                        self.retarget(&intent)?;
                        continue;
                    }
                    if !file_matches(&payload, &intent.content)? {
                        self.retarget(&intent)?;
                        continue;
                    }
                    let payload_identity = Handle::from_path(&payload)?;
                    if self.occupied(&intent.target_path)? {
                        if !same_owned_file(&payload_identity, &payload, &target, &intent.content)?
                        {
                            self.retarget(&intent)?;
                            continue;
                        }
                    } else {
                        self.verify_root()?;
                        verify_directory_identity(&self.worktree, &root_identity)?;
                        verify_directory_identity(&parent, &parent_identity)?;
                        // This primitive never replaces a destination created by a native writer.
                        match fs::hard_link(&payload, &target) {
                            Ok(()) => {
                                sync_directory(&parent)?;
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                                self.retarget(&intent)?;
                                continue;
                            }
                            Err(e) => return Err(e.into()),
                        }
                        checkpoint("after_link");
                    }
                    if !same_owned_file(&payload_identity, &payload, &target, &intent.content)? {
                        self.retarget(&intent)?;
                        continue;
                    }
                    self.journal.advance_publication(
                        id,
                        PublicationState::Ready,
                        PublicationState::Published,
                    )?;
                    checkpoint("after_published");
                }
                PublicationState::Published => {
                    if !payload.try_exists()? {
                        self.retarget(&intent)?;
                        continue;
                    }
                    let payload_identity = Handle::from_path(&payload)?;
                    if !same_owned_file(&payload_identity, &payload, &target, &intent.content)? {
                        self.retarget(&intent)?;
                        continue;
                    }
                    let scan = self.stable_scan()?;
                    checkpoint("before_commit");
                    self.verify_root()?;
                    verify_directory_identity(&self.worktree, &root_identity)?;
                    verify_directory_identity(&parent, &parent_identity)?;
                    let admitted_metadata = intent
                        .completion
                        .as_ref()
                        .and_then(|completion| completion.manifest.entries.get(&intent.entry_id))
                        .map(|entry| entry.metadata.clone());
                    if !same_owned_file(&payload_identity, &payload, &target, &intent.content)?
                        || scan.get(&intent.target_path).is_none_or(|entry| {
                            entry.content.as_ref() != Some(&intent.content)
                                || admitted_metadata
                                    .as_ref()
                                    .is_some_and(|metadata| entry.metadata != *metadata)
                        })
                    {
                        self.retarget(&intent)?;
                        continue;
                    }
                    self.commit_scan(&scan, Some(&intent))?;
                    checkpoint("after_commit");
                }
                PublicationState::Committed => unreachable!(),
            }
        }
    }

    fn retarget(&mut self, intent: &PublicationIntent) -> Result<()> {
        let next = intent
            .attempt
            .checked_add(1)
            .filter(|attempt| *attempt <= 16)
            .ok_or(ReconcileError::Invariant(
                "too many publication conflicts; intent and objects preserved",
            ))?;
        let path = self.conflict_path(&intent.requested_path, &intent.transaction_id, next)?;
        self.journal
            .retarget_publication(&intent.transaction_id, path)?;
        Ok(())
    }

    pub(crate) fn check_publication_limits(&self, content: &FileManifest) -> Result<()> {
        if content.length > self.limits.max_file_bytes {
            return Err(ReconcileError::ResourceLimit("file bytes"));
        }
        if content.length > self.limits.max_staging_bytes {
            return Err(ReconcileError::ResourceLimit("publication staging bytes"));
        }
        if content.chunks.len() > self.limits.max_scan_chunks {
            return Err(ReconcileError::ResourceLimit("publication chunks"));
        }
        Ok(())
    }

    pub(crate) fn parent_for(&self, path: &PortablePath) -> Result<PathBuf> {
        let parent = path
            .parent()
            .map_or_else(|| self.worktree.clone(), |p| self.worktree.join(p.as_str()));
        check_ancestors(&parent)?;
        let metadata = fs::symlink_metadata(&parent)?;
        if !metadata.is_dir() {
            return Err(ReconcileError::Invariant(
                "destination parent must already be an accessible directory",
            ));
        }
        Ok(parent)
    }

    pub(crate) fn occupied(&self, path: &PortablePath) -> Result<bool> {
        let parent = self.parent_for(path)?;
        let name = path.as_str().rsplit('/').next().unwrap_or("");
        for child in fs::read_dir(parent)? {
            let name_on_disk = child?.file_name();
            let name_on_disk = name_on_disk
                .to_str()
                .ok_or(ReconcileError::Invariant("non-UTF8 destination sibling"))?;
            if name_on_disk.to_uppercase() == name.to_uppercase() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn conflict_path(
        &self,
        requested: &PortablePath,
        id: &EntryId,
        attempt: u32,
    ) -> Result<PortablePath> {
        let parent = requested
            .parent()
            .map_or(String::new(), |p| format!("{p}/"));
        let name = requested.as_str().rsplit('/').next().unwrap_or("");
        let (stem, extension) = name
            .rsplit_once('.')
            .filter(|(stem, _)| !stem.is_empty())
            .map_or((name, ""), |(stem, extension)| (stem, extension));
        let suffix = format!(
            ".conflict-{}-{}-{attempt}",
            &self.device_id.as_str()[..8],
            id.as_str()
        );
        let extension = if extension.is_empty() {
            String::new()
        } else {
            format!(".{extension}")
        };
        let allowance = 255usize.checked_sub(suffix.len() + extension.len()).ok_or(
            ReconcileError::Invariant("extension too long for a conflict name"),
        )?;
        let mut end = stem.len().min(allowance);
        while !stem.is_char_boundary(end) {
            end -= 1;
        }
        let candidate = PortablePath::new(format!("{parent}{}{suffix}{extension}", &stem[..end]))?;
        Ok(candidate)
    }

    fn cleanup(&self, intent: &PublicationIntent, directory: &Path) -> Result<()> {
        if !directory.try_exists()? {
            return Ok(());
        }
        ensure_temp_directory(directory, &intent.transaction_id, false, intent.attempt)?;
        for attempt in 0..=intent.attempt {
            for name in [format!("building-{attempt}"), format!("payload-{attempt}")] {
                unlink_internal(&directory.join(name))?;
                checkpoint("during_cleanup");
            }
        }
        // Keep the tiny ownership marker so cleanup remains verifiable after a crash.
        sync_directory(directory)?;
        Ok(())
    }
}

fn ensure_temp_directory(directory: &Path, id: &EntryId, create: bool, attempt: u32) -> Result<()> {
    check_ancestors(directory)?;
    let base = directory
        .parent()
        .ok_or(ReconcileError::Invariant("missing temporary root"))?;
    if create {
        if !base.try_exists()? {
            fs::create_dir(base)?;
        }
        if !directory.try_exists()? {
            fs::create_dir(directory)?;
        }
    }
    if !fs::symlink_metadata(base)?.is_dir() || !fs::symlink_metadata(directory)?.is_dir() {
        return Err(ReconcileError::Invariant("unsafe temporary directory"));
    }
    let owner = directory.join("owner");
    if !owner.try_exists()? && create {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&owner)?;
        file.write_all(id.as_str().as_bytes())?;
        file.sync_all()?;
        sync_directory(directory)?;
        sync_directory(base)?;
    }
    let observed = ObservedFile::open(&owner)?;
    let mut marker = Vec::new();
    (&observed.file).take(33).read_to_end(&mut marker)?;
    observed.verify(&owner)?;
    if observed.metadata.len() != 32 || marker != id.as_str().as_bytes() {
        return Err(ReconcileError::Invariant(
            "temporary transaction ownership mismatch",
        ));
    }
    for child in fs::read_dir(directory)? {
        let child = child?;
        let name = child.file_name();
        let known = name.to_str().is_some_and(|name| {
            name == "owner"
                || (0..=attempt)
                    .any(|n| name == format!("building-{n}") || name == format!("payload-{n}"))
        });
        let metadata = fs::symlink_metadata(child.path())?;
        if !known
            || !metadata.is_file()
            || metadata.file_type().is_symlink()
            || is_reparse(&metadata)
        {
            return Err(ReconcileError::Invariant(
                "unexpected transaction staging path",
            ));
        }
    }
    Ok(())
}

fn prepare_payload(
    local: &LocalSpace,
    directory: &Path,
    payload: &Path,
    intent: &PublicationIntent,
    max_staging_bytes: u64,
) -> Result<()> {
    let metadata = intent
        .completion
        .as_ref()
        .and_then(|completion| completion.manifest.entries.get(&intent.entry_id))
        .and_then(|entry| entry.metadata.as_ref());
    if payload.try_exists()? {
        if file_matches(payload, &intent.content)? {
            if let Some(metadata) = metadata {
                let complete = ObservedFile::open(payload).is_ok_and(|observed| {
                    observed
                        .portable
                        .as_ref()
                        .is_some_and(|observed| metadata_matches_observed(metadata, observed))
                });
                if !complete {
                    let requested = platform_metadata_for_apply(metadata)?;
                    let file = OpenOptions::new().read(true).write(true).open(payload)?;
                    sync_extend_platform_fs::apply_portable_file_metadata(&file, &requested)?;
                    file.sync_all()?;
                }
            }
            return Ok(());
        }
        return Err(ReconcileError::Invariant(
            "transaction payload changed unexpectedly",
        ));
    }
    let building = directory.join(format!("building-{}", intent.attempt));
    unlink_internal(&building)?;
    if staging_bytes(directory, max_staging_bytes)?
        .checked_add(intent.content.length)
        .is_none_or(|bytes| bytes > max_staging_bytes)
    {
        return Err(ReconcileError::ResourceLimit("publication staging bytes"));
    }
    local.reserve_internal_worktree(intent.content.length)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&building)?;
    checkpoint("after_temp_created");
    local.cas.write_file(&intent.content, &mut file)?;
    file.sync_all()?;
    checkpoint("after_temp_flushed");
    if !file_matches(&building, &intent.content)? {
        return Err(ReconcileError::Unstable);
    }
    fs::hard_link(&building, payload)?;
    sync_directory(directory)?;
    fs::remove_file(building)?;
    if let Some(metadata) = metadata {
        let requested = platform_metadata_for_apply(metadata)?;
        sync_extend_platform_fs::apply_portable_file_metadata(&file, &requested)?;
        file.sync_all()?;
    }
    drop(file);
    Ok(())
}

fn same_owned_file(
    identity: &Handle,
    payload: &Path,
    target: &Path,
    content: &FileManifest,
) -> Result<bool> {
    match fs::symlink_metadata(target) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
        Ok(metadata)
            if !metadata.is_file()
                || metadata.file_type().is_symlink()
                || is_reparse(&metadata) =>
        {
            return Ok(false)
        }
        Ok(_) => {}
    }
    check_ancestors(target)?;
    let target_identity = Handle::from_path(target)?;
    Ok(identity == &target_identity
        && physical_identity(payload)? == physical_identity(target)?
        && file_matches(target, content)?)
}

fn verify_directory_identity(path: &Path, identity: &Handle) -> Result<()> {
    check_ancestors(path)?;
    if identity != &Handle::from_path(path)? {
        return Err(ReconcileError::Invariant(
            "publication directory identity changed",
        ));
    }
    Ok(())
}

pub(crate) fn file_matches(path: &Path, content: &FileManifest) -> Result<bool> {
    check_ancestors(path)?;
    let before = fs::symlink_metadata(path)?;
    if !before.is_file()
        || before.file_type().is_symlink()
        || is_reparse(&before)
        || before.len() != content.length
    {
        return Ok(false);
    }
    let observed = ObservedFile::open(path)?;
    Ok(before.modified()? == observed.metadata.modified()?
        && observed_matches_content(&observed, path, content)?)
}

fn observed_matches_content(
    observed: &ObservedFile,
    path: &Path,
    content: &FileManifest,
) -> Result<bool> {
    if observed.metadata.len() != content.length {
        return Ok(false);
    }
    let mut file = &observed.file;
    let mut hasher = blake3::Hasher::new();
    let mut remaining = content.length;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        if count as u64 > remaining {
            return Ok(false);
        }
        remaining -= count as u64;
        hasher.update(&buffer[..count]);
    }
    observed.verify(path)?;
    Ok(remaining == 0 && ContentId::from_hasher(&hasher) == content.content_id)
}

fn staging_bytes(directory: &Path, limit: u64) -> Result<u64> {
    let mut identities = BTreeSet::new();
    let mut bytes = 0u64;
    for child in fs::read_dir(directory)? {
        let child = child?;
        if child.file_name() == "owner" {
            continue;
        }
        let observed = ObservedFile::open(&child.path())?;
        if identities.insert(observed.identity.physical.clone()) {
            bytes = bytes
                .checked_add(observed.metadata.len())
                .filter(|bytes| *bytes <= limit)
                .ok_or(ReconcileError::ResourceLimit("publication staging bytes"))?;
        }
        observed.verify(&child.path())?;
    }
    Ok(bytes)
}

fn unlink_internal(path: &Path) -> Result<()> {
    check_ancestors(path)?;
    match fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.is_file()
                && !metadata.file_type().is_symlink()
                && !is_reparse(&metadata) =>
        {
            fs::remove_file(path)?;
        }
        Ok(_) => {
            return Err(ReconcileError::Invariant(
                "refusing cleanup of unexpected internal path",
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}
