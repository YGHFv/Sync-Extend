use super::*;
use sync_extend_core_model::{
    Change, Entry, EntryId, EntryKind, Operation, OperationPayload, PortablePath, FORMAT_VERSION,
};

impl<'a, 'n> ReacquiredOriginalUnixNode<'a, 'n> {
    pub(super) fn create(&mut self, slot: &Slot, bytes: &[u8]) -> Result<()> {
        self.create_with_metadata(slot, bytes, None)
    }
    pub(super) fn create_with_metadata(&mut self, slot: &Slot, bytes: &[u8], metadata: Option<&sync_extend_core_model::PortableEntryMetadata>) -> Result<()> {
        let projected = metadata.map(crate::filesystem::projected_metadata).transpose()?;
        let requested = projected.as_ref().map(crate::filesystem::platform_metadata_for_apply).transpose()?;
        self.check_execution()?;
        let parent = slot.parent();
        let result = if parent.parts.is_empty() {
            self.root(slot.data)
                .create_file(slot.name(), (bytes.len() as u64).max(1))
        } else {
            self.directories
                .get(&parent)
                .ok_or(ReconcileError::Invariant(
                    "same original creation parent absent",
                ))?
                .create_file(slot.name(), (bytes.len() as u64).max(1))
        };
        let created = result.map_err(|mut failure| {
            let error = share_native_io(&mut failure.error);
            self.create_failures.push(failure);
            error
        })?;
        self.creations.push(created);
        self.check_execution()?;
        let file = self.creations.last_mut().expect("actual original creator");
        match self.execution_deadline {
            Some(end) => file.write_ordered_and_sync_until(&[bytes], end)?,
            None => file.write_ordered_and_sync(&[bytes])?,
        }
        self.check_execution()?;
        let created = self.creations.pop().unwrap();
        let sealed = match self.execution_deadline {
            Some(end) => created.seal_projected_metadata_until(&[bytes], requested.as_ref(), end),
            None => created.seal_projected_metadata(&[bytes], requested.as_ref()),
        }.map_err(|mut f| {
                let error = share_native_io(&mut f.error);
                if let Some(file) = f.original.take() {
                    self.creations.push(file);
                }
                error
            })?;
        self.created.insert(slot.clone(), sealed);
        if let Some(expected) = projected {
            let observed = crate::filesystem::portable_metadata_from_capture(self.created[slot].metadata()?)?;
            if !expected.matches_observed(&observed) { return Err(ReconcileError::Unstable); }
        }
        self.check_execution()?;
        Ok(())
    }
    pub(super) fn describe_created(&self, slot: &Slot, role: &str, bytes: &[u8]) -> Result<budget::Object> {
        let file = self
            .created
            .get(slot)
            .ok_or(ReconcileError::Invariant("actual sealed creation absent"))?;
        self.check_execution()?;
        Ok(budget::Object {
            role: role.into(),
            path: slot.parts.join("/"),
            original: budget::Key::observed(file.key()?),
            parent: budget::Key::observed(file.parent_key()?),
            bytes: file.bytes()?,
            digest: Some(super::super::plan::hash_until(bytes, self.execution_deadline)?),
            projected_metadata: if slot.data {
                None
            } else {
                Some(crate::filesystem::portable_metadata_from_capture(
                    file.metadata()?,
                )?)
            },
        })
    }
    /// Create a new root file using held CAS/worktree creators and one durable
    /// original-session intent. Replacement and nested callers use polling.
    pub fn create_root_file(
        &mut self,
        name: &str,
        bytes: &[u8],
    ) -> Result<sync_extend_core_model::SnapshotId> {
        self.require_uncontrolled_local_turn()?;
        self.verify()?;
        let path = PortablePath::new(name)?;
        if path.as_str().contains('/')
            || [".sync-extend", ".git", ".sync-tmp"]
                .iter()
                .any(|n| name.eq_ignore_ascii_case(n))
        {
            return Err(ReconcileError::Invariant(
                "new original Unix root file required",
            ));
        }
        for entry in self.manifest.entries.values() {
            self.check_execution()?;
            if entry.path == path {
                return Err(ReconcileError::Invariant("new original Unix root file required"));
            }
        }
        // Observe the actual data key again; the pure plan below cannot replace
        // this live original check or any later native/Journal admission.
        if budget::Key::observed(self.root(true).key()?) != self.record.data {
            return Err(ReconcileError::Invariant("original CREATE data root differs"));
        }
        let mut directories = std::collections::BTreeSet::new();
        for directory in self.directories.keys() {
            self.check_execution()?;
            directories.insert(directory.clone());
        }
        let prior = self.original_record_description(self.record.generation)?;
        let create_admission::RootFilePlan {
            path,
            content,
            prefixes,
            intent_name,
        } = create_admission::plan_root_file(
            &self.record,
            name,
            bytes,
            self.bounds,
            &directories,
            prior,
            &self.record_digest,
            self.execution_deadline,
        )?;
        self.check_execution()?;
        let entry_id = EntryId::random()?;
        let timestamp = crate::now_ms()?;
        self.poisoned = true;
        self.journal
            .as_mut()
            .expect("actual original Journal")
            .preflight_root_file_creation(
                &self.manifest, &entry_id, &path, &content.manifest,
                self.archive.device(), timestamp,
            )?;
        self.check_execution()?;
        for prefix in prefixes {
            self.check_execution()?;
            let slot = Slot::new(true, &["cas", "objects", &prefix]);
            let directory = self
                .directories
                .get(&slot.parent())
                .ok_or(ReconcileError::Invariant(
                    "original CAS objects parent absent",
                ))?
                .acquire_new_child(&prefix)
                .map_err(|mut f| {
                    let e = share_native_io(&mut f.error);
                    self.directory_failures.push(f);
                    e
                })?;
            self.directories.insert(slot.clone(), directory);
            let directory = &self.directories[&slot];
            self.record.objects.push(budget::Object {
                role: "data_directory".into(),
                path: slot.parts.join("/"),
                original: budget::Key::observed(directory.key()?),
                parent: budget::Key::observed(directory.parent_key()?),
                bytes: 0,
                digest: None,
                projected_metadata: None,
            });
        }
        for (chunk, data) in &content.chunks {
            self.check_execution()?;
            let slot = Slot::new(
                true,
                &[
                    "cas",
                    "objects",
                    &chunk.content_id.as_str()[..2],
                    chunk.content_id.as_str(),
                ],
            );
            if find_object(&self.record.objects, self.execution_deadline,
                |o| o.role == "data_file" && o.path == slot.parts.join("/"))?.is_some()
            {
                continue;
            }
            self.create(&slot, data)?;
            self.record
                .objects
                .push(self.describe_created(&slot, "data_file", data)?);
        }
        self.check_execution()?;
        let work = Slot::new(false, &[name]);
        self.create(&work, bytes)?;
        let described = self.describe_created(&work, "work_file", bytes)?;
        let mut manifest = self.manifest.clone();
        let entry = Entry {
            entry_id,
            path,
            kind: EntryKind::File,
            content: Some(content.manifest),
            metadata: described.projected_metadata.clone(),
        };
        manifest
            .entries
            .insert(entry.entry_id.clone(), entry.clone());
        let seq = manifest
            .version_vector
            .get(self.archive.device())
            .checked_add(1)
            .ok_or(ReconcileError::Invariant("Unix local sequence exhausted"))?;
        let operation = Operation::new(OperationPayload {
            format_version: FORMAT_VERSION,
            space_id: self.archive.space().clone(),
            origin_device_id: self.archive.device().clone(),
            origin_seq: seq,
            causal: manifest.version_vector.clone(),
            change: Change::Put { entry },
            created_at_ms: timestamp,
        })?;
        manifest
            .version_vector
            .observe(self.archive.device().clone(), seq);
        let prepared = self
            .journal
            .as_mut()
            .expect("actual original Journal")
            .prepare_local_commit(
                Some(&self.manifest.root()?),
                &manifest,
                &[operation],
                timestamp,
            )?;
        let intent = prepared.durable_intent_bytes().to_vec();
        let intent_slot = Slot::new(true, &[&intent_name]);
        self.create(&intent_slot, &intent)?;
        let root = self
            .journal
            .as_mut()
            .expect("same original Journal")
            .commit_prepared_local(prepared, &self.created[&intent_slot])?;
        self.record.objects.push(described);
        self.record
            .objects
            .push(self.describe_created(&intent_slot, "local_intent", &intent)?);
        self.record_committed_transition(&intent_name)?;
        self.record.turns += 1;
        self.manifest = manifest;
        let observed = self.journal.as_mut().unwrap().observe_original_session()?;
        self.record.root = observed.root;
        self.record.rows = observed.rows;
        self.poisoned = false;
        let result = self.verify().and_then(|()| {
            self.check_execution()?;
            Ok(root)
        });
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
}

impl ReacquiredOriginalUnixNode<'_, '_> {
    pub(super) fn admit_new_file_native_limits(&self, path: &PortablePath, length: u64,
        limits: &sync_extend_core_model::limits::LocalLimits) -> Result<()> {
        limits.validate()?;
        if self.poisoned { return Err(ReconcileError::Invariant("Unix generation session poisoned")); }
        self.verify_native_resources()?;
        if length > self.bounds.maximum_file_bytes.min(limits.max_file_bytes).min(limits.max_staging_bytes).min(32 * 1024 * 1024)
            || self.manifest.entries.values().any(|entry| entry.path.collision_key() == path.collision_key()) {
            return Err(ReconcileError::ResourceLimit("Unix original upload file admission"));
        }
        let chunks = usize::try_from(length.div_ceil(sync_extend_cas::MIN_CHUNK as u64))
            .map_err(|_| ReconcileError::ResourceLimit("Unix upload chunk count"))?;
        let old_chunks = self.manifest.entries.values().filter_map(|entry| entry.content.as_ref())
            .try_fold(0usize, |n, content| n.checked_add(content.chunks.len()))
            .ok_or(ReconcileError::ResourceLimit("Unix current chunk count"))?;
        if self.manifest.entries.len() >= limits.max_scan_entries
            || old_chunks.checked_add(chunks).is_none_or(|count| count > limits.max_scan_chunks)
            || self.record.objects.len().checked_add(3 + chunks.saturating_mul(2))
                .is_none_or(|count| count > limits.max_storage_entries) {
            return Err(ReconcileError::ResourceLimit("configured complete Unix upload membership"));
        }
        let parts: Vec<_> = path.as_str().split('/').collect();
        if [".sync-extend", ".git", ".sync-tmp"].iter().any(|n| parts[0].eq_ignore_ascii_case(n)) {
            return Err(ReconcileError::Invariant("Unix upload reserved path"));
        }
        let slot = Slot::new(false, &parts);
        if parts.len() > 1 && !self.directories.contains_key(&slot.parent()) {
            return Err(ReconcileError::Invariant("Unix upload original parent absent"));
        }
        let logical = self.manifest.entries.values().filter_map(|entry| entry.content.as_ref()).try_fold(length, |n, content| n.checked_add(content.length))
            .filter(|n| *n <= self.bounds.maximum_total_bytes && *n <= limits.max_scan_bytes).ok_or(ReconcileError::ResourceLimit("Unix complete upload byte admission"))?;
        let _ = logical;
        self.require_next_close_budget(&self.record, &[], 1)
    }
    pub(super) fn admit_replacement_native_limits(&self, path: &PortablePath, length: u64,
        limits: &sync_extend_core_model::limits::LocalLimits) -> Result<()> {
        limits.validate()?;
        if self.poisoned { return Err(ReconcileError::Invariant("Unix generation session poisoned")); }
        self.verify_native_resources()?;
        let old = self.manifest.entries.values().find(|entry| entry.path == *path)
            .filter(|entry| entry.kind == EntryKind::File).ok_or(ReconcileError::Invariant("original replacement file absent"))?;
        let old_length = old.content.as_ref().ok_or(ReconcileError::Invariant("original replacement content absent"))?.length;
        let total = self.manifest.entries.values().filter_map(|entry| entry.content.as_ref()).try_fold(0u64, |n, c| n.checked_add(c.length))
            .and_then(|n| n.checked_sub(old_length)).and_then(|n| n.checked_add(length))
            .filter(|n| *n <= limits.max_scan_bytes).ok_or(ReconcileError::ResourceLimit("Unix replacement total bytes"))?;
        let _ = total;
        let chunks = usize::try_from(length.div_ceil(sync_extend_cas::MIN_CHUNK as u64)).map_err(|_| ReconcileError::ResourceLimit("replacement chunk count"))?;
        let old_chunks = self.manifest.entries.values().filter(|entry| entry.path != *path).filter_map(|entry| entry.content.as_ref())
            .try_fold(0usize, |n, c| n.checked_add(c.chunks.len())).ok_or(ReconcileError::ResourceLimit("replacement total chunks"))?;
        if length > self.bounds.maximum_file_bytes.min(limits.max_file_bytes).min(limits.max_staging_bytes).min(32 * 1024 * 1024)
            || old_chunks.checked_add(chunks).is_none_or(|n| n > limits.max_scan_chunks)
            || self.record.objects.len().checked_add(3 + chunks.saturating_mul(2)).is_none_or(|n| n > limits.max_storage_entries) {
            return Err(ReconcileError::ResourceLimit("complete Unix replacement admission"));
        }
        self.require_next_close_budget(&self.record, &[], 1)
    }
}
