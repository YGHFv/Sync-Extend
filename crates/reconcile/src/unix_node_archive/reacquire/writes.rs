use super::*;
use sync_extend_core_model::{
    Change, Entry, EntryId, EntryKind, Operation, OperationPayload, PortablePath, FORMAT_VERSION,
};

impl<'a, 'n> ReacquiredOriginalUnixNode<'a, 'n> {
    pub(super) fn create(&mut self, slot: &Slot, bytes: &[u8]) -> Result<()> {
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
            Some(end) => created.seal_projected_metadata_until(&[bytes], None, end),
            None => created.seal_projected_metadata(&[bytes], None),
        }.map_err(|mut f| {
                let error = share_native_io(&mut f.error);
                if let Some(file) = f.original.take() {
                    self.creations.push(file);
                }
                error
            })?;
        self.created.insert(slot.clone(), sealed);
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
