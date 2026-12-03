//! Whole-page native admission is pure. No creator/intent/CAS effect occurs here.
use super::*;

impl ReacquiredOriginalUnixNode<'_, '_> {
    pub(super) fn preflight_forwarded_native_page(
        &mut self,
        envelope: &ForwardedPageEnvelope,
        contents: &BTreeMap<ContentId, Vec<u8>>,
        limits: &sync_extend_core_model::limits::LocalLimits,
        start: usize,
    ) -> Result<()> {
        let local_turn = self
            .journal
            .as_mut()
            .expect("same preflight Journal")
            .observe_original_session()?
            .local_turns;
        self.preflight_forwarded_native_page_at(envelope,contents,limits,start,local_turn)
    }

    pub(in crate::unix_node_archive::reacquire) fn preflight_forwarded_native_page_at(
        &mut self,envelope:&ForwardedPageEnvelope,contents:&BTreeMap<ContentId,Vec<u8>>,
        limits:&sync_extend_core_model::limits::LocalLimits,start:usize,local_turn:u32)->Result<()> {
        self.observe_forwarded_native()?;
        let signed = &envelope.signed_page;
        let verified = signed.verify(&envelope.origin, &envelope.forwarder, &envelope.receiver,
            &signed.page.channel_binding, signed.page.after_sequence)
            .map_err(|_| ReconcileError::Invariant("Unix forwarded page signatures"))?;
        let page = verified.page();
        let mut record=self.record.clone();
        let mut checkpoint = self.pending_forwarded.clone().map_or_else(
            || PendingForwardedPage::new(envelope, &self.record, local_turn),
            Ok,
        )?;
        let mut current = self.manifest.clone();
        let mut directories = self
            .directories
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        // Descriptive maximum-width keys only: these cannot acquire a native file.
        let future = budget::Key::observed(sync_extend_platform_fs::UnixProtectedArtifactKey {
            device: u64::MAX,
            inode: u64::MAX,
            uid: u32::MAX,
        });
        let mut required = std::collections::BTreeSet::new();
        let mut supplied_bytes = 0u64;
        for (index, signed) in page.operations.iter().enumerate().skip(start) {
            let manifest =
                OriginalUnixRestoredJournal::verified_forwarded_file_manifest(&verified, &current, index)?;
            let turn = self
                .record
                .turns
                .checked_add((index - start) as u32)
                .filter(|n| *n < budget::MAX_TURNS)
                .ok_or(ReconcileError::ResourceLimit(
                    "Unix complete forwarded page turn bound",
                ))?;
            let op = &signed.operation;
            let original = match &op.payload.change {
                Change::Put { entry } => current.entries.get(&entry.entry_id),
                Change::Rename { entry_id, .. } | Change::Delete { entry_id } => {
                    current.entries.get(entry_id)
                }
            };
            let target = match &op.payload.change {
                Change::Put { entry } => Some(&entry.path),
                Change::Rename { path, .. } => Some(path),
                Change::Delete { .. } => None,
            };
            if let Some(path) = target {
                let parts: Vec<_> = path.as_str().split('/').collect();
                if [".sync-extend", ".git", ".sync-tmp"]
                    .iter()
                    .any(|name| parts[0].eq_ignore_ascii_case(name))
                    || parts.len() > 1 && !directories.contains(&Slot::new(false, &parts).parent())
                {
                    return Err(ReconcileError::Invariant(
                        "Unix complete forwarded page original parent",
                    ));
                }
            }
            let directory = original.is_some_and(|entry| entry.kind == EntryKind::Directory)
                || matches!(&op.payload.change, Change::Put {entry} if entry.kind == EntryKind::Directory);
            let retained = format!(
                ".sync-extend/unix-retained-{}-{turn}.{}",
                self.record.generation,
                if directory { "dir" } else { "bin" }
            );
            if record.objects.iter().any(|object| {
                matches!(object.role.as_str(), "work_file" | "work_directory")
                    && object.path == retained
            }) {
                return Err(ReconcileError::Invariant(
                    "Unix complete forwarded retained slot already exists",
                ));
            }
            if let Some(old) = original {
                let replacing = matches!(op.payload.change, Change::Put { .. });
                let destination = if replacing || target.is_none() {
                    retained.clone()
                } else {
                    target.expect("rename target").to_string()
                };
                let prior = record
                    .objects
                    .iter_mut()
                    .find(|object| {
                        object.role
                            == if directory {
                                "work_directory"
                            } else {
                                "work_file"
                            }
                            && object.path == old.path.as_str()
                    })
                    .ok_or(ReconcileError::Invariant(
                        "Unix complete page original record file missing",
                    ))?;
                if directory {
                    let old_slot =
                        Slot::new(false, &old.path.as_str().split('/').collect::<Vec<_>>());
                    let next_slot = Slot::new(false, &destination.split('/').collect::<Vec<_>>());
                    if !directories.remove(&old_slot) {
                        return Err(ReconcileError::Invariant(
                            "Unix whole page original directory absent",
                        ));
                    }
                    directories.insert(next_slot);
                }
                prior.path = destination;
            }
            if let Some(entry) = match &op.payload.change {
                Change::Put { entry } if entry.kind == EntryKind::Directory => Some(entry),
                _ => None,
            } {
                if current.entries.len() >= limits.max_scan_entries
                    || record
                        .objects
                        .len()
                        .checked_add(3)
                        .is_none_or(|n| n > limits.max_storage_entries)
                {
                    return Err(ReconcileError::ResourceLimit(
                        "Unix forwarded directory complete membership",
                    ));
                }
                let slot = Slot::new(false, &entry.path.as_str().split('/').collect::<Vec<_>>());
                if !directories.insert(slot) {
                    return Err(ReconcileError::Invariant(
                        "Unix whole page new directory already present",
                    ));
                }
                record.objects.push(budget::Object {
                    role: "work_directory".into(),
                    path: entry.path.to_string(),
                    original: future.clone(),
                    parent: future.clone(),
                    bytes: 0,
                    digest: None,
                    projected_metadata: None,
                });
            }
            if let Some(entry) = match &op.payload.change {
                Change::Put { entry } if entry.kind == EntryKind::File => Some(entry),
                _ => None,
            } {
                let content = entry
                    .content
                    .as_ref()
                    .filter(|_| entry.kind == EntryKind::File)
                    .ok_or(ReconcileError::Invariant(
                        "Unix forwarded file content required",
                    ))?;
                let bytes = contents
                    .get(&content.content_id)
                    .ok_or(ReconcileError::Invariant(
                        "Unix complete page requires every original content",
                    ))?;
                if required.insert(content.content_id.clone()) {
                    supplied_bytes = supplied_bytes
                        .checked_add(bytes.len() as u64)
                        .filter(|n| {
                            *n <= limits
                                .max_staging_bytes
                                .min(self.bounds.maximum_total_bytes)
                        })
                        .ok_or(ReconcileError::ResourceLimit(
                            "Unix complete forwarded aggregate content",
                        ))?;
                }
                // Match each eventual ordinary step's conservative count gate
                // now, including minimum chunk-size upper bounds and existing
                // physical record objects, so later deterministic refusals do
                // not first occur after a successful prefix.
                let estimated_chunks =
                    usize::try_from(content.length.div_ceil(sync_extend_cas::MIN_CHUNK as u64))
                        .map_err(|_| {
                            ReconcileError::ResourceLimit("Unix page admission chunk count")
                        })?;
                let old_chunks = current
                    .entries
                    .values()
                    .filter(|old| old.entry_id != entry.entry_id)
                    .filter_map(|old| old.content.as_ref())
                    .try_fold(0usize, |n, c| n.checked_add(c.chunks.len()))
                    .ok_or(ReconcileError::ResourceLimit("Unix page old chunk count"))?;
                if original.is_none() && current.entries.len() >= limits.max_scan_entries
                    || old_chunks
                        .checked_add(estimated_chunks)
                        .is_none_or(|n| n > limits.max_scan_chunks)
                    || record
                        .objects
                        .len()
                        .checked_add(3 + estimated_chunks.saturating_mul(2))
                        .is_none_or(|n| n > limits.max_storage_entries)
                {
                    return Err(ReconcileError::ResourceLimit(
                        "Unix complete page conservative native admission",
                    ));
                }
                if bytes.len() as u64 != content.length
                    || ContentId::hash(bytes) != content.content_id
                    || content.length
                        > self
                            .bounds
                            .maximum_file_bytes
                            .min(limits.max_file_bytes)
                            .min(limits.max_staging_bytes)
                            .min(32 * 1024 * 1024)
                    || content.chunks.len() > limits.max_scan_chunks.min(4096)
                {
                    return Err(ReconcileError::Invariant(
                        "Unix forwarded exact bounded original content required",
                    ));
                }
                let mut offset = 0usize;
                for chunk in &content.chunks {
                    let end = offset
                        .checked_add(chunk.length as usize)
                        .filter(|end| *end <= bytes.len())
                        .ok_or(ReconcileError::Invariant("Unix complete page chunk range"))?;
                    if ContentId::hash(&bytes[offset..end]) != chunk.content_id {
                        return Err(ReconcileError::Unstable);
                    }
                    offset = end;
                    let id = chunk.content_id.as_str();
                    let prefix = format!("cas/objects/{}", &id[..2]);
                    if !record
                        .objects
                        .iter()
                        .any(|o| o.role == "data_directory" && o.path == prefix)
                    {
                        record.objects.push(budget::Object {
                            role: "data_directory".into(),
                            path: prefix.clone(),
                            original: future.clone(),
                            parent: future.clone(),
                            bytes: 0,
                            digest: None,
                            projected_metadata: None,
                        });
                    }
                    let path = format!("{prefix}/{id}");
                    if !record
                        .objects
                        .iter()
                        .any(|o| o.role == "data_file" && o.path == path)
                    {
                        record.objects.push(budget::Object {
                            role: "data_file".into(),
                            path,
                            original: future.clone(),
                            parent: future.clone(),
                            bytes: u64::from(chunk.length),
                            digest: Some(chunk.content_id.clone()),
                            projected_metadata: None,
                        });
                    }
                }
                if offset != bytes.len() {
                    return Err(ReconcileError::Invariant(
                        "Unix complete page chunk coverage",
                    ));
                }
                if let Some(metadata) = &entry.metadata {
                    crate::filesystem::platform_metadata_for_apply(
                        &crate::filesystem::projected_metadata(metadata)?,
                    )?;
                }
                record.objects.push(budget::Object {
                    role: "work_file".into(),
                    path: entry.path.to_string(),
                    original: future.clone(),
                    parent: future.clone(),
                    bytes: content.length,
                    digest: Some(content.content_id.clone()),
                    projected_metadata: Some(budget::future_metadata()),
                });
            }
            let (bytes, chunks) =
                manifest
                    .entries
                    .values()
                    .filter_map(|entry| entry.content.as_ref())
                    .try_fold((0u64, 0usize), |(bytes, chunks), content| {
                        Ok::<_, ReconcileError>((
                            bytes.checked_add(content.length).ok_or(
                                ReconcileError::ResourceLimit("Unix page current bytes overflow"),
                            )?,
                            chunks.checked_add(content.chunks.len()).ok_or(
                                ReconcileError::ResourceLimit("Unix page current chunks overflow"),
                            )?,
                        ))
                    })?;
            if manifest.entries.len() > limits.max_scan_entries
                || bytes > limits.max_scan_bytes.min(self.bounds.maximum_total_bytes)
                || chunks > limits.max_scan_chunks
            {
                return Err(ReconcileError::ResourceLimit(
                    "Unix complete forwarded current membership",
                ));
            }
            for (role, path, bytes) in [
                (
                    "forwarded_intent",
                    format!("unix-forwarded-{}-{turn}.intent", self.record.generation),
                    4096,
                ),
                (
                    "ordered_receipt",
                    format!("unix-ordered-{}-{turn}.receipt", self.record.generation),
                    65536,
                ),
            ] {
                record.objects.push(budget::Object {
                    role: role.into(),
                    path,
                    original: future.clone(),
                    parent: future.clone(),
                    bytes,
                    digest: Some(ContentId::hash(&[])),
                    projected_metadata: None,
                });
            }
            let retained_bytes = record
                .objects
                .iter()
                .filter(|o| o.role == "work_file" && o.path.starts_with(".sync-extend/"))
                .try_fold(0u64, |n, o| n.checked_add(o.bytes))
                .filter(|n| *n <= limits.max_internal_worktree_bytes)
                .ok_or(ReconcileError::ResourceLimit(
                    "Unix complete forwarded retained byte bound",
                ))?;
            let _ = retained_bytes;
            if record.objects.len() > limits.max_storage_entries {
                return Err(ReconcileError::ResourceLimit(
                    "Unix complete forwarded record membership",
                ));
            }
            record.turns = turn + 1;
            checkpoint.project_step(self.record.generation, turn);
            record.pending_forwarded = if index + 1 < page.operations.len() {
                Some(checkpoint.clone())
            } else {
                None
            };
            self.require_next_close_budget(&record, &[], 0)?;
            current = manifest;
        }
        if contents
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            != required
        {
            return Err(ReconcileError::Invariant(
                "Unix complete page content keys must be exact",
            ));
        }
        self.observe_forwarded_native()
    }
}
