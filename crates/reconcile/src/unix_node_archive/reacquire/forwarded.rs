//! A target-only Applied receipt from actual retained Unix worktree/CAS originals.
use super::*;
#[path = "forwarded_preflight.rs"]
mod preflight;
#[path = "forwarded_resume.rs"]
mod resume;
pub(in crate::unix_node_archive) use resume::PendingForwardedPage;
use sync_extend_core_model::{Change, EntryKind, PROTOCOL_VERSION};
use sync_extend_transport::{
    ForwardedPageEnvelope, OriginalPageAppliedReceipt, SignedOriginalPageAppliedReceipt,
};

enum NativeStepSource<'a> {
    Forwarded { envelope: &'a ForwardedPageEnvelope, index: usize, origin: &'a [u8;32], forwarder: &'a [u8;32] },
    Original { envelope: &'a sync_extend_journal::OriginalPageEnvelope, index: usize, origin: &'a [u8;32] },
}
enum PreparedNativeStep {
    Forwarded(sync_extend_journal::PreparedOriginalUnixForwardedOperation),
    Original(sync_extend_journal::PreparedOriginalUnixMaterialization),
}
impl PreparedNativeStep {
    fn manifest(&self) -> &Manifest { match self { Self::Forwarded(p)=>p.manifest(),Self::Original(p)=>p.manifest() } }
    fn durable_intent_bytes(&self) -> &[u8] { match self { Self::Forwarded(p)=>p.durable_intent_bytes(),Self::Original(p)=>p.durable_intent_bytes() } }
}

impl ReacquiredOriginalUnixNode<'_, '_> {
    /// Compatibility entry point for callers which require an absent-file Put.
    pub fn apply_forwarded_new_put(
        &mut self,
        envelope: &ForwardedPageEnvelope,
        bytes: &[u8],
        limits: &sync_extend_core_model::limits::LocalLimits,
    ) -> Result<SignedOriginalPageAppliedReceipt> {
        let page = &envelope.signed_page.page;
        if page.operations.len() != 1
            || !matches!(&page.operations[0].operation.payload.change,
            Change::Put {entry} if !self.manifest.entries.contains_key(&entry.entry_id))
        {
            return Err(ReconcileError::Invariant(
                "Unix forwarded absent-file Put required",
            ));
        }
        self.apply_forwarded_file_operation(envelope, Some(bytes), limits)
    }

    /// Apply one original file operation, or reissue Applied for an identical
    /// already completed inbox after fresh complete original-native observation.
    /// This is an already-live-session API. For a closed generation, use
    /// OriginalUnixForwardedRequest::apply to refuse before opening its writer.
    pub fn apply_forwarded_file_operation(
        &mut self,
        envelope: &ForwardedPageEnvelope,
        bytes: Option<&[u8]>,
        limits: &sync_extend_core_model::limits::LocalLimits,
    ) -> Result<SignedOriginalPageAppliedReceipt> {
        if envelope.signed_page.page.operations.len() != 1 {
            return Err(ReconcileError::Invariant(
                "Unix forwarded one file operation exact target required",
            ));
        }
        let mut contents = BTreeMap::new();
        if let Some(bytes) = bytes {
            let Change::Put { entry } = &envelope.signed_page.page.operations[0]
                .operation
                .payload
                .change
            else {
                return Err(ReconcileError::Invariant(
                    "Unix forwarded rename/delete has no content input",
                ));
            };
            let content = entry.content.as_ref().ok_or(ReconcileError::Invariant(
                "Unix forwarded file content required",
            ))?;
            contents.insert(content.content_id.clone(), bytes.to_vec());
        }
        self.apply_forwarded_file_page(envelope, &contents, limits)
    }
    /// Every original operation/content/native budget is checked before the
    /// first durable intent. Prefixes never issue an Applied receipt.
    pub fn apply_forwarded_file_page(
        &mut self,
        envelope: &ForwardedPageEnvelope,
        contents: &BTreeMap<ContentId, Vec<u8>>,
        limits: &sync_extend_core_model::limits::LocalLimits,
    ) -> Result<SignedOriginalPageAppliedReceipt> {
        self.apply_forwarded_file_page_bounded_steps(envelope, contents, limits, 128)?
            .ok_or(ReconcileError::Invariant(
                "Unix complete page unexpectedly suspended",
            ))
    }
    /// Admit the complete page, then finish at most this many original steps.
    /// None means a held completed prefix with no Applied. The caller must
    /// explicitly resume on this owner or close a pending-page checkpoint.
    pub fn apply_forwarded_file_page_bounded_steps(
        &mut self,
        envelope: &ForwardedPageEnvelope,
        contents: &BTreeMap<ContentId, Vec<u8>>,
        limits: &sync_extend_core_model::limits::LocalLimits,
        maximum_steps: usize,
    ) -> Result<Option<SignedOriginalPageAppliedReceipt>> {
        if !(1..=128).contains(&maximum_steps) {
            return Err(ReconcileError::Invariant(
                "Unix bounded page steps required",
            ));
        }
        limits.validate()?;
        self.verify()?;
        if self.pending_forwarded.is_some() {
            return Err(ReconcileError::Invariant(
                "Unix original page requires explicit prefix resume",
            ));
        }
        envelope
            .validate()
            .map_err(|_| ReconcileError::Invariant("Unix forwarded page signatures"))?;
        let page = &envelope.signed_page.page;
        if page.operations.is_empty()
            || page.operations.len() > 128
            || page.space_id != *self.archive.space()
            || page.receiver_device != *self.archive.device()
        {
            return Err(ReconcileError::Invariant(
                "Unix forwarded bounded complete file page exact target",
            ));
        }
        let origin = self.read_transport_peer(&page.origin_device)?;
        let forwarder = self.read_transport_peer(&page.forwarding_device)?;
        if origin != envelope.origin
            || forwarder != envelope.forwarder
            || self.transport_identity()?.peer_identity() != &envelope.receiver
        {
            return Err(ReconcileError::Invariant(
                "Unix forwarded independently approved identities differ",
            ));
        }
        if self
            .journal
            .as_mut()
            .expect("same Journal")
            .forwarded_page_already_materialized(envelope)?
        {
            let offered = page
                .operations
                .iter()
                .filter_map(|signed| match &signed.operation.payload.change {
                    Change::Put { entry } => entry
                        .content
                        .as_ref()
                        .map(|content| content.content_id.clone()),
                    _ => None,
                })
                .collect::<std::collections::BTreeSet<_>>();
            let mut supplied = 0u64;
            for (id, bytes) in contents {
                supplied = supplied
                    .checked_add(bytes.len() as u64)
                    .filter(|n| {
                        *n <= self
                            .bounds
                            .maximum_total_bytes
                            .min(limits.max_staging_bytes)
                    })
                    .ok_or(ReconcileError::ResourceLimit(
                        "Unix replay optional content aggregate",
                    ))?;
                if !offered.contains(id)
                    || ContentId::hash(bytes) != *id
                    || bytes.len() as u64
                        > self.bounds.maximum_file_bytes.min(limits.max_file_bytes)
                {
                    return Err(ReconcileError::Invariant(
                        "Unix replay optional exact bounded content",
                    ));
                }
            }
            return self.forwarded_applied_receipt(envelope).map(Some);
        }
        self.journal
            .as_mut()
            .expect("same Journal")
            .preflight_forwarded_file_page(
                envelope,
                &origin.public_key,
                &forwarder.public_key,
                limits.max_storage_entries,
            )?;
        self.preflight_forwarded_native_page(envelope, contents, limits, 0)?;
        let local_turn=self.journal.as_mut().expect("same admitted page Journal").observe_original_session()?.local_turns;
        self.pending_forwarded = Some(PendingForwardedPage::new(envelope, &self.record,local_turn)?);
        self.run_forwarded_file_suffix(envelope, contents, limits, 0, maximum_steps)
    }

    fn run_forwarded_file_suffix(
        &mut self,
        envelope: &ForwardedPageEnvelope,
        contents: &BTreeMap<ContentId, Vec<u8>>,
        limits: &sync_extend_core_model::limits::LocalLimits,
        start: usize,
        maximum_steps: usize,
    ) -> Result<Option<SignedOriginalPageAppliedReceipt>> {
        for (index, signed) in envelope
            .signed_page
            .page
            .operations
            .iter()
            .enumerate()
            .skip(start)
            .take(maximum_steps)
        {
            let bytes = match &signed.operation.payload.change {
                Change::Put { entry } if entry.kind == EntryKind::File => Some(
                    contents
                        .get(
                            &entry
                                .content
                                .as_ref()
                                .expect("preflight exact file")
                                .content_id,
                        )
                        .expect("preflight exact content")
                        .as_slice(),
                ),
                _ => None,
            };
            if let Err(error) = self.apply_forwarded_file_step(envelope, index, bytes, limits) {
                // Only a refusal before the step's poison/effect boundary can
                // later resume. An uncertain in-step native prefix stays blocked.
                self.pending_forwarded
                    .as_mut()
                    .expect("same original page")
                    .resumable = !self.poisoned;
                self.poisoned = true;
                return Err(error);
            }
            if let Err(error)=self.remember_forwarded_completed_step(index) {
                self.pending_forwarded.as_mut().expect("same original page").resumable=false;
                self.poisoned=true;
                return Err(error);
            }
        }
        if self
            .pending_forwarded
            .as_ref()
            .expect("same original page")
            .completed
            != envelope.signed_page.page.operations.len()
        {
            self.poisoned = true;
            return Ok(None);
        }
        self.pending_forwarded = None;
        self.record.pending_forwarded = None;
        let result = self.forwarded_applied_receipt(envelope);
        if result.is_err() {
            self.poisoned = true;
        }
        result.map(Some)
    }
    fn apply_forwarded_file_step(
        &mut self,
        envelope: &ForwardedPageEnvelope,
        index: usize,
        bytes: Option<&[u8]>,
        limits: &sync_extend_core_model::limits::LocalLimits,
    ) -> Result<()> {
        limits.validate()?;
        self.verify()?;
        envelope
            .validate()
            .map_err(|_| ReconcileError::Invariant("Unix forwarded page signatures"))?;
        let page = &envelope.signed_page.page;
        if index >= page.operations.len()
            || page.space_id != *self.archive.space()
            || page.receiver_device != *self.archive.device()
        {
            return Err(ReconcileError::Invariant(
                "Unix forwarded one file operation exact target required",
            ));
        }
        let origin = self.read_transport_peer(&page.origin_device)?;
        let forwarder = self.read_transport_peer(&page.forwarding_device)?;
        let identity = self.transport_identity()?;
        if origin != envelope.origin
            || forwarder != envelope.forwarder
            || identity.peer_identity() != &envelope.receiver
        {
            return Err(ReconcileError::Invariant(
                "Unix forwarded independently approved identities differ",
            ));
        }
        self.apply_native_file_step(&page.operations[index].operation, bytes, limits,
            NativeStepSource::Forwarded { envelope,index,origin:&origin.public_key,forwarder:&forwarder.public_key })
    }

    pub(super) fn apply_original_file_step(&mut self,
        envelope: &sync_extend_journal::OriginalPageEnvelope, index: usize, bytes: Option<&[u8]>,
        limits: &sync_extend_core_model::limits::LocalLimits) -> Result<()> {
        let page=&envelope.signed_page.page;
        let origin=self.read_transport_peer(&page.origin_device)?;
        if origin!=envelope.source || self.transport_identity()?.peer_identity()!=&envelope.receiver
            || page.space_id!=*self.archive.space() || page.receiver_device!=*self.archive.device() {
            return Err(ReconcileError::Invariant("Unix original current independently approved identities"));
        }
        let operation=&page.operations.get(index).ok_or(ReconcileError::Invariant("Unix original index"))?.operation;
        self.apply_native_file_step(operation,bytes,limits,NativeStepSource::Original { envelope,index,origin:&origin.public_key })
    }

    fn apply_native_file_step(&mut self, op: &sync_extend_core_model::Operation, bytes: Option<&[u8]>,
        limits: &sync_extend_core_model::limits::LocalLimits, source: NativeStepSource<'_>) -> Result<()> {
        limits.validate()?;
        self.verify()?;
        let original_domain=matches!(&source,NativeStepSource::Original { .. });
        let mut chunks = Vec::new();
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
            if let Some(bytes) = bytes {
                if content.length != bytes.len() as u64
                    || content.content_id != ContentId::hash(bytes)
                    || bytes.len() as u64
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
                for reference in &content.chunks {
                    let end = offset
                        .checked_add(reference.length as usize)
                        .filter(|end| *end <= bytes.len())
                        .ok_or(ReconcileError::Invariant(
                            "Unix forwarded bounded chunk range",
                        ))?;
                    if ContentId::hash(&bytes[offset..end]) != reference.content_id {
                        return Err(ReconcileError::Unstable);
                    }
                    chunks.push((reference, &bytes[offset..end]));
                    offset = end;
                }
                if offset != bytes.len() {
                    return Err(ReconcileError::Invariant(
                        "Unix forwarded whole content coverage",
                    ));
                }
            }
            if let Some(metadata) = &entry.metadata {
                crate::filesystem::platform_metadata_for_apply(
                    &crate::filesystem::projected_metadata(metadata)?,
                )?;
            }
        } else if bytes.is_some() {
            return Err(ReconcileError::Invariant(
                "Unix forwarded rename/delete has no content input",
            ));
        }
        let original = match &op.payload.change {
            Change::Put { entry } => self.manifest.entries.get(&entry.entry_id).cloned(),
            Change::Rename { entry_id, .. } | Change::Delete { entry_id } => {
                Some(self.manifest.entries.get(entry_id).cloned().ok_or(
                    ReconcileError::Invariant("Unix forwarded original file absent"),
                )?)
            }
        };
        let directory = original
            .as_ref()
            .is_some_and(|entry| entry.kind == EntryKind::Directory)
            || matches!(&op.payload.change, Change::Put {entry} if entry.kind == EntryKind::Directory);
        if directory {
            if bytes.is_some() {
                return Err(ReconcileError::Invariant(
                    "Unix directory has no content input",
                ));
            }
            if let Some(original) = &original {
                let slot = Slot::new(
                    false,
                    &original.path.as_str().split('/').collect::<Vec<_>>(),
                );
                if !self
                    .directories
                    .get(&slot)
                    .ok_or(ReconcileError::Invariant(
                        "Unix original empty directory absent",
                    ))?
                    .observed_child_names(1)?
                    .is_empty()
                {
                    return Err(ReconcileError::Invariant(
                        "Unix original forwarded directory must be empty",
                    ));
                }
            }
        }
        let target = match &op.payload.change {
            Change::Put { entry } => Some(entry.path.clone()),
            Change::Rename { path, .. } => Some(path.clone()),
            Change::Delete { .. } => None,
        };
        let retained = Slot::new(
            false,
            &[
                ".sync-extend",
                &format!(
                    "unix-retained-{}-{}.{}",
                    self.record.generation,
                    self.record.turns,
                    if directory { "dir" } else { "bin" }
                ),
            ],
        );
        let slot_for = |path: &sync_extend_core_model::PortablePath| Slot {
            data: false,
            parts: path.as_str().split('/').map(str::to_owned).collect(),
        };
        let from = original.as_ref().map(|entry| slot_for(&entry.path));
        let to = target
            .as_ref()
            .map(slot_for)
            .unwrap_or_else(|| retained.clone());
        if target.as_ref().is_some_and(|path| {
            [".sync-extend", ".git", ".sync-tmp"].iter().any(|name| {
                path.as_str()
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .eq_ignore_ascii_case(name)
            })
        }) || to.parts.len() > 1 && !self.directories.contains_key(&to.parent())
        {
            return Err(ReconcileError::Invariant(
                "Unix forwarded permitted target original parent required",
            ));
        }
        let replacing = matches!(&op.payload.change, Change::Put { .. }) && original.is_some();
        if let Some(entry) = match &op.payload.change {
            Change::Put { entry } if entry.kind == EntryKind::File => Some(entry),
            _ => None,
        } {
            let bytes = bytes.ok_or(ReconcileError::Invariant(
                "Unix forwarded new operation requires complete content",
            ))?;
            if replacing {
                self.admit_replacement_native_limits(&entry.path, bytes.len() as u64, limits)?;
            } else {
                self.admit_new_file_native_limits(&entry.path, bytes.len() as u64, limits)?;
            }
            let existing_chunks = self
                .manifest
                .entries
                .values()
                .filter(|old| old.entry_id != entry.entry_id)
                .filter_map(|entry| entry.content.as_ref())
                .try_fold(0usize, |n, c| n.checked_add(c.chunks.len()))
                .ok_or(ReconcileError::ResourceLimit(
                    "Unix forwarded complete chunk count",
                ))?;
            if existing_chunks
                .checked_add(chunks.len())
                .is_none_or(|n| n > limits.max_scan_chunks)
            {
                return Err(ReconcileError::ResourceLimit(
                    "Unix forwarded complete original chunk membership",
                ));
            }
        }
        if directory
            && matches!(op.payload.change, Change::Put { .. })
            && (self.manifest.entries.len() >= limits.max_scan_entries
                || self
                    .record
                    .objects
                    .len()
                    .checked_add(3)
                    .is_none_or(|n| n > limits.max_storage_entries))
        {
            return Err(ReconcileError::ResourceLimit(
                "Unix forwarded directory complete membership",
            ));
        }
        if replacing && !self.directories.contains_key(&retained.parent()) {
            return Err(ReconcileError::Invariant(
                "Unix forwarded retained original parent absent",
            ));
        }
        self.observe_forwarded_native()?;
        let journal=self.journal.as_mut().expect("same Journal");
        let mut prepared=match source {
            NativeStepSource::Forwarded { envelope,index,origin,forwarder } => PreparedNativeStep::Forwarded(
                journal.prepare_forwarded_file_step(envelope,origin,forwarder,limits.max_storage_entries,index)?),
            NativeStepSource::Original { envelope,index,origin } => PreparedNativeStep::Original(
                journal.prepare_received_original_step(envelope,origin,index,limits.max_storage_entries)?),
        };
        let manifest = prepared.manifest().clone();
        let mut intent = prepared.durable_intent_bytes().to_vec();
        let intent_slot = Slot::new(
            true,
            &[&format!(
                "unix-{}-{}-{}.intent",
                if original_domain { "original" } else { "forwarded" }, self.record.generation, self.record.turns
            )],
        );
        let receipt_slot = Slot::new(
            true,
            &[&format!(
                "unix-ordered-{}-{}.receipt",
                self.record.generation, self.record.turns
            )],
        );
        let future = budget::Key::observed(self.root(true).key()?);
        let object =
            |role: &str, path: String, size: u64, digest: Option<ContentId>| budget::Object {
                role: role.into(),
                path,
                original: future.clone(),
                parent: future.clone(),
                bytes: size,
                digest,
                projected_metadata: if role == "work_file" {
                    Some(budget::future_metadata())
                } else {
                    None
                },
            };
        let intent_role=if original_domain { "original_intent" } else { "forwarded_intent" };
        let ready_protocol = original_domain && matches!(&op.payload.change, Change::Put { entry } if entry.kind == EntryKind::File)
            && bytes.is_some_and(|value| !value.is_empty())
            && match self.original_resume_plan.as_ref() { Some(plan) => plan.uses_ready(self.archive)?, None => true };
        let (plan_slot, native_slot) = super::original_durable::protocol_names(self.record.generation, self.record.turns, ready_protocol);
        let ready_staging = if replacing { retained.clone() } else { Slot::new(false,
            &[".sync-extend", &format!("unix-prepared-{}-{}.bin", self.record.generation, self.record.turns)]) };
        let ready_slot = self.original_ready_slot();
        if ready_protocol {
            if !self.directories.contains_key(&ready_staging.parent()) {
                return Err(ReconcileError::Invariant("original ready actual private staging parent absent"));
            }
            let retained = self.record.objects.iter().filter(|o| o.role == "work_file" && o.path.starts_with(".sync-extend/"))
                .try_fold(bytes.unwrap().len() as u64, |sum, o| sum.checked_add(o.bytes))
                .filter(|sum| *sum <= limits.max_internal_worktree_bytes)
                .ok_or(ReconcileError::ResourceLimit("original ready complete private preparation byte budget"))?;
            let _ = retained;
        }
        let mut extra = vec![
            object(
                intent_role,
                intent_slot.parts.join("/"),
                if original_domain { 4096 } else { intent.len() as u64 },
                Some(ContentId::hash(&intent)),
            ),
            object(
                "ordered_receipt",
                receipt_slot.parts.join("/"),
                65536,
                Some(ContentId::hash(&[])),
            ),
        ];
        if original_domain {
            for (role, slot) in [("original_native_plan", &plan_slot), ("original_native_witness", &native_slot)] {
                extra.push(object(role, slot.parts.join("/"), super::original_durable::LIMIT as u64,
                    Some(ContentId::hash(&[]))));
            }
        }
        if ready_protocol {
            extra.push(object("original_native_ready", ready_slot.parts.join("/"), super::original_durable::LIMIT as u64, Some(ContentId::hash(&[]))));
        }
        if let Change::Put { entry } = &op.payload.change {
            extra.push(object(
                if directory {
                    "work_directory"
                } else {
                    "work_file"
                },
                entry.path.to_string(),
                if directory {
                    0
                } else {
                    bytes.expect("verified content").len() as u64
                },
                if directory {
                    None
                } else {
                    Some(ContentId::hash(bytes.unwrap()))
                },
            ));
        }
        let mut added = std::collections::BTreeSet::new();
        for (reference, data) in &chunks {
            let id = reference.content_id.as_str();
            let prefix = Slot::new(true, &["cas", "objects", &id[..2]]);
            if !self.directories.contains_key(&prefix) && added.insert(prefix.parts.join("/")) {
                extra.push(object("data_directory", prefix.parts.join("/"), 0, None));
            }
            let path = format!("cas/objects/{}/{id}", &id[..2]);
            if !self
                .record
                .objects
                .iter()
                .any(|o| o.role == "data_file" && o.path == path)
                && added.insert(path.clone())
            {
                extra.push(object(
                    "data_file",
                    path,
                    data.len() as u64,
                    Some(reference.content_id.clone()),
                ));
            }
        }
        if ready_protocol && extra.iter().any(|o| matches!(o.role.as_str(), "data_file" | "data_directory")) {
            return Err(ReconcileError::Invariant("original ready requires every CAS participant already retained before staging"));
        }
        let mut planned_record = self.record.clone();
        if let Some(from) = &from {
            let next = if replacing { &retained } else { &to };
            let old = planned_record
                .objects
                .iter_mut()
                .find(|o| {
                    o.role
                        == if directory {
                            "work_directory"
                        } else {
                            "work_file"
                        }
                        && o.path == from.parts.join("/")
                })
                .ok_or(ReconcileError::Invariant(
                    "Unix forwarded original member absent",
                ))?;
            old.path = next.parts.join("/");
        }
        let retained_bytes = planned_record
            .objects
            .iter()
            .filter(|o| o.role == "work_file" && o.path.starts_with(".sync-extend/"))
            .try_fold(0u64, |n, o| n.checked_add(o.bytes))
            .filter(|n| *n <= limits.max_internal_worktree_bytes)
            .ok_or(ReconcileError::ResourceLimit(
                "Unix forwarded complete retained original bytes",
            ))?;
        let _ = retained_bytes;
        if planned_record
            .objects
            .len()
            .checked_add(extra.len())
            .is_none_or(|n| n > limits.max_storage_entries)
        {
            return Err(ReconcileError::ResourceLimit(
                "Unix forwarded complete native membership",
            ));
        }
        // A plan-only recovery already retains this exact plan member. Its
        // signed finite additions still include the original reservation for
        // deterministic replay validation, but the future inventory must count
        // that slot once. Keep the actual node inventory and signed input intact.
        let mut budget_record = planned_record.clone();
        if original_domain && self.original_resume_plan.is_some() {
            budget_record.objects.retain(|member| !(member.role == "original_native_plan"
                && member.path == plan_slot.parts.join("/")));
        }
        self.require_next_close_budget(&budget_record, &extra, 1)?;
        let durable = if let PreparedNativeStep::Original(original) = &prepared {
            // The SQL projection retains the authenticated complete page ID;
            // use that same ID for this separate signed native-domain plan.
            let sql = original.recovery_plan_bytes()?;
            let request = original.request_id()?;
            let mut absences = vec![plan_slot.clone(), native_slot.clone(), intent_slot.clone(), receipt_slot.clone()];
            if ready_protocol { absences.push(ready_slot.clone()); if !replacing { absences.push(ready_staging.clone()); } }
            if replacing { absences.push(retained.clone()); }
            else { absences.push(to.clone()); }
            if let Some(existing) = self.original_resume_plan.take() {
                self.verify_resumed_durable_inputs(&existing, &request, &sql, limits, &planned_record, &extra)?;
                Some(existing)
            } else { Some(self.prepare_durable_original(&request, sql, limits, &absences, &planned_record, &extra, ready_protocol)?) }
        } else { None };
        self.poisoned = true;
        if let Some(durable) = &durable {
            if !self.observed.contains_key(&plan_slot) {
                self.create(&plan_slot, durable.bytes())?;
                self.record.objects.push(self.describe_created(&plan_slot, "original_native_plan", durable.bytes())?);
            }
            crate::fault::checkpoint("unix_original_plan_durable_before_native");
        } else { self.create(&intent_slot, &intent)?; }
        for (reference, data) in chunks {
            self.import_stream_chunk(reference, data)?;
        }
        match &op.payload.change {
            Change::Put { entry } if directory => {
                let acquired = if to.parts.len() == 1 {
                    self.root(false).acquire_new_child(to.name())
                } else {
                    self.directories[&to.parent()].acquire_new_child(to.name())
                }
                .map_err(|mut failure| {
                    let error = share_native_io(&mut failure.error);
                    self.directory_failures.push(failure);
                    error
                })?;
                self.directories.insert(to.clone(), acquired);
                let native = &self.directories[&to];
                self.record.objects.push(budget::Object {
                    role: "work_directory".into(),
                    path: entry.path.to_string(),
                    original: budget::Key::observed(native.key()?),
                    parent: budget::Key::observed(native.parent_key()?),
                    bytes: 0,
                    digest: None,
                    projected_metadata: None,
                });
            }
            Change::Put { entry } => {
                if ready_protocol {
                    self.create_with_metadata(&ready_staging, bytes.unwrap(), entry.metadata.as_ref())?;
                    crate::fault::checkpoint("unix_original_ready_staging_before_first_witness");
                    self.prepare_original_ready(durable.as_ref().unwrap(), &ready_staging, &to, replacing)?;
                    self.execute_original_ready_file(durable.as_ref().unwrap(), &ready_staging, &to, replacing, limits)?;
                } else {
                let staging = if replacing { &retained } else { &to };
                self.create_with_metadata(staging, bytes.unwrap(), entry.metadata.as_ref())?;
                if replacing {
                    self.exchange_current_file(&to, &retained)?;
                    self.update_forwarded_file_record(&to, &retained)?;
                }
                self.record.objects.push(self.describe_created(
                    &to,
                    "work_file",
                    bytes.unwrap(),
                )?);
                }
            }
            Change::Rename { .. } | Change::Delete { .. } => {
                let from = from.as_ref().expect("verified original source");
                if directory {
                    self.relocate_empty_directory_held(from, &to)?;
                    let native = &self.directories[&to];
                    let object = self
                        .record
                        .objects
                        .iter_mut()
                        .find(|object| {
                            object.role == "work_directory" && object.path == from.parts.join("/")
                        })
                        .ok_or(ReconcileError::Invariant(
                            "Unix forwarded original directory record absent",
                        ))?;
                    object.path = to.parts.join("/");
                    object.original = budget::Key::observed(native.key()?);
                    object.parent = budget::Key::observed(native.parent_key()?);
                } else {
                    self.relocate_held(from, &to)?;
                    self.update_forwarded_file_record(from, &to)?;
                }
            }
        }
        if let Some(durable) = &durable {
            // The same actual native FDs remain held. A failure before this
            // complete witness is durable remains explicitly unsupported.
            crate::fault::checkpoint("unix_original_native_effect_before_witness");
            let old_manifest = std::mem::replace(&mut self.manifest, manifest.clone());
            let observed = self.observe_forwarded_native();
            self.manifest = old_manifest;
            observed?;
            let native = self.complete_durable_original(durable, &self.record)?;
            self.create(&native_slot, &native)?;
            self.record.objects.push(self.describe_created(&native_slot, "original_native_witness", &native)?);
            crate::fault::checkpoint("unix_original_native_witness_durable_before_sql");
            let PreparedNativeStep::Original(original) = prepared else { unreachable!("same original plan") };
            let mut journal = self.journal.take().expect("same original Journal");
            let bound = if let Some(plan) = self.created.get(&plan_slot) {
                journal.bind_received_original_witness(original, plan, durable.bytes(), &self.created[&native_slot], &native)
            } else {
                journal.bind_received_original_recovered_plan(original, self.root(true), &self.observed[&plan_slot],
                    plan_slot.name(), durable.bytes(), &self.created[&native_slot], &native)
            };
            self.journal = Some(journal);
            let original = bound?;
            intent = original.durable_intent_bytes().to_vec();
            self.create(&intent_slot, &intent)?;
            prepared = PreparedNativeStep::Original(original);
        }
        let mut record = self.record.clone();
        record
            .objects
            .push(self.describe_created(&intent_slot, intent_role, &intent)?);
        let next_turn = record
            .turns
            .checked_add(1)
            .ok_or(ReconcileError::Invariant("Unix forwarded turn exhausted"))?;
        let mut journal = self.journal.take().ok_or(ReconcileError::Invariant(
            "Unix forwarded same original Journal absent",
        ))?;
        let completed = (|| -> Result<_> {
            let phase = match prepared {
                PreparedNativeStep::Forwarded(prepared)=>journal.commit_forwarded_file_operation(prepared,&self.created[&intent_slot])?,
                PreparedNativeStep::Original(prepared)=>{
                    let committed=journal.commit_received_original_step(prepared,&self.created[&intent_slot])?;
                    crate::fault::checkpoint("unix_original_sql_committed_before_native_receipt");
                    committed
                },
            };
            let receipt = phase.receipt_bytes()?.to_vec();
            self.create(&receipt_slot, &receipt)?;
            record.objects.push(self.describe_created(
                &receipt_slot,
                "ordered_receipt",
                &receipt,
            )?);
            record.turns = next_turn;
            self.record = record;
            self.manifest = manifest;
            self.verify_manifest_membership()?;
            self.observe_forwarded_native()?;
            phase
                .finish(&self.created[&receipt_slot])
                .map_err(Into::into)
        })();
        self.journal = Some(journal);
        let actual = completed?;
        self.record.root = actual.root;
        self.record.rows = actual.rows;
        self.poisoned = false;
        Ok(())
    }

    fn update_forwarded_file_record(&mut self, from: &Slot, to: &Slot) -> Result<()> {
        let (key, parent) = if let Some(file) = self.observed.get(to) {
            (file.key()?, file.parent_key()?)
        } else {
            let file = self.created.get(to).ok_or(ReconcileError::Invariant(
                "Unix forwarded relocated original absent",
            ))?;
            (file.key()?, file.parent_key()?)
        };
        let object = self
            .record
            .objects
            .iter_mut()
            .find(|o| o.role == "work_file" && o.path == from.parts.join("/"))
            .ok_or(ReconcileError::Invariant(
                "Unix forwarded original member disappeared",
            ))?;
        object.path = to.parts.join("/");
        object.original = budget::Key::observed(key);
        object.parent = budget::Key::observed(parent);
        Ok(())
    }

    /// This observation opens no replacement worktree/CAS file. Every byte and
    /// metadata comparison uses an already owned original descriptor.
    pub(super) fn observe_forwarded_native(&self) -> Result<()> {
        self.verify_native_resources()?;
        self.verify_manifest_membership()?;
        let mut listings = BTreeMap::new();
        let mut parents = vec![Slot::new(false, &[])];
        parents.extend(
            self.manifest
                .entries
                .values()
                .filter(|entry| entry.kind == EntryKind::Directory)
                .map(|entry| Slot {
                    data: false,
                    parts: entry.path.as_str().split('/').map(str::to_owned).collect(),
                }),
        );
        for parent in parents {
            let names = if parent.parts.is_empty() {
                self.root(false).observed_child_names(budget::MAX_OBJECTS)?
            } else {
                self.directories
                    .get(&parent)
                    .ok_or(ReconcileError::Invariant(
                        "Unix Applied original directory absent",
                    ))?
                    .observed_child_names(budget::MAX_OBJECTS)?
            };
            let expected: std::collections::BTreeSet<_> = self
                .manifest
                .entries
                .values()
                .filter_map(|entry| {
                    let slot = Slot {
                        data: false,
                        parts: entry.path.as_str().split('/').map(str::to_owned).collect(),
                    };
                    (slot.parent() == parent).then(|| slot.name().to_owned())
                })
                .collect();
            let visible: std::collections::BTreeSet<_> = names
                .iter()
                .filter(|name| {
                    !parent.parts.is_empty()
                        || ![".sync-extend", ".git", ".sync-tmp"]
                            .iter()
                            .any(|internal| name.eq_ignore_ascii_case(internal))
                })
                .cloned()
                .collect();
            if visible != expected {
                return Err(ReconcileError::Unstable);
            }
            listings.insert(parent, names);
        }
        let mut bytes = 0u64;
        for entry in self
            .manifest
            .entries
            .values()
            .filter(|entry| entry.kind == EntryKind::File)
        {
            let content = entry.content.as_ref().ok_or(ReconcileError::Invariant(
                "Unix Applied current content absent",
            ))?;
            if content.length > self.bounds.maximum_file_bytes.min(32 * 1024 * 1024) {
                return Err(ReconcileError::ResourceLimit(
                    "Unix Applied held file read bound",
                ));
            }
            let work = Slot {
                data: false,
                parts: entry.path.as_str().split('/').map(str::to_owned).collect(),
            };
            let read = |slot: &Slot| -> Result<Vec<u8>> {
                if let Some(file) = self.created.get(slot) {
                    Ok(file.read_bounded()?)
                } else if let Some(file) = self.observed.get(slot) {
                    Ok(file.read_bounded()?)
                } else {
                    Err(ReconcileError::Invariant(
                        "Unix Applied actual file original absent",
                    ))
                }
            };
            let data = read(&work)?;
            bytes = bytes
                .checked_add(data.len() as u64)
                .filter(|n| *n <= self.bounds.maximum_total_bytes)
                .ok_or(ReconcileError::ResourceLimit(
                    "Unix Applied complete content bytes",
                ))?;
            if data.len() as u64 != content.length || ContentId::hash(&data) != content.content_id {
                return Err(ReconcileError::Unstable);
            }
            let metadata = if let Some(file) = self.created.get(&work) {
                file.metadata()?
            } else {
                self.observed[&work].metadata()?
            };
            let observed = crate::filesystem::portable_metadata_from_capture(metadata)?;
            if let Some(metadata) = &entry.metadata {
                if !crate::filesystem::projected_metadata(metadata)?.matches_observed(&observed) {
                    return Err(ReconcileError::Unstable);
                }
            }
            for chunk in &content.chunks {
                let id = chunk.content_id.as_str();
                let data = read(&Slot::new(true, &["cas", "objects", &id[..2], id]))?;
                if data.len() != chunk.length as usize || ContentId::hash(&data) != chunk.content_id
                {
                    return Err(ReconcileError::Unstable);
                }
            }
        }
        for (parent, expected) in listings {
            let actual = if parent.parts.is_empty() {
                self.root(false).observed_child_names(budget::MAX_OBJECTS)?
            } else {
                self.directories[&parent].observed_child_names(budget::MAX_OBJECTS)?
            };
            if actual != expected {
                return Err(ReconcileError::Unstable);
            }
        }
        self.verify_native_resources()
    }

    pub fn forwarded_applied_receipt(
        &mut self,
        envelope: &ForwardedPageEnvelope,
    ) -> Result<SignedOriginalPageAppliedReceipt> {
        self.verify()?;
        if self.pending_forwarded.is_some() {
            return Err(ReconcileError::Invariant(
                "Unix incomplete original page cannot issue Applied",
            ));
        }
        let page = &envelope.signed_page.page;
        let origin = self.read_transport_peer(&page.origin_device)?;
        let forwarder = self.read_transport_peer(&page.forwarding_device)?;
        let identity = self.transport_identity()?;
        if origin != envelope.origin
            || forwarder != envelope.forwarder
            || identity.peer_identity() != &envelope.receiver
        {
            return Err(ReconcileError::Invariant(
                "Unix Applied current independent approvals",
            ));
        }
        let manifest = self
            .journal
            .as_mut()
            .expect("same original Journal")
            .observe_forwarded_materialized(envelope)?;
        if manifest != self.manifest {
            return Err(ReconcileError::Unstable);
        }
        self.observe_forwarded_native()?;
        crate::fault::checkpoint("before_original_applied_receipt");
        self.observe_forwarded_native()?;
        if self
            .journal
            .as_mut()
            .unwrap()
            .observe_forwarded_materialized(envelope)?
            != manifest
            || self.read_transport_peer(&page.origin_device)? != origin
            || self.read_transport_peer(&page.forwarding_device)? != forwarder
        {
            return Err(ReconcileError::Unstable);
        }
        let receipt = SignedOriginalPageAppliedReceipt::sign(
            &identity,
            OriginalPageAppliedReceipt {
                protocol_version: PROTOCOL_VERSION,
                space_id: self.archive.space().clone(),
                device_id: self.archive.device().clone(),
                origin_device: page.origin_device.clone(),
                channel_binding: page.channel_binding.clone(),
                request_id: page
                    .request_id()
                    .map_err(|_| ReconcileError::Invariant("Unix Applied request"))?,
                last_offered_sequence: page
                    .operations
                    .last()
                    .ok_or(ReconcileError::Invariant("Unix Applied nonempty page"))?
                    .operation
                    .payload
                    .origin_seq,
                applied_snapshot: manifest.root()?,
                applied_vector: manifest.version_vector,
            },
        )
        .map_err(|_| ReconcileError::Invariant("Unix actual target Applied signature"))?;
        receipt
            .verify_forwarded(identity.peer_identity(), page)
            .map_err(|_| ReconcileError::Invariant("Unix Applied post-signature verification"))?;
        Ok(receipt)
    }
}
