//! Original-domain inbox application through the same actual FD mutation owner.
//! Singleton, distinct-file prefix and fresh complete subtree pages dispatch
//! into their separate bounded original protocols and retain their own tags.
use super::*;
use sync_extend_core_model::{Change, EntryKind, PROTOCOL_VERSION};
use sync_extend_journal::OriginalPageEnvelope;
use sync_extend_transport::{OriginalPageAppliedReceipt, SignedOriginalPageAppliedReceipt};

pub struct ClosedOriginalUnixPage {
    pub receipt: SignedOriginalPageAppliedReceipt,
    pub closed: ClosedReacquiredUnixGeneration,
}

impl<'a, 'n> ReacquiredOriginalUnixNode<'a, 'n> {
    /// Consume this actual owner and issue Applied only after typed closure.
    /// Reception is never repeated. Exact request/proof/current approvals must
    /// still be present in the owner's retained Journal and native peer files.
    pub fn apply_received_original_page(
        mut self,
        request: &ContentId,
        limits: &sync_extend_core_model::limits::LocalLimits,
    ) -> std::result::Result<ClosedOriginalUnixPage, UnixGenerationReacquireFailure<'a, 'n>> {
        if self.original_compact.is_some() || self.original_compact_journal.is_some() || self.original_compact_plan_only.is_some() {
            return Err(UnixGenerationReacquireFailure{error:ReconcileError::Invariant("compact pending requires dedicated exact protocol recovery"),
                original:Some(self),original_close:None});
        }
        let applied_vector = self.manifest.version_vector.clone();
        let page_count = self.journal.as_mut().ok_or(ReconcileError::Invariant("original actual Journal absent"))
            .and_then(|journal| journal.original_retained_envelope(request).map(|envelope| {
                let page = &envelope.signed_page.page;
                (page.operations.len(), matches!(page.operations.first().map(|s| &s.operation.payload.change), Some(Change::Put { entry }) if entry.kind == EntryKind::Directory), page.operations.last().is_some_and(|signed|
                    applied_vector.get(&page.origin_device) >= signed.operation.payload.origin_seq))
            }).map_err(Into::into));
        match page_count {
            Ok((count, _, true)) if count > 1 => return self.close_materialized_original_page(request),
            Ok((count, true, false)) if count > 1 => return self.prepare_received_original_subtree_native(request, limits)?.apply(),
            Ok((count, false, false)) if count > 1 => return self.prepare_received_original_prefix_native(request, limits)?.apply(),
            Ok(_) => {},
            Err(error) => return Err(UnixGenerationReacquireFailure { error, original: Some(self), original_close: None }),
        }
        let result = (|| -> Result<_> {
            limits.validate()?;
            self.verify()?;
            if self.pending_forwarded.is_some() {
                return Err(ReconcileError::Invariant(
                    "original apply refuses pending forwarded domain",
                ));
            }
            let envelope = self
                .journal
                .as_mut()
                .expect("same Journal")
                .original_retained_envelope(request)?;
            let page = &envelope.signed_page.page;
            if page.operations.len() != 1
                || page.space_id != *self.archive.space()
                || page.receiver_device != *self.archive.device()
            {
                return Err(ReconcileError::Invariant(
                    "original native one complete signed operation required",
                ));
            }
            self.require_original_approvals(&envelope)?;
            let operation = &page.operations[0].operation;
            if self.manifest.version_vector.get(&page.origin_device) < operation.payload.origin_seq
            {
                let bytes = match &operation.payload.change {
                    Change::Put { entry } if entry.kind == EntryKind::File => {
                        let content = entry
                            .content
                            .as_ref()
                            .ok_or(ReconcileError::Invariant("original native file content"))?;
                        if content.length
                            > limits
                                .max_file_bytes
                                .min(limits.max_staging_bytes)
                                .min(self.bounds.maximum_file_bytes)
                                .min(32 * 1024 * 1024)
                            || content.chunks.len() > limits.max_scan_chunks.min(4096)
                        {
                            return Err(ReconcileError::ResourceLimit(
                                "original native content/chunk bound before read",
                            ));
                        }
                        let mut data = Vec::with_capacity(content.length as usize);
                        for chunk in &content.chunks {
                            self.check_execution()?;
                            let id = chunk.content_id.as_str();
                            let bytes = self.held_metadata_bytes(
                                &Slot::new(true, &["cas", "objects", &id[..2], id]),
                                chunk.length as usize,
                            )?;
                            if bytes.len() as u64 != chunk.length as u64
                                || ContentId::hash(&bytes) != chunk.content_id
                                || data
                                    .len()
                                    .checked_add(bytes.len())
                                    .is_none_or(|length| length as u64 > content.length)
                            {
                                return Err(ReconcileError::Unstable);
                            }
                            data.extend_from_slice(&bytes);
                        }
                        if data.len() as u64 != content.length
                            || ContentId::hash(&data) != content.content_id
                        {
                            return Err(ReconcileError::Unstable);
                        }
                        Some(data)
                    }
                    _ => None,
                };
                let existing_file_relocation = match &operation.payload.change {
                    Change::Rename { entry_id, .. } | Change::Delete { entry_id } => self.manifest.entries.get(entry_id)
                        .is_some_and(|entry| entry.kind == EntryKind::File),
                    Change::Put { .. } => false,
                };
                if existing_file_relocation { self.apply_original_relocation_step(request, limits)?; }
                else { self.apply_original_file_step(&envelope, 0, bytes.as_deref(), limits)?; }
            }
            let manifest = self
                .journal
                .as_mut()
                .expect("same Journal")
                .observe_received_original_materialized(&envelope)?;
            if manifest != self.manifest {
                return Err(ReconcileError::Unstable);
            }
            self.observe_forwarded_native()?;
            self.require_original_approvals(&envelope)?;
            let identity = self.transport_identity()?;
            crate::fault::checkpoint("before_original_applied_receipt");
            self.observe_forwarded_native()?;
            if self
                .journal
                .as_mut()
                .expect("same Journal")
                .observe_received_original_materialized(&envelope)?
                != manifest
            {
                return Err(ReconcileError::Unstable);
            }
            self.require_original_approvals(&envelope)?;
            let receipt = SignedOriginalPageAppliedReceipt::sign(
                &identity,
                OriginalPageAppliedReceipt {
                    protocol_version: PROTOCOL_VERSION,
                    space_id: page.space_id.clone(),
                    device_id: page.receiver_device.clone(),
                    origin_device: page.origin_device.clone(),
                    channel_binding: page.channel_binding.clone(),
                    request_id: request.clone(),
                    last_offered_sequence: operation.payload.origin_seq,
                    applied_snapshot: manifest.root()?,
                    applied_vector: manifest.version_vector,
                },
            )
            .map_err(|_| ReconcileError::Invariant("original native Applied signing"))?;
            receipt
                .verify(identity.peer_identity(), page)
                .map_err(|_| {
                    ReconcileError::Invariant("original native Applied domain verification")
                })?;
            Ok(receipt)
        })();
        let receipt = match result {
            Ok(receipt) => receipt,
            Err(error) => {
                return Err(UnixGenerationReacquireFailure {
                    error,
                    original: Some(self),
                    original_close: None,
                })
            }
        };
        // No signature escapes if actual original resource closure fails.
        let closed = self.close_next_generation()?;
        crate::fault::checkpoint("unix_original_generation_closed_before_applied_publish");
        Ok(ClosedOriginalUnixPage { receipt, closed })
    }

    fn close_materialized_original_page(mut self, request: &ContentId)
        -> std::result::Result<ClosedOriginalUnixPage, UnixGenerationReacquireFailure<'a, 'n>> {
        let checked = (|| -> Result<_> {
            self.verify()?;
            let envelope = self.journal.as_mut().unwrap().original_retained_envelope(request)?;
            self.require_original_approvals(&envelope)?;
            let manifest = self.journal.as_mut().unwrap().observe_received_original_materialized(&envelope)?;
            if manifest != self.manifest { return Err(ReconcileError::Unstable); }
            self.observe_forwarded_native()?;
            self.require_original_approvals(&envelope)?;
            let identity = self.transport_identity()?;
            let page = &envelope.signed_page.page;
            let receipt = SignedOriginalPageAppliedReceipt::sign(&identity, OriginalPageAppliedReceipt {
                protocol_version: PROTOCOL_VERSION, space_id: page.space_id.clone(), device_id: page.receiver_device.clone(),
                origin_device: page.origin_device.clone(), channel_binding: page.channel_binding.clone(), request_id: request.clone(),
                last_offered_sequence: page.operations.last().ok_or(ReconcileError::Invariant("original complete materialized page"))?.operation.payload.origin_seq,
                applied_snapshot: manifest.root()?, applied_vector: manifest.version_vector,
            }).map_err(|_| ReconcileError::Invariant("original complete page idempotent Applied signing"))?;
            receipt.verify(identity.peer_identity(), page).map_err(|_| ReconcileError::Invariant("original complete page idempotent Applied domain"))?;
            self.observe_forwarded_native()?; self.require_original_approvals(&envelope)?;
            Ok(receipt)
        })();
        let receipt = match checked { Ok(receipt) => receipt,
            Err(error) => return Err(UnixGenerationReacquireFailure { error, original: Some(self), original_close: None }) };
        let closed = self.close_next_generation()?;
        Ok(ClosedOriginalUnixPage { receipt, closed })
    }

    pub(super) fn require_original_approvals(&mut self, envelope: &OriginalPageEnvelope) -> Result<()> {
        self.verify()?;
        let device = self.journal.as_mut().expect("actual original Journal").original_metadata_device()?;
        self.require_held_original_approvals(envelope, &device)
    }

    // No ownership, creator or mutation capability is returned. Normal callers
    // first pass verify(); ready/recovery callers instead prove their exact
    // typed phase, complete native graph and SQL frontier before entering here.
    pub(super) fn require_held_original_approvals(&self, envelope: &OriginalPageEnvelope,
        actual_device: &sync_extend_core_model::DeviceId) -> Result<()> {
        let page = &envelope.signed_page.page;
        envelope
            .signed_page
            .verify(
                &envelope.source,
                &envelope.receiver,
                &page.channel_binding,
                page.after_sequence,
            )
            .map_err(|_| ReconcileError::Invariant("original native signed domain"))?;
        if self.held_transport_peer(&page.origin_device)? != envelope.source
            || self.held_transport_identity(actual_device)?.peer_identity() != &envelope.receiver
        {
            return Err(ReconcileError::Invariant(
                "original native current pairing/receiver",
            ));
        }
        Ok(())
    }
}
