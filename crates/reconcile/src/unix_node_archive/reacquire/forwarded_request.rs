//! Pure request admission before any closed-generation writer is acquired.
use super::*;
use sync_extend_core_model::{
    deployment::DeploymentCollectionLimits, limits::LocalLimits, operation_batch::MAX_OPERATION_BATCH, Change, EntryKind,
};
use sync_extend_transport::{ForwardedPageEnvelope, SignedOriginalPageAppliedReceipt};

/// Borrowed immutable inputs. This value grants no native authority and does
/// not replace the current peer, Journal, capacity or original-handle audits.
pub struct OriginalUnixForwardedRequest<'request> {
    archive: ContentId,
    generation: u32,
    record: ContentId,
    envelope: &'request ForwardedPageEnvelope,
    contents: &'request BTreeMap<ContentId, Vec<u8>>,
    limits: &'request LocalLimits,
    maximum_steps: usize,
    subtree: Option<&'request DeploymentCollectionLimits>,
}

/// A completed page is reported only after the actual owner graph closes.
/// Pending carries no Applied receipt and requires an exact prepared resume.
pub enum OriginalUnixForwardedOutcome {
    Applied {
        receipt: SignedOriginalPageAppliedReceipt,
        closed: ClosedReacquiredUnixGeneration,
    },
    Pending {
        closed: ClosedPendingUnixPage,
    },
}

impl<'request> OriginalUnixForwardedRequest<'request> {
    pub fn prepare(
        archive: &VerifiedNodeStateArchive,
        generation: u32,
        record: &ContentId,
        envelope: &'request ForwardedPageEnvelope,
        contents: &'request BTreeMap<ContentId, Vec<u8>>,
        limits: &'request LocalLimits,
        maximum_steps: usize,
    ) -> Result<Self> {
        limits.validate()?;
        envelope
            .validate()
            .map_err(|_| ReconcileError::Invariant("Unix prepared forwarded signatures"))?;
        let page = &envelope.signed_page.page;
        if generation >= budget::MAX_GENERATIONS
            || !(1..=MAX_OPERATION_BATCH).contains(&maximum_steps)
            || page.operations.is_empty()
            || page.operations.len() > MAX_OPERATION_BATCH
            || contents.len() > MAX_OPERATION_BATCH
            || page.space_id != *archive.space()
            || page.receiver_device != *archive.device()
        {
            return Err(ReconcileError::Invariant(
                "Unix prepared bounded page/archive binding",
            ));
        }
        page.request_id()
            .map_err(|_| ReconcileError::Invariant("Unix prepared exact request identity"))?;
        let encoded = serde_json::to_vec(envelope)?;
        if encoded.len() > sync_extend_core_model::operation_batch::MAX_OPERATION_BATCH_BYTES {
            return Err(ReconcileError::ResourceLimit(
                "Unix prepared envelope byte bound",
            ));
        }
        let offered = page
            .operations
            .iter()
            .filter_map(|signed| match &signed.operation.payload.change {
                Change::Put { entry } if entry.kind == EntryKind::File => entry
                    .content
                    .as_ref()
                    .map(|content| content.content_id.clone()),
                _ => None,
            })
            .collect::<std::collections::BTreeSet<_>>();
        let mut total = 0u64;
        for (id, bytes) in contents {
            total = total
                .checked_add(bytes.len() as u64)
                .filter(|total| *total <= limits.max_staging_bytes.min(budget::MAX_HELD_BYTES))
                .ok_or(ReconcileError::ResourceLimit(
                    "Unix prepared aggregate content bytes",
                ))?;
            if !offered.contains(id)
                || bytes.len() as u64 > limits.max_file_bytes.min(budget::MAX_HELD_BYTES)
                || ContentId::hash(bytes) != *id
            {
                return Err(ReconcileError::Invariant(
                    "Unix prepared exact bounded offered content",
                ));
            }
        }
        Ok(Self {
            archive: archive.digest().clone(),
            generation,
            record: record.clone(),
            envelope,
            contents,
            limits,
            maximum_steps,
            subtree: None,
        })
    }

    /// A subtree move or deletion is one indivisible group of signed members.
    pub fn with_subtree_policy(mut self, policy: &'request DeploymentCollectionLimits) -> Result<Self> {
        policy.validate(self.limits)?;
        let operations = &self.envelope.signed_page.page.operations;
        let all_renames = operations.iter().all(|op| matches!(op.operation.payload.change, Change::Rename { .. }));
        let all_deletions = operations.iter().all(|op| matches!(op.operation.payload.change, Change::Delete { .. }));
        if !(all_renames || all_deletions) || !self.contents.is_empty() {
            return Err(ReconcileError::Invariant("original subtree requires one complete signed rename or delete group"));
        }
        if operations.len() > self.maximum_steps || operations.len() > policy.max_operations || operations.len() > policy.max_entries {
            return Err(ReconcileError::ResourceLimit("original subtree member budget"));
        }
        self.subtree = Some(policy);
        Ok(self)
    }

    // Called against the actual retained original record, before worktree or
    // data writer locks. Descriptive caller bytes alone cannot satisfy this.
    pub(super) fn verify_closed_record(
        &self,
        archive: &VerifiedNodeStateArchive,
        record: &budget::Record,
        digest: &ContentId,
        bounds: &UnixNodeRestoreBounds,
    ) -> Result<()> {
        if self.archive != *archive.digest()
            || self.generation != record.generation
            || self.record != *digest
            || record.archive != self.archive
            || record.space != self.envelope.signed_page.page.space_id
        {
            return Err(ReconcileError::Invariant(
                "Unix prepared actual closed record binding",
            ));
        }
        let start = if let Some(pending) = &record.pending_forwarded {
            if self.subtree.is_some() {
                return Err(ReconcileError::Invariant("original subtree requires a closed generation without a pending page"));
            }
            pending.validate(record)?;
            pending.verify_envelope(self.envelope)?;
            pending.completed
        } else {
            0
        };
        let required = self
            .envelope
            .signed_page
            .page
            .operations
            .iter()
            .skip(start)
            .filter_map(|signed| match &signed.operation.payload.change {
                Change::Put { entry } if entry.kind == EntryKind::File => entry
                    .content
                    .as_ref()
                    .map(|content| content.content_id.clone()),
                _ => None,
            })
            .collect::<std::collections::BTreeSet<_>>();
        if self
            .contents
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            != required
        {
            return Err(ReconcileError::Invariant(
                "Unix prepared complete exact suffix content set",
            ));
        }
        let mut total = 0u64;
        for bytes in self.contents.values() {
            total = total
                .checked_add(bytes.len() as u64)
                .filter(|total| {
                    *total
                        <= bounds
                            .maximum_total_bytes
                            .min(self.limits.max_staging_bytes)
                })
                .ok_or(ReconcileError::ResourceLimit(
                    "Unix prepared native content aggregate",
                ))?;
            if bytes.len() as u64 > bounds.maximum_file_bytes.min(self.limits.max_file_bytes) {
                return Err(ReconcileError::ResourceLimit(
                    "Unix prepared native file bound",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn check_closed_extent(&self, record: &budget::Record, archive_manifest: &Manifest,
        bounds: &UnixNodeRestoreBounds) -> Result<()> {
        if self.subtree.is_some() { return Ok(()); }
        let page = &self.envelope.signed_page.page;
        let remaining = if let Some(pending) = &record.pending_forwarded {
            page.operations.len().checked_sub(pending.completed)
        } else if record.generation == 0 && archive_manifest.version_vector.get(&page.origin_device) == page.after_sequence {
            Some(page.operations.len())
        } else {
            // A completed replay can issue its receipt without another SQL mutation.
            None
        };
        if let Some(count) = remaining {
            OriginalUnixRestoredJournal::check_forwarded_operations_extent(count, bounds.maximum_journal_bytes as u64)?;
        }
        Ok(())
    }

    /// Reacquire, apply the bounded actual suffix, and close its same owner.
    /// No failure path drops retained native resources into a plain error.
    pub fn apply<'archive, 'namespace>(
        &self,
        archive: &'archive VerifiedNodeStateArchive,
        namespace: &'namespace OriginalUnixNamespace,
        data: &Path,
        worktree: &Path,
        inspection: NodeInspectionBounds,
        bounds: UnixNodeRestoreBounds,
    ) -> std::result::Result<
        OriginalUnixForwardedOutcome,
        UnixGenerationReacquireFailure<'archive, 'namespace>,
    > {
        let mut node = archive.reacquire_unix_generation_for_create(
            namespace,
            data,
            worktree,
            self.generation,
            &self.record,
            inspection,
            bounds,
            Some(self),
            None,
            None,
            None,
            None,
        )?;
        let result = if let Some(policy) = self.subtree {
            node.apply_forwarded_subtree_page(self.envelope, self.limits, policy).map(Some)
        } else if node.pending_forwarded.is_some() {
            // Only the exact fully audited saved page may enter the existing
            // poison-preserving prefix-resume endpoint.
            node.poisoned = true;
            node.resume_forwarded_file_page(
                self.envelope,
                self.contents,
                self.limits,
                self.maximum_steps,
            )
        } else {
            node.apply_forwarded_file_page_bounded_steps(
                self.envelope,
                self.contents,
                self.limits,
                self.maximum_steps,
            )
        };
        match result {
            Ok(Some(receipt)) => node
                .close_next_generation()
                .map(|closed| OriginalUnixForwardedOutcome::Applied { receipt, closed }),
            Ok(None) => node
                .close_pending_forwarded_page(self.envelope)
                .map(|closed| OriginalUnixForwardedOutcome::Pending { closed }),
            Err(error) => Err(UnixGenerationReacquireFailure {
                error,
                original: Some(node),
                original_close: None,
            }),
        }
    }
}
