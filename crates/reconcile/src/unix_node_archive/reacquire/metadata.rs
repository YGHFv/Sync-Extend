//! Same held Unix owner, paired identities and ordered local/receive effects.
use super::*;
use sync_extend_core_model::{DeviceId, Operation};
use sync_extend_journal::{OriginalUnixTransitionInput, OriginalUnixTransitionRecord, ReceiveOutcome};

impl ReacquiredOriginalUnixNode<'_, '_> {
    pub(super) fn held_metadata_bytes(&self, slot: &Slot, maximum: usize) -> Result<Vec<u8>> {
        let bytes = if let Some(file) = self.created.get(slot) { file.read_bounded()? }
            else if let Some(file) = self.observed.get(slot) { file.read_bounded()? }
            else { return Err(ReconcileError::Invariant("Unix metadata actual held member absent")); };
        if bytes.len() > maximum { return Err(ReconcileError::ResourceLimit("Unix metadata member bytes")); }
        Ok(bytes)
    }

    /// Export only this actual device's durable original operation batch.
    /// This supports forwarding after native local mutations without reopening
    /// its Journal or substituting regenerated portable operations.
    pub fn signed_original_operation_batch(&mut self, after_sequence: u64)
        -> Result<Vec<sync_extend_transport::SignedOperation>> {
        let identity = self.transport_identity()?;
        let batch = self.journal.as_mut().expect("same original Journal").original_metadata_batch(after_sequence)?;
        if batch.space_id != *self.archive.space() || batch.origin_device != *self.archive.device() {
            return Err(ReconcileError::Invariant("Unix original exported batch scope differs"));
        }
        let signed = batch.operations.into_iter().map(|operation|
            sync_extend_transport::SignedOperation::sign(&identity, operation).map_err(Into::into))
            .collect::<Result<Vec<_>>>()?;
        self.verify()?;
        Ok(signed)
    }

    pub fn transport_identity(&mut self) -> Result<sync_extend_transport::TransportIdentity> {
        self.verify()?;
        let actual_device = self.journal.as_mut().expect("actual Journal").original_metadata_device()?;
        self.held_transport_identity(&actual_device)
    }

    // Read-only credential validation shared by normal original approvals and
    // the narrowly admitted ready/recovery phases. No public writer gate is
    // bypassed by these helpers; each caller proves its actual owner first.
    pub(super) fn held_transport_identity(&self, actual_device: &DeviceId)
        -> Result<sync_extend_transport::TransportIdentity> {
        let bytes = self.held_metadata_bytes(&Slot::new(true, &["device.secret"]), 64 * 1024)?;
        let original = self.archive.archive.section(&super::super::ArchiveRole::DeviceSecret)
            .ok_or(ReconcileError::Invariant("Unix archived identity absent"))?;
        if bytes != original { return Err(ReconcileError::Invariant("Unix original paired identity changed")); }
        // This archive schema admits ordinary stored device identities only.
        // Migration capsules require their independently integrated native owner.
        let key = ed25519_dalek::SigningKey::from_bytes(&crate::identity::decode_stored_backup(&bytes)?);
        if DeviceId::from_public_key(key.verifying_key().as_bytes()) != *self.archive.device()
            || *actual_device != *self.archive.device() {
            return Err(ReconcileError::Invariant("Unix metadata same actual device"));
        }
        sync_extend_transport::TransportIdentity::from_signing_key(self.archive.space().clone(), key)
            .map_err(|_| ReconcileError::Invariant("Unix metadata credential generation"))
    }

    pub fn read_transport_peer(&mut self, device: &DeviceId) -> Result<sync_extend_transport::PeerIdentity> {
        self.verify()?;
        self.held_transport_peer(device)
    }

    pub(super) fn held_transport_peer(&self, device: &DeviceId) -> Result<sync_extend_transport::PeerIdentity> {
        let bytes = self.held_metadata_bytes(&Slot::new(true, &["peers", &format!("{device}.json")]), 64 * 1024)?;
        let original = self.archive.archive.section(&super::super::ArchiveRole::PeerApproval { device_id: device.clone() })
            .ok_or(ReconcileError::Invariant("Unix archived peer absent"))?;
        if bytes != original { return Err(ReconcileError::Invariant("Unix original approval changed")); }
        let peer: sync_extend_transport::PeerIdentity = serde_json::from_slice(&bytes)?;
        peer.validate().map_err(|_| ReconcileError::Invariant("Unix original peer validation"))?;
        if peer.device_id != *device || peer.space_id != *self.archive.space() || peer.device_id == *self.archive.device() {
            return Err(ReconcileError::Invariant("Unix metadata original peer exact scope"));
        }
        Ok(peer)
    }

    pub(super) fn record_committed_transition(&mut self, intent_name: &str) -> Result<()> {
        // The caller remains poisoned from before the first creator/SQL effect.
        let bytes = self.journal.as_mut().expect("same original Journal").completed_original_transition()?.to_vec();
        if bytes.len() > 64 * 1024 { return Err(ReconcileError::ResourceLimit("Unix ordered receipt bytes")); }
        let record: OriginalUnixTransitionRecord = serde_json::from_slice(&bytes)?;
        let intent = self.held_metadata_bytes(&Slot::new(true, &[intent_name]), 4096)?;
        if record.intent != ContentId::hash(&intent) { return Err(ReconcileError::Invariant("Unix completed receipt intent identity")); }
        let name = format!("unix-ordered-{}-{}.receipt", self.record.generation, self.record.turns);
        let slot = Slot::new(true, &[&name]);
        self.create(&slot, &bytes)?;
        self.record.objects.push(self.describe_created(&slot, "ordered_receipt", &bytes)?);
        self.journal.as_mut().unwrap().acknowledge_completed_original_transition(&self.created[&slot])?;
        Ok(())
    }

    pub fn receive_metadata_operation(&mut self, operation: &Operation, limits: &sync_extend_core_model::limits::LocalLimits) -> Result<ReceiveOutcome> {
        limits.validate()?;
        self.require_uncontrolled_local_turn()?;
        self.verify()?;
        let prepared = self.journal.as_mut().expect("same original Journal").prepare_metadata_receive(operation, limits.max_storage_entries)?;
        if prepared.outcome() == ReceiveOutcome::Duplicate {
            return Ok(self.journal.as_mut().unwrap().receive_prepared_metadata(prepared, None)?);
        }
        let intent = prepared.durable_intent_bytes().to_vec();
        let name = format!("unix-metadata-{}-{}.intent", self.record.generation, self.record.turns);
        let receipt = format!("unix-ordered-{}-{}.receipt", self.record.generation, self.record.turns);
        let key = budget::Key::observed(self.root(true).key()?);
        let extra: Vec<_> = [("metadata_intent", &name, intent.len() as u64), ("ordered_receipt", &receipt, 64 * 1024)]
            .into_iter().map(|(role,path,bytes)| budget::Object { role: role.into(), path: path.clone(),
                original: key.clone(), parent: key.clone(), bytes, digest: Some(ContentId::hash(&[])), projected_metadata: None }).collect();
        if self.record.objects.len().checked_add(extra.len()).is_none_or(|n| n > limits.max_storage_entries)
            || extra.iter().try_fold(0u64, |sum, object| sum.checked_add(object.bytes)).is_none_or(|n| n > limits.max_staging_bytes) {
            return Err(ReconcileError::ResourceLimit("configured Unix metadata complete receipt budget"));
        }
        let internal = self.record.objects.iter().filter(|object| object.role == "work_file"
            && object.path.split('/').next().is_some_and(|part| [".sync-extend", ".git", ".sync-tmp"].iter().any(|n| part.eq_ignore_ascii_case(n))))
            .try_fold(0u64, |sum, object| sum.checked_add(object.bytes))
            .filter(|n| *n <= limits.max_internal_worktree_bytes)
            .ok_or(ReconcileError::ResourceLimit("configured Unix metadata internal byte budget"))?;
        let _ = internal;
        self.require_next_close_budget(&self.record, &extra, 1)?;
        self.poisoned = true;
        let slot = Slot::new(true, &[&name]);
        self.create(&slot, &intent)?;
        self.record.objects.push(self.describe_created(&slot, "metadata_intent", &intent)?);
        let next_turn = self.record.turns.checked_add(1).ok_or(ReconcileError::Invariant("Unix metadata turn exhausted"))?;
        let mut journal = self.journal.take().ok_or(ReconcileError::Invariant("same original metadata Journal absent"))?;
        let completed = (|| -> Result<_> {
            let phase = journal.receive_prepared_metadata_scoped(prepared, &self.created[&slot])?;
            if phase.root() != &self.record.root {
                return Err(ReconcileError::Invariant("metadata receive changed current native manifest"));
            }
            let bytes = phase.receipt_bytes()?.to_vec();
            if bytes.len() > 64 * 1024 { return Err(ReconcileError::ResourceLimit("Unix ordered metadata receipt bytes")); }
            let record: OriginalUnixTransitionRecord = serde_json::from_slice(&bytes)?;
            if record.intent != ContentId::hash(&intent) { return Err(ReconcileError::Invariant("Unix completed receive intent identity")); }
            let receipt_slot = Slot::new(true, &[&receipt]);
            self.create(&receipt_slot, &bytes)?;
            self.record.objects.push(self.describe_created(&receipt_slot, "ordered_receipt", &bytes)?);
            self.verify_manifest_membership()?;
            self.verify_native_resources()?;
            phase.finish(&self.created[&receipt_slot]).map_err(Into::into)
        })();
        // Keep this same original on every error. An unfinished phase poisons
        // the Journal; the node stays poisoned until its durable ACK completes.
        self.journal = Some(journal);
        let (outcome, actual) = completed?;
        if actual.local_turns != next_turn || actual.root != self.manifest.root()? {
            return Err(ReconcileError::Invariant("Unix received terminal turn or current manifest differs"));
        }
        self.record.turns = next_turn;
        self.record.root = actual.root;
        self.record.rows = actual.rows;
        self.poisoned = false;
        Ok(outcome)
    }

    /// Legacy generations remain readable without rewriting v1 intents. Every
    /// generation carrying new ordered receipts must have a complete chain;
    /// the actual current rows are already independently audited by reopen.
    pub(super) fn verify_metadata_lineage(&mut self) -> Result<()> {
        let inputs = ordered_inputs(self.archive, &self.record, &|slot, maximum| self.held_metadata_bytes(slot, maximum), self.execution_deadline)?;
        for (record, intent) in inputs {
            self.journal.as_mut().unwrap().verify_original_transition_input(&record, &intent)?;
        }
        let mut pending=Vec::new();
        for object in self.record.objects.iter().filter(|object|object.role=="generation_record") {
            let record=budget::decode(&self.held_metadata_bytes(&Slot::new(true,&[&object.path]),completion_frames::MAX_FRAME_BYTES)?)?;
            if let Some(checkpoint)=record.pending_forwarded {pending.push(checkpoint);}
        }
        if let Some(checkpoint)=self.record.pending_forwarded.clone() {pending.push(checkpoint);}
        if !pending.is_empty() {
            let requests=pending.iter().map(|checkpoint|checkpoint.request().clone()).collect();
            let envelopes=self.journal.as_mut().expect("same original checkpoint history").original_forwarded_envelopes(&requests)?;
            for checkpoint in pending {
                let envelope=envelopes.get(checkpoint.request()).ok_or(ReconcileError::Invariant("checkpoint original envelope absent"))?;
                checkpoint.verify_envelope(envelope)?;
            }
        }
        Ok(())
    }
}
// Descriptions are validated against retained originals by both callers; this
// collector grants no native/SQL owner, only bounded inputs for the same audit.
pub(in crate::unix_node_archive) fn ordered_inputs(archive: &VerifiedNodeStateArchive, record: &budget::Record,
    read: &impl Fn(&Slot, usize) -> Result<Vec<u8>>, deadline: Option<std::time::Instant>)
    -> Result<Vec<(OriginalUnixTransitionRecord, Vec<u8>)>> {
        let mut inputs = Vec::new();
        let mut records = Vec::new();
        for object in &record.objects {
            if object.role == "generation_record" {
                let bytes = read(&Slot::new(true, &[&object.path]), completion_frames::MAX_FRAME_BYTES)?;
                records.push(budget::decode(&bytes)?);
            }
        }
        records.sort_by_key(|record| record.generation);
        records.push(record.clone());
        for pair in records.windows(2) {
            let prior = &pair[0]; let current = &pair[1];
            let receipts: Vec<_> = (prior.turns..current.turns).map(|turn| {
                let path = format!("unix-ordered-{}-{turn}.receipt", prior.generation);
                current.objects.iter().find(|object| object.role == "ordered_receipt" && object.path == path)
            }).collect();
            let any = receipts.iter().any(|receipt| receipt.is_some());
            let metadata = current.objects.iter().any(|object| object.role == "metadata_intent"
                && object.path.starts_with(&format!("unix-metadata-{}-", prior.generation)));
            if !any && !metadata { continue; }
            let mut frontier = prior.rows.clone();
            for (index, receipt) in receipts.into_iter().enumerate() {
                let receipt = receipt.ok_or(ReconcileError::Invariant("Unix mixed ordered generation receipt absent"))?;
                let bytes = read(&Slot::new(true, &[&receipt.path]), 64 * 1024)?;
                let record: OriginalUnixTransitionRecord = serde_json::from_slice(&bytes)?;
                let turn = prior.turns + index as u32;
                let keys = std::iter::once(&prior.namespace).chain(std::iter::once(&prior.data)).chain(prior.database.iter())
                    .map(|key| { let key = key.described(); (key.device, key.inode, key.uid) }).collect::<Vec<_>>();
                if record.turn != index as u32 || record.before != frontier || record.keys.as_slice() != keys.as_slice() {
                    return Err(ReconcileError::Invariant("Unix ordered exact turn frontier"));
                }
                let (role, name) = match record.input {
                    OriginalUnixTransitionInput::OriginalReceivedCompactPrefixV6 { .. } => ("original_compact_intent", format!("unix-original-compact-{}-{turn}.intent.v6", prior.generation)),
                    OriginalUnixTransitionInput::OriginalReceivedRelocationV1 { .. } => ("original_relocation_intent", format!("unix-original-relocation-{}-{turn}.intent.v1", prior.generation)),
                    OriginalUnixTransitionInput::OriginalReceivedSubtreeV5 { .. } => ("original_subtree_intent", format!("unix-original-subtree-{}-{turn}.intent.v5", prior.generation)),
                    OriginalUnixTransitionInput::OriginalReceivedPrefixV4 { .. } => ("original_prefix_intent", format!("unix-original-prefix-{}-{turn}.intent.v4", prior.generation)),
                    OriginalUnixTransitionInput::Local { .. } => ("local_intent", format!("unix-local-{}-{turn}.intent", prior.generation)),
                    OriginalUnixTransitionInput::ForwardedSubtree { .. } | OriginalUnixTransitionInput::ForwardedFileStep { .. } | OriginalUnixTransitionInput::ForwardedFile { .. } | OriginalUnixTransitionInput::ForwardedPut { .. } => ("forwarded_intent", format!("unix-forwarded-{}-{turn}.intent", prior.generation)),
                    OriginalUnixTransitionInput::OriginalReceivedStep { .. }
                    | OriginalUnixTransitionInput::OriginalReceivedStepV2 { .. } => ("original_intent", format!("unix-original-{}-{turn}.intent", prior.generation)),
                    OriginalUnixTransitionInput::Receive { .. } => ("metadata_intent", format!("unix-metadata-{}-{turn}.intent", prior.generation)),
                };
                if !current.objects.iter().any(|object| object.role == role && object.path == name) {
                    return Err(ReconcileError::Invariant("Unix ordered original intent member absent"));
                }
                let intent = read(&Slot::new(true, &[&name]), 4096)?;
                if let OriginalUnixTransitionInput::OriginalReceivedStepV2 { request, plan, native, expected, .. } = &record.input {
                    super::original_durable::verify_lineage(archive, current, prior, &record,
                        request, expected, plan, native, turn, read)?;
                }
                if matches!(&record.input, OriginalUnixTransitionInput::OriginalReceivedSubtreeV5 { .. }) {
                    let predecessor = current.objects.iter().find(|object| object.role == "generation_record"
                        && object.path == format!("unix-generation-{:04}.frames", prior.generation))
                        .and_then(|object| object.digest.as_ref())
                        .ok_or(ReconcileError::Invariant("original subtree retained exact closed predecessor"))?;
                    super::original_durable::verify_subtree_lineage(archive, current, prior, predecessor, &record, turn, read)?;
                }
                if matches!(&record.input, OriginalUnixTransitionInput::OriginalReceivedPrefixV4 { .. }) {
                    let predecessor = current.objects.iter().find(|object| object.role == "generation_record"
                        && object.path == format!("unix-generation-{:04}.frames", prior.generation))
                        .and_then(|object| object.digest.as_ref())
                        .ok_or(ReconcileError::Invariant("original prefix actual retained closed predecessor"))?;
                    super::original_durable::verify_prefix_lineage(archive, current, prior, predecessor, &record, turn, read)?;
                }
                if matches!(&record.input, OriginalUnixTransitionInput::OriginalReceivedRelocationV1 { .. }) {
                    let predecessor = current.objects.iter().find(|object| object.role == "generation_record"
                        && object.path == format!("unix-generation-{:04}.frames", prior.generation))
                        .and_then(|object| object.digest.as_ref())
                        .ok_or(ReconcileError::Invariant("original relocation exact retained closed predecessor"))?;
                    super::original_durable::verify_relocation_lineage(archive, current, prior, predecessor, &record, turn, read)?;
                }
                if matches!(&record.input, OriginalUnixTransitionInput::OriginalReceivedCompactPrefixV6 { .. }) {
                    let predecessor=current.objects.iter().find(|o|o.role=="generation_record"
                        && o.path==format!("unix-generation-{:04}.frames",prior.generation))
                        .and_then(|o|o.digest.as_ref())
                        .ok_or(ReconcileError::Invariant("compact exact retained closed predecessor"))?;
                    super::original_durable::verify_compact_lineage(archive,current,prior,predecessor,&record,turn,read,
                        &||super::super::plan::check_execution(deadline))?;
                }
                inputs.push((record.clone(), intent));
                frontier = record.after;
            }
            if frontier != current.rows { return Err(ReconcileError::Invariant("Unix ordered final actual rows differ")); }
        }
        Ok(inputs)
}
