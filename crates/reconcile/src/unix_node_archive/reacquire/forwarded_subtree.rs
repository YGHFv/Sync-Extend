//! One authentic signed group, one held native subtree, one ordered SQL turn.
use super::*;
use sync_extend_core_model::{deployment::DeploymentCollectionLimits, limits::LocalLimits};
use sync_extend_transport::{ForwardedPageEnvelope, SignedOriginalPageAppliedReceipt};

impl ReacquiredOriginalUnixNode<'_, '_> {
    /// Exercise the actual complete subtree admission without relocation. The
    /// same helper gates both closed preopen and an already-live caller.
    pub(super) fn preflight_closed_subtree_native(&mut self,envelope:&ForwardedPageEnvelope,
        limits:&LocalLimits,policy:&DeploymentCollectionLimits)->Result<()> {
        limits.validate()?;policy.validate(limits)?;
        let plan=OriginalUnixRestoredJournal::forwarded_subtree_plan(envelope,&self.manifest)?;
        let source=plan.source();let destination=plan.destination();
        let from=Slot::new(false,&source.as_str().split('/').collect::<Vec<_>>());
        let suffix=format!("{}-{}",self.record.generation,self.record.turns);
        let retained=format!("unix-retained-{suffix}.dir");
        let to=destination.map_or_else(||Slot::new(false,&[".sync-extend",&retained]),
            |path|Slot::new(false,&path.as_str().split('/').collect::<Vec<_>>()));
        if [".sync-extend",".git",".sync-tmp"].iter().any(|reserved|
            from.parts[0].eq_ignore_ascii_case(reserved) || destination.is_some() && to.parts[0].eq_ignore_ascii_case(reserved)) {
            return Err(ReconcileError::Invariant("original subtree reserved path"));
        }
        let slots=self.current_collection_slots(&from,limits,policy)?;
        let members=slots.directories.len()+slots.observed.len()+slots.sealed.len();
        let mut bytes=0u64;let mut chunks=0usize;
        for entry in self.manifest.entries.values().filter(|entry|collections::within(
            &Slot::new(false,&entry.path.as_str().split('/').collect::<Vec<_>>()),&from)) {
            if let Some(content)=&entry.content {
                bytes=bytes.checked_add(content.length).ok_or(ReconcileError::ResourceLimit("original subtree byte overflow"))?;
                chunks=chunks.checked_add(content.chunks.len()).ok_or(ReconcileError::ResourceLimit("original subtree chunk overflow"))?;
            }
        }
        let encode=|value:&serde_json::Value,maximum|->Result<Vec<u8>> {
            Ok(sync_extend_core_model::tree_restore_history::encode_history_record(value,maximum)?)
        };
        let envelope_bytes=encode(&serde_json::to_value(envelope)?,policy.max_metadata_bytes)?;
        let manifest_bytes=encode(&serde_json::to_value(plan.manifest())?,policy.max_manifest_json)?;
        if members!=plan.members() || members!=envelope.signed_page.page.operations.len() || members>policy.max_operations
            || policy.max_actions<2 || policy.max_templates<2 || policy.max_receipt_json<65536
            || chunks>limits.max_scan_chunks || bytes>policy.max_native_bytes.min(limits.max_scan_bytes)
            || envelope_bytes.len().checked_add(manifest_bytes.len()).is_none_or(|n|n as u64>policy.max_metadata_bytes) {
            return Err(ReconcileError::ResourceLimit("complete signed subtree policy"));
        }
        let names=[format!("unix-forwarded-{suffix}.intent"),format!("unix-forwarded-subtree-{suffix}.plan"),
            format!("unix-forwarded-subtree-{suffix}.native"),format!("unix-ordered-{suffix}.receipt")];
        let actual=self.root(true).observed_child_names(self.bounds.maximum_creations)?;
        if names.iter().any(|name|actual.contains(name)) {return Err(ReconcileError::Invariant("original subtree output already present"));}
        let mut record=self.record.clone();let mut changed=0;
        for object in &mut record.objects {
            if !matches!(object.role.as_str(),"work_directory"|"work_file") {continue;}
            let slot=Slot::new(false,&object.path.split('/').collect::<Vec<_>>());
            if collections::within(&slot,&from) {object.path=collections::rebased(&slot,&from,&to).parts.join("/");changed+=1;}
        }
        let retained=record.objects.iter().filter(|o|o.role=="work_file" && o.path.starts_with(".sync-extend/"))
            .try_fold(0u64,|n,o|n.checked_add(o.bytes)).ok_or(ReconcileError::ResourceLimit("original subtree retained overflow"))?;
        if changed!=members || record.objects.len().checked_add(4).is_none_or(|n|n>limits.max_storage_entries)
            || retained>policy.max_retained_bytes.min(limits.max_internal_worktree_bytes) {
            return Err(ReconcileError::ResourceLimit("complete retained subtree record"));
        }
        let admitted=self.admit_collection_members(&slots,&from,&to,None,limits,policy)?;
        let reserved=(||->Result<()> {
            let (binding,handles)=collections::describe_admitted(&admitted)?;
            if handles.checked_add(4).is_none_or(|n|n>policy.max_handles) {return Err(ReconcileError::ResourceLimit("original subtree complete handles"));}
            let request=envelope.signed_page.page.request_id().map_err(|_|ReconcileError::Invariant("original subtree request"))?;
            let value=serde_json::json!({"tag":"sync-extend.original-unix-forwarded-subtree-plan.v1",
                "request":request,"envelope":ContentId::hash(&envelope_bytes),"before":self.manifest.root()?,
                "after":plan.manifest().root()?,"source":source,"destination":destination,"members":members,
                "policy":policy,"limits":limits,"binding":binding});
            let plan_bytes=encode(&value,policy.max_binding_json)?;
            let root=value["binding"]["directories"].as_array().and_then(|rows|rows.first())
                .and_then(|row|row["ancestors"].as_array()).and_then(|rows|rows.last())
                .map(|row|row["identity"].clone()).ok_or(ReconcileError::Invariant("actual subtree root lineage"))?;
            let parent=value["binding"]["target_ancestors"].as_array().and_then(|rows|rows.last())
                .map(|row|row["identity"].clone()).ok_or(ReconcileError::Invariant("actual subtree parent lineage"))?;
            let native=encode(&serde_json::json!({"tag":"sync-extend.original-unix-forwarded-subtree-native.v1",
                "request":request,"plan":ContentId::hash(&plan_bytes),"phase":"native_completed","members":members,
                "root":root,"parent":parent}),policy.max_execution_json)?;
            let key=budget::Key::observed(self.root(true).key()?);
            let future=[("forwarded_intent",4096),("forwarded_subtree_plan",plan_bytes.len() as u64),
                ("forwarded_subtree_native",native.len() as u64),("ordered_receipt",65536)]
                .into_iter().zip(&names).map(|((role,bytes),name)|budget::Object {role:role.into(),path:name.clone(),
                    original:key.clone(),parent:key.clone(),bytes,digest:Some(ContentId::hash(&[])),projected_metadata:None}).collect::<Vec<_>>();
            self.require_next_close_budget(&record,&future,1)
        })();
        let terminal=self.cancel_collection_members_retaining(admitted,&slots,&from,&to);
        collections::combine_operation_terminal(reserved,terminal)
    }

    /// Apply a complete signed directory move/delete page. Every descendant is
    /// explicitly signed by its original author; no local operation is minted.
    pub fn apply_forwarded_subtree_page(
        &mut self,
        envelope: &ForwardedPageEnvelope,
        limits: &LocalLimits,
        policy: &DeploymentCollectionLimits,
    ) -> Result<SignedOriginalPageAppliedReceipt> {
        limits.validate()?;
        policy.validate(limits)?;
        self.verify()?;
        if self.pending_forwarded.is_some() {
            return Err(ReconcileError::Invariant(
                "pending page excludes original subtree",
            ));
        }
        envelope
            .validate()
            .map_err(|_| ReconcileError::Invariant("original subtree signatures"))?;
        let page = &envelope.signed_page.page;
        if page.space_id != *self.archive.space() || page.receiver_device != *self.archive.device()
        {
            return Err(ReconcileError::Invariant("original subtree exact target"));
        }
        let origin = self.read_transport_peer(&page.origin_device)?;
        let forwarder = self.read_transport_peer(&page.forwarding_device)?;
        if origin != envelope.origin
            || forwarder != envelope.forwarder
            || self.transport_identity()?.peer_identity() != &envelope.receiver
        {
            return Err(ReconcileError::Invariant(
                "original subtree independent approvals",
            ));
        }
        if self
            .journal
            .as_mut()
            .expect("same original Journal")
            .forwarded_page_already_materialized(envelope)?
        {
            return self.forwarded_applied_receipt(envelope);
        }
        self.preflight_closed_subtree_native(envelope,limits,policy)?;
        let plan = OriginalUnixRestoredJournal::forwarded_subtree_plan(envelope, &self.manifest)?;
        let source = plan.source().clone();
        let destination = plan.destination().cloned();
        let from = Slot::new(false, &source.as_str().split('/').collect::<Vec<_>>());
        let suffix = format!("{}-{}", self.record.generation, self.record.turns);
        let retained = format!("unix-retained-{suffix}.dir");
        let to = destination.as_ref().map_or_else(
            || Slot::new(false, &[".sync-extend", &retained]),
            |path| Slot::new(false, &path.as_str().split('/').collect::<Vec<_>>()),
        );
        if [".sync-extend", ".git", ".sync-tmp"]
            .iter()
            .any(|reserved| {
                from.parts[0].eq_ignore_ascii_case(reserved)
                    || destination.is_some() && to.parts[0].eq_ignore_ascii_case(reserved)
            })
        {
            return Err(ReconcileError::Invariant("original subtree reserved path"));
        }
        self.observe_forwarded_native()?;
        let slots = self.current_collection_slots(&from, limits, policy)?;
        let members = slots.directories.len() + slots.observed.len() + slots.sealed.len();
        let mut native_bytes = 0u64;
        let mut chunks = 0usize;
        for entry in self.manifest.entries.values().filter(|entry| {
            collections::within(
                &Slot::new(false, &entry.path.as_str().split('/').collect::<Vec<_>>()),
                &from,
            )
        }) {
            if let Some(content) = &entry.content {
                native_bytes = native_bytes.checked_add(content.length).ok_or(
                    ReconcileError::ResourceLimit("original subtree byte overflow"),
                )?;
                chunks = chunks.checked_add(content.chunks.len()).ok_or(
                    ReconcileError::ResourceLimit("original subtree chunk overflow"),
                )?;
            }
        }
        let encode = |value: &serde_json::Value, maximum: u64| -> Result<Vec<u8>> {
            sync_extend_core_model::tree_restore_history::encode_history_record(value, maximum)
                .map_err(Into::into)
        };
        let envelope_bytes = encode(&serde_json::to_value(envelope)?, policy.max_metadata_bytes)?;
        let manifest_bytes = encode(
            &serde_json::to_value(plan.manifest())?,
            policy.max_manifest_json,
        )?;
        if members != plan.members()
            || members != page.operations.len()
            || members > policy.max_operations
            || policy.max_actions < 2
            || policy.max_templates < 2
            || policy.max_receipt_json < 65536
            || chunks > limits.max_scan_chunks
            || native_bytes > policy.max_native_bytes.min(limits.max_scan_bytes)
            || envelope_bytes
                .len()
                .checked_add(manifest_bytes.len())
                .is_none_or(|bytes| bytes as u64 > policy.max_metadata_bytes)
        {
            return Err(ReconcileError::ResourceLimit(
                "complete signed subtree policy",
            ));
        }
        let intent_slot = Slot::new(true, &[&format!("unix-forwarded-{suffix}.intent")]);
        let plan_slot = Slot::new(true, &[&format!("unix-forwarded-subtree-{suffix}.plan")]);
        let native_slot = Slot::new(true, &[&format!("unix-forwarded-subtree-{suffix}.native")]);
        let receipt_slot = Slot::new(true, &[&format!("unix-ordered-{suffix}.receipt")]);
        let names = self
            .root(true)
            .observed_child_names(self.bounds.maximum_creations)?;
        if [&intent_slot, &plan_slot, &native_slot, &receipt_slot]
            .iter()
            .any(|slot| names.contains(&slot.name().to_owned()))
        {
            return Err(ReconcileError::Invariant(
                "original subtree output already present",
            ));
        }
        let mut record = self.record.clone();
        let mut changed = 0usize;
        for object in &mut record.objects {
            if !matches!(object.role.as_str(), "work_directory" | "work_file") {
                continue;
            }
            let slot = Slot::new(false, &object.path.split('/').collect::<Vec<_>>());
            if collections::within(&slot, &from) {
                object.path = collections::rebased(&slot, &from, &to).parts.join("/");
                changed += 1;
            }
        }
        let retained_bytes = record
            .objects
            .iter()
            .filter(|object| object.role == "work_file" && object.path.starts_with(".sync-extend/"))
            .try_fold(0u64, |sum, object| sum.checked_add(object.bytes))
            .ok_or(ReconcileError::ResourceLimit(
                "original subtree retained overflow",
            ))?;
        if changed != members
            || record
                .objects
                .len()
                .checked_add(4)
                .is_none_or(|count| count > limits.max_storage_entries)
            || retained_bytes
                > policy
                    .max_retained_bytes
                    .min(limits.max_internal_worktree_bytes)
        {
            return Err(ReconcileError::ResourceLimit(
                "complete retained subtree record",
            ));
        }
        let prepared = self
            .journal
            .as_mut()
            .expect("same original Journal")
            .prepare_forwarded_subtree_page(
                envelope,
                &origin.public_key,
                &forwarder.public_key,
                limits.max_storage_entries,
            )?;
        if prepared.manifest() != plan.manifest() {
            return Err(ReconcileError::Unstable);
        }
        let admitted = self.admit_collection_members(&slots, &from, &to, None, limits, policy)?;
        let reserved = (|| -> Result<_> {
            let (binding, handles) = collections::describe_admitted(&admitted)?;
            if handles
                .checked_add(4)
                .is_none_or(|n| n > policy.max_handles)
            {
                return Err(ReconcileError::ResourceLimit(
                    "original subtree complete handles",
                ));
            }
            let request = page
                .request_id()
                .map_err(|_| ReconcileError::Invariant("original subtree request"))?;
            let value = serde_json::json!({"tag":"sync-extend.original-unix-forwarded-subtree-plan.v1",
                "request":request,"envelope":ContentId::hash(&envelope_bytes),"before":self.manifest.root()?,
                "after":plan.manifest().root()?,"source":source,"destination":destination,"members":members,
                "policy":policy,"limits":limits,"binding":binding});
            let plan_bytes = encode(&value, policy.max_binding_json)?;
            let digest = ContentId::hash(&plan_bytes);
            let prepared = prepared.bind_native_subtree(digest.clone())?;
            let intent = prepared.durable_intent_bytes().to_vec();
            let original_root = value["binding"]["directories"]
                .as_array()
                .and_then(|rows| rows.first())
                .and_then(|root| root["ancestors"].as_array())
                .and_then(|rows| rows.last())
                .map(|row| row["identity"].clone())
                .ok_or(ReconcileError::Invariant("actual subtree root lineage"))?;
            let target_parent = value["binding"]["target_ancestors"]
                .as_array()
                .and_then(|rows| rows.last())
                .map(|row| row["identity"].clone())
                .ok_or(ReconcileError::Invariant("actual subtree parent lineage"))?;
            let native_bytes = encode(
                &serde_json::json!({"tag":"sync-extend.original-unix-forwarded-subtree-native.v1",
                "request":request,"plan":digest,"phase":"native_completed","members":members,
                "root":original_root,"parent":target_parent}),
                policy.max_execution_json,
            )?;
            let parent = budget::Key::observed(self.root(true).key()?);
            let mut future = Vec::new();
            for (role, slot, bytes) in [
                ("forwarded_intent", &intent_slot, intent.as_slice()),
                ("forwarded_subtree_plan", &plan_slot, plan_bytes.as_slice()),
                (
                    "forwarded_subtree_native",
                    &native_slot,
                    native_bytes.as_slice(),
                ),
            ] {
                future.push(budget::Object {
                    role: role.into(),
                    path: slot.parts.join("/"),
                    original: parent.clone(),
                    parent: parent.clone(),
                    bytes: bytes.len() as u64,
                    digest: Some(ContentId::hash(bytes)),
                    projected_metadata: None,
                });
            }
            future.push(budget::Object {
                role: "ordered_receipt".into(),
                path: receipt_slot.parts.join("/"),
                original: parent.clone(),
                parent,
                bytes: 65536,
                digest: Some(ContentId::hash(&[])),
                projected_metadata: None,
            });
            self.require_next_close_budget(&record, &future, 1)?;
            Ok((prepared, intent, plan_bytes, native_bytes))
        })();
        let (prepared, intent, plan_bytes, native_bytes) = match reserved {
            Ok(value) => value,
            Err(error) => {
                let terminal = self.cancel_collection_members_retaining(admitted, &slots, &from, &to);
                return Err(match terminal {
                    Ok(()) => error,
                    Err(terminal) => append_terminal(error, terminal),
                });
            }
        };
        self.poisoned = true;
        if let Err(error) = self
            .create(&plan_slot, &plan_bytes)
            .and_then(|()| self.create(&intent_slot, &intent))
        {
            let terminal = self.cancel_collection_members_retaining(admitted, &slots, &from, &to);
            return Err(match terminal {
                Ok(()) => error,
                    Err(terminal) => append_terminal(error, terminal),
            });
        }
        match admitted.relocate() {
            Ok(original) => self.restore_collection_members(original, &slots, &from, &to, true),
            Err(failure) => {
                let moved = failure.renamed;
                self.restore_collection_members(failure.original, &slots, &from, &to, moved);
                return Err(io(failure.error));
            }
        }
        let root = &self.directories[&to];
        let key = root.key()?;
        let parent = root.parent_key()?;
        let expected_native: serde_json::Value = serde_json::from_slice(&native_bytes)?;
        if expected_native["root"] != serde_json::json!([key.device, key.inode, key.uid])
            || expected_native["parent"]
                != serde_json::json!([parent.device, parent.inode, parent.uid])
        {
            return Err(ReconcileError::Unstable);
        }
        self.create(&native_slot, &native_bytes)?;
        let object = record
            .objects
            .iter_mut()
            .find(|object| object.role == "work_directory" && object.path == to.parts.join("/"))
            .ok_or(ReconcileError::Invariant(
                "actual relocated subtree root absent",
            ))?;
        object.original = budget::Key::observed(key);
        object.parent = budget::Key::observed(parent);
        for (role, slot, bytes) in [
            ("forwarded_intent", &intent_slot, intent.as_slice()),
            ("forwarded_subtree_plan", &plan_slot, plan_bytes.as_slice()),
            (
                "forwarded_subtree_native",
                &native_slot,
                native_bytes.as_slice(),
            ),
        ] {
            record
                .objects
                .push(self.describe_created(slot, role, bytes)?);
        }
        let manifest = prepared.manifest().clone();
        let next_turn = record
            .turns
            .checked_add(1)
            .ok_or(ReconcileError::Invariant("subtree turn exhausted"))?;
        let mut journal = self.journal.take().expect("same original subtree Journal");
        let completed = (|| -> Result<_> {
            let phase =
                journal.commit_forwarded_file_operation(prepared, &self.created[&intent_slot])?;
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
        let receipt = self.forwarded_applied_receipt(envelope);
        if receipt.is_err() {
            self.poisoned = true;
        }
        receipt
    }
}

pub(super) fn verify_lineage(
    record: &budget::Record,
    read: &impl Fn(&Slot, usize) -> Result<Vec<u8>>,
) -> Result<()> {
    for object in record
        .objects
        .iter()
        .filter(|object| object.role == "forwarded_intent")
    {
        let intent: serde_json::Value =
            serde_json::from_slice(&read(&Slot::new(true, &[&object.path]), 4096)?)?;
        if intent["tag"] != "sync-extend.original-unix-forwarded-subtree.v5" {
            continue;
        }
        let suffix = object
            .path
            .strip_prefix("unix-forwarded-")
            .and_then(|name| name.strip_suffix(".intent"))
            .ok_or(ReconcileError::Invariant("subtree intent filename"))?;
        let name = format!("unix-forwarded-subtree-{suffix}.plan");
        if !record
            .objects
            .iter()
            .any(|object| object.role == "forwarded_subtree_plan" && object.path == name)
        {
            return Err(ReconcileError::Invariant(
                "subtree intent missing original native plan",
            ));
        }
    }
    for object in record
        .objects
        .iter()
        .filter(|object| object.role == "forwarded_subtree_plan")
    {
        let suffix = object
            .path
            .strip_prefix("unix-forwarded-subtree-")
            .and_then(|name| name.strip_suffix(".plan"))
            .ok_or(ReconcileError::Invariant("forwarded subtree plan filename"))?;
        let raw = read(&Slot::new(true, &[&object.path]), 32 * 1024 * 1024)?;
        let digest = ContentId::hash(&raw);
        if object.digest.as_ref() != Some(&digest) {
            return Err(ReconcileError::Unstable);
        }
        let plan: serde_json::Value = serde_json::from_slice(&raw)?;
        let policy: DeploymentCollectionLimits = serde_json::from_value(plan["policy"].clone())?;
        let limits: LocalLimits = serde_json::from_value(plan["limits"].clone())?;
        limits.validate()?;
        policy.validate(&limits)?;
        let source: sync_extend_core_model::PortablePath =
            serde_json::from_value(plan["source"].clone())?;
        let destination: Option<sync_extend_core_model::PortablePath> =
            serde_json::from_value(plan["destination"].clone())?;
        let _: ContentId = serde_json::from_value(plan["envelope"].clone())?;
        if raw.len() as u64 > policy.max_binding_json || policy.max_receipt_json < 65536 {
            return Err(ReconcileError::ResourceLimit(
                "sealed subtree policy byte bounds",
            ));
        }
        let native_name = format!("unix-forwarded-subtree-{suffix}.native");
        let receipt_name = format!("unix-ordered-{suffix}.receipt");
        let intent_name = format!("unix-forwarded-{suffix}.intent");
        for (role, name) in [
            ("forwarded_subtree_native", &native_name),
            ("ordered_receipt", &receipt_name),
            ("forwarded_intent", &intent_name),
        ] {
            if !record
                .objects
                .iter()
                .any(|object| object.role == role && object.path == *name)
            {
                return Err(ReconcileError::Invariant(
                    "complete original subtree lineage required",
                ));
            }
        }
        let native_raw = read(&Slot::new(true, &[&native_name]), 32 * 1024 * 1024)?;
        if native_raw.len() as u64 > policy.max_execution_json {
            return Err(ReconcileError::ResourceLimit(
                "sealed subtree native byte bound",
            ));
        }
        let native: serde_json::Value = serde_json::from_slice(&native_raw)?;
        let intent = read(&Slot::new(true, &[&intent_name]), 4096)?;
        let receipt: sync_extend_journal::OriginalUnixTransitionRecord =
            serde_json::from_slice(&read(&Slot::new(true, &[&receipt_name]), 65536)?)?;
        let sync_extend_journal::OriginalUnixTransitionInput::ForwardedSubtree {
            request,
            expected,
            root,
            native: Some(bound),
            envelope: bound_envelope,
            source: bound_source,
            destination: bound_destination,
        } = &receipt.input
        else {
            return Err(ReconcileError::Invariant(
                "actual original subtree ordered receipt required",
            ));
        };
        let binding = &plan["binding"];
        let actual_source: std::path::PathBuf = serde_json::from_value(binding["source"].clone())?;
        let actual_destination: std::path::PathBuf =
            serde_json::from_value(binding["destination"].clone())?;
        let mut worktree = actual_source.clone();
        for _ in source.as_str().split('/') {
            if !worktree.pop() {
                return Err(ReconcileError::Invariant("subtree bound source root"));
            }
        }
        let expected_destination = destination.as_ref().map_or_else(
            || {
                worktree
                    .join(".sync-extend")
                    .join(format!("unix-retained-{suffix}.dir"))
            },
            |path| worktree.join(path.as_str()),
        );
        if !worktree.is_absolute()
            || worktree.join(source.as_str()) != actual_source
            || expected_destination != actual_destination
        {
            return Err(ReconcileError::Invariant(
                "subtree original bound paths differ",
            ));
        }
        let directories = binding["directories"]
            .as_array()
            .ok_or(ReconcileError::Invariant("subtree original directories"))?;
        let source_ancestors = directories
            .first()
            .and_then(|root| root["ancestors"].as_array())
            .ok_or(ReconcileError::Invariant("subtree bound source ancestors"))?;
        let target_ancestors = binding["target_ancestors"]
            .as_array()
            .ok_or(ReconcileError::Invariant("subtree bound target ancestors"))?;
        let worktree_key = record.worktree.described();
        let worktree_identity =
            serde_json::json!([worktree_key.device, worktree_key.inode, worktree_key.uid]);
        let verify_relative_ancestors =
            |ancestors: &[serde_json::Value], relative: &str| -> Result<()> {
                let base = ancestors
                    .iter()
                    .position(|row| row["identity"] == worktree_identity)
                    .ok_or(ReconcileError::Invariant(
                        "subtree original worktree ancestor",
                    ))?;
                let expected = relative
                    .split('/')
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>();
                if ancestors.len() - base - 1 != expected.len() {
                    return Err(ReconcileError::Invariant(
                        "subtree original relative ancestor count",
                    ));
                }
                for (row, component) in ancestors[base + 1..].iter().zip(expected) {
                    let actual: Vec<u8> = serde_json::from_value(row["component"].clone())?;
                    if actual != component.as_bytes() {
                        return Err(ReconcileError::Invariant(
                            "subtree original relative ancestor component",
                        ));
                    }
                }
                Ok(())
            };
        verify_relative_ancestors(source_ancestors, source.as_str())?;
        verify_relative_ancestors(
            target_ancestors,
            destination.as_ref().map_or(".sync-extend", |path| {
                path.as_str()
                    .rsplit_once('/')
                    .map_or("", |(parent, _)| parent)
            }),
        )?;
        let files = binding["files"]
            .as_array()
            .ok_or(ReconcileError::Invariant("subtree original files"))?;
        let root_identity = directories
            .first()
            .and_then(|root| root["ancestors"].as_array())
            .and_then(|rows| rows.last())
            .map(|row| &row["identity"])
            .ok_or(ReconcileError::Invariant("subtree original root"))?;
        let root_retained = record.objects.iter().any(|object| {
            let key = object.original.described();
            object.role == "work_directory"
                && *root_identity == serde_json::json!([key.device, key.inode, key.uid])
        });
        let parent_identity = binding["target_ancestors"]
            .as_array()
            .and_then(|rows| rows.last())
            .map(|row| &row["identity"])
            .ok_or(ReconcileError::Invariant("subtree original parent"))?;
        if plan["tag"] != "sync-extend.original-unix-forwarded-subtree-plan.v1"
            || native["tag"] != "sync-extend.original-unix-forwarded-subtree-native.v1"
            || receipt.tag != "sync-extend.original-unix-ordered-transition.v2"
            || receipt.intent != ContentId::hash(&intent)
            || bound != &digest
            || plan["envelope"] != serde_json::to_value(bound_envelope)?
            || source != *bound_source
            || destination != *bound_destination
            || plan["request"] != serde_json::to_value(request)?
            || native["request"] != plan["request"]
            || plan["before"] != serde_json::to_value(expected)?
            || plan["after"] != serde_json::to_value(root)?
            || native["plan"] != serde_json::to_value(&digest)?
            || native["phase"] != "native_completed"
            || native["members"] != plan["members"]
            || plan["members"].as_u64() != Some((directories.len() + files.len()) as u64)
            || native["root"] != *root_identity
            || native["parent"] != *parent_identity
            || binding["namespace"]
                != serde_json::json!([
                    record.namespace.described().device,
                    record.namespace.described().inode,
                    record.namespace.described().uid
                ])
            || !binding["occupied_destination"].is_null()
            || !root_retained
            || plan["members"].as_u64().is_none_or(|n| {
                n == 0 || n > policy.max_entries as u64 || n > policy.max_operations as u64
            })
            || binding["held_and_prepared_descriptors"]
                .as_u64()
                .and_then(|n| n.checked_add(4))
                .is_none_or(|n| n > policy.max_handles as u64)
        {
            return Err(ReconcileError::Invariant(
                "original subtree sealed execution lineage differs",
            ));
        }
    }
    for object in record
        .objects
        .iter()
        .filter(|object| object.role == "forwarded_subtree_native")
    {
        let plan = object
            .path
            .strip_suffix(".native")
            .map(|name| format!("{name}.plan"))
            .ok_or(ReconcileError::Invariant("subtree native filename"))?;
        if !record
            .objects
            .iter()
            .any(|object| object.role == "forwarded_subtree_plan" && object.path == plan)
        {
            return Err(ReconcileError::Invariant("orphan subtree native receipt"));
        }
    }
    Ok(())
}
