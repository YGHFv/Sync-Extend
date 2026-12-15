//! Original v5 fresh subtree. Existing complete actual-FD subtree relocation
//! supplies the one NOREPLACE effect; original SQL commits the intact page once.
use super::*;
use sync_extend_core_model::{Change, EntryKind};
use sync_extend_journal::{OriginalUnixSubtreeDescription, PreparedOriginalUnixSubtree};

const PLAN: &str = "sync-extend.original-subtree-plan.v5";
const READY: &str = "sync-extend.original-subtree-ready.v5";
const NATIVE: &str = "sync-extend.original-subtree-native.v5";
const PROGRESS: &str = "sync-extend.original-subtree-ordered.v5";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    domain: String, predecessor: ContentId, request: ContentId, bounds: ContentId,
    before: budget::Record, sql: Vec<u8>, stage: Vec<String>, target: Vec<String>,
    listings: Vec<Listing>, additional: Vec<budget::Object>,
}

impl Drop for PreparedOriginalSubtreeNative<'_, '_> {
    fn drop(&mut self) { if let Some(node) = self.node.take() { let _ = Box::leak(Box::new(node)); } }
}

impl<'a, 'n> ReacquiredOriginalUnixNode<'a, 'n> {
    pub(in crate::unix_node_archive::reacquire) fn resume_pending_subtree(mut self,
        limits: &sync_extend_core_model::limits::LocalLimits)
        -> std::result::Result<super::super::original::ClosedOriginalUnixPage, UnixGenerationReacquireFailure<'a, 'n>> {
        let result = (|| -> Result<_> {
            self.verify_pending_subtree_base()?;
            let mut pending = self.original_subtree.take().ok_or(ReconcileError::Invariant("original subtree exact pending group"))?;
            let resumed = (|| -> Result<_> {
                let sql = validate_plan(&pending.plan)?;
                if pending.plan.bounds != caller_bounds(self.inspection, self.bounds, limits)? {
                    return Err(ReconcileError::Invariant("original subtree exact recovery caller bounds"));
                }
                self.poisoned = true;
                if !pending.after {
                    self.original_subtree_journal.as_mut().unwrap().require_before_native()?;
                    self.execute_original_subtree_ready(&pending.plan, &pending.ready, &sql, limits)?;
                    pending.after = true;
                }
                self.sync_original_subtree_members(&work(&pending.plan.target))?;
                self.manifest = sql.manifest().clone(); self.verify_original_graph()?;
                self.verify_subtree_listings(&pending.plan, &pending.ready, true)?; self.observe_forwarded_native()?;
                let native = self.publish_original_subtree_native(&pending.plan, &pending.plan_bytes, &pending.ready_bytes, &pending.ready)?;
                let g = pending.plan.before.generation; let t = pending.plan.before.turns;
                let plan_slot = name(g, t, "plan"); let ready_slot = name(g, t, "ready");
                let native_slot = name(g, t, "native"); let intent_slot = name(g, t, "intent");
                let ordered_slot = name(g, t, "ordered");
                let intent = self.original_subtree_journal.as_ref().unwrap().intent_bytes(
                    &pending.plan_bytes, &pending.ready_bytes, &native)?;
                if self.observed.contains_key(&intent_slot) {
                    if self.held_metadata_bytes(&intent_slot, 4096)? != intent { return Err(ReconcileError::Invariant("original subtree exact pending existing intent")); }
                } else {
                    self.create(&intent_slot, &intent)?;
                    self.record.objects.push(self.describe_created(&intent_slot, "original_subtree_intent", &intent)?);
                }
                require_current_generation(self.root(true), g, self.execution_deadline)?;
                let device = self.original_subtree_journal.as_mut().unwrap().device()?;
                self.require_held_original_approvals(sql.envelope(), &device)?;
                let mut journal = self.original_subtree_journal.take().unwrap();
                let completed = (|| -> Result<_> {
                    let phase = journal.finish_witnessed_subtree(self.root(true),
                        self.prefix_actual_member(&plan_slot)?, &pending.plan_bytes,
                        self.prefix_actual_member(&ready_slot)?, &pending.ready_bytes,
                        self.prefix_actual_member(&native_slot)?, &native,
                        self.prefix_actual_member(&intent_slot)?, limits.max_storage_entries)?;
                    crate::fault::checkpoint("unix_original_subtree_sqlafter_before_ordered");
                    let receipt = phase.receipt_bytes()?.to_vec(); self.create(&ordered_slot, &receipt)?;
                    self.record.objects.push(self.describe_created(&ordered_slot, "ordered_receipt", &receipt)?);
                    self.observe_forwarded_native()?; phase.finish(&self.created[&ordered_slot]).map_err(Into::into)
                })();
                let actual = match completed { Ok(actual) => actual,
                    Err(error) => { self.original_subtree_journal = Some(journal); return Err(error); } };
                self.record.rows = actual.rows; self.record.root = actual.root; self.record.turns = t + 1;
                let (journal, prepared) = match journal.into_completed() { Ok(value) => value,
                    Err((error, journal)) => { self.original_subtree_journal = Some(journal); return Err(error.into()); } };
                self.journal = Some(journal);
                crate::fault::checkpoint("unix_original_subtree_ordered_before_progress");
                self.publish_original_subtree_progress(&prepared, &pending.plan, &pending.plan_bytes, &pending.ready_bytes, &native)?;
                self.finish_original_subtree_applied(&prepared, &pending.plan)
            })();
            match resumed { Ok(receipt) => Ok(receipt), Err(error) => { self.original_subtree = Some(pending); Err(error) } }
        })();
        let receipt = match result { Ok(receipt) => receipt,
            Err(error) => return Err(UnixGenerationReacquireFailure { error, original: Some(self), original_close: None }) };
        let closed = self.close_next_generation()?;
        Ok(super::super::original::ClosedOriginalUnixPage { receipt, closed })
    }
}

pub(in crate::unix_node_archive::reacquire) fn verify_subtree_lineage(archive: &VerifiedNodeStateArchive,
    current: &budget::Record, prior: &budget::Record, predecessor: &ContentId,
    ordered: &sync_extend_journal::OriginalUnixTransitionRecord, turn: u32,
    read: &impl Fn(&Slot, usize) -> Result<Vec<u8>>) -> Result<()> {
    let sync_extend_journal::OriginalUnixTransitionInput::OriginalReceivedSubtreeV5 {
        request, expected, root, plan, ready, native } = &ordered.input else {
        return Err(ReconcileError::Invariant("original subtree explicit lineage v5 tag"));
    };
    let get = |name: Slot, role: &str, hash: &ContentId| -> Result<Vec<u8>> {
        let object = current.objects.iter().find(|o| o.role == role && o.path == name.parts.join("/"))
            .ok_or(ReconcileError::Invariant("original subtree complete lineage metadata"))?;
        let bytes = read(&name, LIMIT)?;
        if object.digest.as_ref() != Some(hash) || ContentId::hash(&bytes) != *hash || object.bytes != bytes.len() as u64 {
            return Err(ReconcileError::Invariant("original subtree actual lineage metadata bytes"));
        }
        Ok(bytes)
    };
    let plan_object = current.objects.iter().filter(|o| o.role == "original_subtree_plan" && o.digest.as_ref() == Some(plan)).collect::<Vec<_>>();
    if plan_object.len() != 1 { return Err(ReconcileError::Invariant("original subtree unique historical exact plan")); }
    let encoded = read(&Slot::new(true, &[&plan_object[0].path]), LIMIT)?;
    let p: Plan = authenticated(archive, &encoded)?; let sql = validate_plan(&p)?; let g = p.before.generation;
    let encoded = get(name(g, turn, "plan"), "original_subtree_plan", plan)?;
    let ready_bytes = get(name(g, turn, "ready"), "original_subtree_ready", ready)?;
    let r: Ready = authenticated(archive, &ready_bytes)?; validate_ready(&p, &encoded, &r)?;
    let native_bytes = get(name(g, turn, "native"), "original_subtree_native", native)?;
    let n: Native = authenticated(archive, &native_bytes)?;
    let progress_slot = name(g, turn, "progress");
    let progress_hash = current.objects.iter().find(|o| o.role == "original_subtree_progress" && o.path == progress_slot.parts.join("/"))
        .and_then(|o| o.digest.as_ref()).ok_or(ReconcileError::Invariant("original subtree historical actual creator progress absent"))?;
    let progress: Progress = authenticated(archive, &get(progress_slot, "original_subtree_progress", progress_hash)?)?;
    let receipt = current.objects.iter().find(|o| o.role == "ordered_receipt" && o.path == name(g, turn, "ordered").parts.join("/"))
        .ok_or(ReconcileError::Invariant("original subtree historical ordered actual member"))?;
    let bytes = serde_json::to_vec(ordered)?;
    if !equal(&p.before, prior)? || p.predecessor != *predecessor || p.before.turns != turn
        || p.request != *request || ordered.turn != sql.local_turn() || n.domain != NATIVE
        || n.plan != *plan || n.ready != *ready || n.before != ordered.before || n.after != ordered.after
        || n.before != *sql.rows(false) || n.after != *sql.rows(true) || n.graph != graph_digest(&r.graphs[1])?
        || *expected != sql.baseline().root()? || *root != sql.manifest().root()?
        || progress.domain != PROGRESS || progress.plan != *plan || progress.ready != *ready || progress.native != *native
        || !equal(&progress.receipt, receipt)? || receipt.bytes != bytes.len() as u64
        || receipt.digest.as_ref() != Some(&ContentId::hash(&bytes))
        || !current.objects.iter().any(|o| equal(o, &n.ready_member).unwrap_or(false)) {
        return Err(ReconcileError::Invariant("original subtree complete native/SQL/creator lineage differs"));
    }
    Ok(())
}
impl<'a, 'n> PreparedOriginalSubtreeNative<'a, 'n> {
    pub fn apply(mut self) -> std::result::Result<super::super::original::ClosedOriginalUnixPage, UnixGenerationReacquireFailure<'a, 'n>> {
        let mut node = self.node.take().expect("same complete actual subtree owner");
        let result = (|| -> Result<_> {
            let plan: Plan = authenticated(node.archive, &self.plan)?;
            let ready: Ready = authenticated(node.archive, &self.ready)?;
            validate_ready(&plan, &self.plan, &ready)?;
            let sql = self.sql.description()?;
            require_current_generation(node.root(true), plan.before.generation, node.execution_deadline)?;
            if !node.poisoned || plan.bounds != caller_bounds(node.inspection, node.bounds, &self.limits)?
                || node.record.turns != plan.before.turns || node.record_digest != plan.predecessor {
                return Err(ReconcileError::Invariant("original subtree exact ready current caller phase"));
            }
            node.verify_original_graph()?; node.verify_subtree_listings(&plan, &ready, false)?;
            if node.journal.as_mut().unwrap().observe_received_original_subtree(&self.sql, false)? != node.manifest {
                return Err(ReconcileError::Invariant("original subtree current full SQL before manifest"));
            }
            let device = node.journal.as_mut().unwrap().original_metadata_device()?;
            node.require_held_original_approvals(sql.envelope(), &device)?;
            node.execute_original_subtree_ready(&plan, &ready, &sql, &self.limits)?;
            node.manifest = sql.manifest().clone(); node.observe_forwarded_native()?;
            let native = node.publish_original_subtree_native(&plan, &self.plan, &self.ready, &ready)?;
            let g = plan.before.generation; let t = plan.before.turns;
            let plan_slot = name(g, t, "plan"); let ready_slot = name(g, t, "ready");
            let native_slot = name(g, t, "native"); let intent_slot = name(g, t, "intent");
            let ordered_slot = name(g, t, "ordered");
            let mut journal = node.journal.take().expect("same original whole-page Journal");
            let finished = (|| -> Result<_> {
                let prepared = journal.prepare_received_original_subtree_commit(&self.sql, node.root(true),
                    node.prefix_actual_member(&plan_slot)?, &self.plan, node.prefix_actual_member(&ready_slot)?, &self.ready,
                    node.prefix_actual_member(&native_slot)?, &native, self.limits.max_storage_entries)?;
                let intent = prepared.durable_intent_bytes().to_vec();
                node.create(&intent_slot, &intent)?;
                node.record.objects.push(node.describe_created(&intent_slot, "original_subtree_intent", &intent)?);
                let phase = journal.commit_received_original_subtree(prepared, &node.created[&intent_slot])?;
                crate::fault::checkpoint("unix_original_subtree_sqlafter_before_ordered");
                let receipt = phase.receipt_bytes()?.to_vec();
                node.create(&ordered_slot, &receipt)?;
                node.record.objects.push(node.describe_created(&ordered_slot, "ordered_receipt", &receipt)?);
                node.observe_forwarded_native()?;
                phase.finish(&node.created[&ordered_slot]).map_err(Into::into)
            })();
            node.journal = Some(journal);
            let actual = finished?;
            node.record.rows = actual.rows; node.record.root = actual.root; node.record.turns += 1;
            crate::fault::checkpoint("unix_original_subtree_ordered_before_progress");
            node.publish_original_subtree_progress(&self.sql, &plan, &self.plan, &self.ready, &native)?;
            node.finish_original_subtree_applied(&self.sql, &plan)
        })();
        let receipt = match result { Ok(receipt) => receipt,
            Err(error) => return Err(UnixGenerationReacquireFailure { error, original: Some(node), original_close: None }) };
        let closed = node.close_next_generation()?;
        Ok(super::super::original::ClosedOriginalUnixPage { receipt, closed })
    }
    pub fn close(mut self) -> std::result::Result<ClosedUnixOriginalResources, UnixGenerationReacquireFailure<'a, 'n>> {
        let mut node = self.node.take().expect("same retained subtree owner");
        let mut close = UnixOriginalCloseAttempt::new(); node.close_resources(&mut close);
        close.finish().map_err(|failure| { let (error, failure) = failure.into_error_pair();
            UnixGenerationReacquireFailure { error: error.into(), original: Some(node), original_close: Some(failure) } })
    }
}

impl ReacquiredOriginalUnixNode<'_, '_> {
    pub(in crate::unix_node_archive::reacquire) fn has_original_subtree_plan(&self) -> Result<bool> {
        Ok(self.root(true).observed_child_names(budget::MAX_OBJECTS)?.iter().any(|child|
            child == name(self.record.generation, self.record.turns, "plan").name()))
    }
    pub(in crate::unix_node_archive::reacquire) fn load_pending_subtree(&mut self, request: &ContentId,
        limits: &sync_extend_core_model::limits::LocalLimits) -> Result<()> {
        limits.validate()?;
        let plan_slot = name(self.record.generation, self.record.turns, "plan");
        let file = self.root(true).observe_file(plan_slot.name(), LIMIT, true)?;
        self.observed.insert(plan_slot.clone(), file);
        let plan_bytes = read_observed(&self.observed[&plan_slot], self.execution_deadline)?;
        let plan: Plan = authenticated(self.archive, &plan_bytes)?;
        validate_plan(&plan)?;
        if plan.request != *request || plan.predecessor != self.record_digest || !equal(&plan.before, &self.record)?
            || plan.bounds != caller_bounds(self.inspection, self.bounds, limits)?
            || self.pending_forwarded.is_some() {
            return Err(ReconcileError::Invariant("original subtree exact pending predecessor/request/caller"));
        }
        // Only readonly metadata is acquired here. Before directories and both
        // original writer/CAS locks are acquired by the existing owner path.
        self.record.objects.push(description_object(&plan_slot, "original_subtree_plan", &self.observed[&plan_slot], &plan_bytes)?);
        let ready_slot = name(plan.before.generation, plan.before.turns, "ready");
        let file = match self.root(true).observe_file(ready_slot.name(), LIMIT, true) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.original_subtree_plan_only = Some(SubtreePlanOnly { plan, bytes: plan_bytes, limits: limits.clone() });
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        self.observed.insert(ready_slot.clone(), file);
        let ready_bytes = read_observed(&self.observed[&ready_slot], self.execution_deadline)?;
        let ready: Ready = authenticated(self.archive, &ready_bytes)?;
        validate_ready(&plan, &plan_bytes, &ready)?;
        self.record.objects.push(description_object(&ready_slot, "original_subtree_ready", &self.observed[&ready_slot], &ready_bytes)?);
        self.original_subtree = Some(PendingSubtreeDescription { plan, plan_bytes, ready, ready_bytes, after: false, limits: limits.clone() });
        Ok(())
    }
    pub(in crate::unix_node_archive::reacquire) fn select_pending_subtree_graph(&mut self) -> Result<()> {
        if let Some(saved) = self.original_subtree_plan_only.as_ref() {
            self.reserve_original_subtree(&saved.plan, &saved.limits)?;
            let mut expected = saved.plan.listings.clone();
            let children = &mut expected.iter_mut().find(|l| l.data && l.parent.is_empty()).unwrap().children;
            children.push(name(saved.plan.before.generation, saved.plan.before.turns, "plan").name().into()); children.sort();
            if expected != self.durable_original_listings()? {
                return Err(ReconcileError::Invariant("original subtree raw before ready cannot be claimed; complete original absences required"));
            }
        }
        let Some(mut pending) = self.original_subtree.take() else { return Ok(()); };
        let result = (|| -> Result<()> {
            self.reserve_original_subtree(&pending.plan, &pending.limits)?;
            self.verify_subtree_binding_root(&pending.plan, &pending.ready)?;
            let plan = &pending.plan; let ready = &pending.ready;
            // Locks have already been acquired by the caller. Select solely
            // from original parent-FD full listings, never from equal contents.
            let stage = work(&plan.stage); let target = work(&plan.target);
            let children = |slot: &Slot| -> Result<Vec<String>> {
                if slot.parent().parts.is_empty() { Ok(self.root(false).observed_child_names(budget::MAX_OBJECTS)?) }
                else { Ok(self.directories.get(&slot.parent()).ok_or(ReconcileError::Invariant("original subtree retained candidate parent"))?
                    .observed_child_names(budget::MAX_OBJECTS)?) }
            };
            let stage_present = children(&stage)?.iter().any(|n| n == stage.name());
            let target_present = children(&target)?.iter().any(|n| n == target.name());
            if stage_present == target_present {
                return Err(ReconcileError::Invariant("original subtree unique actual absent/present parent graph required"));
            }
            pending.after = target_present;
            let graph = &ready.graphs[usize::from(pending.after)];
            let mut directories: Vec<_> = graph.objects.iter().filter(|o| o.role.ends_with("_directory")
                && !plan.before.objects.iter().any(|old| old.role == o.role && old.path == o.path)).collect();
            directories.sort_by_key(|o| o.path.matches('/').count());
            for object in directories {
                self.check_execution()?;
                let path = slot(object)?;
                let acquired = if path.parent().parts.is_empty() { self.root(path.data).acquire_existing_child(path.name()) }
                    else { self.directories.get(&path.parent()).ok_or(ReconcileError::Invariant("original subtree actual candidate parent missing"))?
                        .acquire_existing_child(path.name()) };
                let acquired = acquired.map_err(|mut failure| {
                    let error = share_native_io(&mut failure.error);
                    if let Some(directory) = failure.acquired.take() { self.directories.insert(path.clone(), directory); }
                    if let Some(close) = failure.original_close.take() { self.close_failures.push(close); }
                    error
                })?;
                self.directories.insert(path.clone(), acquired);
                let directory = &self.directories[&path];
                if directory.key()? != object.original.described() || directory.parent_key()? != object.parent.described() {
                    return Err(ReconcileError::Invariant("original subtree foreign equal-content directory inode refused"));
                }
            }
            let mut metadata = vec![description_object(&name(plan.before.generation, plan.before.turns, "ready"),
                "original_subtree_ready", &self.observed[&name(plan.before.generation, plan.before.turns, "ready")], &pending.ready_bytes)?];
            let mut found = [false; 4];
            for (i, (suffix, role, maximum)) in [("native", "original_subtree_native", LIMIT),
                ("intent", "original_subtree_intent", 4096), ("ordered", "ordered_receipt", 65536),
                ("progress", "original_subtree_progress", LIMIT)].into_iter().enumerate() {
                let path = name(plan.before.generation, plan.before.turns, suffix);
                let file = match self.root(true).observe_file(path.name(), maximum, true) {
                    Ok(file) => file, Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error.into()),
                };
                self.observed.insert(path.clone(), file); found[i] = true;
                let bytes = self.held_metadata_bytes(&path, maximum)?;
                if suffix == "ordered" || suffix == "progress" {
                    return Err(ReconcileError::Invariant("original subtree occupied ordered/progress or final-close gap unsupported"));
                }
                if suffix == "native" {
                    let native: Native = authenticated(self.archive, &bytes)?;
                    let sql = validate_plan(plan)?;
                    if !pending.after || native.domain != NATIVE || native.plan != ContentId::hash(&pending.plan_bytes)
                        || native.ready != ContentId::hash(&pending.ready_bytes) || native.before != *sql.rows(false)
                        || native.after != *sql.rows(true) || native.graph != graph_digest(&ready.graphs[1])?
                        || !equal(&native.ready_member, &metadata[0])? {
                        return Err(ReconcileError::Invariant("original subtree exact signed completion/actual ready FD"));
                    }
                }
                metadata.push(description_object(&path, role, &self.observed[&path], &bytes)?);
            }
            if found[1] && !found[0] { return Err(ReconcileError::Invariant("original subtree intent without exact completion")); }
            self.record = graph.clone(); self.record.objects.extend(metadata);
            // Acquiring an observed member is readonly evidence. Every inode,
            // parent, byte count, complete content and metadata must match the
            // authenticated actual ready graph before any SQLite IO is opened.
            for object in graph.objects.iter().filter(|o| !o.role.ends_with("_directory") && !o.role.ends_with("_lock")) {
                self.check_execution()?; let path = slot(object)?;
                if !self.observed.contains_key(&path) {
                    let maximum = usize::try_from(object.bytes).map_err(|_| ReconcileError::ResourceLimit("original subtree observed byte bound"))?.max(1);
                    let file = if path.parent().parts.is_empty() { self.root(path.data).observe_file(path.name(), maximum, path.data)? }
                        else { self.directories[&path.parent()].observe_file(path.name(), maximum, path.data)? };
                    self.observed.insert(path.clone(), file);
                }
                let file = &self.observed[&path]; let bytes = read_observed(file, self.execution_deadline)?;
                let captured = crate::filesystem::portable_metadata_from_capture(file.metadata()?)?;
                if file.key()? != object.original.described() || file.parent_key()? != object.parent.described()
                    || file.bytes()? != object.bytes || object.digest.as_ref() != Some(&ContentId::hash(&bytes))
                    || object.projected_metadata.as_ref().is_some_and(|m| !m.matches_observed(&captured)) {
                    return Err(ReconcileError::Invariant("original subtree foreign same-bytes work inode/metadata refused"));
                }
            }
            self.verify_observed_subtree_members(plan, ready, pending.after)?;
            self.verify_subtree_listings(plan, ready, pending.after)?;
            self.check_execution()
        })();
        self.original_subtree = Some(pending); result
    }
    pub(in crate::unix_node_archive::reacquire) fn subtree_recovery_description(&self) -> Result<OriginalUnixSubtreeDescription> {
        OriginalUnixSubtreeDescription::decode(&self.original_subtree.as_ref()
            .ok_or(ReconcileError::Invariant("original subtree pending actual group"))?.plan.sql).map_err(Into::into)
    }
    pub(in crate::unix_node_archive::reacquire) fn verify_pending_subtree_base(&mut self) -> Result<()> {
        self.verify_original_graph()?;
        require_current_generation(self.root(true), self.record.generation, self.execution_deadline)?;
        let pending = self.original_subtree.as_ref().ok_or(ReconcileError::Invariant("original subtree pending actual description"))?;
        let sql = validate_plan(&pending.plan)?;
        self.verify_subtree_listings(&pending.plan, &pending.ready, pending.after)?;
        let device = self.original_subtree_journal.as_mut().ok_or(ReconcileError::Invariant("original subtree actual recovery SQL owner"))?.device()?;
        if self.original_subtree_journal.as_mut().unwrap().is_after()?
            && (!pending.after || !self.observed.contains_key(&name(pending.plan.before.generation, pending.plan.before.turns, "native"))) {
            return Err(ReconcileError::Invariant("original subtree SQL after requires actual completion and native after"));
        }
        self.require_held_original_approvals(sql.envelope(), &device)?;
        if let Some(source) = &self.record.source {
            let image = super::super::super::plan::hash_until(self.archive.journal_bytes()?, self.execution_deadline)?;
            self.original_subtree_journal.as_mut().unwrap().verify_archive_source(source, &image)?;
        } else { self.verify_adopted_baseline(self.inspection)?; }
        let inputs = super::super::metadata::ordered_inputs(self.archive, &pending.plan.before,
            &|slot, maximum| self.held_metadata_bytes(slot, maximum), self.execution_deadline)?;
        for (record, intent) in inputs { self.original_subtree_journal.as_mut().unwrap().verify_transition_input(&record, &intent)?; }
        self.manifest = if pending.after { sql.manifest().clone() } else { sql.baseline().clone() };
        self.observe_forwarded_native()?; self.original_subtree_journal.as_mut().unwrap().verify()?; self.check_execution()
    }
    fn publish_original_subtree_native(&mut self, plan: &Plan, plan_bytes: &[u8], ready_bytes: &[u8], ready: &Ready) -> Result<Vec<u8>> {
        let sql = validate_plan(plan)?; let g = plan.before.generation; let t = plan.before.turns;
        self.verify_original_graph()?; self.verify_subtree_listings(plan, ready, true)?;
        if !equal(&native_graph(&self.record, plan), &ready.graphs[1])? {
            return Err(ReconcileError::Invariant("original subtree complete held after graph before completion"));
        }
        require_current_generation(self.root(true), g, self.execution_deadline)?;
        let native = Native { domain: NATIVE.into(), plan: ContentId::hash(plan_bytes), ready: ContentId::hash(ready_bytes),
            before: sql.rows(false).clone(), after: sql.rows(true).clone(), graph: graph_digest(&ready.graphs[1])?,
            ready_member: self.prefix_metadata_object(&name(g, t, "ready"), "original_subtree_ready", ready_bytes)? };
        let encoded = signed(self.archive, &native)?; let slot = name(g, t, "native");
        if self.observed.contains_key(&slot) {
            if self.held_metadata_bytes(&slot, LIMIT)? != encoded { return Err(ReconcileError::Invariant("original subtree exact existing completion")); }
        } else {
            self.create(&slot, &encoded)?;
            self.record.objects.push(self.describe_created(&slot, "original_subtree_native", &encoded)?);
        }
        crate::fault::checkpoint("unix_original_subtree_completion_durable_before_sql");
        Ok(encoded)
    }
    fn verify_subtree_binding_root(&self, plan: &Plan, ready: &Ready) -> Result<()> {
        let binding: CustodyBinding = serde_json::from_value(ready.binding.clone())?;
        let root = self.root(false).path();
        if binding.source != plan.stage.iter().fold(root.to_path_buf(), |p, part| p.join(part))
            || binding.destination != plan.target.iter().fold(root.to_path_buf(), |p, part| p.join(part)) {
            return Err(ReconcileError::Invariant("original subtree descriptive binding actual retained root paths"));
        }
        Ok(())
    }
    fn verify_observed_subtree_members(&self, plan: &Plan, ready: &Ready, after: bool) -> Result<()> {
        let binding: CustodyBinding = serde_json::from_value(ready.binding.clone())?;
        let stage = work(&plan.stage); let target = work(&plan.target);
        let root = self.root(false).path();
        // Only the subtree root is renamed. Its ctime and the two parent
        // directories' mtime/ctime may change. Descendant regular files keep
        // their original inode, mode, link count, mtime and ctime; sync does
        // not authorize changing those fields. Directory bindings separately
        // prove the actual reattached ancestry and complete direct listings.
        let stage_root = binding.directories.iter().find(|directory| directory.source == binding.source)
            .ok_or(ReconcileError::Invariant("original subtree exact staged root ancestry"))?;
        let root_index = stage_root.ancestors.len().checked_sub(1)
            .ok_or(ReconcileError::Invariant("original subtree nonempty actual root ancestry"))?;
        for expected in &binding.directories {
            self.check_execution()?;
            let relative = expected.source.strip_prefix(root)
                .map_err(|_| ReconcileError::Invariant("original subtree observed directory actual root"))?;
            let before = work(&relative.components().map(|part| part.as_os_str().to_str().map(str::to_owned)
                .ok_or(ReconcileError::Invariant("original subtree observed UTF8 directory")))
                .collect::<Result<Vec<_>>>()?);
            if !collections::within(&before, &stage) || expected.ancestors.len() <= root_index {
                return Err(ReconcileError::Invariant("original subtree exact observed directory membership"));
            }
            let current = if after { collections::rebased(&before, &stage, &target) } else { before };
            let held = self.directories.get(&current)
                .ok_or(ReconcileError::Invariant("original subtree observed retained directory"))?;
            let actual = held.describe_subtree_ancestors()?;
            let expected_ancestors: Vec<_> = if after {
                binding.target_ancestors.iter().chain(expected.ancestors[root_index..].iter()).collect()
            } else { expected.ancestors.iter().collect() };
            if actual.len() != expected_ancestors.len() || actual.iter().zip(&expected_ancestors).enumerate().any(|(index, (actual, expected))| {
                let component = if after && index == binding.target_ancestors.len() {
                    Some(target.name().as_bytes())
                } else { expected.component.as_deref() };
                actual.identity != expected.identity || actual.mount != expected.mount || actual.component.as_deref() != component
            }) {
                return Err(ReconcileError::Invariant("original subtree exact ready reattached inode/mount/component chain"));
            }
        }
        for expected in &binding.files {
            self.check_execution()?;
            let relative = expected.source.strip_prefix(root)
                .map_err(|_| ReconcileError::Invariant("original subtree observed binding actual root"))?;
            let parts = relative.components().map(|part| part.as_os_str().to_str().map(str::to_owned)
                .ok_or(ReconcileError::Invariant("original subtree observed UTF8 member")))
                .collect::<Result<Vec<_>>>()?;
            let before = work(&parts);
            if !collections::within(&before, &stage) {
                return Err(ReconcileError::Invariant("original subtree observed exact staging member"));
            }
            let current = if after { collections::rebased(&before, &stage, &target) } else { before };
            let held = self.observed.get(&current)
                .ok_or(ReconcileError::Invariant("original subtree exact observed ready descendant"))?;
            let actual = held.describe_subtree_member()?;
            let directory = expected.parent.and_then(|index| binding.directories.get(index))
                .ok_or(ReconcileError::Invariant("original subtree observed exact directory index"))?;
            let parent_before = directory.source.strip_prefix(root)
                .map_err(|_| ReconcileError::Invariant("original subtree observed directory root"))?;
            let parent = work(&parent_before.components().map(|part| part.as_os_str().to_str().map(str::to_owned)
                .ok_or(ReconcileError::Invariant("original subtree observed UTF8 directory")))
                .collect::<Result<Vec<_>>>()?);
            let parent = if after { collections::rebased(&parent, &stage, &target) } else { parent };
            let actual_parent = self.directories.get(&parent)
                .ok_or(ReconcileError::Invariant("original subtree observed actual original parent"))?.key()?;
            if current.parent() != parent || held.parent_key()? != actual_parent
                || actual.path != current.parts.iter().fold(root.to_path_buf(), |p, part| p.join(part))
                || actual.identity != expected.identity || actual.bytes != expected.bytes
                || actual.mode != expected.mode || actual.links != expected.links
                || actual.modified != expected.modified || actual.changed != expected.changed {
                return Err(ReconcileError::Invariant("original subtree exact ready descendant FD metadata"));
            }
        }
        self.check_execution()
    }
    fn publish_original_subtree_progress(&mut self, prepared: &PreparedOriginalUnixSubtree, plan: &Plan,
        encoded: &[u8], ready: &[u8], native: &[u8]) -> Result<()> {
        self.verify_original_graph()?; let sql = prepared.description()?;
        let g = plan.before.generation; let t = plan.before.turns;
        let actual_plan: Plan = authenticated(self.archive, encoded)?;
        let actual_ready: Ready = authenticated(self.archive, ready)?;
        let actual_native: Native = authenticated(self.archive, native)?;
        validate_ready(&actual_plan, encoded, &actual_ready)?;
        self.verify_subtree_listings(&actual_plan, &actual_ready, true)?;
        if !equal(&native_graph(&self.record, plan), &actual_ready.graphs[1])? {
            return Err(ReconcileError::Invariant("original subtree complete held after graph before creator progress"));
        }
        require_current_generation(self.root(true), g, self.execution_deadline)?;
        for (suffix, role, bytes) in [("plan", "original_subtree_plan", encoded),
            ("ready", "original_subtree_ready", ready), ("native", "original_subtree_native", native)] {
            self.prefix_metadata_object(&name(g, t, suffix), role, bytes)?;
        }
        if !equal(plan, &actual_plan)? || actual_plan.sql != prepared.description_bytes()
            || actual_native.domain != NATIVE || actual_native.plan != ContentId::hash(encoded)
            || actual_native.ready != ContentId::hash(ready) || actual_native.before != *sql.rows(false)
            || actual_native.after != *sql.rows(true) || actual_native.graph != graph_digest(&actual_ready.graphs[1])?
            || !equal(&actual_native.ready_member,
                &self.prefix_metadata_object(&name(g, t, "ready"), "original_subtree_ready", ready)?)? {
            return Err(ReconcileError::Invariant("original subtree exact held plan/ready/completion before creator progress"));
        }
        let device = self.journal.as_mut().unwrap().original_metadata_device()?;
        self.require_held_original_approvals(sql.envelope(), &device)?;
        if self.journal.as_mut().unwrap().observe_received_original_subtree(prepared, true)? != *sql.manifest()
            || self.record.rows != *sql.rows(true) || self.record.turns != t + 1 {
            return Err(ReconcileError::Invariant("original subtree acknowledged full SQL before progress"));
        }
        // Only the actual creator acknowledged by the Journal can issue this
        // signature. An occupied observed ordered slot cannot enter here.
        let slot = name(g, t, "ordered");
        let receipt = self.created.get(&slot).ok_or(ReconcileError::Invariant("original subtree actual acknowledged ordered creator"))?;
        let bytes = receipt.read_bounded()?;
        let progress = Progress { domain: PROGRESS.into(), plan: ContentId::hash(encoded), ready: ContentId::hash(ready),
            native: ContentId::hash(native), receipt: self.describe_created(&slot, "ordered_receipt", &bytes)? };
        let encoded = signed(self.archive, &progress)?; let slot = name(g, t, "progress");
        self.create(&slot, &encoded)?;
        self.record.objects.push(self.describe_created(&slot, "original_subtree_progress", &encoded)?);
        self.created[&slot].verify()?; self.check_execution()
    }
    fn finish_original_subtree_applied(&mut self, prepared: &PreparedOriginalUnixSubtree, plan: &Plan)
        -> Result<sync_extend_transport::SignedOriginalPageAppliedReceipt> {
        let sql = prepared.description()?;
        let manifest = self.journal.as_mut().unwrap().observe_received_original_subtree(prepared, true)?;
        self.manifest = manifest.clone(); self.observe_forwarded_native()?;
        let device = self.journal.as_mut().unwrap().original_metadata_device()?;
        self.require_held_original_approvals(sql.envelope(), &device)?;
        require_current_generation(self.root(true), plan.before.generation, self.execution_deadline)?;
        let identity = self.held_transport_identity(&device)?; let page = &sql.envelope().signed_page.page;
        let receipt = sync_extend_transport::SignedOriginalPageAppliedReceipt::sign(&identity,
            sync_extend_transport::OriginalPageAppliedReceipt { protocol_version: sync_extend_core_model::PROTOCOL_VERSION,
                space_id: page.space_id.clone(), device_id: page.receiver_device.clone(), origin_device: page.origin_device.clone(),
                channel_binding: page.channel_binding.clone(), request_id: plan.request.clone(),
                last_offered_sequence: page.operations.last().unwrap().operation.payload.origin_seq,
                applied_snapshot: manifest.root()?, applied_vector: manifest.version_vector })
            .map_err(|_| ReconcileError::Invariant("original subtree original domain Applied signature"))?;
        receipt.verify(identity.peer_identity(), page).map_err(|_| ReconcileError::Invariant("original subtree independent Applied domain"))?;
        self.poisoned = false; self.verify()?;
        Ok(receipt)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ready {
    domain: String, plan: ContentId, graphs: [budget::Record; 2],
    listings: [Vec<Listing>; 2], binding: serde_json::Value,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Native {
    domain: String, plan: ContentId, ready: ContentId,
    before: ContentId, after: ContentId, graph: ContentId, ready_member: budget::Object,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    domain: String, plan: ContentId, ready: ContentId, native: ContentId, receipt: budget::Object,
}
pub(in crate::unix_node_archive::reacquire) struct PendingSubtreeDescription {
    plan: Plan, plan_bytes: Vec<u8>, ready: Ready, ready_bytes: Vec<u8>, after: bool,
    limits: sync_extend_core_model::limits::LocalLimits,
}
pub(in crate::unix_node_archive::reacquire) struct SubtreePlanOnly { plan: Plan, bytes: Vec<u8>, limits: sync_extend_core_model::limits::LocalLimits }
pub struct PreparedOriginalSubtreeNative<'a, 'n> {
    node: Option<ReacquiredOriginalUnixNode<'a, 'n>>,
    sql: PreparedOriginalUnixSubtree, plan: Vec<u8>, ready: Vec<u8>,
    limits: sync_extend_core_model::limits::LocalLimits,
}

fn name(generation: u32, turn: u32, suffix: &str) -> Slot {
    Slot::new(true, &[&if suffix == "ordered" { format!("unix-ordered-{generation}-{turn}.receipt") }
        else { format!("unix-original-subtree-{generation}-{turn}.{suffix}.v5") }])
}
fn work(parts: &[String]) -> Slot { Slot { data: false, parts: parts.to_vec() } }
fn equal<T: Serialize>(a: &T, b: &T) -> Result<bool> { Ok(serde_json::to_vec(a)? == serde_json::to_vec(b)?) }
// The platform binding reports whether each held file arrived from its fresh
// creator or a later exact observation. Recovery deliberately has observations;
// this descriptive flag is not inode custody and never issues a creator. Keep
// all actual identity/parent/content/mode/link/time/ancestor facts unchanged.
fn describe_custody(admitted: &AdmittedOriginalUnixSubtree<'_>) -> Result<serde_json::Value> {
    let (mut binding, _) = collections::describe_admitted(admitted)?;
    for file in binding["files"].as_array_mut().ok_or(ReconcileError::Invariant("original subtree complete actual file bindings"))? {
        file["fresh"] = serde_json::Value::Bool(false);
    }
    Ok(binding)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CustodyAncestor { identity: (u64, u64, u32), mount: u64, component: Option<Vec<u8>> }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CustodyDirectory {
    source: std::path::PathBuf, destination: std::path::PathBuf,
    ancestors: Vec<CustodyAncestor>, children: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CustodyFile {
    source: std::path::PathBuf, identity: (u64, u64, u32), parent: Option<usize>,
    bytes: u64, mode: u32, links: u64, modified: (i64, i64), changed: (i64, i64), fresh: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CustodyBinding {
    namespace: (u64, u64, u32), directories: Vec<CustodyDirectory>, files: Vec<CustodyFile>,
    target_ancestors: Vec<CustodyAncestor>, source: std::path::PathBuf, destination: std::path::PathBuf,
    held_and_prepared_descriptors: usize, occupied_destination: Option<(u64, u64, u32)>,
}
fn validate_binding(plan: &Plan, ready: &Ready) -> Result<()> {
    let binding: CustodyBinding = serde_json::from_value(ready.binding.clone())?;
    let key = |key: &budget::Key| { let key = key.described(); (key.device, key.inode, key.uid) };
    let stage = work(&plan.stage); let target = work(&plan.target);
    let mut root = binding.source.clone();
    for component in plan.stage.iter().rev() {
        if root.file_name().and_then(|s| s.to_str()) != Some(component.as_str()) || !root.pop() {
            return Err(ReconcileError::Invariant("original subtree exact absolute descriptive staging root"));
        }
    }
    if !root.is_absolute() || binding.namespace != key(&plan.before.namespace)
        || binding.destination != plan.target.iter().fold(root.clone(), |p, part| p.join(part))
        || binding.occupied_destination.is_some() || binding.held_and_prepared_descriptors == 0
        || binding.held_and_prepared_descriptors > 262144 || binding.target_ancestors.is_empty() {
        return Err(ReconcileError::Invariant("original subtree complete descriptive binding shape"));
    }
    let mut directories: Vec<_> = ready.graphs[0].objects.iter().filter(|o| o.role == "work_directory"
        && slot(o).is_ok_and(|s| collections::within(&s, &stage))).collect();
    directories.sort_by(|a, b| a.path.matches('/').count().cmp(&b.path.matches('/').count())
        .then(a.path.split('/').cmp(b.path.split('/'))));
    let mut files: Vec<_> = ready.graphs[0].objects.iter().filter(|o| o.role == "work_file"
        && slot(o).is_ok_and(|s| collections::within(&s, &stage))).collect();
    files.sort_by(|a, b| a.path.split('/').cmp(b.path.split('/')));
    if binding.directories.len() != directories.len() || binding.files.len() != files.len() {
        return Err(ReconcileError::Invariant("original subtree exact descriptive directory/file membership"));
    }
    let ancestors = |values: &[CustodyAncestor], parent: &budget::Key| -> Result<()> {
        if values.last().is_none_or(|a| a.identity != key(parent)) || values.iter().any(|a| a.mount == 0
            || a.component.as_ref().is_some_and(|c| c.is_empty() || c.contains(&0) || c.contains(&b'/'))) {
            return Err(ReconcileError::Invariant("original subtree descriptive complete parent identities/components"));
        }
        Ok(())
    };
    let destination_parent = if target.parent().parts.is_empty() { &plan.before.worktree } else {
        &plan.before.objects.iter().find(|o| o.role == "work_directory" && o.path == target.parent().parts.join("/"))
            .ok_or(ReconcileError::Invariant("original subtree descriptive destination parent"))?.original
    };
    ancestors(&binding.target_ancestors, destination_parent)?;
    let descriptors = binding.target_ancestors.len().checked_mul(directories.len())
        .and_then(|n| n.checked_add(files.len())).and_then(|n| n.checked_add(1))
        .and_then(|n| binding.directories.iter().try_fold(n, |n, d| n.checked_add(d.ancestors.len())))
        .ok_or(ReconcileError::ResourceLimit("original subtree exact descriptive descriptor count"))?;
    if descriptors != binding.held_and_prepared_descriptors {
        return Err(ReconcileError::Invariant("original subtree complete descriptive retained/prepared FD count"));
    }
    for (described, object) in binding.directories.iter().zip(&directories) {
        let staged = slot(object)?;
        let installed = collections::rebased(&staged, &stage, &target);
        let expected = ready.listings[0].iter().find(|l| !l.data && l.parent == staged.parts)
            .ok_or(ReconcileError::Invariant("original subtree descriptive directory complete listing"))?;
        if described.source != root.join(&object.path) || described.destination != root.join(installed.parts.join("/"))
            || described.children != expected.children {
            return Err(ReconcileError::Invariant("original subtree exact descriptive directory paths/listing"));
        }
        // A directory's AnchoredParent includes that directory itself; file
        // members separately reference its index rather than another chain.
        ancestors(&described.ancestors, &object.original)?;
    }
    for (described, object) in binding.files.iter().zip(&files) {
        let parent = described.parent.and_then(|i| directories.get(i))
            .ok_or(ReconcileError::Invariant("original subtree descriptive actual file directory index"))?;
        let metadata = object.projected_metadata.as_ref().and_then(|m| m.captured_modified_and_readonly())
            .ok_or(ReconcileError::Invariant("original subtree descriptive full captured file metadata"))?;
        if described.source != root.join(&object.path) || described.identity != key(&object.original)
            || parent.original != object.parent || described.bytes != object.bytes || described.links != 1
            || described.fresh || described.mode & 0o170000 != 0o100000
            || (described.mode & 0o222 == 0) != metadata.2
            || described.modified != (metadata.0, i64::from(metadata.1))
            || !(0..1_000_000_000).contains(&described.changed.1) {
            return Err(ReconcileError::Invariant("original subtree descriptive exact inode/parent/bytes/metadata"));
        }
    }
    Ok(())
}
fn graph_digest(graph: &budget::Record) -> Result<ContentId> { Ok(ContentId::hash(&serde_json::to_vec(graph)?)) }
fn native_graph(record: &budget::Record, plan: &Plan) -> budget::Record {
    let mut graph = record.clone();
    graph.objects.retain(|object| !plan.additional.iter().any(|future| future.role == object.role
        && future.path == object.path && matches!(object.role.as_str(), "original_subtree_ready"
            | "original_subtree_native" | "original_subtree_intent" | "original_subtree_progress" | "ordered_receipt")));
    graph.rows = plan.before.rows.clone(); graph.root = plan.before.root.clone(); graph.turns = plan.before.turns;
    graph
}
fn expected_additions(plan: &Plan, sql: &OriginalUnixSubtreeDescription) -> Result<Vec<budget::Object>> {
    let object = |role: &str, slot: Slot, bytes, digest| budget::Object {
        role: role.into(), path: slot.parts.join("/"), original: plan.before.data.clone(), parent: plan.before.data.clone(),
        bytes, digest, projected_metadata: if role == "work_file" { Some(budget::future_metadata()) } else { None },
    };
    let g = plan.before.generation; let t = plan.before.turns;
    let mut result = vec![object("original_subtree_plan", name(g, t, "plan"), LIMIT as u64, None),
        object("original_subtree_ready", name(g, t, "ready"), LIMIT as u64, None),
        object("original_subtree_native", name(g, t, "native"), LIMIT as u64, None),
        object("original_subtree_intent", name(g, t, "intent"), 4096, None),
        object("ordered_receipt", name(g, t, "ordered"), 65536, None),
        object("original_subtree_progress", name(g, t, "progress"), LIMIT as u64, None)];
    for signed in &sql.envelope().signed_page.page.operations {
        let Change::Put { entry } = &signed.operation.payload.change else { unreachable!("validated full subtree") };
        let target = Slot::new(false, &entry.path.as_str().split('/').collect::<Vec<_>>());
        let staged = collections::rebased(&target, &work(&plan.target), &work(&plan.stage));
        let file = entry.kind == EntryKind::File;
        result.push(object(if file { "work_file" } else { "work_directory" }, staged,
            entry.content.as_ref().map_or(0, |c| c.length), entry.content.as_ref().map(|c| c.content_id.clone())));
    }
    Ok(result)
}
fn validate_plan(plan: &Plan) -> Result<OriginalUnixSubtreeDescription> {
    let sql = OriginalUnixSubtreeDescription::decode(&plan.sql)?;
    let first = &sql.envelope().signed_page.page.operations[0];
    let Change::Put { entry } = &first.operation.payload.change else { unreachable!() };
    let keys: Vec<_> = std::iter::once(&plan.before.namespace).chain(std::iter::once(&plan.before.data))
        .chain(plan.before.database.iter()).map(|key| { let k = key.described(); (k.device, k.inode, k.uid) }).collect();
    if plan.domain != PLAN || sql.request()? != plan.request || sql.local_turn() != 0
        || plan.before.turns >= 128 || plan.before.pending_forwarded.is_some()
        || plan.before.rows != *sql.rows(false) || plan.before.root != sql.baseline().root()?
        || keys.as_slice() != sql.keys().as_slice() || plan.target.join("/") != entry.path.as_str()
        || plan.stage != [".sync-extend".to_string(), format!("unix-prepared-subtree-{}-{}", plan.before.generation, plan.before.turns)]
        || !equal(&expected_additions(plan, &sql)?, &plan.additional)? {
        return Err(ReconcileError::Invariant("original subtree exact complete signed plan/keys/reservation"));
    }
    validate_inventory_listings(&plan.before, &plan.listings)?;
    for slot in [work(&plan.stage), work(&plan.target)].into_iter()
        .chain(plan.additional.iter().filter(|o| !o.role.starts_with("work_")).map(slot).collect::<Result<Vec<_>>>()?) {
        if plan.listings.iter().find(|l| l.data == slot.data && l.parent == slot.parent().parts)
            .is_none_or(|l| l.children.iter().any(|child| child == slot.name())) {
            return Err(ReconcileError::Invariant("original subtree original root/metadata exact parent absences"));
        }
    }
    Ok(sql)
}
fn after_graph(graph: &budget::Record, plan: &Plan) -> Result<budget::Record> {
    let from = work(&plan.stage); let to = work(&plan.target);
    let mut next = graph.clone();
    let parent = if to.parts.len() == 1 { next.worktree.clone() } else {
        next.objects.iter().find(|o| o.role == "work_directory" && o.path == to.parent().parts.join("/"))
            .ok_or(ReconcileError::Invariant("original subtree actual target parent"))?.original.clone()
    };
    for object in &mut next.objects {
        if !matches!(object.role.as_str(), "work_directory" | "work_file") { continue; }
        let path = slot(object)?;
        if collections::within(&path, &from) {
            object.path = collections::rebased(&path, &from, &to).parts.join("/");
            if path == from { object.parent = parent.clone(); }
        }
    }
    Ok(next)
}
fn prepared_listings(plan: &Plan, graph: &budget::Record) -> Result<Vec<Listing>> {
    let mut result = plan.listings.clone();
    for object in graph.objects.iter().skip(plan.before.objects.len()) {
        let path = slot(object)?;
        if object.role.ends_with("_directory") {
            result.push(Listing { data: path.data, parent: path.parts.clone(), children: Vec::new() });
        }
        result.iter_mut().find(|l| l.data == path.data && l.parent == path.parent().parts)
            .ok_or(ReconcileError::Invariant("original subtree planned complete parent listing"))?.children.push(path.name().into());
    }
    for l in &mut result { l.children.sort(); }
    result.sort_by(|a, b| b.data.cmp(&a.data).then(a.parent.cmp(&b.parent)));
    Ok(result)
}
fn relocated_listings(before: &[Listing], plan: &Plan) -> Result<Vec<Listing>> {
    let from = work(&plan.stage); let to = work(&plan.target); let mut result = before.to_vec();
    result.iter_mut().find(|l| !l.data && l.parent == from.parent().parts)
        .ok_or(ReconcileError::Invariant("original subtree prepared root parent listing"))?.children.retain(|n| n != from.name());
    result.iter_mut().find(|l| !l.data && l.parent == to.parent().parts)
        .ok_or(ReconcileError::Invariant("original subtree original destination parent listing"))?.children.push(to.name().into());
    for listing in &mut result {
        let path = Slot { data: listing.data, parts: listing.parent.clone() };
        if collections::within(&path, &from) { listing.parent = collections::rebased(&path, &from, &to).parts; }
        listing.children.sort();
    }
    result.sort_by(|a, b| b.data.cmp(&a.data).then(a.parent.cmp(&b.parent)));
    Ok(result)
}
fn validate_ready(plan: &Plan, encoded: &[u8], ready: &Ready) -> Result<()> {
    let sql = validate_plan(plan)?;
    if ready.domain != READY || ready.plan != ContentId::hash(encoded)
        || !equal(&after_graph(&ready.graphs[0], plan)?, &ready.graphs[1])? {
        return Err(ReconcileError::Invariant("original subtree two complete ready native graphs"));
    }
    let mut expected = plan.before.clone();
    let plan_slot = name(plan.before.generation, plan.before.turns, "plan");
    let actual_plan = ready.graphs[0].objects.get(expected.objects.len())
        .filter(|o| o.role == "original_subtree_plan" && o.path == plan_slot.parts.join("/")
            && o.bytes == encoded.len() as u64 && o.digest.as_ref() == Some(&ready.plan)
            && o.parent == plan.before.data && o.projected_metadata.is_none())
        .ok_or(ReconcileError::Invariant("original subtree actual plan inode descriptor"))?;
    expected.objects.push(actual_plan.clone());
    let mut identities = std::collections::BTreeSet::new();
    for (i, signed) in sql.envelope().signed_page.page.operations.iter().enumerate() {
        let Change::Put { entry } = &signed.operation.payload.change else { unreachable!() };
        let staged = &plan.additional[6 + i];
        let actual = ready.graphs[0].objects.get(expected.objects.len())
            .ok_or(ReconcileError::Invariant("original subtree all prepared actual members"))?;
        let target = slot(staged)?; let parent = target.parent();
        let parent_key = &expected.objects.iter().find(|o| o.role == "work_directory" && o.path == parent.parts.join("/"))
            .ok_or(ReconcileError::Invariant("original subtree actual parent-first directory owner"))?.original;
        let key = actual.original.described();
        if actual.path != staged.path || actual.role != staged.role || actual.bytes != staged.bytes
            || actual.digest != staged.digest || actual.parent != *parent_key
            || !identities.insert((key.device, key.inode)) || actual.original == actual_plan.original
            || actual.original == plan.before.data || actual.original == plan.before.worktree
            || actual.original == plan.before.namespace || plan.before.database.contains(&actual.original)
            || plan.before.objects.iter().any(|o| o.original == actual.original)
            || entry.kind == EntryKind::Directory && actual.projected_metadata.is_some()
            || entry.kind == EntryKind::File && actual.projected_metadata.is_none() {
            return Err(ReconcileError::Invariant("original subtree prepared distinct actual inode/parent/content"));
        }
        expected.objects.push(actual.clone());
    }
    if !equal(&expected, &ready.graphs[0])? || ready.listings[0] != prepared_listings(plan, &ready.graphs[0])?
        || ready.listings[1] != relocated_listings(&ready.listings[0], plan)? {
        return Err(ReconcileError::Invariant("original subtree unchanged before and complete two listings"));
    }
    for i in 0..2 { validate_inventory_listings(&ready.graphs[i], &ready.listings[i])?; }
    validate_binding(plan, ready)?;
    Ok(())
}

impl<'a, 'n> ReacquiredOriginalUnixNode<'a, 'n> {
    pub fn prepare_received_original_subtree_native(mut self, request: &ContentId,
        limits: &sync_extend_core_model::limits::LocalLimits)
        -> std::result::Result<PreparedOriginalSubtreeNative<'a, 'n>, UnixGenerationReacquireFailure<'a, 'n>> {
        let result = (|| -> Result<_> {
            limits.validate()?; self.verify()?;
            if self.pending_forwarded.is_some() || self.original_recovery.is_some() || self.original_pending_journal.is_some()
                || self.original_resume_plan.is_some() || self.original_prefix.is_some() || self.original_prefix_journal.is_some()
                || self.original_prefix_plan_only.is_some() || self.original_subtree.is_some() || self.original_subtree_journal.is_some()
                || self.original_compact.is_some() || self.original_compact_journal.is_some() || self.original_compact_plan_only.is_some() {
                return Err(ReconcileError::Invariant("original subtree excludes other pending domains"));
            }
            let envelope = self.journal.as_mut().unwrap().original_retained_envelope(request)?;
            self.require_original_approvals(&envelope)?;
            let sql = self.journal.as_mut().unwrap().prepare_received_original_subtree(request,
                &envelope.source.public_key, limits.max_storage_entries)?;
            let description = sql.description()?;
            let Change::Put { entry: root } = &envelope.signed_page.page.operations[0].operation.payload.change else { unreachable!() };
            let g = self.record.generation; let t = self.record.turns;
            let plan_slot = name(g, t, "plan");
            let mut before = self.record.clone(); let mut listings = self.durable_original_listings()?;
            if let Some(saved) = self.original_subtree_plan_only.as_ref() {
                let member = self.prefix_metadata_object(&plan_slot, "original_subtree_plan", &saved.bytes)?;
                if self.held_metadata_bytes(&plan_slot, LIMIT)? != saved.bytes || saved.plan.sql != sql.description_bytes() {
                    return Err(ReconcileError::Invariant("original subtree plan-only actual exact description"));
                }
                before.objects.retain(|o| !equal(o, &member).unwrap_or(false));
                listings.iter_mut().find(|l| l.data && l.parent.is_empty()).unwrap().children.retain(|n| n != plan_slot.name());
                if !equal(&before, &saved.plan.before)? || listings != saved.plan.listings {
                    return Err(ReconcileError::Invariant("original subtree plan-only complete original before/absences"));
                }
            }
            let mut plan = Plan { domain: PLAN.into(), predecessor: self.record_digest.clone(), request: request.clone(),
                bounds: caller_bounds(self.inspection, self.bounds, limits)?, before, sql: sql.description_bytes().to_vec(),
                stage: vec![".sync-extend".into(), format!("unix-prepared-subtree-{g}-{t}")],
                target: root.path.as_str().split('/').map(str::to_owned).collect(), listings, additional: Vec::new() };
            plan.additional = expected_additions(&plan, &description)?;
            validate_plan(&plan)?; self.reserve_original_subtree(&plan, limits)?;
            // Charge every offered layout, including repeated whole hashes,
            // before reading any actual CAS member or creating any work inode.
            let mut offered = 0u64; let mut chunks = 0usize;
            for signed in &envelope.signed_page.page.operations {
                let Change::Put { entry } = &signed.operation.payload.change else { unreachable!() };
                if let Some(content) = &entry.content {
                    offered = offered.checked_add(content.length).ok_or(ReconcileError::ResourceLimit("original subtree offered byte overflow"))?;
                    chunks = chunks.checked_add(content.chunks.len()).ok_or(ReconcileError::ResourceLimit("original subtree offered chunk overflow"))?;
                    if content.length == 0 || content.length > limits.max_file_bytes.min(self.bounds.maximum_file_bytes).min(32 * 1024 * 1024)
                        || offered > limits.max_staging_bytes.min(limits.max_internal_worktree_bytes).min(self.bounds.maximum_total_bytes).min(32 * 1024 * 1024)
                        || chunks > limits.max_scan_chunks.min(4096) {
                        return Err(ReconcileError::ResourceLimit("original subtree complete content IO bounds before read"));
                    }
                }
                if let Some(metadata) = &entry.metadata { crate::filesystem::platform_metadata_for_apply(&crate::filesystem::projected_metadata(metadata)?)?; }
            }
            let retained = self.record.objects.iter().filter(|o| o.role == "work_file" && o.path.starts_with(".sync-extend/"))
                .try_fold(offered, |sum, o| sum.checked_add(o.bytes));
            if retained.is_none_or(|n| n > limits.max_internal_worktree_bytes) {
                return Err(ReconcileError::ResourceLimit("original subtree complete retained staging bytes"));
            }
            let mut contents = Vec::new();
            for signed in &envelope.signed_page.page.operations {
                self.check_execution()?;
                let Change::Put { entry } = &signed.operation.payload.change else { unreachable!() };
                let Some(content) = &entry.content else { contents.push(None); continue; };
                let mut data = Vec::with_capacity(content.length as usize);
                for chunk in &content.chunks {
                    self.check_execution()?;
                    let id = chunk.content_id.as_str();
                    let file = self.observed.get(&Slot::new(true, &["cas", "objects", &id[..2], id]))
                        .ok_or(ReconcileError::Invariant("original subtree every offered CAS inode retained"))?;
                    if file.bytes()? != chunk.length as u64 { return Err(ReconcileError::Unstable); }
                    let part = read_observed(file, self.execution_deadline)?;
                    if ContentId::hash(&part) != chunk.content_id || part.len() as u64 != chunk.length as u64
                        || data.len().checked_add(part.len()).is_none_or(|n| n as u64 > content.length) { return Err(ReconcileError::Unstable); }
                    data.extend_from_slice(&part);
                }
                if data.len() as u64 != content.length || ContentId::hash(&data) != content.content_id { return Err(ReconcileError::Unstable); }
                contents.push(Some(data));
            }
            let encoded = signed(self.archive, &plan)?;
            if self.original_subtree_plan_only.as_ref().is_some_and(|saved| saved.bytes != encoded) {
                return Err(ReconcileError::Invariant("original subtree exact canonical plan-only reentry"));
            }
            self.observe_forwarded_native()?; self.require_original_approvals(&envelope)?;
            self.poisoned = true;
            if self.original_subtree_plan_only.is_none() {
                self.create(&plan_slot, &encoded)?;
                self.record.objects.push(self.describe_created(&plan_slot, "original_subtree_plan", &encoded)?);
            }
            self.original_subtree_plan_only = None;
            crate::fault::checkpoint("unix_original_subtree_plan_durable_before_staging");
            for (i, signed) in envelope.signed_page.page.operations.iter().enumerate() {
                self.check_execution()?;
                let Change::Put { entry } = &signed.operation.payload.change else { unreachable!() };
                let path = slot(&plan.additional[6 + i])?;
                if entry.kind == EntryKind::Directory {
                    let parent = self.directories.get(&path.parent()).ok_or(ReconcileError::Invariant("original subtree actual prepared parent"))?;
                    let directory = parent.acquire_new_child(path.name()).map_err(|mut failure| {
                        let error = share_native_io(&mut failure.error); self.directory_failures.push(failure); error
                    })?;
                    self.directories.insert(path.clone(), directory);
                    let directory = &self.directories[&path];
                    self.record.objects.push(budget::Object { role: "work_directory".into(), path: path.parts.join("/"),
                        original: budget::Key::observed(directory.key()?), parent: budget::Key::observed(directory.parent_key()?),
                        bytes: 0, digest: None, projected_metadata: None });
                } else {
                    self.create_with_metadata(&path, contents[i].as_ref().unwrap(), entry.metadata.as_ref())?;
                    self.record.objects.push(self.describe_created(&path, "work_file", contents[i].as_ref().unwrap())?);
                }
                crate::fault::checkpoint("unix_original_subtree_raw_member_before_ready");
            }
            let stage = work(&plan.stage); let target = work(&plan.target);
            self.sync_original_subtree_members(&stage)?;
            let slots = self.staged_original_collection_slots(&stage, &target, description.manifest(), limits)?;
            let deadline = self.execution_deadline.ok_or(ReconcileError::Invariant("original subtree explicit finite deadline"))?;
            let admitted = self.admit_original_staged_collection_until(&slots, &stage, &target, limits, deadline)?;
            let binding = describe_custody(&admitted);
            let terminal = self.cancel_collection_members_retaining(admitted, &slots, &stage, &target);
            let binding = collections::combine_operation_terminal(binding, terminal)?;
            let first = self.record.clone(); let second = after_graph(&first, &plan)?;
            let first_listings = self.durable_original_listings()?;
            let second_listings = relocated_listings(&first_listings, &plan)?;
            let ready = Ready { domain: READY.into(), plan: ContentId::hash(&encoded), graphs: [first, second],
                listings: [first_listings, second_listings], binding };
            validate_ready(&plan, &encoded, &ready)?;
            let ready_bytes = signed(self.archive, &ready)?; let ready_slot = name(g, t, "ready");
            self.create(&ready_slot, &ready_bytes)?;
            self.record.objects.push(self.describe_created(&ready_slot, "original_subtree_ready", &ready_bytes)?);
            crate::fault::checkpoint("unix_original_subtree_ready_durable_before_effect");
            Ok((sql, encoded, ready_bytes))
        })();
        match result {
            Ok((sql, plan, ready)) => Ok(PreparedOriginalSubtreeNative { node: Some(self), sql, plan, ready, limits: limits.clone() }),
            Err(error) => Err(UnixGenerationReacquireFailure { error, original: Some(self), original_close: None }),
        }
    }
    fn sync_original_subtree_members(&self, root: &Slot) -> Result<()> {
        let deadline = self.execution_deadline.ok_or(ReconcileError::Invariant("original subtree finite sync deadline"))?;
        for (slot, file) in &self.observed { if collections::within(slot, root) { file.sync_original_and_parent_until(deadline)?; } }
        for (slot, file) in &self.created { if collections::within(slot, root) { self.check_execution()?; file.verify()?; } }
        for (slot, directory) in self.directories.iter().rev() { if collections::within(slot, root) { directory.sync_original_until(deadline)?; } }
        self.directories[&work(&[".sync-extend".to_string()])].sync_original_until(deadline)?;
        self.check_execution()
    }
    fn verify_subtree_listings(&self, plan: &Plan, ready: &Ready, after: bool) -> Result<()> {
        let mut expected = ready.listings[usize::from(after)].clone();
        let root = expected.iter_mut().find(|l| l.data && l.parent.is_empty()).unwrap();
        for o in &self.record.objects {
            if plan.additional.iter().any(|f| f.role == o.role && f.path == o.path)
                && matches!(o.role.as_str(), "original_subtree_ready" | "original_subtree_native" | "original_subtree_intent" | "original_subtree_progress" | "ordered_receipt") {
                root.children.push(o.path.clone());
            }
        }
        root.children.sort();
        if expected != self.durable_original_listings()? { return Err(ReconcileError::Invariant("original subtree exact complete current listings")); }
        Ok(())
    }
    fn execute_original_subtree_ready(&mut self, plan: &Plan, ready: &Ready,
        sql: &OriginalUnixSubtreeDescription, limits: &sync_extend_core_model::limits::LocalLimits) -> Result<()> {
        // G1 already contains every historical ready member from G0. Carry
        // only this group's separately created ready, using its actual held
        // descriptor and authenticated bytes rather than a role-wide lookup.
        let ready_member = self.current_subtree_ready_member(plan, ready)?;
        self.verify_subtree_binding_root(plan, ready)?;
        let stage = work(&plan.stage); let target = work(&plan.target);
        let slots = self.staged_original_collection_slots(&stage, &target, sql.manifest(), limits)?;
        let deadline = self.execution_deadline.ok_or(ReconcileError::Invariant("original subtree finite effect deadline"))?;
        let admitted = self.admit_original_staged_collection_until(&slots, &stage, &target, limits, deadline)?;
        let checked = describe_custody(&admitted).and_then(|binding| {
            if !equal(&binding, &ready.binding)? { return Err(ReconcileError::Invariant("original subtree same actual complete ready custody")); }
            Ok(())
        });
        if let Err(error) = checked {
            let closed = self.cancel_collection_members_retaining(admitted, &slots, &stage, &target);
            return collections::combine_operation_terminal(Err(error), closed);
        }
        match admitted.relocate() {
            Ok(batch) => self.restore_collection_members(batch, &slots, &stage, &target, true),
            Err(failure) => {
                self.poisoned = true;
                self.restore_collection_members(failure.original, &slots, &stage, &target, failure.renamed);
                return Err(failure.error.into());
            }
        }
        self.record = ready.graphs[1].clone(); self.record.objects.push(ready_member);
        crate::fault::checkpoint("unix_original_subtree_effect_before_completion");
        self.sync_original_subtree_members(&target)?; self.verify_original_graph()?;
        self.verify_subtree_listings(plan, ready, true)
    }
    fn current_subtree_ready_member(&self, plan: &Plan, ready: &Ready) -> Result<budget::Object> {
        self.check_execution()?;
        let g = plan.before.generation; let t = plan.before.turns;
        if self.record.generation != g || self.record.turns != t || self.record_digest != plan.predecessor {
            return Err(ReconcileError::Invariant("original subtree exact current ready predecessor/generation/turn"));
        }
        let plan_slot = name(g, t, "plan"); let ready_slot = name(g, t, "ready");
        let plan_bytes = self.held_metadata_bytes(&plan_slot, LIMIT)?;
        let ready_bytes = self.held_metadata_bytes(&ready_slot, LIMIT)?;
        let held_plan: Plan = authenticated(self.archive, &plan_bytes)?;
        let held_ready: Ready = authenticated(self.archive, &ready_bytes)?;
        validate_ready(&held_plan, &plan_bytes, &held_ready)?;
        if !equal(plan, &held_plan)? || !equal(ready, &held_ready)? {
            return Err(ReconcileError::Invariant("original subtree exact authenticated held current plan/ready"));
        }
        let mut current_ready = None;
        for (slot, role, bytes) in [(&plan_slot, "original_subtree_plan", &plan_bytes),
            (&ready_slot, "original_subtree_ready", &ready_bytes)] {
            let member = self.prefix_metadata_object(slot, role, bytes)?;
            let matches: Vec<_> = self.record.objects.iter().filter(|o| o.path == slot.parts.join("/")).collect();
            if matches.len() != 1 || !equal(matches[0], &member)? {
                return Err(ReconcileError::Invariant("original subtree unique current held metadata inventory"));
            }
            if role == "original_subtree_ready" { current_ready = Some(member); }
        }
        self.check_execution()?;
        current_ready.ok_or(ReconcileError::Invariant("original subtree current held ready descriptor absent"))
    }
    fn reserve_original_subtree(&self, plan: &Plan, limits: &sync_extend_core_model::limits::LocalLimits) -> Result<()> {
        let sql = validate_plan(plan)?;
        let mut extra = plan.additional.clone();
        let maximum = budget::Key::observed(UnixProtectedArtifactKey { device: u64::MAX, inode: u64::MAX, uid: u32::MAX });
        for object in &mut extra {
            object.original = maximum.clone(); object.parent = maximum.clone();
            if object.digest.is_none() && !object.role.ends_with("_directory") { object.digest = Some(ContentId::hash(&[])); }
        }
        if extra.len() > self.bounds.maximum_creations || plan.before.objects.len().checked_add(extra.len())
            .is_none_or(|count| count > limits.max_storage_entries) {
            return Err(ReconcileError::ResourceLimit("original subtree full work/metadata creator count before creators"));
        }
        self.require_next_close_budget(&plan.before, &extra, 1)?;
        let mut all = plan.before.clone(); all.objects.extend(extra);
        let mut after = all.clone();
        for object in &mut after.objects {
            if object.role.starts_with("work_") {
                let path = slot(object)?;
                if collections::within(&path, &work(&plan.stage)) { object.path = collections::rebased(&path, &work(&plan.stage), &work(&plan.target)).parts.join("/"); }
            }
        }
        self.require_next_close_budget(&after, &[], 1)?;
        let stage_parent = self.directories.get(&work(&plan.stage).parent())
            .ok_or(ReconcileError::Invariant("original subtree existing actual private staging parent"))?;
        let target = work(&plan.target);
        let target_depth = if target.parts.len() == 1 { self.root(false).held_ancestor_descriptors()? }
            else { self.directories.get(&target.parent()).ok_or(ReconcileError::Invariant("original subtree existing destination parent"))?.held_ancestor_descriptors()? };
        // Existing unrelated retained originals remain live while the new
        // subtree acquires its provisional chains. Count them too, even when
        // Arc ancestry shares physical descriptors (a conservative bound).
        let data_depth = self.root(true).held_ancestor_descriptors()?;
        let mut held = data_depth.checked_add(self.root(false).held_ancestor_descriptors()?)
            .and_then(|n| n.checked_add(32))
            .and_then(|n| n.checked_add(data_depth.checked_add(4)?.checked_mul(7)?))
            .ok_or(ReconcileError::ResourceLimit("original subtree retained root/SQL FD bound"))?;
        for directory in self.directories.values() {
            self.check_execution()?;
            held = held.checked_add(directory.held_ancestor_descriptors()?).and_then(|n| n.checked_add(1))
                .ok_or(ReconcileError::ResourceLimit("original subtree existing directory FD bound"))?;
        }
        for file in self.observed.values().chain(self.record_file.iter()) {
            self.check_execution()?;
            held = held.checked_add(file.held_ancestor_descriptors()?).and_then(|n| n.checked_add(1))
                .ok_or(ReconcileError::ResourceLimit("original subtree existing observed FD bound"))?;
        }
        for file in self.created.values() {
            self.check_execution()?;
            held = held.checked_add(file.held_ancestor_descriptors()?).and_then(|n| n.checked_add(1))
                .ok_or(ReconcileError::ResourceLimit("original subtree existing creator FD bound"))?;
        }
        let root_bytes = self.root(false).path().to_str().ok_or(ReconcileError::Invariant("original subtree UTF8 actual root binding"))?.len();
        let mut descriptors = 1usize;
        // serde paths can escape every UTF8 byte as six characters; ancestor
        // components are byte arrays (at most four JSON bytes per input byte).
        // Charge both absolute paths and the complete ancestor component sum,
        // plus maximal numeric keys/timestamps per retained parent. This bound
        // depends on the actual root spelling, not a fixed short-path guess.
        let mut binding_bytes = root_bytes.checked_mul(20).and_then(|n| n.checked_add(8192))
            .and_then(|n| n.checked_add(target_depth.checked_mul(1024)?))
            .ok_or(ReconcileError::ResourceLimit("original subtree actual binding root byte bound"))?;
        for signed in &sql.envelope().signed_page.page.operations {
            let Change::Put { entry } = &signed.operation.payload.change else { unreachable!() };
            let depth = entry.path.as_str().split('/').count() - target.parts.len() + 1;
            let parents = stage_parent.held_ancestor_descriptors()?.checked_add(depth)
                .and_then(|n| n.checked_add(target_depth)).ok_or(ReconcileError::ResourceLimit("original subtree parent FD upper bound"))?;
            descriptors = descriptors.checked_add(parents + 1).ok_or(ReconcileError::ResourceLimit("original subtree all FD upper bound"))?;
            let target_path = root_bytes.checked_add(1).and_then(|n| n.checked_add(entry.path.as_str().len()))
                .ok_or(ReconcileError::ResourceLimit("original subtree actual target path byte bound"))?;
            let staged_path = root_bytes.checked_add(1).and_then(|n| n.checked_add(plan.stage.join("/").len()))
                .and_then(|n| n.checked_add(1)).and_then(|n| n.checked_add(entry.path.as_str().len()))
                .ok_or(ReconcileError::ResourceLimit("original subtree actual staging path byte bound"))?;
            binding_bytes = binding_bytes.checked_add(target_path.max(staged_path).checked_mul(20)
                .ok_or(ReconcileError::ResourceLimit("original subtree escaped binding path byte bound"))?)
                .and_then(|n| n.checked_add(4096)).and_then(|n| n.checked_add(parents.checked_mul(1024)?))
                .ok_or(ReconcileError::ResourceLimit("original subtree complete binding byte upper bound"))?;
        }
        let listings = prepared_listings(plan, &all)?;
        let after_listings = relocated_listings(&listings, plan)?;
        if descriptors.checked_add(held).is_none_or(|n| n > limits.max_storage_entries.min(262144))
            || serde_json::to_vec(&all)?.len().checked_add(serde_json::to_vec(&after)?.len())
                .and_then(|n| n.checked_add(serde_json::to_vec(&listings).ok()?.len()))
                .and_then(|n| n.checked_add(serde_json::to_vec(&after_listings).ok()?.len()))
                .and_then(|n| n.checked_add(binding_bytes))
                .and_then(|n| n.checked_add(16384)).and_then(|n| n.checked_mul(4))
                .is_none_or(|n| n > LIMIT) {
            return Err(ReconcileError::ResourceLimit("original subtree complete ready/parent FD bound before creators"));
        }
        Ok(())
    }
}
