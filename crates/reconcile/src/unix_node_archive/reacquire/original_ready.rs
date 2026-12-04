//! New original-only v3 actual staging proof. A signed description never
//! supplies a creator: recovery reacquires every prebound actual inode first.
use super::*;
const DOMAIN: &str = "sync-extend.original-native-ready.v3";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::unix_node_archive::reacquire) struct Ready {
    domain: String,
    plan: ContentId,
    prepared: budget::Record,
    after: budget::Record,
    prepared_listings: Vec<Listing>,
    after_listings: Vec<Listing>,
    staging: (bool, Vec<String>),
    target: (bool, Vec<String>),
    replacing: bool,
}
fn ready_slot(generation: u32, turn: u32) -> Slot {
    Slot::new(true, &[&format!("unix-original-{generation}-{turn}.ready.v3")])
}
pub(super) fn validate_reservation(plan: &Payload) -> Result<()> {
    let name = ready_slot(plan.before.generation, plan.before.turns).parts.join("/");
    if plan.additional.iter().filter(|o| o.role == "original_native_ready").count() != 1
        || !plan.additional.iter().any(|o| o.role == "original_native_ready" && o.path == name && o.bytes == LIMIT as u64)
        || !plan.absences.iter().any(|(data, parts)| *data && parts.as_slice() == [name.clone()]) {
        return Err(ReconcileError::Invariant("original v3 exact ready reservation and absence"));
    }
    Ok(())
}
fn without_ready(record: &budget::Record) -> budget::Record {
    let name = ready_slot(record.generation, record.turns).parts.join("/");
    let mut record = record.clone(); record.objects.retain(|o| !(o.role == "original_native_ready" && o.path == name)); record
}
fn equal(a: &budget::Record, b: &budget::Record) -> Result<bool> {
    Ok(serde_json::to_vec(a)? == serde_json::to_vec(b)?)
}
fn validate(ready: &Ready, plan: &Payload, plan_hash: &ContentId) -> Result<()> {
    if ready.domain != DOMAIN || ready.plan != *plan_hash || plan.domain != PLAN_V3 {
        return Err(ReconcileError::Invariant("original ready exact new domain/plan"));
    }
    validate_reservation(plan)?;
    validate_inventory_listings(&ready.prepared, &ready.prepared_listings)?;
    validate_inventory_listings(&ready.after, &ready.after_listings)?;
    let stage = Slot { data: ready.staging.0, parts: ready.staging.1.clone() };
    let target = Slot { data: ready.target.0, parts: ready.target.1.clone() };
    if stage.data || target.data || stage == target || stage.parts.len() != 2
        || stage.parts[0] != ".sync-extend" || ready.prepared.objects.iter().any(|o| o.role == "original_native_ready"
            && o.path == ready_slot(plan.before.generation, plan.before.turns).parts.join("/")) {
        return Err(ReconcileError::Invariant("original ready private work staging scope"));
    }
    let projection = sync_extend_journal::OriginalUnixMaterializationRecovery::decode(&plan.sql)?;
    let before_manifest = projection.before_manifest();
    let after_manifest = projection.after_manifest();
    let changed: Vec<_> = after_manifest.entries.values().filter(|entry| before_manifest.entries.get(&entry.entry_id) != Some(*entry)).collect();
    if changed.len() != 1 || changed[0].kind != sync_extend_core_model::EntryKind::File
        || changed[0].path.as_str() != target.parts.join("/")
        || before_manifest.entries.contains_key(&changed[0].entry_id) != ready.replacing {
        return Err(ReconcileError::Invariant("original ready one exact file Put projection"));
    }
    let file = ready.prepared.objects.iter().find(|o| o.role == "work_file" && slot(o).ok().as_ref() == Some(&stage))
        .ok_or(ReconcileError::Invariant("original ready actual staged member absent"))?;
    if file.bytes == 0 || changed[0].content.as_ref().is_none_or(|content| content.length != file.bytes || file.digest.as_ref() != Some(&content.content_id)) {
        return Err(ReconcileError::Invariant("original ready nonempty exact staged content"));
    }
    let expected_name = if ready.replacing { format!("unix-retained-{}-{}.bin", plan.before.generation, plan.before.turns) }
        else { format!("unix-prepared-{}-{}.bin", plan.before.generation, plan.before.turns) };
    if stage.name() != expected_name { return Err(ReconcileError::Invariant("original ready deterministic staging creator")); }
    // Every retained original remains at its original slot before effects.
    let mut expected_prepared = plan.before.clone();
    let plan_object = ready.prepared.objects.iter().find(|o| o.role == "original_native_plan"
        && o.path == protocol_names(plan.before.generation, plan.before.turns, true).0.parts.join("/"))
        .ok_or(ReconcileError::Invariant("original ready actual plan descriptor absent"))?;
    if plan_object.path != protocol_names(plan.before.generation, plan.before.turns, true).0.parts.join("/")
        || plan_object.digest.as_ref() != Some(plan_hash) || plan_object.bytes == 0 || plan_object.bytes > LIMIT as u64 {
        return Err(ReconcileError::Invariant("original ready actual plan scope"));
    }
    expected_prepared.objects.push(plan_object.clone()); expected_prepared.objects.push(file.clone());
    if !equal(&expected_prepared, &ready.prepared)? { return Err(ReconcileError::Invariant("original ready changed prepared original inventory")); }
    let mut after = ready.prepared.clone();
    if ready.replacing {
        let original = after.objects.iter_mut().find(|o| o.role == "work_file" && slot(o).ok().as_ref() == Some(&target))
            .ok_or(ReconcileError::Invariant("original ready original replacement member absent"))?;
        if original.original == file.original { return Err(ReconcileError::Invariant("original ready distinct exchange inodes")); }
        original.path = stage.parts.join("/"); original.parent = file.parent.clone();
    } else if after.objects.iter().any(|o| slot(o).ok().as_ref() == Some(&target)) {
        return Err(ReconcileError::Invariant("original ready create target originally occupied"));
    }
    let new = after.objects.iter_mut().find(|o| o.original == file.original && o.role == "work_file")
        .ok_or(ReconcileError::Invariant("original ready same staged inode absent"))?;
    new.path = target.parts.join("/");
    new.parent = if target.parts.len() == 1 { after.worktree.clone() } else {
        ready.prepared.objects.iter().find(|o| o.role == "work_directory" && slot(o).ok().as_ref() == Some(&target.parent()))
            .ok_or(ReconcileError::Invariant("original ready original target parent absent"))?.original.clone()
    };
    if !equal(&after, &ready.after)? { return Err(ReconcileError::Invariant("original ready exact two-state native map differs")); }
    // Compare the deterministic projected after graph without relaxing any old
    // v2 rule. The ready member itself is independently observed after signing.
    // Only the generic native projection is used below, with v3 before-plan
    // validation retained. The metadata ready inode is observed after signing.
    let mut complete = ready.after.clone();
    let mut member = plan.additional.iter().find(|o| o.role == "original_native_ready").unwrap().clone();
    member.parent = ready.after.data.clone(); member.original = ready.after.data.clone();
    complete.objects.push(member);
    validate_native_projection(plan, &complete, plan_hash)?;
    Ok(())
}

impl ReacquiredOriginalUnixNode<'_, '_> {
    pub(in crate::unix_node_archive::reacquire) fn original_ready_slot(&self) -> Slot { ready_slot(self.record.generation, self.record.turns) }

    pub(in crate::unix_node_archive::reacquire) fn execute_original_ready_file(&mut self,
        prepared: &PreparedDurableOriginal, stage: &Slot, target: &Slot, replacing: bool,
        limits: &sync_extend_core_model::limits::LocalLimits) -> Result<()> {
        // Poison starts before the first plan/staging creator. Only this exact
        // private live-ready phase can proceed while it is set; no public
        // inspection/writer gate is reopened. Every error retains that poison.
        if !self.poisoned || self.journal.is_none() || self.original_pending_journal.is_some()
            || self.original_recovery.is_some() || self.pending_forwarded.is_some()
            || self.original_resume_plan.is_some() || !self.created.contains_key(stage)
            || !self.created.contains_key(&self.original_ready_slot()) {
            return Err(ReconcileError::Invariant("original ready requires exact live poisoned creator phase"));
        }
        let name = self.original_ready_slot();
        let bytes = self.created[&name].read_bounded()?;
        let ready: Ready = authenticated(self.archive, &bytes)?;
        if ready.staging != (stage.data, stage.parts.clone()) || ready.target != (target.data, target.parts.clone())
            || ready.replacing != replacing || !equal(&without_ready(&self.record), &ready.prepared)? {
            return Err(ReconcileError::Invariant("original ready exact live primitive input"));
        }
        let plan_slot = protocol_names(self.record.generation, self.record.turns, true).0;
        let encoded = if let Some(file) = self.created.get(&plan_slot) { file.read_bounded()? }
            else { read_observed(&self.observed[&plan_slot], self.execution_deadline)? };
        let plan = prepared.authenticated_plan(self.archive)?;
        validate(&ready, &plan, &ContentId::hash(&encoded))?;
        if encoded != prepared.bytes() || plan.predecessor != self.record_digest
            || plan.bounds != caller_bounds(self.inspection, self.bounds, limits)? {
            return Err(ReconcileError::Invariant("original ready exact live signed plan/caller binding"));
        }
        require_current_generation(self.root(true), self.record.generation, self.execution_deadline)?;
        self.require_original_description_membership()?;
        self.verify_original_graph()?;
        let mut expected = ready.prepared_listings.clone();
        let listing = expected.iter_mut().find(|entry| entry.data && entry.parent.is_empty())
            .ok_or(ReconcileError::Invariant("original ready complete data root listing absent"))?;
        listing.children.push(name.name().into()); listing.children.sort();
        if expected != self.durable_original_listings()? {
            return Err(ReconcileError::Invariant("original ready live complete prepared listings differ"));
        }
        let projection = sync_extend_journal::OriginalUnixMaterializationRecovery::decode(&plan.sql)?;
        let journal = self.journal.as_mut().expect("same actual ready Journal");
        let actual = journal.observe_original_session()?;
        let envelope = journal.original_retained_envelope(&plan.request)?;
        let device = journal.original_metadata_device()?;
        if actual.rows != *projection.before_rows() || actual.rows != plan.before.rows
            || actual.root != projection.before_manifest().root()? || actual.root != plan.before.root
            || budget::Key::observed(actual.keys[0]) != plan.before.namespace
            || budget::Key::observed(actual.keys[1]) != plan.before.data
            || actual.keys[2..].iter().zip(&plan.before.database).any(|(actual, expected)| budget::Key::observed(*actual) != *expected)
            || envelope.signed_page.page.request_id().ok().as_ref() != Some(&plan.request) {
            return Err(ReconcileError::Invariant("original ready actual seven DB members/full SQL before/request differ"));
        }
        self.require_held_original_approvals(&envelope, &device)?;
        self.check_execution()?;
        let metadata = self.ready_object()?;
        if !self.record.objects.iter().any(|object| serde_json::to_vec(object).ok() == serde_json::to_vec(&metadata).ok()) {
            return Err(ReconcileError::Invariant("original ready live actual metadata descriptor differs"));
        }
        if replacing { self.exchange_current_file(target, stage)?; }
        else { self.relocate_held(stage, target)?; }
        self.record = ready.after;
        self.record.objects.push(metadata);
        crate::fault::checkpoint("unix_original_ready_effect_before_completion");
        self.check_execution()
    }

    /// Called only while the actual once-only staged creator is retained and
    /// completely written, synced and sealed. No work effect precedes ready.
    pub(in crate::unix_node_archive::reacquire) fn prepare_original_ready(&mut self,
        prepared: &PreparedDurableOriginal, stage: &Slot, target: &Slot, replacing: bool,
    ) -> Result<()> {
        let plan: Payload = authenticated(self.archive, prepared.bytes())?;
        if plan.domain != PLAN_V3 { return Err(ReconcileError::Invariant("original ready requires v3 before plan")); }
        let staged = self.describe_created(stage, "work_file", &self.created[stage].read_bounded()?)?;
        self.record.objects.push(staged.clone());
        self.verify_original_graph()?;
        let mut after = self.record.clone();
        if replacing {
            let old = after.objects.iter_mut().find(|o| o.role == "work_file" && slot(o).ok().as_ref() == Some(target))
                .ok_or(ReconcileError::Invariant("original ready retained target absent"))?;
            old.path = stage.parts.join("/"); old.parent = staged.parent.clone();
        }
        let parent = if target.parts.len() == 1 { after.worktree.clone() }
            else { budget::Key::observed(self.directories[&target.parent()].key()?) };
        let new = after.objects.iter_mut().find(|o| o.original == staged.original).unwrap();
        new.path = target.parts.join("/"); new.parent = parent;
        let before_listings = self.durable_original_listings()?;
        let mut after_listings = before_listings.clone();
        if !replacing {
            after_listings.iter_mut().find(|e| !e.data && e.parent == stage.parent().parts).unwrap().children.retain(|n| n != stage.name());
            let names = &mut after_listings.iter_mut().find(|e| !e.data && e.parent == target.parent().parts).unwrap().children;
            names.push(target.name().into()); names.sort();
        }
        let ready = Ready { domain: DOMAIN.into(), plan: ContentId::hash(prepared.bytes()), prepared: self.record.clone(), after,
            prepared_listings: before_listings, after_listings, staging: (stage.data, stage.parts.clone()),
            target: (target.data, target.parts.clone()), replacing };
        validate(&ready, &plan, &ready.plan)?;
        let encoded = signed(self.archive, &ready)?;
        let name = self.original_ready_slot();
        self.create(&name, &encoded)?; // existing creator syncs file and actual parent before returning
        self.record.objects.push(self.describe_created(&name, "original_native_ready", &encoded)?);
        crate::fault::checkpoint("unix_original_ready_durable_before_effect");
        self.check_execution()
    }

    pub(super) fn load_original_ready(&mut self, plan_bytes: &[u8], plan: &Payload) -> Result<Option<Ready>> {
        let name = ready_slot(plan.before.generation, plan.before.turns);
        let observed = match self.root(true).observe_file(name.name(), LIMIT, true) {
            Ok(file) => file, Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None), Err(error) => return Err(error.into()),
        };
        self.observed.insert(name.clone(), observed);
        let encoded = read_observed(&self.observed[&name], self.execution_deadline)?;
        let ready: Ready = authenticated(self.archive, &encoded)?;
        validate(&ready, plan, &ContentId::hash(plan_bytes))?;
        Ok(Some(ready))
    }

    fn ready_object(&self) -> Result<budget::Object> {
        let name = self.original_ready_slot();
        if let Some(file) = self.observed.get(&name) {
            let bytes = read_observed(file, self.execution_deadline)?;
            description_object(&name, "original_native_ready", file, &bytes)
        } else { self.describe_created(&name, "original_native_ready", &self.created[&name].read_bounded()?) }
    }

    pub(super) fn validate_original_ready_completion(&self, ready: Option<&Ready>, after: &budget::Record) -> Result<()> {
        let ready = ready.ok_or(ReconcileError::Invariant("original v3 completion missing actual ready evidence"))?;
        let actual = serde_json::to_vec(&self.ready_object()?)?;
        if !equal(&without_ready(after), &ready.after)? || !after.objects.iter().any(|o| serde_json::to_vec(o).ok().as_ref() == Some(&actual)) {
            return Err(ReconcileError::Invariant("original v3 completion actual ready inode/after graph differs"));
        }
        Ok(())
    }

    pub(super) fn verify_live_original_ready(&self, after: &budget::Record) -> Result<()> {
        let name = self.original_ready_slot();
        let encoded = if let Some(file) = self.created.get(&name) { file.read_bounded()? }
            else { read_observed(&self.observed[&name], self.execution_deadline)? };
        let ready: Ready = authenticated(self.archive, &encoded)?;
        self.validate_original_ready_completion(Some(&ready), after)
    }

    /// Selection is read-only and happens under the original writer and CAS
    /// locks, before any SQLite IO is opened. Every selected file is retained
    /// for the normal exact inode/metadata/content audit immediately following.
    pub(in crate::unix_node_archive::reacquire) fn select_original_ready_state(&mut self) -> Result<()> {
        let Some(pending) = self.original_recovery.as_ref() else { return Ok(()); };
        if pending.completion.is_some() || pending.ready.is_none() { return Ok(()); }
        let ready = pending.ready.as_ref().unwrap().clone();
        let actual_listings = self.durable_original_listings()?;
        let name = self.original_ready_slot();
        let with_ready = |listings: &[Listing]| {
            let mut expected = listings.to_vec();
            expected.iter_mut().find(|e| e.data && e.parent.is_empty()).unwrap().children.push(name.name().into());
            expected.iter_mut().find(|e| e.data && e.parent.is_empty()).unwrap().children.sort(); expected
        };
        let candidates = [(&ready.prepared, &ready.prepared_listings), (&ready.after, &ready.after_listings)];
        let mut matches = Vec::new();
        for (index, (record, listings)) in candidates.into_iter().enumerate() {
            self.check_execution()?;
            if actual_listings != with_ready(listings) { continue; }
            let mut same = true;
            for object in record.objects.iter().filter(|o| !o.role.ends_with("_directory") && !o.role.ends_with("_lock")) {
                let path = slot(object)?;
                if !self.observed.contains_key(&path) {
                    let maximum = ready.prepared.objects.iter().chain(ready.after.objects.iter())
                        .filter(|o| slot(o).ok().as_ref() == Some(&path)).map(|o| o.bytes).max().unwrap_or(0);
                    let maximum = usize::try_from(maximum).map_err(|_| ReconcileError::ResourceLimit("ready observed file bound"))?.max(1);
                    let observed = if path.parts.len() == 1 { self.root(path.data).observe_file(path.name(), maximum, path.data) }
                        else { self.directories[&path.parent()].observe_file(path.name(), maximum, path.data) }?;
                    self.observed.insert(path.clone(), observed);
                }
                let file = &self.observed[&path];
                if file.key()? != object.original.described() || file.parent_key()? != object.parent.described()
                    || file.bytes()? != object.bytes || object.digest.as_ref() != Some(&ContentId::hash(&read_observed(file, self.execution_deadline)?)) { same = false; }
            }
            if same { matches.push(index); }
        }
        if matches.len() != 1 { return Err(ReconcileError::Invariant("original ready requires one exact actual prepared/after graph; foreign or partial inode refused")); }
        let after = matches[0] == 1;
        self.record = if after { ready.after.clone() } else { ready.prepared.clone() };
        self.record.objects.push(self.ready_object()?);
        self.original_recovery.as_mut().unwrap().ready_after = after;
        self.check_execution()
    }

    pub(super) fn verify_original_ready_listings(&self, pending: &PendingDescription) -> Result<()> {
        let ready = pending.ready.as_ref().unwrap();
        let mut expected = if pending.ready_after { ready.after_listings.clone() } else { ready.prepared_listings.clone() };
        let root = expected.iter_mut().find(|e| e.data && e.parent.is_empty()).unwrap();
        root.children.push(self.original_ready_slot().name().into()); root.children.sort();
        if expected != self.durable_original_listings()? { return Err(ReconcileError::Invariant("original ready complete actual listings differ")); }
        Ok(())
    }

    pub(super) fn resume_original_ready_native(&mut self) -> Result<()> {
        let pending = self.original_recovery.as_ref().unwrap();
        let ready = pending.ready.as_ref().unwrap().clone();
        let after = pending.ready_after;
        if self.original_pending_journal.is_none() || self.journal.is_some() || self.pending_forwarded.is_some() {
            return Err(ReconcileError::Invariant("original ready requires exact pending recovery owner"));
        }
        // Recovery also remains poisoned from before any primitive, resync or
        // completion creator until the ordered Journal transition completes.
        self.poisoned = true;
        // Base verification already checked the exact original signed inbox,
        // current pair, full SQL before/after and all seven original DB keys.
        if !after {
            let name = self.original_ready_slot();
            let encoded = read_observed(&self.observed[&name], self.execution_deadline)?;
            let mut journal = self.original_pending_journal.take().expect("same pending SQL owner");
            let checked = journal.verify_ready_description(self.root(true), &self.observed[&name], name.name(), &encoded);
            self.original_pending_journal = Some(journal);
            checked?;
            let stage = Slot { data: ready.staging.0, parts: ready.staging.1.clone() };
            let target = Slot { data: ready.target.0, parts: ready.target.1.clone() };
            self.poisoned = true;
            if ready.replacing { self.exchange_ready_observed(&target, &stage)?; }
            else { self.relocate_held(&stage, &target)?; }
            let metadata = self.ready_object()?;
            self.record = ready.after.clone(); self.record.objects.push(metadata);
            self.original_recovery.as_mut().unwrap().ready_after = true;
            crate::fault::checkpoint("unix_original_ready_effect_before_completion");
        }
        self.manifest = sync_extend_journal::OriginalUnixMaterializationRecovery::decode(
            self.original_recovery.as_ref().unwrap().prepared.sql_bytes())?.after_manifest().clone();
        // An after graph can follow an earlier parent-sync failure. Reassert
        // actual file/parent durability before publishing a new completion;
        // identity/content equality alone never asserts successful fsync.
        let end = self.execution_deadline.ok_or(ReconcileError::Invariant("original ready recovery finite deadline"))?;
        let stage = Slot { data: ready.staging.0, parts: ready.staging.1.clone() };
        let target = Slot { data: ready.target.0, parts: ready.target.1.clone() };
        self.observed[&target].sync_original_and_parent_until(end)?;
        if ready.replacing { self.observed[&stage].sync_original_and_parent_until(end)?; }
        self.directories[&stage.parent()].sync_original_until(end)?;
        self.observed[&self.original_ready_slot()].sync_original_and_parent_until(end)?;
        self.observe_forwarded_native()?;
        let pending = self.original_recovery.as_ref().unwrap();
        let native_bytes = self.complete_durable_original(&pending.prepared, &self.record)?;
        let (_, name) = pending.prepared.slots(self.archive)?;
        self.create(&name, &native_bytes)?;
        self.record.objects.push(self.describe_created(&name, "original_native_witness", &native_bytes)?);
        let actual = self.root(true).observe_file(name.name(), LIMIT, true)?;
        self.observed.insert(name, actual);
        let pending = self.original_recovery.as_mut().unwrap();
        pending.completion = Some(authenticated(self.archive, &native_bytes)?);
        pending.native_hash = Some(ContentId::hash(&native_bytes));
        self.check_execution()
    }
}

/// A conservative finite signed-envelope bound charged before the staging
/// creator. Both actual inventory copies and both complete listing copies are
/// covered with maximum-width keys and portable metadata, plus JSON byte-array
/// signature expansion; this never increases the caller's resource limits.
pub(super) fn reserve_future(plan: &Payload) -> Result<()> {
    let mut record = plan.before.clone();
    record.objects.extend(plan.additional.iter().filter(|o| !matches!(o.role.as_str(),
        "original_native_witness" | "original_intent" | "ordered_receipt")).cloned());
    let maximum = budget::Key::observed(UnixProtectedArtifactKey { device: u64::MAX, inode: u64::MAX, uid: u32::MAX });
    for object in &mut record.objects {
        object.original = maximum.clone(); object.parent = maximum.clone();
        if object.role == "work_file" { object.projected_metadata = Some(budget::future_metadata()); }
    }
    let inventory = serde_json::to_vec(&record)?.len();
    let listings = serde_json::to_vec(&plan.listings)?.len();
    let paths = record.objects.iter().try_fold(0usize, |total, object| -> Result<usize> {
        total.checked_add(serde_json::to_vec(&object.path)?.len().checked_mul(4)
            .and_then(|n| n.checked_add(512)).ok_or(ReconcileError::ResourceLimit("original ready future path bound"))?)
            .ok_or(ReconcileError::ResourceLimit("original ready future paths sum"))
    })?;
    if inventory.checked_mul(2).and_then(|n| listings.checked_mul(2).and_then(|m| n.checked_add(m)))
        .and_then(|n| n.checked_add(paths)).and_then(|n| n.checked_add(4096))
        .and_then(|n| n.checked_mul(4)).and_then(|n| n.checked_add(512)).is_none_or(|n| n > LIMIT) {
        return Err(ReconcileError::ResourceLimit("original ready complete signed future envelope before staging"));
    }
    Ok(())
}

pub(super) fn verify_lineage_ready(archive: &VerifiedNodeStateArchive, current: &budget::Record,
    plan: &Payload, native: &Completion, hash: &ContentId, read: &impl Fn(&Slot, usize) -> Result<Vec<u8>>) -> Result<()> {
    let path = ready_slot(plan.before.generation, plan.before.turns);
    let bytes = read(&path, LIMIT)?;
    let ready: Ready = authenticated(archive, &bytes)?;
    validate(&ready, plan, hash)?;
    let object = current.objects.iter().find(|o| o.role == "original_native_ready" && o.path == path.parts.join("/"))
        .ok_or(ReconcileError::Invariant("original lineage actual ready member absent"))?;
    if object.bytes != bytes.len() as u64 || object.digest.as_ref() != Some(&ContentId::hash(&bytes))
        || !native.after.objects.iter().any(|o| serde_json::to_vec(o).ok() == serde_json::to_vec(object).ok())
        || !equal(&without_ready(&native.after), &ready.after)? {
        return Err(ReconcileError::Invariant("original lineage ready/completion actual graph differs"));
    }
    Ok(())
}
