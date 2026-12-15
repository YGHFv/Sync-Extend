//! Original existing-file relocation. Descriptions have no creator authority;
//! every live/recovery consumer must retain the exact original FD/parent owner.
use super::*;
use sync_extend_journal::{OriginalUnixRelocationDescription, OriginalUnixRelocationKind};

const PLAN: &str = "sync-extend.original-relocation-plan.v1";
const READY: &str = "sync-extend.original-relocation-ready.v1";
const NATIVE: &str = "sync-extend.original-relocation-native.v1";
const PROGRESS: &str = "sync-extend.original-relocation-ordered.v1";
// Full native mode, group, nlink, mtime and ctime. dev/ino/uid and original
// parent are independently bound by the complete budget graph.
type RelocationMetadata = (u32, u32, u64, (i64, i64), (i64, i64));
fn observed_metadata(file: &ObservedUnixNativeFile<'_>) -> Result<RelocationMetadata> {
    let captured = file.describe_subtree_member()?;
    let group = file.original_group_id()?;
    file.verify()?;
    Ok((captured.mode, group, captured.links, captured.modified, captured.changed))
}
fn same_relocated_metadata(before: &RelocationMetadata, after: &RelocationMetadata) -> bool {
    // renameat2 may change ctime; every other captured native field remains
    // exact. A native-completion witness subsequently binds actual new ctime.
    before.0 == after.0 && before.1 == after.1 && before.2 == after.2 && before.3 == after.3
}

pub(in crate::unix_node_archive::reacquire) struct PendingRelocationDescription {
    plan: RelocationPlan, plan_bytes: Vec<u8>, ready: RelocationReady, ready_bytes: Vec<u8>, after: bool,
}
pub(in crate::unix_node_archive::reacquire) struct RelocationPlanOnly { plan: RelocationPlan, bytes: Vec<u8> }

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelocationPlan {
    domain: String,
    predecessor: ContentId,
    request: ContentId,
    bounds: ContentId,
    before: budget::Record,
    sql: Vec<u8>,
    listings: Vec<Listing>,
    source: (bool, Vec<String>),
    destination: (bool, Vec<String>),
    additional: Vec<budget::Object>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelocationReady {
    domain: String,
    plan: ContentId,
    before: budget::Record,
    after: budget::Record,
    before_listings: Vec<Listing>,
    after_listings: Vec<Listing>,
    source_metadata: RelocationMetadata,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelocationNative {
    domain: String,
    plan: ContentId,
    ready: ContentId,
    ready_member: budget::Object,
    before_rows: ContentId,
    after_rows: ContentId,
    graph: ContentId,
    relocated_metadata: RelocationMetadata,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelocationProgress {
    domain: String,
    plan: ContentId,
    ready: ContentId,
    native: ContentId,
    receipt: budget::Object,
}

// Private, non-deserializable capability. It is constructed only after the
// real Journal's ordered creator ACK succeeds in complete_relocation_sql().
struct RelocationCreatorAck { receipt: budget::Object }

fn native_graph(record: &budget::Record, plan: &RelocationPlan) -> budget::Record {
    let mut graph = record.clone();
    graph.objects.retain(|object| !plan.additional.iter().any(|future| future.path == object.path
        && future.role == object.role && object.role != "original_relocation_plan"));
    graph.rows = plan.before.rows.clone(); graph.root = plan.before.root.clone(); graph.turns = plan.before.turns;
    graph
}
fn graph_digest(record: &budget::Record) -> Result<ContentId> { Ok(ContentId::hash(&serde_json::to_vec(record)?)) }

fn metadata_slot(generation: u32, turn: u32, suffix: &str) -> Slot {
    if suffix == "ordered" {
        Slot::new(true, &[&format!("unix-ordered-{generation}-{turn}.receipt")])
    } else {
        Slot::new(true, &[&format!("unix-original-relocation-{generation}-{turn}.{suffix}.v1")])
    }
}

fn same<T: Serialize>(left: &T, right: &T) -> Result<bool> {
    Ok(serde_json::to_vec(left)? == serde_json::to_vec(right)?)
}

fn work(parts: &(bool, Vec<String>)) -> Result<Slot> {
    let slot = Slot { data: parts.0, parts: parts.1.clone() };
    if slot.data || slot.parts.is_empty() || slot.parts.iter().any(|part|
        part.is_empty() || matches!(part.as_str(), "." | "..") || part.contains('/') || part.contains('\\')) {
        return Err(ReconcileError::Invariant("original relocation canonical work slot"));
    }
    Ok(slot)
}

fn parent_key<'a>(record: &'a budget::Record, slot: &Slot) -> Result<&'a budget::Key> {
    let parent = slot.parent();
    if parent.parts.is_empty() { return Ok(&record.worktree); }
    record.objects.iter().find(|object| object.role == "work_directory"
        && super::slot(object).ok().as_ref() == Some(&parent)).map(|object| &object.original)
        .ok_or(ReconcileError::Invariant("original relocation actual destination parent absent"))
}

/// Strict readonly schema validation. Actual owner/locks/FDs and current
/// approval must independently be verified before this can drive an effect.
fn validate_plan(plan: &RelocationPlan) -> Result<OriginalUnixRelocationDescription> {
    // A signed readonly description still has to obey the ordinary complete
    // record schema, including unique slots and the original held-byte cap.
    budget::encode(&plan.before)?;
    let sql = OriginalUnixRelocationDescription::decode(&plan.sql)?;
    let source = work(&plan.source)?;
    let destination = work(&plan.destination)?;
    if plan.domain != PLAN || plan.request != sql.request()?
        || plan.before.rows != *sql.before_rows()
        || plan.before.root != sql.before_manifest().root()? || plan.before.space != sql.envelope().signed_page.page.space_id
        || plan.before.turns >= 128 || sql.turn() != 0 || plan.before.pending_forwarded.is_some()
        || source == destination || source.parts.join("/") != sql.source().path.as_str() {
        return Err(ReconcileError::Invariant("original relocation complete request/frontier/source binding"));
    }
    let keys: Vec<_> = std::iter::once(&plan.before.namespace).chain(std::iter::once(&plan.before.data))
        .chain(plan.before.database.iter()).map(|key| { let key = key.described(); (key.device, key.inode, key.uid) }).collect();
    if keys.as_slice() != sql.keys().as_slice() {
        return Err(ReconcileError::Invariant("original relocation seven complete original SQL keys"));
    }
    match sql.kind() {
        OriginalUnixRelocationKind::Rename => {
            let target = sql.target().ok_or(ReconcileError::Invariant("original rename target absent"))?;
            if target.as_str() != destination.parts.join("/") || [".sync-extend", ".git", ".sync-tmp"]
                .iter().any(|name| destination.parts[0].eq_ignore_ascii_case(name)) {
                return Err(ReconcileError::Invariant("original relocation permitted signed Rename destination"));
            }
        }
        OriginalUnixRelocationKind::Delete => {
            if sql.target().is_some() || destination.parts != [".sync-extend".to_owned(),
                format!("unix-retained-{}-{}.bin", plan.before.generation, plan.before.turns)] {
                return Err(ReconcileError::Invariant("original Delete exact retained quarantine destination"));
            }
        }
    }
    validate_inventory_listings(&plan.before, &plan.listings)?;
    let source_object = plan.before.objects.iter().find(|object| object.role == "work_file"
        && super::slot(object).ok().as_ref() == Some(&source))
        .ok_or(ReconcileError::Invariant("original relocation original source inventory absent"))?;
    let content = sql.source().content.as_ref().ok_or(ReconcileError::Invariant("original relocation file content absent"))?;
    if source_object.bytes != content.length || source_object.digest.as_ref() != Some(&content.content_id)
        || plan.before.objects.iter().any(|object| super::slot(object).ok().as_ref() == Some(&destination))
        || plan.listings.iter().find(|entry| !entry.data && entry.parent == destination.parent().parts)
            .is_none_or(|entry| entry.children.iter().any(|name| name == destination.name())) {
        return Err(ReconcileError::Invariant("original relocation complete content/destination absence"));
    }
    parent_key(&plan.before, &destination)?;
    let generation = plan.before.generation;
    let turn = plan.before.turns;
    let specifications = [
        ("plan", "original_relocation_plan", LIMIT as u64),
        ("ready", "original_relocation_ready", LIMIT as u64),
        ("native", "original_relocation_native", LIMIT as u64),
        ("intent", "original_relocation_intent", 4096),
        ("progress", "original_relocation_progress", 64 * 1024),
        ("ordered", "ordered_receipt", 64 * 1024),
    ];
    if plan.additional.len() != specifications.len() {
        return Err(ReconcileError::Invariant("original relocation exact finite metadata reservation"));
    }
    for (suffix, role, bytes) in specifications {
        let expected = metadata_slot(generation, turn, suffix);
        let members: Vec<_> = plan.additional.iter().filter(|object| object.path == expected.parts.join("/")).collect();
        if members.len() != 1 || members[0].role != role || members[0].bytes != bytes
            || members[0].projected_metadata.is_some()
            || plan.before.objects.iter().any(|object| object.path == expected.parts.join("/") && object.role == role)
            || plan.listings.iter().find(|entry| entry.data && entry.parent.is_empty())
                .is_none_or(|entry| entry.children.iter().any(|name| name == expected.name())) {
            return Err(ReconcileError::Invariant("original relocation exact metadata role/slot/absence"));
        }
    }
    let expected: Vec<_> = specifications.into_iter().map(|(suffix, role, bytes)| budget::Object {
        role: role.into(), path: metadata_slot(generation, turn, suffix).parts.join("/"),
        original: plan.before.data.clone(), parent: plan.before.data.clone(), bytes,
        digest: None, projected_metadata: None,
    }).collect();
    if !same(&plan.additional, &expected)? {
        return Err(ReconcileError::Invariant("original relocation deterministic complete future descriptors"));
    }
    Ok(sql)
}

/// Build a deterministic two-state description from the complete signed before
/// graph plus the ACTUAL already-held plan member; no unknown inode is invented.
fn expected_ready(plan: &RelocationPlan, plan_hash: &ContentId, actual_plan: &budget::Object,
    source_metadata: RelocationMetadata) -> Result<RelocationReady> {
    validate_plan(plan)?;
    let plan_slot = metadata_slot(plan.before.generation, plan.before.turns, "plan");
    if actual_plan.role != "original_relocation_plan" || actual_plan.path != plan_slot.parts.join("/")
        || actual_plan.digest.as_ref() != Some(plan_hash) || actual_plan.bytes == 0 || actual_plan.bytes > LIMIT as u64
        || actual_plan.parent != plan.before.data || actual_plan.projected_metadata.is_some()
        || source_metadata.2 != 1 || source_metadata.0 & 0o170000 != 0o100000 {
        return Err(ReconcileError::Invariant("original relocation ready actual signed plan descriptor"));
    }
    let source = work(&plan.source)?;
    let destination = work(&plan.destination)?;
    let mut before = plan.before.clone();
    before.objects.push(actual_plan.clone());
    let mut after = before.clone();
    let parent = parent_key(&before, &destination)?.clone();
    let moved = after.objects.iter_mut().find(|object| object.role == "work_file"
        && super::slot(object).ok().as_ref() == Some(&source)).expect("validated unique original source");
    moved.path = destination.parts.join("/");
    moved.parent = parent;
    let mut before_listings = plan.listings.clone();
    let data = before_listings.iter_mut().find(|entry| entry.data && entry.parent.is_empty())
        .ok_or(ReconcileError::Invariant("original relocation data root listing absent"))?;
    data.children.push(plan_slot.name().into()); data.children.sort();
    let mut after_listings = before_listings.clone();
    after_listings.iter_mut().find(|entry| !entry.data && entry.parent == source.parent().parts)
        .ok_or(ReconcileError::Invariant("original relocation source listing absent"))?
        .children.retain(|name| name != source.name());
    let target = after_listings.iter_mut().find(|entry| !entry.data && entry.parent == destination.parent().parts)
        .ok_or(ReconcileError::Invariant("original relocation destination listing absent"))?;
    target.children.push(destination.name().into()); target.children.sort();
    budget::encode(&before)?;
    budget::encode(&after)?;
    validate_inventory_listings(&before, &before_listings)?;
    validate_inventory_listings(&after, &after_listings)?;
    Ok(RelocationReady { domain: READY.into(), plan: plan_hash.clone(), before, after, before_listings, after_listings, source_metadata })
}

fn validate_ready(plan: &RelocationPlan, ready: &RelocationReady, plan_hash: &ContentId) -> Result<()> {
    let path = metadata_slot(plan.before.generation, plan.before.turns, "plan").parts.join("/");
    let actual_plan = ready.before.objects.iter().find(|object| object.role == "original_relocation_plan" && object.path == path)
        .ok_or(ReconcileError::Invariant("original relocation prepared plan member absent"))?;
    if !same(ready, &expected_ready(plan, plan_hash, actual_plan, ready.source_metadata)?)? {
        return Err(ReconcileError::Invariant("original relocation exact complete two-state ready description"));
    }
    Ok(())
}

/// The metadata descriptors which will exist after ready are charged before
/// creating plan/ready. This does not change the parent's creation/frame caps.
fn reserve_future(plan: &RelocationPlan) -> Result<()> {
    validate_plan(plan)?;
    let mut future = plan.before.clone();
    future.objects.extend_from_slice(&plan.additional);
    if future.objects.len() > budget::MAX_OBJECTS {
        return Err(ReconcileError::ResourceLimit("original relocation complete future membership"));
    }
    let maximum = budget::Key::observed(UnixProtectedArtifactKey {
        device: u64::MAX, inode: u64::MAX, uid: u32::MAX,
    });
    for object in &mut future.objects {
        object.original = maximum.clone(); object.parent = maximum.clone();
        if object.digest.is_none() { object.digest = Some(ContentId::hash(&[])); }
        if object.role == "work_file" { object.projected_metadata = Some(budget::future_metadata()); }
    }
    let inventory = serde_json::to_vec(&future)?.len();
    let listings = serde_json::to_vec(&plan.listings)?.len();
    let destination = serde_json::to_vec(&plan.destination)?.len();
    let listing_growth = plan.additional.iter().try_fold(destination, |sum, object| -> Result<usize> {
        sum.checked_add(serde_json::to_vec(&object.path)?.len()).and_then(|n| n.checked_add(256))
            .ok_or(ReconcileError::ResourceLimit("original relocation metadata listing growth"))
    })?;
    // Ready contains two full graphs and listings; native and progress also
    // retain actual bounded member descriptors and all hashes. JSON envelope
    // byte arrays need at most four bytes per body byte plus finite framing.
    let ready = inventory.checked_mul(2).and_then(|n| listings.checked_mul(2).and_then(|m| n.checked_add(m)))
        .and_then(|n| listing_growth.checked_mul(2).and_then(|m| n.checked_add(m)))
        .and_then(|n| n.checked_add(4096)).and_then(|n| n.checked_mul(4)).and_then(|n| n.checked_add(512));
    if ready.is_none_or(|bytes| bytes > LIMIT) {
        return Err(ReconcileError::ResourceLimit("original relocation full signed ready reservation before creators"));
    }
    let final_bytes = future.objects.iter().try_fold(0u64, |sum, object| {
        sum.checked_add(object.bytes).ok_or(ReconcileError::ResourceLimit("original relocation future held byte sum"))
    })?;
    if final_bytes > budget::MAX_HELD_BYTES {
        return Err(ReconcileError::ResourceLimit("original relocation bounded future held metadata"));
    }
    Ok(())
}

impl<'a, 'n> ReacquiredOriginalUnixNode<'a, 'n> {
    pub(in crate::unix_node_archive::reacquire) fn has_original_relocation_plan(&self) -> Result<bool> {
        Ok(self.root(true).observed_child_names(budget::MAX_OBJECTS)?.contains(
            &metadata_slot(self.record.generation, self.record.turns, "plan").parts.join("/")))
    }

    pub(in crate::unix_node_archive::reacquire) fn load_pending_relocation(&mut self, request: &ContentId,
        limits: &sync_extend_core_model::limits::LocalLimits) -> Result<()> {
        limits.validate()?;
        let slot = metadata_slot(self.record.generation, self.record.turns, "plan");
        let observed = self.root(true).observe_file(slot.name(), LIMIT, true)?;
        self.observed.insert(slot.clone(), observed);
        let plan_bytes = read_observed(&self.observed[&slot], self.execution_deadline)?;
        let plan: RelocationPlan = authenticated(self.archive, &plan_bytes)?;
        validate_plan(&plan)?; reserve_future(&plan)?;
        if plan.request != *request || plan.predecessor != self.record_digest || !same(&plan.before, &self.record)?
            || plan.bounds != caller_bounds(self.inspection, self.bounds, limits)? {
            return Err(ReconcileError::Invariant("original relocation exact predecessor/request/caller bounds"));
        }
        let plan_member = description_object(&slot, "original_relocation_plan", &self.observed[&slot], &plan_bytes)?;
        let ready_slot = metadata_slot(self.record.generation, self.record.turns, "ready");
        let observed = match self.root(true).observe_file(ready_slot.name(), LIMIT, true) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.record.objects.push(plan_member);
                self.original_relocation_plan_only = Some(RelocationPlanOnly { plan, bytes: plan_bytes });
                return Ok(());
            },
            Err(error) => return Err(error.into()),
        };
        self.observed.insert(ready_slot.clone(), observed);
        let ready_bytes = read_observed(&self.observed[&ready_slot], self.execution_deadline)?;
        let ready: RelocationReady = authenticated(self.archive, &ready_bytes)?;
        validate_ready(&plan, &ready, &ContentId::hash(&plan_bytes))?;
        if !ready.before.objects.iter().any(|member| same(member, &plan_member).unwrap_or(false)) {
            return Err(ReconcileError::Invariant("original relocation ready retains exact actual plan inode"));
        }
        self.record = ready.before.clone();
        self.record.objects.push(description_object(&ready_slot, "original_relocation_ready", &self.observed[&ready_slot], &ready_bytes)?);
        self.original_relocation = Some(PendingRelocationDescription { plan, plan_bytes, ready, ready_bytes, after: false });
        Ok(())
    }

    /// Called only after both actual writer locks and the original CAS flock.
    /// A unique complete inventory/listing chooses the existing held graph;
    /// neither path spelling nor matching bytes can supply an original inode.
    pub(in crate::unix_node_archive::reacquire) fn select_pending_relocation_graph(&mut self) -> Result<()> {
        if let Some(saved) = &self.original_relocation_plan_only {
            let mut expected = saved.plan.listings.clone();
            let root = expected.iter_mut().find(|entry| entry.data && entry.parent.is_empty()).unwrap();
            root.children.push(metadata_slot(saved.plan.before.generation, saved.plan.before.turns, "plan").name().into());
            root.children.sort();
            if expected != self.durable_original_listings()? {
                return Err(ReconcileError::Invariant("original relocation plan-only requires full before inventory/absences; raw artifacts unsupported"));
            }
        }
        let Some(mut pending) = self.original_relocation.take() else { return Ok(()); };
        let selected = (|| -> Result<()> {
            let p = &pending.plan; let sql = validate_plan(p)?;
            self.require_next_close_budget(&p.before, &p.additional, 1)?;
            let generation = p.before.generation; let turn = p.before.turns;
            let ready_slot = metadata_slot(generation, turn, "ready");
            let actual_ready = description_object(&ready_slot, "original_relocation_ready", &self.observed[&ready_slot], &pending.ready_bytes)?;
            let mut metadata = vec![actual_ready.clone()];
            let mut found = [false; 4];
            for (index, (suffix, role, maximum)) in [("native", "original_relocation_native", LIMIT),
                ("intent", "original_relocation_intent", 4096), ("ordered", "ordered_receipt", 65536),
                ("progress", "original_relocation_progress", 65536)].into_iter().enumerate() {
                let slot = metadata_slot(generation, turn, suffix);
                let observed = match self.root(true).observe_file(slot.name(), maximum, true) {
                    Ok(file) => file, Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error.into()),
                };
                self.observed.insert(slot.clone(), observed); found[index] = true;
                let bytes = read_observed(&self.observed[&slot], self.execution_deadline)?;
                if suffix == "native" {
                    let native: RelocationNative = authenticated(self.archive, &bytes)?;
                    if native.domain != NATIVE || native.plan != ContentId::hash(&pending.plan_bytes)
                        || native.ready != ContentId::hash(&pending.ready_bytes)
                        || native.before_rows != *sql.before_rows() || native.after_rows != *sql.after_rows()
                        || native.graph != graph_digest(&pending.ready.after)? || !same(&native.ready_member, &actual_ready)?
                        || !same_relocated_metadata(&pending.ready.source_metadata, &native.relocated_metadata) {
                        return Err(ReconcileError::Invariant("original relocation exact native/ready actual inode proof"));
                    }
                }
                metadata.push(description_object(&slot, role, &self.observed[&slot], &bytes)?);
            }
            // Even authenticated progress cannot close an uncertain original
            // resource prefix. Ordered without progress cannot claim a creator.
            if found[2] || found[3] {
                return Err(ReconcileError::Invariant("original relocation occupied ordered/progress or final close gap unsupported"));
            }
            if found[1] {
                if !found[0] { return Err(ReconcileError::Invariant("original relocation intent without native completion")); }
                let native = self.held_metadata_bytes(&metadata_slot(generation, turn, "native"), LIMIT)?;
                if self.held_metadata_bytes(&metadata_slot(generation, turn, "intent"), 4096)?
                    != sql.witnessed_intent_bytes(&pending.plan_bytes, &pending.ready_bytes, &native)? {
                    return Err(ReconcileError::Invariant("original relocation exact observed pending intent"));
                }
            }
            let actual_listings = self.durable_original_listings()?;
            let mut candidates = Vec::new();
            for after in [false, true] {
                let graph = if after { &pending.ready.after } else { &pending.ready.before };
                let mut expected = if after { pending.ready.after_listings.clone() } else { pending.ready.before_listings.clone() };
                let root = expected.iter_mut().find(|entry| entry.data && entry.parent.is_empty()).unwrap();
                root.children.extend(metadata.iter().map(|object| object.path.clone())); root.children.sort();
                if expected != actual_listings { continue; }
                let mut matches = true;
                for object in graph.objects.iter().filter(|object| !object.role.ends_with("_directory") && !object.role.ends_with("_lock")) {
                    self.check_execution()?;
                    let slot = super::slot(object)?;
                    if !self.observed.contains_key(&slot) {
                        let maximum = usize::try_from(object.bytes).map_err(|_| ReconcileError::ResourceLimit("original relocation observed length"))?.max(1);
                        let observed = if slot.parts.len() == 1 { self.root(slot.data).observe_file(slot.name(), maximum, slot.data)? }
                            else { self.directories.get(&slot.parent()).ok_or(ReconcileError::Invariant("original relocation actual graph parent absent"))?
                                .observe_file(slot.name(), maximum, slot.data)? };
                        self.observed.insert(slot.clone(), observed);
                    }
                    let file = &self.observed[&slot]; let bytes = read_observed(file, self.execution_deadline)?;
                    let observed_metadata = crate::filesystem::portable_metadata_from_capture(file.metadata()?)?;
                    if file.key()? != object.original.described() || file.parent_key()? != object.parent.described()
                        || file.bytes()? != object.bytes || object.digest.as_ref() != Some(&ContentId::hash(&bytes))
                        || object.projected_metadata.as_ref().is_some_and(|metadata| !metadata.matches_observed(&observed_metadata)) { matches = false; }
                }
                if matches { candidates.push(after); }
            }
            if candidates.len() != 1 || !candidates[0] && found[0] {
                return Err(ReconcileError::Invariant("original relocation unique complete actual before/after graph required"));
            }
            pending.after = candidates[0];
            let member_slot = if pending.after { work(&p.destination)? } else { work(&p.source)? };
            let actual_metadata = observed_metadata(&self.observed[&member_slot])?;
            if (!pending.after && actual_metadata != pending.ready.source_metadata)
                || (pending.after && !same_relocated_metadata(&pending.ready.source_metadata, &actual_metadata)) {
                return Err(ReconcileError::Invariant("original relocation exact native mode/group/links/time before or after"));
            }
            if found[0] {
                let encoded = self.held_metadata_bytes(&metadata_slot(generation, turn, "native"), LIMIT)?;
                let native: RelocationNative = authenticated(self.archive, &encoded)?;
                if actual_metadata != native.relocated_metadata {
                    return Err(ReconcileError::Invariant("original relocation actual completion ctime/full native metadata differs"));
                }
            }
            self.record = if pending.after { pending.ready.after.clone() } else { pending.ready.before.clone() };
            self.record.objects.extend(metadata);
            Ok(())
        })();
        self.original_relocation = Some(pending); selected
    }

    pub(in crate::unix_node_archive::reacquire) fn relocation_recovery_description(&self) -> Result<OriginalUnixRelocationDescription> {
        let pending = self.original_relocation.as_ref().ok_or(ReconcileError::Invariant("original relocation pending context"))?;
        validate_plan(&pending.plan)
    }

    pub(in crate::unix_node_archive::reacquire) fn verify_pending_relocation_base(&mut self) -> Result<()> {
        self.verify_original_graph()?;
        require_current_generation(self.root(true), self.record.generation, self.execution_deadline)?;
        let pending = self.original_relocation.as_ref().ok_or(ReconcileError::Invariant("original relocation pending actual context"))?;
        let sql = validate_plan(&pending.plan)?;
        self.verify_relocation_listings(&pending.plan, &pending.ready, pending.after)?;
        if !same(&native_graph(&self.record, &pending.plan), if pending.after { &pending.ready.after } else { &pending.ready.before })? {
            return Err(ReconcileError::Invariant("original relocation complete pending actual graph differs"));
        }
        let journal = self.original_relocation_journal.as_mut().ok_or(ReconcileError::Invariant("original relocation retained SQL owner"))?;
        let after = journal.is_after()?; let device = journal.device()?;
        if after && (!pending.after || !self.observed.contains_key(&metadata_slot(pending.plan.before.generation, pending.plan.before.turns, "native"))) {
            return Err(ReconcileError::Invariant("original relocation SQL after requires actual completion and native after"));
        }
        self.require_held_original_approvals(sql.envelope(), &device)?;
        if let Some(source) = &self.record.source {
            let image = super::super::super::plan::hash_until(self.archive.journal_bytes()?, self.execution_deadline)?;
            self.original_relocation_journal.as_mut().unwrap().verify_archive_source(source, &image)?;
        } else { self.verify_adopted_baseline(self.inspection)?; }
        let inputs = super::super::metadata::ordered_inputs(self.archive, &pending.plan.before,
            &|slot, maximum| self.held_metadata_bytes(slot, maximum), self.execution_deadline)?;
        for (record, intent) in inputs { self.original_relocation_journal.as_mut().unwrap().verify_transition_input(&record, &intent)?; }
        self.manifest = if pending.after { sql.after_manifest().clone() } else { sql.before_manifest().clone() };
        self.observe_forwarded_native()?;
        self.original_relocation_journal.as_mut().unwrap().verify()?; self.check_execution()
    }

    pub(in crate::unix_node_archive::reacquire) fn resume_pending_relocation(mut self,
        limits: &sync_extend_core_model::limits::LocalLimits)
        -> std::result::Result<super::super::original::ClosedOriginalUnixPage, UnixGenerationReacquireFailure<'a, 'n>> {
        let request = self.original_relocation.as_ref().expect("same exact relocation").plan.request.clone();
        let mut pending = self.original_relocation.take().expect("same actual pending relocation");
        let result = (|| -> Result<()> {
            let sql = validate_plan(&pending.plan)?;
            if pending.plan.bounds != caller_bounds(self.inspection, self.bounds, limits)? {
                return Err(ReconcileError::Invariant("original relocation exact recovery caller bounds"));
            }
            let generation = pending.plan.before.generation; let turn = pending.plan.before.turns;
            let source = work(&pending.plan.source)?; let target = work(&pending.plan.destination)?;
            let plan_slot = metadata_slot(generation, turn, "plan"); let ready_slot = metadata_slot(generation, turn, "ready");
            let native_slot = metadata_slot(generation, turn, "native"); let intent_slot = metadata_slot(generation, turn, "intent");
            let receipt_slot = metadata_slot(generation, turn, "ordered");
            require_current_generation(self.root(true), generation, self.execution_deadline)?;
            self.verify_original_graph()?; self.verify_relocation_listings(&pending.plan, &pending.ready, pending.after)?;
            let device = self.original_relocation_journal.as_mut().unwrap().device()?;
            self.require_held_original_approvals(sql.envelope(), &device)?;
            self.poisoned = true;
            if !pending.after {
                self.original_relocation_journal.as_mut().unwrap().require_before_native()?;
                self.relocate_held(&source, &target)?;
                let metadata: Vec<_> = self.record.objects.iter().filter(|object| object.role != "original_relocation_plan"
                    && pending.plan.additional.iter().any(|future| future.role == object.role && future.path == object.path)).cloned().collect();
                self.record = pending.ready.after.clone(); self.record.objects.extend(metadata); pending.after = true;
                crate::fault::checkpoint("unix_original_relocation_effect_before_completion");
            }
            self.sync_relocation_members(&source, &target, &ready_slot)?;
            self.manifest = sql.after_manifest().clone();
            if !self.observed.contains_key(&native_slot) {
                self.complete_relocation_native(&pending.plan, &pending.plan_bytes, &pending.ready, &pending.ready_bytes)?;
                crate::fault::checkpoint("unix_original_relocation_completion_durable_before_sql");
            }
            let native = self.held_metadata_bytes(&native_slot, LIMIT)?;
            let intent = sql.witnessed_intent_bytes(&pending.plan_bytes, &pending.ready_bytes, &native)?;
            if self.observed.contains_key(&intent_slot) {
                if self.held_metadata_bytes(&intent_slot, 4096)? != intent { return Err(ReconcileError::Invariant("original relocation recovered exact intent")); }
            } else {
                self.create(&intent_slot, &intent)?;
                self.record.objects.push(self.describe_created(&intent_slot, "original_relocation_intent", &intent)?);
            }
            require_current_generation(self.root(true), generation, self.execution_deadline)?;
            self.verify_original_graph()?;
            let device = self.original_relocation_journal.as_mut().unwrap().device()?;
            self.require_held_original_approvals(sql.envelope(), &device)?;
            let mut journal = self.original_relocation_journal.take().unwrap();
            let completed = (|| -> Result<_> {
                let phase = journal.finish_witnessed_step(self.root(true), self.prefix_actual_member(&plan_slot)?, &pending.plan_bytes,
                    self.prefix_actual_member(&ready_slot)?, &pending.ready_bytes, self.prefix_actual_member(&native_slot)?, &native,
                    self.prefix_actual_member(&intent_slot)?, limits.max_storage_entries)?;
                crate::fault::checkpoint("unix_original_relocation_sqlafter_before_ordered");
                let bytes = phase.receipt_bytes()?.to_vec(); self.create(&receipt_slot, &bytes)?;
                self.record.objects.push(self.describe_created(&receipt_slot, "ordered_receipt", &bytes)?);
                self.observe_forwarded_native()?;
                phase.finish(&self.created[&receipt_slot]).map_err(Into::into)
            })();
            let actual = match completed { Ok(actual) => actual,
                Err(error) => { self.original_relocation_journal = Some(journal); return Err(error); } };
            self.record.rows = actual.rows; self.record.root = actual.root; self.record.turns = turn + 1;
            let actual = match journal.into_completed() { Ok(journal) => journal,
                Err((error, journal)) => { self.original_relocation_journal = Some(journal); return Err(error.into()); } };
            self.journal = Some(actual);
            let bytes = self.created[&receipt_slot].read_bounded()?;
            let acknowledgement = RelocationCreatorAck { receipt: self.describe_created(&receipt_slot, "ordered_receipt", &bytes)? };
            crate::fault::checkpoint("unix_original_relocation_ordered_before_progress");
            self.publish_relocation_progress(&pending.plan, &pending.plan_bytes, &pending.ready, &pending.ready_bytes, &native, acknowledgement)?;
            crate::fault::checkpoint("unix_original_relocation_progress_before_close");
            self.poisoned = false; self.verify()
        })();
        if let Err(error) = result {
            self.original_relocation = Some(pending);
            return Err(UnixGenerationReacquireFailure { error, original: Some(self), original_close: None });
        }
        self.apply_received_original_page(&request, limits)
    }

    fn verify_relocation_listings(&self, plan: &RelocationPlan, ready: &RelocationReady, after: bool) -> Result<()> {
        let mut expected = if after { ready.after_listings.clone() } else { ready.before_listings.clone() };
        let root = expected.iter_mut().find(|entry| entry.data && entry.parent.is_empty())
            .ok_or(ReconcileError::Invariant("original relocation complete data root listing"))?;
        for object in &self.record.objects {
            if object.role != "original_relocation_plan" && plan.additional.iter().any(|future|
                future.role == object.role && future.path == object.path) { root.children.push(object.path.clone()); }
        }
        root.children.sort();
        if expected != self.durable_original_listings()? {
            return Err(ReconcileError::Invariant("original relocation complete actual directory listing differs"));
        }
        Ok(())
    }

    pub(in crate::unix_node_archive::reacquire) fn apply_original_relocation_step(&mut self,
        request: &ContentId, limits: &sync_extend_core_model::limits::LocalLimits) -> Result<()> {
        limits.validate()?; self.verify()?;
        if self.pending_forwarded.is_some() || self.original_recovery.is_some() || self.original_resume_plan.is_some()
            || self.original_pending_journal.is_some() || self.original_prefix.is_some() || self.original_prefix_plan_only.is_some()
            || self.original_prefix_journal.is_some() || self.original_subtree.is_some() || self.original_subtree_plan_only.is_some()
            || self.original_subtree_journal.is_some() || self.original_relocation.is_some() || self.original_relocation_journal.is_some()
            || self.original_compact.is_some() || self.original_compact_journal.is_some() || self.original_compact_plan_only.is_some() {
            return Err(ReconcileError::Invariant("original relocation excludes other pending protocols"));
        }
        let envelope = self.journal.as_mut().expect("same actual relocation Journal").original_retained_envelope(request)?;
        self.require_original_approvals(&envelope)?;
        let prepared = self.journal.as_mut().unwrap().prepare_received_original_relocation(request,
            &envelope.source.public_key, limits.max_storage_entries)?;
        let sql = prepared.description()?;
        let source = Slot { data: false, parts: sql.source().path.as_str().split('/').map(str::to_owned).collect() };
        let destination = match sql.kind() {
            OriginalUnixRelocationKind::Rename => Slot { data: false,
                parts: sql.target().ok_or(ReconcileError::Invariant("original relocation target"))?.as_str().split('/').map(str::to_owned).collect() },
            OriginalUnixRelocationKind::Delete => Slot::new(false, &[".sync-extend",
                &format!("unix-retained-{}-{}.bin", self.record.generation, self.record.turns)]),
        };
        let specifications = [("plan", "original_relocation_plan", LIMIT as u64),
            ("ready", "original_relocation_ready", LIMIT as u64), ("native", "original_relocation_native", LIMIT as u64),
            ("intent", "original_relocation_intent", 4096), ("progress", "original_relocation_progress", 65536),
            ("ordered", "ordered_receipt", 65536)];
        let additional = specifications.into_iter().map(|(suffix, role, bytes)| budget::Object {
            role: role.into(), path: metadata_slot(self.record.generation, self.record.turns, suffix).parts.join("/"),
            original: self.record.data.clone(), parent: self.record.data.clone(), bytes, digest: None, projected_metadata: None,
        }).collect();
        let mut before = self.record.clone(); let mut listings = self.durable_original_listings()?;
        let plan_slot = metadata_slot(before.generation, before.turns, "plan");
        if let Some(saved) = &self.original_relocation_plan_only {
            let actual = self.prefix_metadata_object(&plan_slot, "original_relocation_plan", &saved.bytes)?;
            if self.held_metadata_bytes(&plan_slot, LIMIT)? != saved.bytes || saved.plan.request != *request
                || saved.plan.sql != prepared.description_bytes()? {
                return Err(ReconcileError::Invariant("original relocation exact plan-only actual signed projection"));
            }
            before.objects.retain(|object| !same(object, &actual).unwrap_or(false));
            listings.iter_mut().find(|entry| entry.data && entry.parent.is_empty()).unwrap().children.retain(|name| name != plan_slot.name());
            if !same(&before, &saved.plan.before)? || listings != saved.plan.listings {
                return Err(ReconcileError::Invariant("original relocation plan-only complete original before differs"));
            }
        }
        let plan = RelocationPlan { domain: PLAN.into(), predecessor: self.record_digest.clone(), request: request.clone(),
            bounds: caller_bounds(self.inspection, self.bounds, limits)?, before, sql: prepared.description_bytes()?,
            listings, source: (false, source.parts.clone()),
            destination: (false, destination.parts.clone()), additional };
        reserve_future(&plan)?;
        // Preflight both path arrangements, all six metadata creators, the one
        // SQL turn and the final frame before the first persistent creator.
        self.require_next_close_budget(&plan.before, &plan.additional, 1)?;
        let mut projected = plan.before.clone();
        let parent = parent_key(&projected, &destination)?.clone();
        let moved = projected.objects.iter_mut().find(|object| object.role == "work_file"
            && object.path == source.parts.join("/")).ok_or(ReconcileError::Invariant("original relocation source"))?;
        moved.path = destination.parts.join("/"); moved.parent = parent;
        self.require_next_close_budget(&projected, &plan.additional, 1)?;
        let encoded = signed(self.archive, &plan)?;
        if encoded.len() > LIMIT { return Err(ReconcileError::ResourceLimit("original relocation complete signed plan bound")); }
        self.verify_original_graph()?;
        let generation = plan.before.generation; let turn = plan.before.turns;
        let plan_slot = metadata_slot(generation, turn, "plan");
        let ready_slot = metadata_slot(generation, turn, "ready");
        self.poisoned = true;
        if let Some(saved) = &self.original_relocation_plan_only {
            if saved.bytes != encoded { return Err(ReconcileError::Invariant("original relocation exact deterministic resumed plan")); }
        } else {
            self.create(&plan_slot, &encoded)?;
            self.record.objects.push(self.describe_created(&plan_slot, "original_relocation_plan", &encoded)?);
        }
        let actual_plan = self.prefix_metadata_object(&plan_slot, "original_relocation_plan", &encoded)?;
        self.original_relocation_plan_only = None;
        crate::fault::checkpoint("unix_original_relocation_plan_durable_before_ready");
        let source_metadata = observed_metadata(self.observed.get(&source)
            .ok_or(ReconcileError::Invariant("original relocation actual existing source FD absent"))?)?;
        let ready = expected_ready(&plan, &ContentId::hash(&encoded), &actual_plan, source_metadata)?;
        validate_ready(&plan, &ready, &ContentId::hash(&encoded))?;
        let ready_bytes = signed(self.archive, &ready)?;
        if ready_bytes.len() > LIMIT { return Err(ReconcileError::ResourceLimit("original relocation complete signed ready bound")); }
        self.create(&ready_slot, &ready_bytes)?;
        self.record.objects.push(self.describe_created(&ready_slot, "original_relocation_ready", &ready_bytes)?);
        crate::fault::checkpoint("unix_original_relocation_ready_durable_before_effect");
        require_current_generation(self.root(true), generation, self.execution_deadline)?;
        self.require_original_description_membership()?; self.verify_original_graph()?;
        self.verify_relocation_listings(&plan, &ready, false)?;
        if !same(&native_graph(&self.record, &plan), &ready.before)? {
            return Err(ReconcileError::Invariant("original relocation exact live ready before graph"));
        }
        if observed_metadata(&self.observed[&source])? != ready.source_metadata {
            return Err(ReconcileError::Invariant("original relocation live full original native metadata differs"));
        }
        let actual = self.journal.as_mut().unwrap().observe_original_session()?;
        let device = self.journal.as_mut().unwrap().original_metadata_device()?;
        if actual.rows != *sql.before_rows() || actual.root != sql.before_manifest().root()? {
            return Err(ReconcileError::Invariant("original relocation actual complete SQL before differs"));
        }
        self.require_held_original_approvals(sql.envelope(), &device)?;
        self.relocate_held(&source, &destination)?;
        let metadata: Vec<_> = self.record.objects.iter().filter(|object| object.role != "original_relocation_plan"
            && plan.additional.iter().any(|future| future.role == object.role && future.path == object.path)).cloned().collect();
        self.record = ready.after.clone(); self.record.objects.extend(metadata);
        crate::fault::checkpoint("unix_original_relocation_effect_before_completion");
        self.sync_relocation_members(&source, &destination, &ready_slot)?;
        let native = self.complete_relocation_native(&plan, &encoded, &ready, &ready_bytes)?;
        crate::fault::checkpoint("unix_original_relocation_completion_durable_before_sql");
        let acknowledgement = self.complete_relocation_sql(prepared, &plan, &encoded, &ready_bytes, &native)?;
        crate::fault::checkpoint("unix_original_relocation_ordered_before_progress");
        self.publish_relocation_progress(&plan, &encoded, &ready, &ready_bytes, &native, acknowledgement)?;
        crate::fault::checkpoint("unix_original_relocation_progress_before_close");
        self.poisoned = false;
        self.verify()
    }

    fn sync_relocation_members(&self, source: &Slot, target: &Slot, ready: &Slot) -> Result<()> {
        let deadline = self.execution_deadline.ok_or(ReconcileError::Invariant("original relocation bounded sync deadline"))?;
        // Sync the same retained moved file and both original parent FDs,
        // including a root source whose last child has just moved away.
        self.observed.get(target).ok_or(ReconcileError::Invariant("original relocation sync target FD absent"))?
            .sync_original_and_parent_until(deadline)?;
        if source.parent().parts.is_empty() { self.root(false).sync_original_until(deadline)?; }
        else { self.directories.get(&source.parent()).ok_or(ReconcileError::Invariant("original relocation sync source parent FD absent"))?
            .sync_original_until(deadline)?; }
        match (self.created.get(ready), self.observed.get(ready)) {
            (Some(file), None) => file.sync_original_and_parent_until(deadline)?,
            (None, Some(file)) => file.sync_original_and_parent_until(deadline)?,
            (None, None) => return Err(ReconcileError::Invariant("original relocation sync ready FD absent")),
            (Some(_), Some(_)) => return Err(ReconcileError::Invariant("original relocation sync ready FD custody ambiguous")),
        }
        self.check_execution()
    }

    fn complete_relocation_native(&mut self, plan: &RelocationPlan, plan_bytes: &[u8], ready: &RelocationReady,
        ready_bytes: &[u8]) -> Result<Vec<u8>> {
        self.check_execution()?; self.verify_original_graph()?;
        self.verify_relocation_listings(plan, ready, true)?;
        if !same(&native_graph(&self.record, plan), &ready.after)? {
            return Err(ReconcileError::Invariant("original relocation complete actual native after graph"));
        }
        let sql = validate_plan(plan)?;
        self.manifest = sql.after_manifest().clone(); self.observe_forwarded_native()?;
        let ready_slot = metadata_slot(plan.before.generation, plan.before.turns, "ready");
        let target = work(&plan.destination)?;
        let relocated_metadata = observed_metadata(self.observed.get(&target)
            .ok_or(ReconcileError::Invariant("original relocation actual relocated FD absent"))?)?;
        if !same_relocated_metadata(&ready.source_metadata, &relocated_metadata) {
            return Err(ReconcileError::Invariant("original relocation unchanged full native metadata except lawful rename ctime"));
        }
        let native = RelocationNative { domain: NATIVE.into(), plan: ContentId::hash(plan_bytes), ready: ContentId::hash(ready_bytes),
            ready_member: self.prefix_metadata_object(&ready_slot, "original_relocation_ready", ready_bytes)?,
            before_rows: sql.before_rows().clone(), after_rows: sql.after_rows().clone(), graph: graph_digest(&ready.after)?, relocated_metadata };
        let encoded = signed(self.archive, &native)?;
        if encoded.len() > LIMIT { return Err(ReconcileError::ResourceLimit("original relocation signed native completion bound")); }
        let slot = metadata_slot(plan.before.generation, plan.before.turns, "native");
        self.create(&slot, &encoded)?;
        self.record.objects.push(self.describe_created(&slot, "original_relocation_native", &encoded)?);
        Ok(encoded)
    }

    fn complete_relocation_sql(&mut self, prepared: sync_extend_journal::PreparedOriginalUnixRelocation,
        plan: &RelocationPlan, plan_bytes: &[u8], ready: &[u8], native: &[u8]) -> Result<RelocationCreatorAck> {
        let sql = validate_plan(plan)?;
        let generation = plan.before.generation; let turn = plan.before.turns;
        let plan_slot = metadata_slot(generation, turn, "plan"); let ready_slot = metadata_slot(generation, turn, "ready");
        let native_slot = metadata_slot(generation, turn, "native"); let intent_slot = metadata_slot(generation, turn, "intent");
        let receipt_slot = metadata_slot(generation, turn, "ordered");
        require_current_generation(self.root(true), generation, self.execution_deadline)?;
        self.verify_original_graph()?;
        let device = self.journal.as_mut().unwrap().original_metadata_device()?;
        self.require_held_original_approvals(sql.envelope(), &device)?;
        let intent = sql.witnessed_intent_bytes(plan_bytes, ready, native)?;
        self.create(&intent_slot, &intent)?;
        self.record.objects.push(self.describe_created(&intent_slot, "original_relocation_intent", &intent)?);
        let mut journal = self.journal.take().expect("same actual relocation SQL owner");
        let result = (|| -> Result<_> {
            let phase = journal.commit_received_original_relocation(prepared, self.root(true),
                self.prefix_actual_member(&plan_slot)?, plan_bytes, self.prefix_actual_member(&ready_slot)?, ready,
                self.prefix_actual_member(&native_slot)?, native, self.prefix_actual_member(&intent_slot)?)?;
            crate::fault::checkpoint("unix_original_relocation_sqlafter_before_ordered");
            let bytes = phase.receipt_bytes()?.to_vec(); self.create(&receipt_slot, &bytes)?;
            self.record.objects.push(self.describe_created(&receipt_slot, "ordered_receipt", &bytes)?);
            self.observe_forwarded_native()?;
            // ACK proves this exact actual ordered creator was synced and
            // accepted by the retained original Journal before progress exists.
            phase.finish(&self.created[&receipt_slot]).map_err(Into::into)
        })();
        self.journal = Some(journal);
        let actual = result?;
        self.record.rows = actual.rows; self.record.root = actual.root; self.record.turns = plan.before.turns + 1;
        let bytes = self.created[&receipt_slot].read_bounded()?;
        Ok(RelocationCreatorAck { receipt: self.describe_created(&receipt_slot, "ordered_receipt", &bytes)? })
    }

    fn publish_relocation_progress(&mut self, plan: &RelocationPlan, plan_bytes: &[u8], ready: &RelocationReady,
        ready_bytes: &[u8], native_bytes: &[u8], acknowledgement: RelocationCreatorAck) -> Result<()> {
        self.verify_original_graph()?; self.verify_relocation_listings(plan, ready, true)?;
        require_current_generation(self.root(true), plan.before.generation, self.execution_deadline)?;
        let native: RelocationNative = authenticated(self.archive, native_bytes)?;
        let ready_slot = metadata_slot(plan.before.generation, plan.before.turns, "ready");
        let native_slot = metadata_slot(plan.before.generation, plan.before.turns, "native");
        let receipt_slot = metadata_slot(plan.before.generation, plan.before.turns, "ordered");
        if self.held_metadata_bytes(&ready_slot, LIMIT)? != ready_bytes
            || self.held_metadata_bytes(&native_slot, LIMIT)? != native_bytes || native.domain != NATIVE
            || native.plan != ContentId::hash(plan_bytes) || native.ready != ContentId::hash(ready_bytes)
            || !same(&native.ready_member, &self.prefix_metadata_object(&ready_slot, "original_relocation_ready", ready_bytes)?)?
            || native.graph != graph_digest(&native_graph(&self.record, plan))?
            || observed_metadata(&self.observed[&work(&plan.destination)?])? != native.relocated_metadata {
            return Err(ReconcileError::Invariant("original relocation progress requires same actual ready/native custody"));
        }
        let sql = validate_plan(plan)?;
        if self.journal.as_mut().ok_or(ReconcileError::Invariant("original relocation progress actual acknowledged Journal"))?
            .observe_received_original_materialized(sql.envelope())? != *sql.after_manifest()
            || self.record.rows != *sql.after_rows() || self.record.root != sql.after_manifest().root()?
            || self.record.turns != plan.before.turns + 1 {
            return Err(ReconcileError::Invariant("original relocation progress complete SQL after/turn"));
        }
        let device = self.journal.as_mut().unwrap().original_metadata_device()?;
        self.require_held_original_approvals(sql.envelope(), &device)?;
        let creator = self.created.get(&receipt_slot)
            .ok_or(ReconcileError::Invariant("original relocation progress requires actual just-ACKed ordered creator"))?;
        let receipt_bytes = creator.read_bounded()?;
        let actual_receipt = self.describe_created(&receipt_slot, "ordered_receipt", &receipt_bytes)?;
        if !same(&actual_receipt, &acknowledgement.receipt)? {
            return Err(ReconcileError::Invariant("original relocation acknowledgement original ordered inode differs"));
        }
        let progress = RelocationProgress { domain: PROGRESS.into(), plan: ContentId::hash(plan_bytes),
            ready: ContentId::hash(ready_bytes), native: ContentId::hash(native_bytes), receipt: actual_receipt };
        let bytes = signed(self.archive, &progress)?;
        if bytes.len() > 65536 { return Err(ReconcileError::ResourceLimit("original relocation progress signed byte bound")); }
        let slot = metadata_slot(plan.before.generation, plan.before.turns, "progress");
        self.create(&slot, &bytes)?;
        self.record.objects.push(self.describe_created(&slot, "original_relocation_progress", &bytes)?);
        self.created[&slot].verify()?; self.check_execution()
    }
}

pub(in crate::unix_node_archive::reacquire) fn verify_relocation_lineage(archive: &VerifiedNodeStateArchive,
    current: &budget::Record, prior: &budget::Record, predecessor: &ContentId,
    ordered: &sync_extend_journal::OriginalUnixTransitionRecord, global_turn: u32,
    read: &impl Fn(&Slot, usize) -> Result<Vec<u8>>) -> Result<()> {
    let sync_extend_journal::OriginalUnixTransitionInput::OriginalReceivedRelocationV1 {
        request, expected, root, plan, ready, native } = &ordered.input else {
        return Err(ReconcileError::Invariant("original relocation explicit historical signature domain"));
    };
    let objects: Vec<_> = current.objects.iter().filter(|object| object.role == "original_relocation_plan"
        && object.digest.as_ref() == Some(plan)).collect();
    if objects.len() != 1 { return Err(ReconcileError::Invariant("original relocation unique actual historical parent plan")); }
    let first_bytes = read(&Slot::new(true, &[&objects[0].path]), LIMIT)?;
    let p: RelocationPlan = authenticated(archive, &first_bytes)?;
    let generation = p.before.generation;
    let get = |suffix, role: &str, digest: Option<&ContentId>, maximum| -> Result<(budget::Object, Vec<u8>)> {
        let slot = metadata_slot(generation, global_turn, suffix);
        let members: Vec<_> = current.objects.iter().filter(|object| object.role == role && object.path == slot.parts.join("/")).collect();
        if members.len() != 1 { return Err(ReconcileError::Invariant("original relocation exact historical member role/slot")); }
        let bytes = read(&slot, maximum)?; let observed = ContentId::hash(&bytes);
        if members[0].bytes != bytes.len() as u64 || members[0].digest.as_ref() != Some(&observed)
            || digest.is_some_and(|expected| *expected != observed) {
            return Err(ReconcileError::Invariant("original relocation exact actual historical bytes"));
        }
        Ok((members[0].clone(), bytes))
    };
    let (_, plan_bytes) = get("plan", "original_relocation_plan", Some(plan), LIMIT)?;
    let (ready_object, ready_bytes) = get("ready", "original_relocation_ready", Some(ready), LIMIT)?;
    let (_, native_bytes) = get("native", "original_relocation_native", Some(native), LIMIT)?;
    let (_, progress_bytes) = get("progress", "original_relocation_progress", None, 65536)?;
    let (receipt_object, receipt_bytes) = get("ordered", "ordered_receipt", None, 65536)?;
    let r: RelocationReady = authenticated(archive, &ready_bytes)?;
    let n: RelocationNative = authenticated(archive, &native_bytes)?;
    let progress: RelocationProgress = authenticated(archive, &progress_bytes)?;
    validate_ready(&p, &r, plan)?;
    let sql = validate_plan(&p)?;
    sql.verify_transition(ordered, &plan_bytes, &ready_bytes, &native_bytes)?;
    if plan_bytes != first_bytes || !same(&p.before, prior)? || p.predecessor != *predecessor || p.request != *request
        || p.before.turns != global_turn || ordered.turn != sql.turn() || n.domain != NATIVE
        || n.plan != *plan || n.ready != *ready || n.before_rows != *sql.before_rows() || n.after_rows != *sql.after_rows()
        || n.graph != graph_digest(&r.after)? || !same(&n.ready_member, &ready_object)?
        || !same_relocated_metadata(&r.source_metadata, &n.relocated_metadata)
        || *expected != sql.before_manifest().root()? || *root != sql.after_manifest().root()?
        || progress.domain != PROGRESS || progress.plan != *plan || progress.ready != *ready || progress.native != *native
        || !same(&progress.receipt, &receipt_object)? || receipt_bytes != serde_json::to_vec(ordered)? {
        return Err(ReconcileError::Invariant("original relocation historical complete SQL/native/creator-progress lineage"));
    }
    Ok(())
}
