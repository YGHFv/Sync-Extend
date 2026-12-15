//! Original complete distinct-file page. All N work creators precede one group
//! ready. This module never falls through to singleton or forwarded execution.
use super::*;
use sync_extend_core_model::{Change, EntryKind};
use sync_extend_journal::{OriginalUnixPrefixDescription, PreparedOriginalUnixPrefix};

const PLAN: &str = "sync-extend.original-prefix-plan.v4";
const READY: &str = "sync-extend.original-prefix-ready.v4";
const NATIVE: &str = "sync-extend.original-prefix-native.v4";
const PROGRESS: &str = "sync-extend.original-prefix-ordered.v4";

pub(in crate::unix_node_archive::reacquire) struct PendingPrefixDescription {
    plan: GroupPlan, plan_bytes: Vec<u8>, ready: GroupReady, ready_bytes: Vec<u8>,
    completed: usize, native_index: usize,
}
pub(in crate::unix_node_archive::reacquire) struct PrefixPlanOnly { plan: GroupPlan, bytes: Vec<u8> }

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Member {
    pub(super) staging: (bool, Vec<String>), pub(super) target: (bool, Vec<String>),
    pub(super) replacing: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupPlan {
    domain: String, predecessor: ContentId, request: ContentId, bounds: ContentId,
    before: budget::Record, sql: Vec<u8>, members: Vec<Member>,
    listings: Vec<Listing>, additional: Vec<budget::Object>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupReady {
    domain: String, plan: ContentId, graphs: Vec<budget::Record>, listings: Vec<Vec<Listing>>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StepNative {
    domain: String, plan: ContentId, ready: ContentId, index: u32,
    before: ContentId, after: ContentId, graph: ContentId, ready_member: budget::Object,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StepProgress {
    domain: String, plan: ContentId, ready: ContentId, native: ContentId, index: u32,
    receipt: budget::Object,
}

/// An actual original owner and its complete prepared prefix. No Deserialize,
/// path reopen, arbitrary index setter or generic writer is available.
pub struct PreparedOriginalPrefixNative<'a, 'n> {
    node: Option<ReacquiredOriginalUnixNode<'a, 'n>>,
    prefix: PreparedOriginalUnixPrefix,
    plan: Vec<u8>,
    ready: Vec<u8>,
    limits: sync_extend_core_model::limits::LocalLimits,
    next: usize,
}

impl PreparedOriginalPrefixNative<'_, '_> {
    /// Internal read-only v4-to-v6 graph adapter. No consumer/writer dispatch
    /// calls this in the first slice, and v4 admission/limits remain exact.
    pub(super) fn describe_compact_readonly(&self) -> Result<super::compact::ReadonlyCompactPrefix> {
        let node = self.node.as_ref().ok_or(ReconcileError::Invariant("compact same retained original owner absent"))?;
        node.check_execution()?;
        let plan:GroupPlan = authenticated(node.archive,&self.plan)?;
        let ready:GroupReady = authenticated(node.archive,&self.ready)?;
        validate_ready(&plan,&self.plan,&ready)?;
        let sql = validate_plan(&plan)?;
        let frontiers = (0..=sql.operations()).map(|index|
            Ok((sql.rows(index)?.clone(),sql.manifest(index)?.root()?))).collect::<Result<Vec<_>>>()?;
        super::compact::ReadonlyCompactPrefix::from_observed_parts(plan.request,plan.predecessor,plan.bounds,
            plan.before.turns,ready.graphs[0].clone(),ready.listings[0].clone(),plan.members,frontiers,
            || node.check_execution())
    }
}

fn group_slot(generation: u32, first: u32, suffix: &str) -> Slot {
    Slot::new(true, &[&format!("unix-original-prefix-{generation}-{first}.{suffix}.v4")])
}
fn step_slot(generation: u32, turn: u32, suffix: &str) -> Slot {
    if suffix == "ordered" { Slot::new(true, &[&format!("unix-ordered-{generation}-{turn}.receipt")]) }
    else { Slot::new(true, &[&format!("unix-original-prefix-{generation}-{turn}.{suffix}.v4")]) }
}
fn work_slot(parts: &(bool, Vec<String>)) -> Slot { Slot { data: parts.0, parts: parts.1.clone() } }
fn equal<T: Serialize>(a: &T, b: &T) -> Result<bool> { Ok(serde_json::to_vec(a)? == serde_json::to_vec(b)?) }
fn native_graph(record: &budget::Record, plan: &GroupPlan) -> budget::Record {
    let mut graph = record.clone();
    graph.objects.retain(|o| !plan.additional.iter().any(|future| future.path == o.path && future.role == o.role
        && matches!(o.role.as_str(), "original_prefix_ready" | "original_prefix_native" | "original_prefix_intent"
            | "original_prefix_progress" | "ordered_receipt")));
    // SQL metadata changes are bound separately to Q[k]; native G[k] holds only
    // the before rows/root/turn header plus the exact native membership.
    graph.rows = plan.before.rows.clone(); graph.root = plan.before.root.clone(); graph.turns = plan.before.turns;
    graph
}
fn graph_digest(graph: &budget::Record) -> Result<ContentId> { Ok(ContentId::hash(&serde_json::to_vec(graph)?)) }

fn validate_plan(plan: &GroupPlan) -> Result<OriginalUnixPrefixDescription> {
    let sql = OriginalUnixPrefixDescription::decode(&plan.sql)?;
    if plan.domain != PLAN || sql.request()? != plan.request || sql.operations() != plan.members.len()
        || plan.before.rows != *sql.rows(0)? || plan.before.root != sql.manifest(0)?.root()?
        || sql.first_turn() != 0 || plan.before.pending_forwarded.is_some()
        || plan.before.turns.checked_add(sql.operations() as u32).is_none_or(|turn| turn > 128) {
        return Err(ReconcileError::Invariant("original prefix complete signed parent SQL binding"));
    }
    let keys: Vec<_> = std::iter::once(&plan.before.namespace).chain(std::iter::once(&plan.before.data))
        .chain(plan.before.database.iter()).map(|key| { let k = key.described(); (k.device, k.inode, k.uid) }).collect();
    if keys.as_slice() != sql.keys().as_slice() {
        return Err(ReconcileError::Invariant("original prefix seven original SQL keys"));
    }
    validate_inventory_listings(&plan.before, &plan.listings)?;
    let mut paths = std::collections::BTreeSet::new();
    for (i, member) in plan.members.iter().enumerate() {
        let stage = work_slot(&member.staging); let target = work_slot(&member.target);
        let Change::Put { entry } = &sql.envelope().signed_page.page.operations[i].operation.payload.change else {
            return Err(ReconcileError::Invariant("original prefix parent file Put"));
        };
        if stage.data || target.data || stage.parts != [".sync-extend".to_string(),
            format!("unix-retained-prefix-{}-{}-{i}.bin", plan.before.generation, plan.before.turns)]
            || target.parts.join("/") != entry.path.as_str() || !paths.insert(stage.clone()) || !paths.insert(target.clone())
            || member.replacing != sql.manifest(0)?.entries.contains_key(&entry.entry_id)
            || plan.listings.iter().find(|l| !l.data && l.parent == stage.parent().parts)
                .is_none_or(|l| l.children.iter().any(|child| child == stage.name())) {
            return Err(ReconcileError::Invariant("original prefix exact distinct original work slots/absence"));
        }
        if !member.replacing && plan.listings.iter().find(|l| !l.data && l.parent == target.parent().parts)
            .is_none_or(|l| l.children.iter().any(|child| child == target.name())) {
            return Err(ReconcileError::Invariant("original prefix create full parent absence"));
        }
    }
    let expected_metadata = 2usize.checked_add(sql.operations().checked_mul(4)
        .ok_or(ReconcileError::ResourceLimit("original prefix future member overflow"))?)
        .ok_or(ReconcileError::ResourceLimit("original prefix future member overflow"))?;
    if plan.additional.len() != expected_metadata + sql.operations() {
        return Err(ReconcileError::Invariant("original prefix complete future reservation count"));
    }
    for (role, slot, maximum) in std::iter::once(("original_prefix_plan", group_slot(plan.before.generation, plan.before.turns, "plan"), LIMIT as u64))
        .chain(std::iter::once(("original_prefix_ready", group_slot(plan.before.generation, plan.before.turns, "ready"), LIMIT as u64)))
        .chain((0..sql.operations()).flat_map(|i| {
            let turn = plan.before.turns + i as u32;
            [("original_prefix_native", step_slot(plan.before.generation, turn, "native"), LIMIT as u64),
             ("original_prefix_intent", step_slot(plan.before.generation, turn, "intent"), 4096),
             ("original_prefix_progress", step_slot(plan.before.generation, turn, "progress"), LIMIT as u64),
             ("ordered_receipt", step_slot(plan.before.generation, turn, "ordered"), 65536)]
        })) {
        if plan.additional.iter().filter(|o| o.role == role && o.path == slot.parts.join("/") && o.bytes == maximum).count() != 1
            || plan.listings.iter().find(|l| l.data && l.parent.is_empty())
                .is_none_or(|l| l.children.iter().any(|child| child == slot.name())) {
            return Err(ReconcileError::Invariant("original prefix exact metadata reservation/absence"));
        }
    }
    // A local signature authenticates the entire reservation; it does not make
    // arbitrary future roles, duplicate paths or different work layouts valid.
    let reservation = |role: &str, name: Slot, bytes: u64, digest: Option<ContentId>| budget::Object {
        role: role.into(), path: name.parts.join("/"), original: plan.before.data.clone(), parent: plan.before.data.clone(),
        bytes, digest, projected_metadata: if name.data { None } else { Some(budget::future_metadata()) },
    };
    let mut expected = vec![
        reservation("original_prefix_plan", group_slot(plan.before.generation, plan.before.turns, "plan"), LIMIT as u64, None),
        reservation("original_prefix_ready", group_slot(plan.before.generation, plan.before.turns, "ready"), LIMIT as u64, None),
    ];
    for (i, member) in plan.members.iter().enumerate() {
        let Change::Put { entry } = &sql.envelope().signed_page.page.operations[i].operation.payload.change else { unreachable!() };
        let content = entry.content.as_ref().ok_or(ReconcileError::Invariant("original prefix full file descriptor"))?;
        let turn = plan.before.turns + i as u32;
        expected.extend([
            reservation("work_file", work_slot(&member.staging), content.length, Some(content.content_id.clone())),
            reservation("original_prefix_native", step_slot(plan.before.generation, turn, "native"), LIMIT as u64, None),
            reservation("original_prefix_intent", step_slot(plan.before.generation, turn, "intent"), 4096, None),
            reservation("ordered_receipt", step_slot(plan.before.generation, turn, "ordered"), 65536, None),
            reservation("original_prefix_progress", step_slot(plan.before.generation, turn, "progress"), LIMIT as u64, None),
        ]);
    }
    if !equal(&expected, &plan.additional)? {
        return Err(ReconcileError::Invariant("original prefix deterministic complete future reservation"));
    }
    Ok(sql)
}

pub(super) fn next_graph(graph: &budget::Record, member: &Member) -> Result<budget::Record> {
    let stage = work_slot(&member.staging); let target = work_slot(&member.target);
    let mut next = graph.clone();
    let staged = next.objects.iter().find(|o| o.role == "work_file" && o.path == stage.parts.join("/"))
        .ok_or(ReconcileError::Invariant("original prefix actual staged member missing"))?.clone();
    let target_parent = if target.parts.len() == 1 { next.worktree.clone() } else {
        next.objects.iter().find(|o| o.role == "work_directory" && o.path == target.parent().parts.join("/"))
            .ok_or(ReconcileError::Invariant("original prefix actual target parent absent"))?.original.clone()
    };
    if member.replacing {
        let old = next.objects.iter_mut().find(|o| o.role == "work_file" && o.path == target.parts.join("/"))
            .ok_or(ReconcileError::Invariant("original prefix actual old target absent"))?;
        if old.original == staged.original { return Err(ReconcileError::Invariant("original prefix distinct exchange actual inodes")); }
        old.path = stage.parts.join("/"); old.parent = staged.parent.clone();
    } else if next.objects.iter().any(|o| slot(o).ok().as_ref() == Some(&target)) {
        return Err(ReconcileError::Invariant("original prefix absent destination occupied"));
    }
    let new = next.objects.iter_mut().find(|o| o.role == "work_file" && o.original == staged.original)
        .ok_or(ReconcileError::Invariant("original prefix same staged actual inode"))?;
    new.path = target.parts.join("/"); new.parent = target_parent;
    Ok(next)
}

fn validate_ready(plan: &GroupPlan, encoded_plan: &[u8], ready: &GroupReady) -> Result<()> {
    let sql = validate_plan(plan)?;
    if ready.domain != READY || ready.plan != ContentId::hash(encoded_plan)
        || ready.graphs.len() != sql.operations() + 1 || ready.listings.len() != ready.graphs.len() {
        return Err(ReconcileError::Invariant("original prefix N+1 exact ready frontiers"));
    }
    let first = &ready.graphs[0];
    let mut expected = plan.before.clone();
    let name = group_slot(plan.before.generation, plan.before.turns, "plan").parts.join("/");
    let actual_plan = first.objects.iter().find(|o| o.role == "original_prefix_plan" && o.path == name
        && o.digest.as_ref() == Some(&ready.plan) && o.bytes == encoded_plan.len() as u64
        && o.parent == plan.before.data && o.projected_metadata.is_none())
        .ok_or(ReconcileError::Invariant("original prefix actual signed plan descriptor"))?;
    expected.objects.push(actual_plan.clone());
    let mut identities = std::collections::BTreeSet::new();
    for (index, member) in plan.members.iter().enumerate() {
        let name = work_slot(&member.staging).parts.join("/");
        let staged = first.objects.iter().find(|o| o.role == "work_file" && o.path == name)
            .ok_or(ReconcileError::Invariant("original prefix allN actual prepared inodes"))?;
        let Change::Put { entry } = &sql.envelope().signed_page.page.operations[index].operation.payload.change else { unreachable!() };
        let content = entry.content.as_ref().ok_or(ReconcileError::Invariant("original prefix full content descriptor"))?;
        let key = staged.original.described();
        let parent = plan.before.objects.iter().find(|o| o.role == "work_directory"
            && o.path == work_slot(&member.staging).parent().parts.join("/"))
            .ok_or(ReconcileError::Invariant("original prefix actual staging parent in before inventory"))?;
        if staged.bytes != content.length || staged.digest.as_ref() != Some(&content.content_id)
            || staged.parent != parent.original || !identities.insert((key.device, key.inode))
            || staged.original == actual_plan.original || staged.original == plan.before.namespace
            || staged.original == plan.before.data || staged.original == plan.before.worktree
            || plan.before.database.contains(&staged.original)
            || plan.before.objects.iter().any(|o| o.original == staged.original) {
            return Err(ReconcileError::Invariant("original prefix actual new content/inode separation"));
        }
        expected.objects.push(staged.clone());
    }
    if !equal(&expected, first)? { return Err(ReconcileError::Invariant("original prefix unchanged complete prepared graph")); }
    let mut expected_listings = plan.listings.clone();
    expected_listings.iter_mut().find(|l| l.data && l.parent.is_empty())
        .ok_or(ReconcileError::Invariant("original prefix initial complete data listing"))?.children
        .push(group_slot(plan.before.generation, plan.before.turns, "plan").name().into());
    for member in &plan.members {
        let stage = work_slot(&member.staging);
        expected_listings.iter_mut().find(|l| !l.data && l.parent == stage.parent().parts)
            .ok_or(ReconcileError::Invariant("original prefix initial complete staging listing"))?.children.push(stage.name().into());
    }
    for listing in &mut expected_listings { listing.children.sort(); }
    for i in 0..ready.graphs.len() {
        validate_inventory_listings(&ready.graphs[i], &ready.listings[i])?;
        if i > 0 {
            let member = &plan.members[i - 1];
            if !member.replacing {
                let stage = work_slot(&member.staging); let target = work_slot(&member.target);
                expected_listings.iter_mut().find(|l| !l.data && l.parent == stage.parent().parts)
                    .ok_or(ReconcileError::Invariant("original prefix exact staging listing"))?.children.retain(|name| name != stage.name());
                let names = &mut expected_listings.iter_mut().find(|l| !l.data && l.parent == target.parent().parts)
                    .ok_or(ReconcileError::Invariant("original prefix exact target listing"))?.children;
                names.push(target.name().into()); names.sort();
            }
        }
        if expected_listings != ready.listings[i] {
            return Err(ReconcileError::Invariant("original prefix deterministic N+1 complete directory listings"));
        }
        if i > 0 && !equal(&next_graph(&ready.graphs[i - 1], &plan.members[i - 1])?, &ready.graphs[i])? {
            return Err(ReconcileError::Invariant("original prefix deterministic ordered native frontier"));
        }
    }
    Ok(())
}

impl<'a, 'n> ReacquiredOriginalUnixNode<'a, 'n> {
    // Size every path arrangement, not only G[0]. A long destination can make
    // a later close/ready larger even though the same original inode is moved.
    // These descriptive clones cannot authorize or perform a native effect.
    fn reserve_prefix_group(&self, plan: &GroupPlan) -> Result<()> {
        let sql = validate_plan(plan)?;
        let n = sql.operations();
        let mut before = plan.before.clone();
        let mut additional = plan.additional.clone();
        // Planned metadata has no content yet. Its eventual fixed-width digest
        // must nevertheless be reserved before any creator, rather than sized
        // as JSON null and discovered only at the final close.
        for object in &mut additional {
            if object.digest.is_none() { object.digest = Some(ContentId::hash(&[])); }
        }
        let maximum = budget::Key::observed(UnixProtectedArtifactKey { device: u64::MAX, inode: u64::MAX, uid: u32::MAX });
        let mut largest_ready = 0usize;
        for index in 0..=n {
            self.check_execution()?;
            self.require_next_close_budget(&before, &additional, n as u32)?;
            let mut future = before.clone(); future.objects.extend(additional.clone());
            for object in &mut future.objects {
                object.original = maximum.clone(); object.parent = maximum.clone();
                if object.role == "work_file" { object.projected_metadata = Some(budget::future_metadata()); }
            }
            let inventory = serde_json::to_vec(&future)?.len();
            // Every directory is itself inventoried. Twice each JSON path plus
            // fixed parent/name overhead bounds its listing and its member's
            // listing; fourfold outer signed-byte expansion is charged below.
            let names = future.objects.iter().try_fold(1024usize, |sum, object| {
                sum.checked_add(serde_json::to_vec(&object.path).map_err(ReconcileError::from)?.len()
                    .saturating_mul(2).saturating_add(256))
                    .ok_or(ReconcileError::ResourceLimit("original prefix future listings size"))
            })?;
            largest_ready = largest_ready.max(inventory.checked_add(names)
                .ok_or(ReconcileError::ResourceLimit("original prefix future ready size"))?);
            if let Some(member) = plan.members.get(index) {
                let stage = work_slot(&member.staging).parts.join("/");
                let target = work_slot(&member.target).parts.join("/");
                if member.replacing {
                    let old = before.objects.iter_mut().find(|o| o.role == "work_file" && o.path == target)
                        .ok_or(ReconcileError::Invariant("original prefix reservation existing target"))?;
                    old.path = stage.clone(); old.parent = maximum.clone();
                }
                let new = additional.iter_mut().find(|o| o.role == "work_file" && o.path == stage)
                    .ok_or(ReconcileError::Invariant("original prefix reservation staged member"))?;
                new.path = target; new.parent = maximum.clone();
            }
        }
        if largest_ready.checked_mul(n + 1).and_then(|bytes| bytes.checked_mul(4))
            .and_then(|bytes| bytes.checked_add(4096)).is_none_or(|bytes| bytes > LIMIT) {
            return Err(ReconcileError::ResourceLimit("original prefix N+1 complete signed ready bound before creators"));
        }
        Ok(())
    }
    /// Admit the full suffix and reserve the whole pipeline before the first
    /// staging creator. Errors retain the same actual owner and poison state.
    pub fn prepare_received_original_prefix_native(mut self, request: &ContentId,
        limits: &sync_extend_core_model::limits::LocalLimits)
        -> std::result::Result<PreparedOriginalPrefixNative<'a, 'n>, UnixGenerationReacquireFailure<'a, 'n>> {
        let result = (|| -> Result<_> {
            limits.validate()?; self.verify()?;
            if self.pending_forwarded.is_some() || self.original_recovery.is_some()
                || self.original_resume_plan.is_some() || self.original_pending_journal.is_some()
                || self.original_prefix.is_some() || self.original_prefix_journal.is_some()
                || self.original_subtree.is_some() || self.original_subtree_journal.is_some() || self.original_subtree_plan_only.is_some()
                || self.original_compact.is_some() || self.original_compact_journal.is_some() || self.original_compact_plan_only.is_some() {
                return Err(ReconcileError::Invariant("original prefix excludes other pending domains"));
            }
            let envelope = self.journal.as_mut().expect("same actual Journal").original_retained_envelope(request)?;
            self.require_original_approvals(&envelope)?;
            let prefix = self.journal.as_mut().unwrap().prepare_received_original_prefix(request,
                &envelope.source.public_key, limits.max_storage_entries)?;
            let sql = prefix.description()?;
            if sql.first_turn() != 0 {
                return Err(ReconcileError::Invariant("original prefix requires a freshly reacquired closed generation before the complete page"));
            }
            let n = sql.operations();
            let generation = self.record.generation; let first = self.record.turns;
            let plan_slot = group_slot(generation, first, "plan");
            let ready_slot = group_slot(generation, first, "ready");
            let mut before = self.record.clone();
            let mut before_listings = self.durable_original_listings()?;
            if let Some(saved) = self.original_prefix_plan_only.as_ref() {
                let file = self.observed.get(&plan_slot).ok_or(ReconcileError::Invariant("original prefix plan-only actual descriptor"))?;
                if read_observed(file, self.execution_deadline)? != saved.bytes
                    || saved.plan.sql != prefix.description_bytes() || saved.plan.request != *request {
                    return Err(ReconcileError::Invariant("original prefix plan-only exact actual signed projection"));
                }
                let member = description_object(&plan_slot, "original_prefix_plan", file, &saved.bytes)?;
                before.objects.retain(|o| !equal(o, &member).unwrap_or(false));
                before_listings.iter_mut().find(|l| l.data && l.parent.is_empty()).unwrap().children.retain(|name| name != plan_slot.name());
                if !equal(&before, &saved.plan.before)? || before_listings != saved.plan.listings {
                    return Err(ReconcileError::Invariant("original prefix plan-only original before inventory/listings differ"));
                }
            }
            let future = budget::Key::observed(self.root(true).key()?);
            let object = |role: &str, name: &Slot, bytes: u64, digest: Option<ContentId>| budget::Object {
                role: role.into(), path: name.parts.join("/"), original: future.clone(), parent: future.clone(),
                bytes, digest, projected_metadata: if name.data { None } else { Some(budget::future_metadata()) } };
            let mut extra = vec![object("original_prefix_plan", &plan_slot, LIMIT as u64, None),
                object("original_prefix_ready", &ready_slot, LIMIT as u64, None)];
            let mut members = Vec::new(); let mut offered = 0u64; let mut chunks = 0usize;
            let mut content = Vec::new();
            // Complete offered-layout accounting precedes every CAS read.
            for signed in &envelope.signed_page.page.operations {
                let Change::Put { entry } = &signed.operation.payload.change else { unreachable!("typed whole-page admission") };
                let descriptor = entry.content.as_ref().ok_or(ReconcileError::Invariant("original prefix content"))?;
                offered = offered.checked_add(descriptor.length).ok_or(ReconcileError::ResourceLimit("original prefix offered bytes overflow"))?;
                chunks = chunks.checked_add(descriptor.chunks.len()).ok_or(ReconcileError::ResourceLimit("original prefix chunks overflow"))?;
                if descriptor.length == 0 || descriptor.length > limits.max_file_bytes.min(self.bounds.maximum_file_bytes).min(32 * 1024 * 1024)
                    || offered > limits.max_staging_bytes.min(limits.max_internal_worktree_bytes).min(self.bounds.maximum_total_bytes).min(32 * 1024 * 1024)
                    || chunks > limits.max_scan_chunks.min(4096) {
                    return Err(ReconcileError::ResourceLimit("original prefix complete offered content budget before IO"));
                }
                if let Some(metadata) = &entry.metadata { crate::filesystem::platform_metadata_for_apply(&crate::filesystem::projected_metadata(metadata)?)?; }
            }
            for (i, signed) in envelope.signed_page.page.operations.iter().enumerate() {
                self.check_execution()?;
                let Change::Put { entry } = &signed.operation.payload.change else { unreachable!() };
                let target = Slot { data: false, parts: entry.path.as_str().split('/').map(str::to_owned).collect() };
                let stage = Slot::new(false, &[".sync-extend", &format!("unix-retained-prefix-{generation}-{first}-{i}.bin")]);
                if !self.directories.contains_key(&stage.parent()) || !target.parent().parts.is_empty()
                    && !self.directories.contains_key(&target.parent()) {
                    return Err(ReconcileError::Invariant("original prefix existing actual original parents"));
                }
                let descriptor = entry.content.as_ref().unwrap();
                let mut bytes = Vec::with_capacity(descriptor.length as usize);
                for chunk in &descriptor.chunks {
                    self.check_execution()?;
                    let id = chunk.content_id.as_str();
                    let chunk_slot = Slot::new(true, &["cas", "objects", &id[..2], id]);
                    let retained = self.observed.get(&chunk_slot)
                        .ok_or(ReconcileError::Invariant("original prefix every CAS member retained before group staging"))?;
                    if retained.bytes()? != chunk.length as u64 {
                        return Err(ReconcileError::Invariant("original prefix exact actual bounded CAS chunk length"));
                    }
                    let part = read_observed(retained, self.execution_deadline)?;
                    if part.len() as u64 != chunk.length as u64 || ContentId::hash(&part) != chunk.content_id
                        || bytes.len().checked_add(part.len()).is_none_or(|n| n as u64 > descriptor.length) {
                        return Err(ReconcileError::Unstable);
                    }
                    bytes.extend_from_slice(&part);
                }
                if bytes.len() as u64 != descriptor.length || ContentId::hash(&bytes) != descriptor.content_id { return Err(ReconcileError::Unstable); }
                extra.push(object("work_file", &stage, bytes.len() as u64, Some(descriptor.content_id.clone())));
                let turn = first + i as u32;
                extra.extend([object("original_prefix_native", &step_slot(generation, turn, "native"), LIMIT as u64, None),
                    object("original_prefix_intent", &step_slot(generation, turn, "intent"), 4096, None),
                    object("ordered_receipt", &step_slot(generation, turn, "ordered"), 65536, None),
                    object("original_prefix_progress", &step_slot(generation, turn, "progress"), LIMIT as u64, None)]);
                members.push(Member { staging: (false, stage.parts), target: (false, target.parts),
                    replacing: self.manifest.entries.contains_key(&entry.entry_id) });
                content.push(bytes);
            }
            let held = self.record.objects.iter().filter(|o| o.role == "work_file" && o.path.starts_with(".sync-extend/"))
                .try_fold(offered, |sum, o| sum.checked_add(o.bytes))
                .filter(|n| *n <= limits.max_internal_worktree_bytes)
                .ok_or(ReconcileError::ResourceLimit("original prefix total retained/prepared work bytes"))?;
            let _ = held;
            if before.objects.len().checked_add(extra.len()).is_none_or(|n| n > limits.max_storage_entries)
                || extra.len() > self.bounds.maximum_creations as usize {
                return Err(ReconcileError::ResourceLimit("original prefix total future members/creations"));
            }
            let plan = GroupPlan { domain: PLAN.into(), predecessor: self.record_digest.clone(), request: request.clone(),
                bounds: caller_bounds(self.inspection, self.bounds, limits)?, before,
                sql: prefix.description_bytes().to_vec(), members, listings: before_listings, additional: extra };
            validate_plan(&plan)?;
            self.reserve_prefix_group(&plan)?;
            let encoded = signed(self.archive, &plan)?;
            if self.original_prefix_plan_only.as_ref().is_some_and(|saved| saved.bytes != encoded) {
                return Err(ReconcileError::Invariant("original prefix plan-only canonical complete plan differs"));
            }
            self.observe_forwarded_native()?;
            self.require_original_approvals(&envelope)?;
            self.poisoned = true;
            if self.original_prefix_plan_only.is_none() {
                self.create(&plan_slot, &encoded)?;
                self.record.objects.push(self.describe_created(&plan_slot, "original_prefix_plan", &encoded)?);
            }
            self.original_prefix_plan_only = None;
            crate::fault::checkpoint("unix_original_prefix_plan_durable_before_staging");
            for (i, bytes) in content.iter().enumerate() {
                let stage = work_slot(&plan.members[i].staging);
                let Change::Put { entry } = &envelope.signed_page.page.operations[i].operation.payload.change else { unreachable!() };
                self.create_with_metadata(&stage, bytes, entry.metadata.as_ref())?;
                self.record.objects.push(self.describe_created(&stage, "work_file", bytes)?);
                crate::fault::checkpoint("unix_original_prefix_raw_staging_before_ready");
            }
            let mut graphs = vec![self.record.clone()];
            for member in &plan.members { graphs.push(next_graph(graphs.last().unwrap(), member)?); }
            let mut listings = vec![self.durable_original_listings()?];
            for member in &plan.members {
                let mut next = listings.last().unwrap().clone();
                if !member.replacing {
                    let stage = work_slot(&member.staging); let target = work_slot(&member.target);
                    next.iter_mut().find(|l| !l.data && l.parent == stage.parent().parts).unwrap().children.retain(|child| child != stage.name());
                    let names = &mut next.iter_mut().find(|l| !l.data && l.parent == target.parent().parts).unwrap().children;
                    names.push(target.name().into()); names.sort();
                }
                listings.push(next);
            }
            let ready = GroupReady { domain: READY.into(), plan: ContentId::hash(&encoded), graphs, listings };
            validate_ready(&plan, &encoded, &ready)?;
            let ready_bytes = signed(self.archive, &ready)?;
            self.create(&ready_slot, &ready_bytes)?;
            self.record.objects.push(self.describe_created(&ready_slot, "original_prefix_ready", &ready_bytes)?);
            crate::fault::checkpoint("unix_original_prefix_group_ready_durable_before_effect");
            Ok((prefix, encoded, ready_bytes))
        })();
        match result {
            Ok((prefix, plan, ready)) => Ok(PreparedOriginalPrefixNative { node: Some(self), prefix, plan, ready, limits: limits.clone(), next: 0 }),
            Err(error) => Err(UnixGenerationReacquireFailure { error, original: Some(self), original_close: None }),
        }
    }
}

impl Drop for PreparedOriginalPrefixNative<'_, '_> {
    fn drop(&mut self) { if let Some(node) = self.node.take() { let _ = Box::leak(Box::new(node)); } }
}

impl<'a, 'n> PreparedOriginalPrefixNative<'a, 'n> {
    /// Consume the actual prepared group; no partial-prefix Applied can escape.
    pub fn apply(mut self) -> std::result::Result<super::super::original::ClosedOriginalUnixPage, UnixGenerationReacquireFailure<'a, 'n>> {
        let mut node = self.node.take().expect("same actual prefix owner");
        let completed = (|| -> Result<_> {
            let plan: GroupPlan = authenticated(node.archive, &self.plan)?;
            let ready: GroupReady = authenticated(node.archive, &self.ready)?;
            validate_ready(&plan, &self.plan, &ready)?;
            let sql = self.prefix.description()?;
            let generation = plan.before.generation; let first = plan.before.turns;
            let plan_slot = group_slot(generation, first, "plan");
            let ready_slot = group_slot(generation, first, "ready");
            for i in self.next..sql.operations() {
                node.check_execution()?;
                require_current_generation(node.root(true), generation, node.execution_deadline)?;
                if !node.poisoned || node.record.generation != generation || node.record.turns != first + i as u32
                    || node.record_digest != plan.predecessor || plan.bounds != caller_bounds(node.inspection, node.bounds, &self.limits)?
                    || !equal(&native_graph(&node.record, &plan), &ready.graphs[i])? {
                    return Err(ReconcileError::Invariant("original prefix exact live ready phase/G before"));
                }
                node.verify_prefix_listings(&plan, &ready, i)?;
                node.verify_original_graph()?;
                let actual = node.journal.as_mut().expect("same actual prefix Journal")
                    .observe_received_original_prefix(&self.prefix, i)?;
                if actual != *sql.manifest(i)? || actual != node.manifest {
                    return Err(ReconcileError::Invariant("original prefix current complete manifest before"));
                }
                let device = node.journal.as_mut().unwrap().original_metadata_device()?;
                node.require_held_original_approvals(sql.envelope(), &device)?;
                let stage = work_slot(&plan.members[i].staging); let target = work_slot(&plan.members[i].target);
                if plan.members[i].replacing {
                    if node.created.contains_key(&stage) { node.exchange_current_file(&target, &stage)?; }
                    else { node.exchange_ready_observed(&target, &stage)?; }
                }
                else { node.relocate_held(&stage, &target)?; }
                // Only actual successful syscall+parent sync changes the model.
                // On uncertain failure the retained old model remains poisoned.
                let metadata: Vec<_> = node.record.objects.iter().filter(|o| plan.additional.iter().any(|future|
                    future.role == o.role && future.path == o.path && matches!(o.role.as_str(), "original_prefix_ready"
                        | "original_prefix_native" | "original_prefix_intent" | "original_prefix_progress" | "ordered_receipt"))).cloned().collect();
                node.record = ready.graphs[i + 1].clone(); node.record.objects.extend(metadata);
                node.record.rows = sql.rows(i)?.clone(); node.record.root = sql.manifest(i)?.root()?;
                node.record.turns = first + i as u32;
                crate::fault::checkpoint_indexed("unix_original_prefix_effect_before_completion", i);
                crate::fault::checkpoint("unix_original_prefix_effect_before_completion");
                node.verify_original_graph()?;
                node.verify_prefix_listings(&plan, &ready, i + 1)?;
                if !equal(&native_graph(&node.record, &plan), &ready.graphs[i + 1])? {
                    return Err(ReconcileError::Invariant("original prefix complete actual G after"));
                }
                node.manifest = sql.manifest(i + 1)?.clone();
                node.observe_forwarded_native()?;
                let witness = StepNative { domain: NATIVE.into(), plan: ContentId::hash(&self.plan), ready: ContentId::hash(&self.ready),
                    index: i as u32, before: sql.rows(i)?.clone(), after: sql.rows(i + 1)?.clone(), graph: graph_digest(&ready.graphs[i + 1])?,
                    ready_member: node.prefix_metadata_object(&ready_slot, "original_prefix_ready", &self.ready)? };
                let bytes = signed(node.archive, &witness)?;
                let native_slot = step_slot(generation, first + i as u32, "native");
                let intent_slot = step_slot(generation, first + i as u32, "intent");
                let receipt_slot = step_slot(generation, first + i as u32, "ordered");
                node.create(&native_slot, &bytes)?;
                node.record.objects.push(node.describe_created(&native_slot, "original_prefix_native", &bytes)?);
                crate::fault::checkpoint_indexed("unix_original_prefix_completion_durable_before_sql", i);
                crate::fault::checkpoint("unix_original_prefix_completion_durable_before_sql");
                require_current_generation(node.root(true), generation, node.execution_deadline)?;
                node.verify_original_graph()?;
                let device = node.journal.as_mut().unwrap().original_metadata_device()?;
                node.require_held_original_approvals(sql.envelope(), &device)?;
                let mut journal = node.journal.take().expect("same actual original prefix Journal");
                let completed = (|| -> Result<_> {
                    let prepared = journal.prepare_received_original_prefix_step(&self.prefix, i, node.root(true),
                        node.prefix_actual_member(&plan_slot)?, &self.plan,
                        node.prefix_actual_member(&ready_slot)?, &self.ready,
                        sync_extend_journal::OriginalUnixRecoveryIntent::Created(&node.created[&native_slot]), &bytes,
                        self.limits.max_storage_entries)?;
                    let intent = prepared.durable_intent_bytes().to_vec();
                    node.create(&intent_slot, &intent)?;
                    node.record.objects.push(node.describe_created(&intent_slot, "original_prefix_intent", &intent)?);
                    let phase = journal.commit_received_original_prefix_step(prepared, &node.created[&intent_slot])?;
                    crate::fault::checkpoint_indexed("unix_original_prefix_sqlafter_before_ordered", i);
                    crate::fault::checkpoint("unix_original_prefix_sqlafter_before_ordered");
                    let receipt = phase.receipt_bytes()?.to_vec();
                    node.create(&receipt_slot, &receipt)?;
                    node.record.objects.push(node.describe_created(&receipt_slot, "ordered_receipt", &receipt)?);
                    node.observe_forwarded_native()?;
                    phase.finish(&node.created[&receipt_slot]).map_err(Into::into)
                })();
                node.journal = Some(journal);
                let actual = completed?;
                node.record.rows = actual.rows; node.record.root = actual.root; node.record.turns += 1;
                crate::fault::checkpoint_indexed("unix_original_prefix_ordered_before_progress", i);
                crate::fault::checkpoint("unix_original_prefix_ordered_before_progress");
                node.publish_prefix_progress(&self.prefix, &plan, &self.plan, &self.ready, i, &bytes)?;
                crate::fault::checkpoint_indexed("unix_original_prefix_progress_before_next", i);
                crate::fault::checkpoint("unix_original_prefix_progress_before_next");
                // The parent capability stays poisoned between steps; ordinary
                // scan/write cannot enter during a partially materialized page.
                node.check_execution()?;
            }
            let (manifest, device) = node.journal.as_mut().unwrap()
                .observe_received_original_final_prefix_device(&self.prefix)?;
            node.manifest = manifest.clone();
            node.observe_forwarded_native()?;
            let envelope = sql.envelope();
            node.require_held_original_approvals(envelope, &device)?;
            let identity = node.held_transport_identity(&device)?;
            let page = &envelope.signed_page.page;
            let receipt = sync_extend_transport::SignedOriginalPageAppliedReceipt::sign(&identity,
                sync_extend_transport::OriginalPageAppliedReceipt { protocol_version: sync_extend_core_model::PROTOCOL_VERSION,
                    space_id: page.space_id.clone(), device_id: page.receiver_device.clone(), origin_device: page.origin_device.clone(),
                    channel_binding: page.channel_binding.clone(), request_id: plan.request,
                    last_offered_sequence: page.operations.last().unwrap().operation.payload.origin_seq,
                    applied_snapshot: manifest.root()?, applied_vector: manifest.version_vector })
                .map_err(|_| ReconcileError::Invariant("original complete prefix Applied signing"))?;
            receipt.verify(identity.peer_identity(), page).map_err(|_| ReconcileError::Invariant("original prefix Applied original domain"))?;
            node.poisoned = false;
            node.verify()?;
            Ok(receipt)
        })();
        let receipt = match completed { Ok(receipt) => receipt,
            Err(error) => return Err(UnixGenerationReacquireFailure { error, original: Some(node), original_close: None }) };
        let closed = node.close_next_generation()?;
        Ok(super::super::original::ClosedOriginalUnixPage { receipt, closed })
    }

    pub fn close(mut self) -> std::result::Result<ClosedUnixOriginalResources, UnixGenerationReacquireFailure<'a, 'n>> {
        let mut node = self.node.take().expect("same actual prepared group");
        let mut close = UnixOriginalCloseAttempt::new(); node.close_resources(&mut close);
        close.finish().map_err(|failure| { let (error, failure) = failure.into_error_pair();
            UnixGenerationReacquireFailure { error: error.into(), original: Some(node), original_close: Some(failure) } })
    }
}

impl<'a, 'n> ReacquiredOriginalUnixNode<'a, 'n> {
    fn publish_prefix_progress(&mut self, prefix: &PreparedOriginalUnixPrefix, plan: &GroupPlan,
        plan_bytes: &[u8], ready: &[u8], index: usize, native: &[u8]) -> Result<()> {
        self.verify_original_graph()?;
        require_current_generation(self.root(true), plan.before.generation, self.execution_deadline)?;
        let turn = plan.before.turns + index as u32;
        let receipt_slot = step_slot(plan.before.generation, turn, "ordered");
        let ready_slot = group_slot(plan.before.generation, plan.before.turns, "ready");
        let native_slot = step_slot(plan.before.generation, turn, "native");
        let witness: StepNative = authenticated(self.archive, native)?;
        let ready_member = self.prefix_metadata_object(&ready_slot, "original_prefix_ready", ready)?;
        if self.held_metadata_bytes(&ready_slot, LIMIT)? != ready
            || self.held_metadata_bytes(&native_slot, LIMIT)? != native
            || witness.domain != NATIVE || witness.plan != ContentId::hash(plan_bytes)
            || witness.ready != ContentId::hash(ready) || witness.index != index as u32
            || !equal(&witness.ready_member, &ready_member)? {
            return Err(ReconcileError::Invariant("original prefix progress retains same actual ready/completion custody"));
        }
        let sql = prefix.description()?;
        if witness.before != *sql.rows(index)? || witness.after != *sql.rows(index + 1)?
            || witness.graph != graph_digest(&native_graph(&self.record, plan))? {
            return Err(ReconcileError::Invariant("original prefix progress full current native/SQL projection"));
        }
        let manifest = self.journal.as_mut().ok_or(ReconcileError::Invariant("original prefix progress actual Journal"))?
            .observe_received_original_prefix(prefix, index + 1)?;
        if manifest != *sql.manifest(index + 1)? || self.record.rows != *sql.rows(index + 1)?
            || self.record.turns != turn + 1 {
            return Err(ReconcileError::Invariant("original prefix progress actual acknowledged SQL/turn differs"));
        }
        let device = self.journal.as_mut().unwrap().original_metadata_device()?;
        self.require_held_original_approvals(sql.envelope(), &device)?;
        // Only the creator just acknowledged by the actual Journal can issue
        // this signature. Existing observed receipt bytes never enter here.
        let receipt = self.created.get(&receipt_slot)
            .ok_or(ReconcileError::Invariant("original prefix progress requires just acknowledged actual ordered creator"))?;
        let bytes = receipt.read_bounded()?;
        let member = self.describe_created(&receipt_slot, "ordered_receipt", &bytes)?;
        let progress = StepProgress { domain: PROGRESS.into(), plan: ContentId::hash(plan_bytes), ready: ContentId::hash(ready),
            native: ContentId::hash(native), index: index as u32, receipt: member };
        let encoded = signed(self.archive, &progress)?;
        let slot = step_slot(plan.before.generation, turn, "progress");
        self.create(&slot, &encoded)?;
        self.record.objects.push(self.describe_created(&slot, "original_prefix_progress", &encoded)?);
        self.created[&slot].verify()?;
        self.check_execution()?;
        Ok(())
    }
    pub(in crate::unix_node_archive::reacquire) fn has_original_prefix_plan(&self) -> Result<bool> {
        Ok(self.root(true).observed_child_names(budget::MAX_OBJECTS)?.contains(
            &group_slot(self.record.generation, self.record.turns, "plan").parts.join("/")))
    }

    pub(in crate::unix_node_archive::reacquire) fn load_pending_prefix(&mut self, request: &ContentId,
        limits: &sync_extend_core_model::limits::LocalLimits) -> Result<()> {
        limits.validate()?;
        let plan_slot = group_slot(self.record.generation, self.record.turns, "plan");
        let file = self.root(true).observe_file(plan_slot.name(), LIMIT, true)?;
        self.observed.insert(plan_slot.clone(), file);
        let plan_bytes = read_observed(&self.observed[&plan_slot], self.execution_deadline)?;
        let plan: GroupPlan = authenticated(self.archive, &plan_bytes)?;
        validate_plan(&plan)?;
        if plan.request != *request || plan.predecessor != self.record_digest || !equal(&plan.before, &self.record)?
            || plan.bounds != caller_bounds(self.inspection, self.bounds, limits)?
            || self.record.pending_forwarded.is_some() || self.pending_forwarded.is_some() {
            return Err(ReconcileError::Invariant("original prefix exact pending closed predecessor/request/bounds"));
        }
        self.reserve_prefix_group(&plan)?;
        let ready_slot = group_slot(plan.before.generation, plan.before.turns, "ready");
        let file = match self.root(true).observe_file(ready_slot.name(), LIMIT, true) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let member = description_object(&plan_slot, "original_prefix_plan", &self.observed[&plan_slot], &plan_bytes)?;
                self.record.objects.push(member);
                self.original_prefix_plan_only = Some(PrefixPlanOnly { plan, bytes: plan_bytes });
                return Ok(());
            },
            Err(error) => return Err(error.into()),
        };
        self.observed.insert(ready_slot.clone(), file);
        let ready_bytes = read_observed(&self.observed[&ready_slot], self.execution_deadline)?;
        let ready: GroupReady = authenticated(self.archive, &ready_bytes)?;
        validate_ready(&plan, &plan_bytes, &ready)?;
        // Directory ancestry is unchanged across every permitted graph. Select
        // only after the original data/work writer and CAS locks are acquired.
        self.record = ready.graphs[0].clone();
        self.record.objects.push(description_object(&ready_slot, "original_prefix_ready", &self.observed[&ready_slot], &ready_bytes)?);
        self.original_prefix = Some(PendingPrefixDescription { plan, plan_bytes, ready, ready_bytes, completed: 0, native_index: 0 });
        Ok(())
    }

    pub(in crate::unix_node_archive::reacquire) fn select_pending_prefix_graph(&mut self) -> Result<()> {
        if let Some(saved) = self.original_prefix_plan_only.as_ref() {
            let mut expected = saved.plan.listings.clone();
            expected.iter_mut().find(|l| l.data && l.parent.is_empty()).unwrap().children.push(
                group_slot(saved.plan.before.generation, saved.plan.before.turns, "plan").name().into());
            expected.iter_mut().find(|l| l.data && l.parent.is_empty()).unwrap().children.sort();
            if expected != self.durable_original_listings()? {
                return Err(ReconcileError::Invariant("original prefix plan-only requires complete before inventory/absences; raw artifacts cannot be claimed"));
            }
        }
        let Some(pending) = self.original_prefix.take() else { return Ok(()); };
        let selected = self.select_pending_prefix_graph_inner(pending);
        match selected {
            Ok(pending) => { self.original_prefix = Some(pending); Ok(()) },
            Err((error, pending)) => { self.original_prefix = Some(pending); Err(error) },
        }
    }

    fn select_pending_prefix_graph_inner(&mut self, mut pending: PendingPrefixDescription)
        -> std::result::Result<PendingPrefixDescription, (ReconcileError, PendingPrefixDescription)> {
        let result = (|| -> Result<()> {
            let plan = &pending.plan; let sql = validate_plan(plan)?;
            let generation = plan.before.generation; let first = plan.before.turns;
            let ready_slot = group_slot(generation, first, "ready");
            let mut metadata = vec![description_object(&ready_slot, "original_prefix_ready",
                &self.observed[&ready_slot], &pending.ready_bytes)?];
            let mut ordered_count = 0usize;
            let mut missing_ordered = false;
            let mut incomplete = None;
            for i in 0..sql.operations() {
                self.check_execution()?;
                let turn = first + i as u32;
                let mut found = [false; 4];
                for (part, (suffix, role, maximum)) in [("native", "original_prefix_native", LIMIT),
                    ("intent", "original_prefix_intent", 4096), ("ordered", "ordered_receipt", 65536),
                    ("progress", "original_prefix_progress", LIMIT)].into_iter().enumerate() {
                    let slot = step_slot(generation, turn, suffix);
                    let file = match self.root(true).observe_file(slot.name(), maximum, true) {
                        Ok(file) => file, Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(error) => return Err(error.into()),
                    };
                    self.observed.insert(slot.clone(), file); found[part] = true;
                    let bytes = read_observed(&self.observed[&slot], self.execution_deadline)?;
                    if suffix == "native" {
                        let native: StepNative = authenticated(self.archive, &bytes)?;
                        if native.domain != NATIVE || native.plan != ContentId::hash(&pending.plan_bytes)
                            || native.ready != ContentId::hash(&pending.ready_bytes) || native.index != i as u32
                            || native.before != *sql.rows(i)? || native.after != *sql.rows(i + 1)?
                            || native.graph != graph_digest(&pending.ready.graphs[i + 1])?
                            || !equal(&native.ready_member, &metadata[0])? {
                            return Err(ReconcileError::Invariant("original prefix pending exact native/ready actual inode"));
                        }
                    }
                    if suffix == "progress" {
                        let progress: StepProgress = authenticated(self.archive, &bytes)?;
                        let receipt_slot = step_slot(generation, turn, "ordered");
                        let receipt_bytes = self.held_metadata_bytes(&receipt_slot, 65536)?;
                        let receipt = self.prefix_metadata_object(&receipt_slot, "ordered_receipt", &receipt_bytes)?;
                        let native_bytes = self.held_metadata_bytes(&step_slot(generation, turn, "native"), LIMIT)?;
                        if !found[2] || progress.domain != PROGRESS || progress.plan != ContentId::hash(&pending.plan_bytes)
                            || progress.ready != ContentId::hash(&pending.ready_bytes) || progress.index != i as u32
                            || progress.native != ContentId::hash(&native_bytes) || !equal(&progress.receipt, &receipt)? {
                            return Err(ReconcileError::Invariant("original prefix signed progress binds actual earlier ordered inode"));
                        }
                    }
                    if suffix == "ordered" {
                        // Already owned earlier-prefix receipts are audited;
                        // an occupied current/future slot is never a creator.
                        let receipt: sync_extend_journal::OriginalUnixTransitionRecord = serde_json::from_slice(&bytes)?;
                        if missing_ordered || !found[0] || !found[1] || receipt.turn != sql.first_turn() + i as u32
                            || receipt.before != *sql.rows(i)? || receipt.after != *sql.rows(i + 1)?
                            || receipt.keys.as_slice() != sql.keys().as_slice() {
                            return Err(ReconcileError::Invariant("original prefix occupied/foreign/noncontiguous ordered receipt"));
                        }
                        ordered_count += 1;
                    }
                    metadata.push(description_object(&slot, role, &self.observed[&slot], &bytes)?);
                }
                if found[2] != found[3] {
                    return Err(ReconcileError::Invariant("original prefix occupied current ordered without exact signed creator progress; unsupported"));
                }
                if !found[2] {
                    missing_ordered = true;
                    if incomplete.is_none() { incomplete = Some(i); }
                    else if found[0] || found[1] {
                        return Err(ReconcileError::Invariant("original prefix future step artifact before predecessor ordered"));
                    }
                    if found[1] && !found[0] { return Err(ReconcileError::Invariant("original prefix intent without actual native witness")); }
                }
            }
            if ordered_count == sql.operations() {
                return Err(ReconcileError::Invariant("original prefix all ordered but no closed generation; dedicated final close recovery required"));
            }
            let k = incomplete.expect("at least one incomplete");
            let actual_listings = self.durable_original_listings()?;
            let mut candidates = Vec::new();
            for graph_index in [k, k + 1] {
                let graph = &pending.ready.graphs[graph_index];
                let mut expected = pending.ready.listings[graph_index].clone();
                let root = expected.iter_mut().find(|l| l.data && l.parent.is_empty()).unwrap();
                root.children.extend(metadata.iter().map(|o| o.path.clone())); root.children.sort();
                if expected != actual_listings { continue; }
                let mut same = true;
                for object in graph.objects.iter().filter(|o| !o.role.ends_with("_directory") && !o.role.ends_with("_lock")) {
                    self.check_execution()?;
                    let path = slot(object)?;
                    if !self.observed.contains_key(&path) {
                        let maximum = pending.ready.graphs[k..=k + 1].iter().flat_map(|g| &g.objects)
                            .filter(|o| slot(o).ok().as_ref() == Some(&path)).map(|o| o.bytes).max().unwrap_or(0);
                        let maximum = usize::try_from(maximum).map_err(|_| ReconcileError::ResourceLimit("original prefix observed content length"))?.max(1);
                        let file = if path.parts.len() == 1 { self.root(path.data).observe_file(path.name(), maximum, path.data)? }
                            else { self.directories[&path.parent()].observe_file(path.name(), maximum, path.data)? };
                        self.observed.insert(path.clone(), file);
                    }
                    let file = &self.observed[&path];
                    let content = read_observed(file, self.execution_deadline)?;
                    let captured = crate::filesystem::portable_metadata_from_capture(file.metadata()?)?;
                    if file.key()? != object.original.described() || file.parent_key()? != object.parent.described()
                        || file.bytes()? != object.bytes || object.digest.as_ref() != Some(&ContentId::hash(&content))
                        || object.projected_metadata.as_ref().is_some_and(|m| !m.matches_observed(&captured)) { same = false; }
                }
                if same { candidates.push(graph_index); }
            }
            if candidates.len() != 1 { return Err(ReconcileError::Invariant("original prefix requires unique complete actual G[k] graph")); }
            let native_index = candidates[0];
            let native_slot = step_slot(generation, first + k as u32, "native");
            if native_index == k && self.observed.contains_key(&native_slot) {
                return Err(ReconcileError::Invariant("original prefix completion requires exact after native graph"));
            }
            self.record = pending.ready.graphs[native_index].clone(); self.record.objects.extend(metadata);
            // Keep the closed predecessor header until its full ancestry has
            // been checked. The pending capability separately binds Q[k].
            pending.completed = k; pending.native_index = native_index;
            Ok(())
        })();
        match result { Ok(()) => Ok(pending), Err(error) => Err((error, pending)) }
    }
    pub(in crate::unix_node_archive::reacquire) fn prefix_actual_member<'member>(&'member self, slot: &'member Slot) -> Result<sync_extend_journal::OriginalUnixRecoveryIntent<'member, 'n>> {
        if let Some(file) = self.created.get(slot) { Ok(sync_extend_journal::OriginalUnixRecoveryIntent::Created(file)) }
        else if let Some(file) = self.observed.get(slot) { Ok(sync_extend_journal::OriginalUnixRecoveryIntent::Observed { member: file, relative: slot.name() }) }
        else { Err(ReconcileError::Invariant("original prefix actual metadata FD absent")) }
    }

    pub(in crate::unix_node_archive::reacquire) fn prefix_recovery_description(&self) -> Result<(OriginalUnixPrefixDescription, usize)> {
        let pending = self.original_prefix.as_ref().ok_or(ReconcileError::Invariant("original prefix pending description"))?;
        Ok((OriginalUnixPrefixDescription::decode(&pending.plan.sql)?, pending.completed))
    }

    pub(in crate::unix_node_archive::reacquire) fn verify_pending_prefix_base(&mut self) -> Result<()> {
        self.verify_original_graph()?;
        require_current_generation(self.root(true), self.record.generation, self.execution_deadline)?;
        let pending = self.original_prefix.as_ref().ok_or(ReconcileError::Invariant("original prefix actual pending group"))?;
        let sql = validate_plan(&pending.plan)?;
        self.verify_prefix_listings(&pending.plan, &pending.ready, pending.native_index)?;
        if !equal(&native_graph(&self.record, &pending.plan), &pending.ready.graphs[pending.native_index])? {
            return Err(ReconcileError::Invariant("original prefix actual pending full native graph"));
        }
        let device = self.original_prefix_journal.as_mut().ok_or(ReconcileError::Invariant("original prefix actual SQL owner"))?.device()?;
        if self.original_prefix_journal.as_mut().unwrap().is_after()?
            && (pending.native_index != pending.completed + 1 || !self.observed.contains_key(&step_slot(
                pending.plan.before.generation, pending.plan.before.turns + pending.completed as u32, "native"))) {
            return Err(ReconcileError::Invariant("original prefix SQL after requires actual signed native completion and after graph"));
        }
        self.require_held_original_approvals(sql.envelope(), &device)?;
        if let Some(source) = &self.record.source {
            let image = super::super::super::plan::hash_until(self.archive.journal_bytes()?, self.execution_deadline)?;
            self.original_prefix_journal.as_mut().unwrap().verify_archive_source(source, &image)?;
        } else { self.verify_adopted_baseline(self.inspection)?; }
        let inputs = super::super::metadata::ordered_inputs(self.archive, &pending.plan.before,
            &|slot, maximum| self.held_metadata_bytes(slot, maximum), self.execution_deadline)?;
        for (record, intent) in inputs { self.original_prefix_journal.as_mut().unwrap().verify_transition_input(&record, &intent)?; }
        for i in 0..pending.completed {
            let turn = pending.plan.before.turns + i as u32;
            let slot = step_slot(pending.plan.before.generation, turn, "ordered");
            let bytes = read_observed(&self.observed[&slot], self.execution_deadline)?;
            let receipt: sync_extend_journal::OriginalUnixTransitionRecord = serde_json::from_slice(&bytes)?;
            verify_prefix_lineage(self.archive, &self.record, &pending.plan.before, &self.record_digest, &receipt, turn,
                &|slot, maximum| self.held_metadata_bytes(slot, maximum))?;
            let intent = read_observed(&self.observed[&step_slot(pending.plan.before.generation, turn, "intent")], self.execution_deadline)?;
            self.original_prefix_journal.as_mut().unwrap().verify_transition_input(&receipt, &intent)?;
        }
        self.manifest = sql.manifest(pending.native_index)?.clone();
        self.observe_forwarded_native()?;
        self.original_prefix_journal.as_mut().unwrap().verify()?;
        self.check_execution()
    }
    pub(in crate::unix_node_archive::reacquire) fn prefix_metadata_object(&self, slot: &Slot, role: &str, bytes: &[u8]) -> Result<budget::Object> {
        if let Some(file) = self.observed.get(slot) { description_object(slot, role, file, bytes) }
        else { self.describe_created(slot, role, bytes) }
    }
    fn verify_prefix_listings(&self, plan: &GroupPlan, ready: &GroupReady, index: usize) -> Result<()> {
        let mut expected = ready.listings.get(index).ok_or(ReconcileError::Invariant("original prefix listing index"))?.clone();
        let root = expected.iter_mut().find(|l| l.data && l.parent.is_empty()).ok_or(ReconcileError::Invariant("original prefix complete root listing"))?;
        for object in &self.record.objects {
            if plan.additional.iter().any(|future| future.role == object.role && future.path == object.path)
                && matches!(object.role.as_str(), "original_prefix_ready" | "original_prefix_native" | "original_prefix_intent"
                    | "original_prefix_progress" | "ordered_receipt") {
                root.children.push(object.path.clone());
            }
        }
        root.children.sort();
        if expected != self.durable_original_listings()? { return Err(ReconcileError::Invariant("original prefix exact complete current listings")); }
        Ok(())
    }
}

impl<'a, 'n> ReacquiredOriginalUnixNode<'a, 'n> {
    pub(in crate::unix_node_archive::reacquire) fn resume_pending_prefix(mut self,
        limits: &sync_extend_core_model::limits::LocalLimits)
        -> std::result::Result<super::super::original::ClosedOriginalUnixPage, UnixGenerationReacquireFailure<'a, 'n>> {
        let resumed = (|| -> Result<_> {
            self.verify_pending_prefix_base()?;
            let mut pending = self.original_prefix.take().ok_or(ReconcileError::Invariant("original prefix exact pending group"))?;
            // Restore the descriptor into the node on every failure so resource
            // custody and signed recovery context remain available to close.
            let result = (|| -> Result<_> {
                let sql = validate_plan(&pending.plan)?;
                let i = pending.completed; let first = pending.plan.before.turns;
                let generation = pending.plan.before.generation;
                let target = work_slot(&pending.plan.members[i].target); let stage = work_slot(&pending.plan.members[i].staging);
                let plan_slot = group_slot(generation, first, "plan"); let ready_slot = group_slot(generation, first, "ready");
                let native_slot = step_slot(generation, first + i as u32, "native");
                let intent_slot = step_slot(generation, first + i as u32, "intent");
                let receipt_slot = step_slot(generation, first + i as u32, "ordered");
                self.poisoned = true;
                if pending.native_index == i {
                    self.original_prefix_journal.as_mut().unwrap().require_before_native()?;
                    if pending.plan.members[i].replacing { self.exchange_ready_observed(&target, &stage)?; }
                    else { self.relocate_held(&stage, &target)?; }
                    let metadata: Vec<_> = self.record.objects.iter().filter(|o| pending.plan.additional.iter().any(|f|
                        f.role == o.role && f.path == o.path && matches!(o.role.as_str(), "original_prefix_ready" | "original_prefix_native"
                            | "original_prefix_intent" | "original_prefix_progress" | "ordered_receipt"))).cloned().collect();
                    self.record = pending.ready.graphs[i + 1].clone(); self.record.objects.extend(metadata);
                    pending.native_index = i + 1;
                    crate::fault::checkpoint_indexed("unix_original_prefix_effect_before_completion", i);
                    crate::fault::checkpoint("unix_original_prefix_effect_before_completion");
                }
                let deadline = self.execution_deadline.ok_or(ReconcileError::Invariant("original prefix bounded recovery deadline"))?;
                self.observed[&target].sync_original_and_parent_until(deadline)?;
                if pending.plan.members[i].replacing { self.observed[&stage].sync_original_and_parent_until(deadline)?; }
                self.directories[&stage.parent()].sync_original_until(deadline)?;
                self.observed[&ready_slot].sync_original_and_parent_until(deadline)?;
                self.manifest = sql.manifest(i + 1)?.clone();
                self.verify_original_graph()?; self.verify_prefix_listings(&pending.plan, &pending.ready, i + 1)?;
                self.observe_forwarded_native()?;
                if !self.observed.contains_key(&native_slot) {
                    let witness = StepNative { domain: NATIVE.into(), plan: ContentId::hash(&pending.plan_bytes), ready: ContentId::hash(&pending.ready_bytes),
                        index: i as u32, before: sql.rows(i)?.clone(), after: sql.rows(i + 1)?.clone(), graph: graph_digest(&pending.ready.graphs[i + 1])?,
                        ready_member: self.prefix_metadata_object(&ready_slot, "original_prefix_ready", &pending.ready_bytes)? };
                    let encoded = signed(self.archive, &witness)?;
                    self.create(&native_slot, &encoded)?;
                    self.record.objects.push(self.describe_created(&native_slot, "original_prefix_native", &encoded)?);
                }
                let native = self.held_metadata_bytes(&native_slot, LIMIT)?;
                let intent = self.original_prefix_journal.as_ref().unwrap().intent_bytes(&pending.plan_bytes, &pending.ready_bytes, &native)?;
                if self.observed.contains_key(&intent_slot) {
                    if self.held_metadata_bytes(&intent_slot, 4096)? != intent { return Err(ReconcileError::Invariant("original prefix recovered exact existing intent")); }
                } else {
                    self.create(&intent_slot, &intent)?;
                    self.record.objects.push(self.describe_created(&intent_slot, "original_prefix_intent", &intent)?);
                }
                require_current_generation(self.root(true), generation, self.execution_deadline)?;
                self.verify_original_graph()?;
                let device = self.original_prefix_journal.as_mut().unwrap().device()?;
                self.require_held_original_approvals(sql.envelope(), &device)?;
                let mut journal = self.original_prefix_journal.take().unwrap();
                let completed = (|| -> Result<_> {
                    let phase = journal.finish_witnessed_step(self.root(true), self.prefix_actual_member(&plan_slot)?, &pending.plan_bytes,
                        self.prefix_actual_member(&ready_slot)?, &pending.ready_bytes, self.prefix_actual_member(&native_slot)?, &native,
                        self.prefix_actual_member(&intent_slot)?, limits.max_storage_entries)?;
                    crate::fault::checkpoint_indexed("unix_original_prefix_sqlafter_before_ordered", i);
                    crate::fault::checkpoint("unix_original_prefix_sqlafter_before_ordered");
                    let receipt = phase.receipt_bytes()?.to_vec();
                    self.create(&receipt_slot, &receipt)?;
                    self.record.objects.push(self.describe_created(&receipt_slot, "ordered_receipt", &receipt)?);
                    self.observe_forwarded_native()?;
                    phase.finish(&self.created[&receipt_slot]).map_err(Into::into)
                })();
                let actual = match completed { Ok(actual) => actual,
                    Err(error) => { self.original_prefix_journal = Some(journal); return Err(error); } };
                self.record.rows = actual.rows; self.record.root = actual.root; self.record.turns = first + i as u32 + 1;
                let (journal, prefix) = match journal.into_completed() { Ok(value) => value,
                    Err((error, journal)) => { self.original_prefix_journal = Some(journal); return Err(error.into()); } };
                self.journal = Some(journal);
                crate::fault::checkpoint_indexed("unix_original_prefix_ordered_before_progress", i);
                crate::fault::checkpoint("unix_original_prefix_ordered_before_progress");
                self.publish_prefix_progress(&prefix, &pending.plan, &pending.plan_bytes, &pending.ready_bytes, i, &native)?;
                crate::fault::checkpoint_indexed("unix_original_prefix_progress_before_next", i);
                crate::fault::checkpoint("unix_original_prefix_progress_before_next");
                Ok((prefix, i + 1))
            })();
            match result {
                Ok((prefix, next)) => Ok((prefix, pending.plan_bytes, pending.ready_bytes, next)),
                Err(error) => { self.original_prefix = Some(pending); Err(error) },
            }
        })();
        match resumed {
            Ok((prefix, plan, ready, next)) => PreparedOriginalPrefixNative { node: Some(self), prefix, plan, ready, limits: limits.clone(), next }.apply(),
            Err(error) => Err(UnixGenerationReacquireFailure { error, original: Some(self), original_close: None }),
        }
    }
}

pub(in crate::unix_node_archive::reacquire) fn verify_prefix_lineage(archive: &VerifiedNodeStateArchive, current: &budget::Record,
    prior: &budget::Record, predecessor: &ContentId,
    ordered: &sync_extend_journal::OriginalUnixTransitionRecord, global_turn: u32,
    read: &impl Fn(&Slot, usize) -> Result<Vec<u8>>) -> Result<()> {
    let sync_extend_journal::OriginalUnixTransitionInput::OriginalReceivedPrefixV4 { request, index, expected, root, plan, ready, native } = &ordered.input else {
        return Err(ReconcileError::Invariant("original prefix explicit lineage tag"));
    };
    let first = global_turn.checked_sub(*index).ok_or(ReconcileError::Invariant("original prefix lineage turn"))?;
    let get = |name: Slot, role: &str, digest: &ContentId| -> Result<Vec<u8>> {
        let object = current.objects.iter().find(|o| o.role == role && o.path == name.parts.join("/"))
            .ok_or(ReconcileError::Invariant("original prefix lineage complete metadata member"))?;
        let bytes = read(&name, LIMIT)?;
        if object.digest.as_ref() != Some(digest) || ContentId::hash(&bytes) != *digest || object.bytes != bytes.len() as u64 {
            return Err(ReconcileError::Invariant("original prefix lineage actual description bytes"));
        }
        Ok(bytes)
    };
    // Derive generation from exact canonical metadata names, never enumerate a
    // best-looking path or reinterpret a legacy record as a prefix record.
    if current.objects.iter().filter(|o| o.role == "original_prefix_plan" && o.digest.as_ref() == Some(plan)).count() != 1 {
        return Err(ReconcileError::Invariant("original prefix unique historical parent plan"));
    }
    let plan_object = current.objects.iter().find(|o| o.role == "original_prefix_plan" && o.digest.as_ref() == Some(plan))
        .ok_or(ReconcileError::Invariant("original prefix lineage parent plan absent"))?;
    let encoded_plan = read(&Slot::new(true, &[&plan_object.path]), LIMIT)?;
    let p: GroupPlan = authenticated(archive, &encoded_plan)?;
    let generation = p.before.generation;
    let encoded_plan = get(group_slot(generation, first, "plan"), "original_prefix_plan", plan)?;
    let encoded_ready = get(group_slot(generation, first, "ready"), "original_prefix_ready", ready)?;
    let r: GroupReady = authenticated(archive, &encoded_ready)?;
    validate_ready(&p, &encoded_plan, &r)?;
    let encoded_native = get(step_slot(generation, global_turn, "native"), "original_prefix_native", native)?;
    let n: StepNative = authenticated(archive, &encoded_native)?;
    let progress_slot = step_slot(generation, global_turn, "progress");
    let progress_digest = current.objects.iter().find(|o| o.role == "original_prefix_progress"
        && o.path == progress_slot.parts.join("/")).and_then(|o| o.digest.as_ref())
        .ok_or(ReconcileError::Invariant("original prefix historical signed creator progress absent"))?;
    let encoded_progress = get(progress_slot, "original_prefix_progress", progress_digest)?;
    let progress: StepProgress = authenticated(archive, &encoded_progress)?;
    let receipt_slot = step_slot(generation, global_turn, "ordered");
    let receipt = current.objects.iter().find(|o| o.role == "ordered_receipt" && o.path == receipt_slot.parts.join("/"))
        .ok_or(ReconcileError::Invariant("original prefix historical actual ordered member absent"))?;
    let canonical_receipt = serde_json::to_vec(ordered)?;
    let sql = validate_plan(&p)?;
    let i = *index as usize;
    if i >= sql.operations() || !equal(&p.before, prior)? || p.predecessor != *predecessor
        || n.domain != NATIVE || n.plan != *plan || n.ready != *ready || n.index != *index
        || p.request != *request || p.before.turns != first || ordered.turn != sql.first_turn() + *index
        || n.before != ordered.before || n.after != ordered.after
        || n.before != *sql.rows(i)? || n.after != *sql.rows(i + 1)? || n.graph != graph_digest(&r.graphs[i + 1])?
        || *expected != sql.manifest(i)?.root()? || *root != sql.manifest(i + 1)?.root()?
        || progress.domain != PROGRESS || progress.plan != *plan || progress.ready != *ready
        || progress.native != *native || progress.index != *index || !equal(&progress.receipt, receipt)?
        || receipt.digest.as_ref() != Some(&ContentId::hash(&canonical_receipt)) || receipt.bytes != canonical_receipt.len() as u64
        || !current.objects.iter().any(|o| equal(o, &n.ready_member).unwrap_or(false)) {
        return Err(ReconcileError::Invariant("original prefix lineage complete G/Q transition"));
    }
    Ok(())
}
