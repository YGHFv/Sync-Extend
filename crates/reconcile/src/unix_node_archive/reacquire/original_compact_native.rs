//! Strict v6 native consumers. Only a retained actual node may create signed
//! metadata or execute effects; a decoded recipe remains descriptive evidence.
use super::*;
use sync_extend_core_model::{Change, EntryKind};
use sync_extend_journal::{OriginalUnixCompactFrameKind as Kind,
    OriginalUnixCompactSignedFrame as Frame, OriginalUnixCompactPlanMetadata as PlanMetadata,
    OriginalUnixCompactReadyMetadata as ReadyMetadata, OriginalUnixCompactNativeMetadata as NativeMetadata,
    OriginalUnixCompactProgressMetadata as ProgressMetadata, OriginalUnixCompactMemberIdentity as MemberIdentity,
    OriginalUnixCompactMemberKey as MemberKey, OriginalUnixCompactPrefixDescription,
    PreparedOriginalUnixCompactPrefix};

struct Plan {
    request: ContentId, predecessor: ContentId, bounds: ContentId, before: budget::Record,
    sql: OriginalUnixCompactPrefixDescription, members: Vec<prefix::Member>,
    listings: Vec<Listing>, additional: Vec<budget::Object>,
}

#[path = "original_compact_pending.rs"]
mod pending;
pub(in crate::unix_node_archive::reacquire) use pending::{PendingCompactDescription, CompactPlanOnly};

/// Private fields/no Deserialize: the normal preparation path must obtain the
/// same actual node, all-N creators and authenticated Journal token to build it.
struct PreparedCompactNative<'a, 'n> {
    node: Option<ReacquiredOriginalUnixNode<'a, 'n>>,
    prefix: PreparedOriginalUnixCompactPrefix,
    plan: Vec<u8>, ready: Vec<u8>,
    limits: sync_extend_core_model::limits::LocalLimits,
    next: usize,
}
impl Drop for PreparedCompactNative<'_, '_> {
    fn drop(&mut self) {
        if let Some(node) = self.node.take() { let _ = Box::leak(Box::new(node)); }
    }
}

fn group_slot(generation: u32, first: u32, suffix: &str) -> Slot {
    Slot::new(true, &[&format!("unix-original-compact-{generation}-{first}.{suffix}.v6")])
}
fn step_slot(generation: u32, turn: u32, suffix: &str) -> Slot {
    if suffix == "ordered" { Slot::new(true, &[&format!("unix-ordered-{generation}-{turn}.receipt")]) }
    else { group_slot(generation, turn, suffix) }
}
fn equal<T: Serialize>(a: &T, b: &T) -> Result<bool> {
    Ok(serde_json::to_vec(a)? == serde_json::to_vec(b)?)
}
fn sign(archive: &VerifiedNodeStateArchive, kind: Kind, metadata: &impl Serialize,
    sql: &[u8], native: &[u8]) -> Result<Vec<u8>> {
    let mut bytes = Frame::signing_bytes(kind, &serde_json::to_vec(metadata)?, sql, native)?;
    bytes.extend_from_slice(&signing_key(archive)?.sign(&bytes).to_bytes());
    if bytes.len() > kind.maximum_bytes() {
        return Err(ReconcileError::ResourceLimit("compact actual complete signed frame cap"));
    }
    Ok(bytes)
}
fn decode<'b>(archive: &VerifiedNodeStateArchive, kind: Kind, bytes: &'b [u8]) -> Result<Frame<'b>> {
    Ok(Frame::decode(kind, bytes, &signing_key(archive)?.verifying_key().to_bytes())?)
}

fn plan(archive: &VerifiedNodeStateArchive, bytes: &[u8]) -> Result<Plan> {
    let frame = decode(archive, Kind::Plan, bytes)?;
    let metadata: PlanMetadata = frame.metadata()?;
    let before: budget::Record = serde_json::from_value(metadata.before)?;
    let members: Vec<prefix::Member> = serde_json::from_value(metadata.members)?;
    let listings: Vec<Listing> = serde_json::from_value(metadata.listings)?;
    let additional: Vec<budget::Object> = serde_json::from_value(metadata.additional)?;
    let sql = OriginalUnixCompactPrefixDescription::decode(frame.sql())?;
    let n = sql.operations();
    if metadata.domain != Kind::Plan.domain() || metadata.request != sql.request()?
        || !(2..=128).contains(&n) || members.len() != n || sql.first_turn() != 0
        || before.rows != *sql.rows(0)? || before.root != *sql.root(0)?
        || before.pending_forwarded.is_some() || before.turns.checked_add(n as u32).is_none_or(|v| v > 128)
        || before.database.len() != 5 || additional.len() != n * 5 + 2 {
        return Err(ReconcileError::Invariant("compact whole plan exact SQL/native/turn/reservation shape"));
    }
    let keys: Vec<_> = std::iter::once(&before.namespace).chain(std::iter::once(&before.data))
        .chain(before.database.iter()).map(|k| { let k = k.described(); (k.device,k.inode,k.uid) }).collect();
    if keys.as_slice() != sql.keys().as_slice() {
        return Err(ReconcileError::Invariant("compact native seven original SQL keys"));
    }
    validate_inventory_listings(&before, &listings)?;
    let mut slots = BTreeSet::new();
    for (index, member) in members.iter().enumerate() {
        let stage = slot_checked(&member.staging)?; let target = slot_checked(&member.target)?;
        let Change::Put { entry } = &sql.envelope().signed_page.page.operations[index].operation.payload.change else {
            return Err(ReconcileError::Invariant("compact whole signed page requires file Put"));
        };
        let content = entry.content.as_ref().ok_or(ReconcileError::Invariant("compact complete file content absent"))?;
        if entry.kind != EntryKind::File || content.length == 0
            || target.parts.join("/") != entry.path.as_str()
            || stage.parts != [".sync-extend".into(),format!("unix-retained-prefix-{}-{}-{index}.bin",before.generation,before.turns)]
            || !slots.insert(stage.clone()) || !slots.insert(target.clone())
            || member.replacing != sql.manifest(0)?.entries.contains_key(&entry.entry_id)
            || listings.iter().find(|l| !l.data && l.parent == stage.parent().parts)
                .is_none_or(|l| l.children.iter().any(|child| child == stage.name()))
            || !member.replacing && listings.iter().find(|l| !l.data && l.parent == target.parent().parts)
                .is_none_or(|l| l.children.iter().any(|child| child == target.name())) {
            return Err(ReconcileError::Invariant("compact distinct exact file/staging/target absence"));
        }
        if additional.iter().filter(|o| o.role == "work_file" && o.path == stage.parts.join("/")
            && o.bytes == content.length && o.digest.as_ref() == Some(&content.content_id)).count() != 1 {
            return Err(ReconcileError::Invariant("compact exact offered file reservation"));
        }
    }
    let g=before.generation; let first=before.turns;
    for (role, slot, cap) in std::iter::once(("original_compact_plan",group_slot(g,first,"plan"),Kind::Plan.maximum_bytes()))
        .chain(std::iter::once(("original_compact_ready",group_slot(g,first,"ready"),Kind::Ready.maximum_bytes())))
        .chain((0..n).flat_map(|i| { let turn=first+i as u32;
            [("original_compact_native",step_slot(g,turn,"native"),8192),
             ("original_compact_intent",step_slot(g,turn,"intent"),4096),
             ("original_compact_progress",step_slot(g,turn,"progress"),8192),
             ("ordered_receipt",step_slot(g,turn,"ordered"),65536)] })) {
        if additional.iter().filter(|o| o.role == role && o.path == slot.parts.join("/") && o.bytes == cap as u64).count() != 1
            || listings.iter().find(|l| l.data && l.parent.is_empty())
                .is_none_or(|l| l.children.iter().any(|name| name == slot.name())) {
            return Err(ReconcileError::Invariant("compact exact finite metadata reservation and original absence"));
        }
    }
    Ok(Plan { request: metadata.request, predecessor: metadata.predecessor, bounds: metadata.bounds,
        before, sql, members, listings, additional })
}

fn ready(archive: &VerifiedNodeStateArchive, plan: &Plan, plan_bytes: &[u8], bytes: &[u8],
    mut checkpoint: impl FnMut() -> Result<()>) -> Result<ReadonlyCompactPrefix> {
    let frame = decode(archive, Kind::Ready, bytes)?;
    let metadata: ReadyMetadata = frame.metadata()?;
    let plan_frame = decode(archive, Kind::Plan, plan_bytes)?;
    if metadata.domain != Kind::Ready.domain() || metadata.request != plan.request
        || metadata.plan != ContentId::hash(plan_bytes) || metadata.predecessor != plan.predecessor
        || metadata.bounds != plan.bounds || metadata.sql != ContentId::hash(plan_frame.sql()) {
        return Err(ReconcileError::Invariant("compact actual complete signed group ready parent"));
    }
    let recipe = ReadonlyCompactPrefix::decode_readonly(archive, frame.native(), &mut checkpoint)?;
    let d = &recipe.description;
    if d.request != plan.request || d.predecessor != plan.predecessor || d.bounds != plan.bounds
        || d.first_turn != plan.before.turns || !equal(&d.steps,&plan.members)? {
        return Err(ReconcileError::Invariant("compact actual ready complete member/caller/turn graph"));
    }
    let mut expected = plan.before.clone();
    let name=group_slot(plan.before.generation,plan.before.turns,"plan").parts.join("/");
    let actual_plan=d.initial.objects.iter().find(|o| o.role=="original_compact_plan" && o.path==name
        && o.digest.as_ref()==Some(&metadata.plan) && o.bytes==plan_bytes.len() as u64
        && o.parent==plan.before.data && o.projected_metadata.is_none())
        .ok_or(ReconcileError::Invariant("compact ready actual original plan member"))?;
    expected.objects.push(actual_plan.clone());
    let mut identities=BTreeSet::new();
    for (index,member) in plan.members.iter().enumerate() {
        checkpoint()?;
        let stage=slot_checked(&member.staging)?;
        let staged=d.initial.objects.iter().find(|o| o.role=="work_file" && o.path==stage.parts.join("/"))
            .ok_or(ReconcileError::Invariant("compact allN actual prepared file inodes required"))?;
        let Change::Put { entry }=&plan.sql.envelope().signed_page.page.operations[index].operation.payload.change else { unreachable!() };
        let content=entry.content.as_ref().unwrap();
        let parent=plan.before.objects.iter().find(|o| o.role=="work_directory" && o.path==stage.parent().parts.join("/"))
            .ok_or(ReconcileError::Invariant("compact retained staging parent before graph"))?;
        let key=staged.original.described();
        if staged.bytes!=content.length || staged.digest.as_ref()!=Some(&content.content_id) || staged.parent!=parent.original
            || !identities.insert((key.device,key.inode)) || staged.original==actual_plan.original
            || staged.original==plan.before.namespace || staged.original==plan.before.data || staged.original==plan.before.worktree
            || plan.before.database.contains(&staged.original) || plan.before.objects.iter().any(|o|o.original==staged.original) {
            return Err(ReconcileError::Invariant("compact ready actual new file/parent/content/inode separation"));
        }
        if let Some(expected)=&entry.metadata {
            let actual=staged.projected_metadata.as_ref()
                .ok_or(ReconcileError::Invariant("compact ready complete staged metadata absent"))?;
            if !crate::filesystem::projected_metadata_matches(expected,actual)? {
                return Err(ReconcileError::Invariant("compact ready signed file metadata differs from actual staged capture"));
            }
        }
        expected.objects.push(staged.clone());
    }
    if !equal(&expected,&d.initial)? { return Err(ReconcileError::Invariant("compact exact unchanged complete staged G0")); }
    let mut expected_listings=plan.listings.clone();
    expected_listings.iter_mut().find(|l|l.data && l.parent.is_empty()).unwrap().children.push(name);
    for member in &plan.members {
        let stage=slot_checked(&member.staging)?;
        expected_listings.iter_mut().find(|l|!l.data && l.parent==stage.parent().parts).unwrap().children.push(stage.name().into());
    }
    for l in &mut expected_listings {l.children.sort();}
    if expected_listings!=d.listings {return Err(ReconcileError::Invariant("compact exact all original staged parent listings"));}
    for (i,q) in d.frontiers.iter().enumerate() {
        checkpoint()?;
        if q.rows!=*plan.sql.rows(i)? || q.root!=*plan.sql.root(i)? {
            return Err(ReconcileError::Invariant("compact allN+1 full native/SQL frontier binding"));
        }
    }
    Ok(recipe)
}

fn native_graph(record: &budget::Record, plan: &Plan) -> budget::Record {
    let mut graph=record.clone();
    graph.objects.retain(|o| !plan.additional.iter().any(|future|future.role==o.role && future.path==o.path
        && matches!(o.role.as_str(),"original_compact_ready"|"original_compact_native"|"original_compact_intent"|"original_compact_progress"|"ordered_receipt")));
    graph.rows=plan.before.rows.clone();graph.root=plan.before.root.clone();graph.turns=plan.before.turns;
    graph
}
fn member_identity(object: &budget::Object) -> Result<MemberIdentity> {
    let key=|key:&budget::Key| {let key=key.described();MemberKey{device:key.device,inode:key.inode,uid:key.uid}};
    Ok(MemberIdentity{role:object.role.clone(),path:object.path.clone(),original:key(&object.original),parent:key(&object.parent),
        bytes:object.bytes,digest:object.digest.clone().ok_or(ReconcileError::Invariant("compact signed actual member digest absent"))?})
}

pub(in crate::unix_node_archive::reacquire) fn verify_compact_lineage(archive:&VerifiedNodeStateArchive,
    current:&budget::Record, prior:&budget::Record, predecessor:&ContentId,
    ordered:&sync_extend_journal::OriginalUnixTransitionRecord, global_turn:u32,
    read:&impl Fn(&Slot,usize)->Result<Vec<u8>>, checkpoint:&impl Fn()->Result<()>) -> Result<()> {
    checkpoint()?;
    let sync_extend_journal::OriginalUnixTransitionInput::OriginalReceivedCompactPrefixV6{
        request,index,expected,root,plan:plan_hash,ready:ready_hash,native:native_hash}=&ordered.input else {
        return Err(ReconcileError::Invariant("compact exact original lineage tag"));
    };
    let first=global_turn.checked_sub(*index).ok_or(ReconcileError::Invariant("compact exact original lineage turn"))?;
    if current.objects.iter().filter(|o|o.role=="original_compact_plan" && o.digest.as_ref()==Some(plan_hash)).count()!=1 {
        return Err(ReconcileError::Invariant("compact unique exact historical parent plan"));
    }
    let get=|slot:Slot,role:&str,digest:&ContentId,maximum:usize| -> Result<Vec<u8>> {
        let object=current.objects.iter().find(|o|o.role==role && o.path==slot.parts.join("/"))
            .ok_or(ReconcileError::Invariant("compact actual historical metadata member absent"))?;
        let bytes=read(&slot,maximum)?;
        if object.digest.as_ref()!=Some(digest) || ContentId::hash(&bytes)!=*digest || object.bytes!=bytes.len() as u64 {
            return Err(ReconcileError::Invariant("compact historical exact actual member bytes"));
        }
        Ok(bytes)
    };
    let plan_object=current.objects.iter().find(|o|o.role=="original_compact_plan" && o.digest.as_ref()==Some(plan_hash)).unwrap();
    let preliminary=read(&Slot::new(true,&[&plan_object.path]),Kind::Plan.maximum_bytes())?;
    let p=plan(archive,&preliminary)?;let g=p.before.generation;
    let plan_bytes=get(group_slot(g,first,"plan"),"original_compact_plan",plan_hash,Kind::Plan.maximum_bytes())?;
    if plan_bytes!=preliminary {return Err(ReconcileError::Invariant("compact exact signed canonical plan slot"));}
    let ready_slot=group_slot(g,first,"ready");
    let ready_bytes=get(ready_slot.clone(),"original_compact_ready",ready_hash,Kind::Ready.maximum_bytes())?;
    let recipe=ready(archive,&p,&plan_bytes,&ready_bytes,checkpoint)?;
    let native_bytes=get(step_slot(g,global_turn,"native"),"original_compact_native",native_hash,8192)?;
    let n:NativeMetadata=decode(archive,Kind::Native,&native_bytes)?.metadata()?;
    let progress_slot=step_slot(g,global_turn,"progress");
    let progress_digest=current.objects.iter().find(|o|o.role=="original_compact_progress" && o.path==progress_slot.parts.join("/"))
        .and_then(|o|o.digest.as_ref()).ok_or(ReconcileError::Invariant("compact signed actual ordered creator progress absent"))?;
    let progress_bytes=get(progress_slot,"original_compact_progress",progress_digest,8192)?;
    let progress:ProgressMetadata=decode(archive,Kind::Progress,&progress_bytes)?.metadata()?;
    let receipt_slot=step_slot(g,global_turn,"ordered");
    let receipt=current.objects.iter().find(|o|o.role=="ordered_receipt" && o.path==receipt_slot.parts.join("/"))
        .ok_or(ReconcileError::Invariant("compact historical actual ordered member absent"))?;
    let actual_ready=current.objects.iter().find(|o|o.role=="original_compact_ready" && o.path==ready_slot.parts.join("/"))
        .ok_or(ReconcileError::Invariant("compact historical same actual ready member absent"))?;
    let canonical=serde_json::to_vec(ordered)?;let i=*index as usize;
    if i>=p.sql.operations() || !equal(&p.before,prior)? || p.predecessor!=*predecessor || p.request!=*request
        || p.before.turns!=first || ordered.turn!=p.sql.first_turn()+*index || n.domain!=Kind::Native.domain()
        || n.request!=*request || n.plan!=*plan_hash || n.ready!=*ready_hash || n.index!=*index
        || n.before!=ordered.before || n.after!=ordered.after || n.before!=*p.sql.rows(i)? || n.after!=*p.sql.rows(i+1)?
        || *expected!=*p.sql.root(i)? || *root!=*p.sql.root(i+1)?
        || n.graph!=digest(&recipe.frontier(i+1,checkpoint)?.0)? || n.ready_member!=member_identity(actual_ready)?
        || progress.domain!=Kind::Progress.domain() || progress.request!=*request || progress.plan!=*plan_hash
        || progress.ready!=*ready_hash || progress.native!=*native_hash || progress.index!=*index
        || progress.receipt!=member_identity(receipt)? || receipt.digest.as_ref()!=Some(&ContentId::hash(&canonical))
        || receipt.bytes!=canonical.len() as u64 {
        return Err(ReconcileError::Invariant("compact original complete historical native/Q/creator progress lineage"));
    }
    checkpoint()
}

impl ReacquiredOriginalUnixNode<'_, '_> {
    // One caller policy for both normal and authenticated pending admission.
    // A signed description is not a substitute for rechecking finite offered
    // layouts before any content observation/read or future creator.
    fn compact_content_admission(&self, sql: &OriginalUnixCompactPrefixDescription,
        limits: &sync_extend_core_model::limits::LocalLimits) -> Result<u64> {
        limits.validate()?;
        let mut offered=0u64;let mut chunks=0usize;
        for signed in &sql.envelope().signed_page.page.operations {
            self.check_execution()?;
            let Change::Put{entry}=&signed.operation.payload.change else {
                return Err(ReconcileError::Invariant("compact file Put only"));
            };
            let content=entry.content.as_ref().ok_or(ReconcileError::Invariant("compact nonempty content required"))?;
            offered=offered.checked_add(content.length).ok_or(ReconcileError::ResourceLimit("compact offered byte overflow"))?;
            chunks=chunks.checked_add(content.chunks.len()).ok_or(ReconcileError::ResourceLimit("compact offered chunk overflow"))?;
            if content.length==0 || content.length>limits.max_file_bytes.min(self.bounds.maximum_file_bytes).min(32*1024*1024)
                || offered>limits.max_staging_bytes.min(limits.max_internal_worktree_bytes).min(self.bounds.maximum_total_bytes).min(32*1024*1024)
                || chunks>limits.max_scan_chunks.min(4096) {
                return Err(ReconcileError::ResourceLimit("compact whole offered layout before verification IO"));
            }
            if let Some(metadata)=&entry.metadata {
                crate::filesystem::platform_metadata_for_apply(&crate::filesystem::projected_metadata(metadata)?)?;
            }
        }
        self.check_execution()?;Ok(offered)
    }

    fn compact_file_bytes(&self, content: &sync_extend_core_model::FileManifest) -> Result<Vec<u8>> {
        let length=usize::try_from(content.length)
            .map_err(|_|ReconcileError::ResourceLimit("compact bounded file buffer width"))?;
        let mut bytes=Vec::new();
        bytes.try_reserve_exact(length)
            .map_err(|_|ReconcileError::ResourceLimit("compact bounded file buffer allocation"))?;
        for chunk in &content.chunks {
            self.check_execution()?;
            let id=chunk.content_id.as_str();let slot=Slot::new(true,&["cas","objects",&id[..2],id]);
            let held=self.observed.get(&slot)
                .ok_or(ReconcileError::Invariant("compact every offered CAS original retained before staging"))?;
            if held.bytes()?!=chunk.length as u64 {
                return Err(ReconcileError::Invariant("compact actual offered chunk finite length"));
            }
            let part=read_observed(held,self.execution_deadline)?;
            if part.len() as u64!=chunk.length as u64 || ContentId::hash(&part)!=chunk.content_id
                || bytes.len().checked_add(part.len()).is_none_or(|n|n as u64>content.length) {
                return Err(ReconcileError::Unstable);
            }
            bytes.extend_from_slice(&part);
        }
        if bytes.len() as u64!=content.length || ContentId::hash(&bytes)!=content.content_id {
            return Err(ReconcileError::Unstable);
        }
        self.check_execution()?;Ok(bytes)
    }

    fn reserve_compact_group(&self, plan: &Plan, encoded: &[u8], sql: &OriginalUnixCompactPrefixDescription,
        offered: u64, caller: &sync_extend_core_model::limits::LocalLimits) -> Result<()> {
        let n=plan.members.len();
        if self.compact_content_admission(sql,caller)?!=offered {
            return Err(ReconcileError::Invariant("compact complete offered layout reservation differs"));
        }
        sql.fixed_maximum_encoding_bytes()?;
        if plan.additional.iter().any(|o|o.bytes>self.bounds.maximum_file_bytes) {
            return Err(ReconcileError::ResourceLimit("compact every future member caller file byte cap"));
        }
        let metadata=plan.additional.iter().filter(|o|o.role!="work_file").try_fold(
            completion_frames::MAX_FRAME_BYTES as u64,|sum,o|sum.checked_add(o.bytes))
            .ok_or(ReconcileError::ResourceLimit("compact all metadata and final frame byte overflow"))?;
        // The authenticated closed predecessor is the reservation baseline.
        // A same-request plan-only resume already observes the plan file;
        // charging that current observation and the same future plan twice
        // would reject a request that fitted before its durable checkpoint.
        // Actual current objects still pass the complete inventory/FD audit;
        // only the arithmetic projection uses the signed predecessor here.
        let existing=plan.before.objects.iter().try_fold(0u64,|sum,o|sum.checked_add(o.bytes))
            .ok_or(ReconcileError::ResourceLimit("compact existing held byte overflow"))?;
        reserve_counts(n,plan.before.objects.len(),self.created.len()+self.creations.len(),
            self.bounds.maximum_creations,existing,offered,metadata)?;
        if plan.before.objects.len().checked_add(plan.additional.len()).and_then(|n|n.checked_add(1))
            .is_none_or(|n|n>caller.max_storage_entries) {
            return Err(ReconcileError::ResourceLimit("compact whole object/frame storage entry budget"));
        }
        let maximum=budget::Key::observed(UnixProtectedArtifactKey{device:u64::MAX,inode:u64::MAX,uid:u32::MAX});
        let mut initial=plan.before.clone();
        let mut plan_object=plan.additional.iter().find(|o|o.role=="original_compact_plan").unwrap().clone();
        plan_object.original=maximum.clone();plan_object.parent=maximum.clone();plan_object.bytes=u64::MAX;
        plan_object.digest=Some(ContentId::hash(encoded));initial.objects.push(plan_object);
        let mut listing=plan.listings.clone();
        listing.iter_mut().find(|l|l.data && l.parent.is_empty()).unwrap().children
            .push(group_slot(plan.before.generation,plan.before.turns,"plan").name().into());
        for member in &plan.members {
            let slot=slot_checked(&member.staging)?;
            let mut object=plan.additional.iter().find(|o|o.role=="work_file" && o.path==slot.parts.join("/")).unwrap().clone();
            object.original=maximum.clone();object.parent=maximum.clone();object.projected_metadata=Some(budget::future_metadata());
            initial.objects.push(object);
            listing.iter_mut().find(|l|!l.data && l.parent==slot.parent().parts).unwrap().children.push(slot.name().into());
        }
        for l in &mut listing {l.children.sort();}
        for object in &mut initial.objects {
            object.original=maximum.clone();object.parent=maximum.clone();
            if object.role=="work_file" {object.projected_metadata=Some(budget::future_metadata());}
        }
        // Sizing-only worst-width graph: no claim of live or distinct inodes.
        // Every complete future G has identical keys/metadata encoded widths;
        // all alternate target/staging paths are separately closed-budgeted.
        let frontiers=(0..=n).map(|i|Ok(Frontier{rows:plan.sql.rows(i)?.clone(),root:plan.sql.root(i)?.clone(),
            graph:ContentId::hash(&[]),listings:ContentId::hash(&[])})).collect::<Result<Vec<_>>>()?;
        let description=Description{domain:DOMAIN.into(),request:plan.request.clone(),predecessor:plan.predecessor.clone(),
            bounds:plan.bounds.clone(),first_turn:plan.before.turns,initial,listings:listing,steps:plan.members.iter()
                .map(|m|prefix::Member{staging:m.staging.clone(),target:m.target.clone(),replacing:m.replacing}).collect(),frontiers};
        let body=serde_json::to_vec(&description)?;
        let nested=wire_length(body.len())?;
        let ready_metadata=ReadyMetadata{domain:Kind::Ready.domain().into(),plan:ContentId::hash(encoded),
            request:plan.request.clone(),predecessor:plan.predecessor.clone(),bounds:plan.bounds.clone(),
            sql:ContentId::hash(decode(self.archive,Kind::Plan,encoded)?.sql())};
        // Same exact frame length gate used by signing/reader, before creator.
        let placeholder=vec![0;nested];
        Frame::signing_bytes(Kind::Ready,&serde_json::to_vec(&ready_metadata)?,&[],&placeholder)?;
        let mut before=plan.before.clone();let mut additional=plan.additional.clone();
        for o in &mut additional {if o.digest.is_none(){o.digest=Some(ContentId::hash(&[]));}}
        for i in 0..=n {
            self.check_execution()?;self.require_next_close_budget(&before,&additional,n as u32)?;
            if let Some(member)=plan.members.get(i) {
                let stage=slot_checked(&member.staging)?;let target=slot_checked(&member.target)?;
                if member.replacing {
                    let old=before.objects.iter_mut().find(|o|o.role=="work_file" && o.path==target.parts.join("/"))
                        .ok_or(ReconcileError::Invariant("compact finite future existing replacement"))?;
                    old.path=stage.parts.join("/");old.parent=maximum.clone();
                }
                let new=additional.iter_mut().find(|o|o.role=="work_file" && o.path==stage.parts.join("/")).unwrap();
                new.path=target.parts.join("/");new.parent=maximum.clone();
            }
        }
        Ok(())
    }

    fn verify_compact_listings(&self, plan: &Plan, recipe: &ReadonlyCompactPrefix, index: usize) -> Result<()> {
        let (_,mut expected)=recipe.frontier(index,||self.check_execution())?;
        let root=expected.iter_mut().find(|l|l.data && l.parent.is_empty())
            .ok_or(ReconcileError::Invariant("compact complete data root listing absent"))?;
        for o in &self.record.objects {
            if plan.additional.iter().any(|future|future.role==o.role && future.path==o.path)
                && matches!(o.role.as_str(),"original_compact_ready"|"original_compact_native"|"original_compact_intent"|"original_compact_progress"|"ordered_receipt") {
                root.children.push(o.path.clone());
            }
        }
        root.children.sort();
        if expected!=self.durable_original_listings()? {return Err(ReconcileError::Invariant("compact actual complete directory listings differ"));}
        Ok(())
    }

    fn publish_compact_progress(&mut self, prefix: &PreparedOriginalUnixCompactPrefix, plan: &Plan,
        plan_bytes: &[u8], ready_bytes: &[u8], recipe: &ReadonlyCompactPrefix, index: usize,
        native_bytes: &[u8]) -> Result<()> {
        self.verify_original_graph()?;
        require_current_generation(self.root(true), plan.before.generation, self.execution_deadline)?;
        let turn=plan.before.turns+index as u32;
        let ready_slot=group_slot(plan.before.generation,plan.before.turns,"ready");
        let native_slot=step_slot(plan.before.generation,turn,"native");
        let receipt_slot=step_slot(plan.before.generation,turn,"ordered");
        let ready_object=self.prefix_metadata_object(&ready_slot,"original_compact_ready",ready_bytes)?;
        let native:NativeMetadata=decode(self.archive,Kind::Native,native_bytes)?.metadata()?;
        let (graph,_)=recipe.frontier(index+1,||self.check_execution())?;
        if self.held_metadata_bytes(&ready_slot,Kind::Ready.maximum_bytes())?!=ready_bytes
            || self.held_metadata_bytes(&native_slot,8192)?!=native_bytes
            || native.domain!=Kind::Native.domain() || native.request!=plan.request
            || native.plan!=ContentId::hash(plan_bytes) || native.ready!=ContentId::hash(ready_bytes)
            || native.index!=index as u32 || native.before!=*plan.sql.rows(index)? || native.after!=*plan.sql.rows(index+1)?
            || native.graph!=digest(&graph)? || native.ready_member!=member_identity(&ready_object)?
            || !equal(&native_graph(&self.record,plan),&graph)? || self.record.rows!=*plan.sql.rows(index+1)?
            || self.record.turns!=turn+1 {
            return Err(ReconcileError::Invariant("compact progress exact actual native/SQL/ready projection"));
        }
        self.verify_compact_listings(plan,recipe,index+1)?;
        let manifest=self.journal.as_mut().ok_or(ReconcileError::Invariant("compact progress actual Journal absent"))?
            .observe_received_original_compact_prefix(prefix,index+1)?;
        if manifest!=plan.sql.manifest(index+1)? || manifest!=self.manifest {
            return Err(ReconcileError::Invariant("compact progress complete actual acknowledged manifest differs"));
        }
        let device=self.journal.as_mut().unwrap().original_metadata_device()?;
        self.require_held_original_approvals(plan.sql.envelope(),&device)?;
        // The actual creator ACK was consumed by OriginalUnixCommittedLocal.
        // An observed bytes-equal occupied receipt never enters this signer.
        let file=self.created.get(&receipt_slot)
            .ok_or(ReconcileError::Invariant("compact signed progress requires actual ordered creator ACK"))?;
        let bytes=file.read_bounded()?;
        let receipt=self.describe_created(&receipt_slot,"ordered_receipt",&bytes)?;
        let progress=ProgressMetadata{domain:Kind::Progress.domain().into(),request:plan.request.clone(),
            plan:ContentId::hash(plan_bytes),ready:ContentId::hash(ready_bytes),native:ContentId::hash(native_bytes),
            index:index as u32,receipt:member_identity(&receipt)?};
        let encoded=sign(self.archive,Kind::Progress,&progress,&[],&[])?;
        let slot=step_slot(plan.before.generation,turn,"progress");
        self.create(&slot,&encoded)?;
        self.record.objects.push(self.describe_created(&slot,"original_compact_progress",&encoded)?);
        self.created[&slot].verify()?;
        self.check_execution()
    }
}

impl<'a,'n> ReacquiredOriginalUnixNode<'a,'n> {
    fn sync_compact_member(&self, slot:&Slot) -> Result<()> {
        let deadline=self.execution_deadline.ok_or(ReconcileError::Invariant("compact actual sync finite deadline absent"))?;
        match (self.created.get(slot),self.observed.get(slot)) {
            (Some(file),None)=>file.sync_original_and_parent_until(deadline)?,
            (None,Some(file))=>file.sync_original_and_parent_until(deadline)?,
            _=>return Err(ReconcileError::Invariant("compact sync requires exactly one actual held original")),
        }
        Ok(())
    }

    /// Explicit v6 opt-in. Normal legacy pages retain their original admission
    /// and encoding. This consumes the same real owner through actual close.
    pub fn apply_received_original_compact_page(mut self, request:&ContentId,
        limits:&sync_extend_core_model::limits::LocalLimits)
        -> std::result::Result<super::super::super::original::ClosedOriginalUnixPage,UnixGenerationReacquireFailure<'a,'n>> {
        let already=(|| -> Result<bool> {
            self.check_execution()?;
            let envelope=self.journal.as_mut().ok_or(ReconcileError::Invariant("compact actual Journal absent"))?
                .original_retained_envelope(request)?;
            let page=&envelope.signed_page.page;
            Ok(page.operations.len()>1 && page.operations.last().is_some_and(|op|
                self.manifest.version_vector.get(&page.origin_device)>=op.operation.payload.origin_seq))
        })();
        match already {
            // Reuse the exact existing original-domain full-materialized
            // observer/approval/close; never stage or receive an applied page.
            Ok(true)=>return self.apply_received_original_page(request,limits),
            Ok(false)=>{},
            Err(error)=>return Err(UnixGenerationReacquireFailure{error,original:Some(self),original_close:None}),
        }
        self.prepare_compact_native(request,limits)?.apply()
    }

    // All finite admissions precede the first actual plan/staging creator.
    fn prepare_compact_native(mut self, request:&ContentId, limits:&sync_extend_core_model::limits::LocalLimits)
        -> std::result::Result<PreparedCompactNative<'a,'n>,UnixGenerationReacquireFailure<'a,'n>> {
        let result=(|| -> Result<_> {
            limits.validate()?;self.verify()?;
            if self.pending_forwarded.is_some() || self.original_recovery.is_some() || self.original_resume_plan.is_some()
                || self.original_pending_journal.is_some() || self.original_prefix.is_some() || self.original_prefix_journal.is_some()
                || self.original_prefix_plan_only.is_some() || self.original_subtree.is_some() || self.original_subtree_journal.is_some()
                || self.original_subtree_plan_only.is_some() || self.original_relocation.is_some() || self.original_relocation_journal.is_some()
                || self.original_relocation_plan_only.is_some() || self.original_compact.is_some() || self.original_compact_journal.is_some() {
                return Err(ReconcileError::Invariant("compact normal excludes every pending protocol"));
            }
            let envelope=self.journal.as_mut().unwrap().original_retained_envelope(request)?;
            self.require_original_approvals(&envelope)?;
            let prefix=self.journal.as_mut().unwrap().prepare_received_original_compact_prefix(request,
                &envelope.source.public_key,limits.max_storage_entries)?;
            let sql=prefix.description()?;
            if sql.first_turn()!=0 {return Err(ReconcileError::Invariant("compact requires freshly reacquired closed generation"));}
            let g=self.record.generation;let first=self.record.turns;
            let plan_slot=group_slot(g,first,"plan");let ready_slot=group_slot(g,first,"ready");
            let mut before=self.record.clone();let mut listings=self.durable_original_listings()?;
            if let Some(saved)=self.original_compact_plan_only.as_ref() {
                let file=self.observed.get(&plan_slot).ok_or(ReconcileError::Invariant("compact plan-only actual FD absent"))?;
                if read_observed(file,self.execution_deadline)?!=saved.bytes || saved.plan.request!=*request
                    || decode(self.archive,Kind::Plan,&saved.bytes)?.sql()!=prefix.description_bytes() {
                    return Err(ReconcileError::Invariant("compact plan-only exact authenticated same-session projection"));
                }
                let object=description_object(&plan_slot,"original_compact_plan",file,&saved.bytes)?;
                before.objects.retain(|o|!equal(o,&object).unwrap_or(false));
                listings.iter_mut().find(|l|l.data && l.parent.is_empty()).unwrap().children.retain(|n|n!=plan_slot.name());
                if !equal(&before,&saved.plan.before)? || listings!=saved.plan.listings {
                    return Err(ReconcileError::Invariant("compact plan-only complete before inventory/absence differs"));
                }
            }
            let future=budget::Key::observed(self.root(true).key()?);
            let object=|role:&str,slot:&Slot,bytes:u64,digest:Option<ContentId>|budget::Object{role:role.into(),
                path:slot.parts.join("/"),original:future.clone(),parent:future.clone(),bytes,digest,
                projected_metadata:if slot.data {None}else{Some(budget::future_metadata())}};
            let mut additional=vec![object("original_compact_plan",&plan_slot,Kind::Plan.maximum_bytes() as u64,None),
                object("original_compact_ready",&ready_slot,Kind::Ready.maximum_bytes() as u64,None)];
            let mut members=Vec::new();let mut offered=0u64;
            for (i,signed) in envelope.signed_page.page.operations.iter().enumerate() {
                self.check_execution()?;
                let Change::Put{entry}=&signed.operation.payload.change else {return Err(ReconcileError::Invariant("compact file Put only"));};
                let content=entry.content.as_ref().ok_or(ReconcileError::Invariant("compact nonempty content required"))?;
                offered=offered.checked_add(content.length).ok_or(ReconcileError::ResourceLimit("compact offered byte overflow"))?;
                let target=Slot{data:false,parts:entry.path.as_str().split('/').map(str::to_owned).collect()};
                let stage=Slot::new(false,&[".sync-extend",&format!("unix-retained-prefix-{g}-{first}-{i}.bin")]);
                if !self.directories.contains_key(&stage.parent()) || !target.parent().parts.is_empty() && !self.directories.contains_key(&target.parent()) {
                    return Err(ReconcileError::Invariant("compact existing actual original parents required"));
                }
                members.push(prefix::Member{staging:(false,stage.parts.clone()),target:(false,target.parts),
                    replacing:self.manifest.entries.contains_key(&entry.entry_id)});
                additional.push(object("work_file",&stage,content.length,Some(content.content_id.clone())));
                for (role,suffix,cap) in [("original_compact_native","native",8192),("original_compact_intent","intent",4096),
                    ("ordered_receipt","ordered",65536),("original_compact_progress","progress",8192)] {
                    additional.push(object(role,&step_slot(g,first+i as u32,suffix),cap,None));
                }
            }
            let held=self.record.objects.iter().filter(|o|o.role=="work_file" && o.path.starts_with(".sync-extend/"))
                .try_fold(offered,|sum,o|sum.checked_add(o.bytes));
            if held.is_none_or(|n|n>limits.max_internal_worktree_bytes) {
                return Err(ReconcileError::ResourceLimit("compact whole retained/prepared internal work bytes"));
            }
            let metadata=PlanMetadata{domain:Kind::Plan.domain().into(),request:request.clone(),predecessor:self.record_digest.clone(),
                bounds:caller_bounds(self.inspection,self.bounds,limits)?,before:serde_json::to_value(&before)?,
                members:serde_json::to_value(&members)?,listings:serde_json::to_value(&listings)?,additional:serde_json::to_value(&additional)?};
            let encoded=sign(self.archive,Kind::Plan,&metadata,prefix.description_bytes(),&[])?;
            let plan=plan(self.archive,&encoded)?;
            self.reserve_compact_group(&plan,&encoded,&sql,offered,limits)?;
            if self.original_compact_plan_only.as_ref().is_some_and(|saved|saved.bytes!=encoded) {
                return Err(ReconcileError::Invariant("compact plan-only deterministic complete signed plan differs"));
            }
            // Two finite verification passes (before creators and just before
            // each staging write), at most one file+one chunk buffer at a time.
            for signed in &envelope.signed_page.page.operations {
                let Change::Put{entry}=&signed.operation.payload.change else {unreachable!()};
                drop(self.compact_file_bytes(entry.content.as_ref().unwrap())?);
            }
            self.observe_forwarded_native()?;self.require_original_approvals(&envelope)?;
            self.poisoned=true;
            if self.original_compact_plan_only.is_none() {
                self.create(&plan_slot,&encoded)?;
                self.record.objects.push(self.describe_created(&plan_slot,"original_compact_plan",&encoded)?);
            }
            self.original_compact_plan_only=None;
            crate::fault::checkpoint("unix_original_compact_plan_durable_before_staging");
            for (i,signed) in envelope.signed_page.page.operations.iter().enumerate() {
                let Change::Put{entry}=&signed.operation.payload.change else {unreachable!()};
                let bytes=self.compact_file_bytes(entry.content.as_ref().unwrap())?;
                let slot=slot_checked(&plan.members[i].staging)?;self.create_with_metadata(&slot,&bytes,entry.metadata.as_ref())?;
                self.record.objects.push(self.describe_created(&slot,"work_file",&bytes)?);
                crate::fault::checkpoint_indexed("unix_original_compact_raw_staging_before_ready",i);
            }
            let sql_frontiers=(0..=sql.operations()).map(|i|Ok((sql.rows(i)?.clone(),sql.root(i)?.clone()))).collect::<Result<Vec<_>>>()?;
            let steps=plan.members.iter().map(|m|prefix::Member{staging:m.staging.clone(),target:m.target.clone(),replacing:m.replacing}).collect();
            let recipe=ReadonlyCompactPrefix::from_observed_parts(request.clone(),plan.predecessor.clone(),plan.bounds.clone(),first,
                self.record.clone(),self.durable_original_listings()?,steps,sql_frontiers,||self.check_execution())?;
            let native=recipe.encode_readonly(self.archive,||self.check_execution())?;
            let ready_metadata=ReadyMetadata{domain:Kind::Ready.domain().into(),plan:ContentId::hash(&encoded),request:request.clone(),
                predecessor:plan.predecessor.clone(),bounds:plan.bounds.clone(),sql:ContentId::hash(prefix.description_bytes())};
            let ready_bytes=sign(self.archive,Kind::Ready,&ready_metadata,&[],&native)?;
            ready(self.archive,&plan,&encoded,&ready_bytes,||self.check_execution())?;
            self.create(&ready_slot,&ready_bytes)?;
            self.record.objects.push(self.describe_created(&ready_slot,"original_compact_ready",&ready_bytes)?);
            crate::fault::checkpoint("unix_original_compact_group_ready_durable_before_effect");
            Ok((prefix,encoded,ready_bytes))
        })();
        match result {Ok((prefix,plan,ready))=>Ok(PreparedCompactNative{node:Some(self),prefix,plan,ready,limits:limits.clone(),next:0}),
            Err(error)=>Err(UnixGenerationReacquireFailure{error,original:Some(self),original_close:None})}
    }
}

impl<'a,'n> PreparedCompactNative<'a,'n> {
    /// Execute the actual complete page capability. Construction remains
    /// private to all-N preparation; there is no bytes-only public adapter.
    fn apply(mut self) -> std::result::Result<super::super::super::original::ClosedOriginalUnixPage,
        UnixGenerationReacquireFailure<'a,'n>> {
        let mut node=self.node.take().expect("same actual compact original owner");
        let result=(|| -> Result<_> {
            let plan=plan(node.archive,&self.plan)?;
            let recipe=ready(node.archive,&plan,&self.plan,&self.ready,||node.check_execution())?;
            let sql=self.prefix.description()?;
            if sql.request()?!=plan.request || self.prefix.description_bytes()!=decode(node.archive,Kind::Plan,&self.plan)?.sql() {
                return Err(ReconcileError::Invariant("compact actual same-session full SQL description"));
            }
            let generation=plan.before.generation;let first=plan.before.turns;
            let plan_slot=group_slot(generation,first,"plan");let ready_slot=group_slot(generation,first,"ready");
            for i in self.next..sql.operations() {
                node.check_execution()?;
                require_current_generation(node.root(true),generation,node.execution_deadline)?;
                let (before,_)=recipe.frontier(i,||node.check_execution())?;
                if !node.poisoned || node.record.generation!=generation || node.record.turns!=first+i as u32
                    || node.record_digest!=plan.predecessor || plan.bounds!=caller_bounds(node.inspection,node.bounds,&self.limits)?
                    || !equal(&native_graph(&node.record,&plan),&before)? {
                    return Err(ReconcileError::Invariant("compact actual original ready phase/full before/caller"));
                }
                node.verify_compact_listings(&plan,&recipe,i)?;node.verify_original_graph()?;
                let actual=node.journal.as_mut().expect("same actual compact Journal")
                    .observe_received_original_compact_prefix(&self.prefix,i)?;
                if actual!=sql.manifest(i)? || actual!=node.manifest {
                    return Err(ReconcileError::Invariant("compact complete current original manifest before"));
                }
                let device=node.journal.as_mut().unwrap().original_metadata_device()?;
                node.require_held_original_approvals(sql.envelope(),&device)?;
                let stage=slot_checked(&plan.members[i].staging)?;let target=slot_checked(&plan.members[i].target)?;
                if plan.members[i].replacing {
                    if node.created.contains_key(&stage) {node.exchange_current_file(&target,&stage)?;}
                    else {node.exchange_ready_observed(&target,&stage)?;}
                } else {node.relocate_held(&stage,&target)?;}
                node.sync_compact_member(&target)?;
                if plan.members[i].replacing {node.sync_compact_member(&stage)?;}
                node.sync_compact_member(&ready_slot)?;
                node.directories[&stage.parent()].sync_original_until(node.execution_deadline
                    .ok_or(ReconcileError::Invariant("compact actual source parent deadline"))?)?;
                let (after,_)=recipe.frontier(i+1,||node.check_execution())?;
                let metadata:Vec<_>=node.record.objects.iter().filter(|o|plan.additional.iter().any(|future|
                    future.role==o.role && future.path==o.path && matches!(o.role.as_str(),"original_compact_ready"
                    |"original_compact_native"|"original_compact_intent"|"original_compact_progress"|"ordered_receipt"))).cloned().collect();
                node.record=after.clone();node.record.objects.extend(metadata);
                node.record.rows=sql.rows(i)?.clone();node.record.root=sql.root(i)?.clone();node.record.turns=first+i as u32;
                crate::fault::checkpoint_indexed("unix_original_compact_effect_before_completion",i);
                node.verify_original_graph()?;node.verify_compact_listings(&plan,&recipe,i+1)?;
                if !equal(&native_graph(&node.record,&plan),&after)? {
                    return Err(ReconcileError::Invariant("compact actual complete native G after"));
                }
                node.manifest=sql.manifest(i+1)?;node.observe_forwarded_native()?;
                let native=NativeMetadata{domain:Kind::Native.domain().into(),request:plan.request.clone(),
                    plan:ContentId::hash(&self.plan),ready:ContentId::hash(&self.ready),index:i as u32,
                    before:sql.rows(i)?.clone(),after:sql.rows(i+1)?.clone(),graph:digest(&after)?,
                    ready_member:member_identity(&node.prefix_metadata_object(&ready_slot,"original_compact_ready",&self.ready)?)?};
                let native_bytes=sign(node.archive,Kind::Native,&native,&[],&[])?;
                let native_slot=step_slot(generation,first+i as u32,"native");
                let intent_slot=step_slot(generation,first+i as u32,"intent");
                let receipt_slot=step_slot(generation,first+i as u32,"ordered");
                node.create(&native_slot,&native_bytes)?;
                node.record.objects.push(node.describe_created(&native_slot,"original_compact_native",&native_bytes)?);
                crate::fault::checkpoint_indexed("unix_original_compact_completion_durable_before_sql",i);
                require_current_generation(node.root(true),generation,node.execution_deadline)?;
                node.verify_original_graph()?;
                let device=node.journal.as_mut().unwrap().original_metadata_device()?;
                node.require_held_original_approvals(sql.envelope(),&device)?;
                let mut journal=node.journal.take().expect("same actual compact SQL owner");
                let committed=(|| -> Result<_> {
                    let step=journal.prepare_received_original_compact_step(&self.prefix,i,node.root(true),
                        &plan.predecessor,&plan.bounds,node.prefix_actual_member(&plan_slot)?,&self.plan,
                        node.prefix_actual_member(&ready_slot)?,&self.ready,node.prefix_actual_member(&native_slot)?,
                        &native_bytes,self.limits.max_storage_entries)?;
                    let intent=step.durable_intent_bytes().to_vec();node.create(&intent_slot,&intent)?;
                    node.record.objects.push(node.describe_created(&intent_slot,"original_compact_intent",&intent)?);
                    let phase=journal.commit_received_original_compact_step(step,&node.created[&intent_slot])?;
                    crate::fault::checkpoint_indexed("unix_original_compact_sqlafter_before_ordered",i);
                    let receipt=phase.receipt_bytes()?.to_vec();node.create(&receipt_slot,&receipt)?;
                    node.record.objects.push(node.describe_created(&receipt_slot,"ordered_receipt",&receipt)?);
                    node.observe_forwarded_native()?;
                    phase.finish(&node.created[&receipt_slot]).map_err(Into::into)
                })();
                node.journal=Some(journal);
                let actual=committed?;node.record.rows=actual.rows;node.record.root=actual.root;node.record.turns+=1;
                crate::fault::checkpoint_indexed("unix_original_compact_ordered_before_progress",i);
                node.publish_compact_progress(&self.prefix,&plan,&self.plan,&self.ready,&recipe,i,&native_bytes)?;
                crate::fault::checkpoint_indexed("unix_original_compact_progress_before_next",i);
            }
            let (manifest,device)=node.journal.as_mut().unwrap()
                .observe_received_original_compact_final_prefix_device(&self.prefix)?;
            node.manifest=manifest.clone();node.observe_forwarded_native()?;
            let envelope=sql.envelope();node.require_held_original_approvals(envelope,&device)?;
            let identity=node.held_transport_identity(&device)?;let page=&envelope.signed_page.page;
            let receipt=sync_extend_transport::SignedOriginalPageAppliedReceipt::sign(&identity,
                sync_extend_transport::OriginalPageAppliedReceipt{protocol_version:sync_extend_core_model::PROTOCOL_VERSION,
                    space_id:page.space_id.clone(),device_id:page.receiver_device.clone(),origin_device:page.origin_device.clone(),
                    channel_binding:page.channel_binding.clone(),request_id:plan.request,
                    last_offered_sequence:page.operations.last().unwrap().operation.payload.origin_seq,
                    applied_snapshot:manifest.root()?,applied_vector:manifest.version_vector})
                .map_err(|_|ReconcileError::Invariant("compact original complete page Applied signing"))?;
            receipt.verify(identity.peer_identity(),page)
                .map_err(|_|ReconcileError::Invariant("compact original Applied exact original domain"))?;
            node.poisoned=false;node.verify()?;Ok(receipt)
        })();
        let receipt=match result {Ok(v)=>v,Err(error)=>return Err(UnixGenerationReacquireFailure{
            error,original:Some(node),original_close:None})};
        let closed=node.close_next_generation()?;
        Ok(super::super::super::original::ClosedOriginalUnixPage{receipt,closed})
    }
}
