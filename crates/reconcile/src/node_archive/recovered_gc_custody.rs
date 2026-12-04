use super::super::{ReacquiredClosedNodeReadScope, RecoveredFileProtection};
use super::*;
use sync_extend_journal::{
    GcExecutionIntent, GcQuarantineIntent, GcQuarantineState, RecoveredGcCustody,
    RecoveredGcCustodyPhase as Phase,
};

fn paths(data: &Path, plan: &GcQuarantineIntent) -> (PathBuf, PathBuf) {
    let tmp = data.join("cas/tmp");
    (
        tmp.join(format!("gc-{}.owner", plan.plan_id)),
        tmp.join(format!("gc-{}.object", plan.plan_id)),
    )
}

fn namespace(read: &ReacquiredClosedNodeReadScope, path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .ok_or(ReconcileError::Invariant("GC custody slot parent absent"))?;
    if !read.expected_membership.contains_key(parent) || path.try_exists()? {
        return Err(ReconcileError::Invariant(
            "GC custody destination occupied or parent unheld",
        ));
    }
    Ok(())
}

fn original_at(
    read: &ReacquiredClosedNodeLockedReadScope,
    e: &GcExecutionIntent,
    path: &Path,
) -> Result<()> {
    let mark = &e.authorization.mark;
    let file = read
        .read
        .files
        .iter()
        .find(|f| f.path == path)
        .ok_or(ReconcileError::Invariant("GC custody original slot unheld"))?;
    let stamp = file
        .file
        .metadata()?
        .modified()?
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ReconcileError::Invariant("GC custody original modification time"))?
        .as_nanos();
    if file.digest != mark.content_id
        || file.bytes != u64::from(mark.observation.length)
        || !file.file.matches_path(path)?
        || stamp != u128::from(mark.observation.modified_at_ns)
        || ContentId::hash(file.file.key()?.to_string().as_bytes())
            != mark.observation.physical_identity
        || ContentId::hash(&file.file.exact_bytes(file.bytes)?) != mark.content_id
    {
        return Err(ReconcileError::Invariant(
            "GC custody original identity, time or content differs",
        ));
    }
    Ok(())
}

fn owner_at(read: &ReacquiredClosedNodeLockedReadScope, plan: &GcQuarantineIntent) -> Result<()> {
    let (owner, _) = paths(&read.read.data, plan);
    let file = read
        .read
        .files
        .iter()
        .find(|f| f.path == owner)
        .ok_or(ReconcileError::Invariant("GC custody owner missing"))?;
    if !file.file.matches_path(&owner)?
        || ContentId::hash(file.file.key()?.to_string().as_bytes()) != plan.owner_identity
        || file.file.exact_bytes(65)?
            != format!("{}:{}", plan.execution_id, plan.plan_id).as_bytes()
    {
        return Err(ReconcileError::Invariant(
            "GC custody owner identity or content differs",
        ));
    }
    if crate::filesystem::physical_identity(&read.read.data.join("cas/tmp"))? != plan.tmp_identity {
        return Err(ReconcileError::Invariant(
            "GC custody temporary directory changed",
        ));
    }
    Ok(())
}

pub(super) fn select(
    image: &JournalBackupImage,
    space: &SpaceId,
    read: &ReacquiredClosedNodeLockedReadScope,
    id: &EntryId,
    content: &ContentId,
    max_bytes: u32,
    phase: Phase,
    bounds: NodeInspectionBounds,
) -> Result<(
    GcExecutionIntent,
    Option<GcQuarantineIntent>,
    Option<sync_extend_journal::GcDisposalIntent>,
)> {
    require_exclusive_cas(read)?;
    let (e, prior, disposal) =
        image.recovered_gc_custody_objects(space, id, crate::now_ms()?, phase, bounds)?;
    let mark = &e.authorization.mark;
    if mark.content_id != *content
        || !(1..=4 * 1024 * 1024).contains(&max_bytes)
        || mark.observation.length > max_bytes
    {
        return Err(ReconcileError::ResourceLimit(
            "GC custody expected content or object byte bound",
        ));
    }
    if authorization_boundary(read, mark)? != e.authorization.boundary {
        return Err(ReconcileError::Invariant(
            "GC custody original authorization boundary differs",
        ));
    }
    let source = object_path(&read.read.data, content);
    match (phase, &prior) {
        (Phase::Prepare, None) => original_at(read, &e, &source)?,
        (Phase::Quarantine, Some(q)) if q.state == GcQuarantineState::Prepared => {
            owner_at(read, &q.intent)?;
            let target=paths(&read.read.data,&q.intent).1;
            if source.try_exists()? {namespace(&read.read,&target)?;original_at(read,&e,&source)?;}else{namespace(&read.read,&source)?;original_at(read,&e,&target)?;}
        }
        (
            Phase::PrepareDisposal | Phase::Dispose | Phase::PrepareRestore | Phase::Restore,
            Some(q),
        ) if q.state
            == (if phase == Phase::Restore {
                GcQuarantineState::RestorePending
            } else {
                GcQuarantineState::Quarantined
            })
            && match phase {
                Phase::PrepareRestore | Phase::Restore => true,
                Phase::PrepareDisposal => disposal.is_none(),
                Phase::Dispose => disposal.as_ref().is_some_and(|d| {
                    d.state == sync_extend_journal::GcDisposalState::DeletePending
                        && d.intent.quarantine == q.intent
                }),
                _ => false,
            } =>
        {
            owner_at(read, &q.intent)?;
            let target = paths(&read.read.data, &q.intent).1;
            if phase == Phase::Restore && source.try_exists()? {
                namespace(&read.read, &target)?;
                original_at(read, &e, &source)?;
            } else {
                namespace(&read.read, &source)?;
                if phase != Phase::Dispose || target.try_exists()? {
                    original_at(read, &e, &target)?;
                }
            }
        }
        _ => {
            return Err(ReconcileError::Invariant(
                "GC custody phase already used or missing predecessor",
            ))
        }
    }
    Ok((e, prior.map(|q| q.intent), disposal.map(|d| d.intent)))
}

pub(in super::super) fn verify_terminal(
    read: &ReacquiredClosedNodeLockedReadScope,
    step: &RecoveredGcCustody,
) -> Result<()> {
    require_exclusive_cas(read)?;
    owner_at(read, &step.quarantine)?;
    let source = object_path(
        &read.read.data,
        &step.execution.authorization.mark.content_id,
    );
    let target = paths(&read.read.data, &step.quarantine).1;
    match step.phase {
        Phase::Prepare | Phase::Restore => {
            namespace(&read.read, &target)?;
            original_at(read, &step.execution, &source)
        }
        Phase::Quarantine | Phase::PrepareDisposal | Phase::PrepareRestore => {
            namespace(&read.read, &source)?;
            original_at(read, &step.execution, &target)
        }
        Phase::Dispose => {
            namespace(&read.read, &source)?;
            namespace(&read.read, &target)
        }
    }
}

pub(in super::super) fn confirm_disposition(
    read: &ReacquiredClosedNodeLockedReadScope,
    original: sync_extend_platform_fs::FileKey,
) -> Result<()> {
    let tmp_path = read.read.data.join("cas/tmp");
    let tmp = read
        .read
        .directories
        .iter()
        .find(|d| d.path == tmp_path)
        .ok_or(ReconcileError::Invariant(
            "GC held original tmp directory missing",
        ))?;
    tmp.file.confirm_absent_original(original)?;
    Ok(())
}

pub(in super::super) fn verify_inventory_transition(
    before: &[super::super::HistoryCurrentObject],
    after: &[super::super::HistoryCurrentObject],
    step: &RecoveredGcCustody,
) -> Result<()> {
    use super::super::HistoryCurrentObject;
    fn inventory(items: &[HistoryCurrentObject]) -> BTreeMap<&str, &HistoryCurrentObject> {
        items
            .iter()
            .filter(|o| o.root == "data" && o.path.starts_with("cas/"))
            .map(|o| (o.path.as_str(), o))
            .collect()
    }
    let mut previous = inventory(before);
    let mut current = inventory(after);
    let error = || ReconcileError::Invariant("recovered GC custody predecessor inventory differs");
    let mark = &step.execution.authorization.mark;
    let q = &step.quarantine;
    let tmp = "cas/tmp";
    let shard = format!("cas/objects/{}", &mark.content_id.as_str()[..2]);
    let source = format!("{shard}/{}", mark.content_id);
    let target = format!("{tmp}/gc-{}.object", q.plan_id);
    let owner = format!("{tmp}/gc-{}.owner", q.plan_id);
    let original = |file: &HistoryCurrentObject, parent: &HistoryCurrentObject| {
        !file.directory
            && file.parent == parent.key
            && file.digest.as_ref() == Some(&mark.content_id)
            && file.bytes == u64::from(mark.observation.length)
            && ContentId::hash(file.key.as_bytes()) == mark.observation.physical_identity
    };
    let tmp_dir = *current.get(tmp).ok_or_else(error)?;
    let shard_dir = *current.get(shard.as_str()).ok_or_else(error)?;
    let held_owner = *current.get(owner.as_str()).ok_or_else(error)?;
    if !tmp_dir.directory
        || !shard_dir.directory
        || ContentId::hash(tmp_dir.key.as_bytes()) != q.tmp_identity
        || ContentId::hash(shard_dir.key.as_bytes()) != step.execution.authorization.boundary.shard
        || held_owner.directory
        || held_owner.parent != tmp_dir.key
        || ContentId::hash(held_owner.key.as_bytes()) != q.owner_identity
        || held_owner.bytes != 65
        || held_owner.digest
            != Some(ContentId::hash(
                format!("{}:{}", q.execution_id, q.plan_id).as_bytes(),
            ))
    {
        return Err(error());
    }
    match step.phase {
        Phase::Prepare => {
            if !current
                .get(source.as_str())
                .is_some_and(|f| original(f, shard_dir))
                || current.contains_key(target.as_str())
            {
                return Err(error());
            }
            current.remove(owner.as_str());
        }
        Phase::Quarantine => {
            let old = previous.remove(source.as_str()).ok_or_else(error)?;
            let new = current.remove(target.as_str()).ok_or_else(error)?;
            if current.contains_key(source.as_str())
                || previous.contains_key(target.as_str())
                || !original(old, shard_dir)
                || !original(new, tmp_dir)
                || old.key != new.key
            {
                return Err(error());
            }
        }
        Phase::PrepareRestore | Phase::PrepareDisposal => {
            if current.contains_key(source.as_str())
                || !current
                    .get(target.as_str())
                    .is_some_and(|f| original(f, tmp_dir))
            {
                return Err(error());
            }
        }
        Phase::Dispose => {
            let old = previous.remove(target.as_str()).ok_or_else(error)?;
            if !original(old, tmp_dir)
                || current.contains_key(source.as_str())
                || current.contains_key(target.as_str())
            {
                return Err(error());
            }
        }
        Phase::Restore => {
            let old = previous.remove(target.as_str()).ok_or_else(error)?;
            let restored = current.remove(source.as_str()).ok_or_else(error)?;
            if previous.contains_key(source.as_str())
                || current.contains_key(target.as_str())
                || !original(old, tmp_dir)
                || !original(restored, shard_dir)
                || restored.key != old.key
            {
                return Err(error());
            }
        }
    }
    if serde_json::to_vec(&previous)? != serde_json::to_vec(&current)? {
        return Err(error());
    }
    Ok(())
}

pub(in super::super) fn dispose_attested(
    read: &mut ReacquiredClosedNodeLockedReadScope,
    step: &RecoveredGcCustody,
    accepted: impl FnOnce() -> std::io::Result<()>,
) -> Result<()> {
    require_exclusive_cas(read)?;
    owner_at(read, &step.quarantine)?;
    let mark = &step.execution.authorization.mark;
    namespace(&read.read, &object_path(&read.read.data, &mark.content_id))?;
    let target = paths(&read.read.data, &step.quarantine).1;
    original_at(read, &step.execution, &target)?;
    let index = read
        .read
        .files
        .iter()
        .position(|f| f.path == target)
        .ok_or(ReconcileError::Invariant("GC disposition original absent"))?;
    if crate::now_ms()? >= step.execution.authorization.expires_at_ms {
        return Err(ReconcileError::Invariant(
            "GC disposition authority expired before deletion",
        ));
    }
    let RecoveredFileProtection::Mutation(original) = read.read.files.remove(index).file else {
        return Err(ReconcileError::Invariant(
            "GC disposition original mutation handle absent",
        ));
    };
    original.dispose_original_with_receipt(accepted)?;
    let parent = target.parent().ok_or(ReconcileError::Invariant(
        "GC disposition original parent absent",
    ))?;
    read.read
        .expected_membership
        .get_mut(parent)
        .ok_or(ReconcileError::Invariant(
            "GC disposition held original parent absent",
        ))?
        .remove(&format!("gc-{}.object", step.quarantine.plan_id));
    sync_extend_cas::sync_directory(parent)?;
    verify_terminal(read, step)
}

pub(in super::super) fn apply(
    read: &mut ReacquiredClosedNodeLockedReadScope,
    step: &RecoveredGcCustody,
) -> Result<()> {
    if matches!(step.phase, Phase::Quarantine | Phase::Restore) {
        if step.phase == Phase::Quarantine
            && crate::now_ms()? >= step.execution.authorization.expires_at_ms
        {
            return Err(ReconcileError::Invariant(
                "GC custody authority expired before rename",
            ));
        }
        let source = object_path(
            &read.read.data,
            &step.execution.authorization.mark.content_id,
        );
        let target = paths(&read.read.data, &step.quarantine).1;
        let (source, target) = if step.phase == Phase::Restore {
            (target, source)
        } else {
            (source, target)
        };
        if !source.try_exists()? {return verify_terminal(read,step);}
        namespace(&read.read, &target)?;
        original_at(read, &step.execution, &source)?;
        owner_at(read, &step.quarantine)?;
        let parent = target
            .parent()
            .ok_or(ReconcileError::Invariant("GC target parent missing"))?;
        let held = read
            .read
            .directories
            .iter()
            .find(|d| d.path == parent)
            .ok_or(ReconcileError::Invariant("GC target parent unheld"))?;
        let file = read
            .read
            .files
            .iter_mut()
            .find(|f| f.path == source)
            .ok_or(ReconcileError::Invariant("GC original absent"))?;
        let RecoveredFileProtection::Mutation(original) = &mut file.file else {
            return Err(ReconcileError::Invariant(
                "GC custody original mutation handle absent",
            ));
        };
        let name = target
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(ReconcileError::Invariant("GC destination name missing"))?
            .to_string();
        original.rename_no_replace_to_parent(&held.file, &name)?;
        file.path = target.clone();
        read.read
            .expected_membership
            .get_mut(source.parent().unwrap())
            .ok_or(ReconcileError::Invariant("GC original parent absent"))?
            .remove(
                source
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or(ReconcileError::Invariant("GC source name missing"))?,
            );
        read.read
            .expected_membership
            .get_mut(parent)
            .ok_or(ReconcileError::Invariant("GC quarantine parent absent"))?
            .insert(name);
        sync_extend_cas::sync_directory(parent)?;
        sync_extend_cas::sync_directory(source.parent().unwrap())?;
    }
    verify_terminal(read, step)
}

impl FreshRecoveredNodeWalV2Session {
    pub fn transition_gc_custody(
        &mut self,
        id: &EntryId,
        content: &ContentId,
        max_bytes: u32,
        phase: Phase,
    ) -> Result<RecoveredGcCustody> {
        self.require_metadata_boundary()?;
        let image = self.recovered_local_query_image()?;
        let (execution, existing, prior_disposal) = select(
            &image,
            &self.space,
            &self.read,
            id,
            content,
            max_bytes,
            phase,
            self.bounds,
        )?;
        let now = crate::now_ms()?;
        let quarantine = if let Some(plan) = existing {
            plan
        } else {
            let tmp = self.read.read.data.join("cas/tmp");
            let dir = self
                .read
                .read
                .directories
                .iter()
                .find(|d| d.path == tmp)
                .ok_or(ReconcileError::Invariant(
                    "GC preparation temporary parent unheld",
                ))?;
            let plan_id = EntryId::random()?;
            let name = format!("gc-{plan_id}.owner");
            namespace(&self.read.read, &tmp.join(&name))?;
            namespace(&self.read.read, &tmp.join(format!("gc-{plan_id}.object")))?;
            let mut creator = dir.file.create_new_file(&name)?;
            let bytes = format!("{id}:{plan_id}").into_bytes();
            creator.writer().write_all(&bytes)?;
            creator.writer().sync_all()?;
            let sealed = creator.seal_original()?;
            let owner_identity = ContentId::hash(sealed.key()?.to_string().as_bytes());
            self.read.read.files.push(ReacquiredFile {
                path: tmp.join(&name),
                file: RecoveredFileProtection::Created(sealed),
                digest: ContentId::hash(&bytes),
                bytes: bytes.len() as u64,
            });
            self.read
                .read
                .expected_membership
                .get_mut(&tmp)
                .ok_or(ReconcileError::Invariant(
                    "GC preparation temporary inventory missing",
                ))?
                .insert(name);
            sync_extend_cas::sync_directory(&tmp)?;
            GcQuarantineIntent {
                format_version: sync_extend_core_model::FORMAT_VERSION,
                execution_id: id.clone(),
                plan_id,
                tmp_identity: ContentId::hash(dir.key.to_string().as_bytes()),
                owner_identity,
                prepared_at_watermark_ms: now,
            }
        };
        let disposal = if phase == Phase::PrepareDisposal {
            Some(sync_extend_journal::GcDisposalIntent {
                format_version: sync_extend_core_model::FORMAT_VERSION,
                disposal_id: EntryId::random()?,
                execution_id: id.clone(),
                execution_hash: ContentId::hash(&serde_json::to_vec(&execution)?),
                quarantine: quarantine.clone(),
                quarantine_hash: ContentId::hash(&serde_json::to_vec(&quarantine)?),
                admitted_at_ms: now,
            })
        } else {
            prior_disposal
        };
        let step = RecoveredGcCustody {
            execution,
            quarantine,
            disposal,
            phase,
            observed_at_ms: now,
        };
        let lease = self
            .native
            .issue_retention_lease(self.history_chain_depth)?;
        let plan = image.plan_recovered_gc_custody(lease, &step, self.bounds)?;
        match self.commit_metadata(plan, MetadataOperation::GcCustody, id, None)? {
            RecoveredMetadataOutcome::GcCustody(actual) => Ok(actual),
            _ => Err(ReconcileError::Invariant("GC custody receipt family")),
        }
    }
}
