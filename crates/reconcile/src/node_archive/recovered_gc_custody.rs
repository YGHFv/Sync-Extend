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
) -> Result<(GcExecutionIntent, Option<GcQuarantineIntent>)> {
    require_exclusive_cas(read)?;
    let (e, prior) = image.recovered_gc_custody_objects(space, id, crate::now_ms()?, bounds)?;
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
            namespace(&read.read, &paths(&read.read.data, &q.intent).1)?;
            original_at(read, &e, &source)?;
        }
        _ => {
            return Err(ReconcileError::Invariant(
                "GC custody phase already used or missing predecessor",
            ))
        }
    }
    Ok((e, prior.map(|q| q.intent)))
}

pub(super) fn verify_terminal(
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
        Phase::Prepare => {
            namespace(&read.read, &target)?;
            original_at(read, &step.execution, &source)
        }
        Phase::Quarantine => {
            namespace(&read.read, &source)?;
            original_at(read, &step.execution, &target)
        }
    }
}

pub(super) fn apply(
    read: &mut ReacquiredClosedNodeLockedReadScope,
    step: &RecoveredGcCustody,
) -> Result<()> {
    if step.phase == Phase::Quarantine {
        if crate::now_ms()? >= step.execution.authorization.expires_at_ms {
            return Err(ReconcileError::Invariant(
                "GC custody authority expired before rename",
            ));
        }
        let source = object_path(
            &read.read.data,
            &step.execution.authorization.mark.content_id,
        );
        let target = paths(&read.read.data, &step.quarantine).1;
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
        let name = format!("gc-{}.object", step.quarantine.plan_id);
        original.rename_no_replace_to_parent(&held.file, &name)?;
        file.path = target.clone();
        read.read
            .expected_membership
            .get_mut(source.parent().unwrap())
            .ok_or(ReconcileError::Invariant("GC original parent absent"))?
            .remove(step.execution.authorization.mark.content_id.as_str());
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
        let (execution, existing) = select(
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
        let step = RecoveredGcCustody {
            execution,
            quarantine,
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
