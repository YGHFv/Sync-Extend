//! Pure sizing shared by closed-record admission and the live CREATE consumer.
//! Descriptive keys and planned metadata grant no original resource authority.
use super::*;
use std::collections::BTreeSet;
use sync_extend_core_model::PortablePath;

pub(super) struct RootFilePlan {
    pub(super) path: PortablePath,
    pub(super) content: sync_extend_cas::BoundedContentPlan,
    pub(super) prefixes: BTreeSet<String>,
    pub(super) intent_name: String,
}

// Callers obtain these observations from their retained original record file.
// The decoded record itself does not contain its own physical key or length.
pub(super) fn prior_record_description(
    generation: u32,
    digest: &ContentId,
    original: budget::Key,
    parent: budget::Key,
    bytes: u64,
) -> budget::Object {
    budget::Object {
        role: "generation_record".into(),
        path: format!("unix-generation-{generation:04}.frames"),
        original,
        parent,
        bytes,
        digest: Some(digest.clone()),
        projected_metadata: None,
    }
}

pub(super) fn require_next_close_budget(
    current: &budget::Record,
    additional: &[budget::Object],
    turns: u32,
    bounds: UnixNodeRestoreBounds,
    record_digest: &ContentId,
    prior: budget::Object,
    deadline: Option<std::time::Instant>,
) -> Result<()> {
    super::super::plan::check_execution(deadline)?;
    bounds.validate()?;
    if prior.role != "generation_record"
        || prior.path != format!("unix-generation-{:04}.frames", current.generation)
        || prior.digest.as_ref() != Some(record_digest)
        || prior.parent != current.data
        || prior.bytes == 0
        || prior.bytes > completion_frames::MAX_FRAME_BYTES as u64
        || prior.projected_metadata.is_some()
    {
        return Err(ReconcileError::Invariant(
            "future generation retained record description",
        ));
    }
    let mut next = current.clone();
    next.generation = next
        .generation
        .checked_add(1)
        .filter(|n| *n < budget::MAX_GENERATIONS)
        .ok_or(ReconcileError::ResourceLimit(
            "future Unix generation count",
        ))?;
    next.predecessor = Some(record_digest.clone());
    next.objects.push(prior);
    // Record.database contains keys, not sized objects. Its main and three
    // sidecars remain live alongside all members and the future close file.
    // Charge their complete admitted capacities once, even when empty now.
    let database = bounds.database_reserved_bytes()?;
    if database > bounds.maximum_total_bytes.min(budget::MAX_HELD_BYTES) {
        return Err(ReconcileError::ResourceLimit(
            "configured Unix generation database byte budget",
        ));
    }
    let held = next
        .objects
        .iter()
        .chain(additional)
        .try_fold(database, |sum, object| {
            super::super::plan::check_execution(deadline)?;
            sum.checked_add(object.bytes)
                .filter(|bytes| *bytes <= bounds.maximum_total_bytes.min(budget::MAX_HELD_BYTES))
                .ok_or(ReconcileError::ResourceLimit(
                    "configured Unix generation byte budget",
                ))
        })?;
    // `next.objects` includes the retained prior record once, but excludes
    // the next record's own file. Its intended and terminal frames share one
    // MAX_FRAME_BYTES allocation. Reserve that once, not once per payload.
    held.checked_add(completion_frames::MAX_FRAME_BYTES as u64)
        .filter(|bytes| *bytes <= bounds.maximum_total_bytes.min(budget::MAX_HELD_BYTES))
        .ok_or(ReconcileError::ResourceLimit(
            "configured Unix generation close frame byte budget",
        ))?;
    if next
        .objects
        .len()
        .checked_add(additional.len())
        .and_then(|count| count.checked_add(10))
        .is_none_or(|count| count > bounds.maximum_creations)
    {
        return Err(ReconcileError::ResourceLimit(
            "configured Unix generation creator budget",
        ));
    }
    // Preserve the independent object/turn/encoded-record/frame ceilings.
    budget::require_future_close(&next, additional, turns)?;
    super::super::plan::check_execution(deadline)
}

pub(super) fn plan_root_file(
    current: &budget::Record,
    name: &str,
    bytes: &[u8],
    bounds: UnixNodeRestoreBounds,
    directories: &BTreeSet<Slot>,
    prior: budget::Object,
    record_digest: &ContentId,
    deadline: Option<std::time::Instant>,
) -> Result<RootFilePlan> {
    super::super::plan::check_execution(deadline)?;
    bounds.validate()?;
    let path = PortablePath::new(name)?;
    if path.as_str().contains('/')
        || [".sync-extend", ".git", ".sync-tmp"]
            .iter()
            .any(|reserved| name.eq_ignore_ascii_case(reserved))
    {
        return Err(ReconcileError::Invariant(
            "new original Unix root file required",
        ));
    }
    let file_limit = bounds.maximum_file_bytes.min(32 * 1024 * 1024);
    if u64::try_from(bytes.len())
        .ok()
        .is_none_or(|length| length > file_limit)
    {
        return Err(ReconcileError::ResourceLimit("Unix native new file input"));
    }
    if !directories.contains(&Slot::new(true, &["cas", "objects"])) {
        return Err(ReconcileError::Invariant(
            "original CAS objects parent absent",
        ));
    }
    let content = match deadline {
        Some(end) => sync_extend_cas::plan_bounded_content_until(bytes, file_limit, 4096, end)?,
        None => sync_extend_cas::plan_bounded_content(bytes, file_limit, 4096)?,
    };
    let future = current.data.clone();
    let mut additional = vec![budget::Object {
        role: "work_file".into(),
        path: name.into(),
        original: future.clone(),
        parent: future.clone(),
        bytes: content.manifest.length,
        digest: Some(content.manifest.content_id.clone()),
        projected_metadata: Some(budget::future_metadata()),
    }];
    for (chunk, data) in &content.chunks {
        super::super::plan::check_execution(deadline)?;
        let path = format!(
            "cas/objects/{}/{}",
            &chunk.content_id.as_str()[..2],
            chunk.content_id
        );
        if find_object(&current.objects, deadline,
            |object| object.role == "data_file" && object.path == path)?.is_none()
        {
            additional.push(budget::Object {
                role: "data_file".into(),
                path,
                original: future.clone(),
                parent: future.clone(),
                bytes: u64::try_from(data.len()).map_err(|_| {
                    ReconcileError::ResourceLimit("Unix native planned chunk bytes")
                })?,
                digest: Some(chunk.content_id.clone()),
                projected_metadata: None,
            });
        }
    }
    let intent_name = format!("unix-local-{}-{}.intent", current.generation, current.turns);
    additional.push(budget::Object {
        role: "local_intent".into(),
        path: intent_name.clone(),
        original: future.clone(),
        parent: future.clone(),
        // Journal::prepare_local_commit rejects intent.len() > 4096 before
        // this live consumer creates it. Preserve that existing upper bound.
        bytes: 4096,
        digest: Some(ContentId::hash(&[])),
        projected_metadata: None,
    });
    let mut prefixes = BTreeSet::new();
    for (chunk, _) in &content.chunks {
        super::super::plan::check_execution(deadline)?;
        let prefix = &chunk.content_id.as_str()[..2];
        if !directories.contains(&Slot::new(true, &["cas", "objects", prefix])) {
            prefixes.insert(prefix.to_owned());
        }
    }
    for prefix in &prefixes {
        super::super::plan::check_execution(deadline)?;
        additional.push(budget::Object {
            role: "data_directory".into(),
            path: format!("cas/objects/{prefix}"),
            original: future.clone(),
            parent: future.clone(),
            bytes: 0,
            digest: None,
            projected_metadata: None,
        });
    }
    require_next_close_budget(current, &additional, 1, bounds, record_digest, prior, deadline)?;
    super::super::plan::check_execution(deadline)?;
    Ok(RootFilePlan {
        path,
        content,
        prefixes,
        intent_name,
    })
}
