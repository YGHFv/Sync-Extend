//! Reacquire every recorded original before opening the next bounded session.
use super::{
    completion_frames, generation_budget as budget, plan::Slot, UnixNodeRestoreBounds,
    VerifiedNodeStateArchive,
};
use crate::{ReconcileError, Result};
use super::restore::{append_terminal, closed_error_prefix, keep_closed_prefix, keep_close_error, share_native_error, share_native_io};
use std::{collections::BTreeMap, path::Path};
use sync_extend_core_model::{ContentId, Manifest};
use sync_extend_journal::{
    NodeInspectionBounds, OriginalUnixRestoredJournal, OriginalUnixRestoredJournalFailure,
};
use sync_extend_platform_fs::*;
mod close;
mod adopt;
pub use adopt::{AdmittedOrdinaryUnixNode, PendingOrdinaryUnixAdoption};
mod lineage;
mod retention;
mod pruning;
mod polling;
mod writes;
mod create_request;
mod create_admission;
pub use create_request::{OriginalUnixRootFileOutcome, OriginalUnixRootFileRequest};
mod metadata;
mod file_mutation;
mod collections;
mod forwarded_chunks;
mod forwarded;
mod original;
mod original_durable;
pub use original_durable::PendingOriginalRecovery;
pub use original_durable::{PreparedOriginalPrefixNative, PreparedOriginalSubtreeNative};
pub use original::ClosedOriginalUnixPage;
mod forwarded_subtree;
mod forwarded_request;
pub use forwarded_request::{OriginalUnixForwardedOutcome, OriginalUnixForwardedRequest};
pub(in crate::unix_node_archive) use forwarded::PendingForwardedPage;
pub use close::{ClosedReacquiredUnixGeneration, ClosedPendingUnixPage};
pub use retention::UnixNodeHistoryTransferFailure;
pub use pruning::{ClosedOriginalUnixNodeSnapshotPruning, PrunedOriginalUnixNode, UnixNodeSnapshotPruningFailure};
pub use pruning::{PreparedOriginalUnixSourceRetirementNode, UnixNodeSourceRetirementFailure,RetiredOriginalUnixNode,CollectedOriginalUnixNode,UnixNodeCasCollectionFailure};

pub struct ReacquiredOriginalUnixNode<'archive, 'namespace> {
    archive: &'archive VerifiedNodeStateArchive,
    record: budget::Record,
    record_digest: ContentId,
    manifest: Manifest,
    bounds: UnixNodeRestoreBounds,
    inspection: NodeInspectionBounds,
    data: Option<OriginalUnixNativeRoot<'namespace>>,
    worktree: Option<OriginalUnixNativeRoot<'namespace>>,
    directories: BTreeMap<Slot, AcquiredUnixChildDirectory<'namespace>>,
    observed: BTreeMap<Slot, ObservedUnixNativeFile<'namespace>>,
    record_file: Option<ObservedUnixNativeFile<'namespace>>,
    locks: Vec<ReacquiredUnixSqliteLock<'namespace>>,
    pending: Vec<ReacquiredUnixSqliteFile<'namespace>>,
    journal: Option<OriginalUnixRestoredJournal<'namespace>>,
    journal_failures: Vec<OriginalUnixRestoredJournalFailure<'namespace>>,
    io_failures: Vec<FreshUnixNativeSqliteIoFailure<'namespace>>,
    close_failures: Vec<UnixOriginalResourceCloseFailure>,
    // One merged actual end_observation witness, consumed once at terminal.
    closed_observations: Option<ClosedUnixOriginalResources>,
    created: BTreeMap<Slot, SealedUnixNativeFile<'namespace>>,
    creations: Vec<FreshUnixNativeFile<'namespace>>,
    create_failures: Vec<FreshUnixNativeFileFailure<'namespace>>,
    directory_failures: Vec<AcquiredUnixChildDirectoryFailure<'namespace>>,
    frame: Option<OriginalUnixCloseFrames<'namespace>>,
    poisoned: bool,
    history: Option<sync_extend_journal::OriginalUnixHistoryRetention<'namespace>>,
    history_pending: BTreeMap<ContentId, sync_extend_journal::OriginalUnixRetainedMember<'namespace>>,
    execution_deadline: Option<std::time::Instant>,
    pending_forwarded: Option<PendingForwardedPage>,
    original_recovery: Option<original_durable::PendingDescription>,
    original_pending_journal: Option<sync_extend_journal::PendingOriginalUnixMaterializationJournal<'namespace>>,
    original_resume_plan: Option<original_durable::PreparedDurableOriginal>,
    original_prefix: Option<original_durable::PendingPrefixDescription>,
    original_prefix_journal: Option<sync_extend_journal::PendingOriginalUnixPrefixJournal<'namespace>>,
    original_prefix_plan_only: Option<original_durable::PrefixPlanOnly>,
    original_compact: Option<original_durable::PendingCompactDescription>,
    original_compact_journal: Option<sync_extend_journal::PendingOriginalUnixCompactPrefixJournal<'namespace>>,
    original_compact_plan_only: Option<original_durable::CompactPlanOnly>,
    original_subtree: Option<original_durable::PendingSubtreeDescription>,
    original_subtree_journal: Option<sync_extend_journal::PendingOriginalUnixSubtreeJournal<'namespace>>,
    original_subtree_plan_only: Option<original_durable::SubtreePlanOnly>,
    original_relocation: Option<original_durable::PendingRelocationDescription>,
    original_relocation_journal: Option<sync_extend_journal::PendingOriginalUnixRelocationJournal<'namespace>>,
    original_relocation_plan_only: Option<original_durable::RelocationPlanOnly>,
}
pub struct UnixGenerationReacquireFailure<'archive, 'namespace> {
    pub error: ReconcileError,
    original: Option<ReacquiredOriginalUnixNode<'archive, 'namespace>>,
    pub original_close: Option<UnixOriginalResourceCloseFailure>,
}
impl std::fmt::Debug for UnixGenerationReacquireFailure<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnixGenerationReacquireFailure")
            .field("error", &self.error)
            .field("original_retained", &self.original.is_some())
            .finish()
    }
}
impl<'archive, 'namespace> UnixGenerationReacquireFailure<'archive, 'namespace> {
    pub fn actual_closed_descriptors(&self) -> usize {
        closed_error_prefix(&self.error)
            + self.original_close.as_ref().map_or(0, |c| c.actual_closed_descriptors)
            + self.original.as_ref().map_or(0, ReacquiredOriginalUnixNode::nested_closed_descriptors)
    }
    pub fn journal_failures(&self) -> &[OriginalUnixRestoredJournalFailure<'namespace>] {
        self.original.as_ref().map_or(&[], |node| node.journal_failures.as_slice())
    }
    pub fn io_failures(&self) -> &[FreshUnixNativeSqliteIoFailure<'namespace>] {
        self.original.as_ref().map_or(&[], |node| node.io_failures.as_slice())
    }
    pub fn retained_history(&self) -> Option<&sync_extend_journal::OriginalUnixHistoryRetention<'namespace>> {
        self.original.as_ref().and_then(|node| node.history.as_ref())
    }
    pub fn has_retained_originals(&self) -> bool {
        self.original.as_ref().is_some_and(ReacquiredOriginalUnixNode::has_retained_originals)
            || self
                .original_close
                .as_ref()
                .is_some_and(|f| f.retained_parent_scopes() != 0)
    }
    pub fn close_remaining(mut self) -> Self {
        if let Some(mut node) = self.original.take() {
            let mut close = UnixOriginalCloseAttempt::new();
            node.close_resources(&mut close);
            match close.finish() {
                Ok(closed) => keep_closed_prefix(&mut self.error, closed),
                Err(failure) => {
                    let failure = keep_close_error(&mut self.error, failure);
                    let mut combined = UnixOriginalCloseAttempt::new();
                    if let Some(previous) = self.original_close.take() { combined.append_result(Err(previous)); }
                    combined.append_result(Err(failure));
                    self.original_close = combined.finish().err();
                }
            }
            self.original = Some(node);
        }
        if let Some(close) = self.original_close.take() {
            self.original_close = Some(close.close_remaining());
        }
        self
    }
}
impl Drop for UnixGenerationReacquireFailure<'_, '_> {
    fn drop(&mut self) {
        if let Some(node) = self.original.take() {
            let _ = Box::leak(Box::new(node));
        }
        if let Some(close) = self.original_close.take() {
            close.retain_until_process_exit();
        }
    }
}
fn io(error: std::io::Error) -> ReconcileError { ReconcileError::Io(error) }
fn slot(object: &budget::Object) -> Result<Slot> {
    let data = match object.role.as_str() {
        "data_directory" | "data_file" | "data_lock" | "restore_intent" | "local_intent"
        | "generation_record" | "original_intent" | "original_native_plan" | "original_native_witness" | "original_native_ready"
        | "original_subtree_plan" | "original_subtree_ready" | "original_subtree_native" | "original_subtree_intent" | "original_subtree_progress"
        | "original_prefix_plan" | "original_prefix_ready" | "original_prefix_native" | "original_prefix_intent" | "original_prefix_progress"
        | "original_compact_plan" | "original_compact_ready" | "original_compact_native" | "original_compact_intent" | "original_compact_progress"
        | "original_relocation_plan" | "original_relocation_ready" | "original_relocation_native" | "original_relocation_intent" | "original_relocation_progress"
        | "forwarded_intent" | "metadata_intent" | "ordered_receipt"
        | "forwarded_subtree_plan" | "forwarded_subtree_native" | "adoption_intent" | "adoption_progress" => true,
        "work_directory" | "work_file" | "work_lock" => false,
        _ => {
            return Err(ReconcileError::Invariant(
                "known Unix generation member role",
            ))
        }
    };
    Ok(Slot {
        data,
        parts: object.path.split('/').map(str::to_owned).collect(),
    })
}
fn read_observed(file: &ObservedUnixNativeFile<'_>, deadline: Option<std::time::Instant>) -> Result<Vec<u8>> {
    Ok(match deadline {
        Some(end) => file.read_bounded_until(end)?,
        None => file.read_bounded()?,
    })
}
fn find_object(
    objects: &[budget::Object],
    deadline: Option<std::time::Instant>,
    predicate: impl Fn(&budget::Object) -> bool,
) -> Result<Option<&budget::Object>> {
    for object in objects {
        super::plan::check_execution(deadline)?;
        if predicate(object) { return Ok(Some(object)); }
    }
    super::plan::check_execution(deadline)?;
    Ok(None)
}
fn current_manifest(archive: &VerifiedNodeStateArchive, inspection: NodeInspectionBounds,
    deadline: Option<std::time::Instant>) -> Result<Manifest> {
    match deadline {
        Some(end) => archive.current_node_manifest_until(inspection, end),
        None => archive.current_node_manifest(inspection),
    }
}
// A closed descriptor is a predecessor binding, not permission to fork that
// predecessor after a later session has already reserved or closed a frame.
// Inspect the entire original data-root listing so a skipped successor number
// cannot hide a later intended/closed generation. No frame is opened or adopted.
fn require_current_generation(
    data: &OriginalUnixNativeRoot<'_>,
    generation: u32,
    deadline: Option<std::time::Instant>,
) -> Result<()> {
    super::plan::check_execution(deadline)?;
    for name in data.read_only_child_names(budget::MAX_OBJECTS)? {
        super::plan::check_execution(deadline)?;
        if !name.starts_with("unix-generation-") {
            continue;
        }
        let number = name
            .strip_prefix("unix-generation-")
            .and_then(|text| text.strip_suffix(".frames"))
            .and_then(|text| text.parse::<u32>().ok());
        if number.is_none_or(|number| {
            number > generation || name != format!("unix-generation-{number:04}.frames")
        }) {
            return Err(ReconcileError::Invariant(
                "Unix generation has a later or unrecognized reserved frame; exact latest closed descriptor required",
            ));
        }
    }
    super::plan::check_execution(deadline)
}
impl VerifiedNodeStateArchive {
    pub fn reacquire_unix_generation<'archive, 'namespace>(
        &'archive self,
        namespace: &'namespace OriginalUnixNamespace,
        data: &Path,
        worktree: &Path,
        generation: u32,
        expected_record: &ContentId,
        inspection: NodeInspectionBounds,
        bounds: UnixNodeRestoreBounds,
    ) -> std::result::Result<
        ReacquiredOriginalUnixNode<'archive, 'namespace>,
        UnixGenerationReacquireFailure<'archive, 'namespace>,
    > {
        self.reacquire_unix_generation_for_create(
            namespace, data, worktree, generation, expected_record, inspection, bounds, None, None, None, None, None,
        )
    }

    /// Reacquire actual originals under the caller's unchanged invocation end.
    #[allow(clippy::too_many_arguments)]
    pub fn reacquire_unix_generation_until<'archive, 'namespace>(
        &'archive self,
        namespace: &'namespace OriginalUnixNamespace,
        data: &Path,
        worktree: &Path,
        generation: u32,
        expected_record: &ContentId,
        inspection: NodeInspectionBounds,
        bounds: UnixNodeRestoreBounds,
        deadline: std::time::Instant,
    ) -> std::result::Result<
        ReacquiredOriginalUnixNode<'archive, 'namespace>,
        UnixGenerationReacquireFailure<'archive, 'namespace>,
    > {
        self.reacquire_unix_generation_for_create(
            namespace, data, worktree, generation, expected_record, inspection, bounds, None, None, Some(deadline), None, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn reacquire_unix_retirement_until<'archive, 'namespace>(
        &'archive self, namespace: &'namespace OriginalUnixNamespace, data: &Path, worktree: &Path,
        generation: u32, frame: &ContentId, inspection: NodeInspectionBounds, bounds: UnixNodeRestoreBounds,
        deadline: std::time::Instant, request: &sync_extend_journal::UnixRetirementRequest,
    ) -> std::result::Result<ReacquiredOriginalUnixNode<'archive, 'namespace>, UnixGenerationReacquireFailure<'archive, 'namespace>> {
        self.reacquire_unix_generation_for_create(namespace, data, worktree, generation, frame, inspection, bounds, None, None, Some(deadline), Some(request), None)
    }

    fn reacquire_unix_generation_for_create<'archive, 'namespace>(
        &'archive self,
        namespace: &'namespace OriginalUnixNamespace,
        data: &Path,
        worktree: &Path,
        generation: u32,
        expected_record: &ContentId,
        inspection: NodeInspectionBounds,
        bounds: UnixNodeRestoreBounds,
        forwarded_request: Option<&OriginalUnixForwardedRequest<'_>>,
        request: Option<&OriginalUnixRootFileRequest<'_>>,
        execution_deadline: Option<std::time::Instant>,
        retirement: Option<&sync_extend_journal::UnixRetirementRequest>,
        original_recovery: Option<(&ContentId, &sync_extend_core_model::limits::LocalLimits)>,
    ) -> std::result::Result<
        ReacquiredOriginalUnixNode<'archive, 'namespace>,
        UnixGenerationReacquireFailure<'archive, 'namespace>,
    > {
        // Parse only after anchoring and observing the original private record.
        let mut early_data = None;
        let mut early_record = None;
        let prepare = (|| -> Result<_> {
            super::plan::check_execution(execution_deadline)?;
            bounds.validate()?;
            inspection.validate()?;
            if generation >= budget::MAX_GENERATIONS
                || data == worktree
                || data.starts_with(worktree)
                || worktree.starts_with(data)
            {
                return Err(ReconcileError::Invariant(
                    "independent bounded Unix generation roots",
                ));
            }
            super::plan::check_execution(execution_deadline)?;
            early_data = Some(OriginalUnixNativeRoot::acquire_private(namespace, data)?);
            let data = early_data.as_ref().expect("retained early data root");
            super::plan::check_execution(execution_deadline)?;
            early_record = Some(data.observe_file(
                &format!("unix-generation-{generation:04}.frames"),
                completion_frames::MAX_FRAME_BYTES,
                true,
            )?);
            let record_file = early_record.as_ref().expect("retained original record");
            (|| -> Result<_> {
                let bytes = read_observed(record_file, execution_deadline)?;
                if super::plan::hash_until(&bytes, execution_deadline)? != *expected_record {
                    return Err(ReconcileError::Invariant(
                        "exact original Unix generation digest",
                    ));
                }
                let record = budget::decode(&bytes)?;
                if record.archive != *self.digest()
                    || record.space != *self.space()
                    || record.generation != generation
                    || record.data.described() != data.key()?
                    || record.namespace.described() != namespace.observed_key()?
                {
                    return Err(ReconcileError::Invariant(
                        "original Unix generation root/source binding",
                    ));
                }
                require_current_generation(data, generation, execution_deadline)?;
                if let Some(request) = request {
                    let prior = create_admission::prior_record_description(
                        record.generation,
                        expected_record,
                        budget::Key::observed(record_file.key()?),
                        budget::Key::observed(record_file.parent_key()?),
                        record_file.bytes()?,
                    );
                    request.verify_closed_record(self, &record, expected_record, prior)?;
                }
                if let Some(forwarded) = forwarded_request {
                    forwarded.verify_closed_record(self, &record, expected_record, &bounds)?;
                } else if record.pending_forwarded.is_some() {
                    return Err(ReconcileError::Invariant("Unix closed pending page requires prepared exact request before writer"));
                }
                let manifest = current_manifest(self, inspection, execution_deadline)?;
                let archive_root = manifest.root()?;
                if record.generation == 0 && record.root != archive_root {
                    return Err(ReconcileError::Invariant(
                        "initial Unix generation manifest differs",
                    ));
                }
                if let Some(request) = forwarded_request {
                    request.check_closed_extent(&record, &manifest, &bounds)?;
                }
                super::plan::check_execution(execution_deadline)?;
                Ok((record, manifest, archive_root))
            })()
        })();
        let (record, manifest, archive_root) = match prepare {
            Ok(value) => value,
            Err(error) => {
                let mut close = UnixOriginalCloseAttempt::new();
                if let Some(record) = early_record.take() {
                    close.append_result(record.close_retaining());
                }
                if let Some(data) = early_data.take() {
                    close.append_result(data.close_retaining());
                }
                let mut error = error;
                let original_close = match close.finish() {
                    Ok(closed) => { keep_closed_prefix(&mut error, closed); None },
                    Err(failure) => Some(keep_close_error(&mut error, failure)),
                };
                return Err(UnixGenerationReacquireFailure { error, original: None, original_close });
            }
        };
        let data = early_data.take().expect("actual early root");
        let record_file = early_record.take().expect("actual early record");
        let pending_forwarded = record.pending_forwarded.clone();
        let mut node = ReacquiredOriginalUnixNode {
            archive: self,
            record,
            record_digest: expected_record.clone(),
            manifest,
            bounds,
            inspection,
            data: Some(data),
            worktree: None,
            directories: BTreeMap::new(),
            observed: BTreeMap::new(),
            record_file: Some(record_file),
            locks: Vec::new(),
            pending: Vec::new(),
            journal: None,
            journal_failures: Vec::new(),
            io_failures: Vec::new(),
            close_failures: Vec::new(),
            closed_observations: None,
            created: BTreeMap::new(),
            creations: Vec::new(),
            create_failures: Vec::new(),
            directory_failures: Vec::new(),
            frame: None,
            poisoned: false,
            history: None,
            history_pending: BTreeMap::new(),
            execution_deadline,
            pending_forwarded,
            original_recovery: None,
            original_pending_journal: None,
            original_resume_plan: None,
            original_prefix: None,
            original_prefix_journal: None,
            original_prefix_plan_only: None,
            original_compact: None,
            original_compact_journal: None,
            original_compact_plan_only: None,
            original_subtree: None,
            original_subtree_journal: None,
            original_subtree_plan_only: None,
            original_relocation: None,
            original_relocation_journal: None,
            original_relocation_plan_only: None,
        };
        let checked = (|| -> Result<()> {
            node.check_execution()?;
            node.worktree = Some(OriginalUnixNativeRoot::acquire_private(
                namespace, worktree,
            )?);
            if node.worktree.as_ref().unwrap().key()? != node.record.worktree.described() {
                return Err(ReconcileError::Invariant(
                    "original Unix generation worktree differs",
                ));
            }
            // Decode a signed recovery description before choosing directory
            // ancestry. It grants no writer: every selected inode is acquired
            // below and both real writer locks/CAS owner precede SQLite IO.
            if let Some((request, limits)) = original_recovery {
                if node.has_original_compact_plan()? { node.load_pending_compact(request, limits)?; }
                else if node.has_original_relocation_plan()? { node.load_pending_relocation(request, limits)?; }
                else if node.has_original_subtree_plan()? { node.load_pending_subtree(request, limits)?; }
                else if node.has_original_prefix_plan()? { node.load_pending_prefix(request, limits)?; }
                else { node.original_recovery = Some(node.load_pending_original(request, limits)?); }
            }
            // Acquire actual directory ancestry before any writable member.
            let mut directories: Vec<_> = node
                .record
                .objects
                .iter()
                .filter(|o| o.role.ends_with("_directory"))
                .cloned()
                .collect();
            directories.sort_by_key(|o| o.path.matches('/').count());
            for object in directories {
                node.check_execution()?;
                let slot = slot(&object)?;
                let parent = slot.parent();
                let created = if parent.parts.is_empty() {
                    node.root(slot.data).acquire_existing_child(slot.name())
                } else {
                    node.directories
                        .get(&parent)
                        .ok_or(ReconcileError::Invariant("recorded Unix parent missing"))?
                        .acquire_existing_child(slot.name())
                };
                let directory = created.map_err(|mut f| {
                    let error = share_native_io(&mut f.error);
                    if let Some(d) = f.acquired.take() {
                        node.directories.insert(slot.clone(), d);
                    }
                    if let Some(c) = f.original_close.take() {
                        node.close_failures.push(c);
                    }
                    error
                })?;
                node.directories.insert(slot.clone(), directory);
                let directory = &node.directories[&slot];
                let same = directory.key()? == object.original.described()
                    && directory.parent_key()? == object.parent.described();
                if !same {
                    return Err(ReconcileError::Invariant(
                        "recorded Unix directory original differs",
                    ));
                }
            }
            // The actual data/work writer locks and CAS flock precede VFS registration.
            for object in node
                .record
                .objects
                .clone()
                .into_iter()
                .filter(|o| o.role.ends_with("_lock"))
            {
                node.check_execution()?;
                let slot = slot(&object)?;
                let acquired = node.acquire_writable(&slot, object.original.described(), 4096)?;
                let locked = acquired.lock_exclusive().map_err(|mut f| {
                    let e = share_native_io(&mut f.error);
                    if let Some(v) = f.original.take() {
                        node.pending.push(v);
                    }
                    e
                })?;
                node.locks.push(locked);
            }
            if node.locks.len() != 2 {
                return Err(ReconcileError::Invariant(
                    "both recorded Unix writer locks required",
                ));
            }
            if find_object(&node.record.objects, node.execution_deadline,
                |o| o.role == "data_lock" && o.path == "writer.lock")?.is_none()
                || find_object(&node.record.objects, node.execution_deadline,
                    |o| o.role == "work_lock" && o.path == ".sync-extend/writer.lock")?.is_none()
            {
                return Err(ReconcileError::Invariant(
                    "exact original data and worktree lock slots",
                ));
            }
            // The versioned adopted branch retains the ordinary CAS sentinel;
            // historical protected restores continue using their creator slot.
            let cas_name = if node.record.adoption_image.is_some() { "cas-access.lock" } else { "cas.lock" };
            let cas = node.acquire_writable(&Slot::new(true, &[cas_name]), node.record.database[4].described(), 4096)?;
            let cas = cas.lock_exclusive().map_err(|mut failure| {
                let error = share_native_io(&mut failure.error);
                if let Some(file) = failure.original.take() { node.pending.push(file); }
                error
            })?;
            node.locks.push(cas);
            // Recheck after both actual writer locks and the actual CAS owner
            // are exclusive, before acquiring/opening any SQLite IO member.
            require_current_generation(node.root(true), generation, node.execution_deadline)?;
            node.select_original_ready_state()?;
            node.select_pending_compact_graph()?;
            node.select_pending_prefix_graph()?;
            node.select_pending_subtree_graph()?;
            node.select_pending_relocation_graph()?;
            node.require_original_description_membership()?;
            let mut absent_cas = Vec::new();
            for object in node
                .record
                .objects
                .clone()
                .into_iter()
                .filter(|o| !o.role.ends_with("_lock") && !o.role.ends_with("_directory"))
            {
                node.check_execution()?;
                let slot = slot(&object)?;
                let parent = slot.parent();
                let maximum = usize::try_from(object.bytes)
                    .map_err(|_| ReconcileError::ResourceLimit("observed Unix member capacity"))?
                    .max(1);
                if !node.observed.contains_key(&slot) {
                let observed = if parent.parts.is_empty() {
                    node.root(slot.data)
                        .observe_file(slot.name(), maximum, slot.data)
                } else {
                    node.directories
                        .get(&parent)
                        .ok_or(ReconcileError::Invariant(
                            "recorded Unix file parent absent",
                        ))?
                        .observe_file(slot.name(), maximum, slot.data)
                };
                let observed = match observed {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound && retirement.is_some()
                        && object.role == "data_file" && object.digest.as_ref().is_some_and(|id| object.path == format!("cas/objects/{}/{}", &id.as_str()[..2], id)) => {
                        absent_cas.push(object);
                        continue;
                    }
                    result => result?,
                };
                node.observed.insert(slot.clone(), observed);
                }
                let observed = &node.observed[&slot];
                let same = observed.key()? == object.original.described()
                    && observed.parent_key()? == object.parent.described()
                    && observed.bytes()? == object.bytes;
                let content = read_observed(observed, node.execution_deadline)?;
                let metadata =
                    crate::filesystem::portable_metadata_from_capture(observed.metadata()?)?;
                let digest = super::plan::hash_until(&content, node.execution_deadline)?;
                if !same
                    || object
                        .digest
                        .as_ref()
                        .is_none_or(|expected| *expected != digest)
                    || object
                        .projected_metadata
                        .as_ref()
                        .is_some_and(|expected| !expected.matches_observed(&metadata))
                {
                    return Err(ReconcileError::Invariant(
                        "recorded Unix file complete observation differs",
                    ));
                }
            }
            node.verify_predecessors(&archive_root)?;
            if let Some(pending) = &node.original_recovery { node.verify_pending_original_listings(pending)?; }
            for (index, name) in [
                "journal.sqlite",
                "journal.sqlite-wal",
                "journal.sqlite-journal",
                "journal.sqlite-shm",
            ]
            .iter()
            .enumerate()
            {
                node.check_execution()?;
                let maximum = if index == 0 {
                    bounds.maximum_journal_bytes as u64
                } else {
                    bounds.journal_sidecar_bytes
                };
                let acquired = node.acquire_writable(
                    &Slot::new(true, &[name]),
                    node.record.database[index].described(),
                    maximum,
                )?;
                node.pending.push(acquired);
            }
            let files: [ReacquiredUnixSqliteFile<'namespace>; 4] =
                match std::mem::take(&mut node.pending).try_into() {
                    Ok(files) => files,
                    Err(files) => {
                        node.pending = files;
                        return Err(ReconcileError::Invariant("exact four reacquired originals"));
                    }
                };
            let native_io = FreshUnixNativeSqliteIo::reacquire(
                files,
                node.locks.pop().expect("actual CAS lock"),
            )
            .map_err(|f| {
                let (error, f) = f.into_error_pair();
                node.io_failures.push(f);
                ReconcileError::Io(error)
            })?;
            if node.original_compact.is_some() {
                let (description,index)=node.compact_recovery_description()?;
                let pending=OriginalUnixRestoredJournal::reopen_received_original_compact_prefix_until(native_io,description,index,
                    inspection,node.execution_deadline.expect("compact recovery finite deadline"))
                    .map_err(|failure| {let (error,failure)=failure.into_error_pair();
                        node.journal_failures.push(failure);ReconcileError::Journal(error)})?;
                node.original_compact_journal=Some(pending);
                node.verify_pending_compact_base()?;
                return node.check_execution();
            }
            if node.original_relocation.is_some() {
                let description = node.relocation_recovery_description()?;
                let pending = OriginalUnixRestoredJournal::reopen_received_original_relocation_until(native_io, description,
                    inspection, node.execution_deadline.expect("relocation recovery finite deadline"))
                    .map_err(|failure| { let (error, failure) = failure.into_error_pair();
                        node.journal_failures.push(failure); ReconcileError::Journal(error) })?;
                node.original_relocation_journal = Some(pending);
                node.verify_pending_relocation_base()?;
                return node.check_execution();
            }
            if node.original_subtree.is_some() {
                let description = node.subtree_recovery_description()?;
                let pending = OriginalUnixRestoredJournal::reopen_received_original_subtree_until(native_io, description,
                    inspection, node.execution_deadline.expect("subtree recovery finite deadline"))
                    .map_err(|failure| { let (error, failure) = failure.into_error_pair();
                        node.journal_failures.push(failure); ReconcileError::Journal(error) })?;
                node.original_subtree_journal = Some(pending);
                node.verify_pending_subtree_base()?;
                return node.check_execution();
            }
            if node.original_prefix.is_some() {
                let (description, index) = node.prefix_recovery_description()?;
                let pending = OriginalUnixRestoredJournal::reopen_received_original_prefix_until(native_io, description, index,
                    inspection, node.execution_deadline.expect("prefix recovery finite deadline"))
                    .map_err(|failure| { let (error, failure) = failure.into_error_pair();
                        node.journal_failures.push(failure); ReconcileError::Journal(error) })?;
                node.original_prefix_journal = Some(pending);
                node.verify_pending_prefix_base()?;
                return node.check_execution();
            }
            if node.original_recovery.as_ref().is_some_and(|pending| pending.native_hash.is_some() || pending.ready.is_some()) {
                let projection = sync_extend_journal::OriginalUnixMaterializationRecovery::decode(
                    &node.original_recovery.as_ref().unwrap().prepared.sql_bytes())?;
                let pending = OriginalUnixRestoredJournal::reopen_received_original_until(native_io, projection, inspection,
                    node.execution_deadline.expect("original recovery requires finite deadline"))
                    .map_err(|failure| { let (error, failure) = failure.into_error_pair();
                        node.journal_failures.push(failure); ReconcileError::Journal(error) })?;
                node.original_pending_journal = Some(pending);
                node.verify_pending_original_base(inspection)?;
                return node.check_execution();
            }
            let journal = match (node.execution_deadline, retirement) {
                (Some(end), Some(request)) => OriginalUnixRestoredJournal::reopen_retirement_until(native_io, &node.record.rows, &node.record.root, self.space(), inspection, end, request, expected_record),
                (Some(end), None) => OriginalUnixRestoredJournal::reopen_original_until(
                    native_io, &node.record.rows, &node.record.root, self.space(), inspection, end,
                ),
                (None, _) => OriginalUnixRestoredJournal::reopen_original(
                    native_io, &node.record.rows, &node.record.root, self.space(), inspection,
                ),
            }
            .map_err(|f| {
                let (error, f) = f.into_error_pair();
                node.journal_failures.push(f);
                ReconcileError::Journal(error)
            })?;
            node.journal = Some(journal);
            if let Some(source) = &node.record.source {
                let image = super::plan::hash_until(node.archive.journal_bytes()?, node.execution_deadline)?;
                node.journal
                    .as_mut()
                    .expect("original reacquired Journal")
                    .verify_original_archive_source(source, &image)?;
            } else if node.record.adoption_image.is_some() {
                node.verify_adopted_baseline(inspection)?;
            } else {
                return Err(ReconcileError::Invariant(
                    "Unix writable generation requires complete inert archive provenance",
                ));
            }
            node.manifest = node
                .journal
                .as_mut()
                .expect("actual reacquired Journal")
                .current_original_manifest()?;
            node.verify_manifest_membership()?;
            node.verify_retention_generations()?;
            node.verify_metadata_lineage()?;
            node.verify()?;
            for object in absent_cas { node.recover_absent_cas(&object)?; }
            node.check_execution()
        })();
        match checked {
            Ok(()) => Ok(node),
            Err(error) => Err(UnixGenerationReacquireFailure {
                error,
                original: Some(node),
                original_close: None,
            }),
        }
    }
}
impl<'a, 'n> ReacquiredOriginalUnixNode<'a, 'n> {
    fn recover_absent_cas(&mut self, object: &budget::Object) -> Result<()> {
        self.check_execution()?;
        let id = object.digest.as_ref().expect("exact CAS path checked");
        let key = object.original.described();
        let parent = object.parent.described();
        let slot = slot(object)?;
        let directory = self.directories.get(&slot.parent()).ok_or(ReconcileError::Invariant("absent CAS parent missing"))?;
        if directory.key()? != parent || !matches!(directory.child_is_directory(slot.name()), Err(error) if error.kind() == std::io::ErrorKind::NotFound) { return Err(ReconcileError::Invariant("absent CAS original slot changed")); }
        let original = (key.device,key.inode,key.uid);
        let parent = (parent.device,parent.inode,parent.uid);
        let journal = self.journal.as_ref().expect("reopened Journal");
        let complete = journal.recovered_completed_cas(id, object.bytes, original, parent)?;
        let name = journal.recovered_quarantine_name(id, object.bytes, original, parent)?;
        let maximum = usize::try_from(object.bytes).map_err(|_| ReconcileError::ResourceLimit("original CAS recovery length"))?;
        let observed = match directory.observe_file(&name, maximum, true) {
            Err(error) if complete && error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            value => value?,
        };
        let recovered = journal.recover_quarantined_cas(self.root(true), &observed, id).map_err(ReconcileError::from);
        match observed.end_observation() {
            Ok(closed) => {
                let mut close = UnixOriginalCloseAttempt::new();
                if let Some(prior) = self.closed_observations.take() { close.append_result(Ok(prior)); }
                close.append_result(Ok(closed));
                self.closed_observations = Some(close.finish().expect("closed observations"));
            }
            Err(failure) => { let (error, failure) = failure.into_error_pair(); self.close_failures.push(failure); return Err(match recovered { Ok(()) => error.into(), Err(first) => append_terminal(first, error.into()) }); }
        }
        recovered?;
        if !complete {
            let observed = directory.observe_file(slot.name(), maximum, true)?;
            self.observed.insert(slot.clone(), observed);
            let observed = &self.observed[&slot];
            if observed.key()? != key || observed.parent_key()? != object.parent.described() || observed.bytes()? != object.bytes || super::plan::hash_until(&read_observed(observed, self.execution_deadline)?, self.execution_deadline)? != *id {
                return Err(ReconcileError::Invariant("recovered original CAS member differs"));
            }
        }
        self.check_execution()
    }

    fn check_execution(&self) -> Result<()> {
        super::plan::check_execution(self.execution_deadline)
    }

    fn verify_native_resources(&self) -> Result<()> {
        self.root(true).verify()?;
        self.root(false).verify()?;
        for d in self.directories.values() {
            d.verify()?;
        }
        for f in self.observed.values() {
            f.verify()?;
        }
        for f in self.created.values() {
            f.verify()?;
        }
        for l in &self.locks {
            l.verify()?;
        }
        let record = self.record_file.as_ref().ok_or(ReconcileError::Invariant(
            "original generation record absent",
        ))?;
        if ContentId::hash(&record.read_bounded()?) != self.record_digest {
            return Err(ReconcileError::Invariant(
                "original generation record changed",
            ));
        }
        Ok(())
    }
    fn verify_manifest_membership(&self) -> Result<()> {
        self.check_execution()?;
        for entry in self.manifest.entries.values() {
            self.check_execution()?;
            let role = if entry.kind == sync_extend_core_model::EntryKind::Directory {
                "work_directory"
            } else {
                "work_file"
            };
            let object = find_object(&self.record.objects, self.execution_deadline,
                |o| o.role == role && o.path == entry.path.as_str())?
                .ok_or(ReconcileError::Invariant(
                    "Unix current entry lacks actual original member",
                ))?;
            if let Some(content) = &entry.content {
                if object.bytes != content.length
                    || object.digest.as_ref() != Some(&content.content_id)
                {
                    return Err(ReconcileError::Invariant(
                        "Unix current content member differs",
                    ));
                }
                for chunk in &content.chunks {
                    self.check_execution()?;
                    let path = format!(
                        "cas/objects/{}/{}",
                        &chunk.content_id.as_str()[..2],
                        chunk.content_id
                    );
                    if find_object(&self.record.objects, self.execution_deadline, |o| {
                        o.role == "data_file" && o.path == path
                            && o.bytes == u64::from(chunk.length)
                            && o.digest.as_ref() == Some(&chunk.content_id)
                    })?.is_none() {
                        return Err(ReconcileError::Invariant(
                            "Unix current CAS chunk has no held original member",
                        ));
                    }
                }
            }
        }
        Ok(())
    }
    fn root(&self, data: bool) -> &OriginalUnixNativeRoot<'n> {
        if data {
            self.data.as_ref()
        } else {
            self.worktree.as_ref()
        }
        .expect("retained actual root")
    }
    fn acquire_writable(
        &mut self,
        slot: &Slot,
        key: UnixProtectedArtifactKey,
        maximum: u64,
    ) -> Result<ReacquiredUnixSqliteFile<'n>> {
        self.check_execution()?;
        let parent = slot.parent();
        let result = if parent.parts.is_empty() {
            self.root(slot.data)
                .reacquire_sqlite_file(slot.name(), key, maximum)
        } else {
            self.directories
                .get(&parent)
                .ok_or(ReconcileError::Invariant(
                    "actual writable member parent missing",
                ))?
                .reacquire_sqlite_file(slot.name(), key, maximum)
        };
        result.map_err(|mut f| {
            let error = share_native_io(&mut f.error);
            if let Some(file) = f.original.take() {
                self.pending.push(file);
            }
            error
        })
    }
    pub fn verify(&mut self) -> Result<()> {
        self.check_execution()?;
        if self.poisoned {
            return Err(ReconcileError::Invariant(
                "Unix generation session poisoned",
            ));
        }
        require_current_generation(self.root(true), self.record.generation, self.execution_deadline)?;
        self.require_original_description_membership()?;
        self.verify_original_graph()?;
        self.journal.as_mut().ok_or(ReconcileError::Invariant("original reacquired Journal absent"))?.verify()?;
        self.check_execution()?;
        Ok(())
    }
    // Whole native graph audit for the one consuming pending-transfer owner.
    // It supplies no Journal mutation authority and never changes poison.
    fn verify_original_graph(&self) -> Result<()> {
        self.check_execution()?;
        self.root(true).verify()?;
        self.root(false).verify()?;
        for d in self.directories.values() {
            self.check_execution()?;
            d.verify()?;
        }
        for f in self.observed.values() {
            self.check_execution()?;
            f.verify()?;
        }
        for f in self.created.values() {
            self.check_execution()?;
            f.verify()?;
        }
        self.verify_history_members()?;
        for l in &self.locks {
            self.check_execution()?;
            l.verify()?;
        }
        let record = self.record_file.as_ref().ok_or(ReconcileError::Invariant(
            "original generation record absent",
        ))?;
        if super::plan::hash_until(&read_observed(record, self.execution_deadline)?, self.execution_deadline)? != self.record_digest {
            return Err(ReconcileError::Invariant(
                "original generation record changed",
            ));
        }
        self.check_execution()?;
        Ok(())
    }
    fn has_retained_originals(&self) -> bool {
        self.data.is_some() || self.worktree.is_some() || self.journal.is_some() || self.original_pending_journal.is_some() || self.original_prefix_journal.is_some() || self.original_compact_journal.is_some() || self.original_subtree_journal.is_some() || self.original_relocation_journal.is_some() || self.record_file.is_some() || self.frame.is_some()
            || !self.directories.is_empty() || !self.observed.is_empty() || !self.locks.is_empty() || !self.pending.is_empty()
            || !self.created.is_empty() || !self.creations.is_empty()
            || !self.history_pending.is_empty() || self.history.as_ref().is_some_and(|h| h.has_retained_originals())
            || self.journal_failures.iter().any(OriginalUnixRestoredJournalFailure::has_retained_originals)
            || self.io_failures.iter().any(FreshUnixNativeSqliteIoFailure::has_retained_originals)
            || self.close_failures.iter().any(|c| c.retained_parent_scopes() != 0)
            || self.create_failures.iter().any(|f| f.original.is_some() || f.failed_create.is_some())
            || self.directory_failures.iter().any(|f| f.acquired.is_some() || f.original_close.as_ref().is_some_and(|c| c.retained_parent_scopes() != 0))
    }

    fn nested_closed_descriptors(&self) -> usize {
        self.journal_failures.iter().map(OriginalUnixRestoredJournalFailure::actual_closed_descriptors).sum::<usize>()
            + self.io_failures.iter().map(FreshUnixNativeSqliteIoFailure::actual_closed_descriptors).sum::<usize>()
            + self.close_failures.iter().map(|c| c.actual_closed_descriptors).sum::<usize>()
            + self.directory_failures.iter().filter_map(|f| f.original_close.as_ref()).map(|c| c.actual_closed_descriptors).sum::<usize>()
            + self
                .closed_observations
                .as_ref()
                .map_or(0, ClosedUnixOriginalResources::actual_closed_descriptors)
            + self.history.as_ref().map_or(0, sync_extend_journal::OriginalUnixHistoryRetention::actual_closed_descriptors)
    }

    fn close_resources(&mut self, close: &mut UnixOriginalCloseAttempt) {
        // Resource closure ends this generation's descriptors. The durable
        // mapping remains pinned until an explicit verified release.
        if let Err(error) = self.close_history_members() {
            close.note_error(std::io::Error::other(error));
            return;
        }
        if let Some(mut history) = self.history.take() { history.append_closed_prefix(close); }
        for (_, member) in std::mem::take(&mut self.history_pending) {
            close.append_result(member.close_retaining());
        }
        if let Some(closed) = self.closed_observations.take() {
            close.append_result(Ok(closed));
        }
        let previous_journal = std::mem::take(&mut self.journal_failures);
        let previous_io = std::mem::take(&mut self.io_failures);
        for failure in std::mem::take(&mut self.close_failures) {
            close.append_result(Err(failure));
        }
        if let Some(journal) = self.journal.take() {
            match journal.close_retaining() {
                Ok(closed) => close.append_result(Ok(closed)),
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    close.note_error(std::io::Error::other(error));
                    self.journal_failures.push(failure);
                }
            }
        }
        if let Some(journal) = self.original_pending_journal.take() {
            match journal.close_retaining() {
                Ok(closed) => close.append_result(Ok(closed)),
                Err(failure) => { let (error, failure) = failure.into_error_pair();
                    close.note_error(std::io::Error::other(error)); self.journal_failures.push(failure); }
            }
        }
        if let Some(journal) = self.original_relocation_journal.take() {
            match journal.close_retaining() {
                Ok(closed) => close.append_result(Ok(closed)),
                Err(failure) => { let (error, failure) = failure.into_error_pair();
                    close.note_error(std::io::Error::other(error)); self.journal_failures.push(failure); }
            }
        }
        if let Some(journal) = self.original_subtree_journal.take() {
            match journal.close_retaining() {
                Ok(closed) => close.append_result(Ok(closed)),
                Err(failure) => { let (error, failure) = failure.into_error_pair();
                    close.note_error(std::io::Error::other(error)); self.journal_failures.push(failure); }
            }
        }
        if let Some(journal) = self.original_prefix_journal.take() {
            match journal.close_retaining() {
                Ok(closed) => close.append_result(Ok(closed)),
                Err(failure) => { let (error, failure) = failure.into_error_pair();
                    close.note_error(std::io::Error::other(error)); self.journal_failures.push(failure); }
            }
        }
        if let Some(journal) = self.original_compact_journal.take() {
            match journal.close_retaining() {
                Ok(closed)=>close.append_result(Ok(closed)),
                Err(failure)=>{let (error,failure)=failure.into_error_pair();
                    close.note_error(std::io::Error::other(error));self.journal_failures.push(failure);}
            }
        }
        for failure in previous_journal {
            let (error, failure) = failure.close_remaining().into_error_pair();
            close.note_error(std::io::Error::other(error));
            self.journal_failures.push(failure);
        }
        for failure in previous_io {
            let (error, failure) = failure.close_remaining().into_error_pair();
            close.note_error(error);
            self.io_failures.push(failure);
        }
        if self
            .journal_failures
            .iter()
            .any(OriginalUnixRestoredJournalFailure::has_retained_originals)
            || self
                .io_failures
                .iter()
                .any(FreshUnixNativeSqliteIoFailure::has_retained_originals)
        {
            return;
        }
        if let Some(frame) = self.frame.take() {
            close.append_result(frame.close_retaining());
        }
        for (_, file) in std::mem::take(&mut self.created) {
            close.append_result(file.close_retaining());
        }
        for file in std::mem::take(&mut self.creations) {
            close.append_result(file.close_retaining());
        }
        for mut f in std::mem::take(&mut self.create_failures) {
            close.note_error(share_native_error(&mut f.error));
            if let Some(file) = f.original.take() {
                close.append_result(file.close_retaining());
            }
            if let Some(file) = f.failed_create.take() {
                close.append_result(file.close_retaining());
            }
        }
        for mut f in std::mem::take(&mut self.directory_failures) {
            close.note_error(share_native_error(&mut f.error));
            if let Some(directory) = f.acquired.take() {
                close.append_result(directory.close_retaining());
            }
            if let Some(original) = f.original_close.take() {
                close.append_result(Err(original));
            }
        }
        for f in std::mem::take(&mut self.pending) {
            close.append_result(f.close_retaining());
        }
        for (_, f) in std::mem::take(&mut self.observed) {
            close.append_result(f.close_retaining());
        }
        if let Some(f) = self.record_file.take() {
            close.append_result(f.close_retaining());
        }
        for lock in std::mem::take(&mut self.locks) {
            close.append_result(lock.close_retaining());
        }
        for (_, d) in std::mem::take(&mut self.directories).into_iter().rev() {
            close.append_result(d.close_retaining());
        }
        if let Some(root) = self.worktree.take() {
            close.append_result(root.close_retaining());
        }
        if let Some(root) = self.data.take() {
            close.append_result(root.close_retaining());
        }
    }
    pub fn close_retaining(
        mut self,
    ) -> std::result::Result<ClosedUnixOriginalResources, UnixGenerationReacquireFailure<'a, 'n>>
    {
        let mut first = self.verify().err();
        let mut close = UnixOriginalCloseAttempt::new();
        self.close_resources(&mut close);
        if let Err(error) = self.check_execution() {
            first = Some(match first { Some(first) => append_terminal(first, error), None => error });
        }
        match close.finish() {
            Ok(resources) => match first {
                None => Ok(resources),
                Some(mut error) => {
                    keep_closed_prefix(&mut error, resources);
                    Err(UnixGenerationReacquireFailure { error, original: Some(self), original_close: None })
                }
            },
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                let terminal = ReconcileError::Io(error);
                let error = match first { Some(first) => append_terminal(first, terminal), None => terminal };
                Err(UnixGenerationReacquireFailure { error, original: Some(self), original_close: Some(failure) })
            }
        }
    }
}
impl Drop for ReacquiredOriginalUnixNode<'_, '_> {
    fn drop(&mut self) {
        macro_rules! keep {
            ($n:ident) => {
                if let Some(v) = self.$n.take() {
                    let _ = Box::leak(Box::new(v));
                }
            };
        }
        macro_rules! all {
            ($n:ident) => {
                if !self.$n.is_empty() {
                    let _ = Box::leak(Box::new(std::mem::take(&mut self.$n)));
                }
            };
        }
        keep!(journal);
        keep!(original_pending_journal);
        keep!(original_prefix_journal);
        keep!(original_compact_journal);
        keep!(original_subtree_journal);
        keep!(original_relocation_journal);
        keep!(data);
        keep!(worktree);
        keep!(record_file);
        keep!(frame);
        keep!(history);
        all!(directories);
        all!(observed);
        all!(locks);
        all!(pending);
        all!(journal_failures);
        all!(io_failures);
        all!(close_failures);
        all!(created);
        all!(creations);
        all!(create_failures);
        all!(directory_failures);
        all!(history_pending);
        // closed_observations holds only a completed witness. Dropping it owns
        // no live descriptor and never replays an observation close.
    }
}
