//! One private Journal connection over the same consumed Unix original IO owner.
//! No public Connection, SQL callback, native issuer, or pathname reopen exists.
use crate::{
    Journal, JournalBackupImage, JournalError, JournalReadView, JournalStoredRow,
    NodeInspectionBounds, Result,
};
use rusqlite::{
    hooks::{AuthAction, AuthContext, Authorization},
    limits::Limit,
    Transaction, TransactionBehavior,
};
use std::time::Instant;
use sync_extend_core_model::SpaceId;
use sync_extend_platform_fs::{
    ClosedUnixOriginalResources, FreshUnixNativeSqliteIo, FreshUnixNativeSqliteIoFailure,
};
mod local_commit;
mod metadata;
mod forwarded;
mod original;
mod original_compact_wire;
pub use original_compact_wire::{OriginalUnixCompactFrameKind, OriginalUnixCompactSignedFrame,
    OriginalUnixCompactMemberKey, OriginalUnixCompactMemberIdentity, OriginalUnixCompactPlanMetadata,
    OriginalUnixCompactReadyMetadata, OriginalUnixCompactNativeMetadata, OriginalUnixCompactProgressMetadata,
    COMPACT_PAYLOAD_BYTES, COMPACT_NATIVE_BYTES, COMPACT_PROGRESS_BYTES, COMPACT_INTENT_BYTES};
trait OriginalRecoveryFrontier {
    fn local_turn(&self) -> u32;
    fn verify_opened_frontier(&self, original: &OriginalUnixRestoredJournal<'_>, before: &sync_extend_core_model::ContentId,
        root: &sync_extend_core_model::SnapshotId, actual: &sync_extend_core_model::ContentId,
        manifest: &sync_extend_core_model::Manifest) -> Result<()>;
    fn verify_opened_original(&self, original: &mut OriginalUnixRestoredJournal<'_>) -> Result<()>;
}
pub use original::{OriginalUnixRelocationDescription, OriginalUnixRelocationKind,
    OriginalUnixCompactPrefixDescription, PreparedOriginalUnixCompactPrefix,
    PreparedOriginalUnixCompactPrefixStep,
    OriginalUnixCompactPrefixStepPrediction, PendingOriginalUnixCompactPrefixJournal,
    PreparedOriginalUnixRelocation, PendingOriginalUnixRelocationJournal,
    OriginalUnixSubtreeDescription, PreparedOriginalUnixSubtree, PreparedOriginalUnixSubtreeCommit, PendingOriginalUnixSubtreeJournal,
    PreparedOriginalUnixMaterialization, OriginalUnixMaterializationRecovery,
    PendingOriginalUnixMaterializationJournal, OriginalUnixRecoveryIntent,
    OriginalUnixPrefixDescription, PreparedOriginalUnixPrefix, PreparedOriginalUnixPrefixStep, PendingOriginalUnixPrefixJournal};
mod forwarded_plan;
mod ordered;
pub use metadata::{PreparedOriginalUnixMetadataReceive, OriginalUnixCommittedReceive};
pub use forwarded::{PreparedOriginalUnixForwardedOperation, OriginalUnixForwardedSubtreePlan};
pub use ordered::{OriginalUnixTransitionRecord, OriginalUnixTransitionInput};
mod physical;
mod planner;
mod planner_close;
mod retention;
mod snapshot_pruning;
mod source_retirement;
mod cas_disposal;
pub use cas_disposal::{CollectedOriginalUnixSnapshot, OriginalUnixCasCollectionFailure};
pub use retention::{OriginalUnixHistoryRetention, OriginalUnixRetainedMember, OriginalUnixRetentionBoundary};
pub use snapshot_pruning::{ClosedOriginalUnixSnapshotPruning, OriginalUnixSnapshotPruningFailure, PrunedOriginalUnixSnapshot};
pub use source_retirement::{OriginalUnixSourceRetirementFailure, PreparedOriginalUnixSourceRetirement, RetiredOriginalUnixSnapshot};
pub use local_commit::PreparedOriginalUnixLocalCommit;
pub use planner_close::OriginalUnixPlannerCloseFailure;

fn push_journal_error(
    first: &mut Option<JournalError>,
    later: &mut Vec<JournalError>,
    error: JournalError,
) {
    if first.is_none() {
        *first = Some(error);
    } else {
        later.push(error);
    }
}

fn terminal_journal_error(
    first: Option<JournalError>,
    later: Vec<JournalError>,
) -> Option<JournalError> {
    first.map(|first| {
        if later.is_empty() {
            first
        } else {
            JournalError::Terminal {
                first: Box::new(first),
                later,
            }
        }
    })
}

fn finish_journal_result<T>(result: Result<T>, cleanups: impl IntoIterator<Item = Result<()>>) -> Result<T> {
    let (mut value, mut first) = match result {
        Ok(value) => (Some(value), None),
        Err(error) => (None, Some(error)),
    };
    let mut later = Vec::new();
    for cleanup in cleanups {
        if let Err(error) = cleanup { push_journal_error(&mut first, &mut later, error); }
    }
    match terminal_journal_error(first, later) {
        Some(error) => Err(error),
        None => Ok(value.take().expect("successful original Journal value retained")),
    }
}

struct OriginalInspectionCall<'a> {
    connection: &'a mut crate::journal_connection_owner::JournalConnectionOwner,
    started: Instant,
    duration: std::time::Duration,
    cleared: bool,
    finished: bool,
}
impl<'a> OriginalInspectionCall<'a> {
    fn begin(
        connection: &'a mut crate::journal_connection_owner::JournalConnectionOwner,
        bounds: NodeInspectionBounds,
    ) -> Result<Self> {
        crate::backup_image::inspection_deadline::check()?;
        let started = Instant::now();
        let duration =
            crate::backup_image::inspection_deadline::cap(started + bounds.max_query_time)
                .saturating_duration_since(started);
        let mut remaining = bounds.max_vm_instructions;
        let mut call = Self { connection, started, duration, cleared: false, finished: false,
        };
        let setup = call.connection.progress_handler(
            1000,
            Some(move || {
                let scoped = crate::backup_image::inspection_deadline::progress();
                let local = crate::backup_image::inspection_deadline::charge_local(&mut remaining);
                scoped || local || started.elapsed() >= duration
            }),
            )
            .map_err(JournalError::from)
            .and_then(|()| crate::backup_image::inspection_deadline::check());
        match setup {
            Ok(()) => Ok(call),
            Err(error) => match call.finish::<()>(Err(error.into())) {
                Err(error) => Err(error),
                Ok(()) => unreachable!("failed inspection setup cannot become success"),
            },
        }
    }
    fn finish<T>(mut self, result: Result<T>) -> Result<T> {
        self.finished = true;
        let clear = self.connection.progress_handler(0, None::<fn() -> bool>);
        self.cleared = clear.is_ok();
        let deadline = if self.started.elapsed() >= self.duration
            || crate::backup_image::inspection_deadline::expired()
        {
            Err(JournalError::Invariant("original Unix inspection deadline completed late"))
        } else { Ok(()) };
        finish_journal_result(result, [clear.map_err(JournalError::from), deadline])
    }
}
impl Drop for OriginalInspectionCall<'_> {
    fn drop(&mut self) {
        if !self.finished && !self.cleared {
            self.finished = true;
            if let Err(error) = self.connection.progress_handler(0, None::<fn() -> bool>) {
                let _ = Box::leak(Box::new(JournalError::from(error)));
            }
        }
    }
}

pub struct OriginalUnixRestoredJournal<'namespace> {
    journal: Option<Journal>,
    unprepared: Option<crate::journal_connection_owner::JournalConnectionOwner>,
    opening: Option<crate::raw_open::OriginalSqliteOpening>,
    io: Option<FreshUnixNativeSqliteIo<'namespace>>,
    space: SpaceId,
    expected: Vec<JournalStoredRow>,
    bounds: NodeInspectionBounds,
    poisoned: bool,
    next_local_turn: u32,
    execution_deadline: Option<Instant>,
    retention_control_started: bool,
    completed_transition: Option<Vec<u8>>,
    forwarded_plan: Option<forwarded_plan::ForwardedPlan>,
    recovery: Option<retention::RetirementPrefix>,
}

/// An audited observation of the current original session. Numeric keys and
/// hashes describe that session; they cannot reconstruct a Connection or loan.
pub struct OriginalUnixJournalObservation {
    pub keys: [sync_extend_platform_fs::UnixProtectedArtifactKey; 7],
    pub root: sync_extend_core_model::SnapshotId,
    pub rows: sync_extend_core_model::ContentId,
    pub local_turns: u32,
}

// Fixed private projections share one actual readonly catalog/row snapshot.
// No caller-supplied SQL or connection loan can enter this operation.
enum OriginalAuditRead<'a> {
    Rows,
    Current,
    ArchiveSource {
        source: &'a sync_extend_core_model::ContentId,
        image: &'a sync_extend_core_model::ContentId,
    },
    FinalOriginalPrefixDevice {
        envelope: &'a crate::OriginalPageEnvelope,
        manifest: &'a sync_extend_core_model::Manifest,
        count: usize,
    },
}

struct OriginalAuditedState {
    rows: Vec<JournalStoredRow>,
    current: Option<sync_extend_core_model::Manifest>,
    device: Option<sync_extend_core_model::DeviceId>,
}

fn read_original_metadata_device(
    connection: &rusqlite::Connection,
    space: &SpaceId,
) -> Result<sync_extend_core_model::DeviceId> {
    let view = JournalReadView { connection, dav_read_charge_cache: None };
    if view.state("space_id")?.as_deref() != Some(space.as_str()) {
        return Err(JournalError::Invariant("original Unix metadata exact space"));
    }
    view.state("device_id")?.ok_or(JournalError::Invariant("original Unix metadata device absent"))?
        .parse().map_err(Into::into)
}

fn require_original_rows(actual: &[JournalStoredRow], expected: &[JournalStoredRow]) -> Result<()> {
    if actual.len() != expected.len()
    {
        return Err(JournalError::Invariant(
            "actual original Unix Journal mapped rows differ",
        ));
    }
    for (a, b) in actual.iter().zip(expected) {
        crate::backup_image::inspection_deadline::check()?;
        if a.fingerprint() != b.fingerprint() {
            return Err(JournalError::Invariant("actual original Unix Journal mapped rows differ"));
        }
    }
    Ok(())
}

pub struct OriginalUnixRestoredJournalFailure<'namespace> {
    pub error: JournalError,
    pub later_errors: Vec<JournalError>,
    pub actual_closed_descriptors: usize,
    original: Option<OriginalUnixRestoredJournal<'namespace>>,
    pub original_io: Option<FreshUnixNativeSqliteIoFailure<'namespace>>,
    pub later_original_io: Vec<FreshUnixNativeSqliteIoFailure<'namespace>>,
}

impl std::fmt::Debug for OriginalUnixRestoredJournalFailure<'_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("OriginalUnixRestoredJournalFailure")
            .field("error", &self.error)
            .field("later_errors", &self.later_errors.len())
            .field("actual_closed_descriptors", &self.actual_closed_descriptors())
            .field("original_retained", &self.original.is_some())
            .field("original_io_retained", &self.original_io.is_some())
            .field("later_original_io", &self.later_original_io.len())
            .finish()
    }
}

impl OriginalUnixRestoredJournalFailure<'_> {
    /// Public terminal consumers and the retained owner share the same actual
    /// typed JournalError rather than manufacturing a stringified replacement.
    pub fn into_error_pair(mut self) -> (JournalError, Self) {
        // IO retries append new typed errors after their already shared first.
        // Keep that encounter order when publishing this Journal terminal view.
        if let Some(io) = self.original_io.as_mut() {
            self.later_errors.extend(std::mem::take(&mut io.later_errors).into_iter().map(JournalError::Io));
        }
        for io in &mut self.later_original_io {
            self.later_errors.extend(std::mem::take(&mut io.later_errors).into_iter().map(JournalError::Io));
        }
        let later = std::mem::take(&mut self.later_errors);
        let error = if later.is_empty() { self.error } else {
            JournalError::Terminal { first: Box::new(self.error), later }
        };
        let original = std::sync::Arc::new(error);
        self.error = JournalError::SharedOriginal(std::sync::Arc::clone(&original));
        (JournalError::SharedOriginal(original), self)
    }

    pub fn later_errors(&self) -> &[JournalError] {
        &self.later_errors
    }

    pub fn actual_closed_descriptors(&self) -> usize {
        self.actual_closed_descriptors
            + self
                .original_io
                .as_ref()
                .map_or(0, FreshUnixNativeSqliteIoFailure::actual_closed_descriptors)
            + self
                .later_original_io
                .iter()
                .map(FreshUnixNativeSqliteIoFailure::actual_closed_descriptors)
                .sum::<usize>()
    }

    pub fn has_retained_originals(&self) -> bool {
        self.original.is_some()
            || self
                .original_io
                .as_ref()
                .is_some_and(FreshUnixNativeSqliteIoFailure::has_retained_originals)
            || self
                .later_original_io
                .iter()
                .any(FreshUnixNativeSqliteIoFailure::has_retained_originals)
    }
    pub fn close_remaining(mut self) -> Self {
        if let Some(original) = self.original.take() {
            match original.close_retaining() {
                Ok(closed) => {
                    self.actual_closed_descriptors += closed.actual_closed_descriptors();
                }
                Err(mut later) => {
                    self.actual_closed_descriptors += later.actual_closed_descriptors;
                    self.later_errors.push(later.error);
                    self.later_errors.append(&mut later.later_errors);
                    self.original = later.original.take();
                    if let Some(io) = later.original_io.take() {
                        if self.original_io.is_none() {
                            self.original_io = Some(io);
                        } else {
                            self.later_original_io.push(io);
                        }
                    }
                    self.later_original_io.append(&mut later.later_original_io);
                }
            }
        }
        if let Some(original) = self.original_io.take() {
            self.original_io = Some(original.close_remaining());
        }
        for original in std::mem::take(&mut self.later_original_io) {
            self.later_original_io.push(original.close_remaining());
        }
        self
    }
}

fn restricted(context: AuthContext<'_>) -> Authorization {
    match context.action {
        AuthAction::Select
        | AuthAction::Read { .. }
        | AuthAction::Function { .. }
        | AuthAction::Transaction { .. }
        | AuthAction::Savepoint { .. }
        | AuthAction::Recursive => Authorization::Allow,
        AuthAction::Pragma { pragma_name, .. }
            if matches!(
                pragma_name.to_ascii_lowercase().as_str(),
                "table_list"
                    | "table_info"
                    | "table_xinfo"
                    | "index_list"
                    | "index_info"
                    | "index_xinfo"
                    | "foreign_key_list"
            ) =>
        {
            // These introspection pragmas take a table/index name as their
            // argument; it is never a writable pragma value. The same fixed
            // catalog audit uses both scalar and table-valued spellings.
            Authorization::Allow
        }
        AuthAction::Pragma {
            pragma_name,
            pragma_value: None,
        } if matches!(
            pragma_name.to_ascii_lowercase().as_str(),
            "user_version"
                | "database_list"
                | "integrity_check"
                | "foreign_key_check"
                | "page_size"
                | "page_count"
                | "journal_mode"
                | "data_version"
                | "schema_version"
        ) =>
        {
            Authorization::Allow
        }
        _ => {
            #[cfg(feature = "fault-injection")]
            eprintln!(
                "original Unix Journal denied SQL action: {:?}",
                context.action
            );
            Authorization::Deny
        }
    }
}

impl<'namespace> OriginalUnixRestoredJournal<'namespace> {
    /// Canonical complete-row frontier for an immutable ordinary admission
    /// image. This comparison grants no native authority or live connection.
    pub fn inspect_closed_original_rows(image: &JournalBackupImage, space: &SpaceId,
        bounds: NodeInspectionBounds) -> Result<sync_extend_core_model::ContentId> {
        Ok(JournalBackupImage::inspect_current_node_image_with_audit_rows(
            image.bytes(), image.digest(), image.bytes().len(), space, bounds,
            |_, rows, _| local_commit::rows_digest_until(rows),
        )?.1)
    }

    /// Consumes only a real platform IO owner and a complete audited source.
    /// Source mapping occurs before any creator effect, and every live stored
    /// row must remain identical to the validated immutable mapped image.
    pub fn open_original(
        io: FreshUnixNativeSqliteIo<'namespace>,
        image: &JournalBackupImage,
        space: &SpaceId,
        bounds: NodeInspectionBounds,
    ) -> std::result::Result<Self, OriginalUnixRestoredJournalFailure<'namespace>> {
        Self::open_original_binding(io, Some(image), None, space, bounds, None, None, None)
    }

    /// Retain one invocation deadline across opening and every subsequent
    /// synchronous operation. This does not preempt an in-flight native syscall.
    pub fn open_original_until(
        io: FreshUnixNativeSqliteIo<'namespace>,
        image: &JournalBackupImage,
        space: &SpaceId,
        bounds: NodeInspectionBounds,
        deadline: Instant,
    ) -> std::result::Result<Self, OriginalUnixRestoredJournalFailure<'namespace>> {
        Self::open_original_binding(io, Some(image), None, space, bounds, Some(deadline), None, None)
    }

    fn execution_scope(&self) -> Option<crate::backup_image::inspection_deadline::Scope> {
        self.execution_deadline
            .map(crate::backup_image::inspection_deadline::enter)
    }
    fn check_execution(&self) -> Result<()> {
        if self
            .execution_deadline
            .is_some_and(|end| Instant::now() >= end)
        {
            return Err(JournalError::Invariant(
                "original Unix Journal absolute deadline",
            ));
        }
        crate::backup_image::inspection_deadline::check()
    }

    /// Reopen independently acquired original IO. The complete current row
    /// digest and root must match before any fixed live commit is admitted.
    pub fn reopen_original(
        io: FreshUnixNativeSqliteIo<'namespace>,
        expected_rows: &sync_extend_core_model::ContentId,
        expected_root: &sync_extend_core_model::SnapshotId,
        space: &SpaceId,
        bounds: NodeInspectionBounds,
    ) -> std::result::Result<Self, OriginalUnixRestoredJournalFailure<'namespace>> {
        Self::open_original_binding(
            io,
            None,
            Some((expected_rows, expected_root)),
            space,
            bounds,
            None,
            None,
            None,
        )
    }

    /// Reopen actual original IO under the same end retained by its consumer.
    /// Canonical inspection bounds and the closed row/root evidence stay exact.
    pub fn reopen_original_until(
        io: FreshUnixNativeSqliteIo<'namespace>,
        expected_rows: &sync_extend_core_model::ContentId,
        expected_root: &sync_extend_core_model::SnapshotId,
        space: &SpaceId,
        bounds: NodeInspectionBounds,
        deadline: Instant,
    ) -> std::result::Result<Self, OriginalUnixRestoredJournalFailure<'namespace>> {
        Self::open_original_binding(
            io, None, Some((expected_rows, expected_root)), space, bounds, Some(deadline), None, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn reopen_retirement_until(
        io: FreshUnixNativeSqliteIo<'namespace>, expected_rows: &sync_extend_core_model::ContentId,
        expected_root: &sync_extend_core_model::SnapshotId, space: &SpaceId, bounds: NodeInspectionBounds,
        deadline: Instant, request: &crate::UnixRetirementRequest, frame: &sync_extend_core_model::ContentId,
    ) -> std::result::Result<Self, OriginalUnixRestoredJournalFailure<'namespace>> {
        Self::open_original_binding(io, None, Some((expected_rows, expected_root)), space, bounds, Some(deadline), Some((request, frame)), None)
    }

    pub fn has_interrupted_retirement(&self) -> bool { self.recovery.is_some() }

    fn open_original_binding(
        io: FreshUnixNativeSqliteIo<'namespace>,
        image: Option<&JournalBackupImage>,
        closed: Option<(
            &sync_extend_core_model::ContentId,
            &sync_extend_core_model::SnapshotId,
        )>,
        space: &SpaceId,
        bounds: NodeInspectionBounds,
        execution_deadline: Option<Instant>,
        retirement: Option<(&crate::UnixRetirementRequest, &sync_extend_core_model::ContentId)>, materialization: Option<&dyn OriginalRecoveryFrontier>,
    ) -> std::result::Result<Self, OriginalUnixRestoredJournalFailure<'namespace>> {
        let mut original = Self {
            journal: None,
            unprepared: None,
            opening: None,
            io: Some(io),
            space: space.clone(),
            expected: Vec::new(),
            bounds,
            poisoned: false,
            next_local_turn: 0,
            execution_deadline,
            retention_control_started: false,
            completed_transition: None,
            forwarded_plan: None,
            recovery: None,
        };
        let checked = (|| -> Result<()> {
            let _execution_scope = original.execution_scope();
            original.check_execution()?;
            bounds.validate()?;
            if let Some(image) = image {
                original.expected = JournalBackupImage::inspect_current_node_image_with_audit_rows(
                    image.bytes(),
                    image.digest(),
                    image.bytes().len(),
                    space,
                    bounds,
                    |_, rows, _| Ok(rows.to_vec()),
                )?
                .1;
            }
            original.check_execution()?;
            let io = original.io.as_ref().expect("actual original Unix IO owner");
            io.verify()?;
            let scope = io.single_open_scope()?;
            let path = std::ffi::CString::new(scope.database_path()?)
                .map_err(|_| JournalError::Invariant("original Unix SQLite path encoding"))?;
            let name = std::ffi::CString::new(scope.vfs_name()?)
                .map_err(|_| JournalError::Invariant("original Unix SQLite VFS encoding"))?;
            crate::backup_image::inspection_deadline::check()?;
            let opened = crate::raw_open::open_retaining(&path, &name);
            drop(scope);
            match opened {
                Ok(connection) => original.unprepared = Some(connection.into()),
                Err(failure) => {
                    original.opening = failure.original;
                    return Err(failure.error.into());
                }
            }
            io.verify_connection_opened()?;
            let connection = original
                .unprepared
                .as_mut()
                .expect("same original connection");
            if execution_deadline.is_some() {
                let call = OriginalInspectionCall::begin(connection, bounds)?;
                let configured = (|| -> Result<()> {
                    call.connection.execute_batch("PRAGMA temp_store=MEMORY;PRAGMA mmap_size=0;PRAGMA main.cache_size=-8192;PRAGMA synchronous=FULL;PRAGMA locking_mode=EXCLUSIVE;PRAGMA journal_mode=WAL;PRAGMA trusted_schema=OFF;")?;
                    let mode: String =
                        call.connection
                            .query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
                    if mode != "wal" {
                        return Err(JournalError::Invariant(
                            "original Unix Journal WAL mode required",
                        ));
                    }
                    Ok(())
                })();
                call.finish(configured)?;
            } else {
                connection.execute_batch("PRAGMA temp_store=MEMORY;PRAGMA mmap_size=0;PRAGMA main.cache_size=-8192;PRAGMA synchronous=FULL;PRAGMA locking_mode=EXCLUSIVE;PRAGMA journal_mode=WAL;PRAGMA trusted_schema=OFF;")?;
                let mode: String = connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
                if mode != "wal" {
                    return Err(JournalError::Invariant(
                        "original Unix Journal WAL mode required",
                    ));
                }
            }
            crate::backup_image::inspection_deadline::check()?;
            for (category, maximum) in [
                (Limit::SQLITE_LIMIT_LENGTH, 32 * 1024 * 1024),
                (Limit::SQLITE_LIMIT_SQL_LENGTH, 1024 * 1024),
                (Limit::SQLITE_LIMIT_ATTACHED, 0),
                (Limit::SQLITE_LIMIT_WORKER_THREADS, 0),
            ] {
                crate::backup_image::inspection_deadline::check()?;
                connection.set_limit(category, maximum)?;
                if connection.limit(category)? > maximum {
                    return Err(JournalError::Invariant(
                        "original Unix SQL limit was not applied",
                    ));
                }
            }
            let path = std::path::Path::new(
                std::str::from_utf8(path.as_bytes())
                    .map_err(|_| JournalError::Invariant("actual Unix Journal path UTF8"))?,
            );
            // The constructor only validates/registers callbacks on this
            // original. Its complete schema preparation shares one bounded
            // operation; it never opens or initializes another database.
            let budget = crate::original_observation_budget::OriginalObservationBudget::new(bounds);
            let scope = budget.begin()?;
            let progress = connection.progress_handler(1_000, Some(move || budget.interrupt()));
            let prepared = match progress {
                Err(error) => Err(error.into()),
                Ok(()) => {
                    let connection = original.unprepared.take().expect("same actual opened connection");
                    match Journal::from_original_planning_connection_owner_retaining(connection, path, bounds.max_entries,
                    ) {
                        Ok(journal) => { original.journal = Some(journal); Ok(()) }
                        Err((connection, error)) => { original.unprepared = Some(connection); Err(error) }
                    }
                }
            };
            let bounded = scope.finish();
            let connection = match original.journal.as_mut() {
                Some(journal) => &mut journal.connection,
                None => original.unprepared.as_mut().expect("failed preparation retains actual connection"),
            };
            let cleared = connection.progress_handler(0, None::<fn() -> bool>);
            finish_journal_result(prepared, [bounded, cleared.map_err(JournalError::from)])?;
            connection.authorizer(Some(restricted))?;
            if let Some((expected_rows, expected_root)) = closed {
                let actual = original.audit_state(OriginalAuditRead::Current, false)?;
                let digest = match execution_deadline {
                    Some(_) => local_commit::rows_digest_until(&actual.rows)?,
                    None => local_commit::rows_digest(&actual.rows),
                };
                let current = actual.current.ok_or(JournalError::Invariant(
                    "original Unix generation requires a current manifest",
                ))?;
                if let Some(plan) = materialization {
                    plan.verify_opened_frontier(&original, expected_rows, expected_root, &digest, &current)?;
                } else if digest != *expected_rows {
                    let (request, frame) = retirement.ok_or(JournalError::Invariant("reacquired Unix complete rows differ from closed generation"))?;
                    original.recovery = Some(original.retirement_prefix(request, frame, expected_rows, &actual.rows)?);
                }
                original.expected = actual.rows;
                if materialization.is_none() && current.root()? != *expected_root {
                    return Err(JournalError::Invariant(
                        "reacquired Unix manifest frontier differs",
                    ));
                }
            }
            if let Some(plan) = materialization {
                original.next_local_turn = plan.local_turn();
                plan.verify_opened_original(&mut original)?;
            }
            original.verify()?;
            original.check_execution()
        })();
        match checked {
            Ok(()) => Ok(original),
            Err(error) => {
                original.poisoned = true;
                Err(OriginalUnixRestoredJournalFailure {
                    error,
                    later_errors: Vec::new(),
                    actual_closed_descriptors: 0,
                    original: Some(original),
                    original_io: None,
                    later_original_io: Vec::new(),
                })
            }
        }
    }

    pub fn verify(&mut self) -> Result<()> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        if self.poisoned {
            return Err(JournalError::Invariant(
                "original Unix Journal failed mutation retained",
            ));
        }
        self.verify_rows()
    }

    // Internal post-audits run while the enclosing public operation is gated.
    // They never clear poison or admit another preparation/inspection/mutation.
    fn verify_rows(&mut self) -> Result<()> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        let actual = match self.audit_rows() {
            Ok(actual) => actual,
            Err(error) => {
                self.poisoned = true;
                return Err(error);
            }
        };
        if let Err(error) = require_original_rows(&actual, &self.expected) {
            self.poisoned = true;
            return Err(error);
        }
        Ok(())
    }

    pub fn observe_original_session(&mut self) -> Result<OriginalUnixJournalObservation> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        if self.poisoned {
            return Err(JournalError::Invariant(
                "original Unix Journal failed mutation retained",
            ));
        }
        self.poisoned = true;
        let result = (|| -> Result<OriginalUnixJournalObservation> {
        // Catalog, every typed stored row, expected-row comparison and current
        // projection share one held read snapshot. No write occurs between them.
        let current = self.audit_state(OriginalAuditRead::Current, true)?.current
            .ok_or(JournalError::Invariant(
                "original Unix generation requires a current manifest",
            ))?;
        let keys = match self
            .io
            .as_ref()
            .expect("verified original IO")
            .session_loan()
            .and_then(|loan| loan.observed_keys())
        {
            Ok(keys) => keys,
            Err(error) => {
                self.poisoned = true;
                return Err(error.into());
            }
        };
        let root = match current.root() {
            Ok(root) => root,
            Err(error) => {
                self.poisoned = true;
                return Err(error.into());
            }
        };
            let rows = local_commit::rows_digest_until(&self.expected)?;
            self.check_execution()?;
            Ok(OriginalUnixJournalObservation {
            keys,
            root,
            rows,
            local_turns: self.next_local_turn,
        })
        })();
        if result.is_ok() { self.poisoned = false; }
        result
    }

    pub fn current_original_manifest(&mut self) -> Result<sync_extend_core_model::Manifest> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        if self.poisoned {
            return Err(JournalError::Invariant(
                "original Unix Journal failed mutation retained",
            ));
        }
        self.poisoned = true;
        let result = (|| -> Result<sync_extend_core_model::Manifest> {
            self.audit_state(OriginalAuditRead::Current, true)?
                .current
                .ok_or(JournalError::Invariant("actual Unix current manifest absent"))
        })();
        if result.is_ok() { self.poisoned = false; }
        result
    }

    pub fn verify_original_archive_source(
        &mut self,
        source: &sync_extend_core_model::ContentId,
        image: &sync_extend_core_model::ContentId,
    ) -> Result<()> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        if self.poisoned {
            return Err(JournalError::Invariant(
                "original Unix Journal failed mutation retained",
            ));
        }
        self.poisoned = true;
        let result = (|| -> Result<()> {
            self.audit_state(OriginalAuditRead::ArchiveSource { source, image }, true)?;
            // The complete exit audit is performed inside that same held
            // transaction after typed source inspection; no writer intervenes.
            Ok(())
        })();
        if result.is_ok() { self.poisoned = false; }
        result
    }

    fn audit_rows(&mut self) -> Result<Vec<JournalStoredRow>> {
        self.audit_state(OriginalAuditRead::Rows, false).map(|actual| actual.rows)
    }

    fn audit_state(
        &mut self,
        read: OriginalAuditRead<'_>,
        verify_expected: bool,
    ) -> Result<OriginalAuditedState> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        let result = (|| -> Result<OriginalAuditedState> {
            self.bounds.validate()?;
            let io = self
                .io
                .as_ref()
                .ok_or(JournalError::Invariant("original Unix Journal IO closed"))?;
            io.verify_connection_opened()?;
            let connection = &mut self
                .journal
                .as_mut()
                .ok_or(JournalError::Invariant(
                    "original Unix Journal connection closed",
                ))?
                .connection;
            if !connection.is_autocommit() {
                return Err(JournalError::Invariant(
                    "original Unix Journal caller transaction present",
                ));
            }
            let call = OriginalInspectionCall::begin(connection, self.bounds)?;
            let checked = (|| -> Result<OriginalAuditedState> {
                let connection = &*call.connection;
                let transaction =
                    Transaction::new_unchecked(connection, TransactionBehavior::Deferred)?;
                let (actual, unchanged) = match crate::backup_image::snapshot_phase::SnapshotReadPhase::begin(&transaction) {
                    Ok(source_phase) => {
                    let actual = (|| -> Result<OriginalAuditedState> {
                    // Validation is readonly, so catalog, all stored rows and
                    // the fixed projection belong to this one actual snapshot.
                    if crate::backup_image::validate(connection)? != crate::SCHEMA_VERSION {
                        return Err(JournalError::Invariant(
                            "original Unix Journal actual catalog version differs",
                        ));
                    }
                    let view = JournalReadView {
                        connection,
                        dav_read_charge_cache: None,
                    };
                    let rows = view.audit_original_provenance_capacity(
                        &self.space,
                        self.bounds.max_entries,
                        self.bounds.capacity,
                    )?.rows;
                    if verify_expected {
                        require_original_rows(&rows, &self.expected)?;
                    }
                    let mut device = None;
                    let complete_exit = matches!(&read, OriginalAuditRead::ArchiveSource { .. }
                        | OriginalAuditRead::FinalOriginalPrefixDevice { .. });
                    let current = match read {
                        OriginalAuditRead::Rows => None,
                        OriginalAuditRead::Current => view.current(&self.space)?,
                        OriginalAuditRead::ArchiveSource { source, image } => {
                            let observed = crate::backup_image::native_history_persistence::inspect_source(
                                connection, source,
                            )?;
                            if observed.source_image_digest() != image || observed.space() != &self.space {
                                return Err(JournalError::Invariant(
                                    "reacquired Unix inert original archive source differs",
                                ));
                            }
                            None
                        }
                        OriginalAuditRead::FinalOriginalPrefixDevice { envelope, manifest, count } => {
                            original::prefix::observe_prefix(connection, envelope, manifest, count)?;
                            device = Some(read_original_metadata_device(connection, &self.space)?);
                            Some(manifest.clone())
                        }
                    };
                    if complete_exit {
                        io.verify()?;
                        io.verify_connection_opened()?;
                        if crate::backup_image::validate(connection)? != crate::SCHEMA_VERSION {
                            return Err(JournalError::Invariant(
                                "original Unix Journal actual catalog version differs",
                            ));
                        }
                        let exit_rows = view.audit_original_provenance_capacity(
                            &self.space, self.bounds.max_entries, self.bounds.capacity,
                        )?.rows;
                        require_original_rows(&exit_rows, &self.expected)?;
                    }
                    Ok(OriginalAuditedState { rows, current, device })
                    })();
                    (actual, source_phase.finish())
                    }
                    Err(error) => (Err(error), Ok(())),
                };
                // Rollback is independent cleanup even when the audit failed.
                let rollback = transaction.rollback().map_err(JournalError::from);
                finish_journal_result(actual, [unchanged, rollback])
            })();
            // Physical verification and progress/deadline cleanup also run on
            // catalog/query/rollback failure, retaining their typed order.
            let verified = io.verify().map_err(JournalError::from);
            let checked = finish_journal_result(checked, [verified]);
            call.finish(checked)
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    pub fn close_retaining(
        mut self,
    ) -> std::result::Result<
        ClosedUnixOriginalResources,
        OriginalUnixRestoredJournalFailure<'namespace>,
    > {
        let mut first = self.verify().err();
        let mut later_errors = Vec::new();
        if let Some(journal) = self.journal.as_mut() {
            if let Err(error) = journal.connection.close_original_in_place() {
                push_journal_error(&mut first, &mut later_errors, error.into());
                return Err(OriginalUnixRestoredJournalFailure {
                    error: first.take().expect("journal close failure recorded"),
                    later_errors,
                    actual_closed_descriptors: 0,
                    original: Some(self),
                    original_io: None,
                    later_original_io: Vec::new(),
                });
            }
            self.journal = None;
        }
        if let Some(connection) = self.unprepared.take() {
            if let Err((connection, error)) = connection.close() {
                self.unprepared = Some(connection);
                push_journal_error(&mut first, &mut later_errors, error.into());
                return Err(OriginalUnixRestoredJournalFailure {
                    error: first.take().expect("unprepared close failure recorded"),
                    later_errors,
                    actual_closed_descriptors: 0,
                    original: Some(self),
                    original_io: None,
                    later_original_io: Vec::new(),
                });
            }
        }
        if let Some(opening) = self.opening.as_mut() {
            if let Err(error) = opening.close_original() {
                push_journal_error(&mut first, &mut later_errors, error.into());
                return Err(OriginalUnixRestoredJournalFailure {
                    error: first.take().expect("opening close failure recorded"),
                    later_errors,
                    actual_closed_descriptors: 0,
                    original: Some(self),
                    original_io: None,
                    later_original_io: Vec::new(),
                });
            }
        }
        self.opening = None;
        let io = self
            .io
            .take()
            .expect("original IO retained until connection terminal");
        let closed = io.close_retaining();
        if let Err(error) = self.check_execution() {
            push_journal_error(&mut first, &mut later_errors, error);
        }
        match closed {
            Ok(closed) if first.is_none() && later_errors.is_empty() => Ok(closed),
            Ok(closed) => Err(OriginalUnixRestoredJournalFailure {
                error: first.take().expect("earlier original failure"),
                later_errors,
                actual_closed_descriptors: closed.actual_closed_descriptors(),
                original: None,
                original_io: None,
                later_original_io: Vec::new(),
            }),
            Err(original_io) => {
                let (reported, original_io) = original_io.into_error_pair();
                push_journal_error(
                    &mut first,
                    &mut later_errors,
                    JournalError::Io(reported));
                Err(OriginalUnixRestoredJournalFailure {
                    error: first.take().expect("original IO close failure recorded"),
                    later_errors,
                    actual_closed_descriptors: 0,
                    original: None,
                    original_io: Some(original_io),
                    later_original_io: Vec::new(),
                })
            }
        }
    }
}

impl Drop for OriginalUnixRestoredJournal<'_> {
    fn drop(&mut self) {
        if let Some(journal) = self.journal.take() {
            let _ = Box::leak(Box::new(journal));
        }
        if let Some(connection) = self.unprepared.take() {
            let _ = Box::leak(Box::new(connection));
        }
        if let Some(opening) = self.opening.take() {
            let _ = Box::leak(Box::new(opening));
        }
        if let Some(io) = self.io.take() {
            let _ = Box::leak(Box::new(io));
        }
    }
}

/// Explicit ordinary-source prerequisite for in-place native adoption. This
/// uses SQLite's checkpoint/mode transition on its same live connection, never
/// changes raw header bytes, and closes that connection before returning.
impl Journal {
    pub fn stop_ordinary_for_unix_adoption_until(&mut self, space:&SpaceId,
        bounds:NodeInspectionBounds, deadline:std::time::Instant)->Result<()> {
        bounds.validate()?;
        if self.linux_metadata_vfs.is_some() || self.original_linux_cas_coordination.is_some()
            || !self.connection.is_autocommit() || std::time::Instant::now()>=deadline {
            return Err(JournalError::Invariant("ordinary clean stop excludes native VFS/active transaction/deadline"));
        }
        self.connection.busy_timeout(std::time::Duration::ZERO)?;
        let deadline=deadline.min(std::time::Instant::now()+bounds.max_query_time);
        let mut remaining=bounds.max_vm_instructions;
        self.connection.progress_handler(1000,Some(move || {
            crate::backup_image::inspection_deadline::charge_local(&mut remaining) || std::time::Instant::now()>=deadline
        }))?;
        let result=(||->Result<()> {
            let context = |phase: &'static str, error: JournalError| JournalError::Terminal {
                first: Box::new(JournalError::Invariant(phase)), later: vec![error],
            };
            // Each complete audit owns a read transaction. SQLite's mode
            // transition itself must run outside either transaction, on this
            // same exclusively retained ordinary writer connection.
            let audit=||->Result<_> {
                let tx=Transaction::new_unchecked(&self.connection,TransactionBehavior::Deferred)?;
                let audited=JournalReadView {connection:&tx,dav_read_charge_cache:None}
                    .audit_original_provenance_capacity(space,bounds.max_entries,bounds.capacity)?;
                tx.rollback()?;
                Ok(audited)
            };
            let before=audit().map_err(|e|context("ordinary stop before audit",e))?;
            let (busy,log,checkpointed):(i64,i64,i64)=self.connection.query_row("PRAGMA main.wal_checkpoint(TRUNCATE)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))
                .map_err(|e|context("ordinary stop WAL checkpoint",e.into()))?;
            if busy!=0 || log!=checkpointed || std::time::Instant::now()>=deadline { return Err(JournalError::Invariant("ordinary clean stop checkpoint refused")); }
            let mode:String=self.connection.query_row("PRAGMA main.journal_mode=DELETE",[],|r|r.get(0))
                .map_err(|e|context("ordinary stop rollback mode transition",e.into()))?;
            if !mode.eq_ignore_ascii_case("delete") { return Err(JournalError::Invariant("ordinary clean stop rollback mode refused")); }
            let after=audit().map_err(|e|context("ordinary stop after audit",e))?;
            if !after.report.within_accounted_limits() || before.rows.iter().map(JournalStoredRow::fingerprint).ne(after.rows.iter().map(JournalStoredRow::fingerprint)) {
                return Err(JournalError::Invariant("ordinary clean stop changed business rows"));
            }
            Ok(())
        })();
        let cleared=self.connection.progress_handler(0,None::<fn()->bool>).map_err(JournalError::from);
        finish_journal_result(result,[cleared])?;
        self.connection.close_original_in_place()?;
        Ok(())
    }
}

impl Journal {
    /// Retry only the same ordinary connection's close, with no SQL or reopen.
    /// Failed close retains that connection in its original owning slot.
    pub fn close_ordinary_unix_adoption_connection(&mut self)->Result<()> {
        if !self.connection.is_present() { return Ok(()); }
        if self.linux_metadata_vfs.is_some() || self.original_linux_cas_coordination.is_some() {
            return Err(JournalError::Invariant("ordinary adoption close excludes native owners"));
        }
        self.connection.close_original_in_place().map_err(Into::into)
    }
}
