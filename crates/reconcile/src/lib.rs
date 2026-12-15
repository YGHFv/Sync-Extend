mod cleanup;
mod conflict_admission;
#[cfg(windows)]
mod conflict_native;
mod path_comparison;
pub use conflict_admission::{ForeignConflictAdmission, LocalConflictAdmission};
#[cfg(windows)]
pub use conflict_native::ConflictNativeResult;
mod conflict_branches;
pub use conflict_branches::ConflictBranchPreparation;
mod delete;
mod diagnostics;
mod fault;
mod filesystem;
mod gc_authorization;
mod gc_disposal;
mod gc_execution;
mod gc_mark;
mod gc_preflight;
mod gc_quarantine;
#[cfg(windows)]
mod guarded_mutation;
mod identity;
#[cfg(windows)]
mod windows_stopped_space;
#[cfg(windows)]
pub use windows_stopped_space::WindowsStoppedSpace;
mod join;
mod metadata_cycle;
pub use metadata_cycle::PeerMetadataCycle;
mod peer_operations;
pub use peer_operations::PeerOperationPull;
mod peer_pull;
mod peer_transfer;
mod remote_file;
mod remote_replay;
mod transport_identity;
pub use peer_pull::PeerFilePull;
pub use remote_file::{RemoteFileChunkImport, RemoteFileMaterialization, RemoteFilePreparation};
mod forwarded_content;
mod move_file;
mod mutation;
#[cfg(windows)]
mod native_file_view;
#[cfg(windows)]
mod native_publish;
mod original_content;
mod original_native_admission;
pub use original_native_admission::{OriginalNativeInputBounds, OriginalNativeInputSummary, PreparedOriginalNativePage};
pub use forwarded_content::ForwardedMetadataReceive;
mod original_receive;
pub use original_receive::OriginalMetadataReceive;
mod original_applied;
mod original_apply;
mod original_conflict;
#[cfg(windows)]
mod original_conflict_wire;
#[cfg(windows)]
mod original_cycle;
mod original_exchange;
mod original_worker;
#[cfg(windows)]
mod original_session;
#[cfg(windows)]
mod original_session_store;
#[cfg(windows)]
pub use original_session::{SupportedOriginalSessionResult, SupportedOriginalScopedCompletion};
pub use original_apply::{OriginalApplyResult, OriginalApplyState};
#[cfg(windows)]
pub use original_cycle::OriginalPairedCycle;
#[cfg(windows)]
pub use original_exchange::OriginalExchangeReceipt;
pub use original_worker::{
    original_worker_transport_retryable, OriginalPairedWorkerBudget, OriginalWorkerBudget,
};
mod original_retention;
pub use original_content::{OriginalContentImport, OriginalContentPreparation};
mod original_transfer;
pub use original_transfer::OriginalContentPull;
mod persisted_rename;
mod publish;
#[cfg(windows)]
mod remote_delete;
#[cfg(windows)]
mod remote_native;
#[cfg(windows)]
mod remote_rename;
#[cfg(windows)]
mod remote_replace;
#[cfg(windows)]
pub use native_publish::NativePublishResult;
#[cfg(windows)]
pub use remote_delete::RemoteDeleteResult;
#[cfg(windows)]
pub use remote_rename::RemoteRenameResult;
#[cfg(windows)]
pub use remote_replace::RemoteReplaceResult;
mod read_lease;
mod reference_reservation;
mod replace_file;
mod scan;
mod owner_scan;
pub use owner_scan::{OwnerScanAttempt, OwnerScanProgress, OwnerScanStats, OwnerScanTerminal};
mod local_change_order;
mod snapshot_pruning;
mod snapshot_retention;
mod storage;
#[cfg(target_os = "linux")]
mod storage_linux_cas;
#[cfg(target_os = "linux")]
mod storage_linux_owner;
#[cfg(target_os = "linux")]
mod storage_content_free_service;
#[cfg(target_os = "linux")]
mod storage_content_free_invocation;
#[cfg(target_os = "linux")]
pub use storage_content_free_invocation::{receive_linux_content_free_page_owned,
    ClosedLinuxContentFreeReceive, LinuxContentFreeReceiveFailure,
    receive_linux_content_free_plan_owned, LinuxContentFreeReceivePlan};
mod storage_node;
#[cfg(target_os = "linux")]
pub use storage_linux_cas::{
    LinuxStorageCasOperationCloseFailure, LinuxStorageCasReadGuard, LinuxStorageCasSessionGuard,
};
#[cfg(target_os = "linux")]
pub use storage_linux_owner::{
    read_linux_storage_owner_config, read_linux_storage_owner_config_until, LinuxStorageCasRealm, LinuxStorageControlClosedObservation,
    LinuxStorageInsideCasClosed, LinuxStorageInsideCasConfig, LinuxStorageInsideCasExpectation,
    LinuxStorageInsideCasObservation, LinuxStorageMetadataLimits, LinuxStorageObjectIdentity,
    LinuxStorageOutsideControlBudget, LinuxStorageOutsideControlFileBudget, LinuxStorageOwner,
    LinuxStorageOwnerClosed, LinuxStorageOwnerConfig, LinuxStorageOwnerFailure,
    LinuxStorageOwnerFinishFailure, LinuxStorageOwnerPrepareFailure, LinuxStorageOwnerPrepareStage,
    LinuxStorageOwnerObservation, LinuxStorageOwnerRole, LinuxStorageOwnerTerminal,
};
mod storage_retirement;
mod storage_retirement_disposal;
mod storage_retirement_fence;
#[cfg(target_os="linux")]
pub use storage_retirement_fence::{LinuxOwnedUnixRetirementAdmission,LinuxOwnedUnixRetirementTerminal,LinuxUnixRetirementFailure};
#[cfg(target_os="linux")]
pub use storage_node::UnixRetirementNodeContext;
#[cfg(target_os = "linux")]
pub use storage_retirement_fence::LinuxStorageRetirementNativeTerminal;
mod storage_retirement_owner;
mod storage_retirement_payload;
mod storage_retirement_terminal;
#[cfg(target_os = "linux")]
pub use storage_node::{ClosedLinuxStorageNodeLoan, LinuxStorageNodeCloseFailure, LinuxStorageNodeAcquireFailure,StorageCaptureBounds,StorageCaptureStage,StoppedStorageCapture,StorageCaptureFailure,CapturedStorageArchive,ClosedStoppedStorageCapture};
#[cfg(target_os = "linux")]
pub use storage_node::{SnapshotPlacementBounds, SnapshotPlacementFacts, SnapshotPlacementFailure, SnapshotPlacementOutcome};
#[cfg(target_os = "linux")]
pub use storage_node::{SnapshotReplicaBounds, SnapshotReplicaTargetProgress, SnapshotReplicaProgress, SnapshotReplicaOutcome, SnapshotReplicaFailure};
pub use storage_node::{
    StorageCoverageRequest, StorageCoverageOrigin, StorageCoverageReport,
    StorageNode, StorageNodeStatus, StorageReceivedPage, StorageReceivedSnapshot,
    StorageSnapshotStatus,
};
pub use storage_retirement::StorageRetirementAssessment;
mod storage_retirement_inspection;
#[cfg(windows)]
pub use storage_retirement_inspection::StorageRetirementInspection;
pub use storage_retirement_inspection::StorageRetirementObjectObservation;
#[cfg(target_os = "linux")]
pub use storage_retirement_inspection::{
    LinuxStorageRetirementInspection, UnixStorageRetirementObjectObservation,
};
mod webdav;
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
mod android_single_create;
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
pub use android_single_create::{create_android_single_file, AndroidSingleCreateFailure,
    AndroidSingleCreateCustody, AndroidSingleCreateFacts, AndroidSingleCreateClosed};
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
mod android_single_replace;
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
mod android_single_directory;
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
pub use android_single_directory::{create_android_single_directory, create_android_directory_once,
    create_android_single_directory_checked,
    AndroidSingleDirectoryClosed, AndroidSingleDirectoryFailure, AndroidSingleDirectorySummary};
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
pub use android_single_replace::{observe_android_replacement_pending_native, AndroidReplacementNativeObservationClosed, AndroidReplacementNativeObservationFailure,
    inspect_android_replacement_pending, AndroidReplacementInspectionClosed, AndroidReplacementInspectionFailure,
    replace_android_single_file, AndroidSingleReplaceFailure,
    AndroidSingleReplaceCustody, AndroidSingleReplaceFacts, AndroidSingleReplaceClosed};
#[cfg(windows)]
mod webdav_local_execution;
#[cfg(target_os = "linux")]
pub use webdav::LinuxNativeWebDavPut;
pub use webdav::{WebDavBaseline, WebDavCommit, WebDavRead};
#[cfg(windows)]
pub use webdav_local_execution::{WebDavBudgetLimits, WebDavLocalExecution};
mod tree_final_observation;
#[cfg(windows)]
mod tree_native_owner;
mod tree_restore_capture;
pub use tree_restore_capture::WebDavNativeCapture;
mod tree_restore_pipeline;
pub use delete::{DeleteResult, MutationResult};
pub use diagnostics::Diagnostics;
pub use gc_authorization::GcAuthorizationCheck;
pub use gc_mark::GcRevalidation;
pub use gc_preflight::GcPreflight;
pub use mutation::MutationCheck;
pub use publish::PublishResult;
pub use read_lease::LeasedExportResult;
pub use reference_reservation::ReservedChunkImport;
pub use snapshot_retention::{RetentionReport, SnapshotLockResult, SnapshotRetention};
pub use storage::StorageReport;
pub use sync_extend_journal::{ReferenceReservation, ReferenceReservationIntent};
pub use tree_final_observation::{TreeFinalObservation, TreeFinalObservationReport};
#[cfg(windows)]
pub use sync_extend_journal::TreeNativeOwnerRecoveryClassification;
#[cfg(windows)]
pub use tree_native_owner::{TreeNativeRestoreResult, TreeOwnerCreation, TreeOwnerReadiness};
pub use tree_restore_capture::TreeRestoreCapture;
pub use tree_restore_pipeline::TreeRestoreBudgets;
mod restore_preview;
mod restore_selection_preview;
pub use restore_preview::{
    project_restore_preview, RestorePreview, RestorePreviewCounts, RestorePreviewDifference,
    RestorePreviewEntry, RestorePreviewLimits, RestorePreviewRequest, RestorePreviewSelection,
};
pub use restore_selection_preview::{
    project_restore_selection_preview, RestoreProposedOperation, RestoreSelectionDifference,
    RestoreSelectionPreview, RestoreSelectionPreviewCounts, RestoreSelectionPreviewEntry,
    RestoreSelectionPreviewRequest, RestoreSelectionPreviewSource, RestoreSelectionSourceKind,
};

use serde::Serialize;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use sync_extend_cas::{is_reparse, sync_directory, Cas};
use sync_extend_core_model::limits::LocalLimits;
use sync_extend_core_model::*;
use sync_extend_journal::{Journal, ReadOnlyJournal};

#[derive(Debug, thiserror::Error)]
pub enum ReconcileError {
    #[cfg(target_os = "linux")]
    #[error("{0}")]
    StorageOwnerPrepare(#[source] Box<LinuxStorageOwnerPrepareFailure>),
    #[cfg(target_os = "linux")]
    #[error("{0}")]
    SharedStorageClose(#[source] std::sync::Arc<ReconcileError>),
    #[error("local filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("reconcile terminal failure: {first}; later failures: {later:?}")]
    Terminal {
        #[source]
        first: Box<ReconcileError>,
        later: Vec<ReconcileError>,
    },
    /// A real successful resource prefix retained alongside an earlier error.
    /// This is not a successful node, namespace, or generation terminal.
    #[cfg(target_os = "linux")]
    #[error("{first}; actual Unix closed prefix: {closed:?}")]
    UnixClosedPrefix {
        #[source]
        first: Box<ReconcileError>,
        closed: sync_extend_platform_fs::ClosedUnixOriginalResources,
    },
    #[error("model error: {0}")]
    Model(#[from] ModelError),
    #[error("content storage error: {0}")]
    Cas(#[from] sync_extend_cas::CasError),
    #[error("journal error: {0}")]
    Journal(#[from] sync_extend_journal::JournalError),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("authenticated transport error: {0}")]
    Transport(#[from] sync_extend_transport::TransportError),
    #[error("safety check failed: {0}")]
    Invariant(&'static str),
    #[error("worktree changed during scanning; retry after writers settle")]
    Unstable,
    #[error("local resource limit exceeded: {0}; existing state is preserved")]
    ResourceLimit(&'static str),
}

pub type Result<T> = std::result::Result<T, ReconcileError>;

fn managed_cas(data_dir: &Path) -> Result<Cas> {
    managed_cas_with_owners(
        data_dir,
        #[cfg(unix)]
        None,
    )
}

fn managed_cas_with_owners(
    data_dir: &Path,
    #[cfg(unix)] owners: Option<(&File, &Path, &File)>,
) -> Result<Cas> {
    #[cfg(unix)]
    let open = || match owners {
        Some((writer, root, worktree_writer)) => {
            Journal::open_with_storage_limit_under_unix_owners(
                &data_dir.join("journal.sqlite"),
                limits::MAX_ENTRIES,
                writer,
                Some((root, Some(worktree_writer))),
            )
        }
        None => Journal::open(&data_dir.join("journal.sqlite")),
    };
    #[cfg(not(unix))]
    let open = || Journal::open(&data_dir.join("journal.sqlite"));
    let access_journal = open()?;
    let session_journal = open()?;
    Ok(Cas::open_session_coordinated(
        &data_dir.join("cas"),
        move |id| {
            access_journal
                .acquire_cas_access(id)
                .map(|guard| -> Box<dyn Send> {
                    fault::checkpoint("after_cas_access_lock");
                    Box::new(guard)
                })
                .map_err(|e| e.to_string())
        },
        move || {
            session_journal
                .acquire_cas_session()
                .map(|guard| -> Box<dyn Send> {
                    fault::checkpoint("after_cas_session_lock");
                    Box::new(SessionGuard { _guard: guard })
                })
                .map_err(|e| e.to_string())
        },
    )?)
}

fn verified_existing_local_identity(
    data_dir: &Path,
    journal: &Journal,
) -> Result<(SpaceId, DeviceId, PathBuf)> {
    let required = |key| {
        journal
            .state(key)?
            .ok_or(ReconcileError::Invariant("incomplete initialization"))
    };
    let space_id = required("space_id")?.parse()?;
    let device_id: DeviceId = required("device_id")?.parse()?;
    let worktree = PathBuf::from(required("worktree")?);
    if identity::load_or_create(&data_dir.join("device.secret"), false)? != device_id {
        return Err(ReconcileError::Invariant("device public key mismatch"));
    }
    validate_roots(data_dir, &worktree)?;
    Ok((space_id, device_id, worktree))
}

#[cfg(target_os = "linux")]
fn managed_cas_with_linux_metadata(
    data_dir: &Path,
    budget: &sync_extend_platform_fs::LinuxMetadataBudget,
    max_storage_entries: usize,
) -> Result<Cas> {
    managed_cas_with_linux_metadata_and_owners(data_dir, budget, max_storage_entries, None)
}

#[cfg(target_os = "linux")]
fn managed_cas_with_linux_metadata_and_owners(
    data_dir: &Path,
    budget: &sync_extend_platform_fs::LinuxMetadataBudget,
    max_storage_entries: usize,
    owners: Option<(&File, &Path, &File)>,
) -> Result<Cas> {
    let open = || match owners {
        Some((writer, root, worktree_writer)) => {
            Journal::open_with_linux_metadata_budget_under_unix_owners(
                budget,
                max_storage_entries,
                writer,
                Some((root, Some(worktree_writer))),
            )
        }
        None => Journal::open_with_linux_metadata_budget(budget, max_storage_entries),
    };
    let access_journal = open()?;
    let session_journal = open()?;
    Ok(Cas::open_session_coordinated(
        &data_dir.join("cas"),
        move |id| {
            access_journal
                .acquire_cas_access(id)
                .map(|guard| -> Box<dyn Send> { Box::new(guard) })
                .map_err(|error| error.to_string())
        },
        move || {
            session_journal
                .acquire_cas_session()
                .map(|guard| -> Box<dyn Send> { Box::new(SessionGuard { _guard: guard }) })
                .map_err(|error| error.to_string())
        },
    )?)
}

struct SessionGuard {
    _guard: sync_extend_journal::CasAccessGuard,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        fault::checkpoint("before_cas_session_release");
    }
}

pub struct LocalSpace {
    pub space_id: SpaceId,
    pub device_id: DeviceId,
    worktree: PathBuf,
    data_dir: PathBuf,
    cas: Cas,
    journal: Journal,
    limits: LocalLimits,
    root_identity: filesystem::PathIdentity,
    #[cfg(target_os = "linux")]
    linux_namespace: Option<std::sync::Arc<sync_extend_platform_fs::LinuxNamespaceCapability>>,
    #[cfg(target_os = "linux")]
    linux_metadata: Option<std::sync::Arc<sync_extend_platform_fs::LinuxMetadataBudget>>,
    #[cfg(windows)]
    _lock: sync_extend_platform_fs::WriterOwner,
    #[cfg(not(windows))]
    _lock: File,
    #[cfg(windows)]
    _worktree_lock: sync_extend_platform_fs::WriterOwner,
    #[cfg(not(windows))]
    _worktree_lock: File,
}

/// Existing local database reader. It holds the data writer lock so a live
/// writer cannot race inspection, but opens SQLite with read-only flags.
pub struct ReadOnlyLocalSpace {
    pub space_id: SpaceId,
    journal: ReadOnlyJournal,
    #[cfg(windows)]
    _lock: sync_extend_platform_fs::WriterOwner,
    #[cfg(not(windows))]
    _lock: File,
}

#[cfg(unix)]
fn require_no_unix_adoption(data: &Path) -> Result<()> {
    match fs::symlink_metadata(data.join("unix-adopt.intent")) {
        Ok(_) => Err(ReconcileError::Invariant(
            "ordinary writer refuses native adoption/pending owner; use exact protected generation",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

impl ReadOnlyLocalSpace {
    pub fn open(data_dir: &Path) -> Result<Self> {
        let data_dir = fs::canonicalize(data_dir)?;
        let lock = acquire_lock(&data_dir)?;
        #[cfg(unix)]
        require_no_unix_adoption(&data_dir)?;
        let journal = ReadOnlyJournal::open(&data_dir.join("journal.sqlite"))?;
        let space_id = journal
            .state("space_id")?
            .ok_or(ReconcileError::Invariant("incomplete initialization"))?
            .parse()?;
        Ok(Self {
            space_id,
            journal,
            _lock: lock,
        })
    }

    pub fn manifest(&self) -> Result<Option<Manifest>> {
        Ok(self.journal.current(&self.space_id)?)
    }

    pub fn operations(&self) -> Result<Vec<Operation>> {
        Ok(self.journal.operations(&self.space_id)?)
    }
}

#[derive(Serialize)]
pub struct ScanResult {
    pub space_id: SpaceId,
    pub snapshot_id: SnapshotId,
    pub entries: usize,
    pub operations: usize,
    pub files: usize,
    pub logical_bytes: u64,
    pub network_enabled: bool,
}

#[derive(Serialize)]
pub struct Status {
    pub space_id: SpaceId,
    pub device_id: DeviceId,
    pub snapshot_id: Option<SnapshotId>,
    pub entries: usize,
    pub operations: usize,
    pub snapshots: usize,
    pub network_enabled: bool,
    pub webdav_enabled: bool,
    pub history_pruning_enabled: bool,
    pub outstanding_publications: usize,
    pub publication_stages: Vec<sync_extend_journal::PublicationState>,
    pub protected_objects: usize,
    pub local_limits: LocalLimits,
    pub outstanding_mutations: usize,
    pub destructive_mutation_enabled: bool,
    pub windows_delete_executor_available: bool,
    pub windows_move_executor_available: bool,
    pub windows_replace_executor_available: bool,
    pub mutation_executor_actions: Vec<&'static str>,
    pub tree_restore_preparation_records: usize,
    pub tree_restore_history_reservations: usize,
    pub tree_restore_native_reservations: usize,
    pub tree_restore_execution_descriptions: usize,
    pub tree_restore_execution_description_records: usize,
    pub tree_restore_original_reservations: usize,
    pub tree_restore_original_reference_rows: usize,
    pub tree_restore_owner_descriptions: usize,
    pub tree_restore_owner_description_records: usize,
    pub tree_restore_final_descriptions: usize,
    pub tree_restore_retained_original_descriptions: usize,
    pub tree_restore_disposition_descriptions: usize,
    pub tree_restore_disposition_description_records: usize,
    pub tree_restore_irreversible_admissions: usize,
    pub tree_restore_native_protocol_descriptions: usize,
    pub tree_restore_native_protocol_description_records: usize,
    pub tree_restore_writer_gate_held: bool,
    pub tree_restore_execution_available: bool,
    pub tree_atomic: bool,
    pub gc: sync_extend_journal::GcDiagnostics,
}

impl LocalSpace {
    /// Return the canonical worktree root bound to this local space.  Capture
    /// callers use this only to compare the stopped source with an archived
    /// original identity before any archive bytes are written.
    pub fn worktree_path(&self) -> &Path {
        &self.worktree
    }

    pub fn initialize(data_dir: &Path, worktree: &Path) -> Result<Self> {
        Self::initialize_with_limits(data_dir, worktree, LocalLimits::default())
    }

    pub fn initialize_with_limits(
        data_dir: &Path,
        worktree: &Path,
        limits: LocalLimits,
    ) -> Result<Self> {
        Self::initialize_impl(
            data_dir,
            worktree,
            limits,
            #[cfg(target_os = "linux")]
            None,
            #[cfg(target_os = "linux")]
            None,
        )
    }

    /// The normal LocalSpace planner/index/CAS uses the same physically reserved
    /// metadata VFS and the acquired private mount throughout this invocation.
    #[cfg(target_os = "linux")]
    pub fn initialize_with_linux_namespace_metadata(
        data_dir: &Path,
        worktree: &Path,
        limits: LocalLimits,
        owner: std::sync::Arc<sync_extend_platform_fs::LinuxNamespaceCapability>,
        budget: std::sync::Arc<sync_extend_platform_fs::LinuxMetadataBudget>,
    ) -> Result<Self> {
        owner.verify()?;
        budget.validate_namespace_owner(&owner)?;
        if budget.database_path() != data_dir.join("journal.sqlite") {
            return Err(ReconcileError::Invariant(
                "Linux metadata contract belongs to another LocalSpace",
            ));
        }
        let relative = worktree.strip_prefix(owner.mount_path()).map_err(|_| {
            ReconcileError::Invariant("Linux LocalSpace is outside its acquired private mount")
        })?;
        owner.volume().directory(relative)?.verify()?;
        Self::initialize_impl(data_dir, worktree, limits, Some(owner), Some(budget))
    }

    fn initialize_impl(
        data_dir: &Path,
        worktree: &Path,
        limits: LocalLimits,
        #[cfg(target_os = "linux")] linux_namespace: Option<
            std::sync::Arc<sync_extend_platform_fs::LinuxNamespaceCapability>,
        >,
        #[cfg(target_os = "linux")] linux_metadata: Option<
            std::sync::Arc<sync_extend_platform_fs::LinuxMetadataBudget>,
        >,
    ) -> Result<Self> {
        limits.validate()?;
        check_ancestors(worktree)?;
        check_ancestors(data_dir)?;
        let worktree = fs::canonicalize(worktree)?;
        if !fs::metadata(&worktree)?.is_dir() {
            return Err(ReconcileError::Invariant("worktree must already exist"));
        }
        validate_roots(&canonical_destination(data_dir)?, &worktree)?;
        create_private_directory(data_dir)?;
        let data_dir = fs::canonicalize(data_dir)?;
        validate_roots(&data_dir, &worktree)?;
        let lock = acquire_lock(&data_dir)?;
        #[cfg(unix)]
        require_no_unix_adoption(&data_dir)?;
        let marker_directory = worktree.join(".sync-extend");
        let marker = marker_directory.join("space-id");
        #[cfg(unix)]
        let mut original_worktree_lock = if marker.try_exists()? {
            // Inspect the existing reserved marker before acquiring its actual
            // optional owner. Never create a marker or lock for this precheck.
            read_marker(&marker)?;
            acquire_existing_worktree_lock(&marker_directory)?
        } else {
            if marker_directory.try_exists()? {
                return Err(ReconcileError::Invariant(
                    "reserved worktree directory already exists",
                ));
            }
            None
        };
        #[cfg(target_os = "linux")]
        let mut journal = if let Some(budget) = &linux_metadata {
            Journal::open_with_linux_metadata_budget_under_unix_owners(
                budget,
                limits.max_storage_entries,
                &lock,
                Some((&worktree, original_worktree_lock.as_ref())),
            )?
        } else {
            Journal::open_with_storage_limit_under_unix_owners(
                &data_dir.join("journal.sqlite"),
                limits.max_storage_entries,
                &lock,
                Some((&worktree, original_worktree_lock.as_ref())),
            )?
        };
        #[cfg(all(unix, not(target_os = "linux")))]
        let mut journal = Journal::open_with_storage_limit_under_unix_owners(
            &data_dir.join("journal.sqlite"),
            limits.max_storage_entries,
            &lock,
            Some((&worktree, original_worktree_lock.as_ref())),
        )?;
        #[cfg(not(unix))]
        let mut journal = Journal::open_with_storage_limit(
            &data_dir.join("journal.sqlite"),
            limits.max_storage_entries,
        )?;
        if journal.state("space_id")?.is_some() {
            return Err(ReconcileError::Invariant(
                "space already initialized; use scan/status",
            ));
        }
        let device_id = identity::load_or_create(&data_dir.join("device.secret"), true)?;
        let space_id: SpaceId = if marker.try_exists()? {
            read_marker(&marker)?
        } else {
            if marker_directory.try_exists()? {
                return Err(ReconcileError::Invariant(
                    "reserved worktree directory already exists",
                ));
            }
            let space = SpaceId::random()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                // This is the original creation point, after initialized-space
                // refusal. Do not chmod or accept an existing unsafe marker.
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&marker_directory)?;
            }
            #[cfg(not(unix))]
            fs::create_dir(&marker_directory)?;
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&marker)?;
            file.write_all(space.as_str().as_bytes())?;
            file.sync_all()?;
            sync_directory(&marker_directory)?;
            sync_directory(&worktree)?;
            space
        };
        #[cfg(unix)]
        let worktree_lock = match original_worktree_lock.take() {
            Some(file) => file,
            None => acquire_lock(&marker_directory)?,
        };
        journal.initialize(
            &space_id,
            &device_id,
            worktree
                .to_str()
                .ok_or(ReconcileError::Invariant("non-UTF8 root"))?,
        )?;
        #[cfg(target_os = "linux")]
        let cas = if let Some(budget) = &linux_metadata {
            managed_cas_with_linux_metadata_and_owners(
                &data_dir,
                budget,
                limits.max_storage_entries,
                Some((&lock, &worktree, &worktree_lock)),
            )?
        } else {
            managed_cas_with_owners(&data_dir, Some((&lock, &worktree, &worktree_lock)))?
        };
        #[cfg(all(unix, not(target_os = "linux")))]
        let cas = managed_cas_with_owners(&data_dir, Some((&lock, &worktree, &worktree_lock)))?;
        #[cfg(not(unix))]
        let cas = managed_cas(&data_dir)?;
        #[cfg(not(unix))]
        let worktree_lock = acquire_lock(&marker_directory)?;
        let root_identity = filesystem::PathIdentity::capture(&worktree)?;
        Ok(Self {
            space_id,
            device_id,
            worktree,
            data_dir,
            cas,
            journal,
            limits,
            root_identity,
            #[cfg(target_os = "linux")]
            linux_namespace,
            #[cfg(target_os = "linux")]
            linux_metadata,
            _lock: lock,
            _worktree_lock: worktree_lock,
        })
    }

    pub fn open(data_dir: &Path) -> Result<Self> {
        Self::open_with_limits(data_dir, LocalLimits::default())
    }

    #[cfg(windows)]
    pub fn prepare_windows_schema76(self) -> Result<()> {
        self.verify_root()?;
        self.journal.prepare_windows_schema76()?;
        Ok(())
    }

    pub fn open_with_limits(data_dir: &Path, limits: LocalLimits) -> Result<Self> {
        Self::open_impl(
            data_dir,
            limits,
            #[cfg(target_os = "linux")]
            None,
            #[cfg(target_os = "linux")]
            None,
        )
    }

    /// Reopen the five original reserved metadata inodes under a fresh acquired
    /// owner. The budget has already reacquired every lease before SQLite opens.
    #[cfg(target_os = "linux")]
    pub fn open_with_linux_namespace_metadata(
        data_dir: &Path,
        limits: LocalLimits,
        owner: std::sync::Arc<sync_extend_platform_fs::LinuxNamespaceCapability>,
        budget: std::sync::Arc<sync_extend_platform_fs::LinuxMetadataBudget>,
    ) -> Result<Self> {
        owner.verify()?;
        budget.validate_namespace_owner(&owner)?;
        if budget.database_path() != data_dir.join("journal.sqlite") {
            return Err(ReconcileError::Invariant(
                "reopened Linux metadata belongs to another LocalSpace",
            ));
        }
        Self::open_impl(data_dir, limits, Some(owner), Some(budget))
    }

    fn open_impl(
        data_dir: &Path,
        limits: LocalLimits,
        #[cfg(target_os = "linux")] linux_namespace: Option<
            std::sync::Arc<sync_extend_platform_fs::LinuxNamespaceCapability>,
        >,
        #[cfg(target_os = "linux")] linux_metadata: Option<
            std::sync::Arc<sync_extend_platform_fs::LinuxMetadataBudget>,
        >,
    ) -> Result<Self> {
        limits.validate()?;
        check_ancestors(data_dir)?;
        let data_dir = fs::canonicalize(data_dir)?;
        let lock = acquire_lock(&data_dir)?;
        #[cfg(unix)]
        require_no_unix_adoption(&data_dir)?;
        if !data_dir.join("journal.sqlite").is_file() {
            return Err(ReconcileError::Invariant("space is not initialized"));
        }
        #[cfg(target_os = "linux")]
        let journal = if let Some(budget) = &linux_metadata {
            Journal::open_with_linux_metadata_budget_under_unix_owners(
                budget,
                limits.max_storage_entries,
                &lock,
                None,
            )?
        } else {
            Journal::open_with_storage_limit_under_unix_owners(
                &data_dir.join("journal.sqlite"),
                limits.max_storage_entries,
                &lock,
                None,
            )?
        };
        #[cfg(all(unix, not(target_os = "linux")))]
        let journal = Journal::open_with_storage_limit_under_unix_owners(
            &data_dir.join("journal.sqlite"),
            limits.max_storage_entries,
            &lock,
            None,
        )?;
        #[cfg(not(unix))]
        let journal = Journal::open_with_storage_limit(
            &data_dir.join("journal.sqlite"),
            limits.max_storage_entries,
        )?;
        let (space_id, device_id, worktree) =
            verified_existing_local_identity(&data_dir, &journal)?;
        #[cfg(target_os = "linux")]
        if let Some(owner) = &linux_namespace {
            let relative = worktree.strip_prefix(owner.mount_path()).map_err(|_| {
                ReconcileError::Invariant("reopened Linux worktree is outside its acquired mount")
            })?;
            owner.volume().directory(relative)?.verify()?;
        }
        #[cfg(unix)]
        let worktree_lock = {
            if read_marker(&worktree.join(".sync-extend/space-id"))? != space_id {
                return Err(ReconcileError::Invariant(
                    "worktree marker disagrees with journal",
                ));
            }
            acquire_lock(&worktree.join(".sync-extend"))?
        };
        #[cfg(target_os = "linux")]
        let cas = if let Some(budget) = &linux_metadata {
            managed_cas_with_linux_metadata_and_owners(
                &data_dir,
                budget,
                limits.max_storage_entries,
                Some((&lock, &worktree, &worktree_lock)),
            )?
        } else {
            managed_cas_with_owners(&data_dir, Some((&lock, &worktree, &worktree_lock)))?
        };
        #[cfg(all(unix, not(target_os = "linux")))]
        let cas = managed_cas_with_owners(&data_dir, Some((&lock, &worktree, &worktree_lock)))?;
        #[cfg(not(unix))]
        let cas = managed_cas(&data_dir)?;
        #[cfg(not(unix))]
        let worktree_lock = acquire_lock(&worktree.join(".sync-extend"))?;
        let root_identity = filesystem::PathIdentity::capture(&worktree)?;
        let local = Self {
            space_id,
            device_id,
            worktree,
            data_dir,
            cas,
            journal,
            limits,
            root_identity,
            #[cfg(target_os = "linux")]
            linux_namespace,
            #[cfg(target_os = "linux")]
            linux_metadata,
            _lock: lock,
            _worktree_lock: worktree_lock,
        };
        local.verify_root()?;
        Ok(local)
    }

    pub fn with_limits(mut self, limits: LocalLimits) -> Result<Self> {
        limits.validate()?;
        self.journal
            .set_max_storage_entries(limits.max_storage_entries)?;
        self.limits = limits;
        Ok(self)
    }

    fn verify_root(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(owner) = &self.linux_namespace {
            owner.verify()?;
            let relative = self
                .worktree
                .strip_prefix(owner.mount_path())
                .map_err(|_| {
                    ReconcileError::Invariant("Linux LocalSpace escaped its acquired mount")
                })?;
            owner.volume().directory(relative)?.verify()?;
            self.linux_metadata
                .as_ref()
                .ok_or(ReconcileError::Invariant(
                    "Linux LocalSpace metadata capability absent",
                ))?
                .verify()?;
        }
        self.root_identity.verify(&self.worktree)?;
        check_ancestors(&self.worktree)?;
        let metadata = fs::symlink_metadata(&self.worktree)?;
        if !metadata.is_dir()
            || is_reparse(&metadata)
            || metadata.file_type().is_symlink()
            || read_marker(&self.worktree.join(".sync-extend/space-id"))? != self.space_id
        {
            return Err(ReconcileError::Invariant(
                "worktree unavailable or identity marker changed",
            ));
        }
        Ok(())
    }

    pub fn scan(&mut self) -> Result<ScanResult> {
        self.recover()?;
        self.scan_without_recovery()
    }

    fn stable_scan(&self) -> Result<scan::Scan> {
        self.verify_root()?;
        let first = scan::scan(&self.worktree, &self.cas, &self.limits)?;
        fault::checkpoint("after_first_scan");
        self.verify_root()?;
        let second = scan::scan(&self.worktree, &self.cas, &self.limits)?;
        if first != second {
            return Err(ReconcileError::Unstable);
        }
        self.verify_root()?;
        Ok(second)
    }

    fn scan_without_recovery(&mut self) -> Result<ScanResult> {
        self.require_no_mutation()?;
        let second = self.stable_scan()?;
        self.commit_scan(&second, None)
    }

    fn original_local_history_operations(
        &self,
        previous: &Manifest,
        manifest: &mut Manifest,
        timestamp: u64,
    ) -> Result<Vec<Operation>> {
        let mut changes = Vec::new();
        for entry in manifest.entries.values() {
            match previous.entries.get(&entry.entry_id) {
                None => changes.push(Change::Put {
                    entry: entry.clone(),
                }),
                Some(old) => {
                    if old.path != entry.path {
                        changes.push(Change::Rename {
                            entry_id: entry.entry_id.clone(),
                            path: entry.path.clone(),
                        });
                    }
                    if old.kind != entry.kind
                        || old.content != entry.content
                        || old.metadata != entry.metadata
                    {
                        changes.push(Change::Put {
                            entry: entry.clone(),
                        });
                    }
                }
            }
        }
        for id in previous.entries.keys() {
            if !manifest.entries.contains_key(id) {
                changes.push(Change::Delete {
                    entry_id: id.clone(),
                });
            }
        }
        let changes = local_change_order::order(previous, changes)?;
        let mut operations = Vec::new();
        for change in changes {
            let seq = manifest
                .version_vector
                .get(&self.device_id)
                .checked_add(1)
                .ok_or(ReconcileError::Invariant("sequence exhausted"))?;
            let op = Operation::new(OperationPayload {
                format_version: FORMAT_VERSION,
                space_id: self.space_id.clone(),
                origin_device_id: self.device_id.clone(),
                origin_seq: seq,
                causal: manifest.version_vector.clone(),
                change,
                created_at_ms: timestamp,
            })?;
            if let Change::Delete { entry_id } = &op.payload.change {
                manifest
                    .tombstones
                    .insert(entry_id.clone(), op.op_id.clone());
            }
            manifest.version_vector.observe(self.device_id.clone(), seq);
            operations.push(op);
        }
        Ok(operations)
    }

    fn commit_scan(
        &mut self,
        second: &scan::Scan,
        publication: Option<&sync_extend_journal::PublicationIntent>,
    ) -> Result<ScanResult> {
        if let Some(intent) = publication.filter(|intent| intent.completion.is_some()) {
            return self.commit_admitted_publication_scan(second, intent);
        }
        let old = self.journal.current(&self.space_id)?;
        let baseline = old.as_ref().map(Manifest::root).transpose()?;
        let previous = old.unwrap_or_else(|| Manifest::empty(self.space_id.clone()));
        let candidates = self.persisted_rename_candidates(&previous, second)?;
        let (logical_scan, metadata_replacements) =
            self.scan_with_logical_metadata(&previous, second)?;
        let mut manifest = build_manifest(&previous, &logical_scan, &candidates)?;
        if let Some(intent) = publication {
            let observed = second
                .get(&intent.target_path)
                .ok_or(ReconcileError::Unstable)?;
            if observed.content.as_ref() != Some(&intent.content) {
                return Err(ReconcileError::Unstable);
            }
            manifest
                .entries
                .retain(|_, entry| entry.path != intent.target_path);
            manifest.entries.insert(
                intent.entry_id.clone(),
                Entry {
                    entry_id: intent.entry_id.clone(),
                    path: intent.target_path.clone(),
                    kind: EntryKind::File,
                    content: Some(intent.content.clone()),
                    metadata: observed.metadata.clone(),
                },
            );
            manifest.tombstones.remove(&intent.entry_id);
        }
        let timestamp = now_ms()?;
        let mut changes = Vec::new();
        for entry in manifest.entries.values() {
            match previous.entries.get(&entry.entry_id) {
                None => changes.push(Change::Put {
                    entry: entry.clone(),
                }),
                Some(old) => {
                    if old.path != entry.path {
                        changes.push(Change::Rename {
                            entry_id: entry.entry_id.clone(),
                            path: entry.path.clone(),
                        });
                    }
                    if old.kind != entry.kind
                        || old.content != entry.content
                        || old.metadata != entry.metadata
                        || metadata_replacements.contains(&entry.entry_id)
                    {
                        changes.push(Change::Put {
                            entry: entry.clone(),
                        });
                    }
                }
            }
        }
        for id in previous.entries.keys() {
            if !manifest.entries.contains_key(id) {
                changes.push(Change::Delete {
                    entry_id: id.clone(),
                });
            }
        }
        let changes = local_change_order::order(&previous, changes)?;
        let mut operations = Vec::new();
        for change in changes {
            let seq = manifest
                .version_vector
                .get(&self.device_id)
                .checked_add(1)
                .ok_or(ReconcileError::Invariant("sequence exhausted"))?;
            let op = Operation::new(OperationPayload {
                format_version: FORMAT_VERSION,
                space_id: self.space_id.clone(),
                origin_device_id: self.device_id.clone(),
                origin_seq: seq,
                causal: manifest.version_vector.clone(),
                change,
                created_at_ms: timestamp,
            })?;
            if let Change::Delete { entry_id } = &op.payload.change {
                manifest
                    .tombstones
                    .insert(entry_id.clone(), op.op_id.clone());
            }
            manifest.version_vector.observe(self.device_id.clone(), seq);
            operations.push(op);
        }
        for entry in manifest.entries.values() {
            if let Some(content) = &entry.content {
                self.cas.verify(content)?;
            }
        }
        let root = if let Some(intent) = publication {
            self.journal.commit_publication(
                &intent.transaction_id,
                baseline
                    .as_ref()
                    .ok_or(ReconcileError::Invariant("missing publication baseline"))?,
                &manifest,
                &operations,
                timestamp,
            )?
        } else {
            let observations = self.scan_observations(&manifest, second)?;
            fault::checkpoint("before_scan_observation_commit");
            let root = self.journal.commit_local_with_observations(
                baseline.as_ref(),
                &manifest,
                &operations,
                timestamp,
                &observations,
                self.limits.max_storage_entries,
            )?;
            fault::checkpoint("after_scan_observation_commit");
            root
        };
        Ok(ScanResult {
            space_id: self.space_id.clone(),
            snapshot_id: root,
            entries: manifest.entries.len(),
            operations: operations.len(),
            files: manifest
                .entries
                .values()
                .filter(|e| e.kind == EntryKind::File)
                .count(),
            logical_bytes: manifest
                .entries
                .values()
                .filter_map(|e| e.content.as_ref())
                .map(|c| c.length)
                .sum(),
            network_enabled: false,
        })
    }

    fn commit_admitted_publication_scan(
        &mut self,
        scanned: &scan::Scan,
        intent: &sync_extend_journal::PublicationIntent,
    ) -> Result<ScanResult> {
        let mut observed = scanned.clone();
        observed.remove(&intent.target_path);
        self.refresh_publication_observations(intent, &observed, None)?;
        let intent = self.journal.publication(&intent.transaction_id)?.intent;
        let completion = intent.completion.as_ref().ok_or(ReconcileError::Invariant(
            "publication completion admission missing",
        ))?;
        if scanned.len() != completion.manifest.entries.len()
            || completion.manifest.entries.values().any(|entry| {
                scanned.get(&entry.path).is_none_or(|observed| {
                    observed.kind != entry.kind
                        || observed.content != entry.content
                        || observed.metadata != entry.metadata
                })
            })
        {
            return Err(ReconcileError::Invariant(
                "native worktree differs from admitted publication; preserve pending owner",
            ));
        }
        for content in completion
            .manifest
            .entries
            .values()
            .filter_map(|entry| entry.content.as_ref())
        {
            self.cas.verify(content)?;
        }
        let root = self.journal.commit_publication(
            &intent.transaction_id,
            &intent.baseline_root,
            &completion.manifest,
            &completion.operations,
            completion.timestamp_ms,
        )?;
        Ok(ScanResult {
            space_id: self.space_id.clone(),
            snapshot_id: root,
            entries: completion.manifest.entries.len(),
            operations: completion.operations.len(),
            files: completion
                .manifest
                .entries
                .values()
                .filter(|entry| entry.kind == EntryKind::File)
                .count(),
            logical_bytes: completion
                .manifest
                .entries
                .values()
                .filter_map(|entry| entry.content.as_ref())
                .map(|content| content.length)
                .sum(),
            network_enabled: false,
        })
    }

    fn refresh_publication_observations(
        &mut self,
        intent: &sync_extend_journal::PublicationIntent,
        observed: &scan::Scan,
        staged_metadata: Option<PortableEntryMetadata>,
    ) -> Result<bool> {
        let prior = intent.completion.as_ref().ok_or(ReconcileError::Invariant(
            "publication completion admission missing",
        ))?;
        let mut reference = prior.manifest.clone();
        reference.entries.remove(&intent.entry_id);
        let native = build_manifest(&reference, observed, &BTreeMap::new())?;
        let mut completion = sync_extend_journal::PublicationCompletion::from_observed(
            &prior.baseline,
            &self.device_id,
            native.entries,
            Entry {
                entry_id: intent.entry_id.clone(),
                path: intent.target_path.clone(),
                kind: EntryKind::File,
                content: Some(intent.content.clone()),
                metadata: prior.manifest.entries.get(&intent.entry_id)
                    .ok_or(ReconcileError::Invariant("publication completion entry missing"))?
                    .metadata
                    .clone()
                    .or(staged_metadata),
            },
            intent.created_at_ms,
        )?;
        for (id, length) in &prior.protected_objects {
            if completion
                .protected_objects
                .insert(id.clone(), *length)
                .is_some_and(|observed| observed != *length)
            {
                return Err(ReconcileError::Invariant(
                    "publication observed chunk length changed",
                ));
            }
        }
        if completion == *prior {
            self.journal
                .refresh_publication_completion(intent, &completion)?;
            return Ok(false);
        }
        for content in completion
            .manifest
            .entries
            .values()
            .filter_map(|entry| entry.content.as_ref())
        {
            self.cas.verify(content)?;
        }
        self.journal
            .refresh_publication_completion(intent, &completion)?;
        Ok(true)
    }

    pub fn manifest(&self) -> Result<Option<Manifest>> {
        Ok(self.journal.current(&self.space_id)?)
    }

    pub fn operations(&self) -> Result<Vec<Operation>> {
        Ok(self.journal.operations(&self.space_id)?)
    }

    pub fn snapshots(&self) -> Result<Vec<(SnapshotId, String)>> {
        self.snapshot_audit()?;
        Ok(self.journal.snapshots(&self.space_id)?)
    }

    pub fn status(&self) -> Result<Status> {
        self.verify_root()?;
        self.journal
            .with_gc_diagnostics(&self.space_id, self.limits.max_storage_entries, |gc| {
                fault::checkpoint("after_status_read_snapshot");
                let status = self.status_in_snapshot(gc)?;
                self.verify_root()?;
                Ok(status)
            })
    }

    fn status_in_snapshot(&self, gc: &sync_extend_journal::GcDiagnostics) -> Result<Status> {
        let manifest = self.manifest()?;
        let publications = self.journal.outstanding_publications(&self.space_id)?;
        let trees = self
            .journal
            .tree_restore_preparations(&self.space_id, self.limits.max_storage_entries)?;
        Ok(Status {
            space_id: self.space_id.clone(),
            device_id: self.device_id.clone(),
            snapshot_id: manifest.as_ref().map(Manifest::root).transpose()?,
            entries: manifest.as_ref().map_or(0, |m| m.entries.len()),
            operations: self
                .journal
                .diagnostic_operation_count(&self.space_id, self.limits.max_storage_entries)?,
            snapshots: self.journal.snapshots(&self.space_id)?.len(),
            network_enabled: false,
            webdav_enabled: false,
            history_pruning_enabled: false,
            outstanding_publications: publications.len(),
            publication_stages: publications.iter().map(|p| p.state).collect(),
            protected_objects: self.journal.protected_objects()?.len(),
            local_limits: self.limits.clone(),
            outstanding_mutations: self.journal.outstanding_mutations(&self.space_id)?.len(),
            destructive_mutation_enabled: cfg!(windows),
            windows_delete_executor_available: cfg!(windows),
            windows_move_executor_available: cfg!(windows),
            windows_replace_executor_available: cfg!(windows),
            mutation_executor_actions: if cfg!(windows) {
                vec!["delete", "move", "replace"]
            } else {
                vec![]
            },
            tree_restore_preparation_records: trees.len(),
            tree_restore_history_reservations: trees
                .iter()
                .filter(|p| p.history_reservation.is_some())
                .count(),
            tree_restore_writer_gate_held: trees.iter().any(|p| p.writer_gate_held),
            tree_restore_native_reservations: trees
                .iter()
                .filter(|p| p.native_reservation.is_some())
                .count(),
            tree_restore_execution_available: cfg!(windows)
                && trees.iter().any(|preparation| {
                    preparation.executor_available && preparation.writer_gate_held
                }),
            tree_restore_owner_descriptions: trees
                .iter()
                .filter(|p| p.owner_description.is_some())
                .count(),
            tree_restore_final_descriptions: trees
                .iter()
                .filter(|p| p.final_description.is_some())
                .count(),
            tree_restore_retained_original_descriptions: trees
                .iter()
                .filter_map(|p| p.final_description.as_ref())
                .map(|p| p.intent.retained_originals.len())
                .sum(),
            tree_restore_disposition_descriptions: trees
                .iter()
                .filter(|p| p.disposition_description.is_some())
                .count(),
            tree_restore_irreversible_admissions: trees
                .iter()
                .filter(|p| p.coordinator_admission.is_some())
                .count(),
            tree_restore_native_protocol_descriptions: trees
                .iter()
                .filter(|p| p.native_protocol_description.is_some())
                .count(),
            tree_restore_native_protocol_description_records: trees
                .iter()
                .filter_map(|p| p.native_protocol_description.as_ref())
                .map(|a| a.records.len())
                .sum(),
            tree_restore_disposition_description_records: trees
                .iter()
                .filter_map(|p| p.disposition_description.as_ref())
                .flat_map(|p| p.records.values())
                .map(Vec::len)
                .sum(),
            tree_restore_owner_description_records: trees
                .iter()
                .filter_map(|p| p.owner_description.as_ref())
                .map(|p| p.records.len())
                .sum(),
            tree_restore_original_reservations: trees
                .iter()
                .filter(|p| p.original_pins.is_some())
                .count(),
            tree_restore_original_reference_rows: trees
                .iter()
                .filter_map(|p| p.original_pins.as_ref())
                .map(|p| p.active_reference_count)
                .sum(),
            tree_restore_execution_descriptions: trees
                .iter()
                .filter(|p| p.execution_description.is_some())
                .count(),
            tree_restore_execution_description_records: trees
                .iter()
                .filter_map(|p| p.execution_records.as_ref())
                .map(|records| records.record_count)
                .sum(),
            tree_atomic: false,
            gc: gc.clone(),
        })
    }

    pub fn verify(&self) -> Result<usize> {
        self.journal.integrity_check()?;
        self.journal
            .tree_restore_preparations(&self.space_id, self.limits.max_storage_entries)?;
        self.journal
            .rename_observation(&self.space_id, self.limits.max_storage_entries)?;
        self.gc_marks()?;
        self.gc_authorizations()?;
        self.gc_executions()?;
        self.gc_quarantines()?;
        self.snapshot_audit()?;
        self.cleanup_plans()?;
        self.journal
            .original_disposals(&self.space_id, self.limits.max_storage_entries)?;
        for lease in self.read_leases()? {
            if lease.state == sync_extend_journal::ReadLeaseState::Active {
                self.cas.verify(
                    lease
                        .intent
                        .entry
                        .content
                        .as_ref()
                        .ok_or(ReconcileError::Invariant("read lease content missing"))?,
                )?;
            }
        }
        for owner in self.reference_reservations()? {
            if owner.state == "reserved" {
                for file in &owner.intent.scope.files {
                    self.cas.verify(file)?;
                }
            }
        }
        let mut files = 0;
        let mut checked = std::collections::BTreeSet::new();
        for publication in self.journal.outstanding_publications(&self.space_id)? {
            self.cas.verify(&publication.intent.content)?;
        }
        let protected: std::collections::BTreeSet<_> =
            self.journal.protected_objects()?.into_iter().collect();
        for mutation in self.journal.mutations(&self.space_id)? {
            let intent = &mutation.intent;
            self.journal
                .verify_mutation_references(&intent.transaction_id)?;
            let baseline = self
                .journal
                .snapshot(&self.space_id, &intent.baseline_root)?;
            if baseline.entries.get(&intent.baseline_entry.entry_id) != Some(&intent.baseline_entry)
            {
                return Err(ReconcileError::Invariant("mutation baseline mismatch"));
            }
            if mutation.state.active() {
                for content in std::iter::once(intent.baseline_entry.content.as_ref().ok_or(
                    ReconcileError::Invariant("mutation baseline content missing"),
                )?)
                .chain(match &intent.action {
                    sync_extend_journal::MutationAction::Replace { content } => Some(content),
                    _ => None,
                }) {
                    if content
                        .chunks
                        .iter()
                        .any(|chunk| !protected.contains(&chunk.content_id))
                    {
                        return Err(ReconcileError::Invariant(
                            "mutation object lacks a protection reference",
                        ));
                    }
                    self.cas.verify(content)?;
                }
            }
        }
        for snapshot in self
            .journal
            .retained_snapshots(&self.space_id, self.limits.max_storage_entries)?
        {
            for entry in snapshot.manifest.entries.values() {
                if let Some(content) = &entry.content {
                    if content
                        .chunks
                        .iter()
                        .any(|chunk| !protected.contains(&chunk.content_id))
                    {
                        return Err(ReconcileError::Invariant(
                            "retained snapshot object lacks a protection reference",
                        ));
                    }
                    if checked.insert(content.content_id.clone()) {
                        self.cas.verify(content)?;
                        files += 1;
                    }
                }
            }
        }
        Ok(files)
    }

    pub fn export_file(&self, path: &PortablePath, output: &Path) -> Result<()> {
        check_ancestors(output)?;
        let parent = fs::canonicalize(
            output
                .parent()
                .ok_or(ReconcileError::Invariant("output requires a parent"))?,
        )?;
        if parent.starts_with(&self.worktree) || parent.starts_with(&self.data_dir) {
            return Err(ReconcileError::Invariant(
                "export must be outside the worktree and internal data; use restore for retained versions",
            ));
        }
        let manifest = self
            .manifest()?
            .ok_or(ReconcileError::Invariant("no scanned manifest"))?;
        let entry = manifest
            .entries
            .values()
            .find(|entry| &entry.path == path)
            .ok_or(ReconcileError::Invariant("file not found"))?;
        let content = entry
            .content
            .as_ref()
            .ok_or(ReconcileError::Invariant("path is a directory"))?;
        let _session = self.cas.acquire_session()?;
        self.cas.verify(content)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output)?;
        self.cas.write_file(content, &mut file)?;
        fault::checkpoint("after_export_cas_write");
        file.sync_all()?;
        sync_directory(&parent)?;
        Ok(())
    }
}

fn build_manifest(
    old: &Manifest,
    scanned: &scan::Scan,
    candidates: &BTreeMap<PortablePath, EntryId>,
) -> Result<Manifest> {
    let mut result = old.clone();
    result.entries.clear();
    let by_path: BTreeMap<_, _> = old.entries.values().map(|e| (e.path.clone(), e)).collect();
    let mut unmatched_old = BTreeMap::<(EntryKindKey, String), Vec<EntryId>>::new();
    let mut unmatched_new = BTreeMap::<(EntryKindKey, String), Vec<PortablePath>>::new();
    for entry in old.entries.values() {
        if scanned
            .get(&entry.path)
            .is_none_or(|e| e.kind != entry.kind)
        {
            unmatched_old
                .entry(fingerprint_old(entry, old)?)
                .or_default()
                .push(entry.entry_id.clone());
        }
    }
    for (path, entry) in scanned {
        if by_path.get(path).is_none_or(|e| e.kind != entry.kind) {
            unmatched_new
                .entry(fingerprint_scan(path, entry, scanned)?)
                .or_default()
                .push(path.clone());
        }
    }
    let mut renames = BTreeMap::new();
    for (fingerprint, paths) in &unmatched_new {
        if paths.len() == 1 {
            if let Some(ids) = unmatched_old.get(fingerprint).filter(|ids| ids.len() == 1) {
                renames.insert(paths[0].clone(), ids[0].clone());
            }
        }
    }
    // An unambiguous whole-directory move also identifies duplicate-content children.
    let directory_moves: Vec<_> = renames
        .iter()
        .filter_map(|(new_path, id)| {
            old.entries
                .get(id)
                .filter(|entry| entry.kind == EntryKind::Directory)
                .map(|entry| (format!("{new_path}/"), format!("{}/", entry.path)))
        })
        .collect();
    for (new_path, entry) in scanned {
        if by_path
            .get(new_path)
            .is_some_and(|old| old.kind == entry.kind)
        {
            continue;
        }
        for (new_prefix, old_prefix) in &directory_moves {
            if let Some(relative) = new_path.as_str().strip_prefix(new_prefix) {
                let old_path = PortablePath::new(format!("{old_prefix}{relative}"))?;
                if let Some(old_entry) = by_path
                    .get(&old_path)
                    .filter(|old| old.kind == entry.kind && old.content == entry.content)
                {
                    renames.insert(new_path.clone(), old_entry.entry_id.clone());
                    break;
                }
            }
        }
    }
    let mut used: std::collections::BTreeSet<_> = renames.values().cloned().collect();
    for (path, id) in candidates {
        let old_entry = old
            .entries
            .get(id)
            .ok_or(ReconcileError::Invariant("rename candidate missing"))?;
        let key = fingerprint_old(old_entry, old)?;
        if !renames.contains_key(path)
            && !used.contains(id)
            && unmatched_old
                .get(&key)
                .is_some_and(|ids| ids.len() > 1 && ids.contains(id))
            && unmatched_new
                .get(&key)
                .is_some_and(|paths| paths.len() > 1 && paths.contains(path))
        {
            renames.insert(path.clone(), id.clone());
            used.insert(id.clone());
        }
    }
    for (path, scanned) in scanned {
        let id = if let Some(old) = by_path.get(path).filter(|e| e.kind == scanned.kind) {
            old.entry_id.clone()
        } else if let Some(id) = renames.get(path) {
            id.clone()
        } else {
            EntryId::random()?
        };
        result.tombstones.remove(&id);
        result.entries.insert(
            id.clone(),
            Entry {
                entry_id: id,
                path: path.clone(),
                kind: scanned.kind,
                content: scanned.content.clone(),
                metadata: scanned.metadata.clone(),
            },
        );
    }
    // Deleted IDs receive their tombstones when their new operations are formed.
    result.validate()?;
    Ok(result)
}

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
enum EntryKindKey {
    File,
    Directory,
}

fn fingerprint_old(entry: &Entry, manifest: &Manifest) -> Result<(EntryKindKey, String)> {
    if let Some(content) = &entry.content {
        return Ok((EntryKindKey::File, content.content_id.to_string()));
    }
    let prefix = format!("{}/", entry.path);
    let descendants: Vec<_> = manifest
        .entries
        .values()
        .filter_map(|e| {
            e.path.as_str().strip_prefix(&prefix).map(|relative| {
                (
                    relative.to_owned(),
                    e.kind,
                    e.content.as_ref().map(|c| &c.content_id),
                )
            })
        })
        .collect();
    fingerprint_directory(descendants)
}

fn fingerprint_scan(
    path: &PortablePath,
    entry: &scan::ScannedEntry,
    scan: &scan::Scan,
) -> Result<(EntryKindKey, String)> {
    if let Some(content) = &entry.content {
        return Ok((EntryKindKey::File, content.content_id.to_string()));
    }
    let prefix = format!("{path}/");
    let descendants: Vec<_> = scan
        .iter()
        .filter_map(|(p, e)| {
            p.as_str().strip_prefix(&prefix).map(|relative| {
                (
                    relative.to_owned(),
                    e.kind,
                    e.content.as_ref().map(|c| &c.content_id),
                )
            })
        })
        .collect();
    fingerprint_directory(descendants)
}

fn fingerprint_directory(
    mut descendants: Vec<(String, EntryKind, Option<&ContentId>)>,
) -> Result<(EntryKindKey, String)> {
    descendants.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((
        EntryKindKey::Directory,
        ContentId::hash(&serde_json::to_vec(&descendants)?).to_string(),
    ))
}

fn now_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ReconcileError::Invariant("system clock predates epoch"))?
        .as_millis()
        .try_into()
        .map_err(|_| ReconcileError::Invariant("timestamp overflow"))
}

fn validate_roots(data: &Path, worktree: &Path) -> Result<()> {
    if data.starts_with(worktree) || worktree.starts_with(data) {
        return Err(ReconcileError::Invariant(
            "data and worktree roots must not overlap",
        ));
    }
    Ok(())
}

fn canonical_destination(path: &Path) -> Result<PathBuf> {
    if path.try_exists()? {
        return Ok(fs::canonicalize(path)?);
    }
    let parent = path
        .parent()
        .ok_or(ReconcileError::Invariant("missing root parent"))?;
    let name = path
        .file_name()
        .ok_or(ReconcileError::Invariant("missing directory name"))?;
    Ok(canonical_destination(parent)?.join(name))
}

fn check_ancestors(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(ReconcileError::Invariant(
            "root must be absolute without traversal",
        ));
    }
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) if metadata.file_type().is_symlink() || is_reparse(&metadata) => {
                return Err(ReconcileError::Invariant(
                    "root contains a link/reparse point",
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn read_marker(path: &Path) -> Result<SpaceId> {
    check_ancestors(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.len() != 32 {
        return Err(ReconcileError::Invariant(
            "invalid or unavailable worktree marker",
        ));
    }
    let mut value = String::new();
    File::open(path)?.take(33).read_to_string(&mut value)?;
    Ok(value.parse()?)
}

#[cfg(windows)]
fn acquire_lock(data: &Path) -> Result<sync_extend_platform_fs::WriterOwner> {
    Ok(sync_extend_platform_fs::WriterOwner::acquire(data)?)
}

/// Acquire only an already-present worktree owner. The same returned File is
/// borrowed by primary/auxiliary Journal opens, then moved into LocalSpace.
#[cfg(unix)]
fn acquire_existing_worktree_lock(directory: &Path) -> Result<Option<File>> {
    use std::os::unix::fs::MetadataExt;
    let path = directory.join("writer.lock");
    check_ancestors(&path)?;
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
        Ok(_) => {
            return Err(ReconcileError::Invariant(
                "invalid existing worktree writer",
            ))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let parent = sync_extend_platform_fs::UnixProtectedArtifactParent::open_private(directory)?;
    let verify = |file: &File| -> Result<()> {
        check_ancestors(&path)?;
        let held = file.metadata()?;
        let named = fs::symlink_metadata(&path)?;
        if !held.is_file()
            || !named.is_file()
            || named.file_type().is_symlink()
            || held.len() != 0
            || named.len() != 0
            || held.nlink() != 1
            || named.nlink() != 1
            || (held.dev(), held.ino(), held.uid()) != (named.dev(), named.ino(), named.uid())
        {
            return Err(ReconcileError::Invariant(
                "existing worktree writer identity changed",
            ));
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            parent.verify_original()?;
            let uid = parent.key()?.uid;
            let mode_ok = |value: &fs::Metadata| {
                let mode = value.mode() & 0o7777;
                mode & 0o7000 == 0 && (mode & 0o077 == 0 || mode == 0o644)
            };
            if fs::symlink_metadata(parent.path())?.mode() & 0o7777 != 0o700
                || held.uid() != uid
                || named.uid() != uid
                || !mode_ok(&held)
                || !mode_ok(&named)
            {
                return Err(ReconcileError::Invariant(
                    "private original worktree writer required",
                ));
            }
            parent.verify_original()?;
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        if held.mode() & 0o077 != 0 {
            return Err(ReconcileError::Invariant(
                "private original worktree writer required",
            ));
        }
        Ok(())
    };
    // No CREATE, truncation, chmod, replacement, or acquisition through a copy.
    let file = File::open(&path)?;
    verify(&file)?;
    fs2::FileExt::try_lock_exclusive(&file)
        .map_err(|_| ReconcileError::Invariant("another local writer is running"))?;
    verify(&file)?;
    Ok(Some(file))
}

fn create_private_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path)?;
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
            return Err(ReconcileError::Invariant(
                "data directory permissions must be private",
            ));
        }
    }
    #[cfg(not(unix))]
    fs::create_dir_all(path)?;
    Ok(())
}

#[cfg(windows)]
mod node_archive;
#[cfg(target_os = "linux")]
mod unix_node_archive;
#[cfg(target_os = "linux")]
pub use unix_node_archive::{ClosedOriginalUnixNodeSnapshotPruning, PrunedOriginalUnixNode, UnixNodeSnapshotPruningFailure, UnixNodeHistoryTransferFailure, PreparedOriginalUnixSourceRetirementNode, UnixNodeSourceRetirementFailure,RetiredOriginalUnixNode,CollectedOriginalUnixNode,UnixNodeCasCollectionFailure};
#[cfg(windows)]
pub use node_archive::{
    ArchiveBounds, ArchiveRole, CapturedNodeArchive, CreatedNodeCurrentFile, CreatedNodeDataLocks,
    CreatedNodeDirectorySet, CreatedNodeFileSet, CreatedNodeRestoreRoots, CreatedNodeSection,
    CreatedNodeWorktreeMarker, DeploymentNativeRuntimeLiability, FramedNodeArchive,
    InitializedNodeLedger, LedgerBounds, NodeArchiveCaptureFailure, NodeLedgerEvidence,
    NodeRestoreAttempt, NodeRestoreDirectory, NodeRestoreFile, NodeRestoreLayout,
    NodeRestoreLedger, NodeRestoreMappedLayout, NodeRestoreSlot, NodeTargetRoot,
    OriginalNodeCompletionEvidence, OriginalNodeCompletionManifest,
    OriginalNodeCompletionObservation, OriginalNodeDataLockCreationFailure,
    OriginalNodeReadAssembly, OriginalNodeResourceCloseAttempt, OriginalNodeResourceCloseFailure,
    OriginalNodeRestartClassification, OriginalNodeScopedResourceCloseFailure,
    OriginalNodeWriteCloseFailure, OriginalNodeWriteClosed, OriginalNodeWriteFrameClassification,
    OriginalNodeWriteOpenFailure, OriginalNodeWriteResourceCloseFailure, OriginalNodeWriteSession,
    OriginalRestoredLocalSpace, PreparedOriginalNodeRestore, VerifiedNodeStateArchive,
};
#[cfg(target_os = "linux")]
pub use unix_node_archive::{
    ArchiveBounds, ArchiveRole, FramedNodeArchive, VerifiedNodeStateArchive,
    VerifiedStorageArchive, PreparedStorageTarget, VerifiedStorageJournalProjection,
    SealedStorageInstallation, StorageInstallFailure, StorageTargetInstallFailure, SealedStorageCloseFailure,
};
#[cfg(target_os = "linux")]
pub use unix_node_archive::{
    ClosedOriginalUnixRestore, ClosedReacquiredUnixGeneration, OriginalUnixRestoreFailure,
    OriginalUnixRestoredNode, PreparedUnixNodeRestore, ReacquiredOriginalUnixNode,
    UnixGenerationReacquireFailure, UnixNodeRestoreBounds, VerifiedUnixInstalledConfig,
    OriginalUnixRootFileOutcome, OriginalUnixRootFileRequest,
    ClosedPendingUnixPage, OriginalUnixForwardedOutcome, OriginalUnixForwardedRequest,
    AdmittedOrdinaryUnixNode,
    PendingOrdinaryUnixAdoption,
    PendingOriginalRecovery,
};

#[cfg(any(windows, target_os = "linux"))]
impl From<rusqlite::Error> for ReconcileError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Journal(sync_extend_journal::JournalError::Sql(error))
    }
}

#[cfg(windows)]
mod original_managed_cas;

#[cfg(windows)]
pub use node_archive::ExplicitOriginalConfigMapping;
#[cfg(target_os = "linux")]
pub use unix_node_archive::ExplicitOriginalConfigMapping;

#[cfg(windows)]
mod explicit_credential_mapping;
#[cfg(windows)]
mod explicit_management_mapping;
mod management_dashboard;
#[cfg(any(windows, target_os = "linux"))]
mod protected_deployment;
#[cfg(windows)]
pub use explicit_credential_mapping::{
    ExplicitWebDavCredentialMapping, InstalledExplicitWebDavCredential,
};
#[cfg(windows)]
pub use explicit_management_mapping::ExplicitManagementCredentialMapping;
#[cfg(any(windows, target_os = "linux"))]
pub use protected_deployment::*;

#[cfg(not(windows))]
fn acquire_lock(data: &Path) -> Result<File> {
    let path = data.join("writer.lock");
    check_ancestors(&path)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    fs2::FileExt::try_lock_exclusive(&file)
        .map_err(|_| ReconcileError::Invariant("another local writer is running"))?;
    Ok(file)
}

#[cfg(windows)]
pub use node_archive::ReacquiredClosedNodeReadScope;

#[cfg(windows)]
pub use node_archive::ReacquiredClosedNodeLockedReadScope;

#[cfg(windows)]
pub use node_archive::FreshRecoveredNodeSqliteSession;

#[cfg(windows)]
pub use node_archive::FreshDurableRecoveredSession;

#[cfg(windows)]
pub use node_archive::FreshRecoveredNodeWalSession;

#[cfg(windows)]
pub use node_archive::RecoveredWalFrameClassification;

#[cfg(windows)]
pub use node_archive::FreshRecoveredNodeWalV2Session;

#[cfg(windows)]
pub use node_archive::RecoveredHistoryCloseClassification;

// Private freshly reacquired native session. No Journal/CAS reference escapes.
#[cfg(windows)]
pub struct RecoveredLocalSpace {
    session: node_archive::FreshRecoveredNodeWalV2Session,
    closed: bool,
}
#[cfg(windows)]
#[derive(Serialize)]
pub struct RecoveredLocalSpaceStatus {
    pub space_id: SpaceId,
    pub device_id: DeviceId,
    pub snapshot_id: SnapshotId,
    pub entries: usize,
    pub operations: usize,
    pub snapshots: usize,
    pub network_enabled: bool,
}
#[cfg(windows)]
impl RecoveredLocalSpace {
    pub(crate) fn from_reacquired_session(
        session: node_archive::FreshRecoveredNodeWalV2Session,
    ) -> Result<Self> {
        session.verify()?;
        Ok(Self {
            session,
            closed: false,
        })
    }

    pub fn verify(&self) -> Result<()> {
        if self.closed {
            return Err(ReconcileError::Invariant("recovered LocalSpace closed"));
        }
        self.session.verify()
    }
    pub fn manifest(&self) -> Result<Manifest> {
        self.verify()?;
        self.session.recovered_local_manifest()
    }
    pub fn operations(&self) -> Result<Vec<Operation>> {
        self.verify()?;
        self.session.recovered_local_operations()
    }
    pub fn snapshots(&self) -> Result<Vec<(SnapshotId, String)>> {
        self.verify()?;
        self.session.recovered_local_snapshots()
    }
    pub fn status(&self) -> Result<RecoveredLocalSpaceStatus> {
        self.verify()?;
        let manifest = self.manifest()?;
        Ok(RecoveredLocalSpaceStatus {
            space_id: manifest.space_id.clone(),
            device_id: self.session.recovered_local_device_id()?,
            snapshot_id: manifest.root()?,
            entries: manifest.entries.len(),
            operations: self.operations()?.len(),
            snapshots: self.snapshots()?.len(),
            network_enabled: false,
        })
    }
    pub fn create_file(
        &mut self,
        path: &PortablePath,
        bytes: &[u8],
        timestamp: u64,
    ) -> Result<SnapshotId> {
        self.verify()?;
        self.session
            .create_recovered_file_from_bytes(path, bytes, timestamp)
    }
    pub fn copy_file(
        &mut self,
        path: &PortablePath,
        source: &PortablePath,
        timestamp: u64,
    ) -> Result<SnapshotId> {
        self.verify()?;
        self.session
            .create_recovered_file_from_existing_content(path, source, timestamp)
    }
    pub fn replace_file(
        &mut self,
        path: &PortablePath,
        source: &PortablePath,
        timestamp: u64,
    ) -> Result<SnapshotId> {
        self.verify()?;
        self.session.polling_mutation_observation()?;
        self.session
            .replace_recovered_file_from_existing_content(path, source, timestamp)
    }
    pub fn delete_file(&mut self, path: &PortablePath, timestamp: u64) -> Result<SnapshotId> {
        self.verify()?;
        self.session.polling_mutation_observation()?;
        self.session.delete_recovered_file(path, timestamp)
    }
    pub fn create_directory(&mut self, path: &PortablePath, timestamp: u64) -> Result<SnapshotId> {
        self.verify()?;
        self.session.create_recovered_directory(path, timestamp)
    }
    pub fn move_file(
        &mut self,
        source: &PortablePath,
        destination: &PortablePath,
        timestamp: u64,
    ) -> Result<SnapshotId> {
        self.verify()?;
        self.session.polling_mutation_observation()?;
        self.session
            .move_recovered_file(source, destination, timestamp)
    }
    pub fn replace_file_bytes(
        &mut self,
        path: &PortablePath,
        bytes: &[u8],
        timestamp: u64,
    ) -> Result<SnapshotId> {
        self.verify()?;
        self.session.polling_mutation_observation()?;
        self.session
            .replace_recovered_file_from_bytes(path, bytes, timestamp)
    }
    pub fn move_created_empty_directory(
        &mut self,
        source: &PortablePath,
        destination: &PortablePath,
        timestamp: u64,
    ) -> Result<SnapshotId> {
        self.verify()?;
        self.session
            .move_created_empty_recovered_directory(source, destination, timestamp)
    }
    pub fn delete_created_empty_directory(
        &mut self,
        path: &PortablePath,
        timestamp: u64,
    ) -> Result<SnapshotId> {
        self.verify()?;
        self.session
            .delete_created_empty_recovered_directory(path, timestamp)
    }
    pub fn history_binding(&self) -> Result<node_archive::RecoveredLiveHistoryBinding> {
        self.verify()?;
        self.session.recovered_live_history_binding()
    }
    /// A canonical explicit chain closes the exact current native session.
    /// A failed close remains uncertain and cannot be retried as clean.
    pub fn close(mut self) -> Result<PathBuf> {
        self.verify()?;
        self.closed = true;
        self.session.close_recovered_history_for_chain8()
    }
}

#[cfg(windows)]
pub use node_archive::ReadLeaseMigrationPreview;
#[cfg(windows)]
pub use node_archive::RecoveredHistoryOperation;
#[cfg(windows)]
pub use node_archive::RecoveredLiveHistoryBinding;
#[cfg(windows)]
pub use node_archive::{ExplicitAclMappingEvidence, ExplicitOriginalAclMapping};

#[cfg(windows)]
#[path = "node_archive/deployment_node_runtime.rs"]
mod deployment_node_runtime;
#[cfg(windows)]
pub use deployment_node_runtime::{
    DeploymentClosedNodeRuntime, DeploymentNodeRuntimeCloseFailure,
    DeploymentNodeRuntimeOpenFailure,
};
#[cfg(windows)]
pub use node_archive::DeploymentFreshNodeResourceCloseFailure;

#[cfg(windows)]
#[derive(Serialize)]
pub struct RecoveredArchiveInspection {
    pub archive_digest: ContentId,
    pub space_id: SpaceId,
    pub device_id: DeviceId,
    pub original_worktree: PathBuf,
    pub original_config_data: Option<PathBuf>,
    pub history_tables: sync_extend_journal::RecoveredHistoryTables,
    pub main_tables: sync_extend_journal::RecoveredMainTables,
    pub attempt_diagnostics: Vec<sync_extend_journal::OriginalLocalHistoryAttemptDiagnostic>,
}

#[cfg(windows)]
#[derive(Serialize)]
pub struct RecoveredOriginalPinObservation {
    pub source_image: ContentId,
    pub content_id: ContentId,
    pub protected: bool,
    pub native_retain_authority: bool,
    pub release_authority: bool,
}

#[cfg(windows)]
impl VerifiedNodeStateArchive {
    /// Inspect only the immutable Journal section. No target roots, native
    /// handles, writer locks, or restart issuers are acquired by this method.
    pub fn inspect_recovered_archive(
        &self,
        bounds: sync_extend_journal::NodeInspectionBounds,
    ) -> Result<RecoveredArchiveInspection> {
        if self.inspected_bounds == bounds {
            let recovered =
                sync_extend_journal::JournalBackupImage::
                    recovered_archive_table_summaries_from_audited_rows(
                        &self.journal_digest,
                        &self.audited_rows,
                        self.space(),
                        bounds,
                    )?;
            return Ok(RecoveredArchiveInspection {
                archive_digest: self.digest().clone(),
                space_id: self.space().clone(),
                device_id: self.device().clone(),
                original_worktree: self.original_worktree().to_owned(),
                original_config_data: self.original_config_data().map(Path::to_owned),
                history_tables: recovered.history_tables,
                main_tables: recovered.main_tables,
                attempt_diagnostics: recovered.attempt_diagnostics,
            });
        }
        let bytes = self.journal_bytes()?;
        let image = sync_extend_journal::JournalBackupImage::from_current_node_image(
            bytes.to_vec(),
            ContentId::hash(bytes).as_str(),
            bytes.len(),
            self.space(),
            bounds,
        )?;
        Ok(RecoveredArchiveInspection {
            archive_digest: self.digest().clone(),
            space_id: self.space().clone(),
            device_id: self.device().clone(),
            original_worktree: self.original_worktree().to_owned(),
            original_config_data: self.original_config_data().map(Path::to_owned),
            history_tables: image.recovered_history_tables(self.space(), bounds)?,
            main_tables: image.recovered_main_tables(self.space(), bounds)?,
            attempt_diagnostics: image
                .recovered_original_attempt_diagnostics(self.space(), bounds)?,
        })
    }

    /// Observe original GC protection predicates through an immutable retained
    /// history mapping. This creates no live owner, CAS guard, release issuer,
    /// or cleanup authority.
    pub fn observe_original_pin_references(
        &self,
        desired_worktree: &Path,
        content: &[ContentId],
        bounds: sync_extend_journal::NodeInspectionBounds,
    ) -> Result<Vec<RecoveredOriginalPinObservation>> {
        let bytes = self.journal_bytes()?;
        let image = sync_extend_journal::JournalBackupImage::from_current_node_image(
            bytes.to_vec(),
            ContentId::hash(bytes).as_str(),
            bytes.len(),
            self.space(),
            bounds,
        )?;
        let retained = image.bind_retained_original_history(
            self.space(),
            self.original_worktree(),
            desired_worktree,
            bounds,
        )?;
        Ok(retained
            .observe_original_content_references(content, bounds)?
            .into_iter()
            .map(|reference| RecoveredOriginalPinObservation {
                source_image: reference.source_image().clone(),
                content_id: reference.content_id().clone(),
                protected: reference.protected(),
                native_retain_authority: false,
                release_authority: false,
            })
            .collect())
    }
}

#[cfg(windows)]
impl RecoveredLocalSpace {
    /// Return bounded retained-row summaries from the immutable recovered image.
    pub fn history_tables(&self) -> Result<sync_extend_journal::RecoveredHistoryTables> {
        self.verify()?;
        self.session.recovered_history_tables()
    }
    pub fn retain_history(
        &mut self,
        archive: &VerifiedNodeStateArchive,
        extra: &[ContentId],
    ) -> Result<sync_extend_journal::RecoveredRetentionAudit> {
        self.verify()?;
        self.session.retain_recovered_history(archive, extra)
    }
    pub fn release_history(
        &mut self,
        mapping: &sync_extend_journal::RecoveredRetentionMapping,
        timestamp: u64,
    ) -> Result<sync_extend_journal::RecoveredRetentionAudit> {
        self.verify()?;
        self.session.release_recovered_history(mapping, timestamp)
    }
    pub fn admit_history_gc(
        &mut self,
        content: &ContentId,
        grace_secs: u64,
    ) -> Result<sync_extend_journal::GcMarkAudit> {
        self.verify()?;
        self.session.admit_recovered_gc_mark(content, grace_secs)
    }

    pub fn admit_history_gc_execution(&mut self, authorization: &EntryId, max_bytes: u32) -> Result<sync_extend_journal::GcExecutionIntent> {
        self.verify()?;
        self.session.admit_gc_execution(authorization, max_bytes)
    }

    pub fn transition_history_gc_custody(&mut self, execution:&EntryId, content:&ContentId, max_bytes:u32, phase:sync_extend_journal::RecoveredGcCustodyPhase)->Result<sync_extend_journal::RecoveredGcCustody> {
        self.verify()?;
        self.session.transition_gc_custody(execution,content,max_bytes,phase)
    }

    pub fn authorize_history_gc(&mut self, mark: &EntryId, max_bytes: u32, ttl_secs: u64) -> Result<sync_extend_journal::GcAuthorization> {
        self.verify()?;
        self.session.authorize_gc_mark(mark, max_bytes, ttl_secs)
    }

    pub fn inspect_history_gc(
        &self,
        mark: &EntryId,
        max_bytes: u32,
    ) -> Result<sync_extend_journal::GcMark> {
        self.verify()?;
        self.session.inspect_gc_mark(mark, max_bytes)
    }

    /// Return bounded summaries for every named original main table.
    pub fn main_tables(&self) -> Result<sync_extend_journal::RecoveredMainTables> {
        self.verify()?;
        self.session.recovered_main_tables()
    }

    /// Return descriptive original pending-attempt rows from the immutable
    /// recovered image. These rows intentionally carry no restart, native or
    /// cleanup issuer; callers must treat every non-empty pending family as a
    /// refusal until a separately implemented protocol exists.
    pub fn attempt_diagnostics(
        &self,
    ) -> Result<Vec<sync_extend_journal::OriginalLocalHistoryAttemptDiagnostic>> {
        self.verify()?;
        let result = self.session.recovered_attempt_diagnostics()?;
        self.verify()?;
        Ok(result)
    }
}

mod planned_local_scan;
pub use planned_local_scan::PlannedLocalCreateHistory;

#[cfg(target_os = "linux")]
mod linux_native;
#[cfg(target_os = "linux")]
pub use linux_native::{LinuxNativePublication, LinuxNativePublisher};
#[cfg(target_os = "linux")]
mod native_final_observation;
#[cfg(target_os = "linux")]
pub use native_final_observation::{
    observe_original_linux_native_final, OriginalLinuxNativeFinalObservation,
};

#[cfg(target_os = "linux")]
pub use unix_node_archive::{
    capture_clean_stopped_unix_node, capture_clean_stopped_unix_node_with_config, CapturedCleanStoppedUnixNode, CleanStoppedUnixCaptureFailure,
};

#[cfg(target_os = "linux")]
pub use unix_node_archive::ClosedOriginalUnixPage;
#[cfg(target_os = "linux")]
pub use unix_node_archive::{PreparedOriginalPrefixNative, PreparedOriginalSubtreeNative};

#[cfg(target_os="linux")]
pub use original_native_admission::{StoppedOrdinaryOriginalPage, OrdinaryOriginalStopFailure};

#[cfg(all(target_os = "android", target_arch = "aarch64"))]
mod android_single_delete;
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
pub use android_single_delete::{delete_android_single_file, delete_android_single_file_checked,
    delete_android_file_once, AndroidSingleDeleteClosed, AndroidSingleDeleteFailure, AndroidSingleDeleteSummary};

#[cfg(target_os="linux")]
pub use storage_node::{SnapshotReplicaSchedulePlan,SnapshotReplicaRoundBounds,SnapshotReplicaSchedulePeerStatus,
    SnapshotReplicaScheduleStatus,SnapshotReplicaScheduleOutcome,SnapshotReplicaScheduleFailure};

#[cfg(all(target_os="android",target_arch="aarch64"))]
mod android_single_copy;
#[cfg(all(target_os="android",target_arch="aarch64"))]
pub use android_single_copy::{copy_android_single_file,copy_android_single_file_checked,copy_android_file_once,
    AndroidSingleCopyClosed,AndroidSingleCopyFailure,AndroidSingleCopySummary};