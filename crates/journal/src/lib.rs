// Every actual and reference SQL execution uses the same trusted build bytes.
include!(concat!(env!("OUT_DIR"), "/journal_sql_macros.rs"));

use rusqlite::{params, Connection, OptionalExtension, Transaction};
use std::{path::Path, time::Duration};
use sync_extend_core_model::*;

const MAX_OPERATION_BYTES: usize = 16 * 1024 * 1024;
const MAX_PENDING_OPS: u64 = 10_000;
const SCHEMA_VERSION: u32 = 78;

#[cfg(windows)]
pub use original_write_transition::{RecoveredGcCustody, RecoveredGcCustodyPhase};

#[cfg(windows)]
thread_local! { static RECOVERED_SCHEMA: std::cell::Cell<u32> = const { std::cell::Cell::new(SCHEMA_VERSION) }; }

pub(crate) fn recovery_schema() -> u32 {
    #[cfg(windows)]
    { RECOVERED_SCHEMA.get() }
    #[cfg(not(windows))]
    { SCHEMA_VERSION }
}

/// The caller has checked the archive framing. Each SQLite image and planning
/// catalog is independently verified against this same historical version.
#[cfg(windows)]
pub fn with_recovered_schema76<T>(operation: impl FnOnce() -> T) -> T {
    struct Restore(u32);
    impl Drop for Restore { fn drop(&mut self) { RECOVERED_SCHEMA.set(self.0); } }
    let _restore = Restore(RECOVERED_SCHEMA.replace(76));
    operation()
}

#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[cfg(unix)]
    #[error("{first}; original Unix open exclusion verification also failed: {terminal}")]
    UnixOpenExclusion {
        #[source]
        first: Box<JournalError>,
        terminal: Box<JournalError>,
    },
    #[error("retirement capacity read failed: {first}; terminal observation failed: {terminal}")]
    RetirementCapacityRead {
        #[source]
        first: Box<JournalError>,
        terminal: Box<JournalError>,
    },
    #[error("journal terminal failure: {first}; later failures: {later:?}")]
    Terminal {
        #[source]
        first: Box<JournalError>,
        later: Vec<JournalError>,
    },
    #[cfg(target_os = "linux")]
    #[error("{0}")]
    SharedOriginal(#[source] std::sync::Arc<JournalError>),
    #[cfg(target_os = "linux")]
    #[error("{0}")]
    OriginalUnixPlannerClose(#[source] Box<OriginalUnixPlannerCloseFailure>),
    #[error("journal filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("journal database error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("journal serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid journal model: {0}")]
    Model(#[from] ModelError),
    #[error("journal invariant failed: {0}")]
    Invariant(&'static str),
    #[error("retention observation deferred; age remains unknown: {0}")]
    RetentionAdmissionDeferred(&'static str),
    #[error("retention clock uncertain; age remains protected: {0}")]
    RetentionClockUncertain(&'static str),
    #[error(
        "current snapshot {snapshot_id} is already committed; retention observation failed: {error}"
    )]
    RetentionObservationAfterCommit {
        snapshot_id: SnapshotId,
        #[source]
        error: Box<JournalError>,
    },
    #[error(
        "{action} {identity} is already committed; retained metadata verification failed: {error}"
    )]
    RetentionMetadataAfterCommit {
        action: &'static str,
        identity: String,
        #[source]
        error: Box<JournalError>,
    },
}

pub type Result<T> = std::result::Result<T, JournalError>;

mod unix_recovered_retention;
pub use unix_recovered_retention::UnixRetirementRequest;
mod native_history_retirement;
pub use native_history_retirement::OriginalUnixMaintenanceBoundary;

#[cfg(any(windows, target_os = "linux"))]
#[allow(unsafe_code)]
mod raw_open;

#[cfg(unix)]
mod unix_schema076_exclusion;

#[cfg(target_os = "linux")]
pub use backup_image::{
    NativeHistoryPreparedProjectionEvidence, PreparedNativeHistoryProjectionImage,
};
#[cfg(windows)]
mod fresh_native_wal;
#[cfg(windows)]
pub use fresh_native_wal::{
    FreshNativeWalCloseFailure, FreshNativeWalConnection, FreshNativeWalOpenFailure,
};

#[cfg(target_os = "linux")]
mod unix_original_journal;
#[cfg(target_os = "linux")]
pub use unix_original_journal::{
    PreparedOriginalUnixMaterialization, OriginalUnixMaterializationRecovery, PendingOriginalUnixMaterializationJournal,
    OriginalUnixSubtreeDescription, PreparedOriginalUnixSubtree, PreparedOriginalUnixSubtreeCommit, PendingOriginalUnixSubtreeJournal,
    OriginalUnixPrefixDescription, PreparedOriginalUnixPrefix, PreparedOriginalUnixPrefixStep, PendingOriginalUnixPrefixJournal,
    OriginalUnixCompactPrefixDescription, PreparedOriginalUnixCompactPrefix,
    PreparedOriginalUnixCompactPrefixStep,
    OriginalUnixCompactPrefixStepPrediction, PendingOriginalUnixCompactPrefixJournal,
    OriginalUnixCompactFrameKind, OriginalUnixCompactSignedFrame, OriginalUnixCompactMemberKey,
    OriginalUnixCompactMemberIdentity, OriginalUnixCompactPlanMetadata, OriginalUnixCompactReadyMetadata,
    OriginalUnixCompactNativeMetadata, OriginalUnixCompactProgressMetadata,
    COMPACT_PAYLOAD_BYTES, COMPACT_NATIVE_BYTES, COMPACT_PROGRESS_BYTES, COMPACT_INTENT_BYTES,
    OriginalUnixRelocationDescription, OriginalUnixRelocationKind,
    PreparedOriginalUnixRelocation, PendingOriginalUnixRelocationJournal,
    OriginalUnixRecoveryIntent, OriginalUnixCommittedReceive, OriginalUnixForwardedSubtreePlan, OriginalUnixTransitionInput,
    OriginalUnixTransitionRecord, PreparedOriginalUnixForwardedOperation, PreparedOriginalUnixMetadataReceive,
    OriginalUnixHistoryRetention, OriginalUnixJournalObservation, OriginalUnixPlannerCloseFailure,
    OriginalUnixRestoredJournal, OriginalUnixRetainedMember, OriginalUnixRetentionBoundary,
    OriginalUnixRestoredJournalFailure, PreparedOriginalUnixLocalCommit,
    ClosedOriginalUnixSnapshotPruning, OriginalUnixSnapshotPruningFailure, PrunedOriginalUnixSnapshot, OriginalUnixSourceRetirementFailure, PreparedOriginalUnixSourceRetirement, RetiredOriginalUnixSnapshot, CollectedOriginalUnixSnapshot, OriginalUnixCasCollectionFailure,
};

/// Pure-memory initialization accounting, not a writer or native certificate.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, serde::Serialize)]
pub struct StorageJournalBootstrapBudget {
    pub accounting: &'static str,
    pub schema_version: u32,
    pub stored_tables: usize,
    pub local_state_rows: usize,
    pub device_value_bytes: usize,
    pub page_size: u64,
    pub main_pages: u64,
    pub committed_transactions: u64,
    pub wal_frame_upper_bound: u64,
    pub main_bytes_minimum: u64,
    pub wal_bytes_minimum: u64,
    pub shm_bytes_minimum: u64,
    pub rollback_journal_bytes_minimum: u64,
    pub owner_record_bytes_minimum: u64,
    pub total_data_bytes_minimum: u64,
    pub class_physical_liability_bytes_minimum: [u64; 5],
    pub total_physical_bytes_minimum: u64,
}

/// Refuse every path that would make an ordinary SQLite open cross a filesystem
/// alias. Linux metadata-owned databases additionally require their held-VFS
/// opener so SQLite cannot create unleased sidecars.
fn guard_journal_open_path(path: &Path) -> Result<()> {
    for ancestor in path.ancestors() {
        match std::fs::symlink_metadata(ancestor) {
            Ok(metadata) => {
                #[cfg(windows)]
                let reparse = {
                    use std::os::windows::fs::MetadataExt;
                    metadata.file_attributes() & 0x400 != 0
                };
                #[cfg(not(windows))]
                let reparse = false;
                if metadata.file_type().is_symlink() || reparse {
                    return Err(JournalError::Invariant("unsafe database path"));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    #[cfg(target_os = "linux")]
    {
        // A persistent metadata-owner sidecar means this database belongs to
        // the physically reserved Linux metadata set. Opening it through
        // ordinary SQLite would bypass the held-descriptor VFS (and could
        // create WAL/SHM files outside the five leased originals), so the
        // caller must use `open_with_linux_metadata_budget` instead.
        let component = path
            .file_name()
            .ok_or(JournalError::Invariant("database component required"))?;
        let mut owner_component = component.to_os_string();
        owner_component.push(".metadata-owner");
        let owner_path = path.with_file_name(owner_component);
        match std::fs::symlink_metadata(&owner_path) {
            Ok(_) => {
                return Err(JournalError::Invariant(
                    "Linux metadata-owned database requires held VFS",
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn immutable_readonly_uri(path: &Path) -> Result<String> {
    use std::fmt::Write as _;

    let raw = path
        .to_str()
        .ok_or(JournalError::Invariant("SQLite readonly path encoding"))?;
    let value = raw.strip_prefix("\\\\?\\").unwrap_or(raw);
    let bytes = value.as_bytes();
    if !path.is_absolute()
        || !(3..=4096).contains(&bytes.len())
        || value.starts_with("\\\\")
        || value.starts_with("//")
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'\\' | b'/')
        || path.components().any(|part| {
            matches!(
                part,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err(JournalError::Invariant(
            "normalized local drive SQLite readonly path required",
        ));
    }
    let mut output = String::from("file:/");
    for byte in value.replace('\\', "/").bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b':' | b'-' | b'_' | b'.' | b'~') {
            output.push(byte as char);
        } else {
            write!(output, "%{byte:02X}")
                .map_err(|_| JournalError::Invariant("SQLite readonly URI encoding"))?;
        }
    }
    output.push_str("?mode=ro&immutable=1");
    Ok(output)
}

mod capture_close;
pub use capture_close::ClosedJournalCaptureConnection;
#[cfg(windows)]
pub use capture_close::{
    CasCaptureCloseFailure, OriginalStoppedCaptureConnection, StoppedCaptureJournalOpenFailure,
};
mod causal_log;
mod deletion_retention;
pub use deletion_retention::{DeletionRetentionPolicy, RetentionPreviewInputs};
mod conflict_resolution;
#[cfg(windows)]
pub use conflict_resolution::{
    ConflictNativeAdmission, ConflictNativeAdmissionLimits, ConflictNativeAdmissionReport,
    ConflictNativeBaseline, ConflictNativeBaselineReport, ConflictNativeCreation,
    ConflictNativeExecution, ConflictNativeObservation, ConflictNativeReadiness,
};
pub use conflict_resolution::{
    ConflictResolutionAdmission, ConflictResolutionAdmissionIntent, ConflictResolutionKey,
    ConflictResolutionPayload, ConflictResolutionProof, ConflictSignedOperation,
    EquivalentConflictHistory, ForeignConflictResolutionAdmission,
};
mod forwarded_page_inbox;
mod operation_batch;
mod original_page_inbox;
mod original_session_observation;
pub use original_session_observation::OriginalSessionOperationObservation;
mod original_provenance;
mod tree_native_effects;
pub use original_page_inbox::OriginalPageEnvelope;
#[cfg(windows)]
pub use tree_native_effects::owner::{
    TreeNativeCleanupReceipt, TreeNativeExecution, TreeNativeExecutionFileView,
    TreeNativeFinalized, TreeNativeObservation, TreeNativeOwnerCreation, TreeNativeOwnerFileView,
    TreeNativeOwnerReadiness, TreeNativeOwnerRecoveryAttempt,
    TreeNativeOwnerRecoveryClassification,
};
mod read_view;
use read_view::JournalReadView;
mod native_publication;
pub use native_publication::NativePublicationStage;
#[cfg(windows)]
pub use native_publication::{NativePublicationFileObservation, NativePublicationFileView};
mod publication_admission;
#[cfg(windows)]
pub use native_publication::creation::NativePublicationCreation;
#[cfg(windows)]
pub use native_publication::sealing::NativePublicationObservation;
#[cfg(windows)]
pub use native_publication::sealing::NativePublicationReadiness;
mod publication_lookup;
mod remote_publication;
pub use remote_publication::RemotePublicationProof;
mod remote_replay;
pub use remote_replay::{RemoteReplayDisposition, RemoteReplayReport};
mod remote_rename;
pub use remote_rename::{remote_rename_transaction, RemoteRenameReceipt, RemoteRenameStage};
#[cfg(windows)]
pub use remote_rename::{RemoteRenameObservation, RemoteRenameSource};
mod remote_replace;
pub use remote_replace::{remote_replace_transaction, RemoteReplaceReceipt, RemoteReplaceStage};
#[cfg(windows)]
pub use remote_replace::{
    RemoteReplaceCreation, RemoteReplaceFileView, RemoteReplaceObservation, RemoteReplaceReadiness,
    RemoteReplaceSource,
};
mod remote_delete;
pub use remote_delete::{remote_delete_transaction, RemoteDeleteReceipt, RemoteDeleteStage};
#[cfg(windows)]
pub use remote_delete::{RemoteDeleteObservation, RemoteDeleteSource};
mod storage_generation;
mod storage_page_handoff;
mod storage_policy;
pub use storage_generation::{StorageDeploymentGeneration, STORAGE_DEPLOYMENT_GENERATION_KEY};
mod storage_retirement;
mod storage_retirement_unix;
#[cfg(target_os="linux")]
pub use storage_retirement_unix::ownership::{OwnedUnixRetirement,UnixRetirementFailure,SqlFacts as UnixRetirementSqlFacts};
#[cfg(target_os = "linux")]
pub use storage_retirement_unix::native::{UnixStorageRetirementNativeTerminal,OwnedUnixRetirementNativeTerminal};
pub use storage_retirement_unix::native::{
    UnixStorageRetirementNativeActivation, UnixStorageRetirementNativeDisposition,
    UnixStorageRetirementNativeEvent, UnixStorageRetirementNativeEvidence,
    UnixStorageRetirementNativeKind, UnixStorageRetirementNativePayloadSlot,
    UnixStorageRetirementNativeRelease, UnixStorageRetirementNativeState,
};
pub use storage_retirement_unix::UnixStorageRetirementAdmission;
mod storage_snapshot_handoff;
mod storage_replica_schedule;
pub use storage_replica_schedule::{ReplicaScheduleTarget, ReplicaScheduleDescriptor,
    ReplicaSchedulePeerState, ReplicaScheduleHandoffState, ReplicaSchedulePeer,
    ReplicaScheduleHeader, ReplicaScheduleRound, ReplicaScheduleDescription,
    ReplicaScheduleExpectation, ReplicaScheduleMutation, ReplicaScheduleCommit,
    ReplicaScheduleCommitCapture};
pub use storage_retirement::disposal::StorageRetirementDisposalReport;
#[cfg(windows)]
pub use storage_retirement::owner::StorageRetirementOwnerCreation;
pub use storage_retirement::owner::StorageRetirementOwnerReceipt;
pub use storage_retirement::payload::StorageRetirementPayloadReport;
pub use storage_retirement::terminal::StorageRetirementTerminalReport;
pub use storage_retirement::StorageRetirementAdmission;
mod storage_traffic;
pub use storage_traffic::{StorageTrafficLedger, VerifiedStorageTrafficImage, StorageCoverageReferenceRecord};
#[cfg(target_os = "linux")]
pub use storage_traffic::{StorageTrafficLedgerCloseFailure, StorageTrafficLedgerClosed};
#[cfg(target_os="linux")]
pub use storage_traffic::{LinuxServiceTrafficPreparation,LinuxServiceTrafficPreparationFailure};
#[cfg(target_os="linux")]
pub use storage_traffic::{LinuxServiceTrafficActor,LinuxServiceTrafficOperation,LinuxServiceTrafficActorFailure};
#[cfg(target_os="linux")]
pub use storage_traffic::LinuxServiceTrafficPageAdmission;
mod storage_pull_attempt_budget;
pub use storage_pull_attempt_budget::{
    StoragePullAttemptLedger, StoragePullAttemptPolicy, StoragePullAttemptStatus,
};
mod webdav_native;
mod webdav_snapshot;
pub use webdav_native::WebDavBudgetLimits;
pub use webdav_native::{
    WebDavDurableExecution, WebDavDurableExecutionLimits, WebDavNativeAdmission,
    WebDavNativeDescription,
};
#[cfg(windows)]
pub use webdav_native::{WebDavInventoryFileView, WebDavLiveAdmission};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveOutcome {
    Duplicate,
    Pending,
    Received,
}

#[cfg(target_os = "linux")]
mod linux_storage_close;
#[cfg(target_os = "linux")]
pub use linux_storage_close::{ClosedLinuxStorageJournal, LinuxStorageJournalCloseFailure};
#[cfg(target_os = "linux")]
mod linux_storage_open;
#[cfg(target_os = "linux")]
pub use linux_storage_open::LinuxStorageJournalOpenFailure;

#[cfg(any(windows, target_os = "linux"))]
type JournalConstructionConnection = journal_connection_owner::JournalConnectionOwner;
#[cfg(not(any(windows, target_os = "linux")))]
type JournalConstructionConnection = Connection;

pub struct Journal {
    connection: JournalConstructionConnection,
    webdav_native_read_charges: webdav_native::DavReadChargeCache,
    #[cfg(target_os = "linux")]
    linux_metadata_vfs: Option<sync_extend_platform_fs::LinuxMetadataVfs>,
    #[cfg(target_os = "linux")]
    original_linux_cas_coordination:
        Option<sync_extend_platform_fs::LinuxStorageCasCoordinationLoan>,
    original_local_history_issuer: std::sync::Arc<()>,
    #[cfg(windows)]
    original_restored_image: Option<sync_extend_platform_fs::ReleasedOriginalFileIdentity>,
    #[cfg(windows)]
    original_read_protection: Option<sync_extend_platform_fs::ReleasedOriginalReadFile>,
    #[cfg(windows)]
    original_stopped_capture_files:
        Vec<(std::path::PathBuf, sync_extend_platform_fs::GuardedReadFile)>,
    #[cfg(windows)]
    original_stopped_capture_absent: Vec<std::path::PathBuf>,
    #[cfg(windows)]
    original_coordination_observer: bool,
    #[cfg(windows)]
    original_main_handoff: Option<sync_extend_platform_fs::OriginalSqliteMainHandoff>,
    #[cfg(windows)]
    original_cas_coordination: Option<sync_extend_platform_fs::ReleasedOriginalCoordinationFile>,
    #[cfg(windows)]
    stopped_capture_existing_only: bool,
    database_path: std::path::PathBuf,
    max_storage_entries: usize,
    conflict_resolution_issuance: conflict_resolution::issuance::Gate,
    original_operation_issuance: original_provenance::Gate,
    storage_retirement_issuance: storage_retirement::gate::Gate,
    storage_retirement_cancellation: storage_retirement::gate::Gate,
    unix_storage_retirement_issuance: storage_retirement::gate::Gate,
    unix_storage_retirement_cancellation: storage_retirement::gate::Gate,
    unix_storage_retirement_clock_issue: storage_retirement::gate::Gate,
    unix_storage_retirement_native_gates: storage_retirement_unix::native::Gates,
    deletion_retention_issuance: storage_retirement::gate::Gate,
    deletion_retention_archive: deletion_retention::archive::Gate,
    webdav_native_description_issue: storage_retirement::gate::Gate,
    webdav_native_object_issue: storage_retirement::gate::Gate,
    webdav_native_cancel_issue: storage_retirement::gate::Gate,
    webdav_native_execution_admission_issue: storage_retirement::gate::Gate,
    webdav_native_execution_record_issue: storage_retirement::gate::Gate,
    #[cfg(windows)]
    webdav_native_execution_template_issue: storage_retirement::gate::Gate,
    #[cfg(windows)]
    webdav_native_execution_binding_issue: storage_retirement::gate::Gate,
    #[cfg(windows)]
    webdav_native_execution_receipt_issue: storage_retirement::gate::Gate,
    #[cfg(windows)]
    webdav_native_execution_manifest_issue: storage_retirement::gate::Gate,
    #[cfg(windows)]
    webdav_original_final_row_issue: webdav_native::final_row_gate::Gate,
    #[cfg(windows)]
    storage_retirement_owner_activation: storage_retirement::gate::Gate,
    #[cfg(windows)]
    storage_retirement_owner_receipt: storage_retirement::gate::Gate,
    #[cfg(windows)]
    storage_retirement_payload_issue: storage_retirement::gate::Gate,
    #[cfg(windows)]
    storage_retirement_disposal_issue: storage_retirement::gate::Gate,
    #[cfg(windows)]
    storage_retirement_terminal_issue: storage_retirement::gate::Gate,
    #[cfg(windows)]
    tree_native_issuance: tree_native_effects::issuance::Gate,
    #[cfg(windows)]
    native_issuance: native_publication::issuance::Gate,
    #[cfg(windows)]
    remote_rename_issuance: remote_rename::issuance::Gate,
    #[cfg(windows)]
    remote_delete_issuance: remote_delete::issuance::Gate,
    #[cfg(windows)]
    remote_replace_issuance: remote_replace::issuance::Gate,
}

/// Existing database reader with no CREATE, migration, WAL-mode change or
/// writer SQL. The connection is opened by SQLite with read-only flags.
/// Windows supports closed main databases and empty WALs only. Its no-lock
/// VFS is protected by retained Win32 handles that deny write/delete opens;
/// ReadOnlyLocalSpace also retains the original data WriterOwner.
pub struct ReadOnlyJournal {
    connection: Connection,
    #[cfg(windows)]
    readonly_files: Vec<(std::path::PathBuf, sync_extend_platform_fs::GuardedReadFile)>,
    #[cfg(windows)]
    absent_sidecars: Vec<std::path::PathBuf>,
}

#[cfg(windows)]
impl Journal {
    pub fn prepare_windows_schema76(mut self) -> Result<()> {
        self.connection.prepare_windows_schema76()
    }
}

impl ReadOnlyJournal {
    pub fn open(path: &Path) -> Result<Self> {
        guard_journal_open_path(path)?;
        if !path.is_file() {
            return Err(JournalError::Invariant("space is not initialized"));
        }
        #[cfg(windows)]
        let (readonly_files, absent_sidecars, wal_present) =
            Self::hold_closed_readonly_files(path)?;
        #[cfg(windows)]
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_URI
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        #[cfg(not(windows))]
        let flags =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        #[cfg(windows)]
        let connection = if wal_present {
            Connection::open_with_flags_and_vfs(path, flags, "win32-none")?
        } else {
            let uri = immutable_readonly_uri(path)?;
            Connection::open_with_flags_and_vfs(&uri, flags, "win32-none")?
        };
        #[cfg(not(windows))]
        let connection = Connection::open_with_flags(path, flags)?;
        #[cfg(windows)]
        if wal_present {
            // EXCLUSIVE plus win32-none uses an in-memory WAL index. Actual
            // sharing exclusion comes from the retained native read handles,
            // so SQLite never creates/maps/writes a named SHM sidecar.
            connection.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
        }
        connection.set_prepared_statement_cache_capacity(256);
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.pragma_update(None, "query_only", true)?;
        connection.pragma_update(None, "temp_store", "MEMORY")?;
        connection.pragma_update(None, "foreign_keys", true)?;
        let version: u32 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if version != SCHEMA_VERSION {
            return Err(JournalError::Invariant(
                "read-only Journal requires the current schema; an explicit writer open upgrades older schemas",
            ));
        }
        let journal = Self {
            connection,
            #[cfg(windows)]
            readonly_files,
            #[cfg(windows)]
            absent_sidecars,
        };
        journal.verify_readonly_files()?;
        Ok(journal)
    }

    pub fn state(&self, key: &str) -> Result<Option<String>> {
        self.verify_readonly_files()?;
        let result = self.read_view().state(key)?;
        self.verify_readonly_files()?;
        Ok(result)
    }

    pub fn current(&self, space: &SpaceId) -> Result<Option<Manifest>> {
        self.verify_readonly_files()?;
        let result = self.read_view().current(space)?;
        self.verify_readonly_files()?;
        Ok(result)
    }

    pub fn operations(&self, space: &SpaceId) -> Result<Vec<Operation>> {
        self.verify_readonly_files()?;
        let result = self.read_view().operations(space)?;
        self.verify_readonly_files()?;
        Ok(result)
    }

    pub fn integrity_check(&self) -> Result<()> {
        self.verify_readonly_files()?;
        let result: String =
            self.connection
                .pragma_query_value(None, "integrity_check", |row| row.get(0))?;
        if result != "ok" {
            return Err(JournalError::Invariant("SQLite integrity check failed"));
        }
        let mut foreign_keys = self.connection.prepare("PRAGMA foreign_key_check")?;
        if foreign_keys.query([])?.next()?.is_some() {
            return Err(JournalError::Invariant("SQLite foreign key check failed"));
        }
        self.verify_readonly_files()
    }

    fn read_view(&self) -> JournalReadView<'_> {
        JournalReadView {
            connection: &self.connection,
            dav_read_charge_cache: None,
        }
    }

    #[cfg(windows)]
    fn hold_closed_readonly_files(
        path: &Path,
    ) -> Result<(
        Vec<(std::path::PathBuf, sync_extend_platform_fs::GuardedReadFile)>,
        Vec<std::path::PathBuf>,
        bool,
    )> {
        use std::io::Read;
        use std::os::windows::fs::MetadataExt;
        let main = sync_extend_platform_fs::GuardedReadFile::open(path)?;
        let mut files = vec![(path.to_owned(), main)];
        let mut absent = Vec::new();
        let mut wal_present = false;
        for suffix in ["-wal", "-journal", "-shm"] {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            let sidecar = std::path::PathBuf::from(name);
            match std::fs::symlink_metadata(&sidecar) {
                Ok(metadata) => {
                    if !metadata.is_file()
                        || metadata.file_type().is_symlink()
                        || metadata.file_attributes() & 0x400 != 0
                    {
                        return Err(JournalError::Invariant(
                            "readonly Journal sidecar must be original regular file",
                        ));
                    }
                    let held = sync_extend_platform_fs::GuardedReadFile::open(&sidecar)?;
                    let length = held.reader().metadata()?.len();
                    if suffix == "-wal" {
                        wal_present = true;
                        if length != 0 {
                            return Err(JournalError::Invariant(
                                "readonly Journal nonempty WAL requires recovery",
                            ));
                        }
                    }
                    if suffix == "-journal" && length != 0 {
                        let mut header = [0u8; 8];
                        let mut reader = held.reader();
                        if length < header.len() as u64
                            || reader.read_exact(&mut header).is_err()
                            || header != [0; 8]
                        {
                            return Err(JournalError::Invariant(
                                "readonly Journal hot rollback requires recovery",
                            ));
                        }
                    }
                    files.push((sidecar, held));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    absent.push(sidecar);
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok((files, absent, wal_present))
    }

    fn verify_readonly_files(&self) -> Result<()> {
        #[cfg(windows)]
        {
            for (path, held) in &self.readonly_files {
                held.verify_single_link()?;
                if !sync_extend_platform_fs::regular_file_matches_path(held.reader(), path)? {
                    return Err(JournalError::Invariant(
                        "readonly Journal held file slot differs",
                    ));
                }
            }
            for path in &self.absent_sidecars {
                match std::fs::symlink_metadata(path) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                    Ok(_) => {
                        return Err(JournalError::Invariant(
                            "readonly Journal absent sidecar appeared during read",
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

impl Journal {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_storage_limit(path, limits::MAX_ENTRIES)
    }

    /// Configures converted writers before opening or migrating the database.
    pub fn open_with_storage_limit(path: &Path, max_storage_entries: usize) -> Result<Self> {
        Self::open_with_identity_check(
            path,
            max_storage_entries,
            true,
            #[cfg(unix)]
            None,
            #[cfg(unix)]
            None,
            |_| Ok(()),
        )
    }

    /// Borrow the caller's same original Unix data writer. A known worktree
    /// adds its actual optional original File; its path alone grants no owner.
    #[cfg(unix)]
    pub fn open_with_storage_limit_under_unix_owners(
        path: &Path,
        max_storage_entries: usize,
        writer: &std::fs::File,
        worktree: Option<(&Path, Option<&std::fs::File>)>,
    ) -> Result<Self> {
        Self::open_with_identity_check(
            path,
            max_storage_entries,
            true,
            Some(writer),
            worktree,
            |_| Ok(()),
        )
    }

    /// Consume the actual original object witness and retain it for the whole
    /// Journal lifetime. Failure returns the live witness and preserves originals.
    #[cfg(windows)]
    pub fn reopen_original_created_image(
        path: &Path,
        max_storage_entries: usize,
        original: sync_extend_platform_fs::ReleasedOriginalFileIdentity,
    ) -> std::result::Result<
        Self,
        (
            Box<sync_extend_platform_fs::ReleasedOriginalFileIdentity>,
            JournalError,
        ),
    > {
        let open = || -> Result<Self> {
            original.verify()?;
            if !original.matches_path(path)? {
                return Err(JournalError::Invariant(
                    "original Journal slot differs before reopen",
                ));
            }
            Self::open_with_identity_check(path, max_storage_entries, false, |connection| {
                let actual = sync_extend_platform_fs::sqlite_main_file_identity(connection)?;
                if actual != original.key()? || !original.matches_path(path)? {
                    return Err(JournalError::Invariant(
                        "SQLite opened a foreign Journal original",
                    ));
                }
                Ok(())
            })
        };
        match open() {
            Ok(mut journal) => {
                journal.original_restored_image = Some(original);
                Ok(journal)
            }
            Err(error) => Err((Box::new(original), error)),
        }
    }

    /// Audit actual retained original object and SQLite's main file again.
    /// No same-byte pathname or public numeric identity can establish continuity.
    #[cfg(windows)]
    pub fn verify_original_created_image(&self) -> Result<()> {
        if let Some(protected) = &self.original_read_protection {
            protected.verify_identity()?;
            if !protected.matches_path(&self.database_path)? {
                return Err(JournalError::Invariant(
                    "protected original Journal named slot changed",
                ));
            }
        }

        let original = self
            .original_restored_image
            .as_ref()
            .ok_or(JournalError::Invariant(
                "Journal has no original restored image witness",
            ))?;
        original.verify()?;
        if sync_extend_platform_fs::sqlite_main_file_identity(&self.connection)?
            != original.key()?
            || !original.matches_path(&self.database_path)?
        {
            return Err(JournalError::Invariant(
                "opened Journal original identity changed",
            ));
        }
        Ok(())
    }

    fn open_with_identity_check(
        path: &Path,
        max_storage_entries: usize,
        allow_create: bool,
        #[cfg(unix)] unix_writer: Option<&std::fs::File>,
        #[cfg(unix)] unix_worktree: Option<(&Path, Option<&std::fs::File>)>,
        inspect: impl FnOnce(&Connection) -> Result<()>,
    ) -> Result<Self> {
        storage_policy::validate(max_storage_entries)?;
        guard_journal_open_path(path)?;
        #[cfg(unix)]
        let mut exclusion = if path == Path::new(":memory:") {
            if unix_writer.is_some() || unix_worktree.is_some() {
                return Err(JournalError::Invariant(
                    "memory Journal has no Unix pathname owners",
                ));
            }
            None
        } else {
            Some(unix_schema076_exclusion::Schema076Exclusion::pre_open(
                path,
                unix_writer,
                unix_worktree,
            )?)
        };
        let mut flags =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if allow_create {
            flags |= rusqlite::OpenFlags::SQLITE_OPEN_CREATE;
        }
        let result = (|| {
            let connection = Connection::open_with_flags(path, flags)?;
            // The preopen owner exclusions already exist. Stored worktree is
            // unknown to a raw opener until SQL; do not hide that boundary.
            inspect(&connection)?;
            #[cfg(unix)]
            if let Some(guard) = &mut exclusion {
                guard.complete_after_open(&connection)?;
            }
            Self::initialize_connection(
                path,
                max_storage_entries,
                connection,
                #[cfg(target_os = "linux")]
                None,
            )
        })();
        #[cfg(unix)]
        if let Some(guard) = &exclusion {
            return guard.finish(result);
        }
        result
    }

    /// Open through the physically reserved original-descriptor file layer.
    /// It refuses disk temp/attached DB files and retains every metadata identity.
    #[cfg(target_os = "linux")]
    pub fn open_with_linux_metadata_budget(
        budget: &sync_extend_platform_fs::LinuxMetadataBudget,
        max_storage_entries: usize,
    ) -> Result<Self> {
        Self::open_with_linux_metadata_budget_and_owners(
            budget,
            max_storage_entries,
            None,
            None,
            None,
        )
    }

    /// The actual Unix Files accompany this held metadata opener as well as
    /// ordinary opens. No pathname reopening of main or sidecars is performed.
    #[cfg(target_os = "linux")]
    pub fn open_with_linux_metadata_budget_under_unix_owners(
        budget: &sync_extend_platform_fs::LinuxMetadataBudget,
        max_storage_entries: usize,
        writer: &std::fs::File,
        worktree: Option<(&Path, Option<&std::fs::File>)>,
    ) -> Result<Self> {
        Self::open_with_linux_metadata_budget_and_owners(
            budget,
            max_storage_entries,
            Some(writer),
            worktree,
            None,
        )
    }

    #[cfg(target_os = "linux")]
    fn open_with_linux_metadata_budget_and_owners(
        budget: &sync_extend_platform_fs::LinuxMetadataBudget,
        max_storage_entries: usize,
        unix_writer: Option<&std::fs::File>,
        unix_worktree: Option<(&Path, Option<&std::fs::File>)>,
        original_cas: Option<sync_extend_platform_fs::LinuxStorageCasCoordinationLoan>,
    ) -> Result<Self> {
        if budget.is_service_registered() {
            return Err(JournalError::Invariant("registered metadata requires sealed service SQLite opener"));
        }
        storage_policy::validate(max_storage_entries)?;
        budget.verify()?;
        // Exclude original owners before VFS registration, SQLite open, and
        // every configuring PRAGMA. The VFS retains its actual original IO.
        let mut exclusion = unix_schema076_exclusion::Schema076Exclusion::pre_open(
            budget.database_path(),
            unix_writer,
            unix_worktree,
        )?;
        let result =
            (|| {
                let vfs = budget.register_vfs()?;
                let connection = Connection::open_with_flags_and_vfs(
                    budget.database_path(),
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                        | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                        | rusqlite::OpenFlags::SQLITE_OPEN_FULL_MUTEX,
                    vfs.name(),
                )?;
                exclusion.complete_after_open(&connection)?;
                connection.pragma_update(None, "temp_store", "MEMORY")?;
                connection.pragma_update(None, "mmap_size", 0)?;
                connection.pragma_update(None, "cache_size", -4096)?;
                if budget.is_storage_only() {
                    // Without dirty-page spilling, each initialized page contributes
                    // at most one WAL frame per committed migration/identity transaction.
                    // Other existing Linux metadata roles keep their original options.
                    connection.pragma_update(None, "cache_spill", false)?;
                    connection.pragma_update(None, "auto_vacuum", 0)?;
                }
                vfs.verify()?;
                let mut journal = Self::initialize_connection(
                    budget.database_path(),
                    max_storage_entries,
                    connection,
                    Some(vfs),
                )?;
                if let Some(original) = original_cas {
                    journal.original_linux_cas_coordination = Some(original);
                    journal.linux_storage_cas_coordination_key()?.ok_or(
                        JournalError::Invariant("original Linux CAS coordination binding absent"),
                    )?;
                }
                Ok(journal)
            })();
        exclusion.finish(result)
    }

    /// Explicit storage v2 only: the actual original outside sentinel/root
    /// loan accompanies this full-FD VFS. No observation or arbitrary pathname
    /// can install it, and later CAS coordination never falls back to CREATE.
    #[cfg(target_os = "linux")]
    pub fn open_with_linux_storage_cas_coordination(
        budget: &sync_extend_platform_fs::LinuxMetadataBudget,
        max_storage_entries: usize,
        original: sync_extend_platform_fs::LinuxStorageCasCoordinationLoan,
    ) -> Result<Self> {
        if budget.is_service_registered() {
            // Preserve the already supplied original coordination loan in the
            // retaining error owner. Never drop it on a compatibility refusal.
            return Self::open_linux_storage_retaining(budget, max_storage_entries, Some(original))
                .map_err(LinuxStorageJournalOpenFailure::retain_and_report);
        }
        if !budget.is_storage_only() {
            return Err(JournalError::Invariant(
                "original Linux CAS coordination requires storage-only metadata",
            ));
        }
        budget.verify()?;
        original.verify()?;
        let receipt = budget.receipt()?;
        if receipt.parent != original.parent_key()?
            || receipt.owner_generation != original.owner_generation()?
        {
            return Err(JournalError::Invariant(
                "original Linux CAS sentinel/root and actual metadata owner differ",
            ));
        }
        Self::open_with_linux_metadata_budget_and_owners(
            budget,
            max_storage_entries,
            None,
            None,
            Some(original),
        )
    }

    /// Audit the acquired original binding. This copyable key supplies no
    /// constructor, guard, durable reference, or native permission.
    #[cfg(target_os = "linux")]
    pub fn linux_storage_cas_coordination_key(
        &self,
    ) -> Result<Option<sync_extend_platform_fs::UnixFileKey>> {
        let Some(original) = &self.original_linux_cas_coordination else {
            return Ok(None);
        };
        original.verify()?;
        let receipt = self
            .linux_metadata_receipt()?
            .ok_or(JournalError::Invariant(
                "original Linux CAS coordination lacks its full-FD Journal",
            ))?;
        if receipt.parent != original.parent_key()?
            || receipt.owner_generation != original.owner_generation()?
        {
            return Err(JournalError::Invariant(
                "actual Linux Journal and original CAS coordination owner changed",
            ));
        }
        Ok(Some(original.original_key()?))
    }

    /// Compatibility wrappers preserve failed actual originals. New owners
    /// use the retaining forms to hold and retry the same terminal themselves.
    #[cfg(target_os = "linux")]
    pub fn close_linux_storage_cas_coordination(self) -> Result<()> {
        self.close_linux_storage_cas_coordination_retaining()
            .map(|_| ())
            .map_err(LinuxStorageJournalCloseFailure::retain_and_report)
    }

    #[cfg(target_os = "linux")]
    pub fn close_linux_storage_owner_connection(self) -> Result<()> {
        self.close_linux_storage_owner_connection_retaining()
            .map(|_| ())
            .map_err(LinuxStorageJournalCloseFailure::retain_and_report)
    }

    #[cfg(target_os = "linux")]
    pub fn linux_metadata_receipt(
        &self,
    ) -> Result<Option<sync_extend_platform_fs::LinuxMetadataReceipt>> {
        self.linux_metadata_vfs
            .as_ref()
            .map(|vfs| vfs.receipt())
            .transpose()
            .map_err(Into::into)
    }

    /// Execute the exact production loader and initialize_storage in owned
    /// memory. No pathname, named SQLite file, lease or Journal escapes.
    #[cfg(target_os = "linux")]
    pub fn storage_bootstrap_physical_budget(
        space: &SpaceId,
        max_storage_entries: usize,
    ) -> Result<StorageJournalBootstrapBudget> {
        use std::sync::{
            atomic::{AtomicU64, Ordering},
            Arc,
        };
        storage_policy::validate(max_storage_entries)?;
        if max_storage_entries < 3 {
            return Err(JournalError::Invariant(
                "storage bootstrap requires its three original identity rows",
            ));
        }
        let mut connection = Connection::open_in_memory()?;
        connection.pragma_update(None, "page_size", 4096)?;
        connection.pragma_update(None, "temp_store", "MEMORY")?;
        connection.pragma_update(None, "mmap_size", 0)?;
        connection.pragma_update(None, "cache_size", -4096)?;
        connection.pragma_update(None, "cache_spill", false)?;
        connection.pragma_update(None, "auto_vacuum", 0)?;
        let commits = Arc::new(AtomicU64::new(0));
        let observed = commits.clone();
        connection.commit_hook(Some(move || {
            observed
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                    count.checked_add(1)
                })
                .is_err()
        }))?;
        let mut memory = Self::initialize_connection_inner(
            Path::new(":memory:"),
            max_storage_entries,
            connection,
            None,
            true,
        )?;
        // Device IDs have the same fixed width; this value signs nothing and
        // the initialized owned memory never becomes a persisted image.
        let device = DeviceId::from_public_key(&[0; 32]);
        memory.initialize_storage(space, &device)?;
        let inventory = memory.storage_inventory(
            space,
            max_storage_entries,
            TreeRestoreInventoryLimits {
                max_rows: max_storage_entries,
                max_logical_bytes: (max_storage_entries as u64)
                    .checked_mul(1024)
                    .ok_or(JournalError::Invariant("bootstrap logical budget overflow"))?,
            },
        )?;
        let local_state_rows = inventory
            .rows()
            .iter()
            .filter(|row| row.table() == "local_state")
            .count();
        let page_size: i64 = memory
            .connection
            .pragma_query_value(None, "page_size", |row| row.get(0))?;
        let pages: i64 = memory
            .connection
            .pragma_query_value(None, "page_count", |row| row.get(0))?;
        let auto_vacuum: i64 =
            memory
                .connection
                .pragma_query_value(None, "auto_vacuum", |row| row.get(0))?;
        let cache_spill: i64 =
            memory
                .connection
                .pragma_query_value(None, "cache_spill", |row| row.get(0))?;
        let page_size = u64::try_from(page_size)
            .map_err(|_| JournalError::Invariant("negative bootstrap page size"))?;
        let pages = u64::try_from(pages)
            .map_err(|_| JournalError::Invariant("negative bootstrap page count"))?;
        let committed_transactions = commits.load(Ordering::Acquire);
        if page_size != 4096
            || pages == 0
            || local_state_rows != 3
            || auto_vacuum != 0
            || cache_spill != 0
            || committed_transactions < u64::from(SCHEMA_VERSION) + 1
        {
            return Err(JournalError::Invariant(
                "storage bootstrap page/identity/transaction accounting changed",
            ));
        }
        fn multiply(left: u64, right: u64) -> Result<u64> {
            left.checked_mul(right).ok_or(JournalError::Invariant(
                "bootstrap physical budget overflow",
            ))
        }
        fn add(left: u64, right: u64) -> Result<u64> {
            left.checked_add(right).ok_or(JournalError::Invariant(
                "bootstrap physical budget overflow",
            ))
        }
        fn block_round(bytes: u64) -> Result<u64> {
            multiply(add(bytes, 4095)? / 4096, 4096)
        }
        // Canonical schema migrations contain no VACUUM. With auto_vacuum=0,
        // page_count never shrinks while this fresh schema is constructed.
        // cache_spill=0 bounds dirty-page writes to one frame/page/commit.
        // Counting every final page for every commit deliberately includes
        // unchanged pages. WAL contributes 32 header bytes and 24/frame.
        let wal_frames = multiply(pages, committed_transactions)?;
        let main = multiply(pages, page_size)?;
        let wal = block_round(add(32, multiply(wal_frames, add(page_size, 24)?)?)?)?;
        // A 32-KiB WAL-index region holds at least 4000 frames (the first
        // region holds 4062, later regions 4096); one extra region is retained.
        let shm_regions = add(add(wal_frames, 3999)? / 4000, 1)?;
        let shm = multiply(shm_regions, 32 * 1024)?;
        // Reserve a complete rollback copy too, including record checksums
        // and a whole page for its sector-aligned header.
        let rollback = block_round(add(4096, multiply(pages, add(page_size, 8)?)?)?)?;
        let owner = 4096;
        let total_data = [main, wal, shm, rollback, owner]
            .into_iter()
            .try_fold(0u64, add)?;
        let liabilities = sync_extend_platform_fs::LinuxMetadataLimits {
            main,
            wal,
            shm,
            rollback_journal: rollback,
            owner_record: owner,
            total_physical: u64::MAX,
        }
        .storage_only_physical_liabilities()?;
        let total_physical = liabilities.into_iter().try_fold(0u64, add)?;
        Ok(StorageJournalBootstrapBudget {
            accounting: "same-loader-storage-3rows;no-spill;monotone-pages;wal=32+frames*(page+24);shm>=4000-frames/32KiB;rollback=4096+pages*(page+8);physical=per-class-4KiB-ext4-data+depth5-mapping+one-EA-block;profile-admission-separate",
            schema_version: SCHEMA_VERSION,
            stored_tables: inventory.tables().len(),
            local_state_rows,
            device_value_bytes: device.as_str().len(),
            page_size,
            main_pages: pages,
            committed_transactions,
            wal_frame_upper_bound: wal_frames,
            main_bytes_minimum: main,
            wal_bytes_minimum: wal,
            shm_bytes_minimum: shm,
            rollback_journal_bytes_minimum: rollback,
            owner_record_bytes_minimum: owner,
            total_data_bytes_minimum: total_data,
            class_physical_liability_bytes_minimum: liabilities,
            total_physical_bytes_minimum: total_physical,
        })
    }

    fn initialize_connection(
        path: &Path,
        max_storage_entries: usize,
        connection: Connection,
        #[cfg(target_os = "linux")] linux_metadata_vfs: Option<
            sync_extend_platform_fs::LinuxMetadataVfs,
        >,
    ) -> Result<Self> {
        Self::initialize_connection_inner(
            path,
            max_storage_entries,
            connection,
            #[cfg(target_os = "linux")]
            linux_metadata_vfs,
            #[cfg(target_os = "linux")]
            false,
        )
    }

    fn initialize_connection_inner(
        path: &Path, max_storage_entries: usize, connection: Connection,
        #[cfg(target_os = "linux")] linux_metadata_vfs: Option<sync_extend_platform_fs::LinuxMetadataVfs>,
        #[cfg(target_os = "linux")] storage_bootstrap_memory: bool,
    ) -> Result<Self> {
        Self::initialize_connection_in_place(path, max_storage_entries, &mut Some(connection),
            #[cfg(target_os = "linux")] &mut linux_metadata_vfs.map(|vfs|vfs),
            #[cfg(target_os = "linux")] storage_bootstrap_memory)
    }

    fn initialize_connection_in_place(
        path: &Path, max_storage_entries: usize, connection_slot: &mut Option<Connection>,
        #[cfg(target_os = "linux")] linux_metadata_vfs: &mut Option<sync_extend_platform_fs::LinuxMetadataVfs>,
        #[cfg(target_os = "linux")] storage_bootstrap_memory: bool,
    ) -> Result<Self> {
        let construct = {
            let raw = connection_slot.as_mut().expect("same acquired SQLite connection");
            let mut connection = sqlite_mutation::OrdinarySqliteMutation(raw);
            Self::initialize_connection_fields(path, max_storage_entries, &mut connection,
                #[cfg(target_os = "linux")] linux_metadata_vfs,
                #[cfg(target_os = "linux")] storage_bootstrap_memory)?
        };
        Ok(construct.assemble(connection_slot.take().expect("configured original connection").into(),
            JournalNativeConstruction {
                #[cfg(target_os = "linux")]
                metadata_vfs: linux_metadata_vfs.take(),
            }))
    }

    // Shared configuration logic never owns/replaces a raw SQLite connection.
    // The returned constructor captures only owned audited gates and metadata;
    // it cannot retain a borrow or async loan of the actual connection view.
    fn initialize_connection_fields<C: sqlite_mutation::SqliteMutation>(
        path: &Path, max_storage_entries: usize, connection: &mut C,
        #[cfg(target_os = "linux")] linux_metadata_vfs: &mut Option<sync_extend_platform_fs::LinuxMetadataVfs>,
        #[cfg(target_os = "linux")] storage_bootstrap_memory: bool,
    ) -> Result<JournalConnectionConstruction> {
        backup_image::inspection_deadline::check()?;
        // Retain bounded bytecode and committed descriptive read proofs only
        // after the original identity and Linux VFS opening checks.
        // The held-metadata path repeats the complete 134-table inventory
        // before and after every original native phase. Retain its bounded
        // SQL programs, prepared during the pre-ARM plan, without retaining
        // their rows or any authority across writes. Every audit still runs
        // against the current transaction and original metadata VFS.
        #[cfg(target_os = "linux")]
        let statement_capacity = if linux_metadata_vfs.is_some() {
            1024
        } else {
            256
        };
        #[cfg(not(target_os = "linux"))]
        let statement_capacity = 256;
        connection.set_prepared_statement_cache_capacity(statement_capacity);
        connection.busy_timeout(Duration::from_secs(5))?;
        // Reject an invalid exact predecessor before changing persistent WAL
        // mode, so a refused schema-72 migration leaves original bytes intact.
        let opening_version: u32 =
            connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if opening_version > SCHEMA_VERSION {
            return Err(JournalError::Invariant("unsupported schema version"));
        }
        if opening_version == 72 {
            connection.pragma_update(None, "foreign_keys", true)?;
            backup_image::native_history_persistence::migrate_schema73_owned(&mut *connection)?;
            backup_image::inspection_deadline::restore_after_owned_migration(&mut *connection)?;
        }
        if matches!(opening_version, 72 | 73) {
            connection.pragma_update(None, "foreign_keys", true)?;
            backup_image::native_history_persistence::migrate_schema74_owned(&mut *connection)?;
            backup_image::inspection_deadline::restore_after_owned_migration(&mut *connection)?;
        }
        if matches!(opening_version, 72 | 73 | 74) {
            connection.pragma_update(None, "foreign_keys", true)?;
            backup_image::native_history_persistence::migrate_schema75_owned(&mut *connection)?;
            backup_image::inspection_deadline::restore_after_owned_migration(&mut *connection)?;
        }
        if matches!(opening_version, 72 | 73 | 74 | 75) {
            connection.pragma_update(None, "foreign_keys", true)?;
            backup_image::native_history_persistence::migrate_schema76_owned(&mut *connection)?;
            backup_image::inspection_deadline::restore_after_owned_migration(&mut *connection)?;
        }
        if matches!(opening_version, 72 | 73 | 74 | 75 | 76) {
            connection.pragma_update(None, "foreign_keys", true)?;
            backup_image::native_history_persistence::migrate_schema77_owned(&mut *connection)?;
            backup_image::inspection_deadline::restore_after_owned_migration(&mut *connection)?;
        }
        if matches!(opening_version, 72 | 73 | 74 | 75 | 76 | 77) {
            connection.pragma_update(None, "foreign_keys", true)?;
            backup_image::native_history_persistence::migrate_schema78_owned(&mut *connection)?;
            backup_image::inspection_deadline::restore_after_owned_migration(&mut *connection)?;
        }
        if opening_version == SCHEMA_VERSION {
            backup_image::validate_current_catalog(&connection)?;
        }
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.pragma_update(None, "foreign_keys", true)?;
        let version: u32 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        match version {
            0 => {
                let tx = connection.transaction()?;
                tx.execute_batch(journal_sql!("schema.sql"))?;
                tx.commit()?;
            }
            1..=SCHEMA_VERSION => {}
            _ => return Err(JournalError::Invariant("unsupported schema version")),
        }
        if version < 2 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-002.sql"))?;
            let retained: Vec<(String, String)> = {
                let mut statement = tx.prepare("SELECT snapshot_id,manifest FROM snapshots")?;
                let rows = statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
                rows.collect::<std::result::Result<_, _>>()?
            };
            for (root, json) in retained {
                let manifest: Manifest = serde_json::from_str(&json)?;
                if manifest.root()?.as_str() != root {
                    return Err(JournalError::Invariant(
                        "snapshot integrity failed during migration",
                    ));
                }
                pin_snapshot(&tx, &root, &manifest)?;
            }
            tx.commit()?;
        }
        if version < 3 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-003.sql"))?;
            tx.commit()?;
        }
        if version < 4 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-004.sql"))?;
            tx.commit()?;
        }
        if version < 5 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-005.sql"))?;
            tx.commit()?;
        }
        if version < 6 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-006.sql"))?;
            tx.commit()?;
        }
        if version < 7 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-007.sql"))?;
            tx.commit()?;
        }
        if version < 8 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-008.sql"))?;
            tx.commit()?;
        }
        if version < 9 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-009.sql"))?;
            tx.commit()?;
        }
        if version < 10 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-010.sql"))?;
            tx.commit()?;
        }
        if version < 11 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-011.sql"))?;
            tx.commit()?;
        }
        if version < 12 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-012.sql"))?;
            tx.commit()?;
        }
        if version < 13 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-013.sql"))?;
            tx.commit()?;
        }
        if version < 14 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-014.sql"))?;
            tx.commit()?;
        }
        if version < 15 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-015.sql"))?;
            tx.commit()?;
        }
        if version < 16 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-016.sql"))?;
            tx.commit()?;
        }
        if version < 17 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-017.sql"))?;
            tx.commit()?;
        }
        if version < 18 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-018.sql"))?;
            tx.commit()?;
        }
        if version < 19 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-019.sql"))?;
            tx.commit()?;
        }
        if version < 20 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-020.sql"))?;
            tx.commit()?;
        }
        if version < 21 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-021.sql"))?;
            tx.commit()?;
        }
        if version < 22 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-022.sql"))?;
            tx.commit()?;
        }
        if version < 23 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-023.sql"))?;
            tx.commit()?;
        }
        if version < 24 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-024.sql"))?;
            tx.commit()?;
        }
        if version < 25 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-025.sql"))?;
            tx.commit()?;
        }
        if version < 26 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-026.sql"))?;
            tx.commit()?;
        }
        if version < 27 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-027.sql"))?;
            tx.commit()?;
        }
        if version < 28 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-028.sql"))?;
            tx.commit()?;
        }
        if version < 29 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-029.sql"))?;
            tx.commit()?;
        }
        if version < 30 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-030.sql"))?;
            tx.commit()?;
        }
        if version < 31 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-031.sql"))?;
            tx.commit()?;
        }
        if version < 32 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-032.sql"))?;
            tx.commit()?;
        }
        if version < 33 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-033.sql"))?;
            tx.commit()?;
        }
        if version < 34 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-034.sql"))?;
            tx.commit()?;
        }
        if version < 35 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-035.sql"))?;
            tx.commit()?;
        }
        if version < 36 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-036.sql"))?;
            tx.commit()?;
        }
        if version < 37 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-037.sql"))?;
            tx.commit()?;
        }
        if version < 38 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-038.sql"))?;
            tx.commit()?;
        }
        if version < 39 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-039.sql"))?;
            tx.commit()?;
        }
        if version < 40 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-040.sql"))?;
            tx.commit()?;
        }
        if version < 41 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-041.sql"))?;
            tx.commit()?;
        }
        if version < 42 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-042.sql"))?;
            tx.commit()?;
        }
        if version < 43 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-043.sql"))?;
            tx.commit()?;
        }
        if version < 44 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-044.sql"))?;
            tx.commit()?;
        }
        if version < 45 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-045.sql"))?;
            tx.commit()?;
        }
        if version < 46 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-046.sql"))?;
            tx.commit()?;
        }
        if version < 47 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-047.sql"))?;
            tx.commit()?;
        }
        if version < 48 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-048.sql"))?;
            tx.commit()?;
        }
        if version < 49 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-049.sql"))?;
            tx.commit()?;
        }
        if version < 50 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-050.sql"))?;
            tx.commit()?;
        }
        if version < 51 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-051.sql"))?;
            tx.commit()?;
        }
        if version < 52 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-052.sql"))?;
            tx.commit()?;
        }
        if version < 53 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-053.sql"))?;
            tx.commit()?;
        }
        if version < 54 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-054.sql"))?;
            tx.commit()?;
        }
        if version < 55 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-055.sql"))?;
            tx.commit()?;
        }
        if version < 56 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-056.sql"))?;
            tx.commit()?;
        }
        if version < 57 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-057.sql"))?;
            tx.commit()?;
        }
        if version < 58 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-058.sql"))?;
            tx.commit()?;
        }
        if version < 59 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-059.sql"))?;
            tx.commit()?;
        }
        if version < 60 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-060.sql"))?;
            tx.commit()?;
        }
        if version < 61 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-061.sql"))?;
            tx.commit()?;
        }
        if version < 62 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-062.sql"))?;
            tx.commit()?;
        }
        if version < 63 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-063.sql"))?;
            tx.commit()?;
        }
        if version < 64 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-064.sql"))?;
            tx.commit()?;
        }
        if version < 65 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-065.sql"))?;
            tx.commit()?;
        }
        if version < 66 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-066.sql"))?;
            tx.commit()?;
        }
        if version < 67 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-067.sql"))?;
            tx.commit()?;
        }
        if version < 68 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-068.sql"))?;
            tx.commit()?;
        }
        if version < 69 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-069.sql"))?;
            tx.commit()?;
        }
        if version < 70 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-070.sql"))?;
            tx.commit()?;
        }
        if version < 71 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-071.sql"))?;
            tx.commit()?;
        }
        if version < 72 {
            let tx = connection.transaction()?;
            tx.execute_batch(journal_sql!("migration-072.sql"))?;
            tx.commit()?;
        }
        if version < 73 {
            backup_image::native_history_persistence::migrate_schema73_owned(&mut *connection)?;
            backup_image::inspection_deadline::restore_after_owned_migration(&mut *connection)?;
        }
        if version < 74 {
            backup_image::native_history_persistence::migrate_schema74_owned(&mut *connection)?;
            backup_image::inspection_deadline::restore_after_owned_migration(&mut *connection)?;
        }
        if version < 75 {
            backup_image::native_history_persistence::migrate_schema75_owned(&mut *connection)?;
            backup_image::inspection_deadline::restore_after_owned_migration(&mut *connection)?;
        }
        if version < 76 {
            backup_image::native_history_persistence::migrate_schema76_owned(&mut *connection)?;
            backup_image::inspection_deadline::restore_after_owned_migration(&mut *connection)?;
        }
        let latest_version:u32=connection.pragma_query_value(None,"user_version",|row|row.get(0))?;
        if latest_version==76 { backup_image::native_history_persistence::migrate_schema77_owned(&mut *connection)?; }
        let latest_version:u32=connection.pragma_query_value(None,"user_version",|row|row.get(0))?;
        if latest_version==77 {
            backup_image::native_history_persistence::migrate_schema78_owned(&mut *connection)?;
            backup_image::inspection_deadline::restore_after_owned_migration(&mut *connection)?;
        }

        backup_image::native_history_persistence::schema::validate(&connection)?;
        deletion_retention::validate_schema(&connection)?;
        let deletion_retention_archive = deletion_retention::archive::Gate::register(&connection)?;
        let deletion_retention_issuance =
            storage_retirement::gate::Gate::register(&connection, "sync_deletion_retention_issue")?;
        webdav_native::schema::validate(&connection)?;
        let webdav_native_execution_admission_issue = storage_retirement::gate::Gate::register(
            &connection,
            "sync_webdav_native_execution_admission_issue",
        )?;
        let webdav_native_execution_record_issue = storage_retirement::gate::Gate::register(
            &connection,
            "sync_webdav_native_execution_record_issue",
        )?;
        let webdav_native_execution_template_issue = storage_retirement::gate::Gate::register(
            &connection,
            "sync_webdav_native_execution_template_issue",
        )?;
        let webdav_native_execution_binding_issue = storage_retirement::gate::Gate::register(
            &connection,
            "sync_webdav_native_execution_binding_issue",
        )?;
        let webdav_native_execution_receipt_issue = storage_retirement::gate::Gate::register(
            &connection,
            "sync_webdav_native_execution_receipt_issue",
        )?;
        let webdav_native_execution_manifest_issue = storage_retirement::gate::Gate::register(
            &connection,
            "sync_webdav_native_execution_manifest_issue",
        )?;
        let webdav_original_final_row_issue =
            webdav_native::final_row_gate::Gate::register(&connection)?;
        // Non-Windows retains registration's callback-owned rejecting gate.
        // There is no Windows native issuer on these targets.
        #[cfg(not(windows))]
        let _ = (
            webdav_native_execution_template_issue,
            webdav_native_execution_binding_issue,
            webdav_native_execution_receipt_issue,
            webdav_native_execution_manifest_issue,
            webdav_original_final_row_issue,
        );
        let webdav_native_description_issue = storage_retirement::gate::Gate::register(
            &connection,
            "sync_webdav_native_description_issue",
        )?;
        let webdav_native_object_issue = storage_retirement::gate::Gate::register(
            &connection,
            "sync_webdav_native_object_issue",
        )?;
        let webdav_native_cancel_issue = storage_retirement::gate::Gate::register(
            &connection,
            "sync_webdav_native_cancel_issue",
        )?;
        storage_retirement::terminal_schema::validate(&connection)?;
        #[cfg(windows)]
        let storage_retirement_terminal_issue = storage_retirement::gate::Gate::register(
            &connection,
            "sync_storage_retirement_terminal_issue",
        )?;
        storage_retirement::disposal_schema::validate(&connection)?;
        #[cfg(windows)]
        let storage_retirement_disposal_issue = storage_retirement::gate::Gate::register(
            &connection,
            "sync_storage_retirement_disposal_issue",
        )?;
        storage_retirement::payload_schema::validate(&connection)?;
        #[cfg(windows)]
        let storage_retirement_payload_issue = storage_retirement::gate::Gate::register(
            &connection,
            "sync_storage_retirement_payload_issue",
        )?;
        storage_retirement::schema::validate(&connection)?;
        storage_retirement::owner_schema::validate(&connection)?;
        #[cfg(windows)]
        let storage_retirement_owner_activation = storage_retirement::gate::Gate::register(
            &connection,
            "sync_storage_retirement_owner_issue",
        )?;
        #[cfg(windows)]
        let storage_retirement_owner_receipt = storage_retirement::gate::Gate::register(
            &connection,
            "sync_storage_retirement_owner_receipt",
        )?;
        let storage_retirement_issuance =
            storage_retirement::gate::Gate::register(&connection, "sync_storage_retirement_issue")?;
        let storage_retirement_cancellation = storage_retirement::gate::Gate::register(
            &connection,
            "sync_storage_retirement_cancel",
        )?;
        storage_retirement_unix::schema::validate(&connection)?;
        storage_generation::register_validator(&connection)?;
        let unix_storage_retirement_issuance = storage_retirement::gate::Gate::register(
            &connection,
            "sync_unix_storage_retirement_issue",
        )?;
        let unix_storage_retirement_cancellation = storage_retirement::gate::Gate::register(
            &connection,
            "sync_unix_storage_retirement_cancel",
        )?;
        let unix_storage_retirement_clock_issue = storage_retirement::gate::Gate::register(
            &connection,
            "sync_unix_storage_retirement_clock",
        )?;
        let unix_storage_retirement_native_gates =
            storage_retirement_unix::native::Gates::register(&connection)?;
        storage_page_handoff::validate_schema(&connection)?;
        storage_snapshot_handoff::validate_schema(&connection)?;
        tree_native_effects::validate_schema(&connection)?;
        let tree_native_issuance = tree_native_effects::issuance::Gate::register(&connection)?;
        #[cfg(not(windows))]
        let _ = tree_native_issuance;
        original_provenance::validate_schema(&connection)?;
        original_page_inbox::validate_schema(&connection)?;
        forwarded_page_inbox::validate_schema(&connection)?;
        let original_operation_issuance = original_provenance::Gate::register(&connection)?;
        conflict_resolution::validate_schema(&connection)?;
        let conflict_resolution_issuance =
            conflict_resolution::issuance::Gate::register(&connection)?;
        remote_replace::validate_schema(&connection)?;
        let remote_replace_issuance = remote_replace::issuance::Gate::register(&connection)?;
        #[cfg(not(windows))]
        let _ = remote_replace_issuance;
        remote_delete::validate_schema(&connection)?;
        let remote_delete_issuance = remote_delete::issuance::Gate::register(&connection)?;
        #[cfg(not(windows))]
        let _ = remote_delete_issuance;
        remote_rename::validate_schema(&connection)?;
        let remote_rename_issuance = remote_rename::issuance::Gate::register(&connection)?;
        #[cfg(not(windows))]
        let _ = remote_rename_issuance;
        native_publication::validate_schema(&connection)?;
        #[cfg(windows)]
        let native_issuance = native_publication::issuance::register(&connection)?;
        let database_path = {
            #[cfg(target_os = "linux")]
            if storage_bootstrap_memory {
                if path != Path::new(":memory:") || linux_metadata_vfs.is_some() {
                    return Err(JournalError::Invariant(
                        "bootstrap memory cannot adopt a filesystem or original VFS",
                    ));
                }
                path.to_path_buf()
            } else {
                std::fs::canonicalize(path)?
            }
            #[cfg(not(target_os = "linux"))]
            std::fs::canonicalize(path)?
        };
        #[cfg(target_os = "linux")]
        let service_original_operation_issuance = original_operation_issuance.clone();
        Ok(JournalConnectionConstruction {
            #[cfg(target_os = "linux")]
            service_original_operation_issuance,
            assemble: Box::new(move |connection, _native| Self {
            connection,
            webdav_native_read_charges: webdav_native::DavReadChargeCache::default(),
            #[cfg(target_os = "linux")]
            linux_metadata_vfs: _native.metadata_vfs,
            #[cfg(target_os = "linux")]
            original_linux_cas_coordination: None,
            original_local_history_issuer: std::sync::Arc::new(()),
            #[cfg(windows)]
            original_restored_image: None,
            #[cfg(windows)]
            original_cas_coordination: None,
            #[cfg(windows)]
            stopped_capture_existing_only: false,
            #[cfg(windows)]
            original_read_protection: None,
            #[cfg(windows)]
            original_stopped_capture_files: Vec::new(),
            #[cfg(windows)]
            original_stopped_capture_absent: Vec::new(),
            #[cfg(windows)]
            original_coordination_observer: false,
            #[cfg(windows)]
            original_main_handoff: None,
            database_path,
            max_storage_entries,
            conflict_resolution_issuance,
            original_operation_issuance,
            storage_retirement_issuance,
            storage_retirement_cancellation,
            unix_storage_retirement_issuance,
            unix_storage_retirement_cancellation,
            unix_storage_retirement_clock_issue,
            unix_storage_retirement_native_gates,
            deletion_retention_issuance,
            deletion_retention_archive,
            webdav_native_description_issue,
            webdav_native_object_issue,
            webdav_native_cancel_issue,
            webdav_native_execution_admission_issue,
            webdav_native_execution_record_issue,
            #[cfg(windows)]
            webdav_native_execution_template_issue,
            #[cfg(windows)]
            webdav_native_execution_binding_issue,
            #[cfg(windows)]
            webdav_native_execution_receipt_issue,
            #[cfg(windows)]
            webdav_native_execution_manifest_issue,
            #[cfg(windows)]
            webdav_original_final_row_issue,
            #[cfg(windows)]
            storage_retirement_owner_activation,
            #[cfg(windows)]
            storage_retirement_owner_receipt,
            #[cfg(windows)]
            storage_retirement_payload_issue,
            #[cfg(windows)]
            storage_retirement_disposal_issue,
            #[cfg(windows)]
            storage_retirement_terminal_issue,
            #[cfg(windows)]
            tree_native_issuance,
            #[cfg(windows)]
            native_issuance,
            #[cfg(windows)]
            remote_rename_issuance,
            #[cfg(windows)]
            remote_delete_issuance,
            #[cfg(windows)]
            remote_replace_issuance,
        }) })
    }

    pub fn state(&self, key: &str) -> Result<Option<String>> {
        self.read_view().audited_state(key)
    }

    pub fn initialize(&mut self, space: &SpaceId, device: &DeviceId, root: &str) -> Result<()> {
        self.initialize_identity(
            space,
            &[
                ("space_id", space.as_str()),
                ("device_id", device.as_str()),
                ("worktree", root),
            ],
        )
    }

    /// A storage identity has no worktree row or local file-authoring entry point.
    pub fn initialize_storage(&mut self, space: &SpaceId, device: &DeviceId) -> Result<()> {
        self.read_view().initialize_storage_shared(self.max_storage_entries,None,space,device)
    }

    /// Preflight the only Journal family currently supported by Storage restore.
    /// This accepts exactly the three immutable identity rows; it never admits
    /// arbitrary archived rows or serialized database replacement.
    pub fn validate_fresh_storage_identity_rows(
        rows: &[JournalStoredRow],
        space: &SpaceId,
        device: &DeviceId,
    ) -> Result<()> {
        let expected = [
            ("space_id", space.as_str()),
            ("device_id", device.as_str()),
            ("storage_role", "storage-v1"),
        ];
        if rows.len() != expected.len() {
            return Err(JournalError::Invariant(
                "Storage restore supports only the three fresh identity rows",
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for row in rows {
            if row.table() != "local_state"
                || row.primary_key().len() != 1
                || row.columns().len() != 2
            {
                return Err(JournalError::Invariant(
                    "Storage restore Journal family is unsupported",
                ));
            }
            let key = row
                .columns()
                .iter()
                .find(|column| column.name == "key")
                .and_then(|column| match &column.value {
                    JournalStorageColumnValue::Text(value) => Some(value.as_str()),
                    _ => None,
                })
                .ok_or(JournalError::Invariant(
                    "Storage restore Journal identity key differs",
                ))?;
            let value = row
                .columns()
                .iter()
                .find(|column| column.name == "value")
                .and_then(|column| match &column.value {
                    JournalStorageColumnValue::Text(value) => Some(value.as_str()),
                    _ => None,
                })
                .ok_or(JournalError::Invariant(
                    "Storage restore Journal identity value differs",
                ))?;
            if row.columns().iter().any(|column| {
                !matches!(column.name.as_str(), "key" | "value")
            }) || row.primary_key()[0] != key
                || !expected.contains(&(key, value))
                || !seen.insert(key)
            {
                return Err(JournalError::Invariant(
                    "Storage restore Journal identity projection differs",
                ));
            }
        }
        if seen.len() != expected.len() {
            return Err(JournalError::Invariant(
                "Storage restore Journal identity rows are incomplete",
            ));
        }
        Ok(())
    }

    /// Produce the exact identity through the normal fresh Journal INSERT
    /// producer, then compare the complete audited rows including fingerprints.
    /// The fresh Journal must be empty; any unsupported archive family is
    /// rejected by `validate_fresh_storage_identity_rows` before writes.
    pub fn restore_fresh_storage_identity_rows(
        &mut self,
        space: &SpaceId,
        device: &DeviceId,
        rows: &[JournalStoredRow],
    ) -> Result<()> {
        Self::validate_fresh_storage_identity_rows(rows, space, device)?;
        let max = self.max_storage_entries;
        let bounds = TreeRestoreInventoryLimits {
            max_rows: max,
            max_logical_bytes: (max as u64).saturating_mul(1024),
        };
        if !self.storage_inventory(space, max, bounds)?.rows().is_empty() {
            return Err(JournalError::Invariant(
                "Storage restore requires an empty fresh Journal",
            ));
        }
        self.initialize_storage(space, device)?;
        if self.storage_inventory(space, max, bounds)?.rows() != rows {
            return Err(JournalError::Invariant(
                "Storage restored Journal identity rows differ from archive",
            ));
        }
        Ok(())
    }

    fn initialize_identity(&mut self, space: &SpaceId, identity: &[(&str, &str)]) -> Result<()> {
        self.read_view().initialize_identity_shared(self.max_storage_entries,None,space,identity)
    }

    pub fn current(&self, space: &SpaceId) -> Result<Option<Manifest>> {
        self.read_view().current(space)
    }

    pub fn operations(&self, space: &SpaceId) -> Result<Vec<Operation>> {
        self.read_view().operations(space)
    }

    pub fn snapshots(&self, space: &SpaceId) -> Result<Vec<(SnapshotId, String)>> {
        let mut statement = self.connection.prepare(
            "SELECT snapshot_id,state FROM snapshots WHERE space_id=?1
             AND snapshot_id NOT IN (SELECT snapshot_id FROM snapshot_prunings)
             ORDER BY created_at_ms, snapshot_id",
        )?;
        let rows = statement.query_map([space.as_str()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        rows.map(|row| {
            let (id, state) = row?;
            Ok((id.parse()?, state))
        })
        .collect()
    }

    pub fn retained_manifests(&self, space: &SpaceId) -> Result<Vec<Manifest>> {
        let mut statement = self.connection.prepare(
            "SELECT snapshot_id,manifest FROM snapshots WHERE space_id=?1
                AND snapshot_id NOT IN (SELECT snapshot_id FROM snapshot_prunings)",
        )?;
        let rows = statement.query_map([space.as_str()], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut manifests = Vec::new();
        for row in rows {
            let (root, json) = row?;
            let manifest: Manifest = serde_json::from_str(&json)?;
            if manifest.space_id != *space || manifest.root()?.as_str() != root {
                return Err(JournalError::Invariant("retained snapshot root mismatch"));
            }
            manifests.push(manifest);
        }
        Ok(manifests)
    }

    pub fn snapshot(&self, space: &SpaceId, root: &SnapshotId) -> Result<Manifest> {
        self.read_view().snapshot(space, root)
    }

    pub fn publication(&self, id: &EntryId) -> Result<Publication> {
        self.read_view().publication(id)
    }

    pub fn outstanding_publications(&self, space: &SpaceId) -> Result<Vec<Publication>> {
        let mut statement = self.connection.prepare(
            "SELECT transaction_id FROM publications WHERE space_id=?1 AND (state!='committed' OR cleaned=0)",
        )?;
        let ids: Vec<String> = statement
            .query_map([space.as_str()], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        ids.into_iter()
            .map(|id| self.publication(&id.parse()?))
            .collect()
    }

    pub fn begin_publication(&mut self, intent: &PublicationIntent) -> Result<()> {
        if intent.remote.is_some() {
            return Err(JournalError::Invariant(
                "remote publication requires distinct native admission",
            ));
        }
        if intent.completion.is_some() {
            return self.begin_admitted_publication(intent);
        }
        self.require_no_tree_restore(&intent.space_id, limits::MAX_ENTRIES)?;
        intent.validate()?;
        let baseline = self.snapshot(&intent.space_id, &intent.baseline_root)?;
        let expected = baseline
            .entries
            .values()
            .find(|entry| entry.path == intent.requested_path);
        if expected != intent.requested_baseline.as_ref()
            || baseline.entries.contains_key(&intent.entry_id)
        {
            return Err(JournalError::Invariant(
                "publication baseline/identity mismatch",
            ));
        }
        if let Some(root) = &intent.source_snapshot {
            let source = self.snapshot(&intent.space_id, root)?;
            if !source
                .entries
                .values()
                .any(|entry| entry.content.as_ref() == Some(&intent.content))
            {
                return Err(JournalError::Invariant(
                    "restore content is not in source snapshot",
                ));
            }
        }
        if intent.requested_baseline.is_some() && intent.target_path == intent.requested_path {
            return Err(JournalError::Invariant(
                "publication must not target an occupied baseline path",
            ));
        }
        let json = serde_json::to_string(intent)?;
        if json.len() > MAX_OPERATION_BYTES {
            return Err(JournalError::Invariant("publication resource limit"));
        }
        let tx = self.connection.transaction()?;
        let root: String = tx.query_row(
            "SELECT snapshot_id FROM current_manifests WHERE space_id=?1",
            [intent.space_id.as_str()],
            |r| r.get(0),
        )?;
        if root != intent.baseline_root.as_str() {
            return Err(JournalError::Invariant("publication baseline changed"));
        }
        tx.execute(
            "INSERT INTO publications VALUES (?1,?2,?3,?4,'preparing',NULL,0)",
            params![
                intent.transaction_id.as_str(),
                intent.space_id.as_str(),
                json,
                ContentId::hash(json.as_bytes()).as_str()
            ],
        )?;
        for chunk in &intent.content.chunks {
            tx.execute(
                "INSERT OR IGNORE INTO publication_objects VALUES (?1,?2)",
                params![intent.transaction_id.as_str(), chunk.content_id.as_str()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn advance_publication(
        &mut self,
        id: &EntryId,
        expected: PublicationState,
        next: PublicationState,
    ) -> Result<()> {
        if self.publication(id)?.intent.completion.is_some() {
            return self.advance_admitted_publication(id, expected, next);
        }
        if !matches!(
            (expected, next),
            (PublicationState::Preparing, PublicationState::Ready)
                | (PublicationState::Ready, PublicationState::Published)
        ) {
            return Err(JournalError::Invariant("illegal publication transition"));
        }
        if self.connection.execute(
            "UPDATE publications SET state=?1 WHERE transaction_id=?2 AND state=?3",
            params![next.as_str(), id.as_str(), expected.as_str()],
        )? != 1
        {
            return Err(JournalError::Invariant("publication stage changed"));
        }
        Ok(())
    }

    pub fn retarget_publication(&mut self, id: &EntryId, path: PortablePath) -> Result<()> {
        if self.publication(id)?.intent.completion.is_some() {
            return self.retarget_admitted_publication(id, path);
        }
        let publication = self.publication(id)?;
        if publication.state == PublicationState::Committed
            || path == publication.intent.target_path
            || path == publication.intent.requested_path
        {
            return Err(JournalError::Invariant(
                "cannot retarget committed or unchanged publication",
            ));
        }
        let mut intent = publication.intent;
        intent.target_path = path;
        intent.attempt += 1;
        intent.validate()?;
        let json = serde_json::to_string(&intent)?;
        if self.connection.execute(
            "UPDATE publications SET intent=?1,intent_hash=?2,state='preparing'
             WHERE transaction_id=?3 AND state=?4",
            params![
                json,
                ContentId::hash(json.as_bytes()).as_str(),
                id.as_str(),
                publication.state.as_str()
            ],
        )? != 1
        {
            return Err(JournalError::Invariant("publication stage changed"));
        }
        Ok(())
    }

    pub fn mark_publication_cleaned(&mut self, id: &EntryId) -> Result<()> {
        if self.publication(id)?.intent.completion.is_some() {
            return self.clean_admitted_publication(id);
        }
        if self.connection.execute(
            "UPDATE publications SET cleaned=1 WHERE transaction_id=?1 AND state='committed'",
            [id.as_str()],
        )? != 1
        {
            return Err(JournalError::Invariant(
                "cannot clean uncommitted publication",
            ));
        }
        Ok(())
    }

    pub fn mutation(&self, id: &EntryId) -> Result<Mutation> {
        self.read_view().mutation(id)
    }

    pub fn mutations(&self, space: &SpaceId) -> Result<Vec<Mutation>> {
        self.read_view().mutations(space)
    }

    pub fn outstanding_mutations(&self, space: &SpaceId) -> Result<Vec<Mutation>> {
        let mut statement = self.connection.prepare(
            "SELECT transaction_id FROM mutations WHERE space_id=?1 AND state IN ('prepared','executing','quarantined','moved','replaced')",
        )?;
        let ids: Vec<String> = statement
            .query_map([space.as_str()], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        ids.into_iter()
            .map(|id| self.mutation(&id.parse()?))
            .collect()
    }

    pub fn verify_mutation_references(&self, id: &EntryId) -> Result<()> {
        self.read_view().verify_mutation_references(id)
    }

    pub fn begin_mutation(&mut self, intent: &MutationIntent) -> Result<()> {
        self.require_no_tree_restore(&intent.space_id, limits::MAX_ENTRIES)?;
        intent.validate()?;
        let baseline = self.snapshot(&intent.space_id, &intent.baseline_root)?;
        if baseline.entries.get(&intent.baseline_entry.entry_id) != Some(&intent.baseline_entry) {
            return Err(JournalError::Invariant("mutation baseline entry mismatch"));
        }
        if let MutationAction::Move { destination, .. } = &intent.action {
            if baseline
                .entries
                .values()
                .any(|entry| entry.path.collision_key() == destination.collision_key())
            {
                return Err(JournalError::Invariant(
                    "mutation move destination occupied",
                ));
            }
            // Reject noncanonical/missing indexed parents before any OS rename.
            let mut moved = baseline.clone();
            moved
                .entries
                .get_mut(&intent.baseline_entry.entry_id)
                .ok_or(JournalError::Invariant("missing move baseline entry"))?
                .path = destination.clone();
            moved.validate()?;
        }
        let json = serde_json::to_string(intent)?;
        if json.len() > MAX_OPERATION_BYTES {
            return Err(JournalError::Invariant("mutation resource limit"));
        }
        let tx = self.connection.transaction()?;
        let root: String = tx.query_row(
            "SELECT snapshot_id FROM current_manifests WHERE space_id=?1",
            [intent.space_id.as_str()],
            |r| r.get(0),
        )?;
        if root != intent.baseline_root.as_str() {
            return Err(JournalError::Invariant("mutation baseline changed"));
        }
        tx.execute(
            "INSERT INTO mutations (transaction_id,space_id,baseline_root,intent,intent_hash,state) VALUES (?1,?2,?3,?4,?5,'prepared')",
            params![
                intent.transaction_id.as_str(),
                intent.space_id.as_str(),
                intent.baseline_root.as_str(),
                json,
                ContentId::hash(json.as_bytes()).as_str()
            ],
        )?;
        for content in std::iter::once(
            intent
                .baseline_entry
                .content
                .as_ref()
                .ok_or(JournalError::Invariant("mutation baseline content missing"))?,
        )
        .chain(match &intent.action {
            MutationAction::Replace { content } => Some(content),
            _ => None,
        }) {
            for chunk in &content.chunks {
                tx.execute(
                    "INSERT OR IGNORE INTO mutation_objects VALUES (?1,?2)",
                    params![intent.transaction_id.as_str(), chunk.content_id.as_str()],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn cancel_mutation(&mut self, space: &SpaceId, id: &EntryId) -> Result<()> {
        let mutation = self.mutation(id)?;
        if mutation.intent.space_id != *space {
            return Err(JournalError::Invariant("mutation belongs to another space"));
        }
        if mutation.state == MutationState::Cancelled {
            return Ok(());
        }
        let tx = self.connection.transaction()?;
        if tx.execute(
            "UPDATE mutations SET state='cancelled' WHERE transaction_id=?1 AND state='prepared'",
            [id.as_str()],
        )? != 1
        {
            return Err(JournalError::Invariant("mutation state changed"));
        }
        tx.execute(
            "DELETE FROM mutation_objects WHERE transaction_id=?1",
            [id.as_str()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn start_delete(
        &mut self,
        space: &SpaceId,
        id: &EntryId,
        execution: &DeleteExecution,
    ) -> Result<()> {
        self.start_file_mutation(space, id, execution, "delete")
    }

    pub fn start_move(
        &mut self,
        space: &SpaceId,
        id: &EntryId,
        execution: &MutationExecution,
    ) -> Result<()> {
        self.start_file_mutation(space, id, execution, "move")
    }

    pub fn start_replace(
        &mut self,
        space: &SpaceId,
        id: &EntryId,
        execution: &MutationExecution,
    ) -> Result<()> {
        self.start_file_mutation(space, id, execution, "replace")
    }

    fn start_file_mutation(
        &mut self,
        space: &SpaceId,
        id: &EntryId,
        execution: &MutationExecution,
        action: &str,
    ) -> Result<()> {
        let mutation = self.mutation(id)?;
        self.verify_mutation_references(id)?;
        if mutation.intent.space_id != *space
            || mutation.state != MutationState::Prepared
            || !matches!(
                (action, &mutation.intent.action),
                ("delete", MutationAction::Delete)
                    | ("move", MutationAction::Move { .. })
                    | ("replace", MutationAction::Replace { .. })
            )
            || execution.payload_identity.is_some() != (action == "replace")
        {
            return Err(JournalError::Invariant(
                "only a matching prepared file mutation can execute",
            ));
        }
        if let MutationAction::Move { destination, .. } = &mutation.intent.action {
            let mut baseline = self.snapshot(space, &mutation.intent.baseline_root)?;
            baseline
                .entries
                .get_mut(&mutation.intent.baseline_entry.entry_id)
                .ok_or(JournalError::Invariant("missing move baseline entry"))?
                .path = destination.clone();
            baseline.validate()?;
        }
        let json = serde_json::to_string(execution)?;
        let tx = self.connection.transaction()?;
        let root: String = tx.query_row(
            "SELECT snapshot_id FROM current_manifests WHERE space_id=?1",
            [space.as_str()],
            |r| r.get(0),
        )?;
        if root != mutation.intent.baseline_root.as_str() {
            return Err(JournalError::Invariant("mutation baseline changed"));
        }
        if tx.execute(
            "UPDATE mutations SET state='executing',execution=?1,execution_hash=?2 WHERE transaction_id=?3 AND state='prepared'",
            params![json, ContentId::hash(json.as_bytes()).as_str(), id.as_str()],
        )? != 1 {
            return Err(JournalError::Invariant("mutation state changed"));
        }
        tx.commit()?;
        Ok(())
    }

    pub fn mark_delete_quarantined(&mut self, space: &SpaceId, id: &EntryId) -> Result<()> {
        self.mark_file_mutated(space, id, false)
    }

    pub fn mark_move_moved(&mut self, space: &SpaceId, id: &EntryId) -> Result<()> {
        self.mark_file_mutated(space, id, true)
    }

    pub fn mark_replace_quarantined(&mut self, space: &SpaceId, id: &EntryId) -> Result<()> {
        self.mark_replace_phase(
            space,
            id,
            MutationState::Executing,
            "executing",
            "quarantined",
        )
    }

    pub fn mark_replace_replaced(&mut self, space: &SpaceId, id: &EntryId) -> Result<()> {
        self.mark_replace_phase(
            space,
            id,
            MutationState::Quarantined,
            "quarantined",
            "replaced",
        )
    }

    fn mark_replace_phase(
        &mut self,
        space: &SpaceId,
        id: &EntryId,
        expected: MutationState,
        from: &str,
        to: &str,
    ) -> Result<()> {
        let mutation = self.mutation(id)?;
        self.verify_mutation_references(id)?;
        if mutation.intent.space_id != *space
            || mutation.state != expected
            || !matches!(mutation.intent.action, MutationAction::Replace { .. })
        {
            return Err(JournalError::Invariant("invalid Replace transition"));
        }
        if self.connection.execute(
            "UPDATE mutations SET state=?1 WHERE transaction_id=?2 AND state=?3",
            params![to, id.as_str(), from],
        )? != 1
        {
            return Err(JournalError::Invariant("mutation state changed"));
        }
        Ok(())
    }

    fn mark_file_mutated(&mut self, space: &SpaceId, id: &EntryId, moving: bool) -> Result<()> {
        let mutation = self.mutation(id)?;
        if mutation.intent.space_id != *space
            || mutation.state != MutationState::Executing
            || if moving {
                !matches!(mutation.intent.action, MutationAction::Move { .. })
            } else {
                mutation.intent.action != MutationAction::Delete
            }
        {
            return Err(JournalError::Invariant(
                "matching file mutation is not executing",
            ));
        }
        if self.connection.execute(
            "UPDATE mutations SET state=?1 WHERE transaction_id=?2 AND state='executing'",
            params![if moving { "moved" } else { "quarantined" }, id.as_str()],
        )? != 1
        {
            return Err(JournalError::Invariant("mutation state changed"));
        }
        Ok(())
    }

    pub fn protected_objects(&self) -> Result<Vec<ContentId>> {
        let mut statement = self.connection.prepare(
            "SELECT content_id FROM publication_objects UNION SELECT content_id FROM snapshot_objects
             UNION SELECT content_id FROM mutation_objects
             UNION SELECT content_id FROM read_lease_objects
             UNION SELECT content_id FROM reference_reservation_objects
             UNION SELECT content_id FROM conflict_resolution_native_history_objects
             UNION SELECT content_id FROM conflict_resolution_objects
             UNION SELECT content_id FROM remote_replace_objects
             UNION SELECT o.content_id FROM main.webdav_native_objects o
                LEFT JOIN main.webdav_native_cancellations c USING(transaction_id)
                WHERE c.transaction_id IS NULL
             UNION SELECT content_id FROM tree_restore_objects
             UNION SELECT content_id FROM tree_restore_original_objects
             ORDER BY content_id",
        )?;
        let ids: Vec<String> = statement
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        let mut protected = ids
            .into_iter()
            .map(|id| id.parse())
            .collect::<sync_extend_core_model::Result<std::collections::BTreeSet<ContentId>>>()?;
        protected.extend(native_history_retirement::effective_chunk_lengths(&self.connection)?.into_keys());
        protected.extend(history_reservation::original_reserved_content(
            &self.connection,
        )?);
        protected.extend(recovered_retention::active_pins(&self.connection)?);
        protected.extend(unix_recovered_retention::active_pins(&self.connection)?);
        Ok(protected.into_iter().collect())
    }

    pub fn check_storage_metadata_limit(&self, max_entries: usize) -> Result<()> {
        check_storage_metadata_limit_using_dav_read(
            &self.connection,
            max_entries,
            0,
            0,
            Some(&self.webdav_native_read_charges),
        )
    }

    pub fn cursor(&self, space: &SpaceId, device: &DeviceId) -> Result<u64> {
        cursor(&self.connection, space, device)
    }

    // Trusted local transport only. Authentication must precede this API in M2.
    pub fn receive(&mut self, op: &Operation) -> Result<ReceiveOutcome> {
        self.receive_inner(op, false, None)
    }

    /// Worktree-free storage still uses exact full inventory and receive projections.
    /// Current origin authentication and durable envelope retention precede this API.
    pub fn receive_storage(&mut self, op: &Operation) -> Result<ReceiveOutcome> {
        self.receive_inner(op, true, None)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn receive_archived_metadata(&mut self, op: &Operation, bounds: NodeInspectionBounds) -> Result<ReceiveOutcome> {
        if self.connection.path().is_some_and(|path| !path.is_empty()) {
            return Err(JournalError::Invariant("archived receive requires planning memory"));
        }
        bounds.validate()?;
        self.receive_inner(op, false, Some((bounds, true)))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn receive_original_metadata(&mut self, op: &Operation, bounds: NodeInspectionBounds) -> Result<ReceiveOutcome> {
        bounds.validate()?;
        self.receive_inner(op, false, Some((bounds, false)))
    }

    fn receive_inner(&mut self, op: &Operation, storage: bool, archived_planning: Option<(NodeInspectionBounds, bool)>) -> Result<ReceiveOutcome> {
        self.read_view().receive_shared(self.max_storage_entries,None,op,storage,archived_planning)
    }

    pub fn commit_local(
        &mut self,
        expected_root: Option<&SnapshotId>,
        manifest: &Manifest,
        operations: &[Operation],
        timestamp: u64,
    ) -> Result<SnapshotId> {
        self.commit_local_admitted(expected_root, manifest, operations, timestamp, None, None)
    }

    /// Commit optional local observations atomically with the exact visible tree.
    /// The caller establishes native evidence; this does not enable scan inference.
    pub fn commit_local_with_observations(
        &mut self,
        expected_root: Option<&SnapshotId>,
        manifest: &Manifest,
        operations: &[Operation],
        timestamp: u64,
        observations: &persisted_rename::RenameObservationMap,
        max_entries: usize,
    ) -> Result<SnapshotId> {
        self.commit_local_admitted(
            expected_root,
            manifest,
            operations,
            timestamp,
            Some((observations, max_entries)),
            None,
        )
    }

    pub fn commit_publication(
        &mut self,
        id: &EntryId,
        expected_root: &SnapshotId,
        manifest: &Manifest,
        operations: &[Operation],
        timestamp: u64,
    ) -> Result<SnapshotId> {
        if self.publication(id)?.intent.completion.is_some() {
            return self.commit_admitted_publication(
                id,
                expected_root,
                manifest,
                operations,
                timestamp,
            );
        }
        let publication = self.publication(id)?;
        let intent = &publication.intent;
        if publication.state != PublicationState::Published
            || intent.space_id != manifest.space_id
            || manifest.entries.get(&intent.entry_id).is_none_or(|entry| {
                entry.path != intent.target_path || entry.content.as_ref() != Some(&intent.content)
            })
            || !operations.iter().any(|op| {
                matches!(&op.payload.change, Change::Put { entry }
                if entry.entry_id == intent.entry_id && entry.path == intent.target_path
                    && entry.content.as_ref() == Some(&intent.content))
            })
        {
            return Err(JournalError::Invariant(
                "publication completion does not contain intended content",
            ));
        }
        self.commit_local_inner(
            Some(expected_root),
            manifest,
            operations,
            timestamp,
            Completion::Publication(id),
        )
    }

    pub fn commit_delete(
        &mut self,
        id: &EntryId,
        manifest: &Manifest,
        operation: &Operation,
        timestamp: u64,
    ) -> Result<SnapshotId> {
        let mutation = self.mutation(id)?;
        self.verify_mutation_references(id)?;
        let intent = &mutation.intent;
        if mutation.state != MutationState::Quarantined
            || intent.action != MutationAction::Delete
            || operation.payload.space_id != intent.space_id
            || operation.payload.change
                != (Change::Delete {
                    entry_id: intent.baseline_entry.entry_id.clone(),
                })
        {
            return Err(JournalError::Invariant("invalid delete completion"));
        }
        let mut expected = self.snapshot(&intent.space_id, &intent.baseline_root)?;
        expected.entries.remove(&intent.baseline_entry.entry_id);
        expected.tombstones.insert(
            intent.baseline_entry.entry_id.clone(),
            operation.op_id.clone(),
        );
        expected.version_vector.observe(
            operation.payload.origin_device_id.clone(),
            operation.payload.origin_seq,
        );
        if &expected != manifest {
            return Err(JournalError::Invariant(
                "delete completion changed unrelated baseline entries",
            ));
        }
        self.commit_local_inner(
            Some(&intent.baseline_root),
            manifest,
            std::slice::from_ref(operation),
            timestamp,
            Completion::Mutation(id),
        )
    }

    pub fn commit_move(
        &mut self,
        id: &EntryId,
        manifest: &Manifest,
        operation: &Operation,
        timestamp: u64,
    ) -> Result<SnapshotId> {
        let mutation = self.mutation(id)?;
        self.verify_mutation_references(id)?;
        let intent = &mutation.intent;
        let MutationAction::Move { destination, .. } = &intent.action else {
            return Err(JournalError::Invariant(
                "move completion requires Move action",
            ));
        };
        if mutation.state != MutationState::Moved
            || operation.payload.space_id != intent.space_id
            || operation.payload.change
                != (Change::Rename {
                    entry_id: intent.baseline_entry.entry_id.clone(),
                    path: destination.clone(),
                })
        {
            return Err(JournalError::Invariant("invalid move completion"));
        }
        let mut expected = self.snapshot(&intent.space_id, &intent.baseline_root)?;
        expected
            .entries
            .get_mut(&intent.baseline_entry.entry_id)
            .ok_or(JournalError::Invariant("missing move baseline entry"))?
            .path = destination.clone();
        expected.version_vector.observe(
            operation.payload.origin_device_id.clone(),
            operation.payload.origin_seq,
        );
        if &expected != manifest {
            return Err(JournalError::Invariant(
                "move completion changed unrelated baseline entries",
            ));
        }
        self.commit_local_inner(
            Some(&intent.baseline_root),
            manifest,
            std::slice::from_ref(operation),
            timestamp,
            Completion::Mutation(id),
        )
    }

    pub fn commit_replace(
        &mut self,
        id: &EntryId,
        manifest: &Manifest,
        operation: &Operation,
        timestamp: u64,
    ) -> Result<SnapshotId> {
        let mutation = self.mutation(id)?;
        self.verify_mutation_references(id)?;
        let intent = &mutation.intent;
        let MutationAction::Replace { content } = &intent.action else {
            return Err(JournalError::Invariant(
                "replace completion requires Replace action",
            ));
        };
        let mut entry = intent.baseline_entry.clone();
        entry.content = Some(content.clone());
        if mutation.state != MutationState::Replaced
            || operation.payload.space_id != intent.space_id
            || operation.payload.change
                != (Change::Put {
                    entry: entry.clone(),
                })
        {
            return Err(JournalError::Invariant("invalid replace completion"));
        }
        let mut expected = self.snapshot(&intent.space_id, &intent.baseline_root)?;
        expected.entries.insert(entry.entry_id.clone(), entry);
        expected.version_vector.observe(
            operation.payload.origin_device_id.clone(),
            operation.payload.origin_seq,
        );
        if &expected != manifest {
            return Err(JournalError::Invariant(
                "replace completion changed unrelated baseline entries",
            ));
        }
        self.commit_local_inner(
            Some(&intent.baseline_root),
            manifest,
            std::slice::from_ref(operation),
            timestamp,
            Completion::Mutation(id),
        )
    }

    fn commit_local_admitted(
        &mut self,
        expected_root: Option<&SnapshotId>,
        manifest: &Manifest,
        operations: &[Operation],
        timestamp: u64,
        observations: Option<(&persisted_rename::RenameObservationMap, usize)>,
        original_retention: Option<&deletion_retention::original_commit::OriginalCommitRetention>,
    ) -> Result<SnapshotId> {
        sql_integer(timestamp)?;
        manifest.validate()?;
        if operations.len() > limits::MAX_ENTRIES {
            return Err(JournalError::Invariant(
                "local commit operation count limit",
            ));
        }
        let bounds = match observations {
            Some((_, max)) => self.writer_capacity_limits(max)?,
            None => storage_policy::capacity_limits(self.max_storage_entries)?,
        };
        let mut chunk_visits = 0usize;
        for content in manifest
            .entries
            .values()
            .filter_map(|entry| entry.content.as_ref())
        {
            chunk_visits = chunk_visits
                .checked_add(content.chunks.len())
                .ok_or(JournalError::Invariant("local commit chunk count overflow"))?;
            if chunk_visits > limits::MAX_CHUNKS {
                return Err(JournalError::Invariant("local commit chunk count limit"));
            }
        }
        let snapshot_json = serde_json::to_string(manifest)?;
        if snapshot_json.len() > MAX_OPERATION_BYTES {
            return Err(JournalError::Invariant("local commit snapshot byte limit"));
        }
        let mut operation_json = Vec::new();
        let mut input_bytes = snapshot_json.len() as u64;
        for op in operations {
            op.validate()?;
            sql_integer(op.payload.origin_seq)?;
            let json = serde_json::to_string(op)?;
            if json.len() > MAX_OPERATION_BYTES {
                return Err(JournalError::Invariant("local commit operation byte limit"));
            }
            input_bytes = input_bytes
                .checked_add(json.len() as u64)
                .ok_or(JournalError::Invariant("local commit input byte overflow"))?;
            if input_bytes > limits::MAX_ENTRIES as u64 * 1024 {
                return Err(JournalError::Invariant(
                    "local commit aggregate input byte limit",
                ));
            }
            operation_json.push(json);
        }
        let observation_bytes = observations
            .map(|(map, max)| {
                map.validate(manifest, max)?;
                rename_observation::serialize_observation(map)
            })
            .transpose()?;
        let observation_json = observation_bytes
            .as_deref()
            .map(std::str::from_utf8)
            .transpose()
            .map_err(|_| JournalError::Invariant("rename observation serialization"))?;
        let tx =
            Transaction::new_unchecked(&self.connection, rusqlite::TransactionBehavior::Immediate)?;
        let view = self.read_view();
        let before = view.audit_local_commit_capacity(&manifest.space_id, bounds)?;
        if let Some(retention) = original_retention {
            retention.verify_before(&manifest.space_id, &before.rows)?;
        }
        if observations.is_some() && view.state("worktree")?.is_none() {
            return Err(JournalError::Invariant(
                "observed commit requires initialized worktree",
            ));
        }
        let projection = storage_policy::local_commit::project(
            &before,
            storage_policy::local_commit::Input {
                expected_root,
                manifest,
                operations,
                operation_json: &operation_json,
                snapshot_json: &snapshot_json,
                timestamp,
                observation_json,
            },
        )?;
        let root = self.commit_history_sql(
            &tx,
            expected_root,
            manifest,
            operations,
            timestamp,
            Completion::None,
        )?;
        if let Some((map, max)) = observations {
            let json = observation_json
                .ok_or(JournalError::Invariant("local observation bytes missing"))?;
            tx.execute(
                "INSERT INTO rename_observations VALUES (?1,?2,?3,?4)",
                params![
                    map.scope.space_id.as_str(),
                    root.as_str(),
                    json,
                    ContentId::hash(json.as_bytes()).as_str()
                ],
            )?;
            rename_observation::audit_observation(&tx, &manifest.space_id, max)?;
        }
        let after = view.audit_local_commit_capacity(&manifest.space_id, bounds)?;
        projection.receipt(&after)?;
        if let Some(retention) = original_retention {
            retention.apply_in_transaction(self, &tx, manifest, &after)?;
        }
        tx.commit()?;
        if original_retention.is_none() {
            self.observe_after_current(&manifest.space_id, &root)?;
        }
        Ok(root)
    }

    fn commit_local_inner(
        &mut self,
        expected_root: Option<&SnapshotId>,
        manifest: &Manifest,
        operations: &[Operation],
        timestamp: u64,
        completion: Completion<'_>,
    ) -> Result<SnapshotId> {
        // Mandatory after-native completions retain their separate legacy contract.
        self.require_no_tree_restore(&manifest.space_id, limits::MAX_ENTRIES)?;
        sql_integer(timestamp)?;
        manifest.validate()?;
        self.require_unpruned_root(&manifest.root()?)?;
        let tx =
            Transaction::new_unchecked(&self.connection, rusqlite::TransactionBehavior::Deferred)?;
        let root = self.commit_history_sql(
            &tx,
            expected_root,
            manifest,
            operations,
            timestamp,
            completion,
        )?;
        tx.commit()?;
        self.observe_after_current(&manifest.space_id, &root)?;
        Ok(root)
    }

    fn commit_history_sql(&self, tx: &Transaction<'_>, expected_root: Option<&SnapshotId>,
        manifest: &Manifest, operations: &[Operation], timestamp: u64, completion: Completion<'_>) -> Result<SnapshotId> {
        commit_history_sql_shared(tx, expected_root, manifest, operations, timestamp, completion)
    }
    pub fn integrity_check(&self) -> Result<()> {
        let result: String = self
            .connection
            .pragma_query_value(None, "integrity_check", |r| r.get(0))?;
        if result != "ok" {
            return Err(JournalError::Invariant("SQLite integrity check failed"));
        }
        let mut foreign_keys = self.connection.prepare("PRAGMA foreign_key_check")?;
        if foreign_keys.query([])?.next()?.is_some() {
            return Err(JournalError::Invariant("SQLite foreign key check failed"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Completion<'a> {
    None,
    Publication(&'a EntryId),
    #[cfg(windows)]
    NativePublication(&'a EntryId),
    Mutation(&'a EntryId),
}

fn check_storage_metadata_limit(
    connection: &Connection,
    max_entries: usize,
    additional_rows: u64,
    additional_bytes: u64,
) -> Result<()> {
    // The original free writer entry never borrows an unrelated Journal cache.
    check_storage_metadata_limit_using_dav_read(
        connection,
        max_entries,
        additional_rows,
        additional_bytes,
        None,
    )
}

fn check_storage_metadata_limit_using_dav_read(
    connection: &Connection,
    max_entries: usize,
    additional_rows: u64,
    additional_bytes: u64,
    dav_read_cache: Option<&webdav_native::DavReadChargeCache>,
) -> Result<()> {
    let (rows, bytes) = storage_metadata_budget_usage_using_dav_read(connection, dav_read_cache)?;
    let max_bytes = (max_entries as u64)
        .checked_mul(1024)
        .ok_or(JournalError::Invariant("storage metadata budget overflow"))?;
    if rows
        .checked_add(additional_rows)
        .is_none_or(|n| n > max_entries as u64)
        || bytes
            .checked_add(additional_bytes)
            .is_none_or(|n| n > max_bytes)
    {
        return Err(JournalError::Invariant("storage metadata inventory limit"));
    }
    Ok(())
}

// Legacy admission accounting includes reservations, not just persisted values.
fn storage_metadata_budget_usage(connection: &Connection) -> Result<(u64, u64)> {
    storage_metadata_budget_usage_using_dav_read(connection, None)
}

fn storage_metadata_budget_usage_using_dav_read(
    connection: &Connection,
    dav_read_cache: Option<&webdav_native::DavReadChargeCache>,
) -> Result<(u64, u64)> {
    let (rows, bytes): (i64, i64) = connection.query_row(
        "SELECT
            (SELECT count(*) FROM snapshots) + (SELECT count(*) FROM mutations)
            + (SELECT count(*) FROM publications) + (SELECT count(*) FROM snapshot_objects)
            + (SELECT count(*) FROM mutation_objects) + (SELECT count(*) FROM publication_objects)
            + (SELECT count(*) FROM cleanup_plans) + (SELECT count(*) FROM read_leases)
            + (SELECT count(*) FROM read_lease_objects) + (SELECT count(*) FROM snapshot_prunings)
            + (SELECT 2*count(*) FROM gc_marks) + (SELECT count(*) FROM gc_cancellations)
            + (SELECT count(*) FROM gc_clock) + (SELECT count(*) FROM gc_authorizations)
            + (SELECT count(*) FROM gc_revocations) + (SELECT 2*count(*) FROM gc_executions)
            + (SELECT count(*) FROM gc_quarantines) + (SELECT 2*count(*) FROM gc_disposals)
            + (SELECT count(*) FROM reference_reservations)
            + max((SELECT count(*) FROM reference_reservations),
                (SELECT count(*) FROM reference_snapshot_handoffs)
                + (SELECT count(*) FROM storage_page_handoffs)
                + (SELECT count(*) FROM storage_snapshot_handoffs))
            + (SELECT count(*) FROM reference_reservation_objects)
            + (SELECT count(*) FROM rename_observations)
            + (SELECT count(*) FROM original_operation_provenance)
            + (SELECT count(*) FROM original_disposals)
            + max((SELECT count(*) FROM original_disposals),
                (SELECT count(*) FROM original_disposal_completions))
            + (SELECT count(*) FROM operations) + (SELECT count(*) FROM receive_cursors)
            + (SELECT count(*) FROM current_manifests)
            + (SELECT count(*) FROM tree_restore_native_reservations)
            + (SELECT count(*) FROM tree_restore_execution_intents)
            + (SELECT count(*) FROM tree_restore_execution_step_intents)
            + (SELECT count(*) FROM tree_restore_execution_records)
            + (SELECT count(*) FROM tree_restore_owner_intents)
            + (SELECT count(*) FROM tree_restore_owner_records)
            + (SELECT count(*) FROM tree_restore_disposition_reservations)
            + (SELECT count(*) FROM tree_restore_disposition_intents)
            + (SELECT count(*) FROM tree_restore_disposition_records)
            + (SELECT count(*) FROM tree_restore_coordinator_admissions)
            + (SELECT count(*) FROM tree_restore_protocol_descriptions)
            + (SELECT count(*) FROM tree_restore_protocol_records)
            + (SELECT count(*) FROM tree_native_capacity_admissions)
            + (SELECT count(*) FROM tree_native_action_headers)
            + (SELECT count(*) FROM tree_native_action_records)
            + (SELECT count(*) FROM tree_native_future_admissions)
            + (SELECT count(*) FROM tree_native_future_generations)
            + (SELECT coalesce(sum(future_rows),0) FROM tree_native_future_admissions)
            + (SELECT count(*) FROM tree_restore_final_descriptions)
            + (SELECT count(*) FROM tree_restore_retained_descriptions)
            + max((SELECT coalesce(sum(reserved_rows),0) FROM tree_restore_original_reservations),
                (SELECT count(*) FROM tree_restore_original_reservations)
                + (SELECT count(*) FROM tree_restore_original_owners)
                + (SELECT count(*) FROM tree_restore_original_objects))
            + max((SELECT coalesce(sum(reserved_rows),0) FROM tree_restore_histories),
                (SELECT count(*) FROM tree_restore_histories))
            + max((SELECT coalesce(sum(reserved_rows),0) FROM tree_restore_preparations),
                (SELECT count(*) FROM tree_restore_preparations)
                + (SELECT 3*count(*) FROM tree_restore_steps)
                + (SELECT count(*) FROM tree_restore_objects)
                + (SELECT count(*) FROM tree_restore_cancellations)),
            (SELECT coalesce(sum(length(CAST(manifest AS BLOB))),0) FROM snapshots)
            + (SELECT coalesce(sum(length(CAST(intent AS BLOB))
                + coalesce(length(CAST(execution AS BLOB)),0)),0) FROM mutations)
            + (SELECT coalesce(sum(length(CAST(intent AS BLOB))),0) FROM publications)
            + (SELECT coalesce(sum(length(CAST(intent AS BLOB))),0) FROM cleanup_plans)
            + (SELECT coalesce(sum(length(CAST(intent AS BLOB))),0) FROM read_leases)
            + (SELECT coalesce(sum(length(CAST(intent AS BLOB))),0) FROM snapshot_prunings)
            + (SELECT coalesce(sum(length(CAST(intent AS BLOB))),0) FROM gc_marks)
            + (SELECT coalesce(sum(length(CAST(intent AS BLOB))),0) FROM gc_authorizations)
            + (SELECT coalesce(sum(length(CAST(intent AS BLOB))),0) FROM gc_executions)
            + (SELECT coalesce(sum(length(CAST(intent AS BLOB))),0) FROM gc_quarantines)
            + (SELECT coalesce(sum(length(CAST(intent AS BLOB))),0) FROM gc_disposals)
            + (SELECT coalesce(sum(length(CAST(intent AS BLOB))+4096),0)
                FROM reference_reservations)
            + (SELECT coalesce(sum(length(CAST(observation AS BLOB))),0)
                FROM rename_observations)
            + (SELECT coalesce(sum(length(CAST(space_id AS BLOB))+length(CAST(origin_device_id AS BLOB))+8
                +length(CAST(op_id AS BLOB))+length(CAST(proof_hash AS BLOB))+length(CAST(proof AS BLOB))),0)
                FROM original_operation_provenance)
            + (SELECT coalesce(sum(length(CAST(intent AS BLOB))+4096),0)
                FROM original_disposals)
            + (SELECT coalesce(sum(length(CAST(payload AS BLOB))+180),0) FROM operations)
            + (SELECT 104*count(*) FROM receive_cursors)
            + (SELECT 96*count(*) FROM current_manifests)
            + (SELECT 124*count(*) FROM snapshots)
            + (SELECT 128*count(*) FROM snapshot_objects)
            + (SELECT coalesce(sum(length(CAST(intent AS BLOB))+384),0)
                FROM tree_restore_native_reservations)
            + (SELECT coalesce(sum(length(CAST(intent AS BLOB))+480),0)
                FROM tree_restore_execution_intents)
            + (SELECT coalesce(sum(length(CAST(intent AS BLOB))+168),0)
                FROM tree_restore_execution_step_intents)
            + (SELECT coalesce(sum(length(CAST(record AS BLOB))+312),0)
                FROM tree_restore_execution_records)
            + (SELECT coalesce(sum(length(CAST(intent AS BLOB))+400),0)
                FROM tree_restore_owner_intents)
            + (SELECT coalesce(sum(length(CAST(record AS BLOB))+272),0)
                FROM tree_restore_owner_records)
            + (SELECT coalesce(sum(length(CAST(request AS BLOB))+288),0)
                FROM tree_restore_disposition_reservations)
            + (SELECT coalesce(sum(length(CAST(intent AS BLOB))+336),0)
                FROM tree_restore_disposition_intents)
            + (SELECT coalesce(sum(length(CAST(record AS BLOB))+312),0)
                FROM tree_restore_disposition_records)
            + (SELECT coalesce(sum(length(CAST(request AS BLOB))+552),0)
                FROM tree_restore_coordinator_admissions)
            + (SELECT coalesce(sum(length(CAST(request AS BLOB))+232),0)
                FROM tree_restore_protocol_descriptions)
            + (SELECT coalesce(sum(length(CAST(record AS BLOB))+368),0)
                FROM tree_restore_protocol_records)
            + (SELECT coalesce(sum(length(CAST(request AS BLOB))+length(CAST(capacity AS BLOB))+576),0)
                FROM tree_native_capacity_admissions)
            + (SELECT coalesce(sum(length(CAST(request AS BLOB))+456),0)
                FROM tree_native_action_headers)
            + (SELECT coalesce(sum(length(CAST(record AS BLOB))+472),0)
                FROM tree_native_action_records)
            + (SELECT coalesce(sum(length(CAST(request AS BLOB))+length(CAST(capacity AS BLOB))+752+future_bytes),0)
                FROM tree_native_future_admissions)
            + (SELECT coalesce(sum(136+length(CAST(purpose AS BLOB))),0)
                FROM tree_native_future_generations)
            + (SELECT coalesce(sum(length(CAST(request AS BLOB))+length(CAST(intent AS BLOB))+696),0)
                FROM tree_restore_final_descriptions)
            + (SELECT coalesce(sum(length(CAST(description AS BLOB))+488),0)
                FROM tree_restore_retained_descriptions)
            + max((SELECT coalesce(sum(reserved_bytes),0) FROM tree_restore_original_reservations),
                (SELECT coalesce(sum(length(CAST(request AS BLOB))+304),0)
                    FROM tree_restore_original_reservations)
                + (SELECT coalesce(sum(length(CAST(intent AS BLOB))+264),0)
                    FROM tree_restore_original_owners)
                + (SELECT 144*count(*) FROM tree_restore_original_objects))
            + max((SELECT coalesce(sum(reserved_bytes),0) FROM tree_restore_histories),
                (SELECT coalesce(sum(length(CAST(intent AS BLOB))+392),0) FROM tree_restore_histories))
            + max((SELECT coalesce(sum(reserved_bytes),0) FROM tree_restore_preparations),
                (SELECT coalesce(sum(length(CAST(intent AS BLOB))),0)
                    FROM tree_restore_preparations)
                + max((SELECT 4096*count(*) FROM tree_restore_preparations),
                    (SELECT coalesce(sum(length(CAST(intent_hash AS BLOB))),0)
                        FROM tree_restore_cancellations))
                + (SELECT coalesce(sum(length(CAST(step AS BLOB))+4096),0) FROM tree_restore_steps)
                + (SELECT coalesce(sum(length(CAST(content_id AS BLOB))+64),0) FROM tree_restore_objects))",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if rows < 0 || bytes < 0 {
        return Err(JournalError::Invariant("storage metadata inventory limit"));
    }
    let specs = native_publication::schema::TABLES;
    let tables = storage_inventory::reader::preflight(
        connection,
        specs,
        sync_extend_core_model::limits::MAX_ENTRIES,
        sync_extend_core_model::limits::MAX_ENTRIES as u64 * 1024,
    )?;
    let actual_rows: u64 = tables
        .iter()
        .filter(|table| table.table == "native_publication_headers")
        .map(|table| table.rows)
        .sum();
    let actual_bytes: u64 = tables
        .iter()
        .filter(|table| table.table == "native_publication_headers")
        .map(|table| table.logical_bytes)
        .sum();
    let (reserved_rows, reserved_bytes): (u64, u64) = connection.query_row(
        "SELECT coalesce(sum(reserved_rows),0),coalesce(sum(reserved_bytes),0) FROM native_publication_headers",
        [], |row| Ok((row.get::<_,i64>(0)? as u64, row.get::<_,i64>(1)? as u64)),
    )?;
    let (rename_rows, rename_bytes) = remote_rename::metadata_budget(connection)?;
    let (delete_rows, delete_bytes) = remote_delete::metadata_budget(connection)?;
    let (replace_rows, replace_bytes) = remote_replace::metadata_budget(connection)?;
    let (retention_rows, retention_bytes) = deletion_retention::metadata_budget(connection)?;
    let maintenance_version:u32=connection.pragma_query_value(None,"user_version",|r|r.get(0))?;
    let maintenance=if maintenance_version>=77 {storage_inventory::reader::preflight(connection,native_history_retirement::schema::TABLES,
        sync_extend_core_model::limits::MAX_ENTRIES,sync_extend_core_model::limits::MAX_ENTRIES as u64*1024)?}else{Vec::new()};
    let maintenance_rows=maintenance.iter().try_fold(0u64,|n,t|storage_inventory::reader::add(n,t.rows))?;
    let maintenance_bytes=maintenance.iter().try_fold(0u64,|n,t|storage_inventory::reader::add(n,t.logical_bytes))?;
    let (conflict_rows, conflict_bytes) = conflict_resolution::metadata_budget(connection)?;
    let dav_tables = storage_inventory::reader::preflight(
        connection,
        webdav_native::schema::TABLES,
        sync_extend_core_model::limits::MAX_ENTRIES,
        sync_extend_core_model::limits::MAX_ENTRIES as u64 * 1024,
    )?;
    let execution_tables = storage_inventory::reader::preflight(
        connection,
        webdav_native::execution_schema::TABLES,
        sync_extend_core_model::limits::MAX_ENTRIES,
        sync_extend_core_model::limits::MAX_ENTRIES as u64 * 1024,
    )?;
    let mut dav_tables = dav_tables;
    dav_tables.extend(execution_tables);
    dav_tables.extend(storage_inventory::reader::preflight(
        connection,
        webdav_native::receipt_schema::TABLES,
        sync_extend_core_model::limits::MAX_ENTRIES,
        sync_extend_core_model::limits::MAX_ENTRIES as u64 * 1024,
    )?);
    let dav_charges = match dav_read_cache {
        Some(cache) => cache.charges(connection)?,
        None => {
            let dav_read = webdav_native::VerifiedDavReadAudit::read(connection)?;
            dav_read.charges(connection)?
        }
    };
    let cancellation = dav_charges.cancellation();
    let records = dav_charges.execution();
    let internal = dav_charges.internal();
    let execution = tree_storage_capacity::TreeStorageCharge {
        rows: storage_inventory::reader::add(records.rows, internal.rows)?,
        logical_bytes: storage_inventory::reader::add(
            records.logical_bytes,
            internal.logical_bytes,
        )?,
    };
    let dav_future = tree_storage_capacity::TreeStorageCharge {
        rows: storage_inventory::reader::add(cancellation.rows, execution.rows)?,
        logical_bytes: storage_inventory::reader::add(
            cancellation.logical_bytes,
            execution.logical_bytes,
        )?,
    };
    let dav_rows = dav_tables.iter().try_fold(dav_future.rows, |sum, table| {
        storage_inventory::reader::add(sum, table.rows)
    })?;
    let dav_bytes = dav_tables
        .iter()
        .try_fold(dav_future.logical_bytes, |sum, table| {
            storage_inventory::reader::add(sum, table.logical_bytes)
        })?;
    let original_history = history_reservation::original_reservation_legacy_charge(connection)?;
    let unix_retirement = storage_retirement_unix::metadata_budget(connection)?;
    let unix_native_retirement = storage_retirement_unix::native::metadata_budget(connection)?;
    Ok((
        (rows as u64)
            .checked_add(actual_rows)
            .and_then(|n| n.checked_add(reserved_rows))
            .and_then(|n| n.checked_add(rename_rows))
            .and_then(|n| n.checked_add(delete_rows))
            .and_then(|n| n.checked_add(replace_rows))
            .and_then(|n| n.checked_add(retention_rows))
            .and_then(|n|n.checked_add(maintenance_rows))
            .and_then(|n| n.checked_add(conflict_rows))
            .and_then(|n| n.checked_add(dav_rows))
            .and_then(|n| n.checked_add(original_history.rows))
            .and_then(|n| n.checked_add(unix_retirement.rows))
            .and_then(|n| n.checked_add(unix_native_retirement.rows))
            .ok_or(JournalError::Invariant("native budget row overflow"))?,
        (bytes as u64)
            .checked_add(actual_bytes)
            .and_then(|n| n.checked_add(reserved_bytes))
            .and_then(|n| n.checked_add(rename_bytes))
            .and_then(|n| n.checked_add(delete_bytes))
            .and_then(|n| n.checked_add(replace_bytes))
            .and_then(|n| n.checked_add(retention_bytes))
            .and_then(|n|n.checked_add(maintenance_bytes))
            .and_then(|n| n.checked_add(conflict_bytes))
            .and_then(|n| n.checked_add(dav_bytes))
            .and_then(|n| n.checked_add(original_history.logical_bytes))
            .and_then(|n| n.checked_add(unix_retirement.logical_bytes))
            .and_then(|n| n.checked_add(unix_native_retirement.logical_bytes))
            .ok_or(JournalError::Invariant("native budget byte overflow"))?,
    ))
}

fn pin_snapshot(tx: &Transaction<'_>, root: &str, manifest: &Manifest) -> Result<()> {
    for entry in manifest.entries.values() {
        if let Some(content) = &entry.content {
            for chunk in &content.chunks {
                tx.execute(
                    "INSERT OR IGNORE INTO snapshot_objects VALUES (?1,?2)",
                    params![root, chunk.content_id.as_str()],
                )?;
            }
        }
    }
    Ok(())
}

fn cursor(connection: &Connection, space: &SpaceId, device: &DeviceId) -> Result<u64> {
    let value: i64 = connection
        .query_row(
            "SELECT contiguous_seq FROM receive_cursors WHERE space_id=?1 AND device_id=?2",
            params![space.as_str(), device.as_str()],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    u64::try_from(value).map_err(|_| JournalError::Invariant("negative sequence"))
}

fn set_cursor(tx: &Transaction<'_>, space: &SpaceId, device: &DeviceId, seq: u64) -> Result<()> {
    tx.execute(
        "INSERT INTO receive_cursors VALUES (?1,?2,?3)
         ON CONFLICT(space_id,device_id) DO UPDATE SET contiguous_seq=excluded.contiguous_seq",
        params![space.as_str(), device.as_str(), sql_integer(seq)?],
    )?;
    Ok(())
}

fn sql_integer(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| JournalError::Invariant("SQLite integer overflow"))
}

fn promote_pending(
    tx: &Transaction<'_>,
    projection: &storage_policy::receive::Projection,
) -> Result<()> {
    // The immutable prewrite plan bounds execution even if triggers undo progress.
    for step in projection.promotions() {
        if tx.execute(
            "UPDATE operations SET state='received' WHERE op_id=?1",
            [step.operation.as_str()],
        )? != 1
        {
            return Err(JournalError::Invariant(
                "projected pending operation changed",
            ));
        }
        set_cursor(tx, &step.space, &step.device, step.sequence)?;
    }
    Ok(())
}
mod portable_file_metadata;
mod publication;
pub use publication::{Publication, PublicationCompletion, PublicationIntent, PublicationState};
mod mutation;
pub use mutation::{
    DeleteExecution, Mutation, MutationAction, MutationExecution, MutationIntent, MutationState,
};
mod cleanup;
pub use cleanup::{CleanupIntent, CleanupPlan, CleanupState};
mod read_lease;
pub use read_lease::{read_lease_expiry, ReadLease, ReadLeaseIntent, ReadLeaseState};
mod snapshot_retention;
pub use snapshot_retention::RetainedSnapshot;
mod readonly_restore_preview;
#[cfg(target_os = "linux")]
pub use readonly_restore_preview::ReadOnlyRestorePreviewJournal;
pub use readonly_restore_preview::{
    validate_preview_manifest, ReadOnlyRestorePreviewSource, ReadOnlySnapshotPreviewLimits,
    ReadOnlySnapshotPreviewSource,
};
mod snapshot_pruning;
pub use snapshot_pruning::{SnapshotAudit, SnapshotPruning};
mod gc_mark;
pub use gc_mark::{gc_grace_until, GcCheck, GcMark, GcMarkAudit, GcObservation, GcState};
mod gc_authorization;
pub use gc_authorization::{
    gc_authorization_expiry, GcAuthorization, GcAuthorizationAudit, GcAuthorizationState,
    GcBoundary,
};
mod gc_execution;
pub use gc_execution::{GcExecutionAudit, GcExecutionIntent, GcExecutionState};
mod cas_access;
pub use cas_access::CasAccessGuard;
#[cfg(target_os = "linux")]
pub use cas_access::{LinuxCasAccessCloseFailure, LinuxCasAccessCloseTracker};
mod gc_quarantine;
pub use gc_quarantine::{GcQuarantineAudit, GcQuarantineIntent, GcQuarantineState};
mod gc_disposal;
pub use gc_disposal::{GcDisposalAudit, GcDisposalIntent, GcDisposalState, GcDisposalStep};
mod diagnostics;
pub use diagnostics::GcDiagnostics;
mod original_retention;
mod reference_reservation;
mod rename_observation;
mod storage_capacity;
mod storage_inventory;
mod tree_coordinator_admission;
mod tree_disposition_description;
mod tree_disposition_generations;
mod tree_execution_records;
mod tree_final_description;
mod tree_final_observation;
mod tree_native_future;
mod tree_native_protocol;
mod tree_native_storage;
mod tree_original_pins;
mod tree_owner_description;
mod tree_restore;
mod tree_restore_execution_intent;
mod tree_restore_history;
mod tree_restore_native_identity;
mod tree_storage_inventory;
pub use original_retention::{OriginalDisposalAudit, OriginalDisposalIntent, OriginalDisposalStep};
pub use reference_reservation::{
    ReferenceReservation, ReferenceReservationIntent, ReferenceSnapshotHandoff,
};
pub use storage_capacity::{
    JournalCapacityGap, JournalCapacityLimits, JournalCapacityObligation,
    JournalCapacityReservation, JournalCapacityRow, JournalStorageCapacity, JournalTreeCapacity,
};
pub use storage_inventory::{
    JournalStorageColumn, JournalStorageColumnValue, JournalStorageInventory, JournalStoredRow,
    JournalStoredTable,
};
pub use tree_coordinator_admission::{
    TreeCoordinatorAdmissionAudit, TreeCoordinatorAdmissionInspection,
    TreeCoordinatorAdmissionRequest,
};
pub use tree_disposition_description::{
    TreeDispositionDescriptionAudit, TreeDispositionDescriptionRequest,
};
pub use tree_execution_records::TreeExecutionRecordsAudit;
pub use tree_final_description::{TreeFinalDescriptionAudit, TreeFinalDescriptionRequest};
pub use tree_final_observation::{TreeFinalObservationInspection, TreeFinalObservationRequest};
pub use tree_native_future::{TreeNativeFutureAdmissionAudit, TreeNativeFutureAdmissionRequest};
pub use tree_native_protocol::{
    TreeNativeProtocolDescriptionAudit, TreeNativeProtocolDescriptionRequest,
};
pub use tree_native_storage::{TreeNativePrewriteAudit, TreeNativePrewriteRequest};
pub use tree_original_pins::{TreeOriginalPinRequest, TreeOriginalPinsAudit};
pub use tree_owner_description::TreeOwnerDescriptionAudit;
pub use tree_restore::{TreeRestorePreparation, TreeRestorePreparationIntent};
pub use tree_restore_execution_intent::TreeExecutionDescriptionAudit;
pub use tree_restore_history::{TreeRestoreHistoryIntent, TreeRestoreHistoryReservation};
pub use tree_restore_native_identity::{
    TreeRestoreNativeIntent, TreeRestoreNativeRequest, TreeRestoreNativeReservation,
};
pub use tree_storage_inventory::{
    TreeRestoreInventoryLimits, TreeRestoreLegacyBudget, TreeRestoreStorageInventory,
    TreeRestoreStoredOwner, TreeRestoreStoredReservation, TreeRestoreStoredRow,
    TreeRestoreStoredTable,
};

impl crate::JournalReadView<'_> {
    pub(crate) fn state(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .connection
            .query_row("SELECT value FROM local_state WHERE key=?1", [key], |row| {
                row.get(0)
            })
            .optional()?)
    }

    pub(crate) fn current(&self, space: &SpaceId) -> Result<Option<Manifest>> {
        let root: Option<String> = self
            .connection
            .query_row(
                "SELECT snapshot_id FROM current_manifests WHERE space_id=?1",
                [space.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(root) = &root {
            self.require_snapshot_retained(space, &root.parse()?)?;
        }
        let json: Option<String> = self
            .connection
            .query_row(
                "SELECT s.manifest FROM current_manifests c JOIN snapshots s USING(snapshot_id)
             WHERE c.space_id=?1",
                [space.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        json.map(|json| {
            let manifest: Manifest = serde_json::from_str(&json)?;
            manifest.validate()?;
            if manifest.space_id != *space {
                return Err(JournalError::Invariant("current manifest space mismatch"));
            }
            let stored_root: String = self.connection.query_row(
                "SELECT snapshot_id FROM current_manifests WHERE space_id=?1",
                [space.as_str()],
                |r| r.get(0),
            )?;
            if manifest.root()?.as_str() != stored_root {
                return Err(JournalError::Invariant("current manifest root mismatch"));
            }
            Ok(manifest)
        })
        .transpose()
    }

    pub(crate) fn operations(&self, space: &SpaceId) -> Result<Vec<Operation>> {
        let mut statement = self.connection.prepare(
            "SELECT payload FROM operations WHERE space_id=?1 ORDER BY origin_device_id, origin_seq",
        )?;
        let rows = statement.query_map([space.as_str()], |row| row.get::<_, String>(0))?;
        let mut operations = Vec::new();
        for row in rows {
            let op: Operation = serde_json::from_str(&row?)?;
            op.validate()?;
            operations.push(op);
        }
        Ok(operations)
    }

    pub(crate) fn snapshot(&self, space: &SpaceId, root: &SnapshotId) -> Result<Manifest> {
        self.require_snapshot_retained(space, root)?;
        let json: String = self.connection.query_row(
            "SELECT manifest FROM snapshots WHERE space_id=?1 AND snapshot_id=?2",
            params![space.as_str(), root.as_str()],
            |r| r.get(0),
        )?;
        let manifest: Manifest = serde_json::from_str(&json)?;
        if manifest.space_id != *space || manifest.root()? != *root {
            return Err(JournalError::Invariant("snapshot integrity mismatch"));
        }
        Ok(manifest)
    }

    pub(crate) fn publication(&self, id: &EntryId) -> Result<Publication> {
        let (json, hash, state, root, cleaned): (String, String, String, Option<String>, bool) =
            self.connection.query_row(
                "SELECT intent,intent_hash,state,committed_snapshot,cleaned FROM publications WHERE transaction_id=?1",
                [id.as_str()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?;
        let intent: PublicationIntent = serde_json::from_str(&json)?;
        intent.validate()?;
        if ContentId::hash(json.as_bytes()).as_str() != hash || intent.transaction_id != *id {
            return Err(JournalError::Invariant(
                "publication intent integrity mismatch",
            ));
        }
        let state = match state.as_str() {
            "preparing" => PublicationState::Preparing,
            "ready" => PublicationState::Ready,
            "published" => PublicationState::Published,
            "committed" => PublicationState::Committed,
            _ => return Err(JournalError::Invariant("unsupported publication state")),
        };
        Ok(Publication {
            intent,
            state,
            committed_snapshot: root.map(|root| root.parse()).transpose()?,
            cleaned,
        })
    }

    pub(crate) fn mutation(&self, id: &EntryId) -> Result<Mutation> {
        let (space, root, json, hash, state): (String, String, String, String, String) =
            self.connection.query_row(
                "SELECT space_id,baseline_root,intent,intent_hash,state FROM mutations WHERE transaction_id=?1",
                [id.as_str()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?;
        if json.len() > MAX_OPERATION_BYTES || ContentId::hash(json.as_bytes()).as_str() != hash {
            return Err(JournalError::Invariant(
                "mutation intent integrity mismatch",
            ));
        }
        let intent: MutationIntent = serde_json::from_str(&json)?;
        intent.validate()?;
        if intent.transaction_id != *id
            || intent.space_id.as_str() != space
            || intent.baseline_root.as_str() != root
        {
            return Err(JournalError::Invariant("mutation intent row mismatch"));
        }
        let state = match state.as_str() {
            "prepared" => MutationState::Prepared,
            "cancelled" => MutationState::Cancelled,
            "executing" => MutationState::Executing,
            "quarantined" => MutationState::Quarantined,
            "moved" => MutationState::Moved,
            "replaced" => MutationState::Replaced,
            "committed" => MutationState::Committed,
            _ => return Err(JournalError::Invariant("unsupported mutation state")),
        };
        let (json, hash, root): (Option<String>, Option<String>, Option<String>) = self.connection.query_row(
            "SELECT execution,execution_hash,committed_snapshot FROM mutations WHERE transaction_id=?1",
            [id.as_str()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let execution = match (json, hash) {
            (None, None) if matches!(state, MutationState::Prepared | MutationState::Cancelled) => {
                None
            }
            (Some(json), Some(hash))
                if matches!(
                    (&intent.action, state),
                    (
                        MutationAction::Delete,
                        MutationState::Executing
                            | MutationState::Quarantined
                            | MutationState::Committed
                    ) | (
                        MutationAction::Move { .. },
                        MutationState::Executing | MutationState::Moved | MutationState::Committed
                    ) | (
                        MutationAction::Replace { .. },
                        MutationState::Executing
                            | MutationState::Quarantined
                            | MutationState::Replaced
                            | MutationState::Committed
                    )
                ) && json.len() <= MAX_OPERATION_BYTES
                    && ContentId::hash(json.as_bytes()).as_str() == hash =>
            {
                Some(serde_json::from_str::<MutationExecution>(&json)?)
            }
            _ => {
                return Err(JournalError::Invariant(
                    "mutation execution integrity mismatch",
                ));
            }
        };
        if let Some(execution) = &execution {
            if execution.payload_identity.is_some()
                != matches!(intent.action, MutationAction::Replace { .. })
            {
                return Err(JournalError::Invariant(
                    "mutation payload identity mismatch",
                ));
            }
        }
        let committed_snapshot = root.map(|root| root.parse()).transpose()?;
        if (state == MutationState::Committed) != committed_snapshot.is_some() {
            return Err(JournalError::Invariant("mutation completion row mismatch"));
        }
        Ok(Mutation {
            intent,
            state,
            execution,
            committed_snapshot,
        })
    }

    pub(crate) fn mutations(&self, space: &SpaceId) -> Result<Vec<Mutation>> {
        let mut statement = self.connection.prepare(
            "SELECT transaction_id FROM mutations WHERE space_id=?1 ORDER BY transaction_id",
        )?;
        let ids: Vec<String> = statement
            .query_map([space.as_str()], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        ids.into_iter()
            .map(|id| self.mutation(&id.parse()?))
            .collect()
    }

    pub(crate) fn verify_mutation_references(&self, id: &EntryId) -> Result<()> {
        let mutation = self.mutation(id)?;
        let intent = &mutation.intent;
        let baseline = self.snapshot(&intent.space_id, &intent.baseline_root)?;
        if baseline.entries.get(&intent.baseline_entry.entry_id) != Some(&intent.baseline_entry) {
            return Err(JournalError::Invariant(
                "mutation retained baseline mismatch",
            ));
        }
        let mut expected = std::collections::BTreeSet::new();
        if mutation.state.active() {
            for content in std::iter::once(
                intent
                    .baseline_entry
                    .content
                    .as_ref()
                    .ok_or(JournalError::Invariant("mutation baseline content missing"))?,
            )
            .chain(match &intent.action {
                MutationAction::Replace { content } => Some(content),
                _ => None,
            }) {
                expected.extend(content.chunks.iter().map(|chunk| chunk.content_id.clone()));
            }
        }
        let mut statement = self
            .connection
            .prepare("SELECT content_id FROM mutation_objects WHERE transaction_id=?1")?;
        let ids: Vec<String> = statement
            .query_map([id.as_str()], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        let actual = ids
            .into_iter()
            .map(|id| id.parse())
            .collect::<std::result::Result<std::collections::BTreeSet<ContentId>, _>>()?;
        if actual != expected {
            return Err(JournalError::Invariant(
                "mutation object protection mismatch",
            ));
        }
        if let Some(root) = &mutation.committed_snapshot {
            let completed = self.snapshot(&intent.space_id, root)?;
            let valid = match &intent.action {
                MutationAction::Delete => {
                    !completed
                        .entries
                        .contains_key(&intent.baseline_entry.entry_id)
                        && completed
                            .tombstones
                            .contains_key(&intent.baseline_entry.entry_id)
                }
                MutationAction::Move { destination, .. } => {
                    let mut entry = intent.baseline_entry.clone();
                    entry.path = destination.clone();
                    completed.entries.get(&entry.entry_id) == Some(&entry)
                        && !completed.tombstones.contains_key(&entry.entry_id)
                }
                MutationAction::Replace { content } => {
                    let mut entry = intent.baseline_entry.clone();
                    entry.content = Some(content.clone());
                    completed.entries.get(&entry.entry_id) == Some(&entry)
                        && !completed.tombstones.contains_key(&entry.entry_id)
                }
            };
            if !valid {
                return Err(JournalError::Invariant(
                    "mutation completion snapshot mismatch",
                ));
            }
        }
        Ok(())
    }
}

fn sql_nonnegative(value: i64, index: usize) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}
fn sql_u64(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    sql_nonnegative(row.get::<_, i64>(index)?, index)
}

mod archived_source_paths;
mod archived_windows_path;
mod backup_image;
mod recovered_history_tables;
pub use backup_image::native_history_persistence::{
    StorageFreshWriterAdmissionRequest, StorageFreshWriter, StorageHistoryRestoreReceipt,
    NativeHistoryAuthorityObservation, NativeHistoryFreshWriter,
    NativeHistoryFreshWriterAdmissionRequest, NativeHistoryFreshWriterAuthorityObservation,
    NativeHistoryFreshWriterInspection, NativeHistoryFreshWriterState, NativeHistorySourceBinding,
    PersistedNativeHistorySource,
};
#[cfg(windows)]
pub use backup_image::CreatedJournalRestore;
pub use backup_image::{
    StorageJournalCapture, ArchivedReadLeaseHold, ImmutableNativeHistorySourceProof, JournalBackupImage,
    NativeHistoryCasReference, NativeHistoryCatalogDefinition, NativeHistoryColumnKind,
    NativeHistoryColumnSpec, NativeHistoryFamilyRegistry, NativeHistoryHoldSpec,
    NativeHistoryProjectionPlan, NativeHistoryReferenceKind, NativeHistoryRootColumnMapping,
    NativeHistoryRootMapping, NativeHistoryRowKey, NativeHistorySliceSpec,
    NativeHistorySourceTable, NativeHistoryTableRule, NodeInspectionBounds,
    OriginalStorageControlBudget, PortableNodeImageScope,
};
pub use recovered_history_tables::{
    RecoveredArchiveTableSummaries, RecoveredHistoryTable, RecoveredHistoryTables,
    RecoveredMainTable, RecoveredMainTables,
};

#[cfg(windows)]
mod original_coordination;

#[cfg(any(windows, target_os = "linux"))]
mod journal_connection_owner;
mod sqlite_mutation;
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
mod android_original;
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
pub use android_original::{AndroidOriginalJournal, AndroidOriginalJournalFailure,
    AndroidIdentityCommit, AndroidIdentityFailure, AndroidCasStageFailure, AndroidCasPublicationFailure,
    AndroidTargetCreatorFailure, AndroidHistorySqlOutcome, AndroidHistoryTransactionProgress,
    AndroidHistoryTransactionFailure, AndroidHistoryTransactionReceipt,
    AndroidReplacementPending, AndroidReplacementFailure, AndroidReplacementClose, AndroidReplacementProgress};
mod identity_operations;
mod receive_operations;
#[cfg(target_os = "linux")]
mod linux_service_sqlite;
#[cfg(target_os = "linux")]
pub use linux_service_sqlite::{LinuxServiceJournalPreparation, LinuxServiceJournalPreparationFailure,
    LinuxServiceMetadataActor,LinuxServiceMetadataActorFailure,LinuxServiceMetadataOperation,LinuxServiceStorageIdentity,
    LinuxServiceMetadataPageOutcome,LinuxServiceMetadataPageFailure};

// The SQL configuration builder captures audited owned gates only. Actual VFS
// custody stays explicit and can be closed even before a Journal is assembled.
struct JournalNativeConstruction {
    #[cfg(target_os = "linux")]
    metadata_vfs: Option<sync_extend_platform_fs::LinuxMetadataVfs>,
}
// Same gate alias captured from the one actual registration. It is not a
// native owner, an independent registration or a permission to assemble one.
struct JournalConnectionConstruction {
    // Linux preparation failures may own this builder inside a private
    // Mutex custody slot. Capture only Send owned configuration/gates; actual
    // SQL/VFS access remains subject to its original acquiring-thread probe.
    #[cfg(target_os = "linux")]
    assemble: Box<dyn FnOnce(JournalConstructionConnection,
        JournalNativeConstruction) -> Journal + Send>,
    #[cfg(not(target_os = "linux"))]
    assemble: Box<dyn FnOnce(JournalConstructionConnection,
        JournalNativeConstruction) -> Journal>,
    #[cfg(target_os = "linux")]
    service_original_operation_issuance: original_provenance::Gate,
}
impl JournalConnectionConstruction {
    fn assemble(self,connection:JournalConstructionConnection,
        native:JournalNativeConstruction)->Journal { (self.assemble)(connection,native) }
}
#[cfg(any(windows, target_os = "linux"))]
mod original_observation_budget;

#[cfg(windows)]
mod original_observation_terminal;

#[cfg(windows)]
mod original_image_rows;

#[cfg(windows)]
mod original_cas_coordination;

#[cfg(windows)]
mod original_readonly;
#[cfg(windows)]
pub use original_readonly::OriginalReadonlyJournalOpenFailure;
#[cfg(windows)]
mod original_readonly_close;
#[cfg(windows)]
pub use original_readonly_close::{
    OriginalReadonlyJournalCloseFailure, OriginalReadonlyJournalWriteHandoff,
};

#[cfg(windows)]
mod original_completion;

#[cfg(windows)]
mod original_handoff;
#[cfg(windows)]
mod original_write_transition;
#[cfg(windows)]
pub use original_write_transition::{
    OriginalJournalTransitionFailure, OriginalJournalTransitionResourceCloseFailure,
    OriginalJournalWriteResourceCloseFailure, OriginalJournalWriteTransition,
};

pub use backup_image::{
    DetachedOriginalNodeHistory, OriginalHistoryContentReference,
    OriginalNodeHistoryMappingEvidence, RetainedOriginalNodeHistory,
};

#[cfg(any(windows, target_os = "linux"))]
impl Journal {
    pub(crate) fn from_original_planning_memory(
        connection: rusqlite::Connection,
        path: &std::path::Path,
        max_storage_entries: usize,
    ) -> Result<Self> {
        Self::from_original_planning_memory_retaining(connection, path, max_storage_entries)
            .map_err(|(connection, error)| {
                // Ordinary planning callers retain their existing error API.
                // Close the same failed preparation explicitly; if SQLite
                // refuses, retain its exact callback scope until process exit.
                if let Err((original, _close_error)) = connection.close() {
                    std::mem::forget(original);
                }
                error
            })
    }

    pub(crate) fn from_original_planning_memory_retaining(
        connection: rusqlite::Connection,
        path: &std::path::Path,
        max_storage_entries: usize,
    ) -> std::result::Result<
        Self,
        (
            journal_connection_owner::JournalConnectionOwner,
            JournalError,
        ),
    > {
        Self::from_original_planning_connection_owner_retaining(
            connection.into(),
            path,
            max_storage_entries,
        )
    }

    /// Complete schema and callback preparation borrows the same owning slot.
    /// An original readonly connection never separates from its native IO.
    pub(crate) fn from_original_planning_connection_owner_retaining(
        connection: journal_connection_owner::JournalConnectionOwner,
        path: &std::path::Path,
        max_storage_entries: usize,
    ) -> std::result::Result<
        Self,
        (
            journal_connection_owner::JournalConnectionOwner,
            JournalError,
        ),
    > {
        let mut original_connection = Some(connection);
        let prepared = (|| -> Result<Self> {
            let connection = original_connection
                .as_ref()
                .expect("original planning connection retained during preparation");
            connection.set_prepared_statement_cache_capacity(256);
            storage_policy::validate(max_storage_entries)?;
            let version: u32 =
                connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
            if version != recovery_schema() {
                return Err(JournalError::Invariant("original planning current schema"));
            }
            backup_image::native_history_persistence::schema::validate(&connection)?;
            deletion_retention::validate_schema(&connection)?;
            let deletion_retention_archive =
                deletion_retention::archive::Gate::register(&connection)?;
            let deletion_retention_issuance = storage_retirement::gate::Gate::register(
                &connection,
                "sync_deletion_retention_issue",
            )?;
            webdav_native::schema::validate(&connection)?;
            let webdav_native_execution_admission_issue = storage_retirement::gate::Gate::register(
                &connection,
                "sync_webdav_native_execution_admission_issue",
            )?;
            let webdav_native_execution_record_issue = storage_retirement::gate::Gate::register(
                &connection,
                "sync_webdav_native_execution_record_issue",
            )?;
            let webdav_native_execution_template_issue = storage_retirement::gate::Gate::register(
                &connection,
                "sync_webdav_native_execution_template_issue",
            )?;
            let webdav_native_execution_binding_issue = storage_retirement::gate::Gate::register(
                &connection,
                "sync_webdav_native_execution_binding_issue",
            )?;
            let webdav_native_execution_receipt_issue = storage_retirement::gate::Gate::register(
                &connection,
                "sync_webdav_native_execution_receipt_issue",
            )?;
            let webdav_native_execution_manifest_issue = storage_retirement::gate::Gate::register(
                &connection,
                "sync_webdav_native_execution_manifest_issue",
            )?;
            let webdav_original_final_row_issue =
                webdav_native::final_row_gate::Gate::register(&connection)?;
            // Non-Windows keeps each callback's rejecting state but drops the
            // issuer: catalog/trigger inspection can resolve its function,
            // while no Windows native execution capability is retained.
            #[cfg(not(windows))]
            let _ = (
                webdav_native_execution_template_issue,
                webdav_native_execution_binding_issue,
                webdav_native_execution_receipt_issue,
                webdav_native_execution_manifest_issue,
                webdav_original_final_row_issue,
            );
            let webdav_native_description_issue = storage_retirement::gate::Gate::register(
                &connection,
                "sync_webdav_native_description_issue",
            )?;
            let webdav_native_object_issue = storage_retirement::gate::Gate::register(
                &connection,
                "sync_webdav_native_object_issue",
            )?;
            let webdav_native_cancel_issue = storage_retirement::gate::Gate::register(
                &connection,
                "sync_webdav_native_cancel_issue",
            )?;
            storage_retirement::terminal_schema::validate(&connection)?;
            #[cfg(windows)]
            let storage_retirement_terminal_issue = storage_retirement::gate::Gate::register(
                &connection,
                "sync_storage_retirement_terminal_issue",
            )?;
            storage_retirement::disposal_schema::validate(&connection)?;
            #[cfg(windows)]
            let storage_retirement_disposal_issue = storage_retirement::gate::Gate::register(
                &connection,
                "sync_storage_retirement_disposal_issue",
            )?;
            storage_retirement::payload_schema::validate(&connection)?;
            #[cfg(windows)]
            let storage_retirement_payload_issue = storage_retirement::gate::Gate::register(
                &connection,
                "sync_storage_retirement_payload_issue",
            )?;
            storage_retirement::schema::validate(&connection)?;
            storage_retirement::owner_schema::validate(&connection)?;
            #[cfg(windows)]
            let storage_retirement_owner_activation = storage_retirement::gate::Gate::register(
                &connection,
                "sync_storage_retirement_owner_issue",
            )?;
            #[cfg(windows)]
            let storage_retirement_owner_receipt = storage_retirement::gate::Gate::register(
                &connection,
                "sync_storage_retirement_owner_receipt",
            )?;
            let storage_retirement_issuance = storage_retirement::gate::Gate::register(
                &connection,
                "sync_storage_retirement_issue",
            )?;
            let storage_retirement_cancellation = storage_retirement::gate::Gate::register(
                &connection,
                "sync_storage_retirement_cancel",
            )?;
            storage_retirement_unix::schema::validate(&connection)?;
            storage_generation::register_validator(&connection)?;
            let unix_storage_retirement_issuance = storage_retirement::gate::Gate::register(
                &connection,
                "sync_unix_storage_retirement_issue",
            )?;
            let unix_storage_retirement_cancellation = storage_retirement::gate::Gate::register(
                &connection,
                "sync_unix_storage_retirement_cancel",
            )?;
            let unix_storage_retirement_clock_issue = storage_retirement::gate::Gate::register(
                &connection,
                "sync_unix_storage_retirement_clock",
            )?;
            let unix_storage_retirement_native_gates =
                storage_retirement_unix::native::Gates::register(&connection)?;
            storage_page_handoff::validate_schema(&connection)?;
            storage_snapshot_handoff::validate_schema(&connection)?;
            tree_native_effects::validate_schema(&connection)?;
            let tree_native_issuance = tree_native_effects::issuance::Gate::register(&connection)?;
            #[cfg(not(windows))]
            let _ = tree_native_issuance;
            original_provenance::validate_schema(&connection)?;
            original_page_inbox::validate_schema(&connection)?;
            forwarded_page_inbox::validate_schema(&connection)?;
            let original_operation_issuance = original_provenance::Gate::register(&connection)?;
            conflict_resolution::validate_schema(&connection)?;
            let conflict_resolution_issuance =
                conflict_resolution::issuance::Gate::register(&connection)?;
            remote_replace::validate_schema(&connection)?;
            let remote_replace_issuance = remote_replace::issuance::Gate::register(&connection)?;
            #[cfg(not(windows))]
            let _ = remote_replace_issuance;
            remote_delete::validate_schema(&connection)?;
            let remote_delete_issuance = remote_delete::issuance::Gate::register(&connection)?;
            #[cfg(not(windows))]
            let _ = remote_delete_issuance;
            remote_rename::validate_schema(&connection)?;
            let remote_rename_issuance = remote_rename::issuance::Gate::register(&connection)?;
            #[cfg(not(windows))]
            let _ = remote_rename_issuance;
            native_publication::validate_schema(&connection)?;
            #[cfg(windows)]
            let native_issuance = native_publication::issuance::register(&connection)?;
            Ok(Self {
                // No fallible operation follows this original-object transfer.
                connection: original_connection
                    .take()
                    .expect("prepared original planning connection"),
                #[cfg(target_os = "linux")]
                linux_metadata_vfs: None,
                #[cfg(target_os = "linux")]
                original_linux_cas_coordination: None,
                webdav_native_read_charges: webdav_native::DavReadChargeCache::default(),
                original_local_history_issuer: std::sync::Arc::new(()),
                #[cfg(windows)]
                original_restored_image: None,
                #[cfg(windows)]
                original_cas_coordination: None,
                #[cfg(windows)]
                stopped_capture_existing_only: false,
                #[cfg(windows)]
                original_read_protection: None,
                #[cfg(windows)]
                original_stopped_capture_files: Vec::new(),
                #[cfg(windows)]
                original_stopped_capture_absent: Vec::new(),
                #[cfg(windows)]
                original_coordination_observer: false,
                #[cfg(windows)]
                original_main_handoff: None,
                database_path: path.to_path_buf(),
                max_storage_entries,
                conflict_resolution_issuance,
                original_operation_issuance,
                storage_retirement_issuance,
                storage_retirement_cancellation,
                unix_storage_retirement_issuance,
                unix_storage_retirement_cancellation,
                unix_storage_retirement_clock_issue,
                unix_storage_retirement_native_gates,
                deletion_retention_issuance,
                deletion_retention_archive,
                webdav_native_description_issue,
                webdav_native_object_issue,
                webdav_native_cancel_issue,
                webdav_native_execution_admission_issue,
                webdav_native_execution_record_issue,
                #[cfg(windows)]
                webdav_native_execution_template_issue,
                #[cfg(windows)]
                webdav_native_execution_binding_issue,
                #[cfg(windows)]
                webdav_native_execution_receipt_issue,
                #[cfg(windows)]
                webdav_native_execution_manifest_issue,
                #[cfg(windows)]
                webdav_original_final_row_issue,
                #[cfg(windows)]
                storage_retirement_owner_activation,
                #[cfg(windows)]
                storage_retirement_owner_receipt,
                #[cfg(windows)]
                storage_retirement_payload_issue,
                #[cfg(windows)]
                storage_retirement_disposal_issue,
                #[cfg(windows)]
                storage_retirement_terminal_issue,
                #[cfg(windows)]
                tree_native_issuance,
                #[cfg(windows)]
                native_issuance,
                #[cfg(windows)]
                remote_rename_issuance,
                #[cfg(windows)]
                remote_delete_issuance,
                #[cfg(windows)]
                remote_replace_issuance,
            })
        })();
        prepared.map_err(|error| {
            (
                original_connection
                    .take()
                    .expect("failed original planning connection retained"),
                error,
            )
        })
    }
}

#[cfg(windows)]
pub use original_write_transition::RecoveredLocalHistoryPlan;

#[cfg(windows)]
pub use original_write_transition::RecoveredImmutableHistoryInventory;

// The live Journal and immutable recovery images share these typed history parsers.
mod local_history_receipt;
pub use local_history_receipt::LocalHistoryCommitReceipt;
mod capacity_preflight;
mod history_reservation;
#[cfg(target_os = "linux")]
pub use history_reservation::OriginalNativePhaseObservationReceipt;
pub use history_reservation::{
    OriginalHistoryCancellationReceipt, OriginalLocalHistoryAttemptDiagnostic,
    OriginalLocalHistoryReservation, OriginalNativeCreateFootprint, OriginalNativePhaseChain,
    OriginalReservedHistoryCommitReceipt,
};
#[cfg(target_os = "linux")]
pub use history_reservation::{
    OriginalLinuxCleanupCompletion, OriginalLinuxPublisherBinding, OriginalLinuxSuccessorReceipt,
};
pub use history_reservation::{OriginalLinuxCleanupPermit, OriginalLinuxNativeFinalDiagnostic};
mod recovered_attempt_diagnostics;
mod recovered_retention;
#[cfg(windows)]
pub use original_write_transition::{RecoveredMetadataOutcome, RecoveredRetentionPlan};
pub use recovered_retention::{
    RecoveredRetentionAudit, RecoveredRetentionMapping, RecoveredRetentionRelease,
    MAX_RECOVERED_PINS,
};

#[allow(clippy::too_many_arguments)]
pub(crate) fn commit_history_sql_shared(
    tx: &Transaction<'_>, expected_root: Option<&SnapshotId>, manifest: &Manifest,
    operations: &[Operation], timestamp: u64, completion: Completion<'_>,
) -> Result<SnapshotId> {
        let root = manifest.root()?;
        rename_observation::audit_observation(tx, &manifest.space_id, limits::MAX_ENTRIES)?;
        let mutation_active: Option<String> = tx.query_row(
            "SELECT transaction_id FROM mutations WHERE space_id=?1 AND state IN ('prepared','executing','quarantined','moved','replaced')",
            [manifest.space_id.as_str()], |r| r.get(0),
        ).optional()?;
        let mutation = match completion {
            Completion::Mutation(id) => Some(id),
            _ => None,
        };
        let publication = match completion {
            Completion::Publication(id) => Some(id),
            #[cfg(windows)]
            Completion::NativePublication(id) => Some(id),
            _ => None,
        };
        if mutation_active.as_deref() != mutation.map(EntryId::as_str) {
            return Err(JournalError::Invariant(
                "active mutation must be resolved first",
            ));
        }
        let active: Option<String> = tx.query_row(
            "SELECT transaction_id FROM publications WHERE space_id=?1 AND (state!='committed' OR cleaned=0)",
            [manifest.space_id.as_str()], |r| r.get(0),
        ).optional()?;
        if active.as_deref() != publication.map(EntryId::as_str) {
            return Err(JournalError::Invariant(
                "outstanding publication must be recovered first",
            ));
        }
        let existing: Option<String> = tx
            .query_row(
                "SELECT snapshot_id FROM current_manifests WHERE space_id=?1",
                [manifest.space_id.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        if existing.as_deref() != expected_root.map(SnapshotId::as_str) {
            return Err(JournalError::Invariant("manifest baseline changed"));
        }
        let previous_json: Option<String> = tx
            .query_row(
                "SELECT manifest FROM snapshots WHERE snapshot_id=?1",
                [existing.as_deref().unwrap_or("")],
                |r| r.get(0),
            )
            .optional()?;
        let mut expected_vector = match previous_json {
            Some(json) => serde_json::from_str::<Manifest>(&json)?.version_vector,
            None => VersionVector::default(),
        };
        for op in operations {
            op.validate()?;
            let p = &op.payload;
            if p.space_id != manifest.space_id
                || p.causal != expected_vector
                || p.origin_seq != cursor(tx, &p.space_id, &p.origin_device_id)? + 1
            {
                return Err(JournalError::Invariant("local sequence discontinuity"));
            }
            for (device, seq) in &p.causal.0 {
                if cursor(tx, &p.space_id, device)? < *seq {
                    return Err(JournalError::Invariant("missing causal dependency"));
                }
            }
            tx.execute(
                "INSERT INTO operations VALUES (?1,?2,?3,?4,?5,'materialized')",
                params![
                    op.op_id.as_str(),
                    p.space_id.as_str(),
                    p.origin_device_id.as_str(),
                    sql_integer(p.origin_seq)?,
                    serde_json::to_string(op)?
                ],
            )?;
            set_cursor(tx, &p.space_id, &p.origin_device_id, p.origin_seq)?;
            expected_vector.observe(p.origin_device_id.clone(), p.origin_seq);
        }
        if manifest.version_vector != expected_vector {
            return Err(JournalError::Invariant(
                "manifest vector does not match committed operations",
            ));
        }
        let json = serde_json::to_string(manifest)?;
        let stored: Option<(String, String, String)> = tx
            .query_row(
                "SELECT space_id,
                    CASE WHEN length(CAST(manifest AS BLOB))<=16777216 THEN manifest ELSE '' END,
                    state FROM snapshots WHERE snapshot_id=?1",
                [root.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((space, old, state)) = stored {
            if space != manifest.space_id.as_str() || old != json || state != "materialized" {
                return Err(JournalError::Invariant(
                    "existing snapshot differs from local commit",
                ));
            }
        } else {
            tx.execute(
                "INSERT INTO snapshots VALUES (?1,?2,?3,?4,'materialized',0)",
                params![
                    root.as_str(),
                    manifest.space_id.as_str(),
                    json,
                    sql_integer(timestamp)?
                ],
            )?;
        }
        tx.execute(
            "INSERT INTO current_manifests VALUES (?1,?2)
             ON CONFLICT(space_id) DO UPDATE SET snapshot_id=excluded.snapshot_id",
            params![manifest.space_id.as_str(), root.as_str()],
        )?;
        pin_snapshot(tx, root.as_str(), manifest)?;
        if let Some(id) = publication {
            #[cfg(windows)]
            let native = matches!(completion, Completion::NativePublication(_));
            #[cfg(not(windows))]
            let native = false;
            let changed = if native {
                tx.execute(
                    "UPDATE publications SET state='committed',committed_snapshot=?1
                     WHERE transaction_id=?2 AND state='preparing'",
                    params![root.as_str(), id.as_str()],
                )?
            } else {
                tx.execute(
                    "UPDATE publications SET state='committed',committed_snapshot=?1
                 WHERE transaction_id=?2 AND state='published'",
                    params![root.as_str(), id.as_str()],
                )?
            };
            if changed != 1 {
                return Err(JournalError::Invariant(
                    "publication changed before completion",
                ));
            }
            tx.execute(
                "DELETE FROM publication_objects WHERE transaction_id=?1",
                [id.as_str()],
            )?;
        }
        if let Some(id) = mutation {
            if tx.execute(
                "UPDATE mutations SET state='committed',committed_snapshot=?1 WHERE transaction_id=?2 AND state IN ('quarantined','moved','replaced')",
                params![root.as_str(), id.as_str()],
            )? != 1 {
                return Err(JournalError::Invariant("mutation changed before completion"));
            }
            tx.execute(
                "DELETE FROM mutation_objects WHERE transaction_id=?1",
                [id.as_str()],
            )?;
        }
        Ok(root)
}

pub use history_reservation::{OriginalNativeDirectoryFootprint, OriginalNativeDirectoryPhaseChain};
pub use history_reservation::directory::AndroidDirectoryHistoryPlan;
pub use history_reservation::directory::AndroidDirectorySqlOutcome;
#[cfg(all(target_os="android",target_arch="aarch64"))]
pub use android_original::{AndroidDirectoryJournal,AndroidDirectoryClose,AndroidDirectoryFailure,AndroidDirectoryProgress};
pub use history_reservation::{OriginalNativeDeleteFootprint,OriginalNativeDeletePhaseChain,AndroidFileDeleteHistoryPlan,AndroidFileDeleteSqlOutcome};
#[cfg(all(target_os="android",target_arch="aarch64"))]
pub use android_original::{AndroidFileDeleteJournal,AndroidFileDeleteClose,AndroidFileDeleteFailure,AndroidFileDeleteProgress};

pub use history_reservation::{OriginalNativeCopyFootprint,OriginalNativeCopyPhaseChain,AndroidFileCopyHistoryPlan,AndroidFileCopySqlOutcome,android_copy_destination_entry_id};
#[cfg(all(target_os="android",target_arch="aarch64"))]
pub use android_original::{AndroidFileCopyJournal,AndroidFileCopyClose,AndroidFileCopyFailure,AndroidFileCopyProgress};