//! Explicit Linux storage-only owner; v2 opts into a fresh inside-image CAS.
//! No worktree, retired native inspection, marker, disposal or resume authority.
use crate::{ReconcileError, Result};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, File, Metadata, OpenOptions},
    io::Read,
    os::unix::fs::{FileExt as UnixFileExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};
use sync_extend_core_model::{storage_node::StorageNodeConfig, ContentId, DeviceId, SpaceId};
use sync_extend_journal::{
    Journal, JournalError, StorageJournalBootstrapBudget, TreeRestoreInventoryLimits,
};
use sync_extend_platform_fs::{
    LinuxMetadataBudget, LinuxMetadataLimits, LinuxMetadataReceipt, LinuxNamespaceCapability,
    LinuxStorageCas, LinuxStorageCasCoordination, LinuxStorageCasExpectedLayout,
    LinuxStorageCasLimits, LinuxStorageCloseBudget, LinuxStorageRetirementInventoryContext, UnixFileKey,
};

mod custody;
pub use custody::LinuxStorageOwnerFailure;

const MAX_CONFIG_BYTES: usize = 65_536;
const NO_FOLLOW: i32 = 0x2_0000;
const DIRECTORY: i32 = 0x1_0000;
const NONBLOCK: i32 = 0x800;
const CLOSE_ON_EXEC: i32 = 0x8_0000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxStorageOwnerRole {
    StorageOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxStorageMetadataLimits {
    pub main: u64,
    pub wal: u64,
    pub shm: u64,
    pub rollback_journal: u64,
    pub owner_record: u64,
    pub total_physical: u64,
}

impl From<LinuxStorageMetadataLimits> for LinuxMetadataLimits {
    fn from(value: LinuxStorageMetadataLimits) -> Self {
        Self {
            main: value.main,
            wal: value.wal,
            shm: value.shm,
            rollback_journal: value.rollback_journal,
            owner_record: value.owner_record,
            total_physical: value.total_physical,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxStorageOwnerConfig {
    pub format_version: u32,
    pub owner_role: LinuxStorageOwnerRole,
    pub storage: StorageNodeConfig,
    pub backing_image: PathBuf,
    pub mount_root: PathBuf,
    pub expected_device: Option<DeviceId>,
    pub metadata_limits: LinuxStorageMetadataLimits,
    #[serde(default)]
    pub inside_image_cas: Option<LinuxStorageInsideCasConfig>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxStorageCasRealm {
    NewInsideImage,
}

/// A versioned opt-in, with no caller-selected CAS or mount-relative path.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxStorageInsideCasConfig {
    pub format_version: u32,
    pub realm: LinuxStorageCasRealm,
    pub expected_layout: Option<LinuxStorageInsideCasExpectation>,
}

/// Serialized rejection/audit inputs only; reopening still reacquires the real
/// original image lease, namespace/mount and nonfollowing directory/file FDs.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxStorageInsideCasExpectation {
    pub format_version: u32,
    pub layout_version: u32,
    pub realm: LinuxStorageCasRealm,
    pub storage_policy: ContentId,
    pub owner_config_fingerprint: ContentId,
    pub realm_fingerprint: ContentId,
    pub persistent_metadata_owner_generation: [u8; 16],
    pub outside_data_root: LinuxStorageObjectIdentity,
    pub cas_access_lock: LinuxStorageObjectIdentity,
    pub backing_image: LinuxStorageObjectIdentity,
    pub image_filesystem_id: [u8; 8],
    pub mounted_root_inode: u64,
    pub cas_inode: u64,
    pub objects_inode: u64,
    pub temporary_inode: u64,
    pub realm_inode: u64,
    pub owner_uid: u32,
}

impl LinuxStorageInsideCasExpectation {
    fn platform(&self) -> LinuxStorageCasExpectedLayout {
        LinuxStorageCasExpectedLayout {
            format_version: self.layout_version,
            backing_image: UnixFileKey {
                device: self.backing_image.device,
                inode: self.backing_image.inode,
            },
            image_filesystem_id: self.image_filesystem_id,
            mounted_root_inode: self.mounted_root_inode,
            cas_inode: self.cas_inode,
            objects_inode: self.objects_inode,
            temporary_inode: self.temporary_inode,
            realm_inode: self.realm_inode,
            realm_fingerprint: binding_bytes(&self.realm_fingerprint),
            owner_uid: self.owner_uid,
        }
    }

    fn coordination_key(&self) -> UnixFileKey {
        UnixFileKey {
            device: self.cas_access_lock.device,
            inode: self.cas_access_lock.inode,
        }
    }
}

fn absolute(path: &Path) -> Result<()> {
    let text = path
        .to_str()
        .ok_or(ReconcileError::Invariant("Linux storage path encoding"))?;
    if !path.is_absolute()
        || text.len() > 4096
        || text.contains('\0')
        || text.contains("//")
        || text.split('/').any(|part| part == "." || part == "..")
        || path
            .components()
            .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
    {
        return Err(ReconcileError::Invariant(
            "normalized absolute Linux storage paths required",
        ));
    }
    Ok(())
}

impl LinuxStorageOwnerConfig {
    pub fn validate(&self, initialize: bool) -> Result<()> {
        self.storage.validate()?;
        if !matches!(self.format_version, 1 | 2)
            || self.owner_role != LinuxStorageOwnerRole::StorageOnly
            || initialize != self.expected_device.is_none()
            || self.storage.max_metadata_entries < 3
        {
            return Err(ReconcileError::Invariant(
                "explicit storage-only role and init/reopen identity required",
            ));
        }
        match (&self.inside_image_cas, self.format_version) {
            (None, 1) => {}
            (Some(cas), 2)
                if cas.format_version == 1
                    && cas.realm == LinuxStorageCasRealm::NewInsideImage
                    && initialize == cas.expected_layout.is_none() =>
            {
                self.inside_cas_limits()?.physical_liability_bytes()?;
                if let Some(expected) = &cas.expected_layout {
                    let inodes = [
                        expected.mounted_root_inode,
                        expected.cas_inode,
                        expected.objects_inode,
                        expected.temporary_inode,
                        expected.realm_inode,
                    ];
                    if expected.format_version != 1
                        || expected.layout_version != 1
                        || expected.realm != LinuxStorageCasRealm::NewInsideImage
                        || expected.storage_policy != self.storage.fingerprint()?
                        || expected.owner_config_fingerprint != self.owner_config_fingerprint()?
                        || expected.persistent_metadata_owner_generation == [0; 16]
                        || expected.owner_uid != 0
                        || expected.image_filesystem_id == [0; 8]
                        || inodes.contains(&0)
                        || inodes.into_iter().collect::<BTreeSet<_>>().len() != 5
                        || expected.outside_data_root.inode == 0
                        || expected.cas_access_lock.inode == 0
                        || expected.backing_image.inode == 0
                        || expected.cas_access_lock.device != expected.outside_data_root.device
                    {
                        return Err(ReconcileError::Invariant(
                            "exact versioned inside CAS rejection expectation required",
                        ));
                    }
                }
            }
            _ => {
                return Err(ReconcileError::Invariant(
                    "v1 stays metadata-only; v2 requires explicit new inside-image CAS",
                ))
            }
        }
        for path in [
            &self.backing_image,
            &self.mount_root,
            &self.storage.data_dir,
        ] {
            absolute(path)?;
        }
        if self.mount_root.parent().is_none()
            || self.storage.data_dir.parent().is_none()
            || self.backing_image.starts_with(&self.mount_root)
            || self.backing_image.starts_with(&self.storage.data_dir)
            || self.storage.data_dir.starts_with(&self.mount_root)
            || self.mount_root.starts_with(&self.storage.data_dir)
        {
            return Err(ReconcileError::Invariant(
                "distinct outside metadata, image and acquired mount required",
            ));
        }
        let limits: LinuxMetadataLimits = self.metadata_limits.into();
        let capacities = [
            limits.main,
            limits.wal,
            limits.shm,
            limits.rollback_journal,
            limits.owner_record,
        ];
        let total = capacities.iter().try_fold(0u64, |sum, value| {
            sum.checked_add(*value)
                .ok_or(ReconcileError::ResourceLimit("storage metadata aggregate"))
        })?;
        if capacities
            .iter()
            .any(|value| *value == 0 || *value > 256 * 1024 * 1024)
            || limits.shm < 32 * 1024
            || limits.shm % (32 * 1024) != 0
            || limits.owner_record < 4096
            || total > limits.total_physical
            || limits.total_physical > 5 * (6 * 256 * 1024 * 1024 + 4096)
        {
            return Err(ReconcileError::Invariant(
                "complete storage metadata class limits required",
            ));
        }
        let outside = self.outside_control_budget()?;
        if outside.complete_physical_liability_bytes > limits.total_physical {
            return Err(ReconcileError::ResourceLimit(
                "complete outside metadata and control future physical liability",
            ));
        }
        Ok(())
    }

    /// Includes every enforced traffic future cap and original fixed control
    /// file. Arithmetic and this report grant no filesystem/creator authority.
    pub fn outside_control_budget(&self) -> Result<LinuxStorageOutsideControlBudget> {
        let metadata_classes =
            LinuxMetadataLimits::from(self.metadata_limits).storage_only_physical_liabilities()?;
        let metadata_physical_liability_bytes =
            metadata_classes.into_iter().try_fold(0u64, |sum, value| {
                sum.checked_add(value).ok_or(ReconcileError::ResourceLimit(
                    "outside metadata physical liability overflow",
                ))
            })?;
        let mut caps =
            sync_extend_journal::StorageTrafficLedger::control_file_capacities(&self.storage)?
                .to_vec();
        caps.extend([("storage_lock", 0), ("device_secret", 32)]);
        if self.format_version == 2 {
            caps.push(("cas_coordination", 0));
        }
        let mut control_physical_liability_bytes = 0u64;
        let mut files = Vec::with_capacity(caps.len());
        for (class, capacity_bytes) in caps {
            let physical_liability_bytes =
                LinuxStorageCasCoordination::outside_control_physical_liability(capacity_bytes)?;
            control_physical_liability_bytes = control_physical_liability_bytes
                .checked_add(physical_liability_bytes)
                .ok_or(ReconcileError::ResourceLimit(
                    "outside control physical liability overflow",
                ))?;
            files.push(LinuxStorageOutsideControlFileBudget {
                class,
                capacity_bytes,
                physical_liability_bytes,
            });
        }
        let fixed_directory_physical_liability_bytes =
            LinuxStorageCasCoordination::outside_control_physical_liability(4096)?;
        Ok(LinuxStorageOutsideControlBudget {
            metadata_physical_liability_bytes,
            control_physical_liability_bytes,
            fixed_directory_physical_liability_bytes,
            complete_physical_liability_bytes: metadata_physical_liability_bytes
                .checked_add(control_physical_liability_bytes)
                .and_then(|value| value.checked_add(fixed_directory_physical_liability_bytes))
                .ok_or(ReconcileError::ResourceLimit(
                    "complete outside physical liability overflow",
                ))?,
            configured_total_physical_bytes: self.metadata_limits.total_physical,
            files,
        })
    }

    fn inside_cas_limits(&self) -> Result<LinuxStorageCasLimits> {
        let limits = LinuxStorageCasLimits {
            max_payload_bytes: self.storage.max_stored_bytes,
            max_entries: self.storage.max_metadata_entries,
        };
        limits.validate()?;
        Ok(limits)
    }

    /// v1 retains its exact original policy bytes. The new v2 domain explicitly
    /// binds the inside-image opt-in and all stable owner policy/path/limits.
    /// expected_device and expected_layout remain independent reopening checks:
    /// the initial device is created only by the later real StorageNode Journal.
    pub fn owner_config_fingerprint(&self) -> Result<ContentId> {
        if self.format_version == 1 && self.inside_image_cas.is_none() {
            return Ok(self.storage.fingerprint()?);
        }
        let cas = self
            .inside_image_cas
            .as_ref()
            .ok_or(ReconcileError::Invariant(
                "v2 owner configuration requires its explicit inside CAS opt-in",
            ))?;
        if self.format_version != 2
            || cas.format_version != 1
            || cas.realm != LinuxStorageCasRealm::NewInsideImage
        {
            return Err(ReconcileError::Invariant(
                "exact v2 inside CAS config domain required",
            ));
        }
        Ok(ContentId::hash(&serde_json::to_vec(&(
            "sync-extend-linux-storage-only-owner-inside-cas-v2",
            self.format_version,
            self.owner_role,
            cas.format_version,
            cas.realm,
            &self.storage,
            &self.backing_image,
            &self.mount_root,
            self.metadata_limits,
        ))?))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxStorageObjectIdentity {
    pub device: u64,
    pub inode: u64,
}

impl From<UnixFileKey> for LinuxStorageObjectIdentity {
    fn from(value: UnixFileKey) -> Self {
        Self {
            device: value.device,
            inode: value.inode,
        }
    }
}

fn binding_bytes(fingerprint: &ContentId) -> [u8; 64] {
    let mut result = [0u8; 64];
    result.copy_from_slice(fingerprint.as_str().as_bytes());
    result
}

fn realm_fingerprint(
    config: &LinuxStorageOwnerConfig,
    persistent_generation: [u8; 16],
    outside_root: LinuxStorageObjectIdentity,
    coordination: UnixFileKey,
    layout: LinuxStorageCasExpectedLayout,
) -> Result<ContentId> {
    if persistent_generation == [0; 16] {
        return Err(ReconcileError::Invariant(
            "actual persistent metadata owner generation required",
        ));
    }
    // ext4 f_fsid is the actual stable UUID-derived filesystem identity. Inner
    // st_dev, runtime mount ID, namespace and fresh owner generation are excluded.
    Ok(ContentId::hash(&serde_json::to_vec(&(
        "sync-extend-linux-storage-inside-cas-durable-realm-v1",
        config.owner_config_fingerprint()?,
        persistent_generation,
        outside_root,
        LinuxStorageObjectIdentity::from(coordination),
        LinuxStorageObjectIdentity::from(layout.backing_image),
        layout.format_version,
        layout.image_filesystem_id,
        [
            layout.mounted_root_inode,
            layout.cas_inode,
            layout.objects_inode,
            layout.temporary_inode,
            layout.realm_inode,
        ],
        layout.owner_uid,
    ))?))
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxStorageMetadataFileObservation {
    pub class: &'static str,
    pub identity: LinuxStorageObjectIdentity,
    pub logical_bytes: u64,
    pub actual_file_bytes: u64,
    pub allocated_bytes: u64,
    pub capacity_bytes: u64,
    pub sealed_allocated_bytes: Option<u64>,
    pub physical_liability_bytes: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxStorageMetadataObservation {
    pub current_owner_generation: [u8; 16],
    pub persistent_owner_generation: [u8; 16],
    pub parent: LinuxStorageObjectIdentity,
    pub total_allocated_bytes: u64,
    pub total_physical_budget: u64,
    pub total_physical_liability_bytes: Option<u64>,
    pub metadata_device: Option<u64>,
    pub block_identity: Option<LinuxStorageObjectIdentity>,
    pub superblock_uuid: Option<[u8; 16]>,
    pub ext4_features: Option<[u32; 3]>,
    pub kernel_contract: Option<&'static str>,
    pub active_sqlite_files: Option<u64>,
    pub disk_temp_files_allowed: bool,
    pub files: Vec<LinuxStorageMetadataFileObservation>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxStorageOutsideControlFileBudget {
    pub class: &'static str,
    pub capacity_bytes: u64,
    pub physical_liability_bytes: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxStorageOutsideControlBudget {
    pub metadata_physical_liability_bytes: u64,
    pub control_physical_liability_bytes: u64,
    pub fixed_directory_physical_liability_bytes: u64,
    pub complete_physical_liability_bytes: u64,
    pub configured_total_physical_bytes: u64,
    pub files: Vec<LinuxStorageOutsideControlFileBudget>,
}

fn metadata_observation(
    receipt: LinuxMetadataReceipt,
    persistent_owner_generation: [u8; 16],
) -> LinuxStorageMetadataObservation {
    LinuxStorageMetadataObservation {
        current_owner_generation: receipt.owner_generation,
        persistent_owner_generation,
        parent: receipt.parent.into(),
        total_allocated_bytes: receipt.total_allocated_bytes,
        total_physical_budget: receipt.total_physical_budget,
        total_physical_liability_bytes: receipt.total_physical_liability_bytes,
        metadata_device: receipt.storage_metadata_device,
        block_identity: receipt.storage_block_identity.map(Into::into),
        superblock_uuid: receipt.storage_superblock_uuid,
        ext4_features: receipt.storage_ext4_features,
        kernel_contract: receipt.storage_kernel_contract,
        active_sqlite_files: receipt.storage_active_sqlite_files,
        disk_temp_files_allowed: receipt.disk_temp_files_allowed,
        files: receipt
            .files
            .into_iter()
            .map(|file| LinuxStorageMetadataFileObservation {
                class: file.class,
                identity: file.identity.into(),
                logical_bytes: file.logical_bytes,
                actual_file_bytes: file.actual_file_bytes,
                allocated_bytes: file.allocated_bytes,
                capacity_bytes: file.capacity_bytes,
                sealed_allocated_bytes: file.sealed_allocated_bytes,
                physical_liability_bytes: file.physical_liability_bytes,
            })
            .collect(),
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxStorageOwnerObservation {
    pub format_version: u32,
    pub scope: &'static str,
    pub process_id: u32,
    pub process_start_ticks: u64,
    pub policy_fingerprint: ContentId,
    pub backing_image: LinuxStorageObjectIdentity,
    pub namespace: LinuxStorageObjectIdentity,
    pub mounted_root: LinuxStorageObjectIdentity,
    pub runtime_mount_id: u64,
    pub metadata: LinuxStorageMetadataObservation,
    pub bootstrap_budget: Option<StorageJournalBootstrapBudget>,
    pub outside_control_budget: LinuxStorageOutsideControlBudget,
    pub native_inspection_authority: bool,
    pub marker_creation_authority: bool,
    pub payload_move_authority: bool,
    pub deletion_authority: bool,
    pub pending_resume_authority: bool,
    pub helpers_started: bool,
    pub worktree: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inside_cas: Option<LinuxStorageInsideCasObservation>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxStorageInsideCasObservation {
    pub format_version: u32,
    pub scope: &'static str,
    pub expected_layout: LinuxStorageInsideCasExpectation,
    pub current_owner_generation: [u8; 16],
    pub namespace: LinuxStorageObjectIdentity,
    pub runtime_mount_id: u64,
    pub mounted_root: LinuxStorageObjectIdentity,
    pub cas: LinuxStorageObjectIdentity,
    pub objects: LinuxStorageObjectIdentity,
    pub temporary: LinuxStorageObjectIdentity,
    pub realm: LinuxStorageObjectIdentity,
    pub max_payload_bytes: u64,
    pub max_entries: usize,
    pub complete_image_physical_liability_bytes: u64,
    pub fixed_image_relative_layout: [&'static str; 4],
    pub outside_cas_adopted: bool,
    pub cooperative_lock_native_writer_authority: bool,
    pub native_inspection_authority: bool,
    pub native_admission_authority: bool,
    pub marker_creation_authority: bool,
    pub payload_move_authority: bool,
    pub deletion_authority: bool,
    pub terminal_authority: bool,
    pub release_authority: bool,
    pub cleanup_authority: bool,
    pub pending_resume_authority: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxStorageInsideCasClosed {
    pub original_layout: LinuxStorageInsideCasObservation,
    pub original_realm_file_and_lease_closed: bool,
    pub original_inside_directory_fds_closed: bool,
    pub original_cooperative_sentinel_fds_closed: bool,
    pub retired_native_cleanup_authority: bool,
}

/// Legacy serializable telemetry only; only LinuxStorageOwnerTerminal proves closure.
#[derive(Clone, Debug, Serialize)]
pub struct LinuxStorageOwnerClosed {
    pub format_version: u32,
    pub process_id: u32,
    pub process_start_ticks: u64,
    pub metadata: LinuxStorageMetadataObservation,
    pub all_sqlite_connections_closed: bool,
    pub original_mount_released: bool,
    pub original_loop_released: bool,
    pub helpers_started: bool,
    pub pending_resume_authority: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inside_cas: Option<LinuxStorageInsideCasClosed>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_control_close: Option<LinuxStorageControlClosedObservation>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxStorageControlClosedObservation {
    pub traffic_original_file_count: usize,
    pub traffic_original_directory_descriptor_count: usize,
    pub traffic_duplicate_main: LinuxStorageObjectIdentity,
    pub storage_lock: LinuxStorageObjectIdentity,
    pub device_secret: LinuxStorageObjectIdentity,
    pub actual_traffic_sqlite_and_vfs_closed: bool,
    pub actual_all_control_descriptors_closed: bool,
}

/// Acquired live objects only. Its serialized observations cannot construct it.
pub struct LinuxStorageOwner {
    // Some only for an explicitly bounded invocation; legacy daemon lifetime
    // keeps separate successful startup and later close epochs.
    invocation_budget: Option<sync_extend_platform_fs::LinuxStorageCloseBudget>,
    service_probe: Option<sync_extend_platform_fs::LinuxStorageServiceProbe>,
    config: LinuxStorageOwnerConfig,
    owner: Arc<LinuxNamespaceCapability>,
    budget: LinuxMetadataBudget,
    inside_cas: Option<LinuxStorageCas>,
    cas_coordination: Option<LinuxStorageCasCoordination>,
    root: File,
    root_identity: LinuxStorageObjectIdentity,
    process_start_ticks: u64,
    initialize: bool,
    bootstrap_budget: Option<StorageJournalBootstrapBudget>,
    cas_failure: Mutex<Option<String>>,
    retirement_inventory: Mutex<Option<LinuxStorageRetirementInventoryContext>>,
    control_loan_issued: AtomicBool,
    control_closed: Mutex<Option<OriginalStorageControlClosed>>,
    parent_close_budget: Mutex<Option<sync_extend_platform_fs::LinuxStorageCloseBudget>>,
}

/// Issued only after actual service control terminals move into this owner.
/// This is a custody handoff, not permission to skip native owner closure.
pub(crate) struct LinuxServiceControlCloseRecord {
    probe: sync_extend_platform_fs::LinuxStorageServiceProbe,
}
impl LinuxServiceControlCloseRecord {
    pub(crate) fn matches_service(&self, probe: &sync_extend_platform_fs::LinuxStorageServiceProbe) -> bool {
        self.probe.same_graph(probe)
    }
}

struct OriginalStorageControlClosed {
    _traffic: OriginalStorageTrafficClosed,
    _lock: sync_extend_platform_fs::LinuxStorageOutsideFileClosed,
    _identity: sync_extend_platform_fs::LinuxStorageOutsideFileClosed,
}
enum OriginalStorageTrafficClosed {
    Legacy(sync_extend_journal::StorageTrafficLedgerClosed),
    Service(sync_extend_platform_fs::LinuxServiceTrafficClosed),
}
impl OriginalStorageTrafficClosed {
    // Both variants own a real successful SQLite/VFS terminal. Preserve the
    // actual file and directory observations rather than substitute counts.
    fn original(&self) -> &sync_extend_platform_fs::UnixSqliteLedgerObservation {
        match self {
            Self::Legacy(closed) => closed.original(),
            Self::Service(closed) => closed.original(),
        }
    }
    fn original_duplicate_identity(&self) -> sync_extend_platform_fs::UnixFileKey {
        match self {
            Self::Legacy(closed) => closed.original_duplicate_identity(),
            Self::Service(closed) => closed.duplicate().identity,
        }
    }
}

// Temporary inventory children remain inside the same acquisition failure,
// never hidden by a raw Connection/VFS Drop or a leaked compatibility result.
enum RetirementJournalFailure {
    Service(sync_extend_journal::LinuxServiceJournalPreparationFailure),
    Open(sync_extend_journal::LinuxStorageJournalOpenFailure),
    Close(sync_extend_journal::LinuxStorageJournalCloseFailure),
}
impl RetirementJournalFailure {
    fn has_retained_originals(&self) -> bool {
        match self {
            Self::Service(failure) => failure.has_retained_originals(),
            Self::Open(failure) => failure.has_retained_originals(),
            Self::Close(failure) => failure.has_retained_originals(),
        }
    }
    fn close_remaining(self, parent: sync_extend_platform_fs::LinuxStorageCloseBudget)
        -> (ReconcileError, Self) {
        match self {
            Self::Service(failure) => {
                let (error, failure) = failure.close_remaining_with_budget(parent).into_error_pair();
                (error.into(), Self::Service(failure))
            }
            Self::Open(failure) => {
                let (error, failure) = failure.close_remaining_with_budget(parent).into_error_pair();
                (error.into(), Self::Open(failure))
            }
            Self::Close(failure) => {
                let (error, failure) = failure.close_remaining_with_budget(parent).into_error_pair();
                (error.into(), Self::Close(failure))
            }
        }
    }
}

/// The exact owner-preparation prefix reached before an installation refusal.
/// Each field is an original descriptor/owner, never a serialized expectation.
struct LinuxStorageOwnerPrepareOriginals {
    root: Option<File>,
    namespace: Option<Arc<LinuxNamespaceCapability>>,
    coordination: Option<LinuxStorageCasCoordination>,
    metadata: Option<LinuxMetadataBudget>,
    inside_cas: Option<LinuxStorageCas>,
    retirement_inventory: Option<LinuxStorageRetirementInventoryContext>,
    retirement_journal_failure: Option<Mutex<RetirementJournalFailure>>,
    cas_failure: Option<sync_extend_platform_fs::LinuxStorageCasCloseFailure>,
    coordination_failure: Option<sync_extend_platform_fs::LinuxStorageCasCoordinationCloseFailure>,
    coordination_acquire_failure: Option<sync_extend_platform_fs::LinuxStorageCasCoordinationAcquireFailure>,
    metadata_failure: Option<sync_extend_platform_fs::LinuxMetadataBudgetCloseFailure>,
    namespace_acquire_failure: Option<sync_extend_platform_fs::LinuxNamespaceAcquireFailure>,
    namespace_failure: Option<sync_extend_platform_fs::LinuxNamespaceReleaseFailure>,
    finish_failure: Option<LinuxStorageOwnerFinishFailure>,
    native_failure: Option<sync_extend_platform_fs::UnixOriginalResourceCloseFailure>,
    root_closed: Option<sync_extend_platform_fs::ClosedUnixOriginalResources>,
    namespace_closed: Option<sync_extend_platform_fs::LinuxNamespaceReleased>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinuxStorageOwnerPrepareStage {
    ConfigPreflight,
    DataRoot,
    Namespace,
    CasCoordination,
    JournalMetadata,
    InsideCas,
    RealmBinding,
    FinalOwnerAudit,
    Close,
}

/// A failed fresh owner acquisition retains the original prefix and supports
/// bounded child-first close retry. It is not a usable owner or install token.
#[must_use]
pub struct LinuxStorageOwnerPrepareFailure {
    first: ReconcileError,
    later: Vec<ReconcileError>,
    stage: LinuxStorageOwnerPrepareStage,
    budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    originals: Option<LinuxStorageOwnerPrepareOriginals>,
    service_probe: Option<sync_extend_platform_fs::LinuxStorageServiceProbe>,
}

pub(crate) struct ClosedServicePreparation { probe:sync_extend_platform_fs::LinuxStorageServiceProbe }
impl ClosedServicePreparation {
    pub(crate) fn matches_service(&self, probe:&sync_extend_platform_fs::LinuxStorageServiceProbe)->bool { self.probe.same_graph(probe) }
}

impl LinuxStorageOwnerPrepareFailure {
    fn empty(
        first: ReconcileError,
        stage: LinuxStorageOwnerPrepareStage,
        budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> Self {
        Self {
            first,
            later: Vec::new(),
            stage,
            budget,
            originals: None,
            service_probe: None,
        }
    }

    fn note(&mut self, error: ReconcileError) {
        self.later.push(error);
    }

    fn has_retained_originals_inner(&self) -> bool {
        let Some(originals) = &self.originals else { return false; };
        originals.root.is_some()
            || originals.namespace.is_some()
            || originals.coordination.is_some()
            || originals.metadata.is_some()
            || originals.retirement_journal_failure.as_ref().is_some_and(|failure|
                failure.lock().map(|failure| failure.has_retained_originals()).unwrap_or(true))
            || originals.inside_cas.is_some()
            || originals.cas_failure.as_ref().is_some_and(|failure| failure.has_retained_originals())
            || originals.coordination_acquire_failure.as_ref().is_some_and(|failure| failure.has_retained_originals())
            || originals.coordination_failure.as_ref().is_some_and(|failure| failure.has_retained_originals())
            || originals.metadata_failure.as_ref().is_some_and(|failure| failure.has_retained_originals())
            || originals.namespace_acquire_failure.as_ref().is_some_and(|failure| failure.has_retained_originals())
            || originals.namespace_failure.as_ref().is_some_and(|failure| failure.has_retained_originals())
            || originals.finish_failure.as_ref().is_some_and(|failure| failure.has_retained_originals())
            || originals.native_failure.is_some()
    }

    pub(crate) fn service_prefix_closed(&self, probe:&sync_extend_platform_fs::LinuxStorageServiceProbe)
        -> Option<ClosedServicePreparation> {
        if !self.service_probe.as_ref().is_some_and(|actual|actual.same_graph(probe)) || self.has_retained_originals_inner() { return None; }
        Some(ClosedServicePreparation { probe:probe.clone() })
    }
    pub fn stage(&self) -> LinuxStorageOwnerPrepareStage { self.stage }
    pub fn first_error(&self) -> &ReconcileError { &self.first }
    pub fn later_errors(&self) -> &[ReconcileError] { &self.later }
    /// Share the actual typed acquisition error with the assembling node while
    /// retaining this exact preparation prefix and its original source chain.
    /// No original resource or diagnostic is cloned into a replacement owner.
    pub(crate) fn into_error_pair(mut self) -> (ReconcileError, Self) {
        let actual = std::sync::Arc::new(std::mem::replace(&mut self.first,
            ReconcileError::Invariant("owner preparation error being transferred")));
        self.first = ReconcileError::SharedStorageClose(std::sync::Arc::clone(&actual));
        (ReconcileError::SharedStorageClose(actual), self)
    }
    pub fn has_retained_originals(&self) -> bool { self.has_retained_originals_inner() }
    pub fn close_budget(&self) -> sync_extend_platform_fs::LinuxStorageCloseBudget { self.budget }
    pub fn namespace_acquire_failure(&self) -> Option<&sync_extend_platform_fs::LinuxNamespaceAcquireFailure> {
        self.originals.as_ref()?.namespace_acquire_failure.as_ref()
    }
    pub fn namespace_release_failure(&self) -> Option<&sync_extend_platform_fs::LinuxNamespaceReleaseFailure> {
        self.originals.as_ref()?.namespace_failure.as_ref()
    }
    pub fn finish_failure(&self) -> Option<&LinuxStorageOwnerFinishFailure> {
        self.originals.as_ref()?.finish_failure.as_ref()
    }

    /// Attempt only actual close operations on retained originals, under the
    /// same or tighter parent deadline. The first acquisition error remains
    /// authoritative; later close errors are appended in execution order.
    pub fn close_remaining_with_budget(
        mut self,
        parent: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> Self {
        self.budget = self.budget.tighten(parent);
        if let Some(probe) = &self.service_probe {
            let result=probe.tighten_root(self.budget).and_then(|()|
                probe.check(sync_extend_platform_fs::LinuxStorageServicePhase::Owner));
            if let Err(error)=result { self.note(error.into()); return self; }
        }
        if self.budget.remaining().is_zero() {
            self.note(ReconcileError::ResourceLimit(
                "original Storage owner close budget exhausted; typed graph retained",
            ));
            return self;
        }
        let Some(mut originals) = self.originals.take() else { return self; };
        macro_rules! retain_on_deadline {
            () => {
                if self.budget.remaining().is_zero() {
                    self.note(ReconcileError::ResourceLimit("Storage child close deadline exhausted; remaining originals retained"));
                    self.originals = Some(originals);
                    return self;
                }
            };
        }

        // Children of the original metadata/coordination must terminate before
        // releasing CAS, metadata, namespace, or outside root originals.
        if let Some(failure) = originals.retirement_journal_failure.take() {
            // The private mutex seals Send-but-not-Sync SQLite/VFS custody.
            // Consume it before any close: this is not a cross-thread SQL loan.
            // A poisoned observation must retain the actual original, while
            // recording the typed refusal after the original acquisition error.
            let failure = match failure.into_inner() {
                Ok(failure) => failure,
                Err(poisoned) => {
                    self.note(ReconcileError::Invariant("retained retirement Journal custody mutex poisoned"));
                    poisoned.into_inner()
                }
            };
            let (error, failure) = failure.close_remaining(self.budget);
            let retained = failure.has_retained_originals();
            self.note(error);
            originals.retirement_journal_failure = Some(Mutex::new(failure));
            if retained { self.originals = Some(originals); return self; }
        }
        retain_on_deadline!();
        if let Some(failure) = originals.cas_failure.take() {
            let failure = failure.close_remaining_with_budget(self.budget);
            let (error, failure) = failure.into_error_pair();
            let retained = failure.has_retained_originals();
            self.note(error.into());
            originals.cas_failure = Some(failure);
            if retained { self.originals = Some(originals); return self; }
        } else if let Some(cas) = originals.inside_cas.take() {
            match cas.close_retaining_with_budget(originals.retirement_inventory.take(), self.budget) {
                Ok(_) => {}
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    let retained = failure.has_retained_originals();
                    self.note(error.into());
                    originals.cas_failure = Some(failure);
                    if retained { self.originals = Some(originals); return self; }
                }
            }
        }

        retain_on_deadline!();
        if let Some(failure) = originals.coordination_acquire_failure.take() {
            let failure = failure.close_remaining_with_budget(self.budget);
            let (error, failure) = failure.into_error_pair();
            let retained = failure.has_retained_originals();
            self.note(error.into());
            originals.coordination_acquire_failure = Some(failure);
            if retained { self.originals = Some(originals); return self; }
        }
        retain_on_deadline!();
        if let Some(failure) = originals.coordination_failure.take() {
            let failure = failure.close_remaining_with_budget(self.budget);
            let (error, failure) = failure.into_error_pair();
            let retained = failure.has_retained_originals();
            self.note(error.into());
            originals.coordination_failure = Some(failure);
            if retained { self.originals = Some(originals); return self; }
        } else if let Some(coordination) = originals.coordination.take() {
            if let Err(failure) = coordination.close_retaining_with_budget(self.budget) {
                let (error, failure) = failure.into_error_pair();
                let retained = failure.has_retained_originals();
                self.note(error.into());
                originals.coordination_failure = Some(failure);
                if retained { self.originals = Some(originals); return self; }
            }
        }

        retain_on_deadline!();
        if let Some(failure) = originals.metadata_failure.take() {
            let failure = failure.close_remaining_with_budget(self.budget);
            let (error, failure) = failure.into_error_pair();
            let retained = failure.has_retained_originals();
            self.note(error.into());
            originals.metadata_failure = Some(failure);
            if retained { self.originals = Some(originals); return self; }
        } else if let Some(metadata) = originals.metadata.take() {
            if let Err(failure) = metadata.close_original_retaining_with_budget(self.budget) {
                let (error, failure) = failure.into_error_pair();
                let retained = failure.has_retained_originals();
                self.note(error.into());
                originals.metadata_failure = Some(failure);
                if retained { self.originals = Some(originals); return self; }
            }
        }

        retain_on_deadline!();
        if let Some(failure) = originals.finish_failure.take() {
            let failure = failure.close_remaining_with_budget(self.budget);
            let retained = failure.has_retained_originals();
            let (error, failure) = failure.into_error_pair();
            self.note(error);
            originals.finish_failure = Some(failure);
            if retained { self.originals = Some(originals); return self; }
        }

        retain_on_deadline!();
        if let Some(failure) = originals.namespace_acquire_failure.take() {
            let failure = failure.close_remaining_with_budget(self.budget);
            let (error, failure) = failure.into_error_pair();
            let retained = failure.has_retained_originals();
            self.note(error.into());
            if retained {
                originals.namespace_acquire_failure = Some(failure);
                self.originals = Some(originals);
                return self;
            }
        }

        retain_on_deadline!();
        if let Some(failure) = originals.namespace_failure.take() {
            let failure = failure.close_remaining_with_budget(self.budget);
            let (error, failure) = failure.into_error_pair();
            let retained = failure.has_retained_originals();
            self.note(error.into());
            originals.namespace_failure = Some(failure);
            if retained { self.originals = Some(originals); return self; }
        } else if let Some(namespace) = originals.namespace.take() {
            match Arc::try_unwrap(namespace) {
                Ok(namespace) => match namespace.release_unarmed_mount_retaining(self.budget) {
                    Ok(closed) => originals.namespace_closed = Some(closed),
                    Err(failure) => {
                        let (error, failure) = failure.into_error_pair();
                        let retained = failure.has_retained_originals();
                        self.note(error.into());
                        originals.namespace_failure = Some(failure);
                        if retained { self.originals = Some(originals); return self; }
                    }
                },
                Err(namespace) => {
                    originals.namespace = Some(namespace);
                    self.note(ReconcileError::Invariant(
                        "namespace still has retained coordination/CAS loans",
                    ));
                    self.originals = Some(originals);
                    return self;
                }
            }
        }

        retain_on_deadline!();
        if let Some(root) = originals.root.take() {
            let mut close = sync_extend_platform_fs::UnixOriginalCloseAttempt::new();
            close.close_file(root);
            match close.finish() {
                Ok(closed) => originals.root_closed = Some(closed),
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    self.note(error.into());
                    originals.native_failure = Some(failure);
                }
            }
        }
        self.originals = Some(originals);
        self
    }
}

impl std::fmt::Debug for LinuxStorageOwnerPrepareFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("LinuxStorageOwnerPrepareFailure")
            .field("stage", &self.stage)
            .field("first", &self.first)
            .field("later", &self.later)
            .field("has_retained_originals", &self.has_retained_originals())
            .finish()
    }
}
impl std::fmt::Display for LinuxStorageOwnerPrepareFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "Storage owner preparation failed at {:?}: {}", self.stage, self.first)
    }
}
impl std::error::Error for LinuxStorageOwnerPrepareFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(&self.first) }
}
impl Drop for LinuxStorageOwnerPrepareFailure {
    fn drop(&mut self) {
        if self.has_retained_originals() {
            if let Some(originals) = self.originals.take() {
                let _ = Box::leak(Box::new(originals));
            }
        }
    }
}

fn identity(metadata: &Metadata) -> LinuxStorageObjectIdentity {
    LinuxStorageObjectIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    }
}

fn private(metadata: &Metadata, directory: bool) -> Result<()> {
    // The native namespace contract requires a dedicated privileged UID 0 owner.
    if metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
        || (directory && !metadata.is_dir())
        || (!directory && (!metadata.is_file() || metadata.nlink() != 1))
    {
        return Err(ReconcileError::Invariant(
            "private root-owner original storage object required",
        ));
    }
    Ok(())
}

fn open_private(path: &Path, directory: bool) -> Result<File> {
    let mut original = None;
    open_private_into(path, directory, &mut original)?;
    original.ok_or(ReconcileError::Invariant("private original descriptor absent"))
}

// The owner-preparation caller lends its real option slot. Every successfully
// opened descriptor enters that slot before any fallible descriptor audit.
fn open_private_into(path: &Path, directory: bool, original: &mut Option<File>) -> Result<()> {
    if original.is_some() {
        return Err(ReconcileError::Invariant("private original slot is already occupied"));
    }
    absolute(path)?;
    crate::check_ancestors(path)?;
    let before = fs::symlink_metadata(path)?;
    private(&before, directory)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(NO_FOLLOW | CLOSE_ON_EXEC | NONBLOCK | if directory { DIRECTORY } else { 0 })
        .open(path)?;
    *original = Some(file);
    let file = original.as_ref().expect("same retained private original");
    let opened = file.metadata()?;
    private(&opened, directory)?;
    if before.file_type().is_symlink() || identity(&before) != identity(&opened) {
        return Err(ReconcileError::Unstable);
    }
    Ok(())
}

fn stable(before: &Metadata, after: &Metadata) -> bool {
    identity(before) == identity(after)
        && before.len() == after.len()
        && before.nlink() == after.nlink()
        && before.uid() == after.uid()
        && before.mode() == after.mode()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}

/// All config bytes are read through one private, bounded, nonfollowing original.
pub fn read_linux_storage_owner_config(path: &Path) -> Result<LinuxStorageOwnerConfig> {
    read_linux_storage_owner_config_impl(path, None)
}

pub fn read_linux_storage_owner_config_until(
    path: &Path,
    parent: LinuxStorageCloseBudget,
) -> Result<LinuxStorageOwnerConfig> {
    read_linux_storage_owner_config_impl(path, Some(parent))
}

fn read_linux_storage_owner_config_impl(
    path: &Path,
    parent: Option<LinuxStorageCloseBudget>,
) -> Result<LinuxStorageOwnerConfig> {
    if let Some(parent) = parent {
        custody::check_budget(parent)?;
    }
    let file = open_private(path, false)?;
    let before = file.metadata()?;
    if before.len() == 0 || before.len() > MAX_CONFIG_BYTES as u64 {
        return Err(ReconcileError::ResourceLimit("Linux storage owner config"));
    }
    let mut bytes = Vec::new();
    let mut reader = (&file).take(MAX_CONFIG_BYTES as u64 + 1);
    let mut chunk = [0u8; 8192];
    loop {
        if let Some(parent) = parent {
            custody::check_budget(parent)?;
        }
        let count = reader.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
    if let Some(parent) = parent {
        custody::check_budget(parent)?;
    }
    let named = fs::symlink_metadata(path)?;
    if bytes.len() > MAX_CONFIG_BYTES
        || !stable(&before, &file.metadata()?)
        || !stable(&before, &named)
        || named.file_type().is_symlink()
    {
        return Err(ReconcileError::Unstable);
    }
    let config = serde_json::from_slice(&bytes)?;
    if let Some(parent) = parent {
        custody::check_budget(parent)?;
    }
    Ok(config)
}

fn process_start_ticks() -> Result<u64> {
    if sync_extend_platform_fs::LinuxStorageRetirementCustodyFailure::auxiliary_active(){
        let text=sync_extend_platform_fs::LinuxStorageRetirementCustodyFailure::auxiliary_read("/proc/self/stat",4096)?;
        let fields=text.rsplit_once(')').ok_or(ReconcileError::Invariant("storage owner process stat"))?.1;
        return fields.split_whitespace().nth(19).and_then(|v|v.parse().ok()).filter(|v|*v!=0).ok_or(ReconcileError::Invariant("storage owner process birth"));
    }
    let mut text = String::new();
    File::open("/proc/self/stat")?
        .take(4097)
        .read_to_string(&mut text)?;
    if text.len() > 4096 {
        return Err(ReconcileError::ResourceLimit("storage owner process birth"));
    }
    let fields = text
        .rsplit_once(')')
        .ok_or(ReconcileError::Invariant("storage owner process stat"))?
        .1;
    fields
        .split_whitespace()
        .nth(19)
        .and_then(|ticks| ticks.parse().ok())
        .filter(|ticks| *ticks != 0)
        .ok_or(ReconcileError::Invariant("storage owner process birth"))
}

fn root_names(path: &Path) -> Result<BTreeSet<std::ffi::OsString>> {
    if sync_extend_platform_fs::LinuxStorageRetirementCustodyFailure::auxiliary_active(){
        // Preserve old observation of one beyond the legal thirteen names.
        return Ok(sync_extend_platform_fs::LinuxStorageRetirementCustodyFailure::auxiliary_names_unbounded_work(path,14)?.into_iter().collect());
    }
    Ok(fs::read_dir(path)?
        // The complete fixed layout has at most thirteen legal entries.
        // Observe one more so a foreign slot cannot hide after the bound.
        .take(14)
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<_>>()?)
}

fn required_names(config: &LinuxStorageOwnerConfig) -> BTreeSet<std::ffi::OsString> {
    let mut names: BTreeSet<_> = [
        "storage.lock",
        "device.secret",
        "journal.sqlite",
        "journal.sqlite-wal",
        "journal.sqlite-shm",
        "journal.sqlite-journal",
        "journal.sqlite.metadata-owner",
        "storage-traffic.sqlite",
    ]
    .into_iter()
    .map(std::ffi::OsString::from)
    .collect();
    names.insert(std::ffi::OsString::from(if config.format_version == 2 {
        "cas-access.lock"
    } else {
        "cas"
    }));
    names
}

fn allowed_names(config: &LinuxStorageOwnerConfig) -> BTreeSet<std::ffi::OsString> {
    let mut names: BTreeSet<_> = required_names(config)
        .into_iter()
        .chain(
            [
                "storage-traffic.sqlite-wal",
                "storage-traffic.sqlite-journal",
                "storage-traffic.sqlite-shm",
            ]
            .into_iter()
            .map(std::ffi::OsString::from),
        )
        .collect();
    if config.format_version == 2 {
        // An optional outside CAS is inert. Even a matching name, payload or
        // inode never supplies an image CAS key, byte, reference or permission.
        names.insert(std::ffi::OsString::from("cas"));
    } else {
        // The ordinary v1 Journal creates this one canonical zero-length
        // sentinel on its first real CAS access. It remains optional before
        // that call and never supplies an inside-image coordination loan.
        names.insert(std::ffi::OsString::from("cas-access.lock"));
    }
    names
}

fn verify_v1_cas_coordination(root: &File) -> Result<()> {
    use std::os::fd::AsRawFd;
    // Resolve the fixed component through the acquired original root FD;
    // symlink_metadata never follows the sentinel itself. No path is created.
    let path = format!("/proc/self/fd/{}/cas-access.lock", root.as_raw_fd());
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.nlink() != 1
        || metadata.uid() != root.metadata()?.uid()
        || metadata.len() != 0
    {
        return Err(ReconcileError::Invariant(
            "ordinary v1 canonical CAS coordination sentinel differs",
        ));
    }
    // The ordinary Journal still acquires and verifies its real sentinel FD
    // and cooperative guard. This bounded slot check grants no native loan.
    Ok(())
}

fn layout(config: &LinuxStorageOwnerConfig, initialize: bool, root: &File) -> Result<()> {
    let names = root_names(&config.storage.data_dir)?;
    if initialize {
        if !names.is_empty() {
            return Err(ReconcileError::Invariant(
                "fresh empty storage-only metadata directory required",
            ));
        }
        return Ok(());
    }
    let required = required_names(config);
    let allowed = allowed_names(config);
    if !required.is_subset(&names) || !names.is_subset(&allowed) {
        return Err(ReconcileError::Invariant(
            "complete original storage-only layout required; unknown slots refused",
        ));
    }
    for name in ["storage.lock", "device.secret", "storage-traffic.sqlite"] {
        drop(open_private(&config.storage.data_dir.join(name), false)?);
    }
    for name in [
        "storage-traffic.sqlite-wal",
        "storage-traffic.sqlite-journal",
        "storage-traffic.sqlite-shm",
    ] {
        if names.contains(&std::ffi::OsString::from(name)) {
            let file = open_private(&config.storage.data_dir.join(name), false)?;
            if (name == "storage-traffic.sqlite-wal" || name == "storage-traffic.sqlite-journal")
                && file.metadata()?.len() != 0
            {
                return Err(ReconcileError::Invariant(
                    "storage owner preflight requires the original closed traffic ledger",
                ));
            }
        }
    }
    if config.format_version == 1 {
        // The original v1 outside CAS checks and non-native behavior stay intact.
        verify_v1_cas_coordination(root)?;
        for relative in ["cas", "cas/objects", "cas/tmp"] {
            let path = config.storage.data_dir.join(relative);
            crate::check_ancestors(&path)?;
            let metadata = fs::symlink_metadata(path)?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(ReconcileError::Invariant("original storage CAS layout"));
            }
        }
    } else {
        let expected = config
            .inside_image_cas
            .as_ref()
            .and_then(|cas| cas.expected_layout.as_ref())
            .ok_or(ReconcileError::Invariant(
                "inside CAS reopen expectation absent",
            ))?;
        LinuxStorageCasCoordination::preflight_existing(root, expected.coordination_key())?;
    }
    Ok(())
}

fn preflight_identity(config: &LinuxStorageOwnerConfig) -> Result<()> {
    let path = config.storage.data_dir.join("device.secret");
    let file = open_private(&path, false)?;
    let before = file.metadata()?;
    if before.len() != 32 {
        return Err(ReconcileError::Invariant(
            "original storage identity length",
        ));
    }
    let mut secret = [0u8; 32];
    file.read_exact_at(&mut secret, 0)?;
    if !stable(&before, &file.metadata()?) || !stable(&before, &fs::symlink_metadata(&path)?) {
        return Err(ReconcileError::Unstable);
    }
    let key = ed25519_dalek::SigningKey::from_bytes(&secret);
    let device = DeviceId::from_public_key(key.verifying_key().as_bytes());
    if config.expected_device.as_ref() != Some(&device) {
        return Err(ReconcileError::Invariant(
            "original storage identity differs from explicit reopen device",
        ));
    }
    let traffic_path = config.storage.data_dir.join("storage-traffic.sqlite");
    let traffic = open_private(&traffic_path, false)?;
    let before = traffic.metadata()?;
    // immutable=1 reads an already closed traffic main without creating or
    // recovering WAL/SHM. A crash/hot ledger needs its separate ledger contract.
    let mut uri = String::from("file:");
    for byte in traffic_path.as_os_str().as_encoded_bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(byte) {
            uri.push(*byte as char);
        } else {
            use std::fmt::Write;
            write!(&mut uri, "%{byte:02X}")
                .map_err(|_| ReconcileError::Invariant("storage traffic URI encoding"))?;
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    let mut connection = rusqlite::Connection::open_with_flags(
        uri,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_URI
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(JournalError::from)?;
    connection
        .busy_timeout(std::time::Duration::ZERO)
        .map_err(JournalError::from)?;
    connection
        .set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 65_536)
        .map_err(JournalError::from)?;
    if connection
        .limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH)
        .map_err(JournalError::from)?
        != 65_536
    {
        return Err(ReconcileError::Invariant(
            "original storage traffic row limit differs",
        ));
    }
    let began = std::time::Instant::now();
    let mut instructions = 0u64;
    connection
        .progress_handler(
            1000,
            Some(move || {
                instructions = instructions.saturating_add(1000);
                instructions > 1_000_000 || began.elapsed() > std::time::Duration::from_secs(5)
            }),
        )
        .map_err(JournalError::from)?;
    connection
        .pragma_update(None, "query_only", true)
        .map_err(JournalError::from)?;
    let owner: (String, String, String, i64, i64) = connection
        .query_row(
            "SELECT space,device,policy,max_bytes,expires FROM owner",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .map_err(JournalError::from)?;
    let count: i64 = connection
        .query_row("SELECT count(*) FROM owner", [], |row| row.get(0))
        .map_err(JournalError::from)?;
    if count != 1
        || owner.0 != config.storage.space_id.as_str()
        || owner.1 != device.as_str()
        || owner.2 != config.storage.fingerprint()?.as_str()
        || u64::try_from(owner.3).ok() != Some(config.storage.max_traffic_bytes)
        || u64::try_from(owner.4).ok() != Some(config.storage.expires_at_ms)
        || !stable(&before, &traffic.metadata()?)
        || !stable(&before, &fs::symlink_metadata(&traffic_path)?)
    {
        return Err(ReconcileError::Invariant(
            "original closed storage policy or identity differs",
        ));
    }
    Ok(())
}

impl LinuxStorageOwner {
    /// Only tightens the deadline of this actual acquired owner. It issues no
    /// installation, generation or restart authority.
    pub fn bind_parent_close_budget(
        &self, parent: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> Result<()> {
        if let Some(probe)=&self.service_probe { probe.tighten_root(parent)?; probe.check_current()?; }
        {
            let mut budget = self.parent_close_budget.lock().map_err(|_| {
                ReconcileError::Invariant("original Storage parent budget mutex poisoned")
            })?;
            *budget = Some(budget.map_or(parent, |existing| existing.tighten(parent)));
        }
        let effective=self.tighten_original_close_budget(parent);
        if effective.remaining().is_zero(){return Err(ReconcileError::ResourceLimit("Storage parent budget exhausted before binding verification"));}
        self.verify()?;
        if effective.remaining().is_zero(){return Err(ReconcileError::ResourceLimit("Storage parent budget exhausted after binding verification"));}
        Ok(())
    }

    pub(crate) fn tighten_original_close_budget(
        &self, requested: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> sync_extend_platform_fs::LinuxStorageCloseBudget {
        match self.parent_close_budget.lock() {
            Ok(parent) => parent.map_or(requested, |parent| requested.tighten(parent)),
            // A poisoned diagnostic/authority slot cannot grant more wait time.
            Err(_) => requested.tighten(sync_extend_platform_fs::LinuxStorageCloseBudget::from_deadline(
                std::time::Instant::now(), std::time::Duration::ZERO)),
        }
    }

    pub(crate) fn operation_close_budget(&self) -> sync_extend_platform_fs::LinuxStorageCloseBudget {
        self.tighten_original_close_budget(sync_extend_platform_fs::LinuxStorageCloseBudget::from_deadline(
            std::time::Instant::now() + std::time::Duration::from_secs(2),
            std::time::Duration::from_millis(40)))
    }

    pub(crate) fn node_close_budget(&self) -> sync_extend_platform_fs::LinuxStorageCloseBudget {
        let parent=match self.parent_close_budget.lock() {
            Ok(parent) => *parent,
            Err(_) => return sync_extend_platform_fs::LinuxStorageCloseBudget::from_deadline(
                std::time::Instant::now(),std::time::Duration::ZERO),
        };
        parent.unwrap_or_else(||self.operation_close_budget())
    }

    pub fn prepare_new(config: LinuxStorageOwnerConfig) -> Result<Self> {
        Self::prepare(config, true, None)
    }

    pub fn reopen_existing(config: LinuxStorageOwnerConfig) -> Result<Self> {
        Self::prepare(config, false, None)
    }

    pub fn prepare_new_with_parent_budget(
        config: LinuxStorageOwnerConfig,
        parent: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> std::result::Result<Self, LinuxStorageOwnerPrepareFailure> {
        match Self::prepare(config, true, Some(parent)) {
            Ok(owner) => Ok(owner),
            Err(ReconcileError::StorageOwnerPrepare(failure)) => Err(*failure),
            Err(error) => Err(LinuxStorageOwnerPrepareFailure::empty(
                error,
                LinuxStorageOwnerPrepareStage::ConfigPreflight,
                parent,
            )),
        }
    }
    pub fn reopen_existing_with_parent_budget(config:LinuxStorageOwnerConfig,
        parent:sync_extend_platform_fs::LinuxStorageCloseBudget)->Result<Self>{
        Self::prepare(config,false,Some(parent))
    }
    /// Reopen one distinct v2 peer inside this original live namespace. The
    /// namespace capability is borrowed, never reconstructed from observations.
    /// Failure retains the exact newly acquired prefix and original first error.
    pub fn reopen_peer_existing_with_parent_budget(
        &self, config: LinuxStorageOwnerConfig,
        parent: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> std::result::Result<Self, LinuxStorageOwnerPrepareFailure> {
        let budget = self.tighten_original_close_budget(parent);
        let result = (|| -> Result<Self> {
            self.verify()?;
            if self.service_probe.is_some() || self.invocation_budget.is_none() || self.config.format_version != 2
                || config.format_version != 2 || config.expected_device == self.config.expected_device
                || config.storage.space_id != self.config.storage.space_id
            { return Err(ReconcileError::Invariant("explicit distinct same-space live local peer required")); }
            for first in [&self.config.backing_image, &self.config.mount_root, &self.config.storage.data_dir] {
                for next in [&config.backing_image, &config.mount_root, &config.storage.data_dir] {
                    if first.starts_with(next) || next.starts_with(first) {
                        return Err(ReconcileError::Invariant("local peer roots must be distinct and nonnested"));
                    }
                }
            }
            Self::prepare_in_namespace(config, false, Some(budget), None, Some(&self.owner))
        })();
        result.map_err(|error| match error {
            ReconcileError::StorageOwnerPrepare(failure) => *failure,
            error => LinuxStorageOwnerPrepareFailure::empty(
                error, LinuxStorageOwnerPrepareStage::ConfigPreflight, budget),
        })
    }
    fn prepare(config: LinuxStorageOwnerConfig, initialize: bool,
        parent:Option<sync_extend_platform_fs::LinuxStorageCloseBudget>) -> Result<Self> {
        Self::prepare_with_service(config,initialize,parent,None)
    }
    pub(crate) fn prepare_service_registered(config: LinuxStorageOwnerConfig, initialize: bool,
        parent: sync_extend_platform_fs::LinuxStorageCloseBudget,
        probe: sync_extend_platform_fs::LinuxStorageServiceProbe)
        -> std::result::Result<Self,LinuxStorageOwnerPrepareFailure> {
        Self::prepare_with_service(config,initialize,Some(parent),Some(probe.clone())).map_err(|error| {
            let mut failure=match error {
                ReconcileError::StorageOwnerPrepare(failure)=>*failure,
                error=>LinuxStorageOwnerPrepareFailure::empty(error,LinuxStorageOwnerPrepareStage::ConfigPreflight,parent),
            };
            failure.service_probe=Some(probe); failure
        })
    }
    fn prepare_with_service(config: LinuxStorageOwnerConfig, initialize: bool,
        parent: Option<sync_extend_platform_fs::LinuxStorageCloseBudget>,
        service_probe: Option<sync_extend_platform_fs::LinuxStorageServiceProbe>) -> Result<Self> {
        Self::prepare_in_namespace(config, initialize, parent, service_probe, None)
    }
    fn prepare_in_namespace(config: LinuxStorageOwnerConfig, initialize: bool,
        parent: Option<sync_extend_platform_fs::LinuxStorageCloseBudget>,
        service_probe: Option<sync_extend_platform_fs::LinuxStorageServiceProbe>,
        peer: Option<&LinuxNamespaceCapability>) -> Result<Self> {
        let check_parent=||->Result<()>{
            if let Some(original) = peer { original.verify()?; }
            if let Some(probe)=&service_probe { probe.check(sync_extend_platform_fs::LinuxStorageServicePhase::Work)?; }
            if parent.is_some_and(|budget|budget.remaining().is_zero()){
                return Err(ReconcileError::ResourceLimit("original Storage owner acquisition deadline exhausted"));
            }
            Ok(())
        };
        check_parent()?;
        let preparation_budget = parent.unwrap_or_else(|| {
            sync_extend_platform_fs::LinuxStorageCloseBudget::from_deadline(
                std::time::Instant::now() + std::time::Duration::from_secs(2),
                std::time::Duration::from_millis(40),
            )
        });
        let mut root_slot = None;
        let mut preflight_stage = LinuxStorageOwnerPrepareStage::ConfigPreflight;
        let preflight = (|| -> Result<_> {
            config.validate(initialize)?;
            preflight_stage = LinuxStorageOwnerPrepareStage::DataRoot;
            open_private_into(&config.storage.data_dir, true, &mut root_slot)?;
            let root = root_slot.as_ref().expect("acquired original data-root FD");
            // Cooperative opening serialization only. It prevents a second
            // storage preflight from opening a first owner's leased metadata.
            // The five mandatory leases and acquired namespace supply ownership.
            root.try_lock_exclusive()?;
            let root_identity = identity(&root.metadata()?);
            layout(&config, initialize, root)?;
            if config.format_version == 2 {
                if initialize {
                    LinuxStorageCasCoordination::preflight_new(root)?;
                } else if config
                    .inside_image_cas
                    .as_ref()
                    .and_then(|cas| cas.expected_layout.as_ref())
                    .is_none_or(|expected| expected.outside_data_root != root_identity)
                {
                    return Err(ReconcileError::Invariant(
                        "inside CAS original outside data root expectation differs; no CREATE",
                    ));
                }
            }
            let bootstrap_budget = if initialize {
                let produce = || {
                    Journal::storage_bootstrap_physical_budget(
                        &config.storage.space_id,
                        config.storage.max_metadata_entries,
                    )
                };
                let budget = match parent {
                    Some(parent) => sync_extend_journal::JournalBackupImage::with_original_inspection_deadline(
                        parent.deadline(), produce,
                    ),
                    None => produce(),
                }?;
                let limits = config.metadata_limits;
                if limits.main < budget.main_bytes_minimum
                    || limits.wal < budget.wal_bytes_minimum
                    || limits.shm < budget.shm_bytes_minimum
                    || limits.rollback_journal < budget.rollback_journal_bytes_minimum
                    || limits.owner_record < budget.owner_record_bytes_minimum
                    || limits.total_physical < budget.total_physical_bytes_minimum
                {
                    return Err(ReconcileError::ResourceLimit(
                        "full storage bootstrap physical classes or aggregate; no originals created",
                    ));
                }
                Some(budget)
            } else {
                None
            };
            check_parent()?;
            // The final namespace acquisition opens and leases the one original
            // image descriptor before reading its full superblock and mounting it.
            // This read-only named identity supplies the expected original key;
            // the constructor refuses replacement before any namespace/loop effect.
            crate::check_ancestors(&config.backing_image)?;
            let image_metadata = fs::symlink_metadata(&config.backing_image)?;
            private(&image_metadata, false)?;
            if !(16 * 1024 * 1024..=16 * 1024 * 1024 * 1024)
                .contains(&image_metadata.len())
            {
                return Err(ReconcileError::Invariant(
                    "bounded preformatted private storage image required",
                ));
            }
            let image_identity = UnixFileKey {
                device: image_metadata.dev(),
                inode: image_metadata.ino(),
            };
            if config.format_version == 2
                && config
                    .inside_image_cas
                    .as_ref()
                    .and_then(|cas| cas.expected_layout.as_ref())
                    .is_some_and(|expected| expected.platform().backing_image != image_identity)
            {
                return Err(ReconcileError::Invariant(
                    "inside CAS original image expectation differs before acquisition",
                ));
            }
            if !initialize {
                match parent {
                    Some(parent) => sync_extend_journal::JournalBackupImage::with_original_inspection_deadline(
                        parent.deadline(), || preflight_identity(&config),
                    ),
                    None => preflight_identity(&config),
                }?;
            }
            LinuxMetadataBudget::preflight_storage_only(
                &config.storage.data_dir,
                root,
                image_identity,
                config.metadata_limits.into(),
                initialize,
            )?;
            // Exact outside metadata ext4/kernel/profile validation above precedes
            // this read-only gate on the same acquired original root descriptor.
            LinuxStorageCasCoordination::preflight_outside_physical_capacity(
                root,
                config
                    .outside_control_budget()?
                    .complete_physical_liability_bytes,
            )?;
            let process_start_ticks = process_start_ticks()?;
            check_parent()?;
            Ok((root_identity, bootstrap_budget, image_identity, process_start_ticks))
        })();
        let (root_identity, bootstrap_budget, image_identity, process_start_ticks) =
            match preflight {
                Ok(values) => values,
                Err(error) => {
                    let mut failure = LinuxStorageOwnerPrepareFailure::empty(
                        error,
                        preflight_stage,
                        preparation_budget,
                    );
                    if let Some(root) = root_slot.take() {
                        failure.originals = Some(LinuxStorageOwnerPrepareOriginals {
                            root: Some(root),
                            namespace: None,
                            coordination: None,
                            metadata: None,
                            inside_cas: None,
                            retirement_inventory: None,
                            retirement_journal_failure: None,
                            cas_failure: None,
                            coordination_failure: None,
                            coordination_acquire_failure: None,
                            metadata_failure: None,
                            namespace_acquire_failure: None,
                            namespace_failure: None,
                            finish_failure: None,
                            native_failure: None,
                            root_closed: None,
                            namespace_closed: None,
                        });
                    }
                    return Err(ReconcileError::StorageOwnerPrepare(Box::new(failure)));
                }
            };
        let root = root_slot.take().expect("preflight retained same root FD");
        let acquired_namespace = if let Some(original) = peer {
            original.acquire_storage_peer_private_ext4_image_retaining(
                &config.backing_image, &config.mount_root, image_identity, preparation_budget)
        } else if let Some(probe) = &service_probe {
            LinuxNamespaceCapability::acquire_storage_only_private_ext4_image_for_service(
                &config.backing_image, &config.mount_root, image_identity,
                preparation_budget, probe.clone())
        } else {
            LinuxNamespaceCapability::acquire_storage_only_private_ext4_image_with_parent_budget(
                &config.backing_image, &config.mount_root, image_identity, preparation_budget)
        };
        let owner = match acquired_namespace {
            Ok(owner) => Arc::new(owner),
            Err(error) => {
                let (reported, namespace_failure) = error.into_error_pair();
                let mut failure = LinuxStorageOwnerPrepareFailure::empty(
                    reported.into(),
                    LinuxStorageOwnerPrepareStage::Namespace,
                    preparation_budget,
                );
                failure.originals = Some(LinuxStorageOwnerPrepareOriginals {
                    root: Some(root),
                    namespace: None,
                    coordination: None,
                    metadata: None,
                    inside_cas: None,
                    retirement_inventory: None,
                            retirement_journal_failure: None,
                    cas_failure: None,
                    coordination_failure: None,
                            coordination_acquire_failure: None,
                    metadata_failure: None,
                    namespace_acquire_failure: Some(namespace_failure),
                    namespace_failure: None,
                    finish_failure: None,
                    native_failure: None,
                    root_closed: None,
                    namespace_closed: None,
                });
                return Err(ReconcileError::StorageOwnerPrepare(Box::new(failure)));
            }
        };
        let mut originals = LinuxStorageOwnerPrepareOriginals {
            root: Some(root),
            namespace: Some(Arc::clone(&owner)),
            coordination: None,
            metadata: None,
            inside_cas: None,
            retirement_inventory: None,
                            retirement_journal_failure: None,
            cas_failure: None,
            coordination_failure: None,
                            coordination_acquire_failure: None,
            metadata_failure: None,
            namespace_acquire_failure: None,
            namespace_failure: None,
            finish_failure: None,
            native_failure: None,
            root_closed: None,
            namespace_closed: None,
        };
        drop(owner);
        let owner = originals.namespace.as_ref().expect("same retained namespace owner");
        let mut preparation_stage = LinuxStorageOwnerPrepareStage::InsideCas;
        let prepared = (|| -> Result<()> {
            check_parent()?;
            // Validate every inside scaffold, expectation and complete image
            // geometry before the first outside sentinel/metadata/CAS CREATE.
            let cas_limits = if config.format_version == 2 {
                let limits = config.inside_cas_limits()?;
                if initialize {
                    LinuxStorageCas::preflight_new(&owner, limits)?;
                }
                Some(limits)
            } else {
                None
            };
            preparation_stage = LinuxStorageOwnerPrepareStage::CasCoordination;
            originals.coordination = if config.format_version == 2 {
                Some(if initialize {
                    LinuxStorageCasCoordination::create_new_retaining(
                        Arc::clone(owner),
                        originals.root.as_ref().expect("same retained root FD"), preparation_budget,
                    ).map_err(|failure| {
                        let (error, failure) = failure.into_error_pair();
                        originals.coordination_acquire_failure = Some(failure);
                        ReconcileError::Io(error)
                    })?
                } else {
                    let expected = config
                        .inside_image_cas
                        .as_ref()
                        .and_then(|cas| cas.expected_layout.as_ref())
                        .ok_or(ReconcileError::Invariant(
                            "inside CAS coordination expectation absent",
                        ))?;
                    LinuxStorageCasCoordination::reopen_existing_retaining(
                        Arc::clone(owner),
                        originals.root.as_ref().expect("same retained root FD"),
                        expected.coordination_key(), preparation_budget,
                    ).map_err(|failure| {
                        let (error, failure) = failure.into_error_pair();
                        originals.coordination_acquire_failure = Some(failure);
                        ReconcileError::Io(error)
                    })?
                })
            } else {
                None
            };
            preparation_stage = LinuxStorageOwnerPrepareStage::JournalMetadata;
            originals.metadata = Some(if initialize {
                LinuxMetadataBudget::prepare_new_storage_only_until(
                    &owner,
                    &config.storage.data_dir,
                    originals.root.as_ref().expect("same retained root FD"),
                    config.metadata_limits.into(),
                    preparation_budget,
                )?
            } else {
                LinuxMetadataBudget::reopen_storage_only_until(
                    &owner,
                    &config.storage.data_dir,
                    originals.root.as_ref().expect("same retained root FD"),
                    config.metadata_limits.into(),
                    preparation_budget,
                )?
            });
            preparation_stage = LinuxStorageOwnerPrepareStage::InsideCas;
            if config.format_version == 2 && initialize {
                let original_coordination = originals.coordination
                    .as_ref()
                    .ok_or(ReconcileError::Invariant(
                        "inside CAS original coordination absent before realm CREATE",
                    ))?
                    .key()?;
                let metadata = originals.metadata.as_ref()
                    .ok_or(ReconcileError::Invariant("fresh Journal metadata absent"))?;
                originals.inside_cas = Some(LinuxStorageCas::create_new_until(
                    Arc::clone(owner),
                    config.inside_cas_limits()?,
                    |layout| {
                        realm_fingerprint(
                            &config,
                            metadata.persistent_owner_generation(),
                            root_identity,
                            original_coordination,
                            layout,
                        )
                        .map(|fingerprint| binding_bytes(&fingerprint))
                        .map_err(|error| std::io::Error::other(error.to_string()))
                    }, preparation_budget,
                )?);
            } else if config.format_version == 2 {
                let expected = config
                    .inside_image_cas
                    .as_ref()
                    .and_then(|cas| cas.expected_layout.as_ref())
                    .ok_or(ReconcileError::Invariant("inside CAS expectation absent"))?;
                let metadata = originals.metadata.as_ref()
                    .ok_or(ReconcileError::Invariant("original Journal metadata absent"))?;
                let coordination = originals.coordination.as_ref()
                    .ok_or(ReconcileError::Invariant("original retirement coordinator absent"))?;
                // These are the actual metadata and coordinator acquired above
                // from this retained root and namespace, not supplied identity
                // strings. Verify their original binding before temporary SQL.
                coordination.verify()?;
                let receipt = metadata.receipt()?;
                if receipt.parent != (UnixFileKey { device: root_identity.device, inode: root_identity.inode })
                    || receipt.owner_generation != owner.owner_generation()
                {
                    return Err(ReconcileError::Invariant("retirement metadata/root/namespace differs"));
                }
                let inventory = if service_probe.is_some() {
                    // A service registration must record its one real SQLite
                    // constructor through the sealed facade. Legacy raw opens
                    // deliberately cannot pass claim_main_open's history gate.
                    let device = config.expected_device.as_ref()
                        .ok_or(ReconcileError::Invariant("exact retirement service device absent"))?;
                    let prepared = Journal::prepare_linux_service_storage_sqlite_retaining(
                        metadata, &config.storage, device,
                    ).map_err(|failure| {
                        let (error, failure) = failure.into_error_pair();
                        originals.retirement_journal_failure = Some(Mutex::new(RetirementJournalFailure::Service(failure)));
                        ReconcileError::from(error)
                    })?;
                    prepared.retirement_inventory_context_and_close(expected.platform()).map_err(|failure| {
                        let (error, failure) = failure.into_error_pair();
                        originals.retirement_journal_failure = Some(Mutex::new(RetirementJournalFailure::Service(failure)));
                        ReconcileError::from(error)
                    })?
                } else {
                    let journal = Journal::open_linux_storage_retaining(
                        metadata, config.storage.max_metadata_entries, Some(coordination.loan()?),
                    ).map_err(|failure| {
                        let (error, failure) = failure.into_error_pair();
                        originals.retirement_journal_failure = Some(Mutex::new(RetirementJournalFailure::Open(failure)));
                        ReconcileError::from(error)
                    })?;
                    let inventory = sync_extend_journal::JournalBackupImage::with_original_inspection_deadline(
                        preparation_budget.deadline(), || journal.unix_storage_retirement_inventory_context(expected.platform()),
                    );
                    let closed = journal.close_linux_storage_cas_coordination_retaining_with_budget(preparation_budget);
                    match (inventory, closed) {
                        (Ok(inventory), Ok(_)) => inventory,
                        (Err(first), Ok(_)) => return Err(first.into()),
                        (result, Err(failure)) => {
                            let (close_error, failure) = failure.into_error_pair();
                            originals.retirement_journal_failure = Some(Mutex::new(RetirementJournalFailure::Close(failure)));
                            return Err(match result {
                                Ok(_) => close_error.into(),
                                Err(first) => ReconcileError::Terminal { first: Box::new(first.into()), later: vec![close_error.into()] },
                            });
                        }
                    }
                };
                // The temporary SQL/VFS has returned its actual closed
                // terminal; recheck the same native parents before CAS reopen.
                coordination.verify()?;
                metadata.verify()?;
                originals.inside_cas = Some(LinuxStorageCas::reopen_existing_with_retirement_prefixes_until(
                    Arc::clone(owner),
                    cas_limits.ok_or(ReconcileError::Invariant(
                        "original inside CAS limits absent",
                    ))?,
                    expected.platform(),
                    &inventory, preparation_budget,
                )?);
                originals.retirement_inventory = Some(inventory);
            }
            preparation_stage = LinuxStorageOwnerPrepareStage::RealmBinding;
            if let Some(cas) = &originals.inside_cas {
                let original_coordination = originals.coordination
                    .as_ref()
                    .ok_or(ReconcileError::Invariant(
                        "inside CAS original coordination absent after metadata reopen",
                    ))?
                    .key()?;
                let fingerprint = realm_fingerprint(
                    &config,
                    originals.metadata.as_ref()
                        .ok_or(ReconcileError::Invariant("original Journal metadata absent"))?
                        .persistent_owner_generation(),
                    root_identity,
                    original_coordination,
                    cas.observation()?.expected_layout,
                )?;
                cas.verify_realm_binding(binding_bytes(&fingerprint))?;
                if config
                    .inside_image_cas
                    .as_ref()
                    .and_then(|cas| cas.expected_layout.as_ref())
                    .is_some_and(|expected| {
                        expected.persistent_metadata_owner_generation
                            != originals.metadata.as_ref().expect("checked original metadata").persistent_owner_generation()
                            || expected.realm_fingerprint != fingerprint
                    })
                {
                    return Err(ReconcileError::Invariant(
                        "actual persistent metadata generation/config/realm binding differs",
                    ));
                }
            }
            Ok(())
        })();
        match prepared {
            Ok(()) => {}
            Err(error) => {
                return Err(ReconcileError::StorageOwnerPrepare(Box::new(
                    LinuxStorageOwnerPrepareFailure {
                        first: error,
                        later: Vec::new(),
                        stage: preparation_stage,
                        budget: preparation_budget,
                        originals: Some(originals),
                        service_probe: service_probe.clone(),
                    },
                )));
            }
        }
        let budget = originals.metadata.take()
            .ok_or(ReconcileError::Invariant("completed Storage metadata budget absent"))?;
        let inside_cas = originals.inside_cas.take();
        let cas_coordination = originals.coordination.take();
        let retirement_inventory = originals.retirement_inventory.take();
        let root = originals.root.take()
            .ok_or(ReconcileError::Invariant("completed Storage root descriptor absent"))?;
        let owner = originals.namespace.take()
            .ok_or(ReconcileError::Invariant("completed Storage namespace owner absent"))?;
        let result = Self {
            invocation_budget: parent,
            service_probe: service_probe.clone(),
            root_identity,
            config,
            owner,
            budget,
            inside_cas,
            cas_coordination,
            root,
            process_start_ticks,
            initialize,
            bootstrap_budget,
            cas_failure: Mutex::new(None),
            retirement_inventory: Mutex::new(retirement_inventory),
            control_loan_issued: AtomicBool::new(false),
            parent_close_budget: Mutex::new(parent),
            control_closed: Mutex::new(None),
        };
        if let Err(error) = result.verify() {
            let close_budget = preparation_budget;
            let mut failure = LinuxStorageOwnerPrepareFailure::empty(
                error,
                LinuxStorageOwnerPrepareStage::FinalOwnerAudit,
                close_budget,
            );
            let terminal = if service_probe.is_some() {
                let mut pending=result.pending_terminal(close_budget);
                pending.note(ReconcileError::Invariant("registered acquired owner awaits same-invocation cleanup"));
                Err(pending)
            } else { result.finish_terminal_retaining(close_budget) };
            match terminal {
                Ok(_) => {}
                Err(finish_failure) => {
                    let (close_error, finish_failure) = finish_failure.into_error_pair();
                    failure.later.push(close_error);
                    failure.originals = Some(LinuxStorageOwnerPrepareOriginals {
                        root: None,
                        namespace: None,
                        coordination: None,
                        metadata: None,
                        inside_cas: None,
                        retirement_inventory: None,
                            retirement_journal_failure: None,
                        cas_failure: None,
                        coordination_failure: None,
                            coordination_acquire_failure: None,
                        metadata_failure: None,
                        namespace_acquire_failure: None,
                        namespace_failure: None,
                        finish_failure: Some(finish_failure),
                        native_failure: None,
                        root_closed: None,
                        namespace_closed: None,
                    });
                }
            }
            return Err(ReconcileError::StorageOwnerPrepare(Box::new(failure)));
        }
        Ok(result)
    }

    pub(crate) fn budget(&self) -> &LinuxMetadataBudget {
        &self.budget
    }

    /// Crate-private inputs for the typed content-free service node. These
    /// return the actual retained originals; public config/path data is not a
    /// namespace or metadata-budget authority.
    pub(crate) fn service_namespace(&self) -> Result<Arc<LinuxNamespaceCapability>> {
        let probe=self.service_probe.as_ref().ok_or(ReconcileError::Invariant(
            "registered service namespace required"))?;
        probe.check(sync_extend_platform_fs::LinuxStorageServicePhase::Work)?;
        self.budget.validate_namespace_owner(&self.owner)?;
        if !self.owner.service_probe().is_some_and(|actual|actual.same_graph(probe)) {
            return Err(ReconcileError::Invariant("same registered namespace graph required"));
        }
        Ok(Arc::clone(&self.owner))
    }
    pub(crate) fn service_config(&self) -> Result<&LinuxStorageOwnerConfig> {
        self.service_probe.as_ref().ok_or(ReconcileError::Invariant(
            "registered service owner required"))?.check(sync_extend_platform_fs::LinuxStorageServicePhase::Work)?;
        Ok(&self.config)
    }
    pub(crate) fn required_service_probe(&self) -> Result<sync_extend_platform_fs::LinuxStorageServiceProbe> {
        self.service_probe.clone().ok_or(ReconcileError::Invariant("registered service owner required"))
    }
    pub(crate) fn service_initializing(&self) -> bool { self.initialize }

    pub(crate) fn issue_original_identity_control_loan(&self) -> Result<File> {
        self.verify()?;
        let original = LinuxStorageCasCoordination::retain_outside_identity(&self.root)?;
        if self.control_loan_issued.swap(true, Ordering::AcqRel) {
            return Err(ReconcileError::Invariant(
                "original storage control loan cannot be reissued",
            ));
        }
        Ok(original)
    }

    /// Create the storage lock under the same retained root descriptor that
    /// defines this owner. The caller must move the returned FD into its
    /// typed acquisition graph before any validation or metadata operation.
    pub(crate) fn create_original_storage_lock_file(&self) -> Result<File> {
        self.verify()?;
        LinuxStorageCasCoordination::create_outside_storage_lock_file(&self.root)
            .map_err(Into::into)
    }

    /// Open and verify the original storage lock through the retained root FD.
    pub(crate) fn open_original_storage_lock_file(&self) -> Result<File> {
        self.verify()?;
        LinuxStorageCasCoordination::open_outside_storage_lock_file(&self.root)
            .map_err(Into::into)
    }

    pub(crate) fn verify_original_storage_lock_file(&self, original: &File) -> Result<()> {
        self.verify()?;
        LinuxStorageCasCoordination::verify_outside_storage_lock_file(&self.root, original)?;
        self.verify()
    }

    /// Apply the captured group to the held fresh lock descriptor. The
    /// restore verifier preflights mode and empty xattrs before any target
    /// creation; this method still rechecks those constraints defensively.
    pub(crate) fn prepare_created_original_storage_lock_file(
        &self,
        original: &File,
        expected: Option<&sync_extend_platform_fs::LinuxFilePermissions>,
    ) -> Result<()> {
        self.verify()?;
        LinuxStorageCasCoordination::verify_outside_storage_lock_file(&self.root, original)?;
        if let Some(expected) = expected {
            LinuxStorageCasCoordination::restore_outside_storage_lock_permissions(
                &self.root,
                original,
                expected,
            )?;
        }
        self.verify_original_storage_lock_file(original)
    }

    /// Create the fresh device identity slot through the retained original
    /// storage root. The returned descriptor must be moved into the node's
    /// acquisition graph before writing so failures retain that exact file.
    pub(crate) fn create_original_identity_control_file(&self) -> Result<File> {
        self.verify()?;
        if self.control_loan_issued.compare_exchange(
            false,
            true,
            Ordering::AcqRel,
            Ordering::Acquire,
        ).is_err() {
            return Err(ReconcileError::Invariant(
                "original storage identity control cannot be reissued",
            ));
        }
        // The platform creator returns immediately after the exclusive
        // openat CREATE. The caller must retain this FD in its acquisition
        // graph before asking us to validate or apply metadata.
        LinuxStorageCasCoordination::create_outside_identity_file(&self.root)
            .map_err(Into::into)
    }

    /// Validate the just-created identity only after the acquiring node has
    /// stored the original FD in its retained failure graph. For archive
    /// restores, apply and verify the exact archived metadata through that FD.
    pub(crate) fn prepare_created_original_identity_control(
        &self,
        original: &File,
        expected: Option<&sync_extend_platform_fs::LinuxFilePermissions>,
    ) -> Result<()> {
        self.verify()?;
        LinuxStorageCasCoordination::verify_created_outside_identity_file(&self.root, original)?;
        if let Some(expected) = expected {
            LinuxStorageCasCoordination::restore_outside_identity_permissions(
                &self.root,
                original,
                expected,
            )?;
        }
        self.verify()
    }

    /// Sync the held identity's directory entry and recheck the same FD and
    /// exact slot after its caller has written and synced the protected bytes.
    pub(crate) fn finish_created_original_identity_control(
        &self,
        original: &File,
        device: &DeviceId,
        expected: Option<&sync_extend_platform_fs::LinuxFilePermissions>,
    ) -> Result<()> {
        LinuxStorageCasCoordination::sync_outside_identity_directory(&self.root)?;
        self.verify_original_identity_control(original, device)?;
        if let Some(expected) = expected {
            let actual = sync_extend_platform_fs::LinuxMetadataBudget::capture_file_permissions(original)?;
            if &actual != expected {
                return Err(ReconcileError::Invariant(
                    "restored protected identity metadata changed after write",
                ));
            }
        }
        self.verify()
    }

    pub(crate) fn verify_original_identity_control(
        &self,
        original: &File,
        device: &DeviceId,
    ) -> Result<()> {
        self.original_identity_signing_key(original, device).map(|_| ())
    }

    // Same FD/key/metadata checks for verification and transport derivation.
    // Private callers cannot substitute a pathname load or a new device seed.
    fn original_identity_signing_key(&self, original: &File, device: &DeviceId)
        -> Result<ed25519_dalek::SigningKey> {
        self.verify()?;
        LinuxStorageCasCoordination::verify_outside_identity(&self.root, original)?;
        let before = original.metadata()?;
        let mut secret = [0u8; 32];
        original.read_exact_at(&mut secret, 0)?;
        let actual = ed25519_dalek::SigningKey::from_bytes(&secret);
        let mut extra = [0u8; 1];
        if original.read_at(&mut extra, 32)? != 0
            || DeviceId::from_public_key(actual.verifying_key().as_bytes()) != *device
            || !stable(&before, &original.metadata()?)
        {
            return Err(ReconcileError::Invariant(
                "held original storage signing identity changed",
            ));
        }
        LinuxStorageCasCoordination::verify_outside_identity(&self.root, original)?;
        self.verify()?;
        Ok(actual)
    }

    pub(crate) fn service_transport_identity_from_original(&self, original: &File,
        device: &DeviceId) -> Result<sync_extend_transport::TransportIdentity> {
        self.required_service_probe()?.check(sync_extend_platform_fs::LinuxStorageServicePhase::Work)?;
        let key = self.original_identity_signing_key(original, device)?;
        let identity = sync_extend_transport::TransportIdentity::from_signing_key(
            self.config.storage.space_id.clone(), key)?;
        self.verify_original_identity_control(original, device)?;
        self.required_service_probe()?.check(sync_extend_platform_fs::LinuxStorageServicePhase::Work)?;
        Ok(identity)
    }

    pub(crate) fn record_original_control_close_retaining(
        &self,
        traffic: &mut Option<sync_extend_journal::StorageTrafficLedgerClosed>,
        lock: &mut Option<sync_extend_platform_fs::LinuxStorageOutsideFileClosed>,
        identity: &mut Option<sync_extend_platform_fs::LinuxStorageOutsideFileClosed>,
    ) -> Result<()> {
        let (Some(observed_traffic), Some(observed_lock), Some(observed_identity)) =
            (traffic.as_ref(), lock.as_ref(), identity.as_ref())
        else {
            return Err(ReconcileError::Invariant(
                "complete actual storage control close prefix required",
            ));
        };
        if !self.control_loan_issued.load(Ordering::Acquire)
            || LinuxStorageObjectIdentity::from(observed_traffic.original().parent)
                != self.root_identity
            || observed_traffic.original().active_sqlite_files != 0
            || observed_traffic.original().files.len() != 3
            || observed_lock.identity().device != self.root_identity.device
            || observed_identity.identity().device != self.root_identity.device
        {
            return Err(ReconcileError::Invariant(
                "actual original storage control descriptor closure required",
            ));
        }
        let mut closed = self
            .control_closed
            .lock()
            .map_err(|_| ReconcileError::Invariant("original control close mutex poisoned"))?;
        if closed.is_some() {
            return Err(ReconcileError::Invariant(
                "original control close already recorded",
            ));
        }
        *closed = Some(OriginalStorageControlClosed {
            _traffic: OriginalStorageTrafficClosed::Legacy(
                traffic.take().expect("verified actual traffic prefix")),
            _lock: lock.take().expect("verified actual lock prefix"),
            _identity: identity.take().expect("verified actual identity prefix"),
        });
        Ok(())
    }

    /// Record a service actor's actual ledger+VFS+duplicate terminal together
    /// with the original storage lock and identity FDs. This does not infer
    /// closure from SQL row counts, VFS unregister, or process state.
    pub(crate) fn record_original_service_control_close_retaining(
        &self,
        traffic: &mut Option<sync_extend_platform_fs::LinuxServiceTrafficClosed>,
        lock: &mut Option<sync_extend_platform_fs::LinuxStorageOutsideFileClosed>,
        identity: &mut Option<sync_extend_platform_fs::LinuxStorageOutsideFileClosed>,
    ) -> Result<LinuxServiceControlCloseRecord> {
        // Capture the actual registered graph before moving any terminal.
        let probe = self.required_service_probe()?.clone();
        let (Some(traffic_closed),Some(lock_closed),Some(identity_closed))=(traffic.as_ref(),lock.as_ref(),identity.as_ref()) else {
            return Err(ReconcileError::Invariant("complete actual service traffic/control close prefix required"));
        };
        let observation=traffic_closed.original();
        let duplicate=traffic_closed.duplicate();
        if !self.control_loan_issued.load(Ordering::Acquire)
            || LinuxStorageObjectIdentity::from(observation.parent)!=self.root_identity
            || observation.active_sqlite_files!=0
            || observation.files.len()!=3
            || !observation.files.iter().any(|file|file.identity==duplicate.identity)
            || lock_closed.identity().device!=self.root_identity.device
            || identity_closed.identity().device!=self.root_identity.device
        {
            return Err(ReconcileError::Invariant(
                "actual service traffic duplicate and storage controls must be closed"));
        }
        let mut closed=self.control_closed.lock()
            .map_err(|_|ReconcileError::Invariant("original control close mutex poisoned"))?;
        if closed.is_some(){return Err(ReconcileError::Invariant("original control close already recorded"));}
        *closed=Some(OriginalStorageControlClosed{
            _traffic:OriginalStorageTrafficClosed::Service(traffic.take().expect("verified traffic terminal")),
            _lock:lock.take().expect("verified lock terminal"),
            _identity:identity.take().expect("verified identity terminal"),
        });
        Ok(LinuxServiceControlCloseRecord { probe })
    }

    pub(crate) fn has_inside_cas(&self) -> bool {
        self.config.format_version == 2 && self.inside_cas.is_some()
    }

    pub(crate) fn inside_cas(&self) -> Result<&LinuxStorageCas> {
        self.verify()?;
        self.inside_cas.as_ref().ok_or(ReconcileError::Invariant(
            "explicit v2 original inside-image CAS required",
        ))
    }

    pub(crate) fn open_journal_retaining(&self) -> std::result::Result<Journal, sync_extend_journal::LinuxStorageJournalOpenFailure> {
        if self.service_probe.is_some() {
            return Err(sync_extend_journal::LinuxStorageJournalOpenFailure::before_acquisition(
                sync_extend_journal::JournalError::Invariant("registered owner cannot use legacy Journal opener")));
        }
        // The caller has already verified the same acquired owner. Any error
        // after the actual coordination loan enters this Journal's own stage.
        if let Err(error)=self.verify(){return Err(sync_extend_journal::LinuxStorageJournalOpenFailure::before_acquisition(
            sync_extend_journal::JournalError::Io(std::io::Error::other(error))));}
        let original = self.cas_coordination.as_ref().map(|coordination| coordination.loan()).transpose();
        match original {
            Ok(original) => Journal::open_linux_storage_retaining(&self.budget,self.config.storage.max_metadata_entries,original),
            Err(error) => Err(sync_extend_journal::LinuxStorageJournalOpenFailure::before_acquisition(error.into())),
        }
    }

    pub(crate) fn open_journal(&self) -> Result<Journal> {
        if self.service_probe.is_some() {
            return Err(ReconcileError::Invariant("registered owner cannot use legacy Journal opener"));
        }
        self.verify()?;
        if let Some(original) = &self.cas_coordination {
            Ok(Journal::open_with_linux_storage_cas_coordination(
                &self.budget,
                self.config.storage.max_metadata_entries,
                original.loan()?,
            )?)
        } else {
            Ok(Journal::open_with_linux_metadata_budget(
                &self.budget,
                self.config.storage.max_metadata_entries,
            )?)
        }
    }

    /// Cache only fully audited accounting expectations before the original
    /// Journal callbacks end. This never retains a native creator capability.
    pub(crate) fn remember_retirement_inventory(&self, journal: &Journal) -> Result<()> {
        self.verify()?;
        let Some(cas) = &self.inside_cas else {
            return Ok(());
        };
        let budget=self.node_close_budget();
        if budget.remaining().is_zero(){return Err(ReconcileError::ResourceLimit("Storage retirement inventory original deadline exhausted"));}
        let context = sync_extend_journal::JournalBackupImage::with_original_inspection_deadline(
            budget.deadline(),||journal.unix_storage_retirement_inventory_context(cas.observation()?.expected_layout))?;
        cas.inventory_with_retirement_prefixes_with_budget(&context,budget)?;
        if budget.remaining().is_zero(){return Err(ReconcileError::ResourceLimit("Storage retirement inventory original deadline exhausted after scan"));}
        *self.retirement_inventory.lock().map_err(|_| {
            ReconcileError::Invariant("original retirement accounting mutex poisoned")
        })? = Some(context);
        self.verify()
    }

    pub(crate) fn poison_inside_cas(&self, error: impl std::fmt::Display) {
        // A real failed read/verify/close prevents future operations and success
        // receipts; this flag cannot supply a kernel close or native authority.
        if let Ok(mut failure) = self.cas_failure.lock() {
            if failure.is_none() {
                let mut first = error.to_string();
                if self.has_inside_cas() {
                    if let Err(retained) = self.budget.fail_storage_cas_receive() {
                        first.push_str(&format!(
                            "; original durable receive refusal checkpoint also failed: {retained}"
                        ));
                    }
                }
                *failure = Some(first);
            }
        }
    }

    pub(crate) fn begin_inside_cas_receive(&self) -> std::io::Result<()> {
        self.verify()
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        if !self.has_inside_cas() {
            return Err(std::io::Error::other(
                "explicit original inside CAS required before durable receive arm",
            ));
        }
        self.budget.begin_storage_cas_receive()
    }

    pub(crate) fn complete_inside_cas_receive(&self) -> std::io::Result<()> {
        self.verify()
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        if !self.has_inside_cas() {
            return Err(std::io::Error::other(
                "explicit original inside CAS required at durable receive completion",
            ));
        }
        if self.budget.has_pending_storage_cas_receive() {
            self.budget.complete_storage_cas_receive()
        } else {
            Ok(())
        }
    }

    pub(crate) fn has_pending_inside_cas_receive(&self) -> bool {
        self.has_inside_cas() && self.budget.has_pending_storage_cas_receive()
    }

    pub(crate) fn verify_config(&self, config: &StorageNodeConfig, initialize: bool) -> Result<()> {
        self.verify()?;
        if config != &self.config.storage || initialize != self.initialize {
            return Err(ReconcileError::Invariant(
                "storage configuration or constructor differs from its live owner",
            ));
        }
        Ok(())
    }

    pub(crate) fn service_probe(&self) -> Option<sync_extend_platform_fs::LinuxStorageServiceProbe> {
        self.service_probe.clone()
    }
    pub(crate) fn check_service_phase(&self, phase: sync_extend_platform_fs::LinuxStorageServicePhase) -> Result<()> {
        if let Some(probe)=&self.service_probe { probe.check(phase)?; } Ok(())
    }
    pub fn verify(&self) -> Result<()> {
        if let Some(probe)=&self.service_probe { probe.check_current()?; }
        if let Some(parent) = self.invocation_budget {
            custody::check_budget(parent)?;
        }
        if let Some(failure) = self
            .cas_failure
            .lock()
            .map_err(|_| {
                ReconcileError::Invariant("inside CAS actual failure diagnostics mutex is poisoned")
            })?
            .as_ref()
        {
            return Err(std::io::Error::other(format!(
                "inside CAS prior actual integrity/lease/close failure: {failure}"
            ))
            .into());
        }
        self.owner.verify()?;
        self.budget.validate_namespace_owner(&self.owner)?;
        private(&self.root.metadata()?, true)?;
        let named = fs::symlink_metadata(&self.config.storage.data_dir)?;
        if named.file_type().is_symlink()
            || self.root_identity != identity(&named)
            || self.root_identity != identity(&self.root.metadata()?)
            || process_start_ticks()? != self.process_start_ticks
            || !root_names(&self.config.storage.data_dir)?.is_subset(&allowed_names(&self.config))
        {
            return Err(ReconcileError::Unstable);
        }
        match (
            &self.inside_cas,
            &self.cas_coordination,
            self.config.format_version,
        ) {
            (None, None, 1) => verify_v1_cas_coordination(&self.root)?,
            (Some(cas), Some(coordination), 2) => {
                coordination.verify()?;
                let fingerprint = realm_fingerprint(
                    &self.config,
                    self.budget.persistent_owner_generation(),
                    self.root_identity,
                    coordination.key()?,
                    cas.observation()?.expected_layout,
                )?;
                cas.verify_realm_binding(binding_bytes(&fingerprint))?;
                coordination.verify()?;
            }
            _ => {
                return Err(ReconcileError::Invariant(
                    "original owner version and acquired inside CAS/coordination differ",
                ))
            }
        }
        self.owner.verify()?;
        if let Some(parent) = self.invocation_budget { custody::check_budget(parent)?; }
        if let Some(probe)=&self.service_probe { probe.check_current()?; }
        Ok(())
    }

    pub(crate) fn verify_journal(&self, journal: &Journal, device: &DeviceId) -> Result<(SpaceId, DeviceId)> {
        self.verify()?;
        if self
            .config
            .expected_device
            .as_ref()
            .is_some_and(|expected| expected != device)
            || journal.linux_metadata_receipt()?.is_none()
        {
            return Err(ReconcileError::Invariant(
                "storage Journal lacks its original full-FD owner or identity",
            ));
        }
        let coordination = journal.linux_storage_cas_coordination_key()?;
        if let Some(original) = &self.cas_coordination {
            if coordination != Some(original.key()?) {
                return Err(ReconcileError::Invariant(
                    "v2 storage Journal lacks its actual original CAS coordination loan",
                ));
            }
        } else if coordination.is_some() {
            return Err(ReconcileError::Invariant(
                "v1 storage Journal cannot acquire an inside CAS binding from matching IDs",
            ));
        }
        let max = self.config.storage.max_metadata_entries;
        journal.storage_identity_inventory(
            &self.config.storage.space_id,
            device,
            max,
            TreeRestoreInventoryLimits {
                max_rows: max,
                max_logical_bytes: (max as u64).saturating_mul(1024),
            },
        )?;
        // The exact three typed rows were matched in that same read snapshot,
        // including absence of a worktree or any other local_state key. These
        // short-lived facts are consumed by the current verification only.
        self.verify()?;
        Ok((self.config.storage.space_id.clone(), device.clone()))
    }

    pub(crate) fn capture_description(&self)->Result<Vec<u8>> {
        self.verify()?;
        if root_names(&self.config.storage.data_dir)?.contains(&std::ffi::OsString::from("cas")) {
            return Err(std::io::Error::new(std::io::ErrorKind::Unsupported,"outside/v1 CAS present; no actual stopped-source producer for that original namespace").into());
        }
        Ok(serde_json::to_vec(&self.config)?)
    }
    pub(crate) fn capture_permissions(&self)->Result<Vec<(String,(u32,u32,u32,Vec<(Vec<u8>,Vec<u8>)>))>> {
        self.verify()?;
        let mut result=vec![("data_root".into(),LinuxMetadataBudget::capture_file_permissions(&self.root)?)];
        result.extend(self.budget.capture_permissions()?.into_iter().map(|(name,value)|(format!("metadata/{name}"),value)));
        result.extend(self.inside_cas()?.capture_permissions()?.into_iter().map(|(name,value)|(format!("inside/{name}"),value)));
        self.verify()?;Ok(result)
    }
    pub fn observation(&self) -> Result<LinuxStorageOwnerObservation> {
        self.verify()?;
        let volume = self.owner.volume().observation();
        Ok(LinuxStorageOwnerObservation {
            format_version: self.config.format_version,
            scope: if self.has_inside_cas() {
                "linux-storage-only-full-journal-fd-inside-cas-v2"
            } else {
                "linux-storage-only-full-journal-fd-v1"
            },
            process_id: std::process::id(),
            process_start_ticks: self.process_start_ticks,
            policy_fingerprint: self.config.owner_config_fingerprint()?,
            backing_image: self.owner.backing_image_key().into(),
            namespace: self.owner.namespace_key().into(),
            mounted_root: volume.root_key.into(),
            runtime_mount_id: volume.runtime_mount_id,
            metadata: metadata_observation(
                self.budget.receipt()?,
                self.budget.persistent_owner_generation(),
            ),
            bootstrap_budget: self.bootstrap_budget.clone(),
            outside_control_budget: self.config.outside_control_budget()?,
            native_inspection_authority: false,
            marker_creation_authority: false,
            payload_move_authority: false,
            deletion_authority: false,
            pending_resume_authority: false,
            helpers_started: false,
            worktree: None,
            inside_cas: self.inside_cas_observation()?,
        })
    }

    fn inside_cas_observation(&self) -> Result<Option<LinuxStorageInsideCasObservation>> {
        let Some(cas) = &self.inside_cas else {
            return Ok(None);
        };
        let original = cas.observation()?;
        let coordination = self
            .cas_coordination
            .as_ref()
            .ok_or(ReconcileError::Invariant(
                "original inside CAS observation lacks coordination",
            ))?
            .key()?;
        let fingerprint = realm_fingerprint(
            &self.config,
            self.budget.persistent_owner_generation(),
            self.root_identity,
            coordination,
            original.expected_layout,
        )?;
        cas.verify_realm_binding(binding_bytes(&fingerprint))?;
        let layout = original.expected_layout;
        Ok(Some(LinuxStorageInsideCasObservation {
            format_version: 1,
            scope: "linux-storage-fixed-inside-image-cas-fd-v1",
            expected_layout: LinuxStorageInsideCasExpectation {
                format_version: 1,
                layout_version: layout.format_version,
                realm: LinuxStorageCasRealm::NewInsideImage,
                storage_policy: self.config.storage.fingerprint()?,
                owner_config_fingerprint: self.config.owner_config_fingerprint()?,
                realm_fingerprint: fingerprint,
                persistent_metadata_owner_generation: self.budget.persistent_owner_generation(),
                outside_data_root: self.root_identity,
                cas_access_lock: coordination.into(),
                backing_image: layout.backing_image.into(),
                image_filesystem_id: layout.image_filesystem_id,
                mounted_root_inode: layout.mounted_root_inode,
                cas_inode: layout.cas_inode,
                objects_inode: layout.objects_inode,
                temporary_inode: layout.temporary_inode,
                realm_inode: layout.realm_inode,
                owner_uid: layout.owner_uid,
            },
            current_owner_generation: original.owner_generation,
            namespace: original.namespace.into(),
            runtime_mount_id: original.runtime_mount_id,
            mounted_root: original.mounted_root.into(),
            cas: original.cas.into(),
            objects: original.objects.into(),
            temporary: original.temporary.into(),
            realm: original.realm.into(),
            max_payload_bytes: original.limits.max_payload_bytes,
            max_entries: original.limits.max_entries,
            complete_image_physical_liability_bytes: original.physical_liability_bytes,
            fixed_image_relative_layout: ["cas", "cas/objects", "cas/tmp", "cas/realm-v1"],
            outside_cas_adopted: false,
            cooperative_lock_native_writer_authority: false,
            native_inspection_authority: false,
            native_admission_authority: false,
            marker_creation_authority: false,
            payload_move_authority: false,
            deletion_authority: false,
            terminal_authority: false,
            release_authority: false,
            cleanup_authority: false,
            pending_resume_authority: false,
        }))
    }

    /// v2 rejection checks run while every base original still lives. They are
    /// not a close receipt: finish must subsequently perform each actual close,
    /// metadata checkpoint and normal kernel namespace/mount/loop release.
    pub fn verify_finish_constraints(&self) -> Result<()> {
        self.verify()?;
        if !self.has_inside_cas() {
            return Err(ReconcileError::Invariant(
                "inside CAS finish constraints require the explicit v2 owner",
            ));
        }
        // Budget owns namespace identity projections and real metadata FDs,
        // not another Arc<LinuxNamespaceCapability>. Each acquired base layout
        // and base cooperative coordinator has exactly one namespace Arc.
        let base_namespace_owners = 1
            + usize::from(self.inside_cas.is_some())
            + usize::from(self.cas_coordination.is_some());
        if Arc::strong_count(&self.owner) != base_namespace_owners {
            return Err(ReconcileError::Invariant(
                "actual original Journal/CAS/coordination guards or loans remain active",
            ));
        }
        if self.budget.receipt()?.storage_active_sqlite_files != Some(0) {
            return Err(ReconcileError::Invariant(
                "actual full-FD SQLite files remain active before any owner FD close",
            ));
        }
        if self.control_loan_issued.load(Ordering::Acquire)
            && self
                .control_closed
                .lock()
                .map_err(|_| ReconcileError::Invariant("original control close mutex poisoned"))?
                .is_none()
        {
            return Err(ReconcileError::Invariant(
                "actual original traffic, storage lock and identity descriptor closes absent",
            ));
        }
        let cas = self.inside_cas.as_ref().ok_or(ReconcileError::Invariant(
            "actual inside CAS base originals absent",
        ))?;
        let inventory = self.retirement_inventory.lock().map_err(|_| {
            ReconcileError::Invariant("original retirement accounting mutex poisoned")
        })?;
        if let Some(inventory) = inventory.as_ref() {
            cas.verify_closed_constraints_with_retirement_prefixes(inventory)?;
        } else {
            cas.verify_closed_constraints()?;
        }
        self.cas_coordination
            .as_ref()
            .ok_or(ReconcileError::Invariant(
                "actual inside CAS base sentinel absent",
            ))?
            .verify()?;
        self.owner.verify()?;
        Ok(())
    }

    /// Compatibility report wrapper; errors keep every remaining actual original.
    pub fn finish(self) -> Result<LinuxStorageOwnerClosed> {
        self.finish_terminal_retaining(
            sync_extend_platform_fs::LinuxStorageCloseBudget::from_deadline(
                std::time::Instant::now() + std::time::Duration::from_secs(2),
                std::time::Duration::from_millis(40),
            ),
        )
        .map(|terminal| terminal.observation)
        .map_err(LinuxStorageOwnerFinishFailure::retain_and_report)
    }
    pub fn finish_terminal_retaining(
        self,
        budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> std::result::Result<LinuxStorageOwnerTerminal, LinuxStorageOwnerFinishFailure> {
        let mut failure = self.pending_terminal(budget);
        failure.advance();
        if failure.first.is_none() && failure.budget.remaining().is_zero() {
            failure.note(ReconcileError::ResourceLimit("Storage owner original deadline exhausted before terminal return"));
        }
        if failure.first.is_none() {
            Ok(LinuxStorageOwnerTerminal {
                service_probe: failure.service_probe.clone(),
                observation: failure.closed_observation.take().expect("all actual owner terminals"),
                _namespace: failure.namespace_closed.take().expect("actual namespace terminal"),
            })
        } else { Err(failure) }
    }
    fn pending_terminal(self, budget: sync_extend_platform_fs::LinuxStorageCloseBudget) -> LinuxStorageOwnerFinishFailure {
        let budget=self.tighten_original_close_budget(budget);
        LinuxStorageOwnerFinishFailure {
            service_probe:self.service_probe.clone(),
            first: None,
            later: Vec::new(),
            budget,
            original: Some(self),
            closing: None,
            cas_failure: None,
            coordination_failure: None,
            metadata_failure: None,
            namespace_failure: None,
            native_failures: Vec::new(),
            actual_closed_descriptors: 0,
            closed_observation: None,
            namespace_closed: None,
            all_original_resources_closed: false,
        }
    }
}

/// Unforgeable same-owner terminal. Serialized telemetry cannot construct it.
pub struct LinuxStorageOwnerTerminal {
    service_probe: Option<sync_extend_platform_fs::LinuxStorageServiceProbe>,
    observation: LinuxStorageOwnerClosed,
    _namespace: sync_extend_platform_fs::LinuxNamespaceReleased,
}
impl LinuxStorageOwnerTerminal {
    pub(crate) fn matches_service(&self, probe:&sync_extend_platform_fs::LinuxStorageServiceProbe)->bool {
        self.service_probe.as_ref().is_some_and(|actual|actual.same_graph(probe))
    }
    pub fn observation(&self) -> &LinuxStorageOwnerClosed {
        &self.observation
    }
}

struct FinishingStorageOwner {
    owner: Option<Arc<LinuxNamespaceCapability>>,
    metadata: Option<LinuxMetadataBudget>,
    cas: Option<LinuxStorageCas>,
    coordination: Option<LinuxStorageCasCoordination>,
    root: Option<File>,
    inventory: Option<LinuxStorageRetirementInventoryContext>,
    process_start_ticks: u64,
    inside: bool,
    original_layout: Option<LinuxStorageInsideCasObservation>,
    original_control_close: Option<LinuxStorageControlClosedObservation>,
    persistent: [u8; 16],
    receipt: Option<LinuxMetadataReceipt>,
}

pub struct LinuxStorageOwnerFinishFailure {
    service_probe: Option<sync_extend_platform_fs::LinuxStorageServiceProbe>,
    first: Option<ReconcileError>,
    later: Vec<ReconcileError>,
    budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    original: Option<LinuxStorageOwner>,
    closing: Option<FinishingStorageOwner>,
    cas_failure: Option<sync_extend_platform_fs::LinuxStorageCasCloseFailure>,
    coordination_failure: Option<sync_extend_platform_fs::LinuxStorageCasCoordinationCloseFailure>,
    metadata_failure: Option<sync_extend_platform_fs::LinuxMetadataBudgetCloseFailure>,
    namespace_failure: Option<sync_extend_platform_fs::LinuxNamespaceReleaseFailure>,
    native_failures: Vec<sync_extend_platform_fs::UnixOriginalResourceCloseFailure>,
    actual_closed_descriptors: usize,
    closed_observation: Option<LinuxStorageOwnerClosed>,
    namespace_closed: Option<sync_extend_platform_fs::LinuxNamespaceReleased>,
    all_original_resources_closed: bool,
}
impl std::fmt::Debug for LinuxStorageOwnerFinishFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxStorageOwnerFinishFailure")
            .field("first", &self.first)
            .field("later", &self.later)
            .field("cas", &self.cas_failure)
            .field("coordination", &self.coordination_failure)
            .field("metadata", &self.metadata_failure)
            .field("namespace", &self.namespace_failure)
            .field("native", &self.native_failures)
            .field("retained", &self.has_retained_originals())
            .finish()
    }
}
impl LinuxStorageOwnerFinishFailure {
    fn note(&mut self, error: ReconcileError) {
        if self.first.is_none() {
            self.first = Some(error)
        } else {
            self.later.push(error)
        }
    }
    fn advance(&mut self) {
        if let Some(probe)=&self.service_probe {
            let result=probe.tighten_root(self.budget).and_then(|()|
                probe.check(sync_extend_platform_fs::LinuxStorageServicePhase::Owner));
            if let Err(error)=result { self.note(error.into()); return; }
        }
        if self.all_original_resources_closed {
            return;
        }
        if self.budget.remaining().is_zero() {
            self.note(ReconcileError::ResourceLimit("Storage owner close parent deadline exhausted; same graph retained"));
            return;
        }
        if let Some(original) = self.original.take() {
            // Historical operation failure remains an error, but cannot replace
            // the actual terminal attempts or permanently gate safe child close.
            if let Err(error) = original.verify() {
                self.note(error)
            }
            let ready = (|| -> Result<()> {
                let expected = 1
                    + usize::from(original.inside_cas.is_some())
                    + usize::from(original.cas_coordination.is_some());
                if Arc::strong_count(&original.owner) != expected {
                    return Err(ReconcileError::Invariant(
                        "actual Journal/CAS/guard namespace loans remain",
                    ));
                }
                if original.budget.receipt()?.storage_active_sqlite_files != Some(0) {
                    return Err(ReconcileError::Invariant(
                        "actual SQLite/VFS files remain before owner terminal",
                    ));
                }
                if original.control_loan_issued.load(Ordering::Acquire)
                    && original
                        .control_closed
                        .lock()
                        .map_err(|_| {
                            ReconcileError::Invariant("original control close mutex poisoned")
                        })?
                        .is_none()
                {
                    return Err(ReconcileError::Invariant(
                        "actual node control terminal prefix absent",
                    ));
                }
                Ok(())
            })();
            if let Err(error) = ready {
                self.note(error);
                self.original = Some(original);
                return;
            }
            let original_layout = match original.inside_cas_observation() {
                Ok(layout) => layout,
                Err(error) => {
                    self.note(error);
                    None
                }
            };
            let inside = original.has_inside_cas();
            let persistent = original.budget.persistent_owner_generation();
            if self.budget.remaining().is_zero() {
                self.note(ReconcileError::ResourceLimit("Storage owner close preflight exhausted parent deadline; same owner retained"));
                self.original = Some(original);
                return;
            }
            let LinuxStorageOwner {
                owner,
                budget,
                inside_cas,
                cas_coordination,
                root,
                process_start_ticks,
                retirement_inventory,
                control_closed,
                ..
            } = original;
            let inventory = match retirement_inventory.into_inner() {
                Ok(inventory) => inventory,
                Err(poisoned) => {
                    self.note(ReconcileError::Invariant(
                        "original retirement accounting mutex poisoned",
                    ));
                    poisoned.into_inner()
                }
            };
            let controls = match control_closed.into_inner() {
                Ok(controls) => controls,
                Err(poisoned) => {
                    self.note(ReconcileError::Invariant(
                        "original control close mutex poisoned",
                    ));
                    poisoned.into_inner()
                }
            };
            let original_control_close =
                controls
                    .as_ref()
                    .map(|closed| LinuxStorageControlClosedObservation {
                        traffic_original_file_count: closed._traffic.original().files.len(),
                        traffic_original_directory_descriptor_count: closed
                            ._traffic
                            .original()
                            .retained_directory_descriptors,
                        traffic_duplicate_main: closed
                            ._traffic
                            .original_duplicate_identity()
                            .into(),
                        storage_lock: closed._lock.identity().into(),
                        device_secret: closed._identity.identity().into(),
                        actual_traffic_sqlite_and_vfs_closed: true,
                        actual_all_control_descriptors_closed: true,
                    });
            self.closing = Some(FinishingStorageOwner {
                owner: Some(owner),
                metadata: Some(budget),
                cas: inside_cas,
                coordination: cas_coordination,
                root: Some(root),
                inventory,
                process_start_ticks,
                inside,
                original_layout,
                original_control_close,
                persistent,
                receipt: None,
            });
        }
        let Some(mut original) = self.closing.take() else {
            return;
        };
        let progress = (|| -> bool {
            macro_rules! retain_on_deadline {
                () => {
                    if self.budget.remaining().is_zero() {
                        self.note(ReconcileError::ResourceLimit("Storage owner child close deadline exhausted; same graph retained"));
                        return false;
                    }
                };
            }
            retain_on_deadline!();
            if let Some(failure) = self.cas_failure.take() {
                let (error, failure) = failure
                    .close_remaining_with_budget(self.budget)
                    .into_error_pair();
                let retained = failure.has_retained_originals();
                self.note(error.into());
                self.cas_failure = Some(failure);
                if retained {
                    return false;
                }
            } else if let Some(cas) = original.cas.take() {
                if let Err(failure) =
                    cas.close_retaining_with_budget(original.inventory.clone(), self.budget)
                {
                    let (error, failure) = failure.into_error_pair();
                    let retained = failure.has_retained_originals();
                    self.note(error.into());
                    self.cas_failure = Some(failure);
                    if retained {
                        return false;
                    }
                }
            }
            retain_on_deadline!();
            if let Some(failure) = self.coordination_failure.take() {
                let (error, failure) = failure.close_remaining_with_budget(self.budget).into_error_pair();
                let retained = failure.has_retained_originals();
                self.note(error.into());
                self.coordination_failure = Some(failure);
                if retained {
                    return false;
                }
            } else if let Some(coordination) = original.coordination.take() {
                if let Err(failure) = coordination.close_retaining_with_budget(self.budget) {
                    let (error, failure) = failure.into_error_pair();
                    let retained = failure.has_retained_originals();
                    self.note(error.into());
                    self.coordination_failure = Some(failure);
                    if retained {
                        return false;
                    }
                }
            }
            retain_on_deadline!();
            if let Some(failure) = self.metadata_failure.take() {
                let (error, mut failure) = failure
                    .close_remaining_with_budget(self.budget)
                    .into_error_pair();
                let retained = failure.has_retained_originals();
                self.note(error.into());
                if !retained {
                    original.receipt = failure.take_actual_closed_prefix()
                }
                self.metadata_failure = Some(failure);
                if retained {
                    return false;
                }
            } else if let Some(metadata) = original.metadata.take() {
                match metadata.close_original_retaining_with_budget(self.budget) {
                    Ok(receipt) => original.receipt = Some(receipt),
                    Err(failure) => {
                        let (error, mut failure) = failure.into_error_pair();
                        let retained = failure.has_retained_originals();
                        self.note(error.into());
                        if !retained {
                            original.receipt = failure.take_actual_closed_prefix()
                        }
                        self.metadata_failure = Some(failure);
                        if retained {
                            return false;
                        }
                    }
                }
            }
            if !self.native_failures.is_empty() {
                return false;
            }
            retain_on_deadline!();
            if let Some(failure) = self.namespace_failure.take() {
                let (error, failure) = failure
                    .close_remaining_with_budget(self.budget)
                    .into_error_pair();
                let retained = failure.has_retained_originals();
                self.note(error.into());
                self.namespace_failure = Some(failure);
                if retained {
                    return false;
                }
            } else if let Some(owner) = original.owner.take() {
                let owner = match Arc::try_unwrap(owner) {
                    Ok(owner) => owner,
                    Err(owner) => {
                        original.owner = Some(owner);
                        self.note(ReconcileError::Invariant(
                            "same original namespace still has live loans",
                        ));
                        return false;
                    }
                };
                match owner.release_unarmed_mount_retaining(self.budget) {
                    Ok(closed) => self.namespace_closed = Some(closed),
                    Err(failure) => {
                        let (error, failure) = failure.into_error_pair();
                        let retained = failure.has_retained_originals();
                        self.note(error.into());
                        self.namespace_failure = Some(failure);
                        if retained {
                            return false;
                        }
                    }
                }
            }
            retain_on_deadline!();
            if let Some(root) = original.root.take() {
                let mut close = sync_extend_platform_fs::UnixOriginalCloseAttempt::new();
                close.close_file(root);
                match close.finish() {
                    Ok(closed) => {
                        self.actual_closed_descriptors += closed.actual_closed_descriptors()
                    }
                    Err(failure) => {
                        let (error, failure) = failure.into_error_pair();
                        self.actual_closed_descriptors += failure.actual_closed_descriptors;
                        self.note(error.into());
                        self.native_failures.push(failure);
                        return false;
                    }
                }
            }
            true
        })();
        if !progress {
            self.closing = Some(original);
            return;
        }
        self.all_original_resources_closed = true;
        let Some(receipt) = original.receipt.take() else {
            self.note(ReconcileError::Invariant(
                "actual metadata terminal receipt absent",
            ));
            return;
        };
        let inside_cas = if original.inside {
            match original.original_layout.take() {
                Some(layout) => Some(LinuxStorageInsideCasClosed {
                    original_layout: layout,
                    original_realm_file_and_lease_closed: true,
                    original_inside_directory_fds_closed: true,
                    original_cooperative_sentinel_fds_closed: true,
                    retired_native_cleanup_authority: false,
                }),
                None => {
                    self.note(ReconcileError::Invariant(
                        "actual inside CAS original layout absent",
                    ));
                    return;
                }
            }
        } else {
            None
        };
        self.closed_observation = Some(LinuxStorageOwnerClosed {
            format_version: if original.inside { 2 } else { 1 },
            process_id: std::process::id(),
            process_start_ticks: original.process_start_ticks,
            metadata: metadata_observation(receipt, original.persistent),
            all_sqlite_connections_closed: true,
            original_mount_released: true,
            original_loop_released: true,
            helpers_started: false,
            pending_resume_authority: false,
            inside_cas,
            original_control_close: original.original_control_close.take(),
        });
    }
    pub fn first_error(&self) -> &ReconcileError {
        self.first.as_ref().expect("owner terminal first error")
    }
    pub fn later_errors(&self) -> &[ReconcileError] {
        &self.later
    }
    pub fn has_retained_originals(&self) -> bool {
        self.original.is_some()
            || self.closing.is_some()
            || !self.native_failures.is_empty()
            || self.namespace_failure.as_ref().is_some_and(
                sync_extend_platform_fs::LinuxNamespaceReleaseFailure::has_retained_originals,
            )
    }
    pub fn close_budget(&self) -> sync_extend_platform_fs::LinuxStorageCloseBudget {
        self.budget
    }
    pub fn cas_failure(&self) -> Option<&sync_extend_platform_fs::LinuxStorageCasCloseFailure> {
        self.cas_failure.as_ref()
    }
    pub fn coordination_failure(
        &self,
    ) -> Option<&sync_extend_platform_fs::LinuxStorageCasCoordinationCloseFailure> {
        self.coordination_failure.as_ref()
    }
    pub fn metadata_failure(
        &self,
    ) -> Option<&sync_extend_platform_fs::LinuxMetadataBudgetCloseFailure> {
        self.metadata_failure.as_ref()
    }
    pub fn namespace_failure(
        &self,
    ) -> Option<&sync_extend_platform_fs::LinuxNamespaceReleaseFailure> {
        self.namespace_failure.as_ref()
    }
    pub fn native_failures(&self) -> &[sync_extend_platform_fs::UnixOriginalResourceCloseFailure] {
        &self.native_failures
    }
    pub(crate) fn take_service_terminal(&mut self, probe:&sync_extend_platform_fs::LinuxStorageServiceProbe)
        -> Option<LinuxStorageOwnerTerminal> {
        if !self.all_original_resources_closed || !self.service_probe.as_ref().is_some_and(|actual|actual.same_graph(probe)) { return None; }
        Some(LinuxStorageOwnerTerminal { service_probe:self.service_probe.clone(),
            observation:self.closed_observation.take()?, _namespace:self.namespace_closed.take()? })
    }
    pub fn actual_all_original_resources_closed(&self) -> bool {
        self.all_original_resources_closed
    }
    pub fn actual_closed_prefix(&self) -> Option<&LinuxStorageOwnerClosed> {
        self.closed_observation.as_ref()
    }
    pub fn close_remaining(mut self) -> Self {
        self.advance();
        self
    }
    pub fn close_remaining_with_budget(
        mut self,
        parent: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> Self {
        self.budget = self.budget.tighten(parent);
        self.advance();
        self
    }
    pub fn into_error_pair(mut self) -> (ReconcileError, Self) {
        let first = self.first.take().expect("owner terminal first error");
        let later = std::mem::take(&mut self.later);
        let shared = Arc::new(if later.is_empty() {
            first
        } else {
            ReconcileError::Terminal {
                first: Box::new(first),
                later,
            }
        });
        self.first = Some(ReconcileError::SharedStorageClose(Arc::clone(&shared)));
        (ReconcileError::SharedStorageClose(shared), self)
    }
    pub fn retain_and_report(self) -> ReconcileError {
        let (error, retained) = self.into_error_pair();
        let _ = Box::leak(Box::new(retained));
        error
    }
}
impl Drop for LinuxStorageOwnerFinishFailure {
    fn drop(&mut self) {
        if self.has_retained_originals() {
            let _ = Box::leak(Box::new((
                self.original.take(),
                self.closing.take(),
                self.cas_failure.take(),
                self.coordination_failure.take(),
                self.metadata_failure.take(),
                self.namespace_failure.take(),
                std::mem::take(&mut self.native_failures),
            )));
        }
    }
}
