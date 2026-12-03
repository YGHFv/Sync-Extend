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
use sync_extend_core_model::{storage_node::StorageNodeConfig, ContentId, DeviceId};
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

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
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
#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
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
}

struct OriginalStorageControlClosed {
    _traffic: sync_extend_journal::StorageTrafficLedgerClosed,
    _lock: sync_extend_platform_fs::LinuxStorageOutsideFileClosed,
    _identity: sync_extend_platform_fs::LinuxStorageOutsideFileClosed,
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
    absolute(path)?;
    crate::check_ancestors(path)?;
    let before = fs::symlink_metadata(path)?;
    private(&before, directory)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(NO_FOLLOW | CLOSE_ON_EXEC | NONBLOCK | if directory { DIRECTORY } else { 0 })
        .open(path)?;
    let opened = file.metadata()?;
    private(&opened, directory)?;
    if before.file_type().is_symlink() || identity(&before) != identity(&opened) {
        return Err(ReconcileError::Unstable);
    }
    Ok(file)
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
    pub fn prepare_new(config: LinuxStorageOwnerConfig) -> Result<Self> {
        Self::prepare(config, true)
    }

    pub fn reopen_existing(config: LinuxStorageOwnerConfig) -> Result<Self> {
        Self::prepare(config, false)
    }

    fn prepare(config: LinuxStorageOwnerConfig, initialize: bool) -> Result<Self> {
        config.validate(initialize)?;
        let root = open_private(&config.storage.data_dir, true)?;
        let (root_identity, bootstrap_budget, process_start_ticks, image_identity) =
            Self::preflight_original_owner(&config, initialize, &root, None)?;
        let owner = Arc::new(
            LinuxNamespaceCapability::acquire_storage_only_private_ext4_image(
                &config.backing_image,
                &config.mount_root,
                image_identity,
            )?,
        );
        let mut children = custody::OwnerChildren::default();
        let prepared = Self::prepare_original_children(
            &config,
            initialize,
            &owner,
            &root,
            root_identity,
            &mut children,
            None,
        )
        .map(|()| {
            (
                children.metadata.take().expect("original metadata"),
                children.inside_cas.take(),
                children.coordination.take(),
                children.inventory.take(),
            )
        });
        // Legacy successful acquisition keeps its independent later close
        // epoch. The retaining entry preserves these children on any refusal.
        drop(children);
        let (budget, inside_cas, cas_coordination, retirement_inventory) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                // Local original FDs have closed; no persistent prefix is
                // erased or adopted. Normal kernel unmount still must succeed.
                let release = Arc::try_unwrap(owner)
                    .map_err(|_| {
                        std::io::Error::other(
                            "original storage namespace still has live dependents",
                        )
                    })
                    .and_then(LinuxNamespaceCapability::release_unarmed_mount);
                if let Err(release) = release {
                    return Err(std::io::Error::other(format!(
                        "{error}; storage metadata preparation owner release refused: {release}"
                    ))
                    .into());
                }
                return Err(error);
            }
        };
        let result = Self {
            invocation_budget: None,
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
            control_closed: Mutex::new(None),
        };
        if let Err(error) = result.verify() {
            if let Err(closed) = result.finish() {
                return Err(std::io::Error::other(format!(
                    "{error}; original storage preparation close also refused: {closed}"
                ))
                .into());
            }
            return Err(error);
        }
        Ok(result)
    }

    // Shared preparation sequence. Each successful child is installed before
    // its next fallible verification; the typed caller keeps these on failure.
    fn preflight_original_owner(
        config: &LinuxStorageOwnerConfig,
        initialize: bool,
        root: &File,
        parent: Option<sync_extend_platform_fs::LinuxStorageCloseBudget>,
    ) -> Result<(
        LinuxStorageObjectIdentity,
        Option<StorageJournalBootstrapBudget>,
        u64,
        UnixFileKey,
    )> {
        // Cooperative opening serialization only. It prevents a second
        // storage preflight from opening a first owner's leased metadata.
        // The five mandatory leases and acquired namespace supply ownership.
        if let Some(parent) = parent {
            custody::check_budget(parent)?;
        }
        root.try_lock_exclusive()?;
        let root_identity = identity(&root.metadata()?);
        layout(config, initialize, root)?;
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
            let budget = Journal::storage_bootstrap_physical_budget(
                &config.storage.space_id,
                config.storage.max_metadata_entries,
            )?;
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
        // The final namespace acquisition opens and leases the one original
        // image descriptor before reading its full superblock and mounting it.
        // This read-only named identity supplies the expected original key;
        // the constructor refuses replacement before any namespace/loop effect.
        crate::check_ancestors(&config.backing_image)?;
        let image_metadata = fs::symlink_metadata(&config.backing_image)?;
        private(&image_metadata, false)?;
        if !(16 * 1024 * 1024..=16 * 1024 * 1024 * 1024).contains(&image_metadata.len()) {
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
            preflight_identity(&config)?;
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
        if let Some(parent) = parent {
            custody::check_budget(parent)?;
        }
        Ok((
            root_identity,
            bootstrap_budget,
            process_start_ticks,
            image_identity,
        ))
    }

    fn prepare_original_children(
        config: &LinuxStorageOwnerConfig,
        initialize: bool,
        owner: &Arc<LinuxNamespaceCapability>,
        root: &File,
        root_identity: LinuxStorageObjectIdentity,
        children: &mut custody::OwnerChildren,
        parent: Option<sync_extend_platform_fs::LinuxStorageCloseBudget>,
    ) -> Result<()> {
        if let Some(parent) = parent {
            custody::check_budget(parent)?;
        }
        // Validate every inside scaffold, expectation and complete image
        // geometry before the first outside sentinel/metadata/CAS CREATE.
        let cas_limits = if config.format_version == 2 {
            let limits = config.inside_cas_limits()?;
            if initialize {
                LinuxStorageCas::preflight_new(owner, limits)?;
            }
            Some(limits)
        } else {
            None
        };
        if let Some(parent) = parent {
            custody::check_budget(parent)?;
        }
        children.coordination = if config.format_version == 2 {
            Some(if initialize {
                LinuxStorageCasCoordination::create_new(Arc::clone(owner), root)?
            } else {
                let expected = config
                    .inside_image_cas
                    .as_ref()
                    .and_then(|cas| cas.expected_layout.as_ref())
                    .ok_or(ReconcileError::Invariant(
                        "inside CAS coordination expectation absent",
                    ))?;
                LinuxStorageCasCoordination::reopen_existing(
                    Arc::clone(owner),
                    root,
                    expected.coordination_key(),
                )?
            })
        } else {
            None
        };
        if let Some(parent) = parent {
            custody::check_budget(parent)?;
        }
        children.metadata = Some(match (initialize, parent) {
            (true, Some(parent)) => LinuxMetadataBudget::prepare_new_storage_only_until(
                owner,
                &config.storage.data_dir,
                root,
                config.metadata_limits.into(),
                parent,
            )?,
            (false, Some(parent)) => LinuxMetadataBudget::reopen_storage_only_until(
                owner,
                &config.storage.data_dir,
                root,
                config.metadata_limits.into(),
                parent,
            )?,
            (true, None) => LinuxMetadataBudget::prepare_new_storage_only(
                owner,
                &config.storage.data_dir,
                root,
                config.metadata_limits.into(),
            )?,
            (false, None) => LinuxMetadataBudget::reopen_storage_only(
                owner,
                &config.storage.data_dir,
                root,
                config.metadata_limits.into(),
            )?,
        });
        if let Some(parent) = parent {
            custody::check_budget(parent)?;
        }
        let budget = children.metadata.as_ref().expect("original metadata");
        let coordination = &children.coordination;
        children.inside_cas = if config.format_version == 2 && initialize {
            let original_coordination = coordination
                .as_ref()
                .ok_or(ReconcileError::Invariant(
                    "inside CAS original coordination absent before realm CREATE",
                ))?
                .key()?;
            let make_binding = |layout: sync_extend_platform_fs::LinuxStorageCasExpectedLayout| {
                realm_fingerprint(
                    config,
                    budget.persistent_owner_generation(),
                    root_identity,
                    original_coordination,
                    layout,
                )
                .map(|fingerprint| binding_bytes(&fingerprint))
                .map_err(|error| std::io::Error::other(error))
            };
            Some(match parent {
                Some(parent) => LinuxStorageCas::create_new_until(
                    Arc::clone(owner),
                    config.inside_cas_limits()?,
                    make_binding,
                    parent,
                )?,
                None => LinuxStorageCas::create_new(
                    Arc::clone(owner),
                    config.inside_cas_limits()?,
                    make_binding,
                )?,
            })
        } else if config.format_version == 2 {
            let expected = config
                .inside_image_cas
                .as_ref()
                .and_then(|cas| cas.expected_layout.as_ref())
                .ok_or(ReconcileError::Invariant("inside CAS expectation absent"))?;
            let journal = Journal::open_with_linux_storage_cas_coordination(
                budget,
                config.storage.max_metadata_entries,
                coordination
                    .as_ref()
                    .ok_or(ReconcileError::Invariant(
                        "original retirement catalog requires the reopened coordinator",
                    ))?
                    .loan()?,
            )?;
            let inventory = journal.unix_storage_retirement_inventory_context(expected.platform());
            let closed = journal.close_linux_storage_cas_coordination();
            let inventory = match (inventory, closed) {
                (Ok(inventory), Ok(())) => inventory,
                (Err(error), Ok(())) | (Ok(_), Err(error)) => return Err(error.into()),
                (Err(error), Err(closed)) => {
                    return Err(ReconcileError::Terminal {
                        first: Box::new(error.into()),
                        later: vec![closed.into()],
                    })
                }
            };
            let limits = cas_limits.ok_or(ReconcileError::Invariant(
                "original inside CAS limits absent",
            ))?;
            let cas = match parent {
                Some(parent) => LinuxStorageCas::reopen_existing_with_retirement_prefixes_until(
                    Arc::clone(owner),
                    limits,
                    expected.platform(),
                    &inventory,
                    parent,
                )?,
                None => LinuxStorageCas::reopen_existing_with_retirement_prefixes(
                    Arc::clone(owner),
                    limits,
                    expected.platform(),
                    &inventory,
                )?,
            };
            children.inventory = Some(inventory);
            Some(cas)
        } else {
            None
        };
        if let Some(parent) = parent {
            custody::check_budget(parent)?;
        }
        if let Some(cas) = &children.inside_cas {
            let original_coordination = coordination
                .as_ref()
                .ok_or(ReconcileError::Invariant(
                    "inside CAS original coordination absent after metadata reopen",
                ))?
                .key()?;
            let fingerprint = realm_fingerprint(
                config,
                budget.persistent_owner_generation(),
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
                        != budget.persistent_owner_generation()
                        || expected.realm_fingerprint != fingerprint
                })
            {
                return Err(ReconcileError::Invariant(
                    "actual persistent metadata generation/config/realm binding differs",
                ));
            }
        }
        if let Some(parent) = parent {
            custody::check_budget(parent)?;
        }
        Ok::<_, ReconcileError>(())
    }

    fn prepare_with_custody(
        config: LinuxStorageOwnerConfig,
        initialize: bool,
        parent: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> std::result::Result<Self, LinuxStorageOwnerFailure> {
        use custody::{check_budget, NamespaceOriginal, OwnerOriginals};
        let mut originals = OwnerOriginals::default();
        let preflight = (|| {
            check_budget(parent)?;
            config.validate(initialize)?;
            originals.open_root(&config.storage.data_dir, parent)?;
            Self::preflight_original_owner(
                &config,
                initialize,
                originals.root.as_ref().expect("original outside root"),
                Some(parent),
            )
        })();
        let (root_identity, bootstrap_budget, process_start_ticks, image_identity) = match preflight
        {
            Ok(values) => values,
            Err(error) => return Err(LinuxStorageOwnerFailure::new(error, originals, parent)),
        };
        let acquired = LinuxNamespaceCapability::acquire_storage_only_private_ext4_image_retaining(
            &config.backing_image,
            &config.mount_root,
            image_identity,
            parent,
        );
        let owner = match acquired {
            Ok(owner) => Arc::new(owner),
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                originals.namespace = Some(NamespaceOriginal::Acquire(failure));
                return Err(LinuxStorageOwnerFailure::new(
                    error.into(),
                    originals,
                    parent,
                ));
            }
        };
        // The only extra Arc is this temporary borrow of the retained slot.
        originals.namespace = Some(NamespaceOriginal::Live(Arc::clone(&owner)));
        let prepared = Self::prepare_original_children(
            &config,
            initialize,
            &owner,
            originals.root.as_ref().expect("original outside root"),
            root_identity,
            &mut originals.children,
            Some(parent),
        );
        drop(owner);
        if let Err(error) = prepared {
            return Err(LinuxStorageOwnerFailure::new(error, originals, parent));
        }
        let owner = match originals.namespace.take().expect("original namespace") {
            NamespaceOriginal::Live(owner) => owner,
            _ => unreachable!("actual complete acquisition"),
        };
        let result = Self {
            invocation_budget: Some(parent),
            config,
            root_identity,
            process_start_ticks,
            initialize,
            bootstrap_budget,
            owner,
            root: originals.root.take().expect("original outside root"),
            budget: originals
                .children
                .metadata
                .take()
                .expect("original metadata"),
            inside_cas: originals.children.inside_cas.take(),
            cas_coordination: originals.children.coordination.take(),
            cas_failure: Mutex::new(None),
            retirement_inventory: Mutex::new(originals.children.inventory.take()),
            control_loan_issued: AtomicBool::new(false),
            control_closed: Mutex::new(None),
        };
        if let Err(error) = result.verify() {
            let budget = parent;
            return match result.finish_retaining(budget) {
                Ok(_) => Err(LinuxStorageOwnerFailure::new(
                    error,
                    OwnerOriginals::default(),
                    budget,
                )),
                Err(failure) => Err(failure.with_prior_error(error)),
            };
        }
        Ok(result)
    }

    pub(crate) fn budget(&self) -> &LinuxMetadataBudget {
        &self.budget
    }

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

    pub(crate) fn verify_original_identity_control(
        &self,
        original: &File,
        device: &DeviceId,
    ) -> Result<()> {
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
        self.verify()
    }

    pub(crate) fn record_original_control_close(
        &self,
        traffic: sync_extend_journal::StorageTrafficLedgerClosed,
        lock: sync_extend_platform_fs::LinuxStorageOutsideFileClosed,
        identity: sync_extend_platform_fs::LinuxStorageOutsideFileClosed,
    ) -> Result<()> {
        if !self.control_loan_issued.load(Ordering::Acquire)
            || LinuxStorageObjectIdentity::from(traffic.original().parent) != self.root_identity
            || traffic.original().active_sqlite_files != 0
            || traffic.original().files.len() != 3
            || lock.identity().device != self.root_identity.device
            || identity.identity().device != self.root_identity.device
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
            _traffic: traffic,
            _lock: lock,
            _identity: identity,
        });
        Ok(())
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

    pub(crate) fn open_journal(&self) -> Result<Journal> {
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
        let context = journal
            .unix_storage_retirement_inventory_context(cas.observation()?.expected_layout)?;
        cas.inventory_with_retirement_prefixes(&context)?;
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

    pub fn verify(&self) -> Result<()> {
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
        if let Some(parent) = self.invocation_budget {
            custody::check_budget(parent)?;
        }
        Ok(())
    }

    pub(crate) fn verify_journal(&self, journal: &Journal, device: &DeviceId) -> Result<()> {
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
        let inventory = journal.storage_inventory(
            &self.config.storage.space_id,
            max,
            TreeRestoreInventoryLimits {
                max_rows: max,
                max_logical_bytes: (max as u64).saturating_mul(1024),
            },
        )?;
        let keys: BTreeSet<_> = inventory
            .rows()
            .iter()
            .filter(|row| row.table() == "local_state")
            .map(|row| row.primary_key().to_vec())
            .collect();
        let required: BTreeSet<_> = ["device_id", "space_id", "storage_role"]
            .into_iter()
            .map(|key| vec![key.to_owned()])
            .collect();
        if keys != required
            || journal.state("device_id")?.as_deref() != Some(device.as_str())
            || journal.state("space_id")?.as_deref() != Some(self.config.storage.space_id.as_str())
            || journal.state("storage_role")?.as_deref() != Some("storage-v1")
        {
            return Err(ReconcileError::Invariant(
                "storage-only Journal requires exactly its original three identity rows",
            ));
        }
        self.verify()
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

    /// Call after dropping every StorageNode and its CAS/Journal callbacks.
    /// Never delete persistent files or unfamiliar residue during closure.
    pub fn finish(self) -> Result<LinuxStorageOwnerClosed> {
        let inside = self.has_inside_cas();
        let mut first = if inside {
            self.verify_finish_constraints()
        } else {
            self.verify()
        }
        .err();
        let original_layout = self.inside_cas_observation();
        if let Err(error) = &original_layout {
            first.get_or_insert_with(|| {
                ReconcileError::Io(std::io::Error::other(error.to_string()))
            });
        }
        let Self {
            owner,
            budget,
            process_start_ticks,
            root,
            inside_cas,
            cas_coordination,
            retirement_inventory,
            control_loan_issued,
            control_closed,
            ..
        } = self;
        let inventory = match retirement_inventory.into_inner() {
            Ok(inventory) => inventory,
            Err(poisoned) => {
                first.get_or_insert(ReconcileError::Invariant(
                    "original retirement accounting mutex poisoned",
                ));
                poisoned.into_inner()
            }
        };
        let control_closed = match control_closed.into_inner() {
            Ok(closed) => closed,
            Err(poisoned) => {
                first.get_or_insert(ReconcileError::Invariant(
                    "original control close mutex poisoned",
                ));
                poisoned.into_inner()
            }
        };
        if control_loan_issued.load(Ordering::Acquire) && control_closed.is_none() {
            first.get_or_insert(ReconcileError::Invariant(
                "actual original traffic, lock and identity descriptor closes absent",
            ));
        }
        let original_control_close =
            control_closed
                .as_ref()
                .map(|closed| LinuxStorageControlClosedObservation {
                    traffic_original_file_count: closed._traffic.original().files.len(),
                    traffic_original_directory_descriptor_count: closed
                        ._traffic
                        .original()
                        .retained_directory_descriptors,
                    traffic_duplicate_main: closed._traffic.original_duplicate_identity().into(),
                    storage_lock: closed._lock.identity().into(),
                    device_secret: closed._identity.identity().into(),
                    actual_traffic_sqlite_and_vfs_closed: true,
                    actual_all_control_descriptors_closed: true,
                });
        if let Some(cas) = inside_cas {
            let closed = if let Some(inventory) = inventory.as_ref() {
                cas.close_with_retirement_prefixes(inventory)
            } else {
                cas.close()
            };
            if let Err(error) = closed {
                first.get_or_insert(error.into());
            }
        } else if inside {
            first.get_or_insert(ReconcileError::Invariant(
                "original inside CAS close absent",
            ));
        }
        if let Some(coordination) = cas_coordination {
            if let Err(error) = coordination.close() {
                first.get_or_insert(error.into());
            }
        } else if inside {
            first.get_or_insert(ReconcileError::Invariant(
                "original CAS sentinel close absent",
            ));
        }
        let persistent = budget.persistent_owner_generation();
        let receipt = budget.close_original();
        if let Err(error) = &receipt {
            first.get_or_insert_with(|| {
                ReconcileError::Io(std::io::Error::new(error.kind(), error.to_string()))
            });
        }
        if let Err(error) = LinuxStorageCasCoordination::close_outside_root(root) {
            first.get_or_insert(error.into());
        }
        let release = Arc::try_unwrap(owner)
            .map_err(|_| {
                std::io::Error::other("original namespace still has active Journal/CAS/guard loans")
            })
            .and_then(LinuxNamespaceCapability::release_unarmed_mount);
        if let Err(error) = release {
            first.get_or_insert(error.into());
        }
        if let Some(error) = first {
            return Err(error);
        }
        let inside_cas = if inside {
            Some(LinuxStorageInsideCasClosed {
                original_layout: original_layout?.ok_or(ReconcileError::Invariant(
                    "actual v2 original inside layout absent at close",
                ))?,
                original_realm_file_and_lease_closed: true,
                original_inside_directory_fds_closed: true,
                original_cooperative_sentinel_fds_closed: true,
                retired_native_cleanup_authority: false,
            })
        } else {
            None
        };
        Ok(LinuxStorageOwnerClosed {
            format_version: if inside { 2 } else { 1 },
            process_id: std::process::id(),
            process_start_ticks,
            metadata: metadata_observation(receipt?, persistent),
            all_sqlite_connections_closed: true,
            original_mount_released: true,
            original_loop_released: true,
            helpers_started: false,
            pending_resume_authority: false,
            inside_cas,
            original_control_close,
        })
    }
}
