//! Worktree-free Storage archive semantics. Verified data is never native custody.
use super::{
    file_content::FileClosure,
    layout::{ArchiveBounds, ArchiveRole, FramedNodeArchive},
};
use crate::{LinuxStorageOwnerConfig, ReconcileError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use sync_extend_core_model::{
    Change, ContentId, DeviceId, SpaceId, storage_node::StorageNodeConfig,
};
use sync_extend_journal::{
    JournalBackupImage, JournalStoredRow, NodeInspectionBounds, VerifiedStorageTrafficImage,
};

type Permissions = (u32, u32, u32, Vec<(Vec<u8>, Vec<u8>)>);

/// All serialized fields remain observations; there is deliberately no native issuer.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StorageArchiveDescriptor {
    pub format_version: u32,
    pub role: String,
    pub source_platform: String,
    pub storage: StorageNodeConfig,
    pub owner_description: LinuxStorageOwnerConfig,
    pub source_schema: u32,
    pub all_journal_rows: ContentId,
    pub traffic_rows: ContentId,
    pub permissions: Vec<(String, Permissions)>,
    pub lock_permissions: Permissions,
    pub identity_permissions: Permissions,
    pub traffic_permissions: Vec<(String, Permissions)>,
    pub payload_permissions: Vec<(String, Permissions)>,
    pub all_cas_objects: Vec<(String, u64, (u64, u64))>,
    pub worktree: Option<std::path::PathBuf>,
    pub native_target_issuer: bool,
}

fn permissions(value: &Permissions) -> Result<()> {
    let (uid, _gid, mode, attributes) = value;
    if *uid != 0 || mode & !0o7777 != 0 || mode & 0o7077 != 0 {
        return Err(ReconcileError::Invariant(
            "Storage original root ownership/private permissions differ",
        ));
    }
    let mut names = BTreeSet::new();
    let mut total = 0usize;
    for (name, bytes) in attributes {
        total = total
            .checked_add(bytes.len())
            .ok_or(ReconcileError::ResourceLimit("Storage xattr size overflow"))?;
        if name.is_empty()
            || name.len() > 255
            || name.contains(&0)
            || !names.insert(name)
            || total > 65_536
        {
            return Err(ReconcileError::Invariant(
                "Storage original complete xattr bounds/duplicates",
            ));
        }
    }
    Ok(())
}
fn named_permissions(values: &[(String, Permissions)]) -> Result<BTreeSet<&str>> {
    let mut names = BTreeSet::new();
    for (name, value) in values {
        if name.is_empty()
            || name.len() > 4096
            || name.contains('\0')
            || !names.insert(name.as_str())
        {
            return Err(ReconcileError::Invariant(
                "Storage original metadata names/duplicates",
            ));
        }
        permissions(value)?;
    }
    Ok(names)
}

/// Bounded immutable rows, signatures, policies and full content closure were verified.
/// No target path has been created or adopted and no live service is reconstructed.
pub struct VerifiedStorageArchive {
    pub(crate) archive: FramedNodeArchive,
    pub(crate) descriptor: StorageArchiveDescriptor,
    pub(crate) journal_rows: Vec<JournalStoredRow>,
    pub(crate) traffic: VerifiedStorageTrafficImage,
    pub(crate) inspection: NodeInspectionBounds,
    physical_cas_bytes: u64,
}
impl VerifiedStorageArchive {
    pub fn digest(&self) -> &ContentId {
        self.archive.digest()
    }
    pub fn bytes(&self) -> &[u8] {
        self.archive.bytes()
    }
    pub fn space(&self) -> &SpaceId {
        &self.descriptor.storage.space_id
    }
    pub fn device(&self) -> &DeviceId {
        self.archive.device_id()
    }
    pub fn config(&self) -> &StorageNodeConfig {
        &self.descriptor.storage
    }
    pub fn schema(&self) -> u32 {
        self.descriptor.source_schema
    }
    pub fn journal_rows(&self) -> &[JournalStoredRow] {
        &self.journal_rows
    }
    pub(crate) fn journal_image(&self)->Result<&[u8]> {
        self.archive.section(&ArchiveRole::Journal).ok_or(ReconcileError::Invariant("Storage original Journal image absent"))
    }
    pub fn physical_cas_bytes(&self) -> u64 {
        self.physical_cas_bytes
    }
    pub fn charged_traffic_bytes(&self) -> u64 {
        self.traffic.charged_bytes()
    }
    pub(crate) fn identity_permissions(
        &self,
    ) -> sync_extend_platform_fs::LinuxFilePermissions {
        self.descriptor.identity_permissions.clone()
    }
    pub(crate) fn lock_permissions(&self) -> &sync_extend_platform_fs::LinuxFilePermissions {
        &self.descriptor.lock_permissions
    }
    pub(crate) fn owner_permissions(
        &self,
    ) -> &[(String, sync_extend_platform_fs::LinuxFilePermissions)] {
        &self.descriptor.permissions
    }
    pub(crate) fn traffic_permissions(
        &self,
    ) -> &[(String, sync_extend_platform_fs::LinuxFilePermissions)] {
        &self.descriptor.traffic_permissions
    }

    /// The current fresh creator has fixed directory and SQLite-file modes;
    /// payload metadata can be changed only through its retained payload FD.
    /// Reject any archive tuple outside that reproducible set while still in
    /// the immutable preparation phase, before acquiring or creating a target.
    pub(crate) fn preflight_reproducible_restore_metadata(&self) -> Result<()> {
        fn exact(value: &Permissions, mode: u32) -> bool {
            value.0 == 0 && value.1 == 0 && value.2 == mode && value.3.is_empty()
        }
        fn same_fd_metadata_supported(value: &Permissions, mode: u32) -> bool {
            value.0 == 0
                && value.2 == mode
                && value.3.iter().all(|(name, _)| name.starts_with(b"user."))
        }

        if !exact(&self.descriptor.lock_permissions, 0o600) {
            return Err(ReconcileError::Invariant(
                "Storage lock metadata is outside fresh creator support",
            ));
        }
        // Identity and payload are the two families with a real same-FD
        // metadata consumer. `permissions` has already bounded xattrs and
        // rejected group/other or special mode bits above.
        if !same_fd_metadata_supported(&self.descriptor.identity_permissions, 0o600) {
            return Err(ReconcileError::Invariant(
                "Storage identity metadata is outside same-FD creator support",
            ));
        }

        for (name, permissions) in &self.descriptor.permissions {
            let expected_mode = if let Some(shard) = name.strip_prefix("inside/objects/") {
                if shard.len() != 2
                    || !shard
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                {
                    return Err(ReconcileError::Invariant(
                        "Storage CAS shard metadata name is invalid",
                    ));
                }
                0o700
            } else {
                match name.as_str() {
                "data_root"
                | "metadata/metadata_directory"
                | "inside/mounted_root"
                | "inside/cas"
                | "inside/objects"
                | "inside/temporary" => 0o700,
                "metadata/main"
                | "metadata/wal"
                | "metadata/shm"
                | "metadata/rollback_journal"
                | "metadata/owner_record"
                | "inside/realm" => 0o600,
                _ => {
                    return Err(ReconcileError::Invariant(
                        "Storage restore metadata family has no fresh creator",
                    ));
                }
                }
            };
            if !exact(permissions, expected_mode) {
                return Err(ReconcileError::Invariant(
                    "Storage restore directory/metadata permissions are not reproducible",
                ));
            }
        }

        for (name, permissions) in &self.descriptor.traffic_permissions {
            if !matches!(name.as_str(), "main" | "wal" | "rollback_journal")
                || !exact(permissions, 0o600)
            {
                return Err(ReconcileError::Invariant(
                    "Storage traffic restore metadata is outside native ledger creator support",
                ));
            }
        }
        if !self
            .descriptor
            .traffic_permissions
            .iter()
            .any(|(name, _)| name == "main")
        {
            return Err(ReconcileError::Invariant(
                "Storage traffic main metadata absent before restore",
            ));
        }
        for (_, permissions) in &self.descriptor.payload_permissions {
            if permissions.0 != 0
                || permissions.2 & !0o7777 != 0
                || permissions.2 & 0o7077 != 0
                || permissions.3.iter().any(|(name, _)| !name.starts_with(b"user."))
            {
                return Err(ReconcileError::Invariant(
                    "Storage CAS payload metadata is outside same-FD creator support",
                ));
            }
        }
        Ok(())
    }
    /// Rebind every archived CAS section to its verified content id and
    /// captured native metadata. The payload slice stays borrowed from the
    /// verified archive; this creates no native access or target authority.
    pub(crate) fn cas_payloads(
        &self,
    ) -> Result<Vec<(
        ContentId,
        &[u8],
        sync_extend_platform_fs::LinuxFilePermissions,
    )>> {
        let mut result = Vec::with_capacity(self.descriptor.all_cas_objects.len());
        for (name, length, _) in &self.descriptor.all_cas_objects {
            let id: ContentId = name.parse()?;
            let bytes = self
                .archive
                .section(&ArchiveRole::CasObject {
                    content_id: id.clone(),
                })
                .ok_or(ReconcileError::Invariant(
                    "Storage archived CAS section absent",
                ))?;
            if bytes.len() as u64 != *length || ContentId::hash(bytes) != id {
                return Err(ReconcileError::Invariant(
                    "Storage archived CAS section bytes differ",
                ));
            }
            let (_, permissions) = self
                .descriptor
                .payload_permissions
                .iter()
                .find(|(permission_id, _)| permission_id == name)
                .ok_or(ReconcileError::Invariant(
                    "Storage archived CAS metadata absent",
                ))?;
            result.push((id, bytes, permissions.clone()));
        }
        if result.len() != self.descriptor.payload_permissions.len() {
            return Err(ReconcileError::Invariant(
                "Storage archived CAS payload/metadata membership differs",
            ));
        }
        Ok(result)
    }
}
impl FramedNodeArchive {
    pub fn verify_storage_state(
        self,
        bounds: ArchiveBounds,
        inspection: NodeInspectionBounds,
        max_content_hash_bytes: u64,
    ) -> Result<VerifiedStorageArchive> {
        bounds.validate()?;
        inspection.validate()?;
        let deadline = std::time::Instant::now().checked_add(inspection.max_query_time)
            .ok_or(ReconcileError::ResourceLimit("Storage archive inspection deadline overflow"))?;
        let work = sync_extend_journal::OriginalStorageControlBudget::new(deadline,
            inspection.max_vm_instructions.min(100_000_000))?;
        work.with_scope(|| {
            let verified = self.verify_storage_state_inner(bounds, inspection, max_content_hash_bytes)?;
            work.check()?;
            Ok(verified)
        })
    }
    fn verify_storage_state_inner(
        self,
        bounds: ArchiveBounds,
        inspection: NodeInspectionBounds,
        max_content_hash_bytes: u64,
    ) -> Result<VerifiedStorageArchive> {
        bounds.validate()?;
        inspection.validate()?;
        let descriptor_bytes = self
            .section(&ArchiveRole::StorageDescriptor)
            .ok_or(ReconcileError::Invariant("Storage descriptor absent"))?;
        if descriptor_bytes.len() > bounds.metadata_bytes {
            return Err(ReconcileError::ResourceLimit(
                "Storage descriptor metadata bound",
            ));
        }
        let descriptor: StorageArchiveDescriptor = serde_json::from_slice(descriptor_bytes)?;
        if descriptor.format_version != 1
            || descriptor.role != "storage"
            || descriptor.source_platform != "linux"
            || descriptor.worktree.is_some()
            || descriptor.native_target_issuer
            || self.snapshot_id().is_some()
            || descriptor.storage.space_id != *self.space_id()
            || descriptor.source_schema != self.source_schema()
            || descriptor.owner_description.storage != descriptor.storage
        {
            return Err(ReconcileError::Invariant(
                "Storage archive role/source/owner/policy binding differs",
            ));
        }
        descriptor.storage.validate()?;
        descriptor
            .owner_description
            .validate(descriptor.owner_description.expected_device.is_none())?;
        if descriptor
            .owner_description
            .expected_device
            .as_ref()
            .is_some_and(|device| device != self.device_id())
            || descriptor.owner_description.inside_image_cas.is_none()
        {
            return Err(ReconcileError::Invariant(
                "Storage source original device/inside CAS owner differs",
            ));
        }
        for role in self.roles() {
            if !matches!(
                role,
                ArchiveRole::Journal
                    | ArchiveRole::DeviceSecret
                    | ArchiveRole::StorageDescriptor
                    | ArchiveRole::StorageTraffic
                    | ArchiveRole::CasObject { .. }
            ) {
                return Err(ReconcileError::Invariant(
                    "Storage archive unexpected local-worktree section",
                ));
            }
        }
        let secret: [u8; 32] = self
            .section(&ArchiveRole::DeviceSecret)
            .ok_or(ReconcileError::Invariant(
                "Storage original identity absent",
            ))?
            .try_into()
            .map_err(|_| ReconcileError::Invariant("Storage original Linux identity length"))?;
        let key = ed25519_dalek::SigningKey::from_bytes(&secret);
        if DeviceId::from_public_key(key.verifying_key().as_bytes()) != *self.device_id() {
            return Err(ReconcileError::Invariant(
                "Storage original seed/device differs",
            ));
        }
        permissions(&descriptor.lock_permissions)?;
        permissions(&descriptor.identity_permissions)?;
        if !named_permissions(&descriptor.permissions)?.contains("data_root")
            || descriptor.traffic_permissions.is_empty()
        {
            return Err(ReconcileError::Invariant(
                "Storage complete original permission families absent",
            ));
        }
        let traffic_names = named_permissions(&descriptor.traffic_permissions)?;
        if !traffic_names.contains("main") || traffic_names.iter().any(|name| !matches!(*name, "main" | "wal" | "rollback_journal")) {
            return Err(ReconcileError::Invariant("Storage complete traffic permission slots differ"));
        }
        let source_names = named_permissions(&descriptor.permissions)?;
        let required_names = ["data_root", "metadata/metadata_directory", "metadata/main", "metadata/wal", "metadata/shm",
            "metadata/rollback_journal", "metadata/owner_record", "inside/mounted_root", "inside/cas", "inside/objects", "inside/temporary", "inside/realm"];
        if required_names.iter().any(|name| !source_names.contains(name)) || source_names.iter().any(|name| {
            !required_names.contains(name) && !name.strip_prefix("inside/objects/").is_some_and(|shard|
                shard.len() == 2 && shard.bytes().all(|byte|byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        }) {
            return Err(ReconcileError::Invariant("Storage complete root/metadata/CAS permission slots differ"));
        }
        let journal = self
            .section(&ArchiveRole::Journal)
            .ok_or(ReconcileError::Invariant("Storage Journal absent"))?;
        let maximum = usize::try_from(bounds.archive_bytes.min(256 * 1024 * 1024))
            .map_err(|_| ReconcileError::ResourceLimit("Storage image byte bound"))?;
        let mut closure = FileClosure::new(
            inspection.capacity.inventory.max_rows,
            max_content_hash_bytes,
        )?;
        let mut required = BTreeSet::new();
        let (schema, rows) = JournalBackupImage::inspect_storage_image_with_references(
            journal,
            ContentId::hash(journal).as_str(),
            maximum,
            self.space_id(),
            self.device_id(),
            inspection,
            |_, rows, references| {
                require_supported_rows(rows)?;
                if ContentId::hash(&serde_json::to_vec(rows)?) != descriptor.all_journal_rows {
                    return Err(sync_extend_journal::JournalError::Invariant(
                        "Storage descriptor/full Journal rows differ",
                    ));
                }
                for reference in references
                    .iter()
                    .filter(|reference| reference.state == "reserved")
                {
                    for file in &reference.intent.scope.files {
                        closure.add(file)?;
                        required.extend(file.chunks.iter().map(|chunk| chunk.content_id.clone()));
                    }
                }
                Ok(rows.to_vec())
            },
        )?;
        if schema != self.source_schema() {
            return Err(ReconcileError::Invariant(
                "Storage actual schema/header differs",
            ));
        }
        let traffic_bytes =
            self.section(&ArchiveRole::StorageTraffic)
                .ok_or(ReconcileError::Invariant(
                    "Storage independent traffic absent",
                ))?;
        let traffic = VerifiedStorageTrafficImage::verify(
            traffic_bytes.to_vec(),
            &ContentId::hash(traffic_bytes),
            maximum,
            &descriptor.storage,
            self.device_id(),
            inspection,
        )?;
        if traffic.rows_digest() != &descriptor.traffic_rows {
            return Err(ReconcileError::Invariant(
                "Storage descriptor/full traffic rows differ",
            ));
        }
        for envelope in traffic.pages() {
            for signed in &envelope.signed_page.page.operations {
                if let Change::Put { entry } = &signed.operation.payload.change {
                    if let Some(file) = &entry.content {
                        closure.add(file)?;
                        required.extend(file.chunks.iter().map(|chunk| chunk.content_id.clone()));
                    }
                }
            }
        }
        for envelope in traffic.snapshots() {
            for file in envelope
                .signed_report
                .report
                .manifest
                .entries
                .values()
                .filter_map(|entry| entry.content.as_ref())
            {
                closure.add(file)?;
                required.extend(file.chunks.iter().map(|chunk| chunk.content_id.clone()));
            }
        }
        closure.verify(&self, &required)?;
        let mut objects = BTreeMap::new();
        let mut original_keys = BTreeSet::new();
        let mut physical_cas_bytes = 0u64;
        for (content, length, original) in &descriptor.all_cas_objects {
            let id: ContentId = content.parse()?;
            if *length == 0
                || *length > 4 * 1024 * 1024
                || original.1 == 0
                || !original_keys.insert(*original)
                || objects.insert(id.clone(), *length).is_some()
            {
                return Err(ReconcileError::Invariant(
                    "Storage complete CAS inventory identity/duplicates/bounds",
                ));
            }
            let bytes = self
                .section(&ArchiveRole::CasObject {
                    content_id: id.clone(),
                })
                .ok_or(ReconcileError::Invariant(
                    "Storage listed original CAS payload missing",
                ))?;
            if bytes.len() as u64 != *length || ContentId::hash(bytes) != id {
                return Err(ReconcileError::Invariant(
                    "Storage listed original CAS full bytes differ",
                ));
            }
            physical_cas_bytes = physical_cas_bytes
                .checked_add(*length)
                .filter(|size| *size <= descriptor.storage.max_stored_bytes)
                .ok_or(ReconcileError::ResourceLimit(
                    "Storage complete CAS physical quota",
                ))?;
        }
        let actual_objects = self
            .roles()
            .filter_map(|role| match role {
                ArchiveRole::CasObject { content_id } => Some(content_id.clone()),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        if actual_objects != objects.keys().cloned().collect()
            || !required.is_subset(&actual_objects)
        {
            return Err(ReconcileError::Invariant(
                "Storage archive CAS sections/inventory/owners differ",
            ));
        }
        let payload_names = named_permissions(&descriptor.payload_permissions)?;
        if payload_names
            != objects
                .keys()
                .map(|id| id.as_str())
                .collect::<BTreeSet<_>>()
        {
            return Err(ReconcileError::Invariant(
                "Storage complete payload permission coverage differs",
            ));
        }
        Ok(VerifiedStorageArchive {
            archive: self,
            descriptor,
            journal_rows: rows,
            traffic,
            inspection,
            physical_cas_bytes,
        })
    }
}

pub(crate) fn require_supported_rows(rows: &[JournalStoredRow]) -> sync_extend_journal::Result<()> {
    for row in rows {
        if !matches!(
            row.table(),
            "local_state"
                | "operations"
                | "receive_cursors"
                | "original_operation_provenance"
                | "reference_reservations"
                | "reference_reservation_objects"
                | "storage_page_handoffs"
                | "storage_snapshot_handoffs"
                | "gc_clock"
                | "read_lease_clock"
                | "deletion_retention_clock"
                | "deletion_retention_policies"
        ) {
            return Err(sync_extend_journal::JournalError::Invariant(
                "Storage nonempty source family requires its complete producer",
            ));
        }
    }
    Ok(())
}
