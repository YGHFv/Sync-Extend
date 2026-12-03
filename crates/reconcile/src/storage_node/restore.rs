//! Consumers for a verified Storage archive. These methods operate only on
//! the same already-acquired fresh Storage node and retain it on refusal.
use super::StorageNode;
use crate::{LinuxStorageOwner, ReconcileError, Result};
use std::sync::Arc;
use sync_extend_core_model::{ContentId, DeviceId};
use sync_extend_platform_fs::{LinuxStorageCasFileCloseFailure, LinuxStorageCasDirectoryCloseFailure};

fn close_payload(
    original: sync_extend_platform_fs::LinuxStorageCasFileGuard,
    owner: &LinuxStorageOwner,
) -> Result<()> {
    let directory = original
        .close_file_retaining(owner.node_close_budget())
        .map_err(|failure: LinuxStorageCasFileCloseFailure| {
            ReconcileError::Io(failure.retain_and_report())
        })?;
    directory
        .close_retaining_with_budget(owner.node_close_budget())
        .map_err(|failure: LinuxStorageCasDirectoryCloseFailure| {
            ReconcileError::Io(failure.retain_and_report())
        })
}

impl StorageNode {
    pub(crate) fn verify_restored_storage_history(
        &self,prepared:&crate::unix_node_archive::PreparedStorageTarget,
    )->Result<sync_extend_journal::StorageHistoryRestoreReceipt> {
        self.verify_linux_service_config(&prepared.target_config().storage)?;
        let request=prepared.history_request();
        let source=self.journal.inspect_native_history_source(request.source_digest.clone())?;
        if source.source_image()!=prepared.archive().journal_image()?
            ||source.rows()!=prepared.journal().rows()
            ||source.source_schema()!=prepared.journal().schema_version()
            ||source.source_image_digest()!=prepared.journal().source_digest() {
            return Err(ReconcileError::Invariant("Storage installed complete immutable history differs from capsule"));
        }
        self.journal.inspect_storage_history_target(&request).map_err(Into::into)
    }

    /// Compare complete metadata through the native descriptors that own each
    /// class. Directory/Journal, traffic, and lock metadata are creator-owned
    /// fixed tuples; identity and CAS payload tuples are also read back from
    /// their retained descriptors after application.
    fn verify_archive_metadata(
        &self,
        archive: &crate::unix_node_archive::VerifiedStorageArchive,
    ) -> Result<()> {
        let owner = self
            .linux_storage_owner
            .as_ref()
            .ok_or(ReconcileError::Invariant("Storage original owner absent"))?;
        let mut actual_owner = owner.capture_permissions()?;
        let mut expected_owner = archive.owner_permissions().to_vec();
        actual_owner.sort_by(|left, right| left.0.cmp(&right.0));
        expected_owner.sort_by(|left, right| left.0.cmp(&right.0));
        if actual_owner != expected_owner {
            return Err(ReconcileError::Invariant(
                "Storage owner/Journal/CAS directory metadata readback differs",
            ));
        }

        let actual_lock = sync_extend_platform_fs::LinuxMetadataBudget::capture_file_permissions(
            &self._lock,
        )?;
        if &actual_lock != archive.lock_permissions() {
            return Err(ReconcileError::Invariant(
                "Storage lock metadata readback differs",
            ));
        }

        let identity = self
            .linux_identity_control
            .as_ref()
            .ok_or(ReconcileError::Invariant("Storage original identity FD absent"))?;
        let actual_identity =
            sync_extend_platform_fs::LinuxMetadataBudget::capture_file_permissions(identity)?;
        if actual_identity != archive.identity_permissions() {
            return Err(ReconcileError::Invariant(
                "Storage identity metadata readback differs",
            ));
        }

        let mut actual_traffic = self.traffic.capture_permissions()?;
        let mut expected_traffic = archive.traffic_permissions().to_vec();
        actual_traffic.sort_by(|left, right| left.0.cmp(&right.0));
        expected_traffic.sort_by(|left, right| left.0.cmp(&right.0));
        if actual_traffic != expected_traffic {
            return Err(ReconcileError::Invariant(
                "Storage traffic metadata readback differs",
            ));
        }
        owner.verify()?;
        Ok(())
    }

    /// Restore every verified archive CAS payload through the live target
    /// StorageCas owner. Existing objects are refused, payload IDs and lengths
    /// are checked at insertion, and the complete final object set is audited.
    /// Captured per-object metadata is compared through a retained original FD;
    /// unsupported metadata fails closed while the node still owns the target.
    pub fn restore_verified_archive_payloads(
        &mut self,
        archive: &crate::unix_node_archive::VerifiedStorageArchive,
    ) -> Result<()> {
        self.verify_storage()?;
        if self.config.space_id != *archive.space()
            || self.device != *archive.device()
            || !self.linux_storage_owner.as_ref().is_some_and(|owner| owner.has_inside_cas())
        {
            return Err(ReconcileError::Invariant(
                "Storage CAS restore requires matching acquired fresh inside-CAS node",
            ));
        }
        let owner = Arc::clone(
            self.linux_storage_owner
                .as_ref()
                .ok_or(ReconcileError::Invariant("Storage original owner absent"))?,
        );
        let cas_owner = owner.inside_cas()?;
        if !cas_owner.capture_objects()?.is_empty() {
            return Err(ReconcileError::Invariant(
                "Storage CAS restore requires empty fresh target namespace",
            ));
        }

        let payloads = archive.cas_payloads()?;
        let mut expected = Vec::with_capacity(payloads.len());
        for (content, bytes, permissions) in payloads {
            if ContentId::hash(bytes) != content {
                return Err(ReconcileError::Invariant(
                    "Storage CAS restore payload content id differs",
                ));
            }
            let reference = self.cas.put(bytes).map_err(ReconcileError::from)?;
            if reference.content_id != content || reference.length as usize != bytes.len() {
                return Err(ReconcileError::Invariant(
                    "Storage CAS restore producer returned different payload",
                ));
            }

            let mut original = owner
                .inside_cas()?
                .original(content.as_str(), bytes.len() as u64)?;
            let metadata_result = original.restore_permissions(&permissions);
            let observed_permissions = original.capture_permissions();
            let observed_bytes = original.read_bytes();
            let payload_result = (|| -> Result<()> {
                metadata_result.map_err(ReconcileError::from)?;
                let observed_permissions = observed_permissions.map_err(ReconcileError::from)?;
                if observed_permissions != permissions {
                    return Err(ReconcileError::Invariant(
                        "Storage CAS target cannot preserve archived payload metadata",
                    ));
                }
                let observed_bytes = observed_bytes.map_err(ReconcileError::from)?;
                if observed_bytes != bytes || ContentId::hash(&observed_bytes) != content {
                    return Err(ReconcileError::Invariant(
                        "Storage CAS payload same-FD readback differs",
                    ));
                }
                Ok(())
            })();
            let close_result = close_payload(original, &owner);
            match (payload_result, close_result) {
                (Ok(()), Ok(())) => {}
                (Err(error), Ok(())) | (Ok(()), Err(error)) => return Err(error),
                (Err(first), Err(later)) => {
                    return Err(ReconcileError::Terminal {
                        first: Box::new(first),
                        later: vec![later],
                    });
                }
            }
            // The staged write armed the durable receive marker. Only the
            // checked payload and its completed native closes can disarm it.
            owner.complete_inside_cas_receive().map_err(|error| {
                owner.poison_inside_cas(&error);
                ReconcileError::Io(error)
            })?;
            expected.push((content.to_string(), bytes.len() as u64));
        }
        expected.sort();
        let actual = owner.inside_cas()?.capture_objects()?;
        let mut actual_rows: Vec<_> = actual
            .into_iter()
            .map(|(content, length, _)| (content, length))
            .collect();
        actual_rows.sort();
        if actual_rows != expected {
            return Err(ReconcileError::Invariant(
                "Storage CAS restored complete object membership differs",
            ));
        }
        owner.inside_cas()?.verify_closed_constraints()?;
        self.verify_storage()?;
        self.verify_archive_metadata(archive)
    }
}
