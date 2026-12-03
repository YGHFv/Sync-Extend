//! Current manifest comes only from the original bounded audited Journal section.
use super::{ArchiveRole, VerifiedNodeStateArchive};
use crate::{ReconcileError, Result};
use rusqlite::OptionalExtension;
use sync_extend_core_model::{ContentId, Manifest};
use sync_extend_journal::{JournalBackupImage, JournalError, NodeInspectionBounds};

impl VerifiedNodeStateArchive {
    pub(super) fn current_node_manifest(&self, bounds: NodeInspectionBounds) -> Result<Manifest> {
        self.current_node_manifest_inner(bounds, None)
    }

    pub(super) fn current_node_manifest_until(
        &self,
        bounds: NodeInspectionBounds,
        deadline: std::time::Instant,
    ) -> Result<Manifest> {
        JournalBackupImage::with_original_inspection_deadline(deadline, || {
            self.current_node_manifest_inner(bounds, Some(deadline))
        })
    }

    fn current_node_manifest_inner(
        &self,
        bounds: NodeInspectionBounds,
        deadline: Option<std::time::Instant>,
    ) -> Result<Manifest> {
        super::layout::check_deadline(deadline)?;
        bounds.validate()?;
        let proven = self.inspected_bounds;
        // Only this actual byte-owning VerifiedArchive can supply the cached
        // projection. Every smaller policy keeps the original complete audit;
        // no digest/path/serialized row can construct this owner or this field.
        if bounds.max_entries >= proven.max_entries
            && bounds.capacity.inventory.max_rows >= proven.capacity.inventory.max_rows
            && bounds.capacity.inventory.max_logical_bytes >= proven.capacity.inventory.max_logical_bytes
            && bounds.capacity.max_rows >= proven.capacity.max_rows
            && bounds.capacity.max_logical_bytes >= proven.capacity.max_logical_bytes
            && bounds.max_vm_instructions >= proven.max_vm_instructions
            && bounds.max_query_time >= proven.max_query_time
        {
            let deadline = std::time::Instant::now().checked_add(bounds.max_query_time)
                .ok_or(ReconcileError::Invariant("immutable current projection deadline overflow"))?;
            return JournalBackupImage::with_original_inspection_deadline(deadline, || {
                sync_extend_journal::OriginalStorageControlBudget::check_enclosing()?;
                let manifest = self.current_manifest.as_ref().ok_or(ReconcileError::Invariant(
                    "exact original current node pointer required",
                ))?;
                if manifest.space_id != *self.space()
                    || self.archive.snapshot_id() != Some(&manifest.root()?)
                {
                    return Err(ReconcileError::Invariant("immutable current node projection differs"));
                }
                let current = manifest.clone();
                sync_extend_journal::OriginalStorageControlBudget::check_enclosing()?;
                Ok(current)
            });
        }
        let bytes =
            self.archive
                .section(&ArchiveRole::Journal)
                .ok_or(ReconcileError::Invariant(
                    "node original Journal section absent",
                ))?;
        let digest = match deadline {
            Some(_) => super::layout::hash_until(bytes, deadline)?,
            None => ContentId::hash(bytes),
        };
        let (version, manifest) = JournalBackupImage::inspect_current_node_image(
            bytes,
            digest.as_str(),
            bytes.len(),
            self.space(),
            bounds,
            |database| {
                let rows = database
                    .prepare(
                        "SELECT space_id,snapshot_id FROM main.current_manifests ORDER BY space_id",
                    )?
                    .query_map([], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let root = match rows.as_slice() {
                    [(space, root)]
                        if space == self.space().as_str()
                            && self
                                .archive
                                .snapshot_id()
                                .is_some_and(|expected| expected.as_str() == root) =>
                    {
                        root
                    }
                    _ => {
                        return Err(JournalError::Invariant(
                            "exact original current node pointer required",
                        ))
                    }
                };
                let stored: Option<String> = database
                    .query_row(
                        "SELECT manifest FROM main.snapshots WHERE snapshot_id=?1 AND space_id=?2
                        AND state='materialized'
                        AND NOT EXISTS(SELECT 1 FROM main.snapshot_prunings WHERE snapshot_id=?1)",
                        rusqlite::params![root, self.space().as_str()],
                        |row| row.get(0),
                    )
                    .optional()?;
                let manifest: Manifest = serde_json::from_str(&stored.ok_or(
                    JournalError::Invariant("original current node snapshot absent or pruned"),
                )?)?;
                manifest.validate()?;
                if manifest.space_id != *self.space() || manifest.root()?.as_str() != root {
                    return Err(JournalError::Invariant(
                        "original current node manifest root differs",
                    ));
                }
                Ok(manifest)
            },
        )?;
        if version != self.schema() {
            return Err(ReconcileError::Invariant(
                "current node original schema differs",
            ));
        }
        super::layout::check_deadline(deadline)?;
        Ok(manifest)
    }
}
