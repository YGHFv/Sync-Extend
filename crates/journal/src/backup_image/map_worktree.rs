//! Bounded owned memory image mapping; never changes live Journal or creates a target.
use crate::read_lease::recovery_hold;
use crate::{JournalBackupImage, JournalError, NodeInspectionBounds, Result};
use std::path::Path;
use sync_extend_core_model::{ContentId, SpaceId};

/// This fragment is registered only after the conservative portability module.
impl JournalBackupImage {
    /// Inert independent copy only after the existing portable owner gate.
    pub(super) fn portable_current_copy(
        &self, space: &SpaceId, bounds: NodeInspectionBounds,
        max_image_bytes: usize, expected_hold: Option<&ContentId>,
    ) -> Result<Self> {
        bounds.validate()?;
        let deadline = std::time::Instant::now().checked_add(bounds.max_query_time)
            .ok_or(JournalError::Invariant("portable copy deadline overflow"))?;
        Self::with_original_inspection_deadline(deadline, || {
            self.require_portable_source_schema()?;
            super::limit(max_image_bytes)?;
            if self.bytes().len() > max_image_bytes { return Err(JournalError::Invariant("portable source image byte limit")); }
            match expected_hold {
                Some(hold) => { self.portable_node_scope_with_read_lease_hold(space, bounds, hold)?; }
                None => { self.portable_node_scope(space, bounds)?; }
            }
            let current = self.row_identical_current_copy(space, bounds, max_image_bytes, deadline)?;
            super::inspection_deadline::check()?;
            Ok(current)
        })
    }

    /// Original bytes/schema/digest remain unchanged. The result is an owned
    /// immutable image, never a target, native owner, writer or cleanup action.
    fn row_identical_current_copy(
        &self, space: &SpaceId, bounds: NodeInspectionBounds,
        max_image_bytes: usize, deadline: std::time::Instant,
    ) -> Result<Self> {
        let remaining_bounds = || -> Result<NodeInspectionBounds> {
            let remaining = deadline.checked_duration_since(std::time::Instant::now())
                .filter(|value| !value.is_zero()).ok_or(JournalError::Invariant("portable original copy deadline elapsed"))?;
            Ok(NodeInspectionBounds { max_query_time: remaining.min(bounds.max_query_time), ..bounds })
        };
        if self.schema_version() == crate::recovery_schema() {
            return Self::from_current_node_image(self.bytes().to_vec(), self.digest(), max_image_bytes, space, remaining_bounds()?);
        }
        if !matches!(self.schema_version(), 74 | 75 | 76 | 77) || crate::SCHEMA_VERSION != 78 {
            return Err(JournalError::Invariant("exact portable schema74/75/76/77 to78 transition"));
        }
        let original_rows = self.with_portable_source_rows(space, remaining_bounds()?, |_, rows| Ok(rows.to_vec()))?;
        let mut memory = rusqlite::Connection::open_in_memory()?;
        crate::storage_generation::register_validator(&memory)?;
        super::inspection_deadline::install_memory(&mut memory)?;
        memory.deserialize_read_exact(rusqlite::MAIN_DB, std::io::Cursor::new(self.bytes()), self.bytes().len(), false)?;
        super::readonly::configure_inspection(&mut memory, remaining_bounds()?)?;
        memory.pragma_update(None, "query_only", false)?;
        for schema in ["main", "temp"] {
            let page_size: u64 = memory.pragma_query_value(Some(schema), "page_size", |row| crate::sql_u64(row, 0))?;
            if page_size == 0 { return Err(JournalError::Invariant("portable migration page geometry")); }
            let maximum = max_image_bytes as u64 / page_size;
            if maximum == 0 { return Err(JournalError::Invariant("portable migration page limit")); }
            memory.pragma_update(Some(schema), "max_page_count", crate::sql_integer(maximum)?)?;
            let applied: u64 = memory.pragma_query_value(Some(schema), "max_page_count", |row| crate::sql_u64(row, 0))?;
            let actual: u64 = memory.pragma_query_value(Some(schema), "page_count", |row| crate::sql_u64(row, 0))?;
            if applied > maximum || actual > maximum { return Err(JournalError::Invariant("portable migration page bound differs")); }
        }
        if self.schema_version() == 74 {
            super::native_history_source_audit::migrate_schema75_before(&mut memory, deadline, bounds.max_vm_instructions)?;
        }
        if self.schema_version() <= 75 {
            super::native_history_source_audit::migrate_schema76_before(&mut memory, deadline, bounds.max_vm_instructions)?;
        }
        if self.schema_version() <= 76 {
            super::native_history_source_audit::migrate_schema77_before(&mut memory, deadline, bounds.max_vm_instructions)?;
        }
        super::native_history_source_audit::migrate_schema78_before(&mut memory, deadline, bounds.max_vm_instructions)?;
        // The migration clears its private meter only after its own cleanup.
        // Reapply readonly limits/hook before any sizing/serialization query.
        super::readonly::configure_inspection(&mut memory, remaining_bounds()?)?;
        let pages: u64 = memory.pragma_query_value(None, "page_count", |row| crate::sql_u64(row, 0))?;
        let page_size: u64 = memory.pragma_query_value(None, "page_size", |row| crate::sql_u64(row, 0))?;
        if pages.checked_mul(page_size).is_none_or(|size| size > max_image_bytes as u64) {
            return Err(JournalError::Invariant("portable current copy image bound"));
        }
        let bytes = memory.serialize(rusqlite::MAIN_DB)?.to_vec();
        let digest = ContentId::hash(&bytes);
        let (version, ()) = Self::inspect_current_node_image_with_audit_rows(
            &bytes, digest.as_str(), max_image_bytes, space, remaining_bounds()?, |_, rows, _| {
                if rows != original_rows.as_slice() { return Err(JournalError::Invariant("portable migration changed an original row or cell")); }
                Ok(())
            })?;
        remaining_bounds()?;
        Ok(Self { bytes, schema_version: version, digest: digest.to_string() })
    }

    /// Caller supplies explicit original scope and desired absolute new worktree.
    /// Mapping grants no filesystem permission, creator adoption or restart authority.
    pub fn mapped_portable_worktree_image(
        &self,
        space: &SpaceId,
        original_worktree: &Path,
        new_worktree: &Path,
        bounds: NodeInspectionBounds,
        max_image_bytes: usize,
    ) -> Result<Self> {
        self.map_portable_worktree(
            space,
            original_worktree,
            new_worktree,
            bounds,
            max_image_bytes,
            None,
        )
    }

    /// The caller must name the exact audited lease inventory from the source.
    /// Keep those leases and all original pins in the image and record a hold
    /// that prevents ordinary lease operations from changing the copied rows.
    pub fn mapped_portable_worktree_with_read_lease_hold(
        &self,
        space: &SpaceId,
        original_worktree: &Path,
        new_worktree: &Path,
        bounds: NodeInspectionBounds,
        max_image_bytes: usize,
        expected_hold: &ContentId,
    ) -> Result<Self> {
        self.map_portable_worktree(
            space,
            original_worktree,
            new_worktree,
            bounds,
            max_image_bytes,
            Some(expected_hold),
        )
    }

    fn map_portable_worktree(
        &self,
        space: &SpaceId,
        original_worktree: &Path,
        new_worktree: &Path,
        bounds: NodeInspectionBounds,
        max_image_bytes: usize,
        expected_hold: Option<&ContentId>,
    ) -> Result<Self> {
        bounds.validate()?;
        super::limit(max_image_bytes)?;
        if self.bytes().len() > max_image_bytes { return Err(JournalError::Invariant("portable original source image byte limit")); }
        let deadline = std::time::Instant::now().checked_add(bounds.max_query_time)
            .ok_or(JournalError::Invariant("portable mapping deadline overflow"))?;
        Self::with_original_inspection_deadline(deadline, || {
            let output = self.map_portable_worktree_before(
                space, original_worktree, new_worktree, bounds, max_image_bytes, expected_hold, deadline)?;
            super::inspection_deadline::check()?;
            Ok(output)
        })
    }

    fn map_portable_worktree_before(
        &self, space: &SpaceId, original_worktree: &Path, new_worktree: &Path,
        bounds: NodeInspectionBounds, max_image_bytes: usize, expected_hold: Option<&ContentId>,
        deadline: std::time::Instant,
    ) -> Result<Self> {
        if self.schema_version() != crate::recovery_schema() {
            let current = self.portable_current_copy(space, bounds, max_image_bytes, expected_hold)?;
            let remaining = deadline.checked_duration_since(std::time::Instant::now()).filter(|value| !value.is_zero())
                .ok_or(JournalError::Invariant("portable mapping original deadline elapsed"))?;
            return current.map_portable_worktree_before(space, original_worktree, new_worktree,
                NodeInspectionBounds { max_query_time: remaining.min(bounds.max_query_time), ..bounds }, max_image_bytes, expected_hold, deadline);
        }
        let scope = if let Some(hold) = expected_hold {
            self.portable_node_scope_with_read_lease_hold(space, bounds, hold)?
        } else {
            self.portable_node_scope(space, bounds)?
        };
        if scope.original_worktree() != original_worktree
            || !new_worktree.is_absolute()
            || new_worktree.as_os_str().is_empty()
        {
            return Err(JournalError::Invariant(
                "exact explicit portable node original/new worktree required",
            ));
        }
        let replacement = new_worktree.to_str().ok_or(JournalError::Invariant(
            "new worktree path encoding unavailable",
        ))?;
        if replacement.len() > 32_768 {
            return Err(JournalError::Invariant("new worktree path byte limit"));
        }
        super::limit(max_image_bytes)?;
        let mut memory = rusqlite::Connection::open_in_memory()?;
        crate::storage_generation::register_validator(&memory)?;
        super::inspection_deadline::install_memory(&mut memory)?;
        memory.deserialize_read_exact(
            rusqlite::MAIN_DB,
            std::io::Cursor::new(self.bytes()),
            self.bytes().len(),
            false,
        )?;
        super::readonly::configure_inspection(&mut memory, bounds)?;
        // Mutation applies only to the new independent owned memory image.
        memory.pragma_update(None, "query_only", false)?;
        if super::validate(&memory)? != self.schema_version() {
            return Err(JournalError::Invariant(
                "node original mapped source catalog differs",
            ));
        }
        let transaction = memory.unchecked_transaction()?;
        let original_view = crate::JournalReadView {
            connection: &memory,
            dav_read_charge_cache: None,
        };
        let before = original_view.audit_original_provenance_capacity(
            space,
            bounds.max_entries,
            bounds.capacity,
        )?;
        let changed = transaction.execute(
            "UPDATE main.local_state SET value=?1 WHERE key='worktree' AND value=?2",
            [
                replacement,
                original_worktree.to_str().ok_or(JournalError::Invariant(
                    "original worktree path encoding unavailable",
                ))?,
            ],
        )?;
        if changed != 1 {
            return Err(JournalError::Invariant(
                "portable node mapping must change exact original one row",
            ));
        }
        if let Some(hold) = expected_hold {
            transaction.execute(
                "INSERT INTO main.local_state(key,value) VALUES(?1,?2)",
                [recovery_hold::KEY, hold.as_str()],
            )?;
        }
        let after = original_view.audit_original_provenance_capacity(
            space,
            bounds.max_entries,
            bounds.capacity,
        )?;
        if expected_hold.is_some() && !after.report.within_accounted_limits() {
            return Err(JournalError::Invariant(
                "node mapped read lease hold exceeds Journal capacity",
            ));
        }
        let mut altered = 0;
        if before.rows.len() + usize::from(expected_hold.is_some()) != after.rows.len() {
            return Err(JournalError::Invariant(
                "node mapping physical row count differs",
            ));
        }
        let mut held = false;
        let mut original_rows = before.rows.iter();
        for new in &after.rows {
            if new.table() == "local_state" && new.primary_key() == [recovery_hold::KEY] {
                if held || expected_hold.is_none() {
                    return Err(JournalError::Invariant(
                        "node mapping unexpected read lease hold",
                    ));
                }
                // The post-mapping capacity audit validates the row and its
                // exact pin/owner/clock fingerprint against the live inventory.
                held = true;
                continue;
            }
            let old = original_rows
                .next()
                .ok_or(JournalError::Invariant("node mapping unexpected row"))?;
            if old.table() == "local_state" && old.primary_key() == ["worktree"] {
                let expected = [
                    crate::JournalStorageColumn {
                        name: "key".into(),
                        value: crate::JournalStorageColumnValue::Text("worktree".into()),
                    },
                    crate::JournalStorageColumn {
                        name: "value".into(),
                        value: crate::JournalStorageColumnValue::Text(replacement.into()),
                    },
                ];
                if new.table() != old.table()
                    || new.primary_key() != old.primary_key()
                    || new.columns() != expected
                {
                    return Err(JournalError::Invariant(
                        "node mapping original worktree column differs",
                    ));
                }
                altered += 1;
            } else if old != new {
                return Err(JournalError::Invariant(
                    "node mapping changed another original Journal row",
                ));
            }
        }
        if altered != 1 || held != expected_hold.is_some() || original_rows.next().is_some() {
            return Err(JournalError::Invariant(
                "node mapping original worktree key absent",
            ));
        }
        transaction.commit()?;
        let pages: i64 = memory.pragma_query_value(None, "page_count", |row| row.get(0))?;
        let page_size: i64 = memory.pragma_query_value(None, "page_size", |row| row.get(0))?;
        let bytes = u64::try_from(pages)
            .ok()
            .and_then(|pages| {
                u64::try_from(page_size)
                    .ok()
                    .and_then(|page_size| pages.checked_mul(page_size))
            })
            .ok_or(JournalError::Invariant(
                "node mapped image page bound overflow",
            ))?;
        if bytes > max_image_bytes as u64 {
            return Err(JournalError::Invariant(
                "node mapped image exceeds explicit bound",
            ));
        }
        let output = memory.serialize(rusqlite::MAIN_DB)?.to_vec();
        let digest = ContentId::hash(&output);
        let (version, ()) = JournalBackupImage::inspect_current_node_image(
            &output,
            digest.as_str(),
            max_image_bytes,
            space,
            bounds,
            |_| Ok(()),
        )?;
        Ok(Self {
            bytes: output,
            schema_version: version,
            digest: digest.to_string(),
        })
    }
}
