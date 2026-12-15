//! Exact persisted values, not future capacity or native execution authority.
use crate::{
    Journal, Result, TreeRestoreInventoryLimits, TreeRestoreLegacyBudget,
    TreeRestorePreparation, storage_metadata_budget_usage,
};
use rusqlite::{Transaction, TransactionBehavior};
use serde::Serialize;
use sync_extend_core_model::{ContentId, SpaceId};

pub(crate) mod reader;
mod schema;
use reader::{Namespace, TableSpec, add, hash, invalid, preflight, read_table, validate_schema};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum JournalStorageColumnValue {
    Null,
    Text(String),
    Integer(u64),
    Bytes(Vec<u8>),
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
pub struct JournalStorageColumn {
    pub name: String,
    pub value: JournalStorageColumnValue,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct JournalStoredRow {
    table: &'static str,
    primary_key: Vec<String>,
    columns: Vec<JournalStorageColumn>,
    logical_bytes: u64,
    fingerprint: ContentId,
}
impl JournalStoredRow {
    pub(crate) fn from_persisted(
        table: &'static str,
        primary_key: Vec<String>,
        columns: Vec<JournalStorageColumn>,
        logical_bytes: u64,
        fingerprint: ContentId,
    ) -> Result<Self> {
        let actual = reader::hash(&(
            "sync-extend.actual-journal-row-values.v1",
            table,
            &primary_key,
            &columns,
        ))?;
        if actual != fingerprint || primary_key.is_empty() {
            return Err(crate::JournalError::Invariant(
                "persisted native history row values differ",
            ));
        }
        Ok(Self {
            table,
            primary_key,
            columns,
            logical_bytes,
            fingerprint,
        })
    }

    pub fn table(&self) -> &str {
        self.table
    }
    pub fn primary_key(&self) -> &[String] {
        &self.primary_key
    }
    pub fn columns(&self) -> &[JournalStorageColumn] {
        &self.columns
    }
    pub fn logical_bytes(&self) -> u64 {
        self.logical_bytes
    }
    pub fn fingerprint(&self) -> &ContentId {
        &self.fingerprint
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct JournalStoredTable {
    pub table: &'static str,
    pub columns: usize,
    pub rows: u64,
    pub logical_bytes: u64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct JournalStorageInventory {
    accounting: &'static str,
    schema_version: u32,
    space_id: SpaceId,
    rows: Vec<JournalStoredRow>,
    tables: Vec<JournalStoredTable>,
    logical_bytes: u64,
    conservative_budget: TreeRestoreLegacyBudget,
    fingerprint: ContentId,
}
impl JournalStorageInventory {
    pub fn accounting(&self) -> &str {
        self.accounting
    }
    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }
    pub fn space_id(&self) -> &SpaceId {
        &self.space_id
    }
    pub fn rows(&self) -> &[JournalStoredRow] {
        &self.rows
    }
    pub fn tables(&self) -> &[JournalStoredTable] {
        &self.tables
    }
    pub fn logical_bytes(&self) -> u64 {
        self.logical_bytes
    }
    pub fn conservative_budget(&self) -> &TreeRestoreLegacyBudget {
        &self.conservative_budget
    }
    pub fn fingerprint(&self) -> &ContentId {
        &self.fingerprint
    }
}

pub(crate) fn tables() -> Vec<TableSpec> {
    [
        schema::TABLES,
        crate::deletion_retention::schema::TABLES,
        crate::original_provenance::TABLES,
        crate::original_page_inbox::TABLES,
        crate::forwarded_page_inbox::TABLES,
        crate::storage_page_handoff::TABLES,
        crate::storage_snapshot_handoff::TABLES,
        crate::storage_retirement::schema::TABLES,
        crate::storage_retirement_unix::schema::TABLES,
        crate::storage_retirement_unix::native_schema::TABLES,
        crate::storage_retirement::owner_schema::TABLES,
        crate::storage_retirement::payload_schema::TABLES,
        crate::storage_retirement::disposal_schema::TABLES,
        crate::storage_retirement::terminal_schema::TABLES,
        crate::webdav_native::schema::TABLES,
        crate::webdav_native::execution_schema::TABLES,
        crate::webdav_native::receipt_schema::TABLES,
        crate::tree_storage_inventory::schema::TABLES,
        crate::tree_native_storage::schema::TABLES,
        crate::tree_native_future::schema::TABLES,
        crate::tree_native_future::schema::EFFECT_TABLES,
        crate::native_publication::schema::TABLES,
        crate::remote_rename::schema::TABLES,
        crate::remote_delete::schema::TABLES,
        crate::remote_replace::schema::TABLES,
        crate::conflict_resolution::schema::TABLES,
        crate::conflict_resolution::native_future_schema::TABLES,
        crate::backup_image::native_history_persistence::schema::TABLES,
        if crate::recovery_schema() >= 77 { crate::native_history_retirement::schema::TABLES } else { &[] },
    ]
    .concat()
}

impl Journal {
    /// One bounded snapshot of every named main user-table value. NULL is zero,
    /// TEXT uses UTF8 length and INTEGER eight bytes, including alias-rowid PKs.
    /// This does not certify ordinary future obligations or native effects.
    pub fn storage_inventory(
        &self,
        space: &SpaceId,
        max: usize,
        bounds: TreeRestoreInventoryLimits,
    ) -> Result<JournalStorageInventory> {
        if self.connection.is_autocommit() {
            let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Deferred)?;
            let (inventory, _) = self.audit_storage_inventory(space, max, bounds)?;
            tx.commit()?;
            return Ok(inventory);
        }
        self.audit_storage_inventory(space, max, bounds)
            .map(|r| r.0)
    }

    /// Complete bounded inventory and immutable Storage identity in one held
    /// read snapshot. This is metadata observation, not native owner authority.
    #[cfg(target_os = "linux")]
    pub fn storage_identity_inventory(
        &self,
        space: &SpaceId,
        device: &sync_extend_core_model::DeviceId,
        max: usize,
        bounds: TreeRestoreInventoryLimits,
    ) -> Result<JournalStorageInventory> {
        let snapshot = if self.connection.is_autocommit() {
            Some(Transaction::new_unchecked(&self.connection, TransactionBehavior::Deferred)?)
        } else { None };
        // Call the internal reader directly: it joins this transaction, and
        // retains the entire whole-database preflight and every typed audit.
        let (inventory, _) = self.audit_storage_inventory(space, max, bounds)?;
        // The union of Journal::state's independent history checks stays
        // explicit, even if an inventory audit also verifies related rows.
        crate::history_reservation::validate_cancellation_connection(&self.connection)?;
        crate::history_reservation::validate_native_liability_connection(&self.connection)?;
        crate::history_reservation::validate_native_phase_connection(&self.connection)?;
        crate::storage_replica_schedule::audit_connection(&self.connection)?;
        let mut identity = Vec::with_capacity(3);
        for row in inventory.rows().iter().filter(|row| row.table() == "local_state") {
            if row.primary_key().first().is_some_and(|key|
                key.starts_with(crate::storage_replica_schedule::PREFIX)) { continue; }
            if identity.len() == 3 {
                return Err(invalid("storage-only Journal has unknown identity rows"));
            }
            identity.push(row.clone());
        }
        Self::validate_fresh_storage_identity_rows(&identity, space, device)?;
        if let Some(snapshot) = snapshot { snapshot.commit()?; }
        Ok(inventory)
    }

    pub(crate) fn audit_storage_inventory(
        &self,
        space: &SpaceId,
        max: usize,
        bounds: TreeRestoreInventoryLimits,
    ) -> Result<(JournalStorageInventory, Vec<TreeRestorePreparation>)> {
        crate::tree_storage_inventory::validate_limits(max, bounds)?;
        let specs = tables();
        validate_schema(&self.connection, &specs, Namespace::All)?;
        let tables = preflight(
            &self.connection,
            &specs,
            bounds.max_rows,
            bounds.max_logical_bytes,
        )?;
        crate::deletion_retention::audit(&self.connection, space, max)?;
        // The all-owner audit is deliberately after the whole-database preflight.
        let preparations = self.tree_restore_preparations(space, max)?;
        crate::webdav_native::audit(&self.connection)?;
        crate::tree_native_effects::validate_all(&self.connection, &preparations, max)?;
        let mut rows = Vec::new();
        let mut logical_bytes = 0;
        for (spec, expected) in specs.iter().zip(&tables) {
            let values = read_table(&self.connection, spec, expected)?;
            logical_bytes = add(logical_bytes, expected.logical_bytes)?;
            rows.extend(values);
        }
        if rows.len() > bounds.max_rows || logical_bytes > bounds.max_logical_bytes {
            return Err(invalid("storage inventory total bounds"));
        }
        crate::native_publication::validate_schema(&self.connection)?;
        crate::remote_rename::obligations(&rows, &self.connection)?;
        crate::remote_delete::obligations(&rows, &self.connection)?;
        crate::remote_replace::obligations(&rows, &self.connection)?;
        crate::conflict_resolution::obligations(&rows, &self.connection)?;
        crate::original_provenance::audit_inboxes(&self.connection, None)?;
        crate::storage_page_handoff::audit(&self.connection)?;
        crate::storage_snapshot_handoff::audit(&self.connection)?;
        crate::storage_replica_schedule::audit_connection(&self.connection)?;
        crate::storage_retirement_unix::audit(&self.connection)?;
        crate::storage_retirement_unix::native::audit(&self.connection)?;
        if rows
            .iter()
            .any(|row| row.table() == "native_publication_headers")
        {
            crate::native_publication::scope(&rows, &self.connection)?;
            crate::native_publication::obligations(&rows, &self.read_view().publications(space)?)?;
        }
        let (budget_rows, metadata_bytes) = storage_metadata_budget_usage(&self.connection)?;
        let conservative_budget = TreeRestoreLegacyBudget {
            rows: budget_rows,
            metadata_bytes,
        };
        let hashes: Vec<_> = rows.iter().map(|r| &r.fingerprint).collect();
        let fingerprint = hash(&(
            "sync-extend.actual-journal-inventory.v1",
            crate::recovery_schema(),
            space,
            &tables,
            &hashes,
            logical_bytes,
            &conservative_budget,
        ))?;
        Ok((
            JournalStorageInventory {
                accounting: "actual-main-user-column-values-v1;null=0;text=utf8;integer=8",
                schema_version: crate::recovery_schema(),
                space_id: space.clone(),
                rows,
                tables,
                logical_bytes,
                conservative_budget,
                fingerprint,
            },
            preparations,
        ))
    }
}
