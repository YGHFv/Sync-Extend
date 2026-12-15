//! Bounded SELECT-only inspection of one complete original schema-69 image.
//! Owner relations and embedded reference columns come from the fixed registry.
use super::{
    native_history_family_registry::{
        NativeHistoryDirectReference, NativeHistoryFamilyRegistry, NativeHistoryOwnerRelation,
    },
    native_history_source_proof::{
        NativeHistoryCasReference, NativeHistoryHoldSpec, NativeHistoryProjectionPlan,
        NativeHistoryProofParts, NativeHistoryReferenceKind, NativeHistoryRootColumnMapping,
        NativeHistoryRootMapping, NativeHistoryRowKey, NativeHistorySourceTable,
    },
    readonly::{NodeInspectionBounds, configure_inspection},
};
use crate::{
    JournalError, JournalReadView, JournalStorageColumnValue, JournalStoredRow, Result,
    storage_inventory::reader::{ColumnKind, TableSpec, add, hash, preflight, read_table},
};
use rusqlite::{Connection, MAIN_DB, Transaction, TransactionBehavior};
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Component, Path};
use sync_extend_core_model::{
    ChunkRef, ContentId, DeviceId, EntryId, FileManifest, SnapshotId, SpaceId,
};

/// Its fields are private to this audit module. Arbitrary summaries cannot be
/// supplied to the immutable proof's constructor as an audited source.
pub(super) struct AuditedNativeHistorySource {
    parts: NativeHistoryProofParts,
}

impl AuditedNativeHistorySource {
    pub(super) fn into_parts(self) -> NativeHistoryProofParts {
        self.parts
    }
}

// Source comparison may rebuild historical digests, never seal native authority.
#[derive(Clone, Copy, Eq, PartialEq)]
enum AuditPurpose {
    NativeProof,
    ReadonlyRoot,
    ReadonlyNested,
}

fn invalid(message: &'static str) -> JournalError {
    JournalError::Invariant(message)
}

fn key(row: &JournalStoredRow) -> Result<NativeHistoryRowKey> {
    Ok(NativeHistoryRowKey {
        table: NativeHistoryFamilyRegistry::known_table(row.table())?.table,
        primary_key: row.primary_key().to_vec(),
    })
}

fn column<'a>(row: &'a JournalStoredRow, name: &str) -> Result<&'a JournalStorageColumnValue> {
    row.columns()
        .iter()
        .find(|column| column.name == name)
        .map(|column| &column.value)
        .ok_or(invalid("native history original column absent"))
}

fn text<'a>(row: &'a JournalStoredRow, name: &str) -> Result<&'a str> {
    match column(row, name)? {
        JournalStorageColumnValue::Text(value) => Ok(value),
        _ => Err(invalid("native history original text required")),
    }
}

fn integer(row: &JournalStoredRow, name: &str) -> Result<u64> {
    match column(row, name)? {
        JournalStorageColumnValue::Integer(value) => Ok(*value),
        _ => Err(invalid("native history original integer required")),
    }
}

fn key_value(row: &JournalStoredRow, name: &str) -> Result<String> {
    match column(row, name)? {
        JournalStorageColumnValue::Text(value) => Ok(value.clone()),
        JournalStorageColumnValue::Integer(value) => Ok(value.to_string()),
        JournalStorageColumnValue::Null => Err(invalid("native history owner key is null")),
        JournalStorageColumnValue::Bytes(_) => Err(invalid("native history owner key is blob")),
    }
}

fn state<'a>(rows: &'a [JournalStoredRow], name: &str) -> Result<Option<&'a str>> {
    rows.iter()
        .find(|row| row.table() == "local_state" && row.primary_key() == [name])
        .map(|row| text(row, "value"))
        .transpose()
}

fn required_state<'a>(rows: &'a [JournalStoredRow], name: &str) -> Result<&'a str> {
    state(rows, name)?.ok_or(invalid("native history original identity absent"))
}

fn catalog(connection: &Connection, registry: NativeHistoryFamilyRegistry) -> Result<ContentId> {
    let version: u32 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version != registry.source_schema() {
        return Err(invalid(
            "native history requires exact registered source schema",
        ));
    }
    let expected_catalog = registry.catalog()?;
    let mut query = connection.prepare(
        "SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name LIMIT ?1",
    )?;
    let mut rows = query.query([expected_catalog.len() as i64 + 1])?;
    for expected in &expected_catalog {
        super::inspection_deadline::check()?;
        let row = rows
            .next()?
            .ok_or(invalid("native history original catalog object absent"))?;
        // Borrow original SQLite text. An oversized malicious catalog value is
        // rejected against the compiled length before copying into Rust.
        for (index, expected) in [
            (0, expected.kind.as_str()),
            (1, expected.name.as_str()),
            (2, expected.table.as_str()),
        ] {
            super::inspection_deadline::check()?;
            match row.get_ref(index)? {
                rusqlite::types::ValueRef::Text(value) if value == expected.as_bytes() => (),
                _ => return Err(invalid("native history original catalog identity differs")),
            }
        }
        match (row.get_ref(3)?, expected.sql.as_deref()) {
            (rusqlite::types::ValueRef::Null, None) => (),
            (rusqlite::types::ValueRef::Text(value), Some(expected))
                if value == expected.as_bytes() => {}
            _ => {
                return Err(invalid(
                    "native history complete original catalog SQL differs",
                ));
            }
        }
    }
    if rows.next()?.is_some() {
        return Err(invalid("native history extra original catalog family"));
    }
    hash(&(
        "sync-extend.native-history-source-catalog.v1",
        registry.source_schema(),
        expected_catalog,
    ))
}

fn column_layout(connection: &Connection, specs: &[TableSpec]) -> Result<()> {
    let mut list = connection.prepare(
        "SELECT name,type,ncol,wr,strict FROM pragma_table_list
         WHERE schema='main' AND lower(substr(name,1,7))!='sqlite_' ORDER BY name",
    )?;
    let mut actual = list.query([])?;
    let mut seen = BTreeSet::new();
    while let Some(row) = actual.next()? {
        super::inspection_deadline::check()?;
        let name: String = row.get(0)?;
        let spec = specs
            .iter()
            .find(|spec| spec.name == name)
            .ok_or(invalid("native history unknown physical table"))?;
        if !seen.insert(name)
            || row.get::<_, String>(1)? != "table"
            || row.get::<_, i64>(2)? != spec.columns.len() as i64
            || row.get::<_, i64>(3)? != 0
            || row.get::<_, i64>(4)? != 1
        {
            return Err(invalid(
                "native history original strict table layout differs",
            ));
        }
        let mut query = connection.prepare(
            "SELECT cid,name,type,\"notnull\",dflt_value,pk,hidden
             FROM pragma_table_xinfo(?1,'main') ORDER BY cid",
        )?;
        let mut columns = query.query([spec.name])?;
        for (index, expected) in spec.columns.iter().enumerate() {
            super::inspection_deadline::check()?;
            let row = columns
                .next()?
                .ok_or(invalid("native history original physical column absent"))?;
            let declared = match expected.kind {
                ColumnKind::Integer => "INTEGER",
                ColumnKind::Text(_) | ColumnKind::Utf8 { .. } => "TEXT",
                ColumnKind::Blob { .. } => "BLOB",
            };
            if row.get::<_, i64>(0)? != index as i64
                || row.get::<_, String>(1)? != expected.name
                || row.get::<_, String>(2)? != declared
                || row.get::<_, bool>(3)? != expected.not_null
                || row.get::<_, Option<String>>(4)?.as_deref() != expected.default
                || row.get::<_, i64>(5)? != expected.primary_key as i64
                || row.get::<_, i64>(6)? != 0
            {
                return Err(invalid(
                    "native history original column or primary key differs",
                ));
            }
        }
        if columns.next()?.is_some() {
            return Err(invalid("native history extra original physical column"));
        }
    }
    if seen.len() != specs.len() {
        return Err(invalid("native history original table missing"));
    }
    let shadowed: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema
         WHERE type IN ('table','view','trigger','index'))",
        [],
        |row| row.get(0),
    )?;
    if shadowed {
        return Err(invalid(
            "native history original inspection has temp shadow",
        ));
    }
    Ok(())
}

fn integrity(connection: &Connection) -> Result<()> {
    let mut query = connection.prepare("PRAGMA main.integrity_check(1)")?;
    let mut rows = query.query([])?;
    if rows
        .next()?
        .map(|row| row.get::<_, String>(0))
        .transpose()?
        .as_deref()
        != Some("ok")
        || rows.next()?.is_some()
    {
        return Err(invalid("native history original integrity check differs"));
    }
    let mut query = connection.prepare("PRAGMA main.foreign_key_check")?;
    if query.query([])?.next()?.is_some() {
        return Err(invalid("native history original foreign key orphan"));
    }
    Ok(())
}

fn original_identity(rows: &[JournalStoredRow], space: &SpaceId) -> Result<()> {
    original_identity_inner(rows, space, original_absolute_root)
}

fn original_identity_source(rows: &[JournalStoredRow], space: &SpaceId) -> Result<()> {
    original_identity_inner(rows, space, |value, rows| {
        // These header formats and recovered mappings have Windows producers.
        // Presence selects grammar only; complete family audits remain mandatory
        // before references, owners or the once-only callback can be published.
        let mut windows_source = rows.iter().any(|row| matches!(row.table(),
            "remote_rename_headers" | "remote_delete_headers" | "remote_replace_headers"
                | "native_publication_headers"));
        for row in rows.iter().filter(|row| row.table() == "local_state") {
            super::inspection_deadline::check()?;
            if text(row, "key")?.starts_with(crate::recovered_retention::RETAIN) {
                windows_source = true;
            }
        }
        if windows_source {
            crate::archived_source_paths::windows_absolute(value)
        } else { original_absolute_root(value, rows) }
    })
}

fn original_identity_source_platform(
    rows: &[JournalStoredRow], space: &SpaceId,
    source_platform: Option<sync_extend_core_model::deployment::DeploymentPlatform>,
) -> Result<()> {
    match source_platform {
        None => original_identity_source(rows, space),
        Some(platform) => original_identity_inner(rows, space, |value, _| {
            sync_extend_core_model::ArchivedAbsolutePath::parse(
                platform, Path::new(value),
            )?;
            Ok(())
        }),
    }
}

fn original_identity_inner(
    rows: &[JournalStoredRow], space: &SpaceId,
    validate_worktree: impl FnOnce(&str, &[JournalStoredRow]) -> Result<()>,
) -> Result<()> {
    if required_state(rows, "space_id")? != space.as_str() {
        return Err(invalid("native history original space differs"));
    }
    let _: DeviceId = required_state(rows, "device_id")?.parse()?;
    for row in rows {
        super::inspection_deadline::check()?;
        if row.columns().iter().any(|column| column.name == "space_id")
            && text(row, "space_id")? != space.as_str()
        {
            return Err(invalid("native history original row from foreign space"));
        }
    }
    match (state(rows, "worktree")?, state(rows, "storage_role")?) {
        (Some(worktree), None) => validate_worktree(worktree, rows)?,
        (None, Some("storage-v1")) => {
            // The family is completely validated before its keys are separated
            // from the immutable identity. These held descriptions are not
            // portable identity, an issuer, or source CAS references.
            crate::storage_replica_schedule::audit_rows(rows)?;
            let actual: Vec<_> = rows
                .iter()
                .filter(|row| row.table() == "local_state")
                .map(|row| text(row, "key"))
                .collect::<Result<Vec<_>>>()?
                .into_iter().filter(|name| !name.starts_with(crate::storage_replica_schedule::PREFIX))
                .collect();
            let mut expected = vec!["device_id", "space_id", "storage_role"];
            if let Some(value) = state(rows, crate::STORAGE_DEPLOYMENT_GENERATION_KEY)? {
                crate::StorageDeploymentGeneration::decode_original(value)?;
                expected.push(crate::STORAGE_DEPLOYMENT_GENERATION_KEY);
                expected.sort_unstable();
            }
            if actual != expected {
                return Err(invalid(
                    "native history exact worktree-free storage identity",
                ));
            }
        }
        _ => {
            return Err(invalid(
                "native history original client or storage role differs",
            ));
        }
    }
    Ok(())
}

fn absolute_root(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 32_768
        || value.contains('\0')
        || !Path::new(value).is_absolute()
        || Path::new(value)
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(invalid(
            "native history explicit absolute root mapping required",
        ));
    }
    Ok(())
}

/// Each archived root describes its own producer grammar, not the host or the
/// enclosing archive. Parsing never normalizes/replaces the original bytes.
fn archived_absolute_root(value: &str) -> Result<()> {
    use sync_extend_core_model::deployment::DeploymentPlatform;
    let platform = if value.starts_with('/') {
        DeploymentPlatform::Linux
    } else {
        DeploymentPlatform::Windows
    };
    sync_extend_core_model::ArchivedAbsolutePath::parse(platform, Path::new(value))?;
    Ok(())
}

fn original_absolute_root(value: &str, rows: &[JournalStoredRow]) -> Result<()> {
    // A complete DAV native binding set is issued only by the Windows native
    // adapter. Its original root uses that source grammar on every audit host.
    // A projected fresh writer root continues to use the current host grammar.
    if rows.iter().any(|row| row.table() == "webdav_native_execution_bindings") {
        crate::archived_windows_path::ArchivedWindowsPath::parse(value)?;
        Ok(())
    } else {
        absolute_root(value)
    }
}

fn singleton_clocks(rows: &[JournalStoredRow]) -> Result<()> {
    for table in [
        "read_lease_clock",
        "gc_clock",
        "storage_retirement_clock",
        "unix_storage_retirement_v1_clock",
        "unix_storage_retirement_native_v1_clock",
        "webdav_native_clock",
    ] {
        super::inspection_deadline::check()?;
        let clocks: Vec<_> = rows.iter().filter(|row| row.table() == table).collect();
        if clocks.len() > 1
            || (table == "read_lease_clock" && clocks.len() != 1)
            || clocks
                .iter()
                .any(|row| !matches!(integer(row, "singleton"), Ok(1)))
        {
            return Err(invalid("native history original singleton clock shape"));
        }
    }
    Ok(())
}

fn publication_anchors(
    view: &JournalReadView<'_>,
    space: &SpaceId,
    publications: &[crate::Publication],
) -> Result<()> {
    // Reuse the original capacity owner's exact typed baseline/source/Final
    // contract. A descriptive state or terminal table is never sufficient.
    for publication in publications {
        super::inspection_deadline::check()?;
        let intent = &publication.intent;
        let baseline = view
            .retained_snapshot(space, &intent.baseline_root)?
            .manifest;
        let requested = baseline
            .entries
            .values()
            .find(|entry| entry.path == intent.requested_path);
        if requested != intent.requested_baseline.as_ref()
            || baseline.entries.contains_key(&intent.entry_id)
        {
            return Err(invalid(
                "native history publication original baseline differs",
            ));
        }
        if let Some(root) = &intent.source_snapshot {
            let source = view.retained_snapshot(space, root)?;
            if !source
                .manifest
                .entries
                .values()
                .any(|entry| entry.content.as_ref() == Some(&intent.content))
            {
                return Err(invalid(
                    "native history publication original source differs",
                ));
            }
        }
        if let Some(root) = &publication.committed_snapshot {
            let completed = view.retained_snapshot(space, root)?;
            if completed
                .manifest
                .entries
                .get(&intent.entry_id)
                .is_none_or(|entry| {
                    entry.path != intent.target_path
                        || entry.content.as_ref() != Some(&intent.content)
                })
            {
                return Err(invalid(
                    "native history publication original completion differs",
                ));
            }
        }
    }
    Ok(())
}

fn tree_preflight(connection: &Connection, max: usize) -> Result<()> {
    // The complete frozen table layout above replaces only the current-schema
    // gate. The original typed future/issuer/record audits remain mandatory.
    crate::tree_native_future::preflight_all(connection, max)?;
    let invalid_owner: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.tree_native_capacity_admissions c
            LEFT JOIN main.tree_restore_coordinator_admissions a USING(transaction_id)
            WHERE a.transaction_id IS NULL
            OR (SELECT count(*) FROM main.tree_native_action_headers
                WHERE transaction_id=c.transaction_id)!=1
            OR NOT EXISTS(SELECT 1 FROM main.tree_native_action_records
                WHERE transaction_id=c.transaction_id AND record_index=0))
         OR EXISTS(SELECT 1 FROM main.tree_native_action_headers h
            LEFT JOIN main.tree_native_capacity_admissions c USING(transaction_id)
            WHERE c.transaction_id IS NULL)
         OR EXISTS(SELECT 1 FROM main.tree_native_action_records r
            LEFT JOIN main.tree_native_action_headers h USING(transaction_id)
            WHERE h.transaction_id IS NULL)",
        [],
        |row| row.get(0),
    )?;
    if invalid_owner {
        return Err(invalid(
            "native history original TREE prewrite owner is incomplete",
        ));
    }
    Ok(())
}

/// Complete inert storage descriptions for one registered readonly snapshot.
/// The Windows family binds both the connection and its original SQL generation.
struct ArchivedStorageSource<'connection> {
    windows: crate::storage_retirement::ArchivedRetirementFamily<'connection>,
    unix: Vec<crate::storage_retirement_unix::UnixStorageRetirementAdmission>,
}
impl<'connection> ArchivedStorageSource<'connection> {
    fn read(connection: &'connection Connection) -> Result<Self> {
        crate::archived_source_paths::with_readonly(connection, || {
            let windows = crate::storage_retirement::audit_archived_source(
                connection,
                sync_extend_core_model::deployment::DeploymentPlatform::Windows,
            )?;
            let unix = crate::storage_retirement_unix::audit_archived_source(connection, &windows)?;
            windows.verify(connection)?;
            Ok(Self { windows, unix })
        })
    }

    fn verify(&self, connection: &Connection) -> Result<()> {
        self.windows.verify(connection)
    }
}

fn typed_families(
    connection: &Connection,
    rows: &[JournalStoredRow],
    space: &SpaceId,
    bounds: NodeInspectionBounds,
) -> Result<Vec<crate::OriginalLinuxNativeFinalDiagnostic>> {
    typed_families_inner(connection, rows, space, bounds, false, None)
}

fn typed_families_source(
    connection: &Connection,
    rows: &[JournalStoredRow],
    space: &SpaceId,
    bounds: NodeInspectionBounds,
    storage: &ArchivedStorageSource<'_>,
) -> Result<Vec<crate::OriginalLinuxNativeFinalDiagnostic>> {
    crate::archived_source_paths::with_readonly(connection, || {
        storage.verify(connection)?;
        let result = typed_families_inner(connection, rows, space, bounds, true, Some(storage))?;
        storage.verify(connection)?;
        Ok(result)
    })
}

fn typed_families_inner(
    connection: &Connection,
    rows: &[JournalStoredRow],
    space: &SpaceId,
    bounds: NodeInspectionBounds,
    archived_windows: bool,
    storage_source: Option<&ArchivedStorageSource<'_>>,
) -> Result<Vec<crate::OriginalLinuxNativeFinalDiagnostic>> {
    let view = JournalReadView {
        connection,
        dav_read_charge_cache: None,
    };
    singleton_clocks(rows)?;
    crate::deletion_retention::audit(connection, space, bounds.max_entries)?;
    crate::webdav_native::audit_archived(connection)?;
    tree_preflight(connection, bounds.max_entries)?;
    view.snapshot_audit(space)?;
    view.current(space)?;
    view.diagnostic_operation_count(space, bounds.max_entries)?;
    crate::rename_observation::audit_observation(connection, space, bounds.max_entries)?;
    view.read_leases(space)?;
    for mutation in view.mutations(space)? {
        super::inspection_deadline::check()?;
        view.verify_mutation_references(&mutation.intent.transaction_id)?;
    }
    let publications = view.publications(space)?;
    publication_anchors(&view, space, &publications)?;
    view.cleanup_plans(space)?;
    view.reference_reservations(space, bounds.max_entries)?;
    if let Some(storage) = storage_source {
        storage.verify(connection)?;
        view.audit_original_disposals_source(space, bounds.max_entries, |content| {
            view.require_cas_access_source(content, &storage.windows, &storage.unix)
        })?;
    } else {
        view.audit_original_disposals(space, bounds.max_entries)?;
    }
    let marks = if archived_windows {
        view.gc_marks_source(space)?
    } else {
        view.gc_marks(space)?
    };
    let authorizations = view.gc_authorizations(space, &marks)?;
    let executions = if archived_windows {
        view.gc_executions_source(&authorizations)?
    } else {
        view.gc_executions(&authorizations)?
    };
    let quarantines = view.audit_gc_quarantines(&executions)?;
    view.audit_gc_disposals(&quarantines, &executions)?;
    view.audit_tree_restore_preparations(space, bounds.max_entries)?;
    crate::original_provenance::audit(connection)?;
    crate::original_page_inbox::audit(connection)?;
    crate::forwarded_page_inbox::audit(connection)?;
    crate::storage_page_handoff::audit(connection)?;
    crate::storage_snapshot_handoff::audit(connection)?;
    if let Some(storage) = storage_source {
        storage.verify(connection)?;
        crate::storage_retirement_unix::native::audit_archived_source(
            connection,
            &storage.windows,
            &storage.unix,
        )?;
    } else {
        crate::storage_retirement::audit(connection)?;
        crate::storage_retirement::owner::audit(connection)?;
        crate::storage_retirement::payload::audit(connection)?;
        crate::storage_retirement::disposal::audit(connection)?;
        crate::storage_retirement::terminal::audit(connection)?;
        crate::storage_retirement_unix::audit_archived_unix(connection)?;
        crate::storage_retirement_unix::native::audit_archived_unix(connection)?;
    }
    if archived_windows {
        crate::remote_rename::obligations_source(rows, connection)?;
        crate::remote_delete::obligations_source(rows, connection)?;
        crate::remote_replace::obligations_source(rows, connection)?;
    } else {
        crate::remote_rename::obligations(rows, connection)?;
        crate::remote_delete::obligations(rows, connection)?;
        crate::remote_replace::obligations(rows, connection)?;
    }
    crate::conflict_resolution::obligations(rows, connection)?;
    crate::native_publication::validate_schema(connection)?;
    if archived_windows {
        crate::native_publication::scope_source(rows, connection)?;
    } else {
        crate::native_publication::scope(rows, connection)?;
    }
    crate::native_publication::obligations(rows, &publications)?;
    crate::read_lease::recovery_hold::validate_rows(rows)?;
    crate::history_reservation::validate_cancellation_rows(rows)?;
    crate::history_reservation::validate_native_liability_rows(rows)?;
    crate::history_reservation::validate_native_phase_rows(rows)?;
    crate::history_reservation::audit_recovered_attempt_rows(rows, space, bounds.max_entries)?;
    crate::history_reservation::original_reserved_content(connection)?;
    if archived_windows {
        crate::recovered_retention::audit_source(connection)?;
        crate::unix_recovered_retention::audit_source(connection)?;
    } else {
        crate::recovered_retention::audit(connection)?;
        crate::unix_recovered_retention::audit(connection)?;
    }
    crate::native_history_retirement::audit(connection)?;
    // This read adapter reuses the original Final/context/THAWED/progress
    // validators. Its public Journal wrapper retains its original behavior.
    crate::history_reservation::audit_source_native_terminals(connection, bounds.max_entries)
}

pub(crate) fn typed_local_state(
    rows: &[JournalStoredRow],
    native_finals: &[crate::OriginalLinuxNativeFinalDiagnostic],
) -> Result<()> {
    crate::storage_replica_schedule::audit_rows(rows)?;
    let finals: BTreeMap<_, _> = native_finals
        .iter()
        .map(|value| (value.transaction_id.as_str(), value))
        .collect();
    for row in rows.iter().filter(|row| row.table() == "local_state") {
        super::inspection_deadline::check()?;
        let name = text(row, "key")?;
        let value = text(row, "value")?;
        match name {
            "space_id" | "device_id" | "worktree" | "storage_role" => (),
            crate::STORAGE_DEPLOYMENT_GENERATION_KEY => {
                crate::StorageDeploymentGeneration::decode_original(value)?;
                if state(rows, "storage_role")? != Some("storage-v1")
                    || state(rows, "worktree")?.is_some()
                {
                    return Err(invalid("stored storage generation requires storage-only identity"));
                }
            }
            "original_recovery_session" => {
                let _: SpaceId = value.parse()?;
            }
            crate::history_reservation::KEY | crate::read_lease::recovery_hold::KEY => (),
            _ if name.starts_with(crate::storage_replica_schedule::PREFIX) => {
                if state(rows, "storage_role")? != Some("storage-v1")
                    || state(rows, "worktree")?.is_some() {
                    return Err(invalid("replica schedule requires storage-only original identity"));
                }
            }
            _ if name.starts_with("original.local-history.cancelled.v1.")
                || name.starts_with("original.native-create.liability.v1.")
                || name.starts_with("original.native-create.cursor.v1.")
                || name.starts_with("original.native-create.phase.v1.")
                || name.starts_with(crate::recovered_retention::RETAIN)
                || name.starts_with(crate::recovered_retention::RELEASE)
                || name.starts_with(crate::unix_recovered_retention::RETAIN)
                || name.starts_with(crate::unix_recovered_retention::CONTROL)
                || name.starts_with(crate::unix_recovered_retention::RELEASE) => {}
            _ if name.starts_with("original.linux-native.") => {
                let expected = [
                    ("original.linux-native.final.v1.", false),
                    ("original.linux-native.thawed.v1.", false),
                    ("original.linux-native.cleanup-prepared.v1.", false),
                    ("original.linux-native.cleaned.v1.", false),
                    ("original.linux-native.successor.v1.", true),
                ]
                .into_iter()
                .find_map(|(prefix, successor)| {
                    name.strip_prefix(prefix)
                        .map(|attempt| (attempt, successor))
                })
                .ok_or(invalid(
                    "native history unknown Linux terminal state version",
                ))?;
                if !finals.contains_key(expected.0) {
                    return Err(invalid(
                        "native history Linux terminal has no typed original Final",
                    ));
                }
            }
            _ => {
                return Err(invalid(
                    "native history unknown original local state family",
                ));
            }
        }
    }
    successors(rows, &finals)
}

type OriginalSuccessorTuple = (
    u32,
    [u8; 16],
    u64,
    u64,
    EntryId,
    ContentId,
    ContentId,
    ContentId,
    SnapshotId,
    Option<ContentId>,
);

fn successors(
    rows: &[JournalStoredRow],
    finals: &BTreeMap<&str, &crate::OriginalLinuxNativeFinalDiagnostic>,
) -> Result<()> {
    let mut generations: BTreeMap<[u8; 16], BTreeMap<u64, (ContentId, Option<ContentId>)>> =
        BTreeMap::new();
    for row in rows.iter().filter(|row| {
        row.table() == "local_state"
            && row
                .primary_key()
                .first()
                .is_some_and(|key| key.starts_with("original.linux-native.successor.v1."))
    }) {
        super::inspection_deadline::check()?;
        let json = text(row, "value")?;
        let value: OriginalSuccessorTuple = serde_json::from_str(json)?;
        let name = format!("original.linux-native.successor.v1.{}", value.4);
        let final_record = finals
            .get(value.4.as_str())
            .ok_or(invalid("native history successor original Final absent"))?;
        if value.0 != 1
            || text(row, "key")? != name
            || value.2.checked_add(1) != Some(value.3)
            || value.3 > i64::MAX as u64
            || serde_json::to_string(&value)? != json
            || value.8 != final_record.snapshot_id
            || !final_record.helper_thawed
            || !final_record.cleanup_completed
        {
            return Err(invalid("native history original successor tuple differs"));
        }
        for (prefix, digest) in [
            ("original.linux-native.final.v1.", &value.5),
            ("original.linux-native.thawed.v1.", &value.6),
            ("original.linux-native.cleaned.v1.", &value.7),
        ] {
            super::inspection_deadline::check()?;
            let original = required_state(rows, &format!("{prefix}{}", value.4))?;
            if super::inspection_deadline::hash_bytes(original.as_bytes())? != *digest {
                return Err(invalid(
                    "native history successor immutable parent digest differs",
                ));
            }
        }
        if generations
            .entry(value.1)
            .or_default()
            .insert(value.2, (
                    super::inspection_deadline::hash_bytes(json.as_bytes())?, value.9,
                ),
            )
            .is_some()
        {
            return Err(invalid(
                "native history original successor sequence duplicated",
            ));
        }
    }
    for sequence in generations.into_values() {
        super::inspection_deadline::check()?;
        let mut previous = None;
        for (expected, (ordinal, (digest, parent))) in sequence.into_iter().enumerate() {
            super::inspection_deadline::check()?;
            if ordinal != expected as u64 || parent != previous {
                return Err(invalid(
                    "native history original successor sequence skipped",
                ));
            }
            previous = Some(digest);
        }
    }
    Ok(())
}

fn local_anchor(
    row: &JournalStoredRow,
    rows: &BTreeMap<NativeHistoryRowKey, &JournalStoredRow>,
) -> Result<(NativeHistoryRowKey, &'static str)> {
    let name = text(row, "key")?;
    let (anchor_name, family) = match name {
        "space_id" | "device_id" | "worktree" | "storage_role"
        | crate::STORAGE_DEPLOYMENT_GENERATION_KEY => {
            ("device_id".to_owned(), "local_history_identity")
        }
        "original_recovery_session" => (name.to_owned(), "local_history_identity"),
        crate::read_lease::recovery_hold::KEY => (name.to_owned(), "read_lease"),
        crate::history_reservation::KEY => (name.to_owned(), "local_history_identity"),
        _ if name.starts_with("original.native-create.cursor.v1.")
            || name.starts_with("original.native-create.phase.v1.") =>
        {
            let tail = name
                .strip_prefix("original.native-create.cursor.v1.")
                .or_else(|| name.strip_prefix("original.native-create.phase.v1."))
                .ok_or(invalid("native history native cursor owner prefix"))?;
            let attempt = tail
                .get(..32)
                .ok_or(invalid("native history native cursor owner key"))?;
            let _: EntryId = attempt.parse()?;
            (
                format!("original.native-create.liability.v1.{attempt}"),
                "local_history_identity",
            )
        }
        _ if name.starts_with("original.native-create.liability.v1.")
            || name.starts_with("original.local-history.cancelled.v1.") =>
        {
            (name.to_owned(), "local_history_identity")
        }
        _ if name.starts_with("original.linux-native.") => {
            let attempt = name
                .rsplit_once('.')
                .map(|(_, attempt)| attempt)
                .ok_or(invalid("native history Linux original owner key"))?;
            let _: EntryId = attempt.parse()?;
            (
                format!("original.linux-native.final.v1.{attempt}"),
                "local_history_identity",
            )
        }
        _ if name.starts_with(crate::recovered_retention::RETAIN) => {
            (name.to_owned(), "reference_reservation")
        }
        _ if name.starts_with(crate::recovered_retention::RELEASE) => {
            let owner = name
                .strip_prefix(crate::recovered_retention::RELEASE)
                .ok_or(invalid("native history recovered release owner prefix"))?;
            (
                format!("{}{owner}", crate::recovered_retention::RETAIN),
                "reference_reservation",
            )
        }
        _ if name.starts_with(crate::unix_recovered_retention::RETAIN) => {
            (name.to_owned(), "reference_reservation")
        }
        _ if name.starts_with(crate::unix_recovered_retention::CONTROL) => {
            let control: crate::unix_recovered_retention::UnixRecoveredRetentionControl =
                serde_json::from_str(text(row, "value")?)?;
            (
                format!("{}{}", crate::unix_recovered_retention::RETAIN, control.retention_id),
                "reference_reservation",
            )
        }
        _ if name.starts_with(crate::unix_recovered_retention::RELEASE) => {
            let owner = name
                .strip_prefix(crate::unix_recovered_retention::RELEASE)
                .ok_or(invalid("native history Unix recovered release owner prefix"))?;
            (
                format!("{}{owner}", crate::unix_recovered_retention::RETAIN),
                "reference_reservation",
            )
        }
        _ if name.starts_with(crate::storage_replica_schedule::PREFIX) => {
            // typed_local_state already validated this complete family. Every
            // schedule row is held under its immutable plan, never transported
            // as active identity or scanned into fabricated source CAS pins.
            let tail = name.strip_prefix(crate::storage_replica_schedule::PREFIX)
                .ok_or(invalid("replica schedule source owner prefix"))?;
            let (id, _) = tail.split_once('.').ok_or(invalid("replica schedule source owner key"))?;
            let id: EntryId = id.parse()?;
            (format!("{}{}.plan", crate::storage_replica_schedule::PREFIX, id.as_str()),
                "storage_replica_schedule_description")
        }
        _ => return Err(invalid("native history local state owner adapter absent")),
    };
    let anchor = NativeHistoryRowKey {
        table: "local_state",
        primary_key: vec![anchor_name],
    };
    if !rows.contains_key(&anchor) {
        return Err(invalid("native history original local owner header absent"));
    }
    Ok((anchor, family))
}

fn owner_anchor(
    row: &JournalStoredRow,
    all: &BTreeMap<NativeHistoryRowKey, &JournalStoredRow>,
    registry: NativeHistoryFamilyRegistry,
) -> Result<(NativeHistoryRowKey, &'static str)> {
    let mut current = row;
    let mut visited = BTreeSet::new();
    for _ in 0..registry.table_count() {
        super::inspection_deadline::check()?;
        let current_key = key(current)?;
        if !visited.insert(current_key.clone()) {
            return Err(invalid("native history compiled original owner cycle"));
        }
        let rule = registry.table(current.table())?;
        match rule.owner {
            NativeHistoryOwnerRelation::Anchor => return Ok((current_key, rule.family)),
            NativeHistoryOwnerRelation::LocalIdentityOrTypedHistory => {
                return local_anchor(current, all);
            }
            NativeHistoryOwnerRelation::Child { parent, columns } => {
                let parent_key = NativeHistoryRowKey {
                    table: parent,
                    primary_key: columns
                        .iter()
                        .map(|(from, _)| key_value(current, from))
                        .collect::<Result<_>>()?,
                };
                current = all.get(&parent_key).copied().ok_or(invalid(
                    "native history original owner child has no exact header",
                ))?;
            }
        }
    }
    Err(invalid("native history original owner resolution bound"))
}

struct ReferenceCollector<'a> {
    row: &'a JournalStoredRow,
    source_column: &'a str,
    max: usize,
    remaining: &'a mut usize,
    references: Vec<NativeHistoryCasReference>,
}

impl ReferenceCollector<'_> {
    fn push(
        &mut self,
        path: &str,
        kind: NativeHistoryReferenceKind,
        content_id: ContentId,
        length: u64,
    ) -> Result<()> {
        if path.len() > 4096
            || self.references.len() >= self.max
            || *self.remaining == 0
            || (kind.is_cas_object() && !(1..=4 * 1024 * 1024).contains(&length))
        {
            return Err(invalid(
                "native history original reference count length or path bound",
            ));
        }
        *self.remaining -= 1;
        self.references.push(NativeHistoryCasReference {
            kind,
            content_id,
            length,
            source: key(self.row)?,
            source_column: if path.is_empty() {
                self.source_column.to_owned()
            } else {
                format!("{}{path}", self.source_column)
            },
        });
        Ok(())
    }

    fn file(&mut self, path: &str, file: FileManifest) -> Result<()> {
        file.validate()?;
        self.push(
            path,
            NativeHistoryReferenceKind::FileContentDigest,
            file.content_id,
            file.length,
        )?;
        for (index, chunk) in file.chunks.into_iter().enumerate() {
            super::inspection_deadline::check()?;
            self.push(
                &format!("{path}/chunks/{index}"),
                NativeHistoryReferenceKind::CasChunk,
                chunk.content_id,
                u64::from(chunk.length),
            )?;
        }
        Ok(())
    }

    fn json(&mut self, value: &serde_json::Value, path: &str, depth: usize) -> Result<()> {
        if depth > 64 || path.len() > 4096 {
            return Err(invalid(
                "native history original embedded reference depth bound",
            ));
        }
        match value {
            serde_json::Value::Object(object) => {
                if object.contains_key("chunking")
                    || object.contains_key("hash_algorithm")
                    || object.contains_key("compression")
                {
                    // Use the original core decoder, including deny_unknown_fields.
                    // A FileManifest's whole hash is separate from its CAS chunks.
                    return self.file(path, serde_json::from_value(value.clone())?);
                }
                if object.len() == 2
                    && object.contains_key("content_id")
                    && object.contains_key("length")
                {
                    let chunk: ChunkRef = serde_json::from_value(value.clone())?;
                    return self.push(
                        path,
                        NativeHistoryReferenceKind::CasChunk,
                        chunk.content_id,
                        u64::from(chunk.length),
                    );
                }
                for (name, child) in object {
                    super::inspection_deadline::check()?;
                    let next = format!("{path}/{}", name.replace('~', "~0").replace('/', "~1"));
                    if matches!(name.as_str(), "original_reservation" | "reservation_json")
                        && child.is_string()
                    {
                        let encoded = child.as_str().ok_or(invalid(
                            "native history original embedded reservation string",
                        ))?;
                        crate::history_reservation::persisted_charge(encoded, self.max)?;
                        self.json(&serde_json::from_str(encoded)?, &next, depth + 1)?;
                    } else if name == "protected_objects" || (name == "chunks" && child.is_object())
                    {
                        let chunks: BTreeMap<ContentId, u32> =
                            serde_json::from_value(child.clone())?;
                        for (id, length) in chunks {
                            super::inspection_deadline::check()?;
                            self.push(
                                &format!("{next}/{id}"),
                                NativeHistoryReferenceKind::CasChunk,
                                id,
                                u64::from(length),
                            )?;
                        }
                    } else {
                        self.json(child, &next, depth + 1)?;
                    }
                }
            }
            serde_json::Value::Array(values) => {
                for (index, child) in values.iter().enumerate() {
                    super::inspection_deadline::check()?;
                    self.json(child, &format!("{path}/{index}"), depth + 1)?;
                }
            }
            _ => (),
        }
        Ok(())
    }
}

fn references(
    connection: &Connection,
    rows: &[JournalStoredRow],
    registry: NativeHistoryFamilyRegistry,
    max: usize,
) -> Result<BTreeMap<NativeHistoryRowKey, Vec<NativeHistoryCasReference>>> {
    references_inner(
        connection, rows, registry, max, crate::recovered_retention::audit, false,
        crate::storage_retirement::audit,
        crate::storage_retirement_unix::audit_archived_unix,
    )
}

fn references_source(
    connection: &Connection,
    rows: &[JournalStoredRow],
    registry: NativeHistoryFamilyRegistry,
    max: usize,
    storage: &ArchivedStorageSource<'_>,
) -> Result<BTreeMap<NativeHistoryRowKey, Vec<NativeHistoryCasReference>>> {
    crate::archived_source_paths::with_readonly(connection, || {
        storage.verify(connection)?;
        let result = references_inner(
            connection, rows, registry, max, crate::recovered_retention::audit_source, true,
            |connection| {
                storage.verify(connection)?;
                Ok(storage.windows.admissions.clone())
            },
            |connection| {
                storage.verify(connection)?;
                Ok(storage.unix.clone())
            },
        )?;
        storage.verify(connection)?;
        Ok(result)
    })
}

fn references_inner(
    connection: &Connection,
    rows: &[JournalStoredRow],
    registry: NativeHistoryFamilyRegistry,
    max: usize,
    audit_retention: fn(&Connection) -> Result<Vec<crate::recovered_retention::RecoveredRetentionAudit>>,
    archived_gc: bool,
    audit_storage: impl FnOnce(&Connection) -> Result<Vec<crate::storage_retirement::StorageRetirementAdmission>>,
    audit_unix: impl FnOnce(&Connection) -> Result<Vec<crate::storage_retirement_unix::UnixStorageRetirementAdmission>>,
) -> Result<BTreeMap<NativeHistoryRowKey, Vec<NativeHistoryCasReference>>> {
    let mut result: BTreeMap<_, Vec<_>> = BTreeMap::new();
    let mut lengths = BTreeMap::new();
    let mut whole_lengths = BTreeMap::new();
    let mut remaining = max;
    for row in rows {
        super::inspection_deadline::check()?;
        let rule = registry.table(row.table())?;
        if row.table() == "native_history_hold_objects" {
            let kind = match text(row, "kind")? {
                "cas_chunk" => NativeHistoryReferenceKind::CasChunk,
                "file_content_digest" => NativeHistoryReferenceKind::FileContentDigest,
                "native_marker_digest" => NativeHistoryReferenceKind::NativeMarkerDigest,
                _ => return Err(invalid("native history nested reference kind")),
            };
            let content_id = text(row, "content_id")?.parse::<ContentId>()?;
            let length = integer(row, "length")?;
            remaining = remaining
                .checked_sub(1)
                .ok_or(invalid("native history nested reference count"))?;
            if kind.is_cas_object() {
                insert_length(&mut lengths, content_id.clone(), length)?;
            }
            result
                .entry(key(row)?)
                .or_default()
                .push(NativeHistoryCasReference {
                    kind,
                    content_id,
                    length,
                    source: key(row)?,
                    source_column: "content_id".into(),
                });
        }
        let mut embedded = rule.audited_embedded_columns.to_vec();
        if row.table() == "local_state" {
            let name = text(row, "key")?;
            if name == crate::history_reservation::KEY
                || name.starts_with("original.native-create.liability.v1.")
                || name.starts_with("original.linux-native.final.v1.")
                || name.starts_with(crate::recovered_retention::RETAIN)
            {
                embedded.push("value");
            }
        }
        for name in embedded {
            super::inspection_deadline::check()?;
            let original = match column(row, name)? {
                JournalStorageColumnValue::Null => continue,
                JournalStorageColumnValue::Text(value) => value,
                // Frozen schema-69 labels included integer native step enums
                // among embedded fields. Their exact typed family validator
                // already checks the phase/owner relationship; they encode no
                // JSON or CAS reference. Preserve the frozen registry digest.
                JournalStorageColumnValue::Integer(_)
                    if rule.columns.iter().any(|column| column.name == name
                        && column.kind == super::native_history_family_registry::NativeHistoryColumnKind::NonnegativeInteger) => continue,
                _ => {
                    return Err(invalid(
                        "native history embedded original JSON type differs",
                    ));
                }
            };
            let mut collector = ReferenceCollector {
                row,
                source_column: name,
                max,
                remaining: &mut remaining,
                references: Vec::new(),
            };
            let value: serde_json::Value = serde_json::from_str(original)?;
            collector.json(&value, "", 0)?;
            for reference in &collector.references {
                super::inspection_deadline::check()?;
                let sizes = if reference.kind.is_cas_object() {
                    &mut lengths
                } else {
                    &mut whole_lengths
                };
                if sizes
                    .insert(reference.content_id.clone(), reference.length)
                    .is_some_and(|old| old != reference.length)
                {
                    return Err(invalid(
                        "native history original content has conflicting lengths",
                    ));
                }
            }
            result
                .entry(key(row)?)
                .or_default()
                .extend(collector.references);
        }
    }
    // These exact original typed observations carry chunk lengths even without
    // a FileManifest (for example a terminal GC object or retirement fence).
    let view = JournalReadView {
        connection,
        dav_read_charge_cache: None,
    };
    let marks = if archived_gc {
        view.gc_marks_source(&required_state(rows, "space_id")?.parse::<SpaceId>()?)?
    } else {
        view.gc_marks(&required_state(rows, "space_id")?.parse::<SpaceId>()?)?
    };
    for mark in marks {
        super::inspection_deadline::check()?;
        insert_length(
            &mut lengths,
            mark.intent.content_id,
            u64::from(mark.intent.observation.length),
        )?;
    }
    for admission in audit_storage(connection)? {
        super::inspection_deadline::check()?;
        insert_length(
            &mut lengths,
            admission.request.content_id,
            u64::from(admission.request.length),
        )?;
    }
    for admission in audit_unix(connection)? {
        super::inspection_deadline::check()?;
        insert_length(
            &mut lengths,
            admission.request.content_id,
            u64::from(admission.request.binding.length),
        )?;
    }
    // Unix mappings carry original observed chunk lengths explicitly. Decode
    // them before direct references so they can supply an otherwise absent
    // typed length, and preserve released historical references as inert holds.
    let unix_retention = if archived_gc {
        crate::unix_recovered_retention::audit_source(connection)?
    } else {
        crate::unix_recovered_retention::audit(connection)?
    };
    for record in unix_retention {
        super::inspection_deadline::check()?;
        let source = NativeHistoryRowKey {
            table: "local_state",
            primary_key: vec![format!(
                "{}{}", crate::unix_recovered_retention::RETAIN, record.mapping.retention_id,
            )],
        };
        for (id, length) in record.mapping.pins {
            super::inspection_deadline::check()?;
            remaining = remaining.checked_sub(1)
                .ok_or(invalid("native history Unix retained reference count bound"))?;
            insert_length(&mut lengths, id.clone(), u64::from(length))?;
            result.entry(source.clone()).or_default().push(NativeHistoryCasReference {
                kind: NativeHistoryReferenceKind::CasChunk,
                source: source.clone(),
                source_column: format!("value/pins/{id}"),
                content_id: id,
                length: u64::from(length),
            });
        }
    }
    for row in rows {
        super::inspection_deadline::check()?;
        let rule = registry.table(row.table())?;
        let (kind, name, length_column) = match rule.direct_reference {
            NativeHistoryDirectReference::None => continue,
            NativeHistoryDirectReference::CasChunk {
                column,
                length_column,
            } => (NativeHistoryReferenceKind::CasChunk, column, length_column),
            NativeHistoryDirectReference::WholeFileDigest { column } => {
                (NativeHistoryReferenceKind::FileContentDigest, column, None)
            }
        };
        let id: ContentId = text(row, name)?.parse()?;
        let known = if kind.is_cas_object() {
            &mut lengths
        } else {
            &mut whole_lengths
        };
        let length = if let Some(name) = length_column {
            let length = integer(row, name)?;
            insert_length(known, id.clone(), length)?;
            length
        } else {
            *known.get(&id).ok_or(invalid(
                "native history direct reference typed length absent",
            ))?
        };
        if remaining == 0 {
            return Err(invalid(
                "native history direct original reference count bound",
            ));
        }
        remaining -= 1;
        result
            .entry(key(row)?)
            .or_default()
            .push(NativeHistoryCasReference {
                kind,
                content_id: id,
                length,
                source: key(row)?,
                source_column: name.to_owned(),
            });
    }
    // Existing recovered holds can list pins as IDs. Their original typed
    // decoder has already verified scope, lineage, release and exact bytes.
    for record in audit_retention(connection)? {
        super::inspection_deadline::check()?;
        let source = NativeHistoryRowKey {
            table: "local_state",
            primary_key: vec![format!(
                "{}{}",
                crate::recovered_retention::RETAIN,
                record.mapping.retention_id
            )],
        };
        for id in record.mapping.pins {
            super::inspection_deadline::check()?;
            let length = *lengths.get(&id).ok_or(invalid(
                "native history recovered pin original chunk length absent",
            ))?;
            if remaining == 0 {
                return Err(invalid(
                    "native history recovered owner reference count bound",
                ));
            }
            remaining -= 1;
            result
                .entry(source.clone())
                .or_default()
                .push(NativeHistoryCasReference {
                    kind: NativeHistoryReferenceKind::CasChunk,
                    content_id: id.clone(),
                    length,
                    source: source.clone(),
                    source_column: format!("value/pins/{id}"),
                });
        }
    }
    Ok(result)
}

fn insert_length(lengths: &mut BTreeMap<ContentId, u64>, id: ContentId, length: u64) -> Result<()> {
    if !(1..=4 * 1024 * 1024).contains(&length)
        || lengths.insert(id, length).is_some_and(|old| old != length)
    {
        return Err(invalid("native history original CAS chunk length differs"));
    }
    Ok(())
}

struct OwnerRows {
    family: &'static str,
    rows: Vec<NativeHistoryRowKey>,
    references: BTreeSet<NativeHistoryCasReference>,
}

fn holds(
    rows: &[JournalStoredRow],
    mut references: BTreeMap<NativeHistoryRowKey, Vec<NativeHistoryCasReference>>,
    registry: NativeHistoryFamilyRegistry,
    bounds: NodeInspectionBounds,
) -> Result<Vec<NativeHistoryHoldSpec>> {
    let all: BTreeMap<_, _> = rows
        .iter()
        .map(|row| Ok((key(row)?, row)))
        .collect::<Result<_>>()?;
    if all.len() != rows.len() {
        return Err(invalid("native history original table key duplicated"));
    }
    let mut owners: BTreeMap<NativeHistoryRowKey, OwnerRows> = BTreeMap::new();
    for row in rows {
        super::inspection_deadline::check()?;
        let (anchor, family) = owner_anchor(row, &all, registry)?;
        if owners.len() >= bounds.max_entries && !owners.contains_key(&anchor) {
            return Err(invalid(
                "native history independent original owner count bound",
            ));
        }
        let owner = owners.entry(anchor).or_insert_with(|| OwnerRows {
            family,
            rows: Vec::new(),
            references: BTreeSet::new(),
        });
        if owner.family != family {
            return Err(invalid("native history owner family differs"));
        }
        let source = key(row)?;
        owner.rows.push(source.clone());
        owner
            .references
            .extend(references.remove(&source).unwrap_or_default());
    }
    if !references.is_empty() {
        return Err(invalid("native history reference has no original owner"));
    }
    let mut result = Vec::new();
    let mut encoded_bytes = 0;
    for (anchor, mut owner) in owners {
        super::inspection_deadline::check()?;
        owner.rows.sort();
        if !owner.rows.contains(&anchor) {
            return Err(invalid("native history independent owner header omitted"));
        }
        let objects: Vec<_> = owner.references.into_iter().collect();
        let description = (
            "sync-extend.native-history-original-owner-hold.v1",
            owner.family,
            &anchor,
            &owner.rows,
            &objects,
        );
        let (digest, bytes) =
            bounded_digest(&description, bounds.capacity.inventory.max_logical_bytes)?;
        encoded_bytes = add(encoded_bytes, bytes)?;
        if encoded_bytes > bounds.capacity.inventory.max_logical_bytes {
            return Err(invalid(
                "native history complete original hold metadata byte bound",
            ));
        }
        result.push(NativeHistoryHoldSpec {
            family: owner.family,
            anchor,
            source_rows: owner.rows,
            objects,
            digest,
        });
    }
    Ok(result)
}

fn projection(
    rows: &[JournalStoredRow],
    registry: NativeHistoryFamilyRegistry,
    roots: &[NativeHistoryRootMapping],
    bounds: NodeInspectionBounds,
) -> Result<NativeHistoryProjectionPlan> {
    projection_inner(rows, registry, roots, bounds, |mapping, rows| {
        original_absolute_root(mapping.original_worktree(), rows)?;
        absolute_root(mapping.projected_worktree())?;
        Ok(())
    })
}

fn projection_source(
    rows: &[JournalStoredRow],
    registry: NativeHistoryFamilyRegistry,
    roots: &[NativeHistoryRootMapping],
    bounds: NodeInspectionBounds,
) -> Result<NativeHistoryProjectionPlan> {
    projection_inner(rows, registry, roots, bounds, |mapping, _| {
        archived_absolute_root(mapping.original_worktree())?;
        archived_absolute_root(mapping.projected_worktree())?;
        Ok(())
    })
}

fn projection_inner(
    rows: &[JournalStoredRow],
    registry: NativeHistoryFamilyRegistry,
    roots: &[NativeHistoryRootMapping],
    bounds: NodeInspectionBounds,
    validate_roots: impl FnOnce(&NativeHistoryRootMapping, &[JournalStoredRow]) -> Result<()>,
) -> Result<NativeHistoryProjectionPlan> {
    let mut mappings = Vec::new();
    let worktree = state(rows, "worktree")?;
    match worktree {
        Some(original) if roots.len() == 1 => {
            let mapping = &roots[0];
            validate_roots(mapping, rows)?;
            if mapping.original_worktree() != original
                || mapping.original_worktree() == mapping.projected_worktree()
            {
                return Err(invalid(
                    "native history actual original root mapping differs",
                ));
            }
            mappings.push(NativeHistoryRootColumnMapping {
                source: NativeHistoryRowKey {
                    table: "local_state",
                    primary_key: vec!["worktree".to_owned()],
                },
                column: "value",
                original: original.to_owned(),
                projected: mapping.projected_worktree().to_owned(),
            });
        }
        None if roots.is_empty() => (),
        _ => {
            return Err(invalid(
                "native history explicit complete root mapping required",
            ));
        }
    }
    // A materialized operation is only portable together with the exact
    // contiguous receive cursor that a fresh Journal capacity audit requires.
    // If the original cursor cannot prove the complete 1..=N sequence for one
    // device, that device's operations stay in the original hold and are not
    // projected. No cursor is synthesized.
    let mut sequences: BTreeMap<(String, String), BTreeSet<u64>> = BTreeMap::new();
    let mut operation_devices: BTreeMap<String, (String, String)> = BTreeMap::new();
    for row in rows.iter().filter(|row| row.table() == "operations") {
        super::inspection_deadline::check()?;
        match text(row, "state")? {
            "materialized" => {
                let key = (
                    text(row, "space_id")?.to_owned(),
                    text(row, "origin_device_id")?.to_owned(),
                );
                let sequence = integer(row, "origin_seq")?;
                if !sequences.entry(key.clone()).or_default().insert(sequence) {
                    return Err(invalid(
                        "native history duplicate materialized operation sequence",
                    ));
                }
                operation_devices.insert(text(row, "op_id")?.to_owned(), key);
            }
            "received" | "pending" => (),
            _ => return Err(invalid("native history original operation state differs")),
        }
    }
    let mut cursors = BTreeMap::new();
    for row in rows.iter().filter(|row| row.table() == "receive_cursors") {
        super::inspection_deadline::check()?;
        let key = (
            text(row, "space_id")?.to_owned(),
            text(row, "device_id")?.to_owned(),
        );
        if cursors
            .insert(key, integer(row, "contiguous_seq")?)
            .is_some()
        {
            return Err(invalid("native history duplicate original receive cursor"));
        }
    }
    let mut projected_cursors = BTreeSet::new();
    let mut unprojected_devices = BTreeSet::new();
    for (key, values) in &sequences {
        super::inspection_deadline::check()?;
        let last = values.iter().next_back().copied().unwrap_or(0);
        let contiguous =
            last > 0 && values.len() as u64 == last && values.first().copied() == Some(1);
        match cursors.get(key) {
            Some(cursor) if contiguous && *cursor == last => {
                projected_cursors.insert(key.clone());
            }
            _ => {
                unprojected_devices.insert(key.clone());
            }
        }
    }
    let materialized: BTreeSet<_> = operation_devices
        .into_iter()
        .filter(|(_, device)| !unprojected_devices.contains(device))
        .map(|(operation, _)| operation)
        .collect();
    let mut portable = Vec::new();
    for row in rows {
        super::inspection_deadline::check()?;
        let rule = registry.table(row.table())?;
        let safe = match row.table() {
            "local_state" => matches!(
                row.primary_key(),
                [key] if matches!(key.as_str(), "space_id" | "device_id" | "worktree" | "storage_role")
            ),
            "operations" => materialized.contains(text(row, "op_id")?),
            "original_operation_provenance" => materialized.contains(text(row, "op_id")?),
            "deletion_retention_observations" => materialized.contains(text(row, "operation_id")?),
            // The exact matching cursor is immutable source evidence and the
            // required target state for the projected materialized sequence.
            // A cursor without an exact projected operation set stays held.
            "receive_cursors" => projected_cursors.contains(&(
                text(row, "space_id")?.to_owned(),
                text(row, "device_id")?.to_owned(),
            )),
            // Old inbox acknowledgements are immutable original source data.
            "original_page_inbox" | "forwarded_page_inbox" => false,
            _ => rule.portable_state,
        };
        if safe {
            portable.push(key(row)?);
        }
    }
    portable.sort();
    let (digest, _) = bounded_digest(
        &(
            "sync-extend.native-history-independent-active-projection.v1",
            &portable,
            &mappings,
        ),
        bounds.capacity.inventory.max_logical_bytes,
    )?;
    Ok(NativeHistoryProjectionPlan {
        portable_rows: portable,
        root_columns: mappings,
        digest,
    })
}

struct BoundedHashWriter {
    hasher: blake3::Hasher,
    bytes: u64,
    max: u64,
}

impl Write for BoundedHashWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let next = self
            .bytes
            .checked_add(bytes.len() as u64)
            .filter(|value| *value <= self.max)
            .ok_or_else(|| std::io::Error::other("native history encoded byte bound"))?;
        for part in bytes.chunks(64 * 1024) {
            super::inspection_deadline::check().map_err(std::io::Error::other)?;
            self.hasher.update(part);
        }
        self.bytes = next;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn bounded_digest<T: Serialize>(value: &T, max: u64) -> Result<(ContentId, u64)> {
    super::inspection_deadline::check()?;
    let mut writer = BoundedHashWriter {
        hasher: blake3::Hasher::new(),
        bytes: 0,
        max,
    };
    serde_json::to_writer(&mut writer, value)?;
    super::inspection_deadline::check()?;
    Ok((ContentId::from_hasher(&writer.hasher), writer.bytes))
}

struct InspectionBudget(NodeInspectionBounds);
impl Serialize for InspectionBudget {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        (
            self.0.max_entries,
            self.0.capacity,
            self.0.max_vm_instructions,
            self.0.max_query_time.as_nanos(),
        )
            .serialize(serializer)
    }
}

pub(super) fn audit(
    image: Vec<u8>,
    expected_digest: &str,
    max_image_bytes: usize,
    space: &SpaceId,
    roots: &[NativeHistoryRootMapping],
    bounds: NodeInspectionBounds,
) -> Result<AuditedNativeHistorySource> {
    let mut budget = NestedBudget::new(bounds)?;
    budget.reserve(1, image.len())?;
    audit_inner(
        image,
        expected_digest,
        max_image_bytes,
        space,
        roots,
        bounds,
        1,
        &mut budget,
        true,
        None,
        &mut |_, _| Ok(()),
    )?.ok_or(invalid("native history original proof absent"))
}

/// Read-only registered source inspection never synthesizes roots or issues a
/// target/native projection proof. It shares the original complete source audit.
pub(super) fn inspect<T>(
    image: Vec<u8>, expected_digest: &str, max_image_bytes: usize,
    space: &SpaceId, bounds: NodeInspectionBounds,
    inspect: impl FnOnce(&Connection, &[JournalStoredRow]) -> Result<T>,
) -> Result<(u32, T)> {
    inspect_source_platform(
        image, expected_digest, max_image_bytes, space, bounds, None, inspect,
    )
}

pub(super) fn inspect_source_platform<T>(
    image: Vec<u8>, expected_digest: &str, max_image_bytes: usize,
    space: &SpaceId, bounds: NodeInspectionBounds,
    source_platform: Option<sync_extend_core_model::deployment::DeploymentPlatform>,
    inspect: impl FnOnce(&Connection, &[JournalStoredRow]) -> Result<T>,
) -> Result<(u32, T)> {
    let mut budget = NestedBudget::new(bounds)?;
    budget.reserve(1, image.len())?;
    let mut callback = Some(inspect);
    let mut output = None;
    let proof = audit_inner(image, expected_digest, max_image_bytes, space,
        &[], bounds, 1, &mut budget, false, source_platform, &mut |database, rows| {
            let inspect = callback.take().ok_or(invalid("registered source callback repeated"))?;
            let version = database.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))?;
            output = Some((version, inspect(database, rows)?));
            Ok(())
        })?;
    budget.check_time()?;
    if proof.is_some() { return Err(invalid("registered source inspection issued a proof")); }
    output.ok_or(invalid("registered source callback absent"))
}

struct NestedBudget {
    sources: usize,
    bytes: usize,
    rows: u64,
    logical_bytes: u64,
    max_rows: u64,
    max_logical_bytes: u64,
    deadline: std::time::Instant,
    vm_remaining: std::sync::Arc<std::sync::atomic::AtomicU64>,
}
impl NestedBudget {
    fn new(bounds: NodeInspectionBounds) -> Result<Self> {
        bounds.validate()?;
        Ok(Self {
            sources: 0,
            bytes: 0,
            rows: 0,
            logical_bytes: 0,
            max_rows: bounds
                .capacity
                .max_rows
                .min(bounds.capacity.inventory.max_rows as u64),
            max_logical_bytes: bounds
                .capacity
                .max_logical_bytes
                .min(bounds.capacity.inventory.max_logical_bytes),
            deadline: super::inspection_deadline::cap(
                std::time::Instant::now().checked_add(bounds.max_query_time)
                    .ok_or(invalid("original inspection absolute deadline overflow"))?,
            ),
            vm_remaining: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(
                bounds.max_vm_instructions,
            )),
        })
    }
    fn check_time(&self) -> Result<()> {
        if super::inspection_deadline::expired() || std::time::Instant::now() >= self.deadline {
            return Err(invalid("native history aggregate inspection deadline"));
        }
        Ok(())
    }
    fn reserve_rows(&mut self, rows: u64, bytes: u64) -> Result<()> {
        self.check_time()?;
        self.rows = self
            .rows
            .checked_add(rows)
            .filter(|n| *n <= self.max_rows)
            .ok_or(invalid("native history aggregate inspected rows"))?;
        self.logical_bytes = self
            .logical_bytes
            .checked_add(bytes)
            .filter(|n| *n <= self.max_logical_bytes)
            .ok_or(invalid("native history aggregate inspected logical bytes"))?;
        Ok(())
    }
    fn reserve(&mut self, count: usize, bytes: usize) -> Result<()> {
        self.check_time()?;
        self.sources = self
            .sources
            .checked_add(count)
            .filter(|n| *n <= NativeHistoryFamilyRegistry::MAX_NESTED_SOURCE_COUNT)
            .ok_or(invalid("native history aggregate nested source count"))?;
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .filter(|n| *n <= NativeHistoryFamilyRegistry::MAX_AGGREGATE_IMAGE_BYTES)
            .ok_or(invalid("native history aggregate nested image bytes"))?;
        Ok(())
    }
}

fn nested_sources(
    database: &Connection,
    registry: NativeHistoryFamilyRegistry,
    space: Option<&SpaceId>,
    depth: usize,
    budget: &mut NestedBudget,
) -> Result<()> {
    if registry.source_schema() == 69 {
        return Ok(());
    }
    // Inspect only keys and lengths first. Reserve every sibling before any
    // embedded image is copied or deserialized. Recursion has a hard depth cap.
    let mut query = database.prepare(
        "SELECT source_digest,length(image) FROM native_history_sources ORDER BY source_digest LIMIT ?1",
    )?;
    let headers = query
        .query_map(
            [NativeHistoryFamilyRegistry::MAX_NESTED_SOURCE_COUNT as i64 + 1],
            |row| Ok((row.get::<_, String>(0)?, crate::sql_u64(row, 1)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if headers.is_empty() {
        return Ok(());
    }
    if depth >= NativeHistoryFamilyRegistry::MAX_NESTING_DEPTH {
        return Err(invalid("native history nested source depth"));
    }
    let total = headers.iter().try_fold(0usize, |total, (_, length)| {
        let length = usize::try_from(*length)
            .map_err(|_| invalid("native history nested length overflow"))?;
        if !(512..=NativeHistoryFamilyRegistry::MAX_AGGREGATE_IMAGE_BYTES).contains(&length) {
            return Err(invalid("native history nested image length"));
        }
        total
            .checked_add(length)
            .ok_or(invalid("native history nested byte overflow"))
    })?;
    budget.reserve(headers.len(), total)?;
    for (digest, _) in headers {
        super::inspection_deadline::check()?;
        let digest = digest.parse::<ContentId>()?;
        let stored = super::native_history_persistence::inspect_source_shared(database, &digest)?;
        if space.is_some_and(|space| stored.space() != space) {
            return Err(invalid("native history nested source space"));
        }
        let device: DeviceId = if space.is_some() {
            database
                .query_row(
                    "SELECT value FROM local_state WHERE key='device_id'",
                    [],
                    |row| row.get::<_, String>(0),
                )?
                .parse()?
        } else {
            required_state(stored.rows(), "device_id")?.parse()?
        };
        let roots = stored
            .projection()
            .root_columns()
            .iter()
            .map(|mapping| {
                NativeHistoryRootMapping::worktree(
                    mapping.original().into(),
                    mapping.projected().into(),
                )
            })
            .collect::<Vec<_>>();
        let audited = audit_inner(
            stored.source_image().to_vec(),
            stored.source_image_digest().as_str(),
            NativeHistoryFamilyRegistry::MAX_AGGREGATE_IMAGE_BYTES,
            stored.space(),
            &roots,
            stored.inspection_bounds(),
            depth + 1,
            budget,
            true,
            None,
            &mut |_, _| Ok(()),
        )?.ok_or(invalid("nested original source proof absent"))?;
        if audited.parts.source_digest != *stored.source_digest()
            || audited.parts.catalog_digest != *stored.source_catalog_digest()
            || audited.parts.rows_digest != *stored.source_rows_digest()
            || audited.parts.registry_digest != *stored.registry_digest()
        {
            return Err(invalid("native history nested original proof differs"));
        }
        super::native_history_persistence::audit_nested_writers(
            database,
            &stored,
            stored.space(),
            &device,
        )?;
    }
    Ok(())
}

// Internal comparison only: no AuditedNativeHistorySource/archived witness is
// constructed here, and none of the rebuilt rows/roots/proof parts escape.
fn nested_sources_readonly(
    database: &Connection,
    registry: NativeHistoryFamilyRegistry,
    space: Option<&SpaceId>,
    depth: usize,
    budget: &mut NestedBudget,
) -> Result<()> {
    if registry.source_schema() == 69 {
        return Ok(());
    }
    // Inspect only keys and lengths first. Reserve every sibling before any
    // embedded image is copied or deserialized. Recursion has a hard depth cap.
    let mut query = database.prepare(
        "SELECT source_digest,length(image) FROM native_history_sources ORDER BY source_digest LIMIT ?1",
    )?;
    let headers = query
        .query_map(
            [NativeHistoryFamilyRegistry::MAX_NESTED_SOURCE_COUNT as i64 + 1],
            |row| Ok((row.get::<_, String>(0)?, crate::sql_u64(row, 1)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if headers.is_empty() {
        return Ok(());
    }
    if depth >= NativeHistoryFamilyRegistry::MAX_NESTING_DEPTH {
        return Err(invalid("native history nested source depth"));
    }
    let total = headers.iter().try_fold(0usize, |total, (_, length)| {
        let length = usize::try_from(*length)
            .map_err(|_| invalid("native history nested length overflow"))?;
        if !(512..=NativeHistoryFamilyRegistry::MAX_AGGREGATE_IMAGE_BYTES).contains(&length) {
            return Err(invalid("native history nested image length"));
        }
        total
            .checked_add(length)
            .ok_or(invalid("native history nested byte overflow"))
    })?;
    budget.reserve(headers.len(), total)?;
    for (digest, _) in headers {
        super::inspection_deadline::check()?;
        budget.check_time()?;
        let digest = digest.parse::<ContentId>()?;
        let stored = super::native_history_persistence::inspect_source_shared(database, &digest)?;
        if space.is_some_and(|space| stored.space() != space) {
            return Err(invalid("native history nested source space"));
        }
        let device: DeviceId = if space.is_some() {
            database
                .query_row(
                    "SELECT value FROM local_state WHERE key='device_id'",
                    [],
                    |row| row.get::<_, String>(0),
                )?
                .parse()?
        } else {
            required_state(stored.rows(), "device_id")?.parse()?
        };
        let roots = stored
            .projection()
            .root_columns()
            .iter()
            .map(|mapping| {
                NativeHistoryRootMapping::worktree(
                    mapping.original().into(),
                    mapping.projected().into(),
                )
            })
            .collect::<Vec<_>>();
        let audited = audit_with_purpose(
            stored.source_image().to_vec(),
            stored.source_image_digest().as_str(),
            NativeHistoryFamilyRegistry::MAX_AGGREGATE_IMAGE_BYTES,
            stored.space(),
            &roots,
            stored.inspection_bounds(),
            depth + 1,
            budget,
            AuditPurpose::ReadonlyNested,
            None,
            &mut |_, _| Ok(()),
        )?.ok_or(invalid("nested original source proof absent"))?;
        if audited.source_digest != *stored.source_digest()
            || audited.catalog_digest != *stored.source_catalog_digest()
            || audited.rows_digest != *stored.source_rows_digest()
            || audited.registry_digest != *stored.registry_digest()
            || audited.image_digest != *stored.source_image_digest()
            || audited.projection.digest() != stored.projection().digest()
        {
            return Err(invalid("native history nested original proof differs"));
        }
        super::native_history_persistence::audit_nested_writers(
            database,
            &stored,
            stored.space(),
            &device,
        )?;
        budget.check_time()?;
    }
    Ok(())
}

fn audit_inner(
    image: Vec<u8>,
    expected_digest: &str,
    max_image_bytes: usize,
    space: &SpaceId,
    roots: &[NativeHistoryRootMapping],
    bounds: NodeInspectionBounds,
    depth: usize,
    budget: &mut NestedBudget,
    issue_proof: bool,
    source_platform: Option<sync_extend_core_model::deployment::DeploymentPlatform>,
    inspect: &mut dyn FnMut(&Connection, &[JournalStoredRow]) -> Result<()>,
) -> Result<Option<AuditedNativeHistorySource>> {
    let purpose = if issue_proof { AuditPurpose::NativeProof } else { AuditPurpose::ReadonlyRoot };
    let parts = audit_with_purpose(
        image, expected_digest, max_image_bytes, space, roots, bounds, depth,
        budget, purpose, source_platform, inspect,
    )?;
    match (issue_proof, parts) {
        (true, parts) => Ok(parts.map(|parts| AuditedNativeHistorySource { parts })),
        (false, None) => Ok(None),
        (false, Some(_)) => Err(invalid("registered source inspection issued a proof")),
    }
}

fn audit_with_purpose(
    image: Vec<u8>,
    expected_digest: &str,
    max_image_bytes: usize,
    space: &SpaceId,
    roots: &[NativeHistoryRootMapping],
    bounds: NodeInspectionBounds,
    depth: usize,
    budget: &mut NestedBudget,
    purpose: AuditPurpose,
    source_platform: Option<sync_extend_core_model::deployment::DeploymentPlatform>,
    inspect: &mut dyn FnMut(&Connection, &[JournalStoredRow]) -> Result<()>,
) -> Result<Option<NativeHistoryProofParts>> {
    if purpose == AuditPurpose::NativeProof {
        return audit_purpose_inner(
            image, expected_digest, max_image_bytes, space, roots, bounds, depth,
            budget, purpose, source_platform, inspect,
        );
    }
    bounds.validate()?;
    let parent_deadline = budget.deadline;
    let frame_deadline = parent_deadline.min(
        std::time::Instant::now().checked_add(bounds.max_query_time)
            .ok_or(invalid("original inspection deadline overflow"))?,
    );
    // Fixed parent absolute bound flows to descendants. Only the deadline is
    // scoped: occurrence/row/byte charges and the shared VM meter never reset.
    budget.deadline = frame_deadline;
    let result = audit_purpose_inner(
        image, expected_digest, max_image_bytes, space, roots, bounds, depth,
        budget, purpose, source_platform, inspect,
    );
    let time = budget.check_time();
    budget.deadline = parent_deadline;
    match result {
        Err(error) => Err(error),
        Ok(parts) => { time?; Ok(parts) }
    }
}

fn audit_purpose_inner(
    image: Vec<u8>,
    expected_digest: &str,
    max_image_bytes: usize,
    space: &SpaceId,
    roots: &[NativeHistoryRootMapping],
    bounds: NodeInspectionBounds,
    depth: usize,
    budget: &mut NestedBudget,
    purpose: AuditPurpose,
    source_platform: Option<sync_extend_core_model::deployment::DeploymentPlatform>,
    inspect: &mut dyn FnMut(&Connection, &[JournalStoredRow]) -> Result<()>,
) -> Result<Option<NativeHistoryProofParts>> {
    let issue_proof = purpose == AuditPurpose::NativeProof;
    if purpose == AuditPurpose::ReadonlyRoot && !roots.is_empty() {
        return Err(invalid("readonly source inspection refuses root mappings"));
    }
    if source_platform.is_some() && (purpose != AuditPurpose::ReadonlyRoot || !roots.is_empty()) {
        return Err(invalid("explicit source platform requires readonly inspection without mappings"));
    }
    bounds.validate()?;
    budget.check_time()?;
    super::limit(max_image_bytes)?;
    if image.len() < super::MIN_IMAGE_BYTES
        || image.len() > max_image_bytes
        || expected_digest.len() != 64
        || !expected_digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || image.get(..16) != Some(b"SQLite format 3\0")
        || image.get(18..20) != Some(&[1, 1])
    {
        return Err(invalid(
            "native history bounded standalone original image required",
        ));
    }
    let image_digest = super::inspection_deadline::hash_bytes(&image)?;
    if image_digest.as_str() != expected_digest {
        return Err(invalid("native history original image digest differs"));
    }
    let mut database = Connection::open_in_memory()?;
    super::inspection_deadline::install_memory(&mut database)?;
    database.deserialize_read_exact(MAIN_DB, std::io::Cursor::new(&image), image.len(), true)?;
    configure_inspection(&mut database, bounds)?;
    // All recursive connections consume the outer caller's VM/deadline budget.
    // Keep each archived bound for its digest, and enforce its own smaller limit
    // in addition to the shared total instead of granting a fresh budget.
    let global_vm = budget.vm_remaining.clone();
    let deadline = budget
        .deadline
        .min(std::time::Instant::now().checked_add(bounds.max_query_time)
            .ok_or(invalid("original inspection deadline overflow"))?);
    let mut local_vm = bounds.max_vm_instructions;
    database.progress_handler(
        1_000,
        Some(move || {
            let scoped = super::inspection_deadline::progress();
            let local = super::inspection_deadline::charge_local(&mut local_vm);
            let shared = super::inspection_deadline::charge_shared(&global_vm);
            scoped || local || shared || std::time::Instant::now() >= deadline
        }),
    )?;
    database.busy_timeout(std::time::Duration::ZERO)?;
    let transaction = Transaction::new_unchecked(&database, TransactionBehavior::Deferred)?;
    let before_changes = database.total_changes();
    let version: u32 = database.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let registry = NativeHistoryFamilyRegistry::for_database(&database, version)?;
    registry.verify_complete()?;
    reject_legacy_storage_generation(&database, version)?;
    let catalog_digest = catalog(&database, registry)?;
    let specs = registry.row_specs();
    column_layout(&database, &specs)?;
    integrity(&database)?;
    let table_counts = preflight(
        &database,
        &specs,
        bounds.capacity.inventory.max_rows,
        bounds.capacity.inventory.max_logical_bytes,
    )?;
    let (counted_rows, counted_bytes) =
        table_counts
            .iter()
            .try_fold((0u64, 0u64), |(rows, bytes), table| {
                Ok::<_, JournalError>((add(rows, table.rows)?, add(bytes, table.logical_bytes)?))
            })?;
    budget.reserve_rows(counted_rows, counted_bytes)?;
    if issue_proof {
        nested_sources(&database, registry, Some(space), depth, budget)?;
    } else {
        nested_sources_readonly(&database, registry, Some(space), depth, budget)?;
    }
    let mut rows = Vec::new();
    let mut tables = Vec::new();
    let mut total_bytes = 0;
    for (spec, count) in specs.iter().zip(&table_counts) {
        super::inspection_deadline::check()?;
        let values = read_table(&database, spec, count)?;
        total_bytes = add(total_bytes, count.logical_bytes)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"sync-extend.native-history-original-table.v1");
        hasher.update(&(spec.name.len() as u64).to_le_bytes());
        hasher.update(spec.name.as_bytes());
        hasher.update(&count.rows.to_le_bytes());
        hasher.update(&count.logical_bytes.to_le_bytes());
        for value in &values {
            super::inspection_deadline::check()?;
            hasher.update(value.fingerprint().as_str().as_bytes());
        }
        tables.push(NativeHistorySourceTable {
            table: spec.name,
            rows: count.rows,
            logical_bytes: count.logical_bytes,
            digest: ContentId::from_hasher(&hasher),
        });
        rows.extend(values);
    }
    if rows.len() as u64 > bounds.capacity.max_rows
        || total_bytes > bounds.capacity.max_logical_bytes
        || tables.len() != registry.table_count()
    {
        return Err(invalid(
            "native history complete original source capacity exceeded",
        ));
    }
    let storage_source = if issue_proof {
        None
    } else {
        if purpose == AuditPurpose::ReadonlyNested {
            original_identity_inner(&rows, space, |value, _| archived_absolute_root(value))?;
        } else {
            original_identity_source_platform(&rows, space, source_platform)?;
        }
        Some(ArchivedStorageSource::read(&database)?)
    };
    let native_finals = if issue_proof {
        original_identity(&rows, space)?;
        typed_families(&database, &rows, space, bounds)?
    } else {
        typed_families_source(
            &database, &rows, space, bounds,
            storage_source.as_ref().ok_or(invalid("registered storage source context missing"))?,
        )?
    };
    typed_local_state(&rows, &native_finals)?;
    // Validation is complete before a reference is attributed or a hold exists.
    let references = if issue_proof {
        references(&database, &rows, registry, bounds.max_entries)?
    } else {
        references_source(
            &database, &rows, registry, bounds.max_entries,
            storage_source.as_ref().ok_or(invalid("registered storage source context missing"))?,
        )?
    };
    let owners = holds(&rows, references, registry, bounds)?;
    budget.check_time()?;
    inspect(&database, &rows)?;
    budget.check_time()?;
    if let Some(storage) = &storage_source {
        storage.verify(&database)?;
    }
    let proof = if purpose != AuditPurpose::ReadonlyRoot {
        let projection = if issue_proof {
            projection(&rows, registry, roots, bounds)?
        } else {
            projection_source(&rows, registry, roots, bounds)?
        };
        let rows_digest = hash(&(
            "sync-extend.native-history-all-original-rows.v1",
            registry.source_schema(),
            space,
            &tables,
            rows.iter()
                .map(JournalStoredRow::fingerprint)
                .collect::<Vec<_>>(),
        ))?;
        let registry_digest = registry.digest()?;
        let source_digest = hash(&(
            "sync-extend.immutable-native-history-source-proof.v1",
            registry.source_schema(),
            space,
            &image_digest,
            &catalog_digest,
            &rows_digest,
            &registry_digest,
            &tables,
            owners
                .iter()
                .map(NativeHistoryHoldSpec::digest)
                .collect::<Vec<_>>(),
            projection.digest(),
            InspectionBudget(bounds),
        ))?;
        Some((projection, rows_digest, registry_digest, source_digest))
    } else { None };
    if database.total_changes() != before_changes
        || catalog(&database, registry)? != catalog_digest
        || database.pragma_query_value(None, "query_only", |row| row.get::<_, i64>(0))? != 1
        || super::inspection_deadline::hash_bytes(&image)? != image_digest
    {
        return Err(invalid(
            "native history original source changed during pure inspection",
        ));
    }
    transaction.rollback()?;
    budget.check_time()?;
    database
        .close()
        .map_err(|(_, error)| JournalError::from(error))?;
    Ok(proof.map(|(projection, rows_digest, registry_digest, source_digest)| NativeHistoryProofParts {
            registry,
            image,
            space: space.clone(),
            image_digest,
            catalog_digest,
            rows_digest,
            source_digest,
            registry_digest,
            tables,
            rows,
            owners,
            projection,
            bounds,
    }))
}

/// Migration checks the unchanged schema-72 snapshot before allocating temporary
/// copies. The caller holds its migration transaction, so any error rolls back.
pub(super) fn migrate_schema73(database: &mut Connection) -> Result<()> {
    migrate_schema73_owned(&mut crate::sqlite_mutation::OrdinarySqliteMutation(database))
}

pub(crate) fn migrate_schema73_owned<C: crate::sqlite_mutation::SqliteMutation>(database: &mut C) -> Result<()> {
    super::inspection_deadline::check()?;
    use std::sync::{
        Arc,
        atomic::AtomicU64,
    };
    const MAX_PEAK_BYTES: u64 = 1024 * 1024 * 1024;
    let original_main_limit: u64 =
        database.pragma_query_value(Some("main"), "max_page_count", |r| crate::sql_u64(r, 0))?;
    let original_temp_limit: u64 =
        database.pragma_query_value(Some("temp"), "max_page_count", |r| crate::sql_u64(r, 0))?;
    super::inspection_deadline::check()?;
    let deadline = super::inspection_deadline::cap(
        std::time::Instant::now().checked_add(std::time::Duration::from_secs(60))
            .ok_or(invalid("migration deadline overflow"))?,
    );
    let vm = Arc::new(AtomicU64::new(100_000_000));
    let meter = vm.clone();
    database.progress_handler(
        1_000,
        Some(move || {
            let scoped = super::inspection_deadline::progress();
            let shared = super::inspection_deadline::charge_shared(&meter);
            scoped || shared || std::time::Instant::now() >= deadline
        }),
    )?;
    let result = (|| {
        let transaction = database.transaction_with_behavior(TransactionBehavior::Immediate)?;
        super::schema_catalog::validate_schema(&transaction, 72)?;
        reject_legacy_storage_generation(&transaction, 72)?;
        integrity(&transaction)?;
        let counts = preflight(
            &transaction,
            super::native_history_persistence::schema::TABLES,
            100_000,
            100_000 * 1024,
        )?;
        let mut budget = NestedBudget {
            sources: 0,
            bytes: 0,
            rows: 0,
            logical_bytes: 0,
            max_rows: 100_000,
            max_logical_bytes: 100_000 * 1024,
            deadline,
            vm_remaining: vm,
        };
        let (rows, bytes) = counts.iter().try_fold((0u64, 0u64), |(r, b), c| {
            Ok::<_, JournalError>((add(r, c.rows)?, add(b, c.logical_bytes)?))
        })?;
        budget.reserve_rows(rows, bytes)?;
        nested_sources(
            &transaction,
            NativeHistoryFamilyRegistry::for_schema(72)?,
            None,
            1,
            &mut budget,
        )?;
        budget.check_time()?;
        let page_size: u64 =
            transaction.pragma_query_value(Some("main"), "page_size", |r| crate::sql_u64(r, 0))?;
        let old_pages: u64 =
            transaction.pragma_query_value(Some("main"), "page_count", |r| crate::sql_u64(r, 0))?;
        let temp_page_size: u64 =
            transaction.pragma_query_value(Some("temp"), "page_size", |r| crate::sql_u64(r, 0))?;
        let temp_pages: u64 =
            transaction.pragma_query_value(Some("temp"), "page_count", |r| crate::sql_u64(r, 0))?;
        let temp_objects: u64 =
            transaction.query_row("SELECT count(*) FROM temp.sqlite_schema", [], |r| {
                crate::sql_u64(r, 0)
            })?;
        if page_size == 0 || temp_page_size == 0 || temp_objects != 0 {
            return Err(invalid("native history migration original page scope"));
        }
        // Conservative page bounds cover copied payloads, row/index overhead,
        // fresh schema pages, and a complete WAL/rollback image of both old and
        // new main pages. This is an allocation ceiling, not a free-disk promise.
        let copied = bytes
            .checked_mul(2)
            .and_then(|n| rows.checked_mul(4096).and_then(|r| n.checked_add(r)))
            .and_then(|n| n.checked_add(8 * 1024 * 1024))
            .ok_or(invalid("native history migration copy bound overflow"))?;
        let old_bytes = old_pages
            .checked_mul(page_size)
            .ok_or(invalid("native history migration old page overflow"))?;
        let main_bytes = old_bytes
            .checked_add(copied)
            .ok_or(invalid("native history migration main bound overflow"))?;
        let main_pages = main_bytes.div_ceil(page_size).min(original_main_limit);
        let temp_limit = copied
            .div_ceil(temp_page_size)
            .checked_add(temp_pages)
            .ok_or(invalid("native history migration temp page overflow"))?
            .min(original_temp_limit);
        let peak = main_pages
            .checked_mul(page_size)
            .and_then(|main| {
                main.checked_mul(2).and_then(|main_and_wal| {
                    temp_limit
                        .checked_mul(temp_page_size)
                        .and_then(|temp| main_and_wal.checked_add(temp))
                })
            })
            .and_then(|n| {
                old_pages
                    .checked_add(main_pages)
                    .and_then(|frames| frames.checked_mul(24))
                    .and_then(|frames| n.checked_add(frames))
            })
            .ok_or(invalid("native history migration peak bound overflow"))?;
        if peak > MAX_PEAK_BYTES || main_pages < old_pages || temp_limit == 0 {
            return Err(invalid("native history migration peak page budget"));
        }
        transaction.pragma_update(
            Some("main"),
            "max_page_count",
            i64::try_from(main_pages)
                .map_err(|_| invalid("native history migration page range"))?,
        )?;
        transaction.pragma_update(
            Some("temp"),
            "max_page_count",
            i64::try_from(temp_limit)
                .map_err(|_| invalid("native history migration page range"))?,
        )?;
        if transaction
            .pragma_query_value(Some("main"), "max_page_count", |r| crate::sql_u64(r, 0))?
            > main_pages
            || transaction
                .pragma_query_value(Some("temp"), "max_page_count", |r| crate::sql_u64(r, 0))?
                > temp_limit
        {
            return Err(invalid("native history migration page limits not applied"));
        }
        transaction.execute_batch(journal_sql!("migration-073.sql"))?;
        integrity(&transaction)?;
        super::schema_catalog::validate_schema(&transaction, 73)?;
        budget.check_time()?;
        transaction.commit()?;
        Ok(())
    })();
    database.progress_handler(0, None::<fn() -> bool>)?;
    let restore_main = database.pragma_update(
        Some("main"),
        "max_page_count",
        i64::try_from(original_main_limit)
            .map_err(|_| invalid("native history migration page range"))?,
    );
    let restore_temp = database.pragma_update(
        Some("temp"),
        "max_page_count",
        i64::try_from(original_temp_limit)
            .map_err(|_| invalid("native history migration page range"))?,
    );
    if let Err(error) = result {
        return Err(error);
    }
    restore_main?;
    restore_temp?;
    Ok(())
}

/// A borrowed witness created only by the complete original image audit.
pub(crate) struct AuditedArchivedProjection<'a> {
    source: &'a super::native_history_persistence::PersistedNativeHistorySource,
}
impl AuditedArchivedProjection<'_> {
    pub(crate) fn source(
        &self,
    ) -> &super::native_history_persistence::PersistedNativeHistorySource {
        self.source
    }
}

/// Rebuild the original typed audit before issuing any archived projection row.
pub(super) fn reaudit_persisted(
    source: &super::native_history_persistence::PersistedNativeHistorySource,
) -> Result<AuditedArchivedProjection<'_>> {
    let roots = source
        .projection()
        .root_columns()
        .iter()
        .map(|mapping| {
            NativeHistoryRootMapping::worktree(
                mapping.original().into(),
                mapping.projected().into(),
            )
        })
        .collect::<Vec<_>>();
    let checked = audit(
        source.source_image().to_vec(),
        source.source_image_digest().as_str(),
        source.source_image().len(),
        source.space(),
        &roots,
        source.inspection_bounds(),
    )?;
    if checked.parts.source_digest != *source.source_digest()
        || checked.parts.projection.digest() != source.projection().digest()
    {
        return Err(invalid("archived projection original typed proof differs"));
    }
    Ok(AuditedArchivedProjection { source })
}

fn read_complete_rows(
    connection: &Connection,
    registry: NativeHistoryFamilyRegistry,
    bounds: NodeInspectionBounds,
) -> Result<Vec<JournalStoredRow>> {
    let specs = registry.row_specs();
    column_layout(connection, &specs)?;
    let counts = preflight(
        connection,
        &specs,
        bounds.capacity.inventory.max_rows,
        bounds.capacity.inventory.max_logical_bytes,
    )?;
    let mut rows = Vec::new();
    for (spec, count) in specs.iter().zip(&counts) {
        super::inspection_deadline::check()?;
        rows.extend(read_table(connection, spec, count)?);
    }
    if rows.len() as u64 > bounds.capacity.max_rows {
        return Err(invalid("archived projection total row bound"));
    }
    Ok(rows)
}

/// Full typed target audit before the create transition commits. No current
/// native authority is reconstructed from the descriptive source inventory.
pub(super) fn audit_projected_target(
    connection: &Connection,
    space: &SpaceId,
    bounds: NodeInspectionBounds,
) -> Result<()> {
    integrity(connection)?;
    let registry = NativeHistoryFamilyRegistry::for_schema(crate::SCHEMA_VERSION)?;
    let rows = read_complete_rows(connection, registry, bounds)?;
    original_identity(&rows, space)?;
    let finals = typed_families(connection, &rows, space, bounds)?;
    typed_local_state(&rows, &finals)?;
    Ok(())
}

/// No row rewriting: exact schema73/data audit, three trigger replacements and
/// exact schema74/data comparison share a single rollback-capable transaction.
pub(super) fn migrate_schema74(database: &mut Connection) -> Result<()> {
    migrate_schema74_owned(&mut crate::sqlite_mutation::OrdinarySqliteMutation(database))
}
pub(crate) fn migrate_schema74_owned<C: crate::sqlite_mutation::SqliteMutation>(database: &mut C) -> Result<()> {
    migrate_registered_catalog(database, 73, 74, journal_sql!("migration-074.sql"), None)
}

/// Preserve every original typed row and nested source in the same bounded,
/// rollback-capable transaction that installs the exact schema75 catalog.
pub(super) fn migrate_schema75(database: &mut Connection) -> Result<()> {
    migrate_schema75_owned(&mut crate::sqlite_mutation::OrdinarySqliteMutation(database))
}
pub(crate) fn migrate_schema75_owned<C: crate::sqlite_mutation::SqliteMutation>(database: &mut C) -> Result<()> {
    migrate_registered_catalog(database, 74, 75, journal_sql!("migration-075.sql"), None)
}

/// Rebuild only the registered catalog; all source rows, holds and original
/// cells retain the existing bounded atomic before/after comparison.
pub(super) fn migrate_schema78(database:&mut Connection)->Result<()> {
    migrate_schema78_owned(&mut crate::sqlite_mutation::OrdinarySqliteMutation(database))
}
pub(crate) fn migrate_schema78_owned<C: crate::sqlite_mutation::SqliteMutation>(database:&mut C)->Result<()> {
    migrate_registered_catalog(database,77,78,journal_sql!("migration-078.sql"),None)
}
pub(super) fn migrate_schema78_before(database:&mut Connection,deadline:std::time::Instant,max_vm_instructions:u64)->Result<()> {
    if max_vm_instructions<1_000 || std::time::Instant::now()>=deadline {return Err(invalid("portable migration original budget exhausted"));}
    migrate_registered_catalog(&mut crate::sqlite_mutation::OrdinarySqliteMutation(database),77,78,journal_sql!("migration-078.sql"),Some((deadline,max_vm_instructions)))
}
pub(super) fn migrate_schema77(database:&mut Connection)->Result<()> {
    migrate_schema77_owned(&mut crate::sqlite_mutation::OrdinarySqliteMutation(database))
}
pub(crate) fn migrate_schema77_owned<C: crate::sqlite_mutation::SqliteMutation>(database:&mut C)->Result<()> {
    migrate_registered_catalog(database,76,77,journal_sql!("migration-077.sql"),None)
}
pub(super) fn migrate_schema77_before(database:&mut Connection,deadline:std::time::Instant,max_vm_instructions:u64)->Result<()> {
    if max_vm_instructions<1_000 || std::time::Instant::now()>=deadline {return Err(invalid("portable migration original budget exhausted"));}
    migrate_registered_catalog(&mut crate::sqlite_mutation::OrdinarySqliteMutation(database),76,77,journal_sql!("migration-077.sql"),Some((deadline,max_vm_instructions)))
}
pub(super) fn migrate_schema76(database: &mut Connection) -> Result<()> {
    migrate_schema76_owned(&mut crate::sqlite_mutation::OrdinarySqliteMutation(database))
}
pub(crate) fn migrate_schema76_owned<C: crate::sqlite_mutation::SqliteMutation>(database: &mut C) -> Result<()> {
    migrate_registered_catalog(database, 75, 76, journal_sql!("migration-076.sql"), None)
}

#[cfg(windows)]
pub(crate) fn prepare_windows_schema76(database: &mut Connection) -> Result<()> {
    let version:u32=database.pragma_query_value(None,"user_version",|row|row.get(0))?;
    let mut owned=crate::sqlite_mutation::OrdinarySqliteMutation(database);
    match version {
        77=>migrate_registered_catalog(&mut owned,77,76,journal_sql!("migration-076.sql"),None),
        78=>migrate_registered_catalog(&mut owned,78,76,journal_sql!("schema-078-to-076.sql"),None),
        _=>Err(invalid("explicit schema77/78 to76 predecessor required")),
    }
}

/// An independent memory-copy caller may reduce the migration budget only.
/// The outer scope and original canonical source bounds remain unchanged.
pub(super) fn migrate_schema75_before(
    database: &mut Connection,
    deadline: std::time::Instant,
    max_vm_instructions: u64,
) -> Result<()> {
    if max_vm_instructions < 1_000 || std::time::Instant::now() >= deadline {
        return Err(invalid("portable migration original budget exhausted"));
    }
    migrate_registered_catalog(
        &mut crate::sqlite_mutation::OrdinarySqliteMutation(database), 74, 75, journal_sql!("migration-075.sql"),
        Some((deadline, max_vm_instructions)),
    )
}

/// Preserve the caller's smaller deadline/instruction budget for 75 -> 76.
pub(super) fn migrate_schema76_before(
    database: &mut Connection,
    deadline: std::time::Instant,
    max_vm_instructions: u64,
) -> Result<()> {
    if max_vm_instructions < 1_000 || std::time::Instant::now() >= deadline {
        return Err(invalid("portable migration original budget exhausted"));
    }
    migrate_registered_catalog(
        &mut crate::sqlite_mutation::OrdinarySqliteMutation(database), 75, 76, journal_sql!("migration-076.sql"),
        Some((deadline, max_vm_instructions)),
    )
}

fn reject_legacy_storage_generation(database: &Connection, version: u32) -> Result<()> {
    if version < 75 {
        let generation: bool = database.query_row(
            "SELECT EXISTS(SELECT 1 FROM main.local_state WHERE key=?1)",
            [crate::STORAGE_DEPLOYMENT_GENERATION_KEY], |row| row.get(0),
        )?;
        if generation {
            return Err(invalid("legacy source cannot contain current storage generation"));
        }
    }
    Ok(())
}

fn migrate_registered_catalog<C: crate::sqlite_mutation::SqliteMutation>(
    database: &mut C,
    from: u32,
    to: u32,
    script: &str,
    caller: Option<(std::time::Instant, u64)>,
) -> Result<()> {
    super::inspection_deadline::check()?;
    use std::sync::{
        Arc,
        atomic::AtomicU64,
    };
    let bounds = NodeInspectionBounds {
        max_entries: 100_000,
        capacity: crate::JournalCapacityLimits {
            inventory: crate::TreeRestoreInventoryLimits {
                max_rows: 100_000,
                max_logical_bytes: 100_000 * 1024,
            },
            max_rows: 100_000,
            max_logical_bytes: 100_000 * 1024,
        },
        max_vm_instructions: 100_000_000,
        max_query_time: std::time::Duration::from_secs(60),
    };
    use rusqlite::limits::Limit;
    let sql_limits = [
        (Limit::SQLITE_LIMIT_LENGTH, 32 * 1024 * 1024),
        (Limit::SQLITE_LIMIT_SQL_LENGTH, 1024 * 1024),
        (Limit::SQLITE_LIMIT_ATTACHED, 0),
        (Limit::SQLITE_LIMIT_WORKER_THREADS, 0),
    ];
    let prior_limits = sql_limits
        .iter()
        .map(|(category, _)| database.limit(*category).map(|old| (*category, old)))
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let original_main: u64 =
        database.pragma_query_value(Some("main"), "max_page_count", |r| crate::sql_u64(r, 0))?;
    let original_temp: u64 =
        database.pragma_query_value(Some("temp"), "max_page_count", |r| crate::sql_u64(r, 0))?;
    super::inspection_deadline::check()?;
    let default_deadline = super::inspection_deadline::cap(
        std::time::Instant::now().checked_add(bounds.max_query_time)
            .ok_or(invalid("migration deadline overflow"))?,
    );
    let deadline = caller.map_or(default_deadline, |(deadline, _)| deadline.min(default_deadline));
    let max_vm = caller.map_or(bounds.max_vm_instructions, |(_, vm)| vm.min(bounds.max_vm_instructions));
    if std::time::Instant::now() >= deadline {
        return Err(invalid("migration original deadline elapsed"));
    }
    let vm = Arc::new(AtomicU64::new(max_vm));
    let meter = vm.clone();
    database.progress_handler(
        1_000,
        Some(move || {
            let scoped = super::inspection_deadline::progress();
            let shared = super::inspection_deadline::charge_shared(&meter);
            scoped || shared || std::time::Instant::now() >= deadline
        }),
    )?;
    let result = (|| {
        for (category, maximum) in sql_limits {
            super::inspection_deadline::check()?;
            database.set_limit(category, maximum)?;
            if database.limit(category)? > maximum {
                return Err(invalid("retention migration SQL limit not applied"));
            }
        }
        let tx = database.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pages: u64 =
            tx.pragma_query_value(Some("main"), "page_count", |r| crate::sql_u64(r, 0))?;
        let page_size: u64 =
            tx.pragma_query_value(Some("main"), "page_size", |r| crate::sql_u64(r, 0))?;
        let temp_size: u64 =
            tx.pragma_query_value(Some("temp"), "page_size", |r| crate::sql_u64(r, 0))?;
        let registry = NativeHistoryFamilyRegistry::for_database(&tx, from)?;
        catalog(&tx, registry)?;
        if matches!((from,to),(77,76)|(78,76)) {
            let incompatible: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM native_history_hold_retirements)
                    OR EXISTS(SELECT 1 FROM unix_original_maintenance_steps)
                    OR EXISTS(SELECT 1 FROM unix_original_cas_disposals)
                    OR EXISTS(SELECT 1 FROM native_history_sources WHERE source_schema IN (77,78))",
                [], |row| row.get(0),
            )?;
            if incompatible {
                return Err(invalid("schema 76 cannot represent the retained schema 77/78 history"));
            }
            if from==78 {
                let schedules:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM main.local_state WHERE instr(key,?1)=1)",
                    [crate::storage_replica_schedule::PREFIX],|row|row.get(0))?;
                if schedules {return Err(invalid("schema 76 compatibility refuses retained schema78 schedules"));}
            }
        }
        reject_legacy_storage_generation(&tx, from)?;
        integrity(&tx)?;
        let before = read_complete_rows(&tx, registry, bounds)?;
        let mut budget = NestedBudget {
            sources: 0,
            bytes: 0,
            rows: 0,
            logical_bytes: 0,
            max_rows: bounds.capacity.max_rows,
            max_logical_bytes: bounds.capacity.max_logical_bytes,
            deadline,
            vm_remaining: vm,
        };
        budget.reserve_rows(
            before.len() as u64,
            before
                .iter()
                .try_fold(0u64, |n, r| add(n, r.logical_bytes()))?,
        )?;
        let copy_tables = super::native_history_persistence::schema::TABLES;
        let copy_rows = before
            .iter()
            .filter(|row| copy_tables.iter().any(|table| table.name == row.table())
                || (from,to)==(77,78) && row.table()=="native_history_hold_retirements")
            .collect::<Vec<_>>();
        let copy_bytes = copy_rows
            .iter()
            .try_fold(0u64, |n, row| add(n, row.logical_bytes()))?;
        let copied = copy_bytes
            .checked_mul(2)
            .and_then(|n| n.checked_add(copy_rows.len() as u64 * 4096))
            .and_then(|n| n.checked_add(8 * 1024 * 1024))
            .ok_or(invalid("retention migration copy bound"))?;
        if page_size == 0 || temp_size == 0 {
            return Err(invalid("retention migration page geometry"));
        }
        let main_limit = pages
            .checked_add(copied.div_ceil(page_size))
            .ok_or(invalid("retention migration page overflow"))?
            .min(original_main);
        let temp_limit = copied.div_ceil(temp_size).min(original_temp);
        let peak = main_limit
            .checked_mul(page_size)
            .and_then(|n| n.checked_mul(2))
            .and_then(|n| {
                temp_limit
                    .checked_mul(temp_size)
                    .and_then(|t| n.checked_add(t))
            })
            .and_then(|n| {
                pages
                    .checked_add(main_limit)
                    .and_then(|f| f.checked_mul(24))
                    .and_then(|f| n.checked_add(f))
            });
        if main_limit < pages || temp_limit == 0 || peak.is_none_or(|n| n > 1024 * 1024 * 1024) {
            return Err(invalid("retention migration peak page budget"));
        }
        tx.pragma_update(
            Some("main"),
            "max_page_count",
            crate::sql_integer(main_limit)?,
        )?;
        tx.pragma_update(
            Some("temp"),
            "max_page_count",
            crate::sql_integer(temp_limit)?,
        )?;
        if tx.pragma_query_value(Some("main"), "max_page_count", |r| crate::sql_u64(r, 0))?
            > main_limit
            || tx.pragma_query_value(Some("temp"), "max_page_count", |r| crate::sql_u64(r, 0))?
                > temp_limit
        {
            return Err(invalid("retention migration page limits not applied"));
        }
        let space = state(&before, "space_id")?
            .map(str::parse::<SpaceId>)
            .transpose()?;
        nested_sources(&tx, registry, space.as_ref(), 1, &mut budget)?;
        if let Some(space) = &space {
            original_identity(&before, space)?;
            let finals = typed_families(&tx, &before, space, bounds)?;
            typed_local_state(&before, &finals)?;
        } else {
            // A legitimate target may have only persisted sources/admitted
            // writers before its first projection supplies the local identity.
            // nested_sources above has already re-audited every source/chain.
            for row in &before {
                super::inspection_deadline::check()?;
                let pristine_clock = row.table() == "read_lease_clock"
                    && row.primary_key() == ["1"]
                    && integer(row, "observed_at_ms")? == 0;
                let inert = copy_tables.iter().any(|table| table.name == row.table());
                if (!pristine_clock && !inert)
                    || (row.table() == "native_history_fresh_writers"
                        && text(row, "state")? != "admitted")
                {
                    return Err(invalid("retention migration original identity absent"));
                }
            }
        }
        if (from,to)==(77,76) {
            // The same IMMEDIATE transaction proved these tables empty. Their immutable
            // triggers disappear with the tables, before rebuilding the referenced holds.
            tx.execute_batch("DROP TABLE native_history_hold_retirements;
                DROP TABLE unix_original_maintenance_steps;
                DROP TABLE unix_original_cas_disposals;")?;
        }
        tx.execute_batch(script)?;
        let after_registry = NativeHistoryFamilyRegistry::for_database(&tx, to)?;
        catalog(&tx, after_registry)?;
        integrity(&tx)?;
        let after = read_complete_rows(&tx, after_registry, bounds)?;
        if before != after {
            return Err(invalid("retention migration original typed rows changed"));
        }
        crate::deletion_retention::validate_schema(&tx)?;
        crate::storage_retirement_unix::schema::validate(&tx)?;
        if let Some(space) = &space {
            crate::deletion_retention::audit(&tx, space, bounds.max_entries)?;
        }
        budget.check_time()?;
        tx.commit()?;
        Ok(())
    })();
    let mut cleanup = database
        .progress_handler(0, None::<fn() -> bool>)
        .map_err(JournalError::from);
    for (category, old) in prior_limits {
        let restored = database
            .set_limit(category, old)
            .map(|_| ())
            .map_err(JournalError::from);
        if cleanup.is_ok() {
            cleanup = restored;
        }
    }
    for (schema, limit) in [("main", original_main), ("temp", original_temp)] {
        let restored = database
            .pragma_update(Some(schema), "max_page_count", limit as i64)
            .map_err(JournalError::from);
        if cleanup.is_ok() {
            cleanup = restored;
        }
    }
    match result {
        Err(error) => Err(error),
        Ok(()) => cleanup,
    }
}
