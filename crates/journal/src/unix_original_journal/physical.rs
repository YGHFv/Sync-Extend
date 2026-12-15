//! Finite extents for the fixed ordinary local and retention SQL body.
//! Fresh held-file checks are admission only, never a reservation or receipt.
use super::*;
use crate::JournalStorageColumnValue;
use rusqlite::{Connection, types::ValueRef};
use sync_extend_core_model::{Manifest, Operation};
mod creation;

// Schema078 changes CHECK/trigger text only; table columns, keys and indexes
// retain the same physical layout. Validate its complete catalog before dbstat.
const CATALOG_VERSION: u32 = 78;
const PAGE: u64 = 4096;
const FRAME: u64 = PAGE + 24;
// SQLite's index minLocal, with usableSize=4096 and reserved byte count zero.
const MIN_LOCAL: u64 = ((PAGE - 12) * 32 / 255) - 23;

fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or(JournalError::Invariant("original Unix physical capacity addition overflow"))
}
fn mul(a: u64, b: u64) -> Result<u64> {
    a.checked_mul(b).ok_or(JournalError::Invariant("original Unix physical capacity multiplication overflow"))
}
fn count(n: usize) -> Result<u64> {
    u64::try_from(n).map_err(|_| JournalError::Invariant("original Unix physical capacity count overflow"))
}
fn check() -> Result<()> { crate::backup_image::inspection_deadline::check() }

fn balancing_pages(passes: u64, depth: u64) -> Result<u64> {
    // BTCURSOR_MAX_DEPTH in the locked bundled SQLite is 20. A successful
    // cursor cannot reach a deeper page. Include the extra root balance as
    // before, even on a pass which would exhaust the maximum cursor depth.
    const MAX_DEPTH: u64 = 20;
    if depth > MAX_DEPTH {
        return Err(JournalError::Invariant("original SQLite cursor depth exceeds bundled maximum"));
    }
    let deepest = depth.saturating_add(passes).min(MAX_DEPTH);
    mul(mul(5, passes)?, add(deepest, 1)?)
}

// One complete table record bounds every actual non-expression subset index:
// 9-byte header-length varint, <=9-byte serial type per column, actual data;
// plus a rowid serial type and <=8-byte integer (17) for an index payload.
fn record_bytes(row: &JournalStoredRow) -> Result<u64> {
    let mut bytes = 9;
    for column in row.columns() {
        let payload = match &column.value {
            JournalStorageColumnValue::Null => 0,
            JournalStorageColumnValue::Integer(_) => 8,
            JournalStorageColumnValue::Text(value) => count(value.len())?,
            JournalStorageColumnValue::Bytes(value) => count(value.len())?,
        };
        bytes = add(bytes, add(9, payload)?)?;
    }
    add(bytes, 17)
}

#[derive(Clone)]
enum MutationKind { Insert, Upsert, Delete, ReadOnly }
impl MutationKind {
    fn passes(&self) -> u64 {
        match self {
            Self::Insert => 1,
            Self::Upsert => 3, // at most two delete balances plus one insertion
            Self::Delete => 2,
            Self::ReadOnly => 0,
        }
    }
}
#[derive(Clone)]
struct Mutation {
    table: &'static str,
    events: u64,
    kind: MutationKind,
    record: u64,
    trees: u64,
    initial_records: Option<u64>,
}
impl Mutation {
    fn new(table: &'static str, events: u64, kind: MutationKind) -> Self {
        Self { table, events, kind, record: 0, trees: 0, initial_records: None }
    }
}

fn mutations(before: &[JournalStoredRow], after: &[JournalStoredRow], manifest: &Manifest,
    operations: &[Operation]) -> Result<[Mutation; 9]> {
    let operations = count(operations.len())?;
    let mut pins = 0;
    let max_pins = mul(count(manifest.entries.len())?, count(sync_extend_core_model::limits::MAX_CHUNKS)?)?;
    let mut unique = std::collections::BTreeSet::new();
    for content in manifest.entries.values().filter_map(|entry| entry.content.as_ref()) {
        for chunk in &content.chunks {
            pins = add(pins, 1)?;
            if pins > max_pins {
                return Err(JournalError::Invariant("original Unix physical pin visit bound"));
            }
            unique.insert(&chunk.content_id);
        }
        check()?;
    }
    // Count attempts, including repeats and ignored conflicts, never net rows.
    if count(unique.len())? > pins {
        return Err(JournalError::Invariant("original Unix physical unique pin count"));
    }
    let marks = count(before.iter().filter(|row| row.table() == "gc_marks").count())?;
    let renames = count(before.iter().filter(|row| row.table() == "rename_observations").count())?;
    let retention = crate::deletion_retention::original_commit::audited_policy_days(
        before, &manifest.space_id,
    )? != 0;
    let old_observations: std::collections::BTreeSet<_> = before.iter()
        .filter(|row| row.table() == "deletion_retention_observations")
        .map(JournalStoredRow::primary_key).collect();
    let observations = if retention {
        count(after.iter().filter(|row| row.table() == "deletion_retention_observations"
            && !old_observations.contains(row.primary_key())).count())?
    } else { 0 };
    let mut changes = [
        Mutation::new("operations", operations, MutationKind::Insert),
        Mutation::new("snapshots", 1, MutationKind::Insert),
        Mutation::new("snapshot_objects", pins, MutationKind::Insert),
        Mutation::new("current_manifests", 1, MutationKind::Upsert),
        Mutation::new("receive_cursors", operations, MutationKind::Upsert),
        Mutation::new("gc_invalidations", mul(pins, marks)?, MutationKind::Insert),
        Mutation::new("rename_observations", mul(2, renames)?, MutationKind::Delete),
        // One attempted UPDATE (and possible INSERT) for the shared actual
        // clock; pending observations only INSERT previously absent keys.
        Mutation::new("deletion_retention_clock", u64::from(retention),
            if retention { MutationKind::Upsert } else { MutationKind::ReadOnly }),
        Mutation::new("deletion_retention_observations", observations, MutationKind::Insert),
    ];
    for row in before.iter().chain(after) {
        if let Some(change) = changes.iter_mut().find(|change| change.table == row.table()) {
            change.record = change.record.max(record_bytes(row)?);
        }
        if row.table() == "gc_marks" {
            let id = row.columns().iter().find(|column| column.name == "mark_id")
                .ok_or(JournalError::Invariant("audited physical GC mark identifier absent"))?;
            let JournalStorageColumnValue::Text(id) = &id.value else {
                return Err(JournalError::Invariant("audited physical GC mark identifier type"));
            };
            // gc_invalidations has only this real source mark_id column.
            changes[5].record = changes[5].record.max(add(35, count(id.len())?)?);
        }
        check()?;
    }
    if changes.iter().any(|change| change.events != 0 && change.record == 0) {
        return Err(JournalError::Invariant("predicted physical mutation record absent"));
    }
    Ok(changes)
}

// Add only read-only scalar inspection. The ordinary mutation authorizer stays
// unchanged and is restored after every result, before this call can return.
fn physical_read(context: AuthContext<'_>) -> Authorization {
    match context.action {
        AuthAction::Pragma { pragma_name, pragma_value: None }
            if matches!(pragma_name.to_ascii_lowercase().as_str(), "auto_vacuum" | "freelist_count" | "synchronous" | "encoding") => Authorization::Allow,
        _ => restricted(context),
    }
}

fn scalar(connection: &Connection, name: &str) -> Result<u64> {
    check()?;
    Ok(connection.pragma_query_value(None, name, |row| crate::sql_u64(row, 0))?)
}

// Keep the crate's unsafe_code deny policy; narrowly permit this audited C FFI call.
#[allow(unsafe_code)]
fn effective_reserved_bytes(connection: &Connection) -> Result<u8> {
    // SQLITE_FCNTL_RESERVE_BYTES with -1 is getter-only. SQLite returns the
    // larger of the active B-tree reserve (loaded from WAL page 1 when newer)
    // and any requested reserve; it never changes either value on this path.
    let mut reserved = -1_i32;
    // SAFETY: this is the live, synchronously borrowed main connection; the
    // documented control expects a pointer to one c_int input/output value.
    let status = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            connection.handle(),
            c"main".as_ptr(),
            rusqlite::ffi::SQLITE_FCNTL_RESERVE_BYTES,
            std::ptr::from_mut(&mut reserved).cast(),
        )
    };
    if status != rusqlite::ffi::SQLITE_OK || !(0..=255).contains(&reserved) {
        return Err(JournalError::Invariant("original Unix physical effective reserved byte count unavailable"));
    }
    u8::try_from(reserved).map_err(|_| JournalError::Invariant("original Unix physical effective reserved byte count overflow"))
}

fn required(connection: &Connection, extents: [(u64, u64); 4], changes: &mut [Mutation], transactions: u64, checkpoint_each: bool) -> Result<[u64; 4]> {
    if crate::SCHEMA_VERSION != CATALOG_VERSION || crate::backup_image::validate(connection)? != CATALOG_VERSION {
        return Err(JournalError::Invariant("original Unix physical catalog version differs"));
    }
    let mode: String = connection.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    let encoding: String = connection.pragma_query_value(None, "encoding", |row| row.get(0))?;
    let page_size = scalar(connection, "page_size")?;
    let reserved = effective_reserved_bytes(connection)?;
    let pages = scalar(connection, "page_count")?;
    let free = scalar(connection, "freelist_count")?;
    if page_size != PAGE || reserved != 0 || scalar(connection, "auto_vacuum")? != 0
        || scalar(connection, "synchronous")? != 2 || mode != "wal" || encoding != "UTF-8" || pages == 0 || free > pages
        || mul(pages, PAGE)? > extents[0].1
    {
        return Err(JournalError::Invariant("original Unix physical requires 4096 reserved0 non-vacuum FULL WAL format"));
    }
    // Group the actual table AND every actual explicit/automatic index. No
    // name/row Vec is materialized. All dbstat page visits share one VM meter;
    // total tree pages cannot exceed the actual bounded database page count.
    let mut query = connection.prepare(
        "SELECT s.tbl_name,count(d.pageno),
         coalesce(max(CASE WHEN d.pagetype='overflow' THEN 0 ELSE length(d.path)-length(replace(d.path,'/','')) END),0),
         coalesce(max(CASE WHEN d.pgsize!=4096 OR d.pagetype NOT IN ('internal','leaf','overflow') THEN 1 ELSE 0 END),0)
         FROM main.sqlite_schema s LEFT JOIN dbstat('main') d ON d.name=s.name
         WHERE s.type IN ('table','index') AND s.rootpage>0 AND s.tbl_name IN
         ('operations','snapshots','snapshot_objects','current_manifests','receive_cursors','gc_invalidations',
          'original_operation_provenance','forwarded_page_inbox','rename_observations','deletion_retention_clock','deletion_retention_observations','local_state','snapshot_prunings','native_history_hold_retirements','unix_original_maintenance_steps','unix_original_cas_disposals')
         GROUP BY s.tbl_name,s.name ORDER BY s.tbl_name,s.name"
    )?;
    let mut rows = query.query([])?;
    let mut seen_pages = 0;
    let mut dirty = add(1, free)?; // header plus every potentially changed free trunk/leaf
    let mut growth = 0;
    while let Some(row) = rows.next()? {
        check()?;
        let ValueRef::Text(table) = row.get_ref(0)? else {
            return Err(JournalError::Invariant("actual physical tree table type"));
        };
        let Some(change) = changes.iter_mut().find(|change| change.table.as_bytes() == table) else {
            continue;
        };
        let old_pages = crate::sql_u64(row, 1)?;
        let depth = crate::sql_u64(row, 2)?;
        if old_pages == 0 || depth == 0 || depth > old_pages || crate::sql_u64(row, 3)? != 0 {
            return Err(JournalError::Invariant("actual physical dbstat tree geometry differs"));
        }
        seen_pages = add(seen_pages, old_pages)?;
        if seen_pages > pages {
            return Err(JournalError::Invariant("actual physical dbstat page count exceeds database"));
        }
        change.trees = add(change.trees, 1)?;
        if change.events == 0 { continue; }
        dirty = add(dirty, old_pages)?;
        // Insert/ignore: one balance; deletion: at most two; UPSERT's UPDATE
        // branch: at most those two delete balances plus one insert balance.
        // For each pass reserve NB+2=5 pages at every possible level plus root.
        // Each pass raises depth at most one; count allocations, not net growth,
        // including temporary new pages subsequently freed/reused.
        let passes = mul(change.kind.passes(), change.events)?;
        let mut split = balancing_pages(passes, depth)?;
        if let Some(initial) = change.initial_records {
            // Non-vacuum SQLite allocateBtreePage consumes a freelist page
            // before extending the file. At an extension, bound all live
            // non-overflow tree pages, including old rows (never assume a
            // particular packing). Each nonempty leaf owns at least one
            // record; each non-root interior page has at least two children.
            // Include an empty root and a transient insert. balance_nonroot
            // can hold NB+2 destination pages per level before releasing its
            // siblings; reserve a whole cursor path of them for every tree.
            // Old pages, including old overflow, are already included in pages.
            let records = add(add(initial, change.events)?, 1)?;
            let tree_pages = add(mul(2, records)?, 1)?;
            split = split.min(add(tree_pages, balancing_pages(1, 20)?)?);
        }
        let overflow = if change.record > MIN_LOCAL { change.record.div_ceil(PAGE - 4) } else { 0 };
        growth = add(growth, add(split, mul(passes, overflow)?)?)?;
    }
    drop(rows);
    drop(query);
    // Exact schema76: rowid table plus two indexes for these two tables;
    // every other listed table has its one actual PK autoindex.
    if add(seen_pages, free)? > pages || changes.iter().any(|change| change.trees != match change.table {
        "operations" | "snapshot_objects" | "original_operation_provenance" => 3,
        "unix_original_maintenance_steps" => 1,
        _ => 2,
    }) {
        return Err(JournalError::Invariant("actual physical mutable table or index inventory differs"));
    }
    dirty = add(dirty, growth)?;
    // LocalCall verifies cache_spill=OFF before the actual ordinary writer.
    // One transaction emits <=one frame/dirty page, plus one FULL-sync sector
    // padding frame: this actual VFS's 4096-byte sector is smaller than 4120.
    let frames = mul(add(dirty, 1)?, if checkpoint_each { 1 } else { transactions })?;
    let wal = add(extents[1].0.max(32), mul(frames, FRAME)?)?;
    let total_frames = wal.checked_sub(32).ok_or(JournalError::Invariant("physical WAL header bound"))?.div_ceil(FRAME);
    // Actual SQLite first wal-index region holds 4062 frames; every later one
    // holds 4096. Tiny WALs need one 32768-byte region, not two.
    let regions = if total_frames <= 4062 { 1 } else {
        add(1, total_frames.checked_sub(4062).ok_or(JournalError::Invariant("physical SHM frame bound"))?.div_ceil(4096))?
    };
    let main = mul(add(pages, growth)?, PAGE)?.max(extents[0].0);
    let shm = mul(regions, 32768)?.max(extents[3].0);
    check()?;
    Ok([main, wal, extents[2].0, shm])
}

impl OriginalUnixRestoredJournal<'_> {
    pub(super) fn checkpoint_forwarded_wal(&mut self) -> Result<()> {
        fn authorize(context: AuthContext<'_>) -> Authorization {
            match context.action {
                AuthAction::Pragma { pragma_name: "wal_checkpoint", pragma_value: Some("TRUNCATE") }
                    if context.database_name == Some("main") => Authorization::Allow,
                _ => restricted(context),
            }
        }
        let loan = self.io.as_ref().ok_or(JournalError::Invariant("forwarded checkpoint IO absent"))?.session_loan()?;
        loan.verify()?;
        let connection = &mut self.journal.as_mut().ok_or(JournalError::Invariant("forwarded checkpoint Journal absent"))?.connection;
        let call = OriginalInspectionCall::begin(connection, self.bounds)?;
        let checked = (|| -> Result<()> {
            if !call.connection.is_autocommit() {
                return Err(JournalError::Invariant("forwarded checkpoint requires committed transaction"));
            }
            call.connection.authorizer(Some(authorize))?;
            let result: (i64,i64,i64) = call.connection.query_row("PRAGMA main.wal_checkpoint(TRUNCATE)", [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
            if result != (0,0,0) || loan.file_extents()?[1].0 != 0 {
                return Err(JournalError::Invariant("forwarded checkpoint incomplete"));
            }
            Ok(())
        })();
        let restored = call.connection.authorizer(Some(restricted)).map_err(JournalError::from);
        call.finish(finish_journal_result(checked, [restored, loan.verify().map_err(JournalError::from), check()]))
    }

    /// The unique op_id index must store each distinct 64-byte key, even in
    /// a perfectly packed database. Full admission uses the actual live slots.
    pub fn check_forwarded_operations_extent(operations: usize, maximum: u64) -> Result<()> {
        check()?;
        let main_floor = mul(mul(count(operations)?, 64)?.div_ceil(PAGE), PAGE)?;
        if main_floor > maximum {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, format!(
                "original SQLite forwarded operations capacity exceeded: slot=main minimum_planned={main_floor} admitted={maximum}"
            )).into());
        }
        Ok(())
    }

    pub(super) fn require_maintenance_physical(&mut self, inserted:&[JournalStoredRow])->Result<()> {
        let mut changes=[Mutation::new("native_history_hold_retirements",0,MutationKind::Insert),
            Mutation::new("unix_original_maintenance_steps",0,MutationKind::Insert),Mutation::new("unix_original_cas_disposals",0,MutationKind::Insert)];
        for row in inserted { let change=changes.iter_mut().find(|change|change.table==row.table())
            .ok_or(JournalError::Invariant("maintenance physical unexpected table"))?;
            change.events=add(change.events,1)?;change.record=change.record.max(record_bytes(row)?); }
        self.require_physical_mutations(changes)
    }

    pub(super) fn require_snapshot_pruning_physical(
        &mut self, intent: &crate::SnapshotPruning, minimum_days: u32,
    ) -> Result<()> {
        let encoded = serde_json::to_vec(intent)?;
        if encoded.len() > crate::MAX_OPERATION_BYTES {
            return Err(JournalError::Invariant("native snapshot pruning receipt encoding bound"));
        }
        let mut receipt = Mutation::new("snapshot_prunings", 1, MutationKind::Insert);
        // Six actual columns, plus the conservative row/index header allowance.
        receipt.record = add(9 + 6 * 9 + 64 + 32 + 64 + 64 + 8 + 17, count(encoded.len())?)?;
        let mut objects = Mutation::new("snapshot_objects", 0, MutationKind::Delete);
        for row in self.expected.iter().filter(|row| row.table() == "snapshot_objects"
            && row.primary_key().first().map(String::as_str) == Some(intent.snapshot_id.as_str())) {
            objects.events = add(objects.events, 1)?;
            objects.record = objects.record.max(record_bytes(row)?);
        }
        // The live policy may require a clock even when the caller's minimum is zero.
        let clock_possible = minimum_days != 0 || self.expected.iter().any(|row| row.table() == "deletion_retention_policies");
        let mut clock = Mutation::new("deletion_retention_clock", u64::from(clock_possible),
            if clock_possible { MutationKind::Upsert } else { MutationKind::ReadOnly });
        // Derive the finite widest clock record from the existing registered
        // schema, rather than increasing any native file or metadata limit.
        let table = crate::deletion_retention::schema::TABLES.iter()
            .find(|table| table.name == "deletion_retention_clock")
            .ok_or(JournalError::Invariant("registered pruning clock table absent"))?;
        clock.record = 9 + 17;
        for column in table.columns {
            use crate::storage_inventory::reader::ColumnKind;
            let bytes = match column.kind {
                ColumnKind::Integer => 8,
                ColumnKind::Text(bytes) => count(bytes)?,
                ColumnKind::Utf8 { max, .. } | ColumnKind::Blob { max, .. } => count(max)?,
            };
            clock.record = add(clock.record, add(9, bytes)?)?;
        }
        self.require_physical_mutations([receipt, objects, clock])
    }
    pub(super) fn require_local_physical(&mut self, manifest: &Manifest, operations: &[Operation],
        predicted: &[JournalStoredRow]) -> Result<()> {
        check()?;
        let changes = mutations(&self.expected, predicted, manifest, operations)?;
        self.require_physical_mutations(changes)
    }

    pub(super) fn require_retention_physical(&mut self, bytes: u64, new_marks: &[String]) -> Result<()> {
        let mut metadata = Mutation::new("local_state", 2, MutationKind::Insert);
        metadata.record = add(bytes, 9 + 27 + 256 + 17)?;
        let mut invalidations = Mutation::new("gc_invalidations", count(new_marks.len())?, MutationKind::Insert);
        for mark in new_marks { invalidations.record = invalidations.record.max(add(35, count(mark.len())?)?); }
        self.require_physical_mutations([metadata, invalidations])
    }

    fn require_physical_mutations<const N: usize>(&mut self, changes: [Mutation; N]) -> Result<()> {
        self.require_physical_transactions(changes.to_vec(), 1, None, false)
    }

    fn require_physical_transactions(&mut self, mut changes: Vec<Mutation>, transactions: u64,
        capacity: Option<crate::JournalCapacityLimits>, checkpoint_each: bool) -> Result<()> {
        check()?;
        let loan = self.io.as_ref().ok_or(JournalError::Invariant("actual physical IO absent"))?.session_loan()?;
        let extents = loan.file_extents()?;
        if loan.database_page_format()? != (4096, 0) {
            return Err(JournalError::Invariant("original Unix physical held main requires 4096 reserved0 format"));
        }
        let connection = &mut self.journal.as_mut().ok_or(JournalError::Invariant("actual physical Journal absent"))?.connection;
        let call = OriginalInspectionCall::begin(connection, self.bounds)?;
        let inspected = (|| -> Result<_> {
            call.connection.authorizer(Some(physical_read))?;
            if !call.connection.is_autocommit() {
                return Err(JournalError::Invariant("original Unix physical caller transaction present"));
            }
            let transaction = Transaction::new_unchecked(&call.connection, TransactionBehavior::Deferred)?;
            let checked = (|| -> Result<_> {
                if let Some(capacity) = capacity {
                    let source_phase = crate::backup_image::snapshot_phase::SnapshotReadPhase::begin(&transaction)?;
                    let future = (|| -> Result<()> {
                        let actual = JournalReadView { connection: &call.connection, dav_read_charge_cache: None }
                            .audit_original_provenance_capacity(&self.space, self.bounds.max_entries, capacity)?;
                        let mut future = actual.report.accounted_total();
                        for change in &changes {
                            future.rows = add(future.rows, change.events)?;
                            future.logical_bytes = add(future.logical_bytes, mul(change.events, change.record)?)?;
                        }
                        if future.rows > capacity.max_rows || future.logical_bytes > capacity.max_logical_bytes {
                            return Err(JournalError::Invariant("forwarded complete future Journal capacity exceeded"));
                        }
                        Ok(())
                    })();
                    finish_journal_result(future, [source_phase.finish()])?;
                }
                required(&call.connection, extents, &mut changes, transactions, checkpoint_each)
            })();
            finish_journal_result(checked, [transaction.rollback().map_err(JournalError::from)])
        })();
        let restored = call.connection.authorizer(Some(restricted)).map_err(JournalError::from);
        let verified = loan.verify().map_err(JournalError::from);
        let needed = call.finish(finish_journal_result(inspected, [restored, verified, check()]))?;
        // Consume freshly re-read actual lengths/maxima after all SQL queries.
        loan.require_file_extents(needed)?;
        check()
    }
}

impl OriginalUnixRestoredJournal<'_> {
    pub(super) fn admit_local_storage_changes(&mut self, changes: std::collections::BTreeMap<&str, (u64,u64)>,
        retention: bool, maximum_storage_entries: usize, checkpoint_each: bool) -> Result<()> {
        self.admit_local_storage_transactions(changes, if retention { 2 } else { 1 }, maximum_storage_entries, checkpoint_each)
    }
    pub(super) fn admit_local_storage_transactions(&mut self, mut changes: std::collections::BTreeMap<&str, (u64,u64)>,
        transactions: u64, maximum_storage_entries: usize, checkpoint_each: bool) -> Result<()> {
        if self.retention_control_started || self.completed_transition.is_some()
            || transactions == 0 || transactions > 256 || maximum_storage_entries == 0 {
            return Err(JournalError::Invariant("bounded uncontrolled original forwarded storage required"));
        }
        self.forwarded_plan = None;
        self.verify()?;
        let pins = changes.get("snapshot_objects").map_or(0, |change| change.0);
        let marks = count(self.expected.iter().filter(|row| row.table() == "gc_marks").count())?;
        let invalidations = mul(pins, marks)?;
        let prior = changes.get("gc_invalidations").map_or(0, |change| change.0);
        changes.insert("gc_invalidations", (prior.max(invalidations), 128));
        let renames = mul(mul(2, transactions)?, count(self.expected.iter().filter(|row| row.table() == "rename_observations").count())?)?;
        changes.insert("rename_observations", (renames, 1024));
        let mut mutations = Vec::with_capacity(changes.len());
        for (name, (events, bytes)) in changes {
            let table = match name {
                "operations" => "operations", "receive_cursors" => "receive_cursors",
                "original_operation_provenance" => "original_operation_provenance",
                "forwarded_page_inbox" => "forwarded_page_inbox", "snapshots" => "snapshots",
                "snapshot_objects" => "snapshot_objects", "current_manifests" => "current_manifests",
                "rename_observations" => "rename_observations", "gc_invalidations" => "gc_invalidations",
                "deletion_retention_clock" => "deletion_retention_clock",
                "deletion_retention_observations" => "deletion_retention_observations",
                _ => return Err(JournalError::Invariant("unexpected original forwarded mutable family")),
            };
            let mut change = Mutation::new(table, events, if table == "rename_observations" { MutationKind::Delete } else { MutationKind::Upsert });
            change.record = bytes;
            let mut initial = 0;
            for row in self.expected.iter().filter(|row| row.table() == table) {
                change.record = change.record.max(record_bytes(row)?);
                initial = add(initial, 1)?;
            }
            if checkpoint_each { change.initial_records = Some(initial); }
            if events != 0 && change.record == 0 { return Err(JournalError::Invariant("unbounded forwarded physical record")); }
            mutations.push(change);
        }
        let mut capacity = self.journal.as_ref().expect("same original capacity Journal").writer_capacity_limits(maximum_storage_entries)?;
        // The writer policy allows scanning the global inventory. This native
        // invocation is authorized to inspect only its smaller declared limits.
        capacity.inventory.max_rows = capacity.inventory.max_rows.min(self.bounds.capacity.inventory.max_rows);
        capacity.inventory.max_logical_bytes = capacity.inventory.max_logical_bytes.min(self.bounds.capacity.inventory.max_logical_bytes);
        capacity.max_rows = capacity.max_rows.min(self.bounds.capacity.max_rows);
        capacity.max_logical_bytes = capacity.max_logical_bytes.min(self.bounds.capacity.max_logical_bytes);
        self.require_physical_transactions(mutations, transactions, Some(capacity), checkpoint_each)
    }
}
