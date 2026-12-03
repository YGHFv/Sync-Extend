//! Same-original Backup into owned memory, followed by ordinary local planning.
//! Predictions contain actual audited rows; they confer no native authority.
use super::*;
use super::planner_close::PlannerMemory;
use crate::{OriginalStorageControlBudget, TreeRestoreInventoryLimits};
use rusqlite::{backup::{Backup, StepResult}, Connection};
use sync_extend_core_model::{ContentId, Manifest, Operation, SnapshotId};

const MAX_BACKUP_BYTES: u64 = 256 * 1024 * 1024;
// The original ordinary path has two history audits. Nonzero retention adds
// one final complete audit in the same transaction; default0 still writes no
// clock or observation. Reserve the actual maximum, without changing any
// individual audit's inventory bounds, VM meter or absolute deadline.
const ORDINARY_AUDITS: u64 = 3;

pub(super) struct PredictedLocalCommit {
    pub(super) rows: Vec<JournalStoredRow>,
    pub(super) digest: ContentId,
    pub(super) root: SnapshotId,
    pub(super) retention: crate::deletion_retention::original_commit::OriginalCommitRetention,
}

pub(super) fn planning_budget(
    started: Instant,
    bounds: NodeInspectionBounds,
) -> Result<OriginalStorageControlBudget> {
    let deadline = started.checked_add(bounds.max_query_time).ok_or(
        JournalError::Invariant("original Unix planning deadline overflow"),
    )?;
    OriginalStorageControlBudget::for_node_inspection(deadline, bounds)
}

fn add(left: u64, right: u64) -> Result<u64> {
    left.checked_add(right).ok_or(JournalError::Invariant("original Unix planning charge overflow"))
}
fn multiply(value: u64, count: u64) -> Result<u64> {
    value.checked_mul(count).ok_or(JournalError::Invariant("original Unix planning charge overflow"))
}

/// One finite whole-operation allowance. Single-DB inventory bounds retain
/// their existing meaning; none is enlarged or reset between audit stages.
/// Four observable full audits charge actual typed rows/logical bytes. The
/// unobservable audits inside the fixed ordinary call reserve their finite
/// upper bound; physical Backup and the bounded input clone each charge once.
pub(super) struct PlannerCharge {
    rows: u64,
    bytes: u64,
    ordinary: TreeRestoreInventoryLimits,
}
impl PlannerCharge {
    pub(super) fn new(bounds: NodeInspectionBounds) -> Result<Self> {
        bounds.validate()?;
        let ordinary = crate::storage_policy::capacity_limits(bounds.max_entries)?.inventory;
        Ok(Self {
            rows: add(multiply(bounds.capacity.inventory.max_rows as u64, 4)?, multiply(ordinary.max_rows as u64, ORDINARY_AUDITS)?)?,
            bytes: add(add(MAX_BACKUP_BYTES, local_commit::MAX_INPUT_BYTES)?, add(
                multiply(bounds.capacity.inventory.max_logical_bytes, 4)?,
                multiply(ordinary.max_logical_bytes, ORDINARY_AUDITS)?,
            )?)?,
            ordinary,
        })
    }
    fn charge(&mut self, rows: u64, bytes: u64) -> Result<()> {
        self.rows = self.rows.checked_sub(rows).ok_or(JournalError::Invariant("whole original Unix planning row budget exhausted"))?;
        self.bytes = self.bytes.checked_sub(bytes).ok_or(JournalError::Invariant("whole original Unix planning byte budget exhausted"))?;
        crate::backup_image::inspection_deadline::check()
    }
    pub(super) fn backup_bytes(&mut self, bytes: u64) -> Result<()> {
        if bytes > MAX_BACKUP_BYTES { return Err(JournalError::Invariant("original planning image byte bound")); }
        self.charge(0, bytes)
    }
    pub(super) fn input(&mut self, bytes: u64) -> Result<()> {
        if bytes > local_commit::MAX_INPUT_BYTES {
            return Err(JournalError::Invariant("original Unix planning clone input bound"));
        }
        self.charge(0, bytes)
    }
    pub(super) fn audited(&mut self, rows: &[JournalStoredRow]) -> Result<()> {
        let bytes = rows.iter().try_fold(0, |sum, row| add(sum, row.logical_bytes()))?;
        self.charge(rows.len() as u64, bytes)
    }
    pub(super) fn reserve_archived(&mut self, bounds: NodeInspectionBounds, count: u64) -> Result<()> {
        self.charge(multiply(bounds.capacity.inventory.max_rows as u64, count)?,
            multiply(bounds.capacity.inventory.max_logical_bytes, count)?)
    }
    fn ordinary(&mut self) -> Result<()> {
        self.charge(
            multiply(self.ordinary.max_rows as u64, ORDINARY_AUDITS)?,
            multiply(self.ordinary.max_logical_bytes, ORDINARY_AUDITS)?,
        )
    }
}

pub(super) fn require_deterministic_policy(rows: &[JournalStoredRow], space: &SpaceId) -> Result<()> {
    use crate::JournalStorageColumnValue::{Integer, Text};
    let mut latest = (0, 0);
    for row in rows.iter().filter(|row| row.table() == "deletion_retention_policies") {
        crate::backup_image::inspection_deadline::check()?;
        let column = |name: &str| row.columns().iter().find(|column| column.name == name).map(|column| &column.value);
        let Some(Text(stored_space)) = column("space_id") else {
            return Err(JournalError::Invariant("audited planning retention policy space absent"));
        };
        if stored_space != space.as_str() {
            continue;
        }
        let (Some(Integer(revision)), Some(Integer(days))) = (column("revision"), column("minimum_days")) else {
            return Err(JournalError::Invariant("audited planning retention policy values absent"));
        };
        if *revision > latest.0 {
            latest = (*revision, *days);
        }
    }
    if latest.1 != 0 {
        return Err(JournalError::Invariant(
            "nonzero retention requires a deterministic original retention planner",
        ));
    }
    Ok(())
}

fn audit_memory(
    journal: &mut Journal,
    space: &SpaceId,
    bounds: NodeInspectionBounds,
) -> Result<(Vec<JournalStoredRow>, Option<SnapshotId>)> {
    let call = OriginalInspectionCall::begin(&mut journal.connection, bounds)?;
    let result = (|| -> Result<_> {
        let connection: &Connection = &call.connection;
        if crate::backup_image::validate(connection)? != crate::SCHEMA_VERSION {
            return Err(JournalError::Invariant("planning Backup actual current catalog differs"));
        }
        let transaction = Transaction::new_unchecked(connection, TransactionBehavior::Deferred)?;
        let view = JournalReadView { connection, dav_read_charge_cache: None };
        let (audited, unchanged) = match crate::backup_image::snapshot_phase::SnapshotReadPhase::begin(&transaction) {
            Ok(source_phase) => {
                let audited = (|| -> Result<_> {
                    let rows = view.audit_original_provenance_capacity(space, bounds.max_entries, bounds.capacity)?.rows;
                    let root = view.current(space)?.map(|manifest| manifest.root()).transpose()?;
                    Ok((rows, root))
                })();
                (audited, source_phase.finish())
            }
            Err(error) => (Err(error), Ok(())),
        };
        finish_journal_result(audited, [unchanged, transaction.rollback().map_err(JournalError::from)])
    })();
    call.finish(result)
}

impl OriginalUnixRestoredJournal<'_> {
    pub(super) fn plan_local_commit(
        &mut self,
        memory: &mut PlannerMemory,
        expected_root: Option<&SnapshotId>,
        manifest: &Manifest,
        operations: &[Operation],
        timestamp: u64,
        charge: &mut PlannerCharge,
        budget: &OriginalStorageControlBudget,
    ) -> Result<PredictedLocalCommit> {
        budget.check()?;
        let changes = self.journal.as_ref().ok_or(JournalError::Invariant("actual original Journal absent during planning"))?.connection.total_changes();
        let before = self.audit_rows()?;
        charge.audited(&before)?;
        if before != self.expected {
            return Err(JournalError::Invariant("planning original complete typed baseline differs"));
        }
        // Observe the actual system clock once while the complete original
        // baseline is still unchanged. This private owned value survives
        // memory planning and is consumed with the same prepared live input.
        let retention = crate::deletion_retention::original_commit::OriginalCommitRetention::capture(
            &before, &self.space,
        )?;
        drop(before);
        let planned = (|| -> Result<_> {
            self.backup_planning_memory(memory, charge, budget)?;
            let raw = memory.raw()?;
            self.bounds.configure_planning_connection(raw)?;
            raw.pragma_update(None, "query_only", false)?;
            let mode: String = raw.query_row("PRAGMA journal_mode=MEMORY", [], |row| row.get(0))?;
            if mode != "memory" {
                return Err(JournalError::Invariant("actual planning memory journal mode refused"));
            }
            budget.check()?;
            let prepared = memory.prepare(self.bounds.max_entries);
            // The constructor installs schema callbacks but never initializes
            // or migrates. Its sub-1000-op tail shares this absolute cap.
            finish_journal_result(prepared, [budget.check()])?;
            let journal = memory.journal()?;
            journal.connection.authorizer(Some(restricted))?;
            let (copied, _) = audit_memory(journal, &self.space, self.bounds)?;
            charge.audited(&copied)?;
            if copied != self.expected {
                return Err(JournalError::Invariant("actual Backup planning typed rows differ from original"));
            }
            drop(copied);
            charge.ordinary()?;
            let call = local_commit::LocalCall::begin(journal, self.bounds)?;
            let result = call.journal.commit_local_admitted(
                expected_root, manifest, operations, timestamp, None, Some(&retention),
            );
            let root = call.finish(result)?;
            budget.check()?;
            let (rows, observed_root) = audit_memory(journal, &self.space, self.bounds)?;
            charge.audited(&rows)?;
            if observed_root.as_ref() != Some(&root) || root != manifest.root()? {
                return Err(JournalError::Invariant("actual ordinary planning root differs"));
            }
            if rows.iter().filter(|row| !local_commit::mutable_table(row.table()))
                .ne(self.expected.iter().filter(|row| !local_commit::mutable_table(row.table())))
            {
                return Err(JournalError::Invariant("ordinary planning changed protected original history"));
            }
            let digest = local_commit::rows_digest_until(&rows)?;
            budget.check()?;
            Ok(PredictedLocalCommit { rows, digest, root, retention })
        })();
        // Audit and mutation checks are attempted after every planning/setup
        // result. Any exhausted shared meter remains exhausted, and every later
        // typed failure follows the original operation error in encounter order.
        let unchanged = self.audit_rows().and_then(|actual| {
            charge.audited(&actual)?;
            if actual == self.expected { Ok(()) } else {
                Err(JournalError::Invariant("planning changed original complete typed rows"))
            }
        });
        let unchanged_count = if self.journal.as_ref().expect("same original Journal retained").connection.total_changes() == changes {
            Ok(())
        } else {
            Err(JournalError::Invariant("planning changed original total changes"))
        };
        finish_journal_result(planned, [unchanged, unchanged_count, budget.check()])
    }

    fn backup_planning_memory(
        &mut self,
        memory: &mut PlannerMemory,
        charge: &mut PlannerCharge,
        budget: &OriginalStorageControlBudget,
    ) -> Result<()> {
        let call = OriginalInspectionCall::begin(
            &mut self.journal.as_mut().expect("same audited original Journal").connection,
            self.bounds,
        )?;
        let copied = (|| -> Result<()> {
            let connection: &Connection = &call.connection;
            connection.busy_timeout(std::time::Duration::ZERO)?;
            let transaction = Transaction::new_unchecked(connection, TransactionBehavior::Deferred)?;
            let copied = (|| -> Result<()> {
                // This actual read pins the source snapshot before page limits
                // and sqlite3_backup. Nothing serializes or reopens the source.
                let _: i64 = transaction.query_row("SELECT count(*) FROM main.sqlite_schema", [], |row| row.get(0))?;
                let page_size = u64::try_from(transaction.pragma_query_value(None, "page_size", |row| row.get::<_, i64>(0))?)
                    .map_err(|_| JournalError::Invariant("negative original planning Backup page size"))?;
                let pages = u64::try_from(transaction.pragma_query_value(None, "page_count", |row| row.get::<_, i64>(0))?)
                    .map_err(|_| JournalError::Invariant("negative original planning Backup page count"))?;
                let bytes = pages.checked_mul(page_size).ok_or(JournalError::Invariant("original planning Backup byte overflow"))?;
                if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two()
                    || pages == 0 || bytes > MAX_BACKUP_BYTES
                {
                    return Err(JournalError::Invariant("original planning Backup page/byte bound exceeded"));
                }
                charge.charge(0, bytes)?;
                budget.check()?;
                let destination = memory.raw()?;
                destination.busy_timeout(std::time::Duration::ZERO)?;
                destination.pragma_update(None, "page_size", crate::sql_integer(page_size)?)?;
                crate::backup_image::inspection_deadline::install_memory(destination)?;
                let backup = Backup::new(&transaction, destination)?;
                let steps = pages.div_ceil(64).checked_add(1).ok_or(JournalError::Invariant("original planning Backup step overflow"))?;
                for _ in 0..steps {
                    budget.check()?;
                    let done = match backup.step(64)? {
                        StepResult::Done => true,
                        StepResult::More => false,
                        StepResult::Busy => return Err(rusqlite::Error::SqliteFailure(
                            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY), None,
                        ).into()),
                        StepResult::Locked => return Err(rusqlite::Error::SqliteFailure(
                            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_LOCKED), None,
                        ).into()),
                        _ => return Err(JournalError::Invariant("unsupported actual planning Backup step result")),
                    };
                    budget.check()?;
                    let progress = backup.progress();
                    if u64::try_from(progress.pagecount).ok() != Some(pages)
                        || progress.remaining < 0 || progress.remaining > progress.pagecount
                    {
                        return Err(JournalError::Invariant("actual planning Backup page progress differs"));
                    }
                    if done {
                        return Ok(());
                    }
                }
                Err(JournalError::Invariant("actual planning Backup exceeded finite step bound"))
            })();
            finish_journal_result(copied, [transaction.rollback().map_err(JournalError::from)])
        })();
        call.finish(copied)
    }
}

impl OriginalUnixRestoredJournal<'_> {
    /// Pure planning borrows this exact source; every real audit still executes.
    pub(super) fn plan_original<T>(&mut self, maximum_storage_entries: usize,
        plan: impl FnOnce(&mut Journal, &mut PlannerCharge) -> Result<T>) -> Result<T> {
        if maximum_storage_entries == 0 || maximum_storage_entries > sync_extend_core_model::limits::MAX_ENTRIES {
            return Err(JournalError::Invariant("bounded original forwarded planner entries"));
        }
        let maximum_storage_entries = maximum_storage_entries.min(self.bounds.max_entries);
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        self.forwarded_plan = None;
        self.verify()?;
        let budget = planning_budget(Instant::now(), self.bounds)?;
        let mut charge = PlannerCharge::new(self.bounds)?;
        let mut memory = PlannerMemory::open()?;
        let planned = budget.with_scope(|| -> Result<T> {
            let changes = self.journal.as_ref().expect("same original planner source").connection.total_changes();
            let before = self.audit_rows()?;
            charge.audited(&before)?;
            if before != self.expected { return Err(JournalError::Invariant("forwarded planner complete typed baseline differs")); }
            let work = (|| -> Result<T> {
                self.backup_planning_memory(&mut memory, &mut charge, &budget)?;
                let raw = memory.raw()?;
                self.bounds.configure_planning_connection(raw)?;
                raw.pragma_update(None, "query_only", false)?;
                let mode: String = raw.query_row("PRAGMA journal_mode=MEMORY", [], |row| row.get(0))?;
                if mode != "memory" { return Err(JournalError::Invariant("forwarded planning requires actual memory mode")); }
                memory.prepare(maximum_storage_entries)?;
                let journal = memory.journal()?;
                journal.connection.authorizer(Some(restricted))?;
                let (copied, _) = audit_memory(journal, &self.space, self.bounds)?;
                charge.audited(&copied)?;
                if copied != before { return Err(JournalError::Invariant("forwarded Backup typed rows differ")); }
                let value = plan(journal, &mut charge)?;
                let (after, _) = audit_memory(journal, &self.space, self.bounds)?;
                charge.audited(&after)?;
                budget.check()?;
                Ok(value)
            })();
            let unchanged = self.audit_rows().and_then(|actual| {
                charge.audited(&actual)?;
                if actual == before { Ok(()) } else { Err(JournalError::Invariant("forwarded planner changed original typed rows")) }
            });
            let generation = if self.journal.as_ref().expect("same original planner source").connection.total_changes() == changes {
                Ok(())
            } else { Err(JournalError::Invariant("forwarded planner changed original SQL generation")) };
            finish_journal_result(work, [unchanged, generation, budget.check()])
        });
        memory.finish(planned)
    }
}
