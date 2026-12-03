//! Durable per-turn admission to this actual target's ordinary live commit.
//! Prepared values and stored hashes never recreate native session authority.
use super::*;
use sync_extend_core_model::{ContentId, Manifest, Operation, SnapshotId};
use sync_extend_platform_fs::{OriginalUnixSqliteSessionBinding, SealedUnixNativeFile};

pub(super) const MAX_INPUT_BYTES: u64 = 32 * 1024 * 1024;

pub struct PreparedOriginalUnixLocalCommit {
    binding: OriginalUnixSqliteSessionBinding,
    before: ContentId,
    turn: u32,
    expected_root: Option<SnapshotId>,
    manifest: Manifest,
    operations: Vec<Operation>,
    timestamp: u64,
    intent: Vec<u8>,
    prediction: planner::PredictedLocalCommit,
    transition: ordered::OriginalUnixTransitionRecord,
}
impl PreparedOriginalUnixLocalCommit {
    pub fn durable_intent_bytes(&self) -> &[u8] {
        &self.intent
    }
}

pub(super) fn rows_digest(rows: &[JournalStoredRow]) -> ContentId {
    let mut hash = blake3::Hasher::new();
    hash.update(b"sync-extend.actual-unix-session-complete-rows.v1");
    hash.update(&(rows.len() as u64).to_le_bytes());
    for row in rows {
        hash.update(row.fingerprint().as_str().as_bytes());
    }
    ContentId::from_hasher(&hash)
}

pub(super) fn rows_digest_until(rows: &[JournalStoredRow]) -> Result<ContentId> {
    let mut hash = blake3::Hasher::new();
    hash.update(b"sync-extend.actual-unix-session-complete-rows.v1");
    hash.update(&(rows.len() as u64).to_le_bytes());
    for row in rows {
        crate::backup_image::inspection_deadline::check()?;
        hash.update(row.fingerprint().as_str().as_bytes());
    }
    crate::backup_image::inspection_deadline::check()?;
    Ok(ContentId::from_hasher(&hash))
}

pub(super) fn mutable_table(table: &str) -> bool {
    matches!(
        table,
        "operations"
            | "snapshots"
            | "snapshot_objects"
            | "current_manifests"
            | "receive_cursors"
            | "deletion_retention_clock"
            | "deletion_retention_observations"
            | "rename_observations"
            | "gc_invalidations"
    )
}

fn local_sql(context: AuthContext<'_>) -> Authorization {
    match context.action {
        AuthAction::Insert { table_name }
            if context.database_name == Some("main")
                && mutable_table(table_name)
                && !matches!(table_name, "rename_observations" | "gc_invalidations") =>
        {
            Authorization::Allow
        }
        AuthAction::Insert {
            table_name: "gc_invalidations",
        } if context.database_name == Some("main")
            && context.accessor == Some("gc_snapshot_pin_insert") =>
        {
            Authorization::Allow
        }
        AuthAction::Delete {
            table_name: "rename_observations",
        } if context.database_name == Some("main")
            && matches!(
                context.accessor,
                Some("rename_observation_current_insert" | "rename_observation_current_update")
            ) =>
        {
            Authorization::Allow
        }
        AuthAction::Update { table_name, .. }
            if context.database_name == Some("main")
                && matches!(
                    table_name,
                    "current_manifests" | "receive_cursors" | "deletion_retention_clock"
                ) =>
        {
            Authorization::Allow
        }
        _ => restricted(context),
    }
}

fn configure_trusted_schema(context: AuthContext<'_>) -> Authorization {
    match context.action {
        AuthAction::Pragma { pragma_name, .. }
            if pragma_name.eq_ignore_ascii_case("trusted_schema") =>
        {
            Authorization::Allow
        }
        _ => restricted(context),
    }
}

fn set_trusted_schema(journal: &mut Journal, enabled: bool) -> Result<()> {
    let authorizer = journal.connection.authorizer(Some(configure_trusted_schema));
    let update = journal.connection.pragma_update(None, "trusted_schema", enabled);
    let observed = match journal.connection.pragma_query_value(None, "trusted_schema", |row| row.get::<_, bool>(0)) {
        Ok(actual) if actual == enabled => Ok(()),
        Ok(_) => Err(JournalError::Invariant("original Unix trusted schema mode differs")),
        Err(error) => Err(error.into()),
    };
    finish_journal_result(authorizer.map_err(JournalError::from), [update.map_err(JournalError::from), observed])
}

fn configure_cache_spill(context: AuthContext<'_>) -> Authorization {
    match context.action {
        AuthAction::Pragma { pragma_name, .. }
            if pragma_name.eq_ignore_ascii_case("cache_spill") =>
        {
            Authorization::Allow
        }
        _ => restricted(context),
    }
}

fn disable_cache_spill(journal: &mut Journal) -> Result<()> {
    journal.connection.authorizer(Some(configure_cache_spill))?;
    let disabled = journal.connection.pragma_update(None, "cache_spill", false);
    let observed = match journal.connection.pragma_query_value(None, "cache_spill", |row| row.get::<_, i64>(0)) {
        Ok(0) => Ok(()),
        Ok(_) => Err(JournalError::Invariant("original Unix local cache spill remains enabled")),
        Err(error) => Err(error.into()),
    };
    finish_journal_result(disabled.map_err(JournalError::from), [observed])
}

pub(super) struct LocalCall<'a> {
    pub(super) journal: &'a mut Journal,
    scope: Option<crate::original_observation_budget::OriginalObservationScope>,
    finished: bool,
}
impl<'a> LocalCall<'a> {
    pub(super) fn begin_with(journal: &'a mut Journal, bounds: NodeInspectionBounds,
        authorizer: for<'context> fn(AuthContext<'context>) -> Authorization) -> Result<Self> {
        let call = Self::begin(journal, bounds)?;
        if let Err(error) = call.journal.connection.authorizer(Some(authorizer)) {
            return match call.finish::<()>(Err(error.into())) {
                Err(error) => Err(error),
                Ok(()) => unreachable!("failed original authorizer cannot succeed"),
            };
        }
        Ok(call)
    }

    pub(super) fn begin(journal: &'a mut Journal, bounds: NodeInspectionBounds) -> Result<Self> {
        let budget = crate::original_observation_budget::OriginalObservationBudget::new(bounds);
        let scope = budget.begin()?;
        let mut call = Self { journal, scope: Some(scope), finished: false };
        let setup = (|| -> Result<()> {
            call.journal.connection.progress_handler(1_000, Some(move || budget.interrupt()))?;
            // One WAL frame per dirty page requires no intermediate cache spill.
            // This same verified setting precedes both memory and live writers.
            disable_cache_spill(call.journal)?;
            // Only this fixed ordinary SQL scope may execute the exact audited
            // build-time trigger bodies; no public SQL/native callback escapes.
            set_trusted_schema(call.journal, true)?;
            call.journal.connection.authorizer(Some(local_sql))?;
            crate::backup_image::inspection_deadline::check()?;
            Ok(())
        })();
        if let Err(error) = setup {
            return match call.finish::<()>(Err(error)) {
                Err(error) => Err(error),
                Ok(()) => unreachable!("failed local setup cannot become success"),
            };
        }
        Ok(call)
    }

    fn restore(&mut self) -> Vec<Result<()>> {
        // A failed transaction Drop may leave the actual connection in a
        // transaction. Attempt its real rollback before independent cleanup.
        let rollback = if self.journal.connection.is_autocommit() { Ok(()) } else {
            self.journal.connection.execute_batch("ROLLBACK").map_err(JournalError::from)
        };
        let schema = set_trusted_schema(self.journal, false);
        let authorizer = self.journal.connection.authorizer(Some(restricted)).map_err(JournalError::from);
        let progress = self.journal.connection.progress_handler(0, None::<fn() -> bool>).map_err(JournalError::from);
        let bounded = match self.scope.take() {
            Some(scope) => scope.finish(),
            None => Err(JournalError::Invariant("original Unix local bounded scope already consumed")),
        };
        vec![rollback, schema, authorizer, progress, bounded]
    }

    pub(super) fn finish<T>(mut self, result: Result<T>) -> Result<T> {
        // An explicit terminal attempt is one-shot even when cleanup fails.
        // Its complete typed result must not be replayed/discarded by Drop.
        self.finished = true;
        let cleanup = self.restore();
        finish_journal_result(result, cleanup)
    }
}
impl Drop for LocalCall<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.finished = true;
            // The caller poisons the original before constructing this scope.
            // Cancellation cannot issue success; preserve all typed diagnostics.
            let cleanup = self.restore();
            if let Err(error) = finish_journal_result::<()>(
                Err(JournalError::Invariant("original Unix local call ended without explicit finish")), cleanup,
            ) { let _ = Box::leak(Box::new(error)); }
        }
    }
}

impl OriginalUnixRestoredJournal<'_> {
    /// Prepare complete immutable inputs while the actual target's prior rows
    /// are still exactly audited. Only the actual Backup memory copy is written;
    /// no original SQL write or filesystem creator occurs.
    pub fn prepare_local_commit(
        &mut self,
        expected_root: Option<&SnapshotId>,
        manifest: &Manifest,
        operations: &[Operation],
        timestamp: u64,
    ) -> Result<PreparedOriginalUnixLocalCommit> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        let started = Instant::now();
        if self.retention_control_started {
            return Err(JournalError::Invariant(
                "close and reacquire the control generation before original local preparation",
            ));
        }
        if self.has_interrupted_retirement() { return Err(JournalError::Invariant("dedicated retirement completion required")); }
        if self.poisoned {
            return Err(JournalError::Invariant("original Unix Journal failed mutation retained",
            ));
        }
        self.poisoned = true;
        let result = (|| -> Result<PreparedOriginalUnixLocalCommit> {
        let budget = planner::planning_budget(started, self.bounds)?;
        let mut charge = planner::PlannerCharge::new(self.bounds)?;
        let mut memory = planner_close::PlannerMemory::open()?;
        let planned = budget.with_scope(|| -> Result<_> {
        crate::sql_integer(timestamp)?;
        manifest.validate()?;
        if self.next_local_turn >= 4096
            || manifest.space_id != self.space
            || operations.len() > self.bounds.max_entries
            || manifest.entries.len() > self.bounds.max_entries
        {
            return Err(JournalError::Invariant(
                "bounded original Unix local input scope",
            ));
        }
        for operation in operations {
            self.check_execution()?;
            operation.validate()?;
        }
        let (input, bytes) = crate::backup_image::native_history_persistence::bounded_digest(
            &(expected_root, manifest, operations, timestamp),
            MAX_INPUT_BYTES,
        )?;
        charge.input(bytes)?;
        let prediction = self.plan_local_commit(
            &mut memory, expected_root, manifest, operations, timestamp,
            &mut charge, &budget,
        )?;
        self.require_local_physical(manifest, operations, &prediction.rows)?;
        budget.check()?;
        Ok((prediction, input, bytes))
        });
        // A depleted work scope cannot suppress actual memory cleanup. This
        // terminal precedes binding, input clones, and publishing preparation.
        let (prediction, input, bytes) = memory.finish(planned)?;
        let loan = self
            .io
            .as_ref()
            .ok_or(JournalError::Invariant("actual Unix IO absent"))?
            .session_loan()?;
        let keys = loan
            .observed_keys()?
            .map(|key| (key.device, key.inode, key.uid));
        let before = rows_digest_until(&self.expected)?;
        // Fixed-size identities/digests only; complete potentially large inputs
        // were streamed through the bounded hash before any clone or effect.
        let intent = serde_json::to_vec(&(
            "sync-extend.original-unix-local-intent.v2",
            &self.space,
            keys,
            self.next_local_turn,
            &before,
            input,
            bytes,
            timestamp,
            prediction.retention.intent_digest()?,
        ))?;
        if intent.len() > 4096 {
            return Err(JournalError::Invariant(
                "bounded original Unix local intent",
            ));
        }
        let transition = self.reserve_transition(ordered::OriginalUnixTransitionInput::Local {
            expected: expected_root.cloned(), root: prediction.root.clone(),
            operations: ordered::operation_ranges(operations)?, timestamp,
            retention: Some(prediction.retention.intent_digest()?),
        }, &intent)?;
        let prepared = PreparedOriginalUnixLocalCommit {
            binding: loan.binding()?,
            before,
            turn: self.next_local_turn,
            expected_root: expected_root.cloned(),
            manifest: manifest.clone(),
            operations: operations.to_vec(),
            timestamp,
            intent,
            prediction,
            transition,
        };
        budget.check()?;
        Ok(prepared)
        })();
        if result.is_ok() { self.poisoned = false; }
        result
    }

    /// Consumes the prepared input only after the complete same-parent intent
    /// is durably sealed. Every mutation uses the target's actual live Journal;
    /// the memory preparation writer and all native source rows remain inert.
    pub fn commit_prepared_local(
        &mut self,
        prepared: PreparedOriginalUnixLocalCommit,
        intent: &SealedUnixNativeFile<'_>,
    ) -> Result<SnapshotId> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        let started = Instant::now();
        let committed = (|| -> Result<_> {
        let budget = planner::planning_budget(started, self.bounds)?;
        budget.with_scope(|| -> Result<_> {
        if self.retention_control_started {
            return Err(JournalError::Invariant(
                "original local commit cannot follow retention controls in the same generation",
            ));
        }
        self.verify()?;
        // Every binding/setup/mutation/audit/cleanup failure keeps this gate.
        // Only the full successful terminal below clears it.
        self.poisoned = true;
        let loan = self
            .io
            .as_ref()
            .ok_or(JournalError::Invariant("actual Unix IO absent"))?
            .session_loan()?;
        loan.verify_binding(&prepared.binding)?;
        loan.verify_durable_intent(intent, &prepared.intent)?;
        if prepared.turn != self.next_local_turn || rows_digest_until(&self.expected)? != prepared.before {
            return Err(JournalError::Invariant(
                "original Unix local baseline changed",
            ));
        }
        self.require_local_physical(&prepared.manifest, &prepared.operations, &prepared.prediction.rows,
                )?;
        budget.check()?;
        let call = LocalCall::begin(
            self.journal
                .as_mut()
                .ok_or(JournalError::Invariant("actual Unix Journal absent"))?,
            self.bounds,
        )?;
        let committed = call.journal.commit_local_admitted(
            prepared.expected_root.as_ref(),
            &prepared.manifest,
            &prepared.operations,
            prepared.timestamp,
            None,
            Some(&prepared.prediction.retention),
        );
        let root = call.finish(committed)?;
        let actual = self.audit_rows()?;
        if root != prepared.prediction.root
            || actual != prepared.prediction.rows
            || rows_digest_until(&actual)? != prepared.prediction.digest
        {
            return Err(JournalError::Invariant(
                "actual original ordinary commit differs from complete planning prediction",
            ));
        }
        // Full provenance audit above covers every row. Additionally require
        // byte-for-byte preservation of every family outside the fixed live
        // commit set, including all original source/hold/fresh-writer records.
                let mut protected_actual = actual
            .iter()
            .filter(|row| !mutable_table(row.table()));
                let mut protected_expected = self
                .expected
                .iter()
                .filter(|row| !mutable_table(row.table()));
                let differs = loop {
                    self.check_execution()?;
                    match (protected_actual.next(), protected_expected.next()) {
                        (None, None) => break false,
                        (Some(actual), Some(expected))
                            if actual.fingerprint() == expected.fingerprint() => {}
                        _ => break true,
                    }
                };
                if differs {
            return Err(JournalError::Invariant(
                "original Unix local commit changed protected history",
            ));
        }
        self.io
            .as_ref()
            .expect("same actual IO")
            .session_loan()?
            .verify_durable_intent(intent, &prepared.intent)?;
        budget.check()?;
        self.complete_transition(prepared.transition, &actual)?;
        Ok((root, actual))
        })
        })();
        // Finish the cumulative scope before consuming expected rows or turn.
        match committed {
            Ok((root, actual)) => {
                self.expected = actual;
                self.next_local_turn += 1;
                self.poisoned = false;
                Ok(root)
            }
            Err(error) => { self.poisoned = true; Err(error) }
        }
    }
}

/// Private fields retain the original mutable borrow through the real durable
/// receipt handoff. Descriptive roots and digests alone cannot construct it.
pub struct OriginalUnixCommittedLocal<'owner, 'namespace> {
    pub(super) owner: &'owner mut OriginalUnixRestoredJournal<'namespace>,
    pub(super) root: SnapshotId,
    pub(super) rows: ContentId,
    pub(super) turn: u32,
    pub(super) finished: bool,
}
impl OriginalUnixCommittedLocal<'_, '_> {
    pub fn receipt_bytes(&self) -> Result<&[u8]> {
        self.owner.io.as_ref().ok_or(JournalError::Invariant("committed original IO absent"))?.session_loan()?.verify()?;
        self.owner.completed_transition.as_deref().ok_or(JournalError::Invariant("committed original receipt absent"))
    }
    pub fn finish(mut self, receipt: &SealedUnixNativeFile<'_>) -> Result<super::OriginalUnixJournalObservation> {
        let loan = self.owner.io.as_ref().ok_or(JournalError::Invariant("committed original IO absent"))?.session_loan()?;
        loan.verify_durable_intent(receipt, self.owner.completed_transition.as_deref()
            .ok_or(JournalError::Invariant("committed original receipt absent"))?)?;
        let keys = loan.observed_keys()?;
        if self.owner.poisoned || self.owner.next_local_turn != self.turn { return Err(JournalError::Invariant("committed original terminal failed")); }
        self.owner.completed_transition = None;
        self.finished = true;
        Ok(super::OriginalUnixJournalObservation { keys, root: self.root.clone(), rows: self.rows.clone(), local_turns: self.turn })
    }
}
impl Drop for OriginalUnixCommittedLocal<'_, '_> {
    fn drop(&mut self) {
        if !self.finished { self.owner.poisoned = true; }
    }
}
