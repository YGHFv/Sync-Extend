//! Same-original preparation and consuming retirement of one exact immutable
//! snapshot source hold. The actual Journal, member custody and original budget
//! remain together through append-only evidence, disposal and explicit cleanup.
use super::*;
use crate::backup_image::native_history_persistence::{self, PersistedNativeHistorySource};
use crate::unix_recovered_retention::{UnixRecoveredRetentionMapping as Mapping,
    UnixRecoveredRetentionRelease as Release};
use crate::{JournalStorageColumnValue as Value, SnapshotPruning};
use sync_extend_core_model::ContentId;
use serde::Serialize;
use std::collections::BTreeMap;

fn invalid(message: &'static str) -> JournalError { JournalError::Invariant(message) }
fn text<'a>(row: &'a JournalStoredRow, column: &str) -> Result<&'a str> {
    match row.columns().iter().find(|value| value.name == column).map(|value| &value.value) {
        Some(Value::Text(value)) => Ok(value),
        _ => Err(invalid("exact source retirement typed text column absent")),
    }
}

/// An inert selection remains bound to the actual owner below. It cannot be
/// serialized, cloned or supplied by the caller as a retirement authority.
pub(super) struct ExactSourceHold {
    pub(super) source: PersistedNativeHistorySource,
    pub(super) ordinal: usize,
    mapping: Mapping,
    release: Release,
    pruning_transition: PruningTransition,
    pruning_transition_digest: ContentId,
    pruning_transition_bytes: u64,
}

/// Exact values of every changed row, alongside the complete unchanged-row
/// commitment sequence. This is data retained by the actual producer; no
/// serialized instance can recreate its Journal or native member authority.
#[derive(Serialize)]
struct TransitionRow {
    table: String,
    primary_key: Vec<String>,
    columns: Vec<crate::JournalStorageColumn>,
    logical_bytes: u64,
    fingerprint: ContentId,
}
impl TransitionRow {
    fn capture(row: &JournalStoredRow) -> Self {
        Self { table: row.table().into(), primary_key: row.primary_key().to_vec(), columns: row.columns().to_vec(),
            logical_bytes: row.logical_bytes(), fingerprint: row.fingerprint().clone() }
    }
}
#[derive(Serialize)]
struct PositionedTransitionRow { position: u32, row: TransitionRow }
#[derive(Serialize)]
struct PruningTransition {
    version: u32,
    action: &'static str,
    pruning: SnapshotPruning,
    before_rows: ContentId,
    after_rows: ContentId,
    before_fingerprints: Vec<ContentId>,
    after_fingerprints: Vec<ContentId>,
    removed: Vec<PositionedTransitionRow>,
    inserted: Vec<PositionedTransitionRow>,
}
fn pruning_transition(pruning: &PrunedOriginalUnixSnapshot<'_>, budget: &crate::OriginalStorageControlBudget) -> Result<PruningTransition> {
    type RowKey = (String, Vec<String>);
    let key = |row: &JournalStoredRow| -> RowKey { (row.table().into(), row.primary_key().to_vec()) };
    let before: BTreeMap<_, _> = pruning.before.iter().map(|row| (key(row), row)).collect();
    let after: BTreeMap<_, _> = pruning.after.iter().map(|row| (key(row), row)).collect();
    if before.len() != pruning.before.len() || after.len() != pruning.after.len() {
        return Err(invalid("maintenance transition complete row keys are not unique"));
    }
    let target = pruning.pruning.snapshot_id.as_str();
    let space = pruning.pruning.space_id.as_str();
    let exact_key = |row: &JournalStoredRow, value: &str| row.primary_key().len() == 1 && row.primary_key()[0] == value;
    let mut removed = Vec::new(); let mut inserted = Vec::new();
    for (position, row) in pruning.before.iter().enumerate() {
        budget.check()?;
        let next = after.get(&key(row));
        if next.is_some_and(|next| *next == row) { continue; }
        let permitted = match row.table() {
            "snapshot_objects" => row.primary_key().first().map(String::as_str) == Some(target) && next.is_none(),
            "deletion_retention_clock" => exact_key(row, space) && next.is_some(),
            _ => false,
        };
        if !permitted { return Err(invalid("maintenance pruning removed or rewrote unrelated complete row")); }
        removed.push(PositionedTransitionRow {
            position: u32::try_from(position).map_err(|_| invalid("maintenance before row position overflow"))?,
            row: TransitionRow::capture(row),
        });
    }
    let mut pruning_rows = 0usize;
    for (position, row) in pruning.after.iter().enumerate() {
        budget.check()?;
        let prior = before.get(&key(row));
        if prior.is_some_and(|prior| *prior == row) { continue; }
        let permitted = match row.table() {
            "snapshot_prunings" => {
                pruning_rows += 1;
                exact_key(row, target) && prior.is_none()
                    && text(row, "space_id")? == space
                    && text(row, "baseline_root")? == pruning.pruning.baseline_root.as_str()
                    && text(row, "intent")? == serde_json::to_string(&pruning.pruning)?
                    && text(row, "intent_hash")? == ContentId::hash(serde_json::to_string(&pruning.pruning)?.as_bytes()).as_str()
            },
            "deletion_retention_clock" => exact_key(row, space),
            _ => false,
        };
        if !permitted { return Err(invalid("maintenance pruning inserted or rewrote unrelated complete row")); }
        inserted.push(PositionedTransitionRow {
            position: u32::try_from(position).map_err(|_| invalid("maintenance after row position overflow"))?,
            row: TransitionRow::capture(row),
        });
    }
    if pruning_rows != 1 { return Err(invalid("maintenance pruning requires exactly one new actual intent row")); }
    let before_fingerprints = pruning.before.iter().map(|row| row.fingerprint().clone()).collect::<Vec<_>>();
    let after_fingerprints = pruning.after.iter().map(|row| row.fingerprint().clone()).collect::<Vec<_>>();
    let before_rows = local_commit::rows_digest(&pruning.before);
    let after_rows = local_commit::rows_digest(&pruning.after);
    if crate::unix_recovered_retention::fingerprints_digest(&before_fingerprints) != before_rows
        || crate::unix_recovered_retention::fingerprints_digest(&after_fingerprints) != after_rows {
        return Err(invalid("maintenance pruning complete row ordering differs"));
    }
    Ok(PruningTransition { version: 1, action: "snapshot_pruned", pruning: pruning.pruning.clone(),
        before_rows, after_rows, before_fingerprints, after_fingerprints, removed, inserted })
}

/// Consumes the actual pruning terminal, not its path/row/digest/close report.
/// Both complete pruning row sets, the same live Journal and the unique
/// transferred original FDs remain inside `pruning` until a real close.
pub struct PreparedOriginalUnixSourceRetirement<'n> {
    pub(super) pruning: Option<PrunedOriginalUnixSnapshot<'n>>,
    pub(super) budget: Option<crate::OriginalStorageControlBudget>,
    pub(super) exact: Option<ExactSourceHold>,
}
impl<'n> PreparedOriginalUnixSourceRetirement<'n> {
    /// Retain this actual opaque producer after a parent resource precondition
    /// fails; no writer retry or replacement budget is issued here.
    pub fn retire_precondition_failure(mut self,error:JournalError)->OriginalUnixSourceRetirementFailure<'n>{
        OriginalUnixSourceRetirementFailure{error,later_errors:Vec::new(),pruning:self.pruning.take(),budget:self.budget.take(),exact:self.exact.take(),close:None,actual_closed_descriptors:0}
    }

    pub fn source_digest(&self) -> &ContentId { self.exact.as_ref().expect("actual exact source retained").source.source_digest() }
    pub fn hold_ordinal(&self) -> usize { self.exact.as_ref().expect("actual exact source retained").ordinal }
    pub fn original_hold_digest(&self) -> &ContentId {
        self.exact.as_ref().expect("actual exact source retained").source.owners()[self.exact.as_ref().expect("actual exact source retained").ordinal].digest()
    }
    pub fn pruning_transition_digest(&self) -> &ContentId { &self.exact.as_ref().expect("actual exact source retained").pruning_transition_digest }
    pub fn pruning_transition_bytes(&self) -> u64 { self.exact.as_ref().expect("actual exact source retained").pruning_transition_bytes }
    pub fn pruning(&self) -> &SnapshotPruning {
        self.pruning.as_ref().expect("actual same-Journal pruning owner retained").pruning()
    }
    /// Close the original children without consuming the retirement writer.
    /// Preparation alone leaves every immutable hold effective.
    pub fn close_retaining(mut self) -> std::result::Result<
        ClosedOriginalUnixSnapshotPruning, OriginalUnixSnapshotPruningFailure<'n>,
    > {
        let mut pruning=self.pruning.take().expect("same actual pruning terminal");
        if let Some(original)=pruning.original.as_ref(){pruning.after=original.expected.clone();}
        pruning.close_retaining()
    }
}
impl Drop for PreparedOriginalUnixSourceRetirement<'_> {
    fn drop(&mut self) {
        if let Some(pruning) = self.pruning.take() { let _ = Box::leak(Box::new(pruning)); }
    }
}

pub struct OriginalUnixSourceRetirementFailure<'n> {
    pub error: JournalError,
    pub later_errors: Vec<JournalError>,
    pruning: Option<PrunedOriginalUnixSnapshot<'n>>,
    budget: Option<crate::OriginalStorageControlBudget>,
    exact: Option<ExactSourceHold>,
    close: Option<OriginalUnixSnapshotPruningFailure<'n>>,
    actual_closed_descriptors: usize,
}
impl std::fmt::Debug for OriginalUnixSourceRetirementFailure<'_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("OriginalUnixSourceRetirementFailure")
            .field("error", &self.error).field("later_errors", &self.later_errors)
            .field("has_retained_originals", &self.has_retained_originals()).finish()
    }
}
impl OriginalUnixSourceRetirementFailure<'_> {
    pub fn into_error_pair(mut self) -> (JournalError, Self) {
        let first = std::mem::replace(&mut self.error, invalid("shared source retirement error retained"));
        let later = std::mem::take(&mut self.later_errors);
        let error = std::sync::Arc::new(if later.is_empty() { first }
            else { JournalError::Terminal { first: Box::new(first), later } });
        self.error = JournalError::SharedOriginal(std::sync::Arc::clone(&error));
        (JournalError::SharedOriginal(error), self)
    }
    pub fn has_retained_originals(&self) -> bool {
        self.pruning.is_some() || self.close.as_ref().is_some_and(OriginalUnixSnapshotPruningFailure::has_retained_originals)
    }
    pub fn actual_closed_descriptors(&self) -> usize {
        self.actual_closed_descriptors + self.close.as_ref().map_or(0, OriginalUnixSnapshotPruningFailure::actual_closed_descriptors)
    }
    /// Retry only this same actual pruning terminal and its original meter.
    /// A later successful audit does not erase or publish past failure as Ok.
    pub fn retry_preparation(mut self) -> Self {
        if let (Some(pruning), Some(budget)) = (self.pruning.as_mut(), self.budget.as_ref()) {
            match budget.with_scope(|| select_exact(pruning, budget)) {
                Ok(exact) => { self.exact = Some(exact); },
                Err(error) => self.later_errors.push(error),
            }
        }
        self
    }
    pub fn close_remaining(mut self) -> Self {
        if let Some(pruning) = self.pruning.take() {
            match pruning.close_retaining() {
                Ok(closed) => self.actual_closed_descriptors += closed.actual_closed_descriptors(),
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    self.later_errors.push(error); self.close = Some(failure);
                },
            }
        } else if let Some(close) = self.close.take() { self.close = Some(close.close_remaining()); }
        self
    }
}
impl Drop for OriginalUnixSourceRetirementFailure<'_> {
    fn drop(&mut self) {
        if let Some(pruning) = self.pruning.take() { let _ = Box::leak(Box::new(pruning)); }
        if let Some(close) = self.close.take() { let _ = Box::leak(Box::new(close)); }
    }
}

impl<'n> PrunedOriginalUnixSnapshot<'n> {
    pub fn prepare_exact_source_hold_retirement(mut self) -> std::result::Result<
        PreparedOriginalUnixSourceRetirement<'n>, OriginalUnixSourceRetirementFailure<'n>,
    > {
        let budget = match self.original.as_ref().ok_or(invalid("source retirement original Journal absent"))
            .and_then(OriginalUnixRestoredJournal::original_retention_control_budget) {
            Ok(budget) => budget,
            Err(error) => return Err(OriginalUnixSourceRetirementFailure { error, later_errors: Vec::new(),
                pruning: Some(self), budget: None, exact: None, close: None, actual_closed_descriptors: 0 }),
        };
        match budget.with_scope(|| select_exact(&mut self, &budget)) {
            Ok(exact) => Ok(PreparedOriginalUnixSourceRetirement { pruning: Some(self), budget: Some(budget), exact: Some(exact) }),
            Err(error) => Err(OriginalUnixSourceRetirementFailure { error, later_errors: Vec::new(),
                pruning: Some(self), budget: Some(budget), exact: None, close: None, actual_closed_descriptors: 0 }),
        }
    }
}

fn select_exact(pruning: &mut PrunedOriginalUnixSnapshot<'_>, budget: &crate::OriginalStorageControlBudget) -> Result<ExactSourceHold> {
    budget.check()?;
    let pruning_transition = pruning_transition(pruning, budget)?;
    let original = pruning.original.as_mut().ok_or(invalid("source retirement actual Journal absent"))?;
    // This audits the complete current catalog and every full row, including
    // all original image/hold/row/object values and unrelated source owners.
    original.verify_rows()?;
    let recovered = original.recovery.as_ref().and_then(|prefix| prefix.retirement.as_ref());
    if (recovered.is_none() && original.expected != pruning.after) || pruning.before.is_empty() || pruning.after.is_empty() {
        return Err(invalid("source retirement actual pruning complete rows differ"));
    }
    let immutable_before: Vec<_> = pruning.before.iter().filter(|row| row.table().starts_with("native_history_")).collect();
    let immutable_after: Vec<_> = pruning.after.iter().filter(|row| row.table().starts_with("native_history_")).collect();
    if immutable_before != immutable_after {
        return Err(invalid("source retirement original immutable rows changed during pruning"));
    }
    let history = pruning.history.as_ref().ok_or(invalid("source retirement same history token absent"))?;
    let loan = original.io.as_ref().ok_or(invalid("source retirement original IO absent"))?.session_loan()?;
    history.verify_snapshot_pruning_custody(&loan)?;
    let (mapping, release) = history.source_retirement_binding()?;
    drop(loan);
    if mapping.space != pruning.pruning.space_id || mapping.root != pruning.pruning.baseline_root {
        return Err(invalid("source retirement pruning/generation root differs"));
    }
    let bounds = original.bounds;
    let (pruning_transition_digest, pruning_transition_bytes) = native_history_persistence::bounded_digest(
        &pruning_transition, bounds.capacity.max_logical_bytes,
    )?;
    let space = original.space.clone();
    let call = local_commit::LocalCall::begin(original.journal.as_mut()
        .ok_or(invalid("source retirement original Journal closed"))?, bounds)?;
    let checked = (|| -> Result<ExactSourceHold> {
        let connection = &call.journal.connection;
        let tx = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
        let phase = crate::backup_image::snapshot_phase::SnapshotReadPhase::begin(&tx)?;
        let view = JournalReadView { connection, dav_read_charge_cache: None };
        let actual = view.audit_original_provenance_capacity(&space, bounds.max_entries, bounds.capacity)?;
        if actual.rows != original.expected {
            return Err(invalid("source retirement IMMEDIATE complete baseline differs"));
        }
        if crate::snapshot_pruning::pruning(connection, &space, &pruning.pruning.snapshot_id)?.as_ref() != Some(&pruning.pruning) {
            return Err(invalid("source retirement actual pruning intent differs"));
        }
        crate::snapshot_pruning::require_pruning_protections(
            call.journal, &pruning.pruning, pruning.minimum_days, bounds.capacity.max_rows as usize, true,
        )?;
        let records = crate::unix_recovered_retention::audit(connection)?;
        if let Some(record) = recovered {
            record.verify(connection)?;
            if record.mapping != mapping || record.release != release || record.pruning != pruning.pruning
                || record.pruning_transition != crate::native_history_retirement::RowTransition::capture(&pruning.before, &pruning.after)? {
                return Err(invalid("recovered retired source witness differs"));
            }
        }
        if !records.iter().any(|record| record.mapping == mapping && record.release.as_ref() == Some(&release)) {
            return Err(invalid("source retirement exact released v3 mapping differs"));
        }
        let source = native_history_persistence::inspect_source(connection, &mapping.source)?;
        if source.space() != &space || source.source_image_digest() != &mapping.source_image
            || source.source_catalog_digest() != &mapping.source_catalog || source.source_rows_digest() != &mapping.source_rows {
            return Err(invalid("source retirement exact original source image binding differs"));
        }
        let mut anchors = source.rows().iter().filter(|row| row.table() == "snapshots")
            .filter_map(|row| match (text(row, "snapshot_id"), text(row, "space_id")) {
                (Ok(id), Ok(owner_space)) if id == pruning.pruning.snapshot_id.as_str() && owner_space == space.as_str() => Some(row),
                _ => None,
            });
        let anchor = anchors.next().ok_or(invalid("source retirement exact original snapshot anchor absent"))?;
        if anchors.next().is_some() { return Err(invalid("source retirement original snapshot anchor ambiguous")); }
        let mut matches = source.owners().iter().enumerate().filter(|(_, hold)|
            hold.family() == "snapshot_retention" && hold.anchor_table() == "snapshots"
                && hold.anchor_key() == anchor.primary_key());
        let (ordinal, hold) = matches.next().ok_or(invalid("source retirement exact snapshot hold absent"))?;
        if matches.next().is_some() { return Err(invalid("source retirement exact snapshot hold ambiguous")); }
        for object in hold.objects() {
            budget.check()?;
            if object.kind().is_cas_object() && mapping.pins.get(object.content_id()).copied().map(u64::from) != Some(object.length()) {
                return Err(invalid("source retirement hold lacks same original CAS custody"));
            }
        }
        // The complete immutable ownership audit above retains nested/other
        // sources and the separate snapshot_prunings anchor as independent.
        // No query subtracts any of them or filters the historical accounting.
        let after = view.audit_original_provenance_capacity(&space, bounds.max_entries, bounds.capacity)?;
        if after.rows != actual.rows { return Err(invalid("source retirement preflight changed complete rows")); }
        phase.finish()?;
        budget.check()?;
        tx.commit()?;
        Ok(ExactSourceHold { source, ordinal, mapping, release, pruning_transition,
            pruning_transition_digest, pruning_transition_bytes })
    })();
    let exact = call.finish(checked)?;
    let loan = original.io.as_ref().ok_or(invalid("source retirement original IO closed after audit"))?.session_loan()?;
    history.verify_snapshot_pruning_custody(&loan)?;
    budget.check()?;
    Ok(exact)
}


/// Actual committed retirement, retaining the same Journal and every original
/// transferred CAS member. Descriptive rows never construct this value.
pub struct RetiredOriginalUnixSnapshot<'n> {
    pub(super) prepared: Option<PreparedOriginalUnixSourceRetirement<'n>>,
    pub(super) record: crate::native_history_retirement::RetirementRecord,
    digest: ContentId,
}
impl<'n> PreparedOriginalUnixSourceRetirement<'n> {
    /// Consume this exact native producer. No caller can supply a retirement
    /// row, a replacement Journal, or an enlarged observation budget.
    pub fn retire_exact_source_hold(mut self) -> std::result::Result<RetiredOriginalUnixSnapshot<'n>,OriginalUnixSourceRetirementFailure<'n>> {
        let result=(|| -> Result<_> {
            let budget=self.budget.as_ref().ok_or(invalid("actual source retirement budget absent"))?;
            budget.with_scope(|| -> Result<_> {
                budget.check()?;
                let pruning=self.pruning.as_mut().ok_or(invalid("actual pruning source absent"))?;
                let exact=self.exact.as_ref().ok_or(invalid("verified source selection absent"))?;
                if let Some(record) = pruning.original.as_ref().and_then(|original| original.recovery.as_ref()).and_then(|prefix| prefix.retirement.as_ref()) {
                    let digest=record.digest()?;
                    return Ok((record.clone(),digest));
                }
                let record=crate::native_history_retirement::RetirementRecord{
                    version:1,source:exact.source.source_digest().clone(),ordinal:u32::try_from(exact.ordinal).map_err(|_|invalid("source hold ordinal overflow"))?,
                    hold:exact.source.owners()[exact.ordinal].digest().clone(),source_image:exact.source.source_image_digest().clone(),
                    source_catalog:exact.source.source_catalog_digest().clone(),source_rows:exact.source.source_rows_digest().clone(),
                    anchor:exact.source.owners()[exact.ordinal].anchor_key().to_vec(),mapping:exact.mapping.clone(),release:exact.release.clone(),
                    pruning:pruning.pruning.clone(),pruning_transition:crate::native_history_retirement::RowTransition::capture(&pruning.before,&pruning.after)?,
                    observed_at_ms:u64::try_from(crate::deletion_retention::local_now_ms()?).map_err(|_|invalid("actual retirement system clock unavailable"))?,
                };
                let original=pruning.original.as_mut().ok_or(invalid("actual source retirement Journal absent"))?;
                let history=pruning.history.as_ref().ok_or(invalid("actual source retirement members absent"))?;
                original.io.as_ref().ok_or(invalid("actual source retirement IO absent"))?.session_loan()?.verify_binding(history.original_binding())?;
                let mut effects=crate::unix_recovered_retention::RetentionRows::new();
                let columns=crate::native_history_retirement::retirement_columns(&record)?;
                effects.insert(("native_history_hold_retirements".into(),vec![record.source.to_string(),record.ordinal.to_string()]),columns);
                let digest = record.digest()?;
                original.append_original_maintenance(&record,"retire",effects,Some(&pruning.before),budget)?;
                budget.check()?;
                Ok((record, digest))
            })
        })();
        match result {
            Ok((record, digest))=>Ok(RetiredOriginalUnixSnapshot{prepared:Some(self), record, digest}),
            Err(error)=>Err(OriginalUnixSourceRetirementFailure{error,later_errors:Vec::new(),pruning:self.pruning.take(),budget:self.budget.take(),
                exact:self.exact.take(),close:None,actual_closed_descriptors:0}),
        }
    }
}
impl<'n> RetiredOriginalUnixSnapshot<'n>{
    pub fn retirement_digest(&self)->&ContentId{&self.digest}
    pub fn source_digest(&self)->&ContentId{&self.record.source}
    pub fn hold_ordinal(&self)->u32{self.record.ordinal}
    pub fn close_retaining(mut self)->std::result::Result<ClosedOriginalUnixSnapshotPruning,OriginalUnixSnapshotPruningFailure<'n>>{
        self.prepared.take().expect("same original retirement owner").close_retaining()
    }
}
impl Drop for RetiredOriginalUnixSnapshot<'_>{fn drop(&mut self){if let Some(prepared)=self.prepared.take(){let _=Box::leak(Box::new(prepared));}}}
