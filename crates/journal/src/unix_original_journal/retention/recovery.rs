use super::*;
use crate::native_history_retirement as maintenance;

pub(in crate::unix_original_journal) struct RetirementPrefix {
    pub(super) mapping: Mapping,
    pub(super) release: Option<Release>,
    pub(super) members: BTreeMap<ContentId, (records::NativeKey, records::NativeKey)>,
    pub(in crate::unix_original_journal) completed: BTreeMap<ContentId, maintenance::DisposalRecord>,
    intents: BTreeMap<ContentId, maintenance::DisposalRecord>,
    pub(in crate::unix_original_journal) pruning: Option<(crate::SnapshotPruning, Vec<JournalStoredRow>, Vec<JournalStoredRow>)>,
    pub(in crate::unix_original_journal) retirement: Option<maintenance::RetirementRecord>,
}

impl OriginalUnixRestoredJournal<'_> {
    pub(in crate::unix_original_journal) fn retirement_prefix(
        &self, request: &crate::UnixRetirementRequest, frame: &ContentId, baseline: &ContentId, actual: &[JournalStoredRow],
    ) -> Result<RetirementPrefix> {
        let connection = &self.journal.as_ref().ok_or(invalid("actual retirement recovery Journal absent"))?.connection;
        let mut candidates = records::audit(connection)?.into_iter().filter(|record| &record.mapping.generation_record == frame && &record.mapping.before_rows == baseline);
        let owner = candidates.next().ok_or(invalid("original interrupted retirement mapping absent"))?;
        if candidates.next().is_some() || owner.mapping.retirement_request.as_ref() != Some(request) {
            return Err(invalid("interrupted retirement request differs"));
        }
        let rows = row_map(actual);
        let chain = controls(&rows)?;
        let start = chain.iter().position(|control| &control.before_rows == baseline).ok_or(invalid("interrupted retention control baseline absent"))?;
        let suffix = &chain[start..];
        if suffix.len() != 1 + usize::from(owner.release.is_some()) { return Err(invalid("unexpected interrupted retention controls")); }
        let mut endpoint = baseline.clone();
        for (index, control) in suffix.iter().enumerate() {
            if control.action != ["retain", "release"][index] || control.retention_id != owner.mapping.retention_id
                || control.generation != owner.mapping.generation || &control.generation_record != frame
                || control.before_rows != endpoint || control.members != suffix[0].members || control.control_position.is_none() {
                return Err(invalid("interrupted retention control chain differs"));
            }
            endpoint = control.after_rows(&owner.mapping, owner.release.as_ref())?;
        }
        if owner.release.as_ref().is_some_and(|release| !release.custody_transferred || &release.generation_record != frame) {
            return Err(invalid("interrupted retirement has different release custody"));
        }
        let mut prefix = RetirementPrefix { mapping: owner.mapping, release: owner.release, members: suffix[0].members.clone(), completed: BTreeMap::new(), intents: BTreeMap::new(), pruning: None, retirement: None };
        if local_commit::rows_digest(actual) == endpoint { return Ok(prefix); }
        if prefix.release.is_none() { return Err(invalid("interrupted retention endpoint differs")); }
        let pruning = crate::snapshot_pruning::pruning(connection, &self.space, &request.snapshot)?.ok_or(invalid("interrupted pruning intent absent"))?;
        if pruning.baseline_root != prefix.mapping.root { return Err(invalid("interrupted pruning baseline differs")); }
        let mut after = rows;
        let boundary = maintenance::boundary(connection)?;
        if boundary.revision != 0 {
            let steps = maintenance::steps(connection, 0, boundary.revision)?;
            let suffix: Vec<_> = steps.iter().rev().take_while(|step| &step.generation_record == frame).collect();
            if let Some(retirement) = suffix.last() {
                if retirement.action != "retire" || retirement.transition.before_rows != endpoint { return Err(invalid("interrupted maintenance start differs")); }
                for step in suffix {
                    if local_commit::rows_digest(&super::super::cas_disposal::materialize(&after)?) != step.after_rows()? { return Err(invalid("interrupted maintenance complete rows differ")); }
                    let step_key = ("unix_original_maintenance_steps".into(), vec![step.revision.to_string()]);
                    if after.remove(&step_key) != Some(step.columns()?) { return Err(invalid("interrupted maintenance step differs")); }
                    if step.action == "retire" {
                        let effect = step.transition.inserted.iter().find(|change| change.row.table == "native_history_hold_retirements").ok_or(invalid("interrupted retirement row absent"))?;
                        let cols = after.remove(&(effect.row.table.clone(), effect.row.primary_key.clone())).ok_or(invalid("interrupted retirement effect absent"))?;
                        if cols != effect.row.columns { return Err(invalid("interrupted retirement effect differs")); }
                        let json = cols.iter().find_map(|column| match (&column.value, column.name.as_str()) { (Value::Text(value), "record_json") => Some(value), _ => None }).ok_or(invalid("interrupted retirement payload absent"))?;
                        let record: maintenance::RetirementRecord = serde_json::from_str(json)?;
                        if record.mapping != prefix.mapping || Some(&record.release) != prefix.release.as_ref() || record.pruning != pruning { return Err(invalid("interrupted retirement binding differs")); }
                        prefix.retirement = Some(record);
                    } else {
                        for effect in &step.transition.inserted {
                            if effect.row.table != "unix_original_cas_disposals" || after.remove(&(effect.row.table.clone(), effect.row.primary_key.clone())) != Some(effect.row.columns.clone()) { return Err(invalid("interrupted disposal effect differs")); }
                            if matches!(step.action.as_str(), "gc_complete" | "gc_intent") {
                                let json = effect.row.columns.iter().find_map(|column| match (&column.value, column.name.as_str()) { (Value::Text(value), "record_json") => Some(value), _ => None }).ok_or(invalid("completed disposal payload absent"))?;
                                let record: maintenance::DisposalRecord = serde_json::from_str(json)?;
                                let (set, stage) = if step.action == "gc_complete" { (&mut prefix.completed, "complete") } else { (&mut prefix.intents, "intent") };
                                if record.retirement != step.retirement || record.stage != stage || set.insert(record.content.clone(), record).is_some() { return Err(invalid("interrupted disposal record differs")); }
                            }
                        }
                        if !step.transition.removed.is_empty() { return Err(invalid("unexpected interrupted disposal removal")); }
                    }
                }
            }
        }
        if !prefix.intents.is_empty() || !prefix.completed.is_empty() {
            let hash = prefix.retirement.as_ref().ok_or(invalid("completed disposal retirement absent"))?.digest()?;
            for record in prefix.completed.values().chain(prefix.intents.values()) {
                if record.retirement != hash || prefix.members.get(&record.content) != Some(&(record.original, record.parent)) || prefix.mapping.pins.get(&record.content) != Some(&record.bytes) { return Err(invalid("completed disposal owner differs")); }
            }
        }
        let mut before = after.clone();
        let source = crate::backup_image::native_history_persistence::inspect_source(connection, &prefix.mapping.source)?;
        for row in source.rows().iter().filter(|row| row.table() == "snapshot_objects" && row.primary_key().first().is_some_and(|id| id == request.snapshot.as_str())) {
            if before.insert((row.table().into(), row.primary_key().to_vec()), row.columns().to_vec()).is_some() { return Err(invalid("interrupted pruned object still present")); }
        }
        before.remove(&("snapshot_prunings".into(), vec![request.snapshot.to_string()]));
        let clock = ("deletion_retention_clock".into(), vec![self.space.to_string()]);
        before.remove(&clock);
        if let Some(columns) = &prefix.mapping.retirement_clock { before.insert(clock, columns.clone()); }
        let before = super::super::cas_disposal::materialize(&before)?;
        if local_commit::rows_digest(&before) != endpoint { return Err(invalid("interrupted pruning changes unrelated complete rows")); }
        prefix.pruning = Some((pruning, before, super::super::cas_disposal::materialize(&after)?));
        Ok(prefix)
    }

    pub fn recovered_completed_cas(&self, content: &ContentId, bytes: u64, original: (u64,u64,u32), parent: (u64,u64,u32)) -> Result<bool> {
        self.check_execution()?;
        let Some(record) = self.recovery.as_ref().and_then(|prefix| prefix.completed.get(content)) else { return Ok(false); };
        if u64::from(record.bytes) != bytes || record.original != original || record.parent != parent { return Err(invalid("completed CAS predecessor differs")); }
        Ok(true)
    }

    pub fn recovered_quarantine_name(&self, content: &ContentId, bytes: u64, original: (u64,u64,u32), parent: (u64,u64,u32)) -> Result<String> {
        self.check_execution()?;
        let record = self.recovery.as_ref().and_then(|prefix| prefix.intents.get(content)).ok_or(invalid("matching interrupted CAS intent absent"))?;
        if u64::from(record.bytes) != bytes || record.original != original || record.parent != parent { return Err(invalid("interrupted CAS original differs")); }
        Ok(OriginalUnixCasDisposalMember::quarantine_name(content.as_str(), record.retirement.as_str())?)
    }

    pub fn recover_quarantined_cas(&self, data: &OriginalUnixNativeRoot<'_>, member: &ObservedUnixNativeFile<'_>, content: &ContentId) -> Result<()> {
        self.check_execution()?;
        let prefix = self.recovery.as_ref().ok_or(invalid("interrupted CAS request absent"))?;
        let record = prefix.intents.get(content).ok_or(invalid("verified CAS intent absent"))?;
        if u64::from(record.bytes) != member.bytes()? || record.original != key(member.key()?) || record.parent != key(member.parent_key()?) { return Err(invalid("actual CAS quarantine identity differs")); }
        let connection = &self.journal.as_ref().ok_or(invalid("actual recovery Journal absent"))?.connection;
        if super::super::cas_disposal::protected(connection, content)? { return Err(invalid("quarantined CAS became protected")); }
        let loan = self.io.as_ref().ok_or(invalid("original recovery IO absent"))?.session_loan()?;
        member.recover_cas_quarantine(&loan, data, content.as_str(), record.retirement.as_str(), prefix.completed.contains_key(content))?;
        self.check_execution()
    }
}
