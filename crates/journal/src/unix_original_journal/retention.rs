//! Native custody for one explicitly retained original generation. Persisted
//! rows describe this custody; only these actual objects can finish its loan.
use super::*;
mod recovery;
pub(super) use recovery::RetirementPrefix;
use crate::unix_recovered_retention::{self as records, UnixRecoveredRetentionControl as Control,
    UnixRecoveredRetentionMapping as Mapping, UnixRecoveredRetentionRelease as Release};
use crate::{JournalStorageColumn, JournalStorageColumnValue as Value};
use serde::{Deserialize, Serialize};
use rusqlite::params;
use std::collections::{BTreeMap, BTreeSet};
use sync_extend_core_model::{ContentId, EntryId, SnapshotId};
use sync_extend_platform_fs::{ObservedUnixNativeFile, OriginalUnixNativeRoot, OriginalUnixCasDisposalMember,
    OriginalUnixSqliteSessionBinding, OriginalUnixSqliteSessionLoan, SealedUnixNativeFile,
    UnixOriginalResourceCloseFailure, UnixOriginalCloseAttempt};

/// Both variants contain the actual original owner, never a descriptor number.
pub enum OriginalUnixRetainedMember<'n> {
    Observed(ObservedUnixNativeFile<'n>),
    Created(SealedUnixNativeFile<'n>),
}
impl OriginalUnixRetainedMember<'_> {
    pub fn verify(&self) -> std::io::Result<()> {
        match self { Self::Observed(f) => f.verify(), Self::Created(f) => f.verify() }
    }
    fn inspect(&self, loan: &OriginalUnixSqliteSessionLoan<'_, '_>, data: &OriginalUnixNativeRoot<'_>,
        path: &str) -> Result<(Vec<u8>, records::NativeKey, records::NativeKey)> {
        let (bytes, member, parent) = match self {
            Self::Observed(f) => { loan.verify_retention_member(data, f, path)?;
                (f.read_bounded()?, f.key()?, f.parent_key()?) },
            Self::Created(f) => { loan.verify_retention_creator(data, f, path)?;
                (f.read_retention_member()?, f.key()?, f.parent_key()?) },
        };
        Ok((bytes, key(member), key(parent)))
    }
    pub fn close_retaining(self) -> std::result::Result<ClosedUnixOriginalResources, UnixOriginalResourceCloseFailure> {
        match self { Self::Observed(f) => f.close_retaining(), Self::Created(f) => f.close_retaining() }
    }
}
fn key(k: sync_extend_platform_fs::UnixProtectedArtifactKey) -> records::NativeKey { (k.device, k.inode, k.uid) }
fn invalid(message: &'static str) -> JournalError { JournalError::Invariant(message) }
fn zero(value: &u32) -> bool { *value == 0 }

/// Descriptive chain endpoint. It has no constructor for native custody.
#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub struct OriginalUnixRetentionBoundary {
    pub revision: u32,
    pub head: Option<ContentId>,
    pub basis: Option<ContentId>,
    pub gc: Option<ContentId>,
}

/// Non-Clone/non-serde and created only by a complete same-session native audit.
/// A failed close remains here with its original first/later error and prefix.
pub struct OriginalUnixHistoryRetention<'n> {
    binding: OriginalUnixSqliteSessionBinding,
    generation: u32,
    generation_record: ContentId,
    mapping: Mapping,
    member_keys: BTreeMap<ContentId, (records::NativeKey, records::NativeKey)>,
    members: BTreeMap<ContentId, OriginalUnixRetainedMember<'n>>,
    disposal_members: BTreeMap<ContentId, OriginalUnixCasDisposalMember<'n>>,
    completed: BTreeSet<ContentId>,
    closed: BTreeMap<ContentId, ClosedUnixOriginalResources>,
    failures: BTreeMap<ContentId, UnixOriginalResourceCloseFailure>,
    active: bool,
    released: bool,
    release: Option<Release>,
    pending_transfer: Option<PendingOriginalHistoryTransfer>,
    transfer_cleanup_started: bool,
}
struct PendingOriginalHistoryTransfer {
    budget: Option<crate::OriginalStorageControlBudget>,
    before: Vec<JournalStoredRow>,
    effect: Option<(String, String, Control, Rows)>,
    committed: bool,
    first_error: Option<std::sync::Arc<JournalError>>,
    later_errors: Vec<std::sync::Arc<JournalError>>,
}
impl PendingOriginalHistoryTransfer {
    fn finish_attempt(&mut self, result: Result<()>) -> Result<()> {
        if let Err(error) = result {
            let error = std::sync::Arc::new(error);
            if self.first_error.is_none() { self.first_error = Some(error); }
            else { self.later_errors.push(error); }
        }
        match &self.first_error {
            None => Ok(()),
            Some(first) if self.later_errors.is_empty() => Err(JournalError::SharedOriginal(std::sync::Arc::clone(first))),
            Some(first) => Err(JournalError::Terminal {
                first: Box::new(JournalError::SharedOriginal(std::sync::Arc::clone(first))),
                later: self.later_errors.iter().map(|error| JournalError::SharedOriginal(std::sync::Arc::clone(error))).collect(),
            }),
        }
    }
}

impl<'n> OriginalUnixHistoryRetention<'n> {
    pub(super) fn original_binding(&self)->&OriginalUnixSqliteSessionBinding{ &self.binding }
    pub(super) fn disposal_members_mut(&mut self)->&mut BTreeMap<ContentId,OriginalUnixCasDisposalMember<'n>>{ &mut self.disposal_members }

    pub(super) fn verify_snapshot_pruning_custody(
        &self, loan: &OriginalUnixSqliteSessionLoan<'_, '_>,
    ) -> Result<()> {
        loan.verify_binding(&self.binding)?;
        if self.active || !self.released || self.release.is_none()
            || !self.members.is_empty() || !self.failures.is_empty()
        {
            return Err(invalid("snapshot pruning needs this same Journal's actual released member custody"));
        }
        if self.has_transferred_disposal_custody() {
            if !self.closed.is_empty() || self.disposal_members.keys().ne(self.mapping.pins.keys().filter(|id| !self.completed.contains(*id))) {
                return Err(invalid("snapshot pruning transferred original member coverage differs"));
            }
            for member in self.disposal_members.values() { member.verify_named(loan)?; }
        } else if !self.disposal_members.is_empty() || self.closed.keys().ne(self.mapping.pins.keys())
            || self.closed.values().any(|closed| closed.actual_closed_descriptors() == 0)
        { return Err(invalid("snapshot pruning actual closed member coverage differs")); }
        Ok(())
    }
    pub(super) fn snapshot_pruning_mapping(&self) -> &Mapping { &self.mapping }
    pub(super) fn source_retirement_binding(&self) -> Result<(Mapping, Release)> {
        if self.transfer_cleanup_started || self.pending_transfer.is_some() || !self.has_transferred_disposal_custody()
            || self.active || !self.released || !self.members.is_empty()
            || !self.closed.is_empty() || !self.failures.is_empty()
            || self.disposal_members.keys().ne(self.mapping.pins.keys().filter(|id| !self.completed.contains(*id)))
        { return Err(invalid("source retirement requires same actual released v3 disposal owner")); }
        Ok((self.mapping.clone(), self.release.as_ref().expect("validated v3 release retained").clone()))
    }
    pub fn retention_id(&self) -> &EntryId { &self.mapping.retention_id }
    pub fn mapping_digest(&self) -> Result<ContentId> { self.mapping.digest() }
    pub fn pin_count(&self) -> usize { self.mapping.pins.len() }
    pub fn is_active(&self) -> bool { self.active }
    pub fn verify_members(&self) -> Result<()> {
        if !self.failures.is_empty() || (!self.closed.is_empty() && !self.released) {
            return Err(invalid("retained Unix member close is incomplete or uncertain"));
        }
        for member in self.members.values() { member.verify()?; }
        for member in self.disposal_members.values() { member.verify_retained()?; }
        Ok(())
    }
    pub fn is_released(&self) -> bool { self.released }
    pub fn transfer_cleanup_started(&self) -> bool { self.transfer_cleanup_started }
    /// Close actual retained children after a failed v3 attempt without
    /// manufacturing a release. Any committed active pin stays active in SQL.
    /// No time/VM budget is needed to drain original native resources.
    pub fn close_failed_transfer_members(&mut self) -> Result<()> {
        self.transfer_cleanup_started = true;
        let mut first = None;
        let mut later = Vec::new();
        for (id, member) in std::mem::take(&mut self.members) {
            match member.close_retaining() {
                Ok(closed) => { self.closed.insert(id, closed); },
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    push_journal_error(&mut first, &mut later, error.into());
                    self.failures.insert(id, failure);
                },
            }
        }
        if let Err(error) = self.close_transferred_members() {
            push_journal_error(&mut first, &mut later, error);
        }
        match terminal_journal_error(first, later) { Some(error) => Err(error), None => Ok(()) }
    }
    pub fn has_transferred_disposal_custody(&self) -> bool {
        self.release.as_ref().is_some_and(|release| release.custody_transferred)
    }
    /// Close these same transferred originals before the Journal/parent loan.
    /// A failure is retained even when a subsequent close finishes its prefix.
    pub fn close_transferred_members(&mut self) -> Result<()> {
        let mut first = None;
        let mut later = Vec::new();
        for (id, failure) in std::mem::take(&mut self.failures) {
            let failure = if failure.retained_parent_scopes() != 0 { failure.close_remaining() } else { failure };
            self.failures.insert(id, failure);
        }
        for (id, member) in std::mem::take(&mut self.disposal_members) {
            match member.close_retaining() {
                Ok(closed) => { self.closed.insert(id, closed); },
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    push_journal_error(&mut first, &mut later, error.into());
                    self.failures.insert(id, failure);
                },
            }
        }
        if let Some(error) = terminal_journal_error(first, later) { return Err(error); }
        if !self.failures.is_empty() {
            return Err(invalid("transferred original member closure remains uncertain"));
        }
        Ok(())
    }
    pub fn native_failures(&self) -> impl Iterator<Item = &UnixOriginalResourceCloseFailure> { self.failures.values() }
    pub fn actual_closed_descriptors(&self) -> usize {
        self.closed.values().map(ClosedUnixOriginalResources::actual_closed_descriptors).sum::<usize>()
            + self.failures.values().map(|f| f.actual_closed_descriptors).sum::<usize>()
    }
    pub fn has_retained_originals(&self) -> bool {
        !self.members.is_empty() || !self.disposal_members.is_empty()
            || self.failures.values().any(|f| f.retained_parent_scopes() != 0)
    }
    pub fn append_closed_prefix(&mut self, close: &mut UnixOriginalCloseAttempt) {
        for (_, witness) in std::mem::take(&mut self.closed) { close.append_result(Ok(witness)); }
        for (_, failure) in std::mem::take(&mut self.failures) { close.append_result(Err(failure)); }
    }
    pub fn close_members(&mut self, budget: &crate::OriginalStorageControlBudget) -> Result<()> {
        let mut first = None;
        let mut later = Vec::new();
        if !self.failures.is_empty() {
            for (id, failure) in std::mem::take(&mut self.failures) {
                self.failures.insert(id, failure.close_remaining());
            }
            push_journal_error(&mut first, &mut later, invalid("uncertain original member close cannot authorize unpin"));
        }
        while !self.members.is_empty() {
            if let Err(error) = budget.check() {
                push_journal_error(&mut first, &mut later, error);
                break;
            }
            let (id, member) = self.members.pop_first().expect("retained member remains");
            match member.close_retaining() {
                Ok(closed) => { self.closed.insert(id, closed); },
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    push_journal_error(&mut first, &mut later, error.into());
                    self.failures.insert(id, failure);
                }
            }
        }
        if let Some(error) = terminal_journal_error(first, later) { return Err(error); }
        if self.closed.keys().ne(self.mapping.pins.keys()) {
            return Err(invalid("each retained original member requires its own closed permit"));
        }
        Ok(())
    }
}
impl Drop for OriginalUnixHistoryRetention<'_> {
    fn drop(&mut self) {
        if !self.members.is_empty() { let _ = Box::leak(Box::new(std::mem::take(&mut self.members))); }
        if !self.disposal_members.is_empty() { let _ = Box::leak(Box::new(std::mem::take(&mut self.disposal_members))); }
        for (_, failure) in std::mem::take(&mut self.failures) { failure.retain_until_process_exit(); }
    }
}

// Exact bounded generation spelling, shared through bytes, not through an
// authority constructor from its fields. The actual file must still be held
// directly under the same native VFS data-parent loan.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerationKey { device: u64, inode: u64, uid: u32 }
impl GenerationKey { fn tuple(&self) -> records::NativeKey { (self.device, self.inode, self.uid) } }
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerationObject {
    role: String, path: String, original: GenerationKey, parent: GenerationKey,
    bytes: u64, digest: Option<ContentId>,
    projected_metadata: Option<sync_extend_core_model::PortableEntryMetadata>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Generation {
    version: u32, sequence: u32, phase: String, generation: u32, turns: u32,
    archive: ContentId, source: Option<ContentId>, predecessor: Option<ContentId>,
    space: SpaceId, root: SnapshotId, rows: ContentId,
    namespace: GenerationKey, data: GenerationKey, worktree: GenerationKey,
    database: [GenerationKey; 5], objects: Vec<GenerationObject>,
    runtime_closed_descriptors: Option<u64>,
    #[serde(default, skip_serializing_if = "zero")]
    retention_revision: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retention_head: Option<ContentId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retention_basis: Option<ContentId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retention_gc: Option<ContentId>,
    #[serde(default,skip_serializing_if="zero")]
    maintenance_revision:u32,
    #[serde(default,skip_serializing_if="Option::is_none")]
    maintenance_head:Option<ContentId>,
}
fn generation(bytes: &[u8]) -> Result<Generation> {
    const HEADER: &[u8] = b"SYNC-UNIX-GENERATION1\n";
    if !bytes.starts_with(HEADER) || bytes.len() > 1024 * 1024 { return Err(invalid("bounded original generation frame required")); }
    let mut offset = HEADER.len();
    let mut payloads = Vec::new();
    for index in 0..2 {
        let n = u32::from_le_bytes(bytes.get(offset..offset + 4).ok_or(invalid("generation frame length"))?
            .try_into().map_err(|_| invalid("generation frame length encoding"))?) as usize;
        offset += 4;
        if n == 0 || n > 384 * 1024 { return Err(invalid("generation record length bound")); }
        if index == 1 {
            let previous: &[u8] = payloads[0];
            if bytes.get(offset..offset + 64) != Some(ContentId::hash(previous).as_str().as_bytes()) {
                return Err(invalid("generation predecessor payload differs"));
            }
            offset += 64;
        }
        payloads.push(bytes.get(offset..offset + n).ok_or(invalid("generation frame truncated"))?);
        offset += n;
    }
    if offset != bytes.len() { return Err(invalid("generation frame trailing bytes")); }
    let first: Generation = serde_json::from_slice(payloads[0])?;
    let mut terminal: Generation = serde_json::from_slice(payloads[1])?;
    if terminal.version != 1 || terminal.generation >= 64 || terminal.turns > 128
        || terminal.maintenance_revision>512 || (terminal.maintenance_revision==0)!=terminal.maintenance_head.is_none()
        || terminal.retention_revision > records::MAX_CONTROLS || terminal.objects.len() > 4096
        || first.sequence != 0 || first.phase != "close_intended" || first.runtime_closed_descriptors.is_some()
        || terminal.sequence != 1 || terminal.phase != "runtime_closed"
        || terminal.runtime_closed_descriptors.is_none_or(|n| n == 0)
        || serde_json::to_vec(&first)? != payloads[0] || serde_json::to_vec(&terminal)? != payloads[1]
    { return Err(invalid("canonical bounded original generation required")); }
    let descriptors = terminal.runtime_closed_descriptors;
    terminal.sequence = 0; terminal.phase = "close_intended".into(); terminal.runtime_closed_descriptors = None;
    if serde_json::to_vec(&terminal)? != payloads[0] { return Err(invalid("original generation close binding differs")); }
    terminal.sequence = 1; terminal.phase = "runtime_closed".into(); terminal.runtime_closed_descriptors = descriptors;
    Ok(terminal)
}

type Rows = BTreeMap<(String, Vec<String>), Vec<JournalStorageColumn>>;
fn row_map(rows: &[JournalStoredRow]) -> Rows {
    rows.iter().map(|r| ((r.table().into(), r.primary_key().to_vec()), r.columns().to_vec())).collect()
}
fn digest_rows(rows: &Rows) -> Result<ContentId> { Ok(ContentId::hash(&serde_json::to_vec(&rows.iter().collect::<Vec<_>>())?)) }
fn basis(rows: &Rows) -> Result<ContentId> {
    digest_rows(&rows.iter().filter(|((table, key), _)| table != "gc_invalidations"
        && !(table == "local_state" && key.first().is_some_and(|key| key.starts_with(records::PREFIX))))
        .map(|(key, value)| (key.clone(), value.clone())).collect())
}
fn text(name: &str, value: String) -> JournalStorageColumn { JournalStorageColumn { name: name.into(), value: Value::Text(value) } }
fn state_row(key: String, value: String) -> ((String, Vec<String>), Vec<JournalStorageColumn>) {
    (("local_state".into(), vec![key.clone()]), vec![text("key", key), text("value", value)])
}
fn gc_set(rows: &Rows) -> Result<BTreeSet<EntryId>> {
    rows.keys().filter(|(table, _)| table == "gc_invalidations").map(|(_, key)|
        key.first().ok_or(invalid("GC invalidation key missing"))?.parse().map_err(JournalError::from)).collect()
}
fn gc_digest(ids: &BTreeSet<EntryId>) -> Result<ContentId> { Ok(ContentId::hash(&serde_json::to_vec(ids)?)) }
fn controls(rows: &Rows) -> Result<Vec<Control>> {
    let mut controls = Vec::new();
    let mut previous = None;
    for ((table, keys), columns) in rows {
        if table != "local_state" || !keys[0].starts_with(records::CONTROL) { continue; }
        let Some(Value::Text(value)) = columns.iter().find(|c| c.name == "value").map(|c| &c.value) else {
            return Err(invalid("retention control value type"));
        };
        let control: Control = serde_json::from_str(value)?;
        if control.revision as usize != controls.len() + 1 || control.previous != previous
            || controls.len() >= records::MAX_CONTROLS as usize
        { return Err(invalid("retention control chain is discontinuous")); }
        previous = Some(control.digest()?);
        controls.push(control);
    }
    Ok(controls)
}

fn retention_sql(context: AuthContext<'_>) -> Authorization {
    match context.action {
        AuthAction::Insert { table_name: "local_state" | "gc_invalidations" }
            if context.database_name == Some("main") && context.accessor.is_none() => Authorization::Allow,
        _ => restricted(context),
    }
}

impl<'n> OriginalUnixRestoredJournal<'n> {
    /// A work meter only; this grants no Connection, member or native effect.
    pub fn original_retention_control_budget(&self) -> Result<crate::OriginalStorageControlBudget> {
        let end = Instant::now().checked_add(self.bounds.max_query_time).ok_or(invalid("original retention deadline overflow"))?;
        crate::OriginalStorageControlBudget::for_node_inspection(self.execution_deadline.map_or(end, |parent| parent.min(end)), self.bounds)
    }
    pub fn prepare_original_history_retention(
        &mut self, data: &OriginalUnixNativeRoot<'_>, worktree: &OriginalUnixNativeRoot<'_>,
        generation_file: &ObservedUnixNativeFile<'_>,
        members: &mut BTreeMap<ContentId, OriginalUnixRetainedMember<'n>>,
    ) -> Result<OriginalUnixHistoryRetention<'n>> {
        let budget = self.original_retention_control_budget()?;
        budget.with_scope(|| -> Result<_> {
            if self.poisoned || self.next_local_turn != 0 { return Err(invalid("fresh original retention session required")); }
            let loan = self.io.as_ref().ok_or(invalid("original retention IO absent"))?.session_loan()?;
            let bytes = generation_file.read_bounded()?;
            let generation = generation(&bytes)?;
            let generation_record = ContentId::hash(&bytes);
            let baseline = match &self.recovery {
                Some(prefix) if prefix.mapping.generation_record == generation_record => prefix.mapping.before_rows.clone(),
                Some(_) => return Err(invalid("interrupted retirement generation changed")),
                None => local_commit::rows_digest_until(&self.expected)?,
            };
            if generation.rows != baseline {
                return Err(invalid("original retention generation rows differ"));
            }
            loan.verify_retention_member(data, generation_file,
                &format!("unix-generation-{:04}.frames", generation.generation))?;
            // Read actual anchored directory membership. A prior closed frame
            // cannot be presented as this live session's generation merely
            // because its unchanged members still have equal hashes or keys.
            for name in data.observed_child_names(4096)? {
                if let Some(number) = name.strip_prefix("unix-generation-").and_then(|name| name.strip_suffix(".frames")) {
                    let number: u32 = number.parse().map_err(|_| invalid("unknown original generation member name"))?;
                    if number > generation.generation { return Err(invalid("retention original generation is stale")); }
                }
                budget.check()?;
            }
            loan.verify_retention_worktree(worktree)?;
            let keys = loan.observed_keys()?;
            if generation.space != self.space || generation.data.tuple() != key(data.key()?)
                || generation.worktree.tuple() != key(worktree.key()?)
                || generation.namespace.tuple() != key(keys[0])
                || generation.database.iter().map(GenerationKey::tuple).ne(keys[2..].iter().copied().map(key))
                || members.is_empty() || members.len() > 512
            { return Err(invalid("retention actual original generation binding differs")); }
            let source = generation.source.ok_or(invalid("retention original source is absent"))?;
            let connection = &self.journal.as_ref().ok_or(invalid("original retention Journal absent"))?.connection;
            let manifest = JournalReadView { connection, dav_read_charge_cache: None }.current(&self.space)?.ok_or(invalid("original retention manifest absent"))?;
            let root = manifest.root()?;
            if generation.root != root { return Err(invalid("original retention generation root differs")); }
            let (image, catalog, source_rows): (String, String, String) = connection.query_row(
                "SELECT image_digest,catalog_digest,rows_digest FROM main.native_history_sources WHERE source_digest=?1 AND space_id=?2",
                params![source.as_str(), self.space.as_str()], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
            let mut pins = BTreeMap::new();
            let mut member_keys = BTreeMap::new();
            for (id, member) in members.iter() {
                budget.check()?;
                let path = format!("cas/objects/{}/{}", &id.as_str()[..2], id);
                let (bytes, original, parent) = member.inspect(&loan, data, &path)?;
                let length = u32::try_from(bytes.len()).map_err(|_| invalid("retention CAS length"))?;
                if length == 0 || length > 4 * 1024 * 1024 || ContentId::hash(&bytes) != *id
                    || matches!(member, OriginalUnixRetainedMember::Observed(_))
                        && !generation.objects.iter().any(|o| o.role == "data_file" && o.path == path
                        && o.original.tuple() == original && o.parent.tuple() == parent
                        && o.bytes == u64::from(length) && o.digest.as_ref() == Some(id))
                { return Err(invalid("retention requires the actual same-generation CAS member")); }
                pins.insert(id.clone(), length);
                member_keys.insert(id.clone(), (original, parent));
            }
            let mut completed = BTreeSet::new();
            if let Some(prefix) = &self.recovery {
                for (id, record) in &prefix.completed {
                    budget.check()?;
                    let path = format!("cas/objects/{}/{}", &id.as_str()[..2], id);
                    if pins.insert(id.clone(), record.bytes).is_some() || !generation.objects.iter().any(|object| object.role == "data_file" && object.path == path && object.digest.as_ref() == Some(id) && object.original.tuple() == record.original && object.parent.tuple() == record.parent && object.bytes == u64::from(record.bytes)) { return Err(invalid("completed CAS original generation member differs")); }
                    member_keys.insert(id.clone(), (record.original, record.parent));
                    completed.insert(id.clone());
                }
            }
            let device = crate::JournalReadView { connection, dav_read_charge_cache: None }.state("device_id")?
                .ok_or(invalid("retention device absent"))?.parse()?;
            let mut mapping = Mapping {
                tag: "sync-extend.unix-recovered-retention.v1".into(), retention_id: EntryId::random()?,
                archive: generation.archive, source, source_image: image.parse()?, source_catalog: catalog.parse()?,
                source_rows: source_rows.parse()?, space: self.space.clone(), device,
                data: data.path().to_str().ok_or(invalid("retention data path encoding"))?.into(),
                worktree: worktree.path().to_str().ok_or(invalid("retention worktree path encoding"))?.into(),
                worktree_key: key(worktree.key()?), native_keys: keys.map(key), generation: generation.generation,
                generation_record, root,
                before_rows: baseline, pins, retirement_request: None, retirement_clock: None,
            };
            if let Some(prefix) = &self.recovery {
                mapping.retention_id = prefix.mapping.retention_id.clone();
                mapping.tag = prefix.mapping.tag.clone();
                mapping.retirement_request = prefix.mapping.retirement_request.clone();
                mapping.retirement_clock = prefix.mapping.retirement_clock.clone();
                if mapping != prefix.mapping || member_keys != prefix.members {
                    return Err(invalid("interrupted retirement original native members differ"));
                }
            }
            mapping.validate()?;
            let binding = self.io.as_ref().expect("actual retention IO").session_loan()?.binding()?;
            budget.check()?;
            Ok(OriginalUnixHistoryRetention { binding, generation: mapping.generation,
                generation_record: mapping.generation_record.clone(), mapping, member_keys,
                members: std::mem::take(members), closed: BTreeMap::new(), failures: BTreeMap::new(),
                active: false, released: false, release: None, disposal_members: BTreeMap::new(), completed, pending_transfer: None, transfer_cleanup_started: false })
        })
    }

    pub fn original_retention_boundary(&mut self) -> Result<OriginalUnixRetentionBoundary> {
        self.check_execution()?;
        if !self.expected.iter().any(|row| row.table() == "local_state" && row.primary_key().first().is_some_and(|key| key.starts_with(records::CONTROL))) {
            return Ok(OriginalUnixRetentionBoundary::default());
        }
        let rows = row_map(&self.expected);
        let controls = controls(&rows)?;
        Ok(match controls.last() {
            None => OriginalUnixRetentionBoundary::default(),
            Some(last) => {
                // Maintenance has its own complete-row proof and must not
                // rewrite the preceding control's noncontrol basis. Use that
                // basis only when the audited actual complete endpoint is
                // exactly this same-generation maintenance endpoint.
                let connection=&self.journal.as_ref().ok_or(invalid("actual maintenance boundary Journal absent"))?.connection;
                let endpoint=crate::native_history_retirement::boundary(connection)?;
                let maintenance_basis=if endpoint.revision!=0{
                    let steps=crate::native_history_retirement::steps(connection,endpoint.revision-1,endpoint.revision)?;
                    let step=&steps[0];
                    step.generation==last.generation&&step.generation_record==last.generation_record
                        &&step.after_rows()?==local_commit::rows_digest(&self.expected)
                }else{false};
                OriginalUnixRetentionBoundary { revision:last.revision,head:Some(last.digest()?),
                    basis:Some(if maintenance_basis{last.basis.clone()}else{basis(&rows)?}),gc:Some(gc_digest(&gc_set(&rows)?)?) }
            },
        })
    }

    fn verify_retention_binding(&mut self, token: &OriginalUnixHistoryRetention<'_>) -> Result<()> {
        self.io.as_ref().ok_or(invalid("retention original IO closed"))?.session_loan()?.verify_binding(&token.binding)?;
        self.check_execution()?;
        if self.poisoned { return Err(invalid("original retention Journal failed mutation retained")); }
        if token.mapping.space != self.space { return Err(invalid("retention original space differs")); }
        Ok(())
    }

    pub fn bind_original_history_release(
        &mut self, token: &mut OriginalUnixHistoryRetention<'n>, id: &EntryId, digest: &ContentId,
        pending: &mut BTreeMap<ContentId, OriginalUnixRetainedMember<'n>>,
    ) -> Result<()> {
        if self.recovery.is_some() { return Err(invalid("dedicated retirement completion required")); }
        self.verify_retention_binding(token)?;
        if token.active || token.released || !pending.is_empty() { return Err(invalid("fresh release custody required")); }
        let connection = &self.journal.as_ref().ok_or(invalid("retention Journal absent"))?.connection;
        let retained = records::audit(connection)?.into_iter().find(|r| &r.mapping.retention_id == id)
            .ok_or(invalid("original retention mapping absent"))?;
        let mapping = retained.mapping;
        let current = &token.mapping;
        if retained.release.is_some() || &mapping.digest()? != digest
            || mapping.generation >= token.generation || mapping.generation_record == token.generation_record
            || mapping.archive != current.archive || mapping.source != current.source || mapping.space != current.space
            || mapping.device != current.device || mapping.data != current.data || mapping.worktree != current.worktree
            || mapping.native_keys != current.native_keys || mapping.worktree_key != current.worktree_key
            || mapping.source_image != current.source_image || mapping.source_rows != current.source_rows
            || mapping.source_catalog != current.source_catalog {
            return Err(invalid("active retention mapping differs from current original generation"));
        }
        let retain = controls(&row_map(&self.expected))?.into_iter().find(|c| c.action == "retain" && &c.retention_id == id)
            .ok_or(invalid("original retention control absent"))?;
        if mapping.pins.iter().any(|(id, len)| current.pins.get(id) != Some(len)
            || token.member_keys.get(id) != retain.members.get(id)) { return Err(invalid("original pinned CAS member changed")); }
        for (id, member) in std::mem::take(&mut token.members) {
            if mapping.pins.contains_key(&id) { token.members.insert(id, member); }
            else { pending.insert(id, member); }
        }
        token.member_keys = retain.members;
        token.mapping = mapping;
        token.active = true;
        Ok(())
    }

    fn retention_effect(&mut self, token: &OriginalUnixHistoryRetention<'_>, release: bool)
        -> Result<(String, String, Control, Rows)> {
        self.verify_retention_binding(token)?;
        let rows = row_map(&self.expected);
        if release {
            let connection = &self.journal.as_ref().ok_or(invalid("retention Journal absent"))?.connection;
            let existing = records::audit(connection)?.into_iter()
                .find(|record| record.mapping.retention_id == token.mapping.retention_id)
                .ok_or(invalid("retention actual mapping is absent"))?;
            if existing.mapping != token.mapping || existing.release.is_some() {
                return Err(invalid("retention exact original mapping changed or was already released"));
            }
        }
        let previous = controls(&rows)?;
        let revision = previous.len().checked_add(1).filter(|n| *n <= records::MAX_CONTROLS as usize)
            .ok_or(invalid("retention control revision exhausted"))? as u32;
        let (name, value) = if release {
            let release = token.release.as_ref().ok_or(invalid("actual release observation missing"))?;
            release.validate()?;
            (format!("{}{}", records::RELEASE, token.mapping.retention_id), serde_json::to_string(release)?)
        } else {
            (format!("{}{}", records::RETAIN, token.mapping.retention_id), serde_json::to_string(&token.mapping)?)
        };
        if value.len() > 65_536 || rows.contains_key(&("local_state".into(), vec![name.clone()])) {
            return Err(invalid("duplicate or oversized retention control effect"));
        }
        let before_gc = gc_set(&rows)?;
        let mut new_gc = BTreeSet::new();
        if !release {
            for row in self.expected.iter().filter(|r| r.table() == "gc_marks") {
                let id = row.columns().iter().find(|c| c.name == "content_id").map(|c| &c.value);
                if matches!(id, Some(Value::Text(id)) if token.mapping.pins.keys().any(|p| p.as_str() == id)) {
                    let id: EntryId = row.primary_key()[0].parse()?;
                    if !before_gc.contains(&id) { new_gc.insert(id); }
                }
            }
        }
        let mut after = rows.clone();
        let (key, columns) = state_row(name.clone(), value.clone()); after.insert(key, columns);
        for id in &new_gc { after.insert(("gc_invalidations".into(), vec![id.to_string()]), vec![text("mark_id", id.to_string())]); }
        let before_fingerprints = self.expected.iter().map(|row| row.fingerprint().clone()).collect();
        let after_commitments = records::row_commitments(&after)?;
        let effect_positions = after_commitments.iter().enumerate().filter(|(_, (key, _))| !rows.contains_key(key))
            .map(|(index, _)| u32::try_from(index).map_err(|_| invalid("retention effect position overflow")))
            .collect::<Result<Vec<_>>>()?;
        let control_key = format!("{}{:04}", records::CONTROL, revision);
        let mut positioned = after.clone();
        let (key, columns) = state_row(control_key.clone(), String::new());
        positioned.insert(key, columns);
        let control_position = records::row_commitments(&positioned)?.iter()
            .position(|((table, keys), _)| table == "local_state" && keys == std::slice::from_ref(&control_key))
            .ok_or(invalid("retention control position absent"))?;
        let control = Control { revision, previous: previous.last().map(Control::digest).transpose()?,
            action: if release { "release" } else { "retain" }.into(), retention_id: token.mapping.retention_id.clone(),
            mapping: token.mapping.digest()?, generation: token.generation,
            generation_record: token.generation_record.clone(), before_rows: local_commit::rows_digest(&self.expected),
            after_effect_rows: records::fingerprints_digest(&after_commitments.into_iter().map(|(_, digest)| digest).collect::<Vec<_>>()), basis: basis(&rows)?,
            before_fingerprints, effect_positions, control_position: Some(u32::try_from(control_position).map_err(|_| invalid("retention control position overflow"))?),
            after_gc: before_gc.union(&new_gc).cloned().collect(), before_gc, new_gc, members: token.member_keys.clone() };
        let encoded = serde_json::to_string(&control)?;
        if encoded.len() > 65_536 { return Err(invalid("bounded retention control chain record required")); }
        let (key, columns) = state_row(format!("{}{:04}", records::CONTROL, revision), encoded); after.insert(key, columns);
        if basis(&after)? != control.basis { return Err(invalid("retention prediction changed noncontrol rows")); }
        let complete = records::row_commitments(&after)?.into_iter().map(|(_, digest)| digest).collect::<Vec<_>>();
        if control.after_rows(&token.mapping,token.release.as_ref())? != records::fingerprints_digest(&complete) {
            return Err(invalid("retention complete-row prediction differs"));
        }
        Ok((name, value, control, after))
    }

    fn admit_retention_effect(&mut self, effect: &(String, String, Control, Rows)) -> Result<()> {
        let control = &effect.2;
        let encoded = serde_json::to_string(control)?;
        let new_marks: Vec<_> = control.new_gc.iter().map(ToString::to_string).collect();
        self.require_retention_physical(effect.1.len().max(encoded.len()) as u64, &new_marks)?;
        let before = row_map(&self.expected);
        let mut rows = 0u64;
        let mut bytes = 0u64;
        for (key, columns) in &effect.3 {
            if before.contains_key(key) { continue; }
            rows = rows.checked_add(1).ok_or(invalid("retention row capacity overflow"))?;
            for column in columns {
                let size = match &column.value { Value::Text(s) => s.len() as u64, Value::Integer(_) => 8,
                    Value::Bytes(b) => b.len() as u64, Value::Null => 0 };
                bytes = bytes.checked_add(size).ok_or(invalid("retention logical capacity overflow"))?;
            }
        }
        let call = OriginalInspectionCall::begin(&mut self.journal.as_mut().ok_or(invalid("retention Journal absent"))?.connection, self.bounds)?;
        let checked = (|| -> Result<()> {
            let transaction = Transaction::new_unchecked(&call.connection, TransactionBehavior::Deferred)?;
            let admitted = (|| -> Result<()> {
            let actual = JournalReadView { connection: &call.connection, dav_read_charge_cache: None }
                .audit_original_provenance_capacity(&self.space, self.bounds.max_entries, self.bounds.capacity)?;
            if actual.rows != self.expected { return Err(invalid("retention admission complete baseline differs")); }
            let total = actual.report.accounted_total();
            let limits = actual.report.limits();
            if total.rows.checked_add(rows).is_none_or(|n| n > limits.max_rows)
                || total.logical_bytes.checked_add(bytes).is_none_or(|n| n > limits.max_logical_bytes)
            { return Err(invalid("retention complete projected capacity exhausted")); }
            crate::check_storage_metadata_limit(&call.connection, self.bounds.max_entries, rows, bytes)
            })();
            finish_journal_result(admitted, [transaction.rollback().map_err(JournalError::from)])
        })();
        call.finish(checked)
    }

    fn write_retention_effect(&mut self, effect: (String, String, Control, Rows), committed: &mut bool) -> Result<()> {
        self.poisoned = true;
        let bounds = self.bounds;
        let space = self.space.clone();
        let before = self.expected.clone();
        let call = local_commit::LocalCall::begin(self.journal.as_mut().ok_or(invalid("retention Journal absent"))?, bounds)?;
        let written = (|| -> Result<Vec<JournalStoredRow>> {
            call.journal.connection.authorizer(Some(retention_sql))?;
            let connection = &call.journal.connection;
            let tx = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
            let view = JournalReadView { connection, dav_read_charge_cache: None };
            let baseline = view.audit_original_provenance_capacity(&space, bounds.max_entries, bounds.capacity)?;
            if baseline.rows != before { return Err(invalid("retention IMMEDIATE complete baseline changed")); }
            connection.execute("INSERT INTO main.local_state(key,value) VALUES(?1,?2)", params![effect.0, effect.1])?;
            for id in &effect.2.new_gc { connection.execute("INSERT INTO main.gc_invalidations(mark_id) VALUES(?1)", [id.as_str()])?; }
            connection.execute("INSERT INTO main.local_state(key,value) VALUES(?1,?2)",
                params![format!("{}{:04}", records::CONTROL, effect.2.revision), serde_json::to_string(&effect.2)?])?;
            records::audit(connection)?;
            let actual = view.audit_original_provenance_capacity(&space, bounds.max_entries, bounds.capacity)?.rows;
            if row_map(&actual) != effect.3 { return Err(invalid("retention exact permitted full-row transition differs")); }
            tx.commit()?;
            *committed = true;
            Ok(actual)
        })();
        let actual = match &written { Ok(rows) => Some(rows.clone()), Err(_) => None };
        let result = call.finish(written);
        if *committed {
            self.expected = actual.expect("committed exact rows retained");
            self.retention_control_started = true;
        }
        if result.is_ok() { self.poisoned = false; }
        result.map(|_| ())
    }

    pub fn retain_original_history_for_retirement(&mut self, token: &mut OriginalUnixHistoryRetention<'_>, request: crate::UnixRetirementRequest) -> Result<()> {
        self.verify_retention_binding(token)?;
        if let Some(prefix) = &self.recovery {
            if token.mapping != prefix.mapping || token.mapping.retirement_request.as_ref() != Some(&request) {
                return Err(invalid("interrupted retirement request or native mapping differs"));
            }
            token.active = true;
            return Ok(());
        }
        if token.active || token.released || token.mapping.retirement_request.is_some() {
            return Err(invalid("unused original retirement mapping required"));
        }
        token.mapping.tag = records::RETIREMENT_REQUEST_TAG.into();
        token.mapping.retirement_clock = self.expected.iter().find(|row| row.table() == "deletion_retention_clock"
            && row.primary_key() == [self.space.to_string()]).map(|row| row.columns().to_vec());
        token.mapping.retirement_request = Some(request);
        self.retain_original_history(token)
    }

    pub fn retain_original_history(&mut self, token: &mut OriginalUnixHistoryRetention<'_>) -> Result<()> {
        if self.recovery.is_some() { return Err(invalid("dedicated retirement completion required")); }
        let budget = self.original_retention_control_budget()?;
        budget.with_scope(|| -> Result<()> {
            if token.active || token.released || !token.closed.is_empty() || !token.failures.is_empty() {
                return Err(invalid("retention token has already been used"));
            }
            token.verify_members()?;
            let effect = self.retention_effect(token, false)?;
            if effect.2.before_rows != token.mapping.before_rows { return Err(invalid("retention prepared baseline changed")); }
            self.admit_retention_effect(&effect)?;
            let mut committed = false;
            let result = self.write_retention_effect(effect, &mut committed);
            if committed { token.active = true; }
            result
        })
    }

    /// Only this same token's actual member closures authorize its v2 release.
    /// Admission happens before native close. SQL refusal retains all successful
    /// closed permits, the still live Journal and its parent for an exact retry.
    pub fn release_original_history(&mut self, token: &mut OriginalUnixHistoryRetention<'_>) -> Result<()> {
        if self.recovery.is_some() { return Err(invalid("dedicated retirement completion required")); }
        let budget = self.original_retention_control_budget()?;
        budget.with_scope(|| -> Result<()> {
            self.verify_retention_binding(token)?;
            if token.released { return Err(invalid("duplicate retention release")); }
            if !token.active {
                token.close_members(&budget)?;
                token.released = true;
                return Ok(());
            }
            if token.release.is_none() {
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| JournalError::RetentionClockUncertain("release system clock unknown"))?;
                let released_at_ms = u64::try_from(now.as_millis()).map_err(|_| invalid("release clock overflow"))?;
                let tag = if token.generation == token.mapping.generation { "sync-extend.unix-recovered-retention-release.v2" } else { "sync-extend.unix-recovered-retention-release.successor.v1" };
                token.release = Some(Release { tag: tag.into(),
                    retention_id: token.mapping.retention_id.clone(), mapping: token.mapping.digest()?, pins: token.mapping.pins_digest()?,
                    generation: token.generation, generation_record: token.generation_record.clone(),
                    before_rows: local_commit::rows_digest(&self.expected), native_keys: token.mapping.native_keys, released_at_ms, custody_transferred: false });
            }
            let effect = self.retention_effect(token, true)?;
            self.admit_retention_effect(&effect)?;
            self.poisoned = true;
            token.close_members(&budget)?;
            budget.check()?;
            let mut committed = false;
            let result = self.write_retention_effect(effect, &mut committed);
            if committed { token.active = false; token.released = true; }
            result
        })
    }

    /// A chain endpoint is a comparison target, never a native restart permit.
    pub fn begin_original_history_transfer(&mut self, token: &mut OriginalUnixHistoryRetention<'n>) -> Result<()> {
        if token.transfer_cleanup_started { return Err(invalid("failed transfer native cleanup already started")); }
        if token.pending_transfer.is_some() { return Ok(()); }
        if self.poisoned { return Err(invalid("unrelated failed Journal cannot begin original transfer")); }
        if token.released || !token.active || !token.closed.is_empty() || !token.failures.is_empty()
            || token.release.as_ref().is_some_and(|release| !release.custody_transferred) {
            return Err(invalid("unused active original transfer-release token required"));
        }
        token.pending_transfer = Some(PendingOriginalHistoryTransfer {
            budget: Some(self.original_retention_control_budget()?),
            before: self.expected.clone(), effect: None, committed: false,
            first_error: None, later_errors: Vec::new(),
        });
        Ok(())
    }

    /// Explicit v3 transfer release. Move the actual member owners into the
    /// same token; no FD is duplicated, closed, or reopened. Existing v2
    /// close-release semantics and its successful Closed permits are unchanged.
    pub fn release_original_history_for_retirement(
        &mut self, token: &mut OriginalUnixHistoryRetention<'n>, data: &OriginalUnixNativeRoot<'_>,
    ) -> Result<()> {
        self.begin_original_history_transfer(token)?;
        let mut pending = token.pending_transfer.take().expect("same pending original transfer");
        let budget = pending.budget.take().expect("same original transfer budget");
        let was_poisoned = self.poisoned;
        let result = budget.with_scope(|| -> Result<()> {
            self.verify_retention_binding(token)?;
            let expected = if pending.committed {
                pending.effect.as_ref().ok_or(invalid("committed transfer effect absent"))?.3.clone()
            } else { row_map(&pending.before) };
            if row_map(&self.expected) != expected {
                return Err(invalid("pending transfer complete baseline or after rows differ"));
            }
            if pending.committed {
                if token.active || !token.released || !token.has_transferred_disposal_custody() {
                    return Err(invalid("pending committed transfer custody differs"));
                }
                let loan = self.io.as_ref().ok_or(invalid("pending transfer IO absent"))?.session_loan()?;
                token.verify_snapshot_pruning_custody(&loan)?;
                return budget.check();
            }
            if token.released || !token.active || !token.closed.is_empty() || !token.failures.is_empty() {
                return Err(invalid("pending transfer actual member disposition differs"));
            }
            if token.disposal_members.is_empty() {
                if token.members.keys().ne(token.mapping.pins.keys().filter(|id| !token.completed.contains(*id))) {
                    return Err(invalid("original transfer-release member coverage differs"));
                }
                let loan = self.io.as_ref().ok_or(invalid("original transfer-release IO absent"))?.session_loan()?;
                let mut prepared = BTreeMap::new();
                for (id, member) in &token.members {
                    budget.check()?;
                    let path = format!("cas/objects/{}/{}", &id.as_str()[..2], id);
                    let (bytes, original, parent) = member.inspect(&loan, data, &path)?;
                    if ContentId::hash(&bytes) != *id
                        || token.mapping.pins.get(id).copied().map(u64::from) != Some(bytes.len() as u64)
                        || token.member_keys.get(id) != Some(&(original, parent))
                    { return Err(invalid("actual transfer-release member differs")); }
                    let mut digest = [0u8; 32];
                    for (index, pair) in id.as_str().as_bytes().chunks_exact(2).enumerate() {
                        digest[index] = u8::from_str_radix(std::str::from_utf8(pair)
                            .map_err(|_| invalid("original transfer digest encoding"))?, 16)
                            .map_err(|_| invalid("original transfer digest encoding"))?;
                    }
                    prepared.insert(id.clone(), (loan.binding()?, digest));
                }
                // All fallible inspections and bindings precede the unique
                // move. Every moved FD remains inside this same retained token.
                for (id, member) in std::mem::take(&mut token.members) {
                    let (binding, digest) = prepared.remove(&id).expect("complete original transfer preparation");
                    let member = match member {
                        OriginalUnixRetainedMember::Observed(member) => OriginalUnixCasDisposalMember::retain_observed(member, binding, digest),
                        OriginalUnixRetainedMember::Created(member) => OriginalUnixCasDisposalMember::retain_created(member, binding, digest),
                    };
                    token.disposal_members.insert(id, member);
                }
            }
            let loan = self.io.as_ref().ok_or(invalid("original transfer-release IO absent"))?.session_loan()?;
            if !token.members.is_empty() || token.disposal_members.keys().ne(token.mapping.pins.keys().filter(|id| !token.completed.contains(*id))) {
                return Err(invalid("actual transferred member coverage differs"));
            }
            for member in token.disposal_members.values() { budget.check()?; member.verify_named(&loan)?; }
            if let Some(release) = self.recovery.as_ref().and_then(|prefix| prefix.release.clone()) {
                if self.recovery.as_ref().is_none_or(|prefix| prefix.mapping != token.mapping) { return Err(invalid("reacquired retirement mapping differs")); }
                token.release = Some(release);
                token.active = false;
                token.released = true;
                return token.verify_snapshot_pruning_custody(&loan);
            }
            if token.release.is_none() {
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| JournalError::RetentionClockUncertain("transfer-release system clock unknown"))?;
                let released_at_ms = u64::try_from(now.as_millis()).map_err(|_| invalid("transfer-release clock overflow"))?;
                token.release = Some(Release { tag: "sync-extend.unix-recovered-retention-release.v3".into(),
                    retention_id: token.mapping.retention_id.clone(), mapping: token.mapping.digest()?, pins: token.mapping.pins_digest()?,
                    generation: token.mapping.generation, generation_record: token.mapping.generation_record.clone(),
                    before_rows: local_commit::rows_digest(&self.expected), native_keys: token.mapping.native_keys,
                    released_at_ms, custody_transferred: true });
            }
            if pending.effect.is_none() {
                pending.effect = Some(self.retention_effect(token, true)?);
            }
            let effect = pending.effect.as_ref().expect("same complete transfer effect");
            if self.retention_effect(token, true)? != *effect {
                return Err(invalid("pending transfer exact predicted rows changed"));
            }
            self.admit_retention_effect(effect)?;
            budget.check()?;
            let result = self.write_retention_effect(effect.clone(), &mut pending.committed);
            if pending.committed { token.active = false; token.released = true; }
            result
        });
        pending.budget = Some(budget);
        let result = pending.finish_attempt(result);
        // An earlier mutation failure remains authoritative even if this
        // continuation later commits. Only the typed failure can own retries.
        self.poisoned |= was_poisoned || result.is_err();
        if result.is_err() || was_poisoned { token.pending_transfer = Some(pending); }
        result
    }

    /// A chain endpoint is a comparison target, never a native restart permit.
    pub fn verify_original_retention_lineage(
        &mut self, previous: &OriginalUnixRetentionBoundary, current: &OriginalUnixRetentionBoundary,
        previous_rows: &ContentId, current_rows: &ContentId, owner_generation: u32, owner_record: &ContentId,
        unchanged_local_turn: bool,
    ) -> Result<()> {
        self.check_execution()?;
        let controls = controls(&row_map(&self.expected))?;
        if previous.revision >= current.revision || current.revision as usize > controls.len() {
            return Err(invalid("retention lineage requires a nonempty exact revision interval"));
        }
        let interval = &controls[previous.revision as usize..current.revision as usize];
        let first = &interval[0]; let last = interval.last().expect("nonempty control interval");
        let rows = row_map(&self.expected);
        let mut endpoint = previous_rows.clone();
        let witnessed = interval.iter().all(|c| c.control_position.is_some());
        if witnessed && unchanged_local_turn {
        for control in interval {
            if control.before_rows != endpoint {
                return Err(invalid("retention row witness does not begin at the exact predecessor rows"));
            }
            let mapping_key = ("local_state".into(), vec![format!("{}{}", records::RETAIN, control.retention_id)]);
            let columns = rows.get(&mapping_key).ok_or(invalid("retention witness actual mapping absent"))?;
            let Some(Value::Text(mapping)) = columns.iter().find(|c| c.name == "value").map(|c| &c.value) else {
                return Err(invalid("retention witness mapping value type"));
            };
            let mapping: Mapping = serde_json::from_str(mapping)?;
            let release_key = ("local_state".into(), vec![format!("{}{}", records::RELEASE, control.retention_id)]);
            let release: Option<Release> = rows.get(&release_key).map(|columns| -> Result<_> {
                let Some(Value::Text(value)) = columns.iter().find(|c| c.name == "value").map(|c| &c.value) else {
                    return Err(invalid("retention witness release value type"));
                };
                Ok(serde_json::from_str(value)?)
            }).transpose()?;
            let before: BTreeSet<_> = control.before_fingerprints.iter().cloned().collect();
            let actual_before_gc: BTreeSet<_> = rows.iter().filter(|((table, _), _)| table == "gc_invalidations")
                .map(|(key, columns)| -> Result<_> {
                    Ok((key.1[0].parse::<EntryId>()?, records::row_fingerprint(key, columns)?))
                }).collect::<Result<Vec<_>>>()?.into_iter().filter_map(|(id, fingerprint)|
                    before.contains(&fingerprint).then_some(id)).collect();
            let mut actual_new_gc = BTreeSet::new();
            if control.action == "retain" {
                for row in self.expected.iter().filter(|row| row.table() == "gc_marks") {
                    let key = (row.table().into(), row.primary_key().to_vec());
                    if !before.contains(&records::row_fingerprint(&key, row.columns())?) { continue; }
                    let id = row.columns().iter().find(|c| c.name == "content_id").map(|c| &c.value);
                    if matches!(id, Some(Value::Text(id)) if mapping.pins.keys().any(|pin| pin.as_str() == id)) {
                        let mark: EntryId = row.primary_key()[0].parse()?;
                        if !actual_before_gc.contains(&mark) { actual_new_gc.insert(mark); }
                    }
                }
            }
            if control.before_gc != actual_before_gc || control.new_gc != actual_new_gc {
                return Err(invalid("retention witness GC additions differ from actual typed mark rows"));
            }
            endpoint = control.after_rows(&mapping, release.as_ref())?;
        }
        if &endpoint != current_rows {
            return Err(invalid("retention exact row witness does not end at the closed generation rows"));
        }
        }
        // A preceding maintenance generation preserves its last control's
        // historical basis. The next generation's first control includes those
        // append-only maintenance rows in its new basis. Accept that change
        // only at the exact audited previous complete-row endpoint.
        let mut maintenance_basis_change=false;
        if previous.basis.as_ref()!=Some(&first.basis) && previous.revision!=0 {
            let old=&controls[previous.revision as usize-1];
            if old.digest().map(Some)?==previous.head && previous.basis.as_ref()==Some(&old.basis)
                && previous.gc.as_ref()==Some(&gc_digest(&old.after_gc)?) {
                let connection=&self.journal.as_ref().ok_or(invalid("retention basis actual Journal absent"))?.connection;
                let maintenance=crate::native_history_retirement::boundary(connection)?;
                if maintenance.revision!=0 {
                    for step in crate::native_history_retirement::steps(connection,0,maintenance.revision)? {
                        if step.generation==old.generation && step.generation_record==old.generation_record
                            && step.generation<owner_generation && step.after_rows()?==*previous_rows {
                            maintenance_basis_change=true;
                        }
                    }
                }
            }
        }
        if first.previous != previous.head || unchanged_local_turn && first.before_rows != *previous_rows
            || last.digest().map(Some)? != current.head
            || unchanged_local_turn && !maintenance_basis_change && previous.basis.as_ref().is_some_and(|basis| basis != &first.basis)
            || current.basis.as_ref() != Some(&first.basis)
            || unchanged_local_turn && previous.gc.as_ref().is_some_and(|gc| gc_digest(&first.before_gc).ok().as_ref() != Some(gc))
            || current.gc.as_ref() != Some(&gc_digest(&last.after_gc)?)
        { return Err(invalid("retention generation chain endpoint differs")); }
        for (index, control) in interval.iter().enumerate() {
            if control.generation != owner_generation || control.generation_record != *owner_record
                || unchanged_local_turn && control.basis != first.basis
                || control.after_gc != control.before_gc.union(&control.new_gc).cloned().collect::<BTreeSet<_>>()
                || unchanged_local_turn && index > 0 && interval[index - 1].after_gc != control.before_gc
            { return Err(invalid("retention lineage changed noncontrol rows or unrelated GC protection")); }
        }
        Ok(())
    }
}
