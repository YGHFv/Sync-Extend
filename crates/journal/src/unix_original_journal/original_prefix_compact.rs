//! Compact complete SQL planning. Description and prediction APIs remain
//! readonly; the commit child admits actual SQL only with held signed witnesses.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

const TAG: &str = "sync-extend.original-unix-compact-prefix.v6";
const MAX_BYTES: usize = 393_216;
const MAX_OPS: usize = 128;

#[path = "original_compact_commit.rs"]
pub(in crate::unix_original_journal) mod commit;
pub use commit::PreparedOriginalUnixCompactPrefixStep;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frontier { rows: ContentId, root: SnapshotId }

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Description {
    tag: String,
    envelope: OriginalPageEnvelope,
    baseline: Manifest,
    keys: [(u64, u64, u32); 7],
    inspection: ContentId,
    maximum_storage_entries: usize,
    first_turn: u32,
    #[serde(deserialize_with = "frontiers")]
    frontiers: Vec<Frontier>,
}

fn frontiers<'de, D: serde::Deserializer<'de>>(decoder: D)
    -> std::result::Result<Vec<Frontier>, D::Error> {
    struct Values;
    impl<'de> serde::de::Visitor<'de> for Values {
        type Value = Vec<Frontier>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("at most 129 complete SQL frontiers")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A)
            -> std::result::Result<Self::Value, A::Error> {
            if seq.size_hint().is_some_and(|n| n > MAX_OPS + 1) {
                return Err(serde::de::Error::custom("compact SQL frontier count before allocation"));
            }
            let mut values = Vec::new();
            // JSON provides no trustworthy length hint. One additional, fixed
            // size Frontier may be decoded before refusal; it is never kept.
            while let Some(value) = seq.next_element()? {
                if values.len() == MAX_OPS + 1 {
                    return Err(serde::de::Error::custom("compact SQL frontier count bound"));
                }
                values.push(value);
            }
            Ok(values)
        }
    }
    decoder.deserialize_seq(Values)
}

/// Descriptive bytes never convey a connection, original binding or creator.
/// The complete original signed envelope remains authenticated independently.
pub struct OriginalUnixCompactPrefixDescription { described: Description }

/// Only a same-session full planner constructs this nonserializable token.
pub struct PreparedOriginalUnixCompactPrefix {
    binding: OriginalUnixSqliteSessionBinding,
    described: Description,
    bytes: Vec<u8>,
}

/// Readonly prediction. This value cannot authorize SQL/native mutation or
/// manufacture an ordered ACK, and is deliberately not a commit-step type.
pub struct OriginalUnixCompactPrefixStepPrediction {
    request: ContentId,
    index: usize,
    before: Manifest,
    after: Manifest,
    before_rows: ContentId,
    after_rows: ContentId,
    already_after: bool,
}

pub struct PendingOriginalUnixCompactPrefixJournal<'namespace> {
    owner: Option<OriginalUnixRestoredJournal<'namespace>>,
    prepared: PreparedOriginalUnixCompactPrefix,
    index: usize,
}

fn inspection_digest(bounds: NodeInspectionBounds) -> Result<ContentId> {
    bounds.validate()?;
    let values = [bounds.max_entries as u64, bounds.capacity.inventory.max_rows as u64,
        bounds.capacity.inventory.max_logical_bytes, bounds.capacity.max_rows,
        bounds.capacity.max_logical_bytes, bounds.max_vm_instructions,
        bounds.max_query_time.as_secs(), u64::from(bounds.max_query_time.subsec_nanos())];
    Ok(ContentId::hash(&serde_json::to_vec(&values)?))
}

fn bounded_length(value: &impl Serialize, maximum: u64) -> Result<u64> {
    // Existing streaming writer bounds bytes and checks the absolute deadline;
    // do not allocate an oversized serialized value just to measure its size.
    Ok(crate::backup_image::native_history_persistence::bounded_digest(value, maximum)?.1)
}

fn shape(envelope: &OriginalPageEnvelope, baseline: &Manifest, first_turn: u32,
    maximum_entries: usize) -> Result<()> {
    let page = &envelope.signed_page.page;
    let count = page.operations.len();
    if !(2..=MAX_OPS).contains(&count) || count > maximum_entries
        || first_turn.checked_add(count as u32).is_none_or(|n| n > MAX_OPS as u32)
        || baseline.space_id != page.space_id {
        return Err(JournalError::Invariant("compact original complete page/turn bound"));
    }
    baseline.validate()?;
    envelope.signed_page.verify(&envelope.source, &envelope.receiver,
        &page.channel_binding, page.after_sequence)
        .map_err(|_| JournalError::Invariant("compact original complete signed envelope"))?;
    let mut directories = BTreeSet::new();
    let mut occupied = BTreeMap::new();
    for entry in baseline.entries.values() {
        crate::backup_image::inspection_deadline::check()?;
        occupied.insert(entry.path.clone(), entry.entry_id.clone());
        if entry.kind == EntryKind::Directory { directories.insert(entry.path.clone()); }
    }
    let mut ids = BTreeSet::new();
    let mut paths = BTreeSet::new();
    for signed in &page.operations {
        crate::backup_image::inspection_deadline::check()?;
        let Change::Put { entry } = &signed.operation.payload.change else {
            return Err(JournalError::Invariant("compact original distinct file Put only"));
        };
        if entry.kind != EntryKind::File || entry.content.as_ref().is_none_or(|c| c.length == 0)
            || [".sync-extend", ".git", ".sync-tmp"].iter().any(|name|
                entry.path.as_str().split('/').next().unwrap_or("").eq_ignore_ascii_case(name))
            || !ids.insert(entry.entry_id.clone()) || !paths.insert(entry.path.clone())
            || entry.path.parent().is_some_and(|parent| !directories.contains(&parent))
            || occupied.get(&entry.path).is_some_and(|id| *id != entry.entry_id) {
            return Err(JournalError::Invariant("compact original distinct nonempty file/existing parent"));
        }
    }
    // At most 128 components per model path; no all-baseline/all-target pairs.
    for path in &paths {
        let mut parent = path.parent();
        while let Some(ancestor) = parent {
            crate::backup_image::inspection_deadline::check()?;
            if paths.contains(&ancestor) {
                return Err(JournalError::Invariant("compact original target ancestry overlap"));
            }
            parent = ancestor.parent();
        }
    }
    Ok(())
}

impl Description {
    fn operations(&self) -> usize { self.envelope.signed_page.page.operations.len() }
    fn request(&self) -> Result<ContentId> {
        self.envelope.signed_page.page.request_id()
            .map_err(|_| JournalError::Invariant("compact original full request"))
    }
    fn manifest(&self, count: usize) -> Result<Manifest> {
        if count > self.operations() || self.frontiers.len() != self.operations() + 1 {
            return Err(JournalError::Invariant("compact original manifest prefix count"));
        }
        let mut current = self.baseline.clone();
        if current.root()? != self.frontiers[0].root {
            return Err(JournalError::Invariant("compact original complete baseline root"));
        }
        for index in 0..count {
            crate::backup_image::inspection_deadline::check()?;
            current = projected(&self.envelope, &current, index)?;
            if current.root()? != self.frontiers[index + 1].root {
                return Err(JournalError::Invariant("compact original complete projected root"));
            }
        }
        Ok(current)
    }
}

impl OriginalUnixCompactPrefixDescription {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_BYTES {
            return Err(JournalError::Invariant("compact original SQL description byte bound"));
        }
        let described: Description = serde_json::from_slice(bytes)?;
        if described.maximum_storage_entries == 0
            || described.maximum_storage_entries > sync_extend_core_model::limits::MAX_ENTRIES {
            return Err(JournalError::Invariant("compact original exact storage entry bound"));
        }
        shape(&described.envelope, &described.baseline, described.first_turn,
            described.maximum_storage_entries.min(MAX_OPS))?;
        if described.tag != TAG || described.frontiers.len() != described.operations() + 1
            || described.frontiers.windows(2).any(|w| w[0].rows == w[1].rows)
            || serde_json::to_vec(&described)? != bytes {
            return Err(JournalError::Invariant("compact original canonical complete SQL recipe"));
        }
        described.manifest(described.operations())?;
        Ok(Self { described })
    }
    pub fn request(&self) -> Result<ContentId> { self.described.request() }
    pub fn operations(&self) -> usize { self.described.operations() }
    pub fn envelope(&self) -> &OriginalPageEnvelope { &self.described.envelope }
    pub fn first_turn(&self) -> u32 { self.described.first_turn }
    pub fn keys(&self) -> &[(u64, u64, u32); 7] { &self.described.keys }
    pub fn manifest(&self, count: usize) -> Result<Manifest> { self.described.manifest(count) }
    pub fn rows(&self, count: usize) -> Result<&ContentId> {
        self.described.frontiers.get(count).map(|q| &q.rows)
            .ok_or(JournalError::Invariant("compact original complete SQL frontier index"))
    }
    pub fn root(&self, count: usize) -> Result<&SnapshotId> {
        self.described.frontiers.get(count).map(|q| &q.root)
            .ok_or(JournalError::Invariant("compact original full manifest root index"))
    }
}

impl PreparedOriginalUnixCompactPrefix {
    pub fn description_bytes(&self) -> &[u8] { &self.bytes }
    pub fn request(&self) -> Result<ContentId> { self.described.request() }
    pub fn operations(&self) -> usize { self.described.operations() }
    pub fn description(&self) -> Result<OriginalUnixCompactPrefixDescription> {
        OriginalUnixCompactPrefixDescription::decode(&self.bytes)
    }
}

impl OriginalUnixCompactPrefixStepPrediction {
    pub fn request(&self) -> &ContentId { &self.request }
    pub fn index(&self) -> usize { self.index }
    pub fn before(&self) -> &Manifest { &self.before }
    pub fn after(&self) -> &Manifest { &self.after }
    pub fn before_rows(&self) -> &ContentId { &self.before_rows }
    pub fn after_rows(&self) -> &ContentId { &self.after_rows }
    pub fn already_after(&self) -> bool { self.already_after }
}

struct CompactFrontier<'a> { description: &'a Description, index: usize }
impl super::super::OriginalRecoveryFrontier for CompactFrontier<'_> {
    fn local_turn(&self) -> u32 {
        // Invalid caller input must reach the retaining constructor refusal,
        // never overflow before it takes ownership of the actual IO.
        self.description.first_turn.saturating_add(u32::try_from(self.index).unwrap_or(u32::MAX))
    }
    fn verify_opened_frontier(&self, owner: &OriginalUnixRestoredJournal<'_>, before: &ContentId,
        root: &SnapshotId, actual: &ContentId, manifest: &Manifest) -> Result<()> {
        let d = self.description; let i = self.index;
        if i >= d.operations() || inspection_digest(owner.bounds)? != d.inspection {
            return Err(JournalError::Invariant("compact original recovery index/exact inspection bounds"));
        }
        let keys = owner.io.as_ref().expect("actual compact IO").session_loan()?.observed_keys()?
            .map(|k| (k.device, k.inode, k.uid));
        if keys != d.keys || owner.space != d.envelope.signed_page.page.space_id
            || *before != d.frontiers[i].rows || *root != d.frontiers[i].root {
            return Err(JournalError::Invariant("compact original recovery complete keys/initial frontier"));
        }
        let count = if *actual == d.frontiers[i].rows { i }
            else if *actual == d.frontiers[i + 1].rows { i + 1 }
            else { return Err(JournalError::Invariant("compact original recovery SQL third frontier")); };
        if *manifest != d.manifest(count)? {
            return Err(JournalError::Invariant("compact original recovery exact full manifest"));
        }
        Ok(())
    }
    fn verify_opened_original(&self, owner: &mut OriginalUnixRestoredJournal<'_>) -> Result<()> {
        let d = self.description; let i = self.index;
        if i >= d.operations() || owner.original_retained_envelope(&d.request()?)? != d.envelope {
            return Err(JournalError::Invariant("compact original recovery exact retained full envelope"));
        }
        let digest = local_commit::rows_digest_until(&owner.expected)?;
        let count = if digest == d.frontiers[i].rows { i }
            else if digest == d.frontiers[i + 1].rows { i + 1 }
            else { return Err(JournalError::Invariant("compact original recovery complete SQL third frontier")); };
        let manifest = d.manifest(count)?;
        let call = OriginalInspectionCall::begin(&mut owner.journal.as_mut().expect("same compact Journal").connection, owner.bounds)?;
        let result = prefix::observe_prefix(&call.connection, &d.envelope, &manifest, count);
        call.finish(result)?;
        owner.verify()
    }
}

impl<'namespace> OriginalUnixRestoredJournal<'namespace> {
    /// Full original memory planning; original rows/cursor/provenance stay intact.
    pub fn prepare_received_original_compact_prefix(&mut self, request: &ContentId,
        approved_origin: &[u8; 32], maximum_storage_entries: usize) -> Result<PreparedOriginalUnixCompactPrefix> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        self.verify()?;
        let envelope = self.original_retained_envelope(request)?;
        if envelope.source.public_key != *approved_origin || maximum_storage_entries == 0 {
            return Err(JournalError::Invariant("compact original current approved source/bound"));
        }
        let baseline = self.current_original_manifest()?;
        let input_bytes = bounded_length(&(&envelope, &baseline), MAX_BYTES as u64)?;
        shape(&envelope, &baseline, self.next_local_turn, maximum_storage_entries.min(self.bounds.max_entries))?;
        let bounds = self.bounds;
        let initial = local_commit::rows_digest_until(&self.expected)?;
        let (frontiers, pins, manifest_bytes) = self.plan_original(maximum_storage_entries, |planner, charge| {
            charge.input(input_bytes)?;
            let actual = metadata::planning_rows(planner, &baseline.space_id, bounds, charge)?;
            if local_commit::rows_digest_until(&actual)? != initial {
                return Err(JournalError::Invariant("compact original full initial SQL differs"));
            }
            drop(actual);
            prefix::observe_prefix(&planner.connection, &envelope, &baseline, 0)?;
            let mut frontiers = vec![Frontier { rows: initial.clone(), root: baseline.root()? }];
            let mut current = baseline.clone();
            let mut pins = 0u64;
            let mut manifest_bytes = 0u64;
            for index in 0..envelope.signed_page.page.operations.len() {
                crate::backup_image::inspection_deadline::check()?;
                let next = projected(&envelope, &current, index)?;
                let bytes = bounded_length(&next, local_commit::MAX_INPUT_BYTES)?;
                charge.input(bytes)?;
                manifest_bytes = manifest_bytes.max(bytes.checked_add(256)
                    .ok_or(JournalError::Invariant("compact original snapshot row byte overflow"))?);
                let mut chunks = BTreeSet::new();
                for entry in next.entries.values() {
                    crate::backup_image::inspection_deadline::check()?;
                    if let Some(content) = &entry.content {
                        for chunk in &content.chunks {
                            crate::backup_image::inspection_deadline::check()?;
                            chunks.insert(chunk.content_id.clone());
                        }
                    }
                }
                pins = pins.checked_add(chunks.len() as u64)
                    .ok_or(JournalError::Invariant("compact original total full snapshot pin overflow"))?;
                drop(chunks);
                let (_, rows) = apply_sql(planner, &envelope, index, &current, &next, bounds, true, Some(&mut *charge))?;
                let audited = metadata::planning_rows(planner, &baseline.space_id, bounds, charge)?;
                if local_commit::rows_digest_until(&audited)? != rows {
                    return Err(JournalError::Invariant("compact original complete planned SQL differs"));
                }
                drop(audited);
                prefix::observe_prefix(&planner.connection, &envelope, &next, index + 1)?;
                frontiers.push(Frontier { rows, root: next.root()? });
                current = next;
            }
            Ok((frontiers, pins, manifest_bytes))
        })?;
        let mut operation_bytes = 0u64;
        for signed in &envelope.signed_page.page.operations {
            operation_bytes = operation_bytes.max(bounded_length(&signed.operation, MAX_BYTES as u64)?
                .checked_add(512).ok_or(JournalError::Invariant("compact original operation row byte overflow"))?);
        }
        let operations = envelope.signed_page.page.operations.len() as u64;
        self.admit_local_storage_transactions(BTreeMap::from([
            ("operations", (operations, operation_bytes)), ("snapshots", (operations, manifest_bytes)),
            ("snapshot_objects", (pins, 192)), ("current_manifests", (operations, 160)),
            ("gc_invalidations", (0, 128)), ("rename_observations", (0, 0)),
        ]), operations, maximum_storage_entries, true)?;
        let loan = self.io.as_ref().expect("same compact IO").session_loan()?;
        let binding = loan.binding()?;
        let keys = loan.observed_keys()?.map(|key| (key.device, key.inode, key.uid));
        let described = Description { tag: TAG.into(), envelope, baseline, keys,
            inspection: inspection_digest(bounds)?, maximum_storage_entries,
            first_turn: self.next_local_turn, frontiers };
        bounded_length(&described, MAX_BYTES as u64)?;
        let bytes = serde_json::to_vec(&described)?;
        OriginalUnixCompactPrefixDescription::decode(&bytes)?;
        self.check_execution()?;
        Ok(PreparedOriginalUnixCompactPrefix { binding, described, bytes })
    }

    pub fn observe_received_original_compact_prefix(&mut self, prepared: &PreparedOriginalUnixCompactPrefix,
        count: usize) -> Result<Manifest> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        self.verify()?;
        let d = &prepared.described;
        let loan = self.io.as_ref().expect("same compact IO").session_loan()?;
        loan.verify_binding(&prepared.binding)?;
        let keys = loan.observed_keys()?.map(|key| (key.device, key.inode, key.uid));
        if count > d.operations() || inspection_digest(self.bounds)? != d.inspection
            || keys != d.keys
            || self.next_local_turn != d.first_turn + count as u32
            || local_commit::rows_digest_until(&self.expected)? != d.frontiers[count].rows {
            return Err(JournalError::Invariant("compact original same session/complete SQL/turn/bounds"));
        }
        let manifest = d.manifest(count)?;
        let call = OriginalInspectionCall::begin(&mut self.journal.as_mut().expect("same compact Journal").connection, self.bounds)?;
        let result = prefix::observe_prefix(&call.connection, &d.envelope, &manifest, count);
        call.finish(result)?;
        self.verify()?;
        Ok(manifest)
    }

    pub fn plan_received_original_compact_next(&mut self, prepared: &PreparedOriginalUnixCompactPrefix,
        index: usize, maximum_storage_entries: usize) -> Result<OriginalUnixCompactPrefixStepPrediction> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        if index >= prepared.operations() {
            return Err(JournalError::Invariant("compact original next step index"));
        }
        let before = self.observe_received_original_compact_prefix(prepared, index)?;
        self.compact_predict_next(&prepared.described, index, before, maximum_storage_entries, false)
    }

    /// Share the final readonly full-prefix/device audit under the same actual
    /// session. This observation does not grant approval, creator or close rights.
    pub fn observe_received_original_compact_final_prefix_device(&mut self,
        prepared: &PreparedOriginalUnixCompactPrefix)
        -> Result<(Manifest, sync_extend_core_model::DeviceId)> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        if self.poisoned {
            return Err(JournalError::Invariant("compact original failed mutation retained"));
        }
        self.poisoned = true;
        let result = (|| -> Result<(Manifest, sync_extend_core_model::DeviceId)> {
            let io = self.io.as_ref().ok_or(JournalError::Invariant("compact original IO closed"))?;
            io.verify()?;
            let loan = io.session_loan()?;
            loan.verify_binding(&prepared.binding)?;
            let d = &prepared.described;
            let count = d.operations();
            let keys = loan.observed_keys()?.map(|key| (key.device, key.inode, key.uid));
            if keys != d.keys || inspection_digest(self.bounds)? != d.inspection
                || self.next_local_turn != d.first_turn + count as u32
                || local_commit::rows_digest_until(&self.expected)? != d.frontiers[count].rows {
                return Err(JournalError::Invariant("compact final complete SQL/turn/keys/bounds differs"));
            }
            let manifest = d.manifest(count)?;
            drop(loan);
            let observed = self.audit_state(OriginalAuditRead::FinalOriginalPrefixDevice {
                envelope: &d.envelope, manifest: &manifest, count,
            }, true)?;
            let current = observed.current.ok_or(JournalError::Invariant("compact final manifest absent"))?;
            let device = observed.device.ok_or(JournalError::Invariant("compact final device absent"))?;
            self.check_execution()?;
            Ok((current, device))
        })();
        if result.is_ok() { self.poisoned = false; }
        result
    }

    fn compact_predict_next(&mut self, d: &Description, index: usize, before: Manifest,
        maximum_storage_entries: usize, already_after: bool) -> Result<OriginalUnixCompactPrefixStepPrediction> {
        let _execution_scope = self.execution_scope();
        self.check_execution()?;
        if maximum_storage_entries != d.maximum_storage_entries {
            return Err(JournalError::Invariant("compact original next exact storage entry bound"));
        }
        let after = projected(&d.envelope, &before, index)?;
        if before.root()? != d.frontiers[index].root || after.root()? != d.frontiers[index + 1].root {
            return Err(JournalError::Invariant("compact original prediction complete roots"));
        }
        if !already_after {
            let bounds = self.bounds;
            let input = bounded_length(&(&d.envelope, &before, &after), local_commit::MAX_INPUT_BYTES)?;
            let digest = self.plan_original(maximum_storage_entries, |planner, charge| {
                charge.input(input)?;
                let initial = metadata::planning_rows(planner, &before.space_id, bounds, charge)?;
                if local_commit::rows_digest_until(&initial)? != d.frontiers[index].rows {
                    return Err(JournalError::Invariant("compact original next complete SQL before"));
                }
                drop(initial);
                prefix::observe_prefix(&planner.connection, &d.envelope, &before, index)?;
                let (_, rows) = apply_sql(planner, &d.envelope, index, &before, &after, bounds, true, Some(&mut *charge))?;
                let actual = metadata::planning_rows(planner, &before.space_id, bounds, charge)?;
                if local_commit::rows_digest_until(&actual)? != rows || rows != d.frontiers[index + 1].rows {
                    return Err(JournalError::Invariant("compact original next complete SQL after"));
                }
                drop(actual);
                prefix::observe_prefix(&planner.connection, &d.envelope, &after, index + 1)?;
                Ok(rows)
            })?;
            if digest != d.frontiers[index + 1].rows {
                return Err(JournalError::Invariant("compact original deterministic full SQL replan"));
            }
        }
        self.check_execution()?;
        Ok(OriginalUnixCompactPrefixStepPrediction { request: d.request()?, index, before, after,
            before_rows: d.frontiers[index].rows.clone(), after_rows: d.frontiers[index + 1].rows.clone(), already_after })
    }

    pub fn reopen_received_original_compact_prefix_until(io: sync_extend_platform_fs::FreshUnixNativeSqliteIo<'namespace>,
        description: OriginalUnixCompactPrefixDescription, index: usize, bounds: NodeInspectionBounds, deadline: Instant)
        -> std::result::Result<PendingOriginalUnixCompactPrefixJournal<'namespace>, OriginalUnixRestoredJournalFailure<'namespace>> {
        let described = description.described;
        let frontier = CompactFrontier { description: &described, index };
        let before = described.frontiers.get(index).unwrap_or(&described.frontiers[0]);
        let owner = Self::open_original_binding(io, None, Some((&before.rows, &before.root)),
            &described.envelope.signed_page.page.space_id, bounds, Some(deadline), None, Some(&frontier))?;
        let prepared = PreparedOriginalUnixCompactPrefix {
            binding: owner.io.as_ref().expect("verified compact actual IO").session_loan()
                .expect("verified compact loan").binding().expect("verified compact binding"),
            bytes: serde_json::to_vec(&described).expect("bounded decoded compact recipe"), described };
        Ok(PendingOriginalUnixCompactPrefixJournal { owner: Some(owner), prepared, index })
    }
}

impl<'namespace> PendingOriginalUnixCompactPrefixJournal<'namespace> {
    pub fn description(&self) -> Result<OriginalUnixCompactPrefixDescription> { self.prepared.description() }
    pub fn verify(&mut self) -> Result<()> {
        let d = &self.prepared.described;
        let owner = self.owner.as_mut().expect("same pending compact owner");
        let _execution_scope = owner.execution_scope();
        owner.check_execution()?;
        owner.verify()?;
        let loan = owner.io.as_ref().expect("same pending compact IO").session_loan()?;
        loan.verify_binding(&self.prepared.binding)?;
        let keys = loan.observed_keys()?.map(|key| (key.device, key.inode, key.uid));
        if inspection_digest(owner.bounds)? != d.inspection || keys != d.keys
            || owner.next_local_turn != d.first_turn + self.index as u32 {
            return Err(JournalError::Invariant("compact original pending exact inspection bounds"));
        }
        super::super::OriginalRecoveryFrontier::verify_opened_original(
            &CompactFrontier { description: d, index: self.index }, owner)
    }
    pub fn is_after(&mut self) -> Result<bool> {
        self.verify()?;
        let owner = self.owner.as_ref().unwrap();
        let _execution_scope = owner.execution_scope();
        owner.check_execution()?;
        let actual = local_commit::rows_digest_until(&owner.expected)?;
        let q = &self.prepared.described.frontiers;
        if actual == q[self.index].rows { Ok(false) }
        else if actual == q[self.index + 1].rows { Ok(true) }
        else { Err(JournalError::Invariant("compact original pending complete SQL third frontier")) }
    }
    pub fn plan_next(&mut self, maximum_storage_entries: usize) -> Result<OriginalUnixCompactPrefixStepPrediction> {
        let already_after = self.is_after()?;
        let d = &self.prepared.described;
        let _execution_scope = self.owner.as_ref().unwrap().execution_scope();
        self.owner.as_ref().unwrap().check_execution()?;
        let before = d.manifest(self.index)?;
        let owner = self.owner.as_mut().unwrap();
        // is_after rechecks the complete prefix under the same owner. SQL-after
        // is readonly: no memory apply_sql, SQL mutation or native replay.
        owner.compact_predict_next(d, self.index, before, maximum_storage_entries, already_after)
    }
    pub fn device(&mut self) -> Result<sync_extend_core_model::DeviceId> {
        self.verify()?;
        self.owner.as_mut().unwrap().original_metadata_device()
    }
    pub fn verify_archive_source(&mut self, source: &ContentId, image: &ContentId) -> Result<()> {
        self.verify()?;
        self.owner.as_mut().unwrap().verify_original_archive_source(source, image)
    }
    pub fn verify_transition_input(&mut self, transition: &ordered::OriginalUnixTransitionRecord,
        intent: &[u8]) -> Result<()> {
        self.verify()?;
        self.owner.as_mut().unwrap().verify_original_transition_input(transition, intent)
    }
    /// A dedicated pending owner may attempt native work only at the exact
    /// complete Q-before. Q-after remains readonly with no effect replay.
    pub fn require_before_native(&mut self) -> Result<()> {
        if self.is_after()? {
            return Err(JournalError::Invariant("compact original native requires complete SQL before"));
        }
        Ok(())
    }
    pub fn close_retaining(mut self) -> std::result::Result<sync_extend_platform_fs::ClosedUnixOriginalResources,
        OriginalUnixRestoredJournalFailure<'namespace>> {
        self.owner.take().expect("same pending compact owner").close_retaining()
    }
}
impl Drop for PendingOriginalUnixCompactPrefixJournal<'_> {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.take() { let _ = Box::leak(Box::new(owner)); }
    }
}
