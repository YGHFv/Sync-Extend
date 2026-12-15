//! Bounded schema076 descriptive Unix retention records and conservative pins.
//!
//! Stored keys, generation digests and source rows never reconstruct a native
//! owner, original descriptor, close receipt or permission to release an object.
//! Actual original-generation/member verification belongs to the retained native
//! producer. The Linux original-Journal child owns the native writer; this
//! portable decoder never restores its session or member-close permissions.
use crate::{JournalError, JournalStorageColumn, JournalStorageColumnValue, JournalStoredRow, Result};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use sync_extend_core_model::{ContentId, DeviceId, EntryId, SnapshotId, SpaceId};

pub(crate) const PREFIX: &str = "unix_recovered_history_";
pub(crate) const RETAIN: &str = "unix_recovered_history_retain:v1:";
pub(crate) const RELEASE: &str = "unix_recovered_history_release:v1:";
pub(crate) const CONTROL: &str = "unix_recovered_history_control:v1:";
pub(crate) const MAX_CONTROLS: u32 = 256;
const MAX_RECORD_BYTES: usize = 65_536;
const MAX_RECORDS: usize = 128;
const MAX_PINS: usize = 512;
const MAX_CHUNK_BYTES: u32 = 4 * 1024 * 1024;
pub(crate) type NativeKey = (u64, u64, u32);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UnixRecoveredRetentionControl {
    pub(crate) revision: u32,
    pub(crate) previous: Option<ContentId>,
    pub(crate) action: String,
    pub(crate) retention_id: EntryId,
    pub(crate) mapping: ContentId,
    pub(crate) generation: u32,
    pub(crate) generation_record: ContentId,
    pub(crate) before_rows: ContentId,
    pub(crate) after_effect_rows: ContentId,
    pub(crate) basis: ContentId,
    pub(crate) before_gc: BTreeSet<EntryId>,
    pub(crate) after_gc: BTreeSet<EntryId>,
    pub(crate) new_gc: BTreeSet<EntryId>,
    pub(crate) members: BTreeMap<ContentId, (NativeKey, NativeKey)>,
    // This is a bounded row-value commitment witness, not native authority.
    // It proves the exact insertion-only relationship to a closed frame's
    // complete rows digest, including the unchanged noncontrol rows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) before_fingerprints: Vec<ContentId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) effect_positions: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) control_position: Option<u32>,
}
impl UnixRecoveredRetentionControl {
    pub(crate) fn digest(&self) -> Result<ContentId> {
        Ok(ContentId::hash(&serde_json::to_vec(self)?))
    }

    pub(crate) fn effect_rows(&self, mapping: &UnixRecoveredRetentionMapping,
        release: Option<&UnixRecoveredRetentionRelease>) -> Result<RetentionRows> {
        if self.mapping != mapping.digest()? || self.retention_id != mapping.retention_id
            || self.members.keys().ne(mapping.pins.keys())
        { return Err(invalid()); }
        let mut rows = RetentionRows::new();
        let (name, value) = match self.action.as_str() {
            "retain" if self.before_rows == mapping.before_rows && self.generation == mapping.generation && self.generation_record == mapping.generation_record =>
                (format!("{RETAIN}{}", mapping.retention_id), serde_json::to_string(mapping)?),
            "release" if self.new_gc.is_empty() => {
                let release = release.ok_or_else(invalid)?;
                if release.before_rows != self.before_rows || release.retention_id != self.retention_id
                    || release.mapping != self.mapping || release.generation != self.generation
                    || release.generation_record != self.generation_record || !(release.tag.ends_with(".v2") || release.tag.ends_with(".v3") || release.tag.ends_with(".successor.v1"))
                { return Err(invalid()); }
                (format!("{RELEASE}{}", mapping.retention_id), serde_json::to_string(release)?)
            },
            _ => return Err(invalid()),
        };
        let (key, columns) = state_row(name, value); rows.insert(key, columns);
        for id in &self.new_gc {
            rows.insert(("gc_invalidations".into(), vec![id.to_string()]),
                vec![text("mark_id", id.to_string())]);
        }
        Ok(rows)
    }

    /// Reconstruct only the uniquely permitted inserted rows. Every old row
    /// commitment remains in the same relative position. A forged counter,
    /// endpoint, or noncontrol basis cannot replace this complete-row proof.
    pub(crate) fn after_rows(&self, mapping: &UnixRecoveredRetentionMapping,
        release: Option<&UnixRecoveredRetentionRelease>) -> Result<ContentId> {
        if self.before_fingerprints.is_empty()
            || self.before_fingerprints.len() > sync_extend_core_model::limits::MAX_ENTRIES
            || fingerprints_digest(&self.before_fingerprints) != self.before_rows
        { return Err(invalid()); }
        let effects = row_commitments(&self.effect_rows(mapping, release)?)?;
        if effects.len() != self.effect_positions.len() { return Err(invalid()); }
        let mut fingerprints = self.before_fingerprints.clone();
        let mut previous = None;
        for ((_, fingerprint), position) in effects.into_iter().zip(&self.effect_positions) {
            let position = *position as usize;
            if previous.is_some_and(|old| position <= old) || position > fingerprints.len() {
                return Err(invalid());
            }
            fingerprints.insert(position, fingerprint); previous = Some(position);
        }
        if fingerprints_digest(&fingerprints) != self.after_effect_rows { return Err(invalid()); }
        let (key, columns) = state_row(format!("{CONTROL}{:04}", self.revision), serde_json::to_string(self)?);
        let fingerprint = row_fingerprint(&key, &columns)?;
        let position = self.control_position.ok_or_else(invalid)? as usize;
        if position > fingerprints.len() { return Err(invalid()); }
        fingerprints.insert(position, fingerprint);
        Ok(fingerprints_digest(&fingerprints))
    }
}

pub(crate) type RetentionRowKey = (String, Vec<String>);
pub(crate) type RetentionRows = BTreeMap<RetentionRowKey, Vec<JournalStorageColumn>>;
fn text(name: &str, value: String) -> JournalStorageColumn {
    JournalStorageColumn { name: name.into(), value: JournalStorageColumnValue::Text(value) }
}
pub(crate) fn state_row(name: String, value: String) -> (RetentionRowKey, Vec<JournalStorageColumn>) {
    (("local_state".into(), vec![name.clone()]), vec![text("key", name), text("value", value)])
}
pub(crate) fn row_fingerprint(key: &RetentionRowKey, columns: &[JournalStorageColumn]) -> Result<ContentId> {
    crate::storage_inventory::reader::hash(&(
        "sync-extend.actual-journal-row-values.v1", &key.0, &key.1, columns,
    ))
}
pub(crate) fn fingerprints_digest(fingerprints: &[ContentId]) -> ContentId {
    let mut hash = blake3::Hasher::new();
    hash.update(b"sync-extend.actual-unix-session-complete-rows.v1");
    hash.update(&(fingerprints.len() as u64).to_le_bytes());
    for fingerprint in fingerprints { hash.update(fingerprint.as_str().as_bytes()); }
    ContentId::from_hasher(&hash)
}

/// The same table order, declared primary-key types, column order, and row
/// fingerprint spelling as the actual complete capacity reader. Numeric SQL
/// keys are ordered numerically; text keys use SQLite's binary text order.
pub(crate) fn row_commitments(rows: &RetentionRows) -> Result<Vec<(RetentionRowKey, ContentId)>> {
    use crate::storage_inventory::reader::ColumnKind;
    #[derive(Eq, PartialEq, Ord, PartialOrd)]
    enum Key { Integer(u64), Text(String) }
    let mut result = Vec::with_capacity(rows.len());
    for spec in crate::storage_inventory::tables() {
        let mut primary: Vec<_> = spec.columns.iter().filter(|column| column.primary_key != 0).collect();
        primary.sort_by_key(|column| column.primary_key);
        let mut table = Vec::new();
        for (key, columns) in rows.iter().filter(|((table, _), _)| table == spec.name) {
            crate::backup_image::inspection_deadline::check()?;
            if key.1.len() != primary.len() || columns.len() != spec.columns.len()
                || columns.iter().zip(spec.columns).any(|(actual, expected)| actual.name != expected.name)
            { return Err(invalid()); }
            let mut order = Vec::new();
            for (value, column) in key.1.iter().zip(&primary) {
                let actual = &columns.iter().find(|actual| actual.name == column.name).ok_or_else(invalid)?.value;
                order.push(match (column.kind, actual) {
                    (ColumnKind::Integer, JournalStorageColumnValue::Integer(number)) if value == &number.to_string() => Key::Integer(*number),
                    (ColumnKind::Text(_) | ColumnKind::Utf8 { .. }, JournalStorageColumnValue::Text(text)) if value == text => Key::Text(text.clone()),
                    _ => return Err(invalid()),
                });
            }
            table.push((order, key.clone(), row_fingerprint(key, columns)?));
        }
        table.sort_by(|a, b| a.0.cmp(&b.0));
        result.extend(table.into_iter().map(|(_, key, digest)| (key, digest)));
    }
    if result.len() != rows.len() { return Err(invalid()); }
    Ok(result)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UnixRecoveredRetentionMapping {
    pub(crate) tag: String,
    pub(crate) retention_id: EntryId,
    pub(crate) archive: ContentId,
    pub(crate) source: ContentId,
    pub(crate) source_image: ContentId,
    pub(crate) source_catalog: ContentId,
    pub(crate) source_rows: ContentId,
    pub(crate) space: SpaceId,
    pub(crate) device: DeviceId,
    pub(crate) data: String,
    pub(crate) worktree: String,
    pub(crate) worktree_key: NativeKey,
    pub(crate) native_keys: [NativeKey; 7],
    pub(crate) generation: u32,
    pub(crate) generation_record: ContentId,
    pub(crate) root: SnapshotId,
    pub(crate) before_rows: ContentId,
    pub(crate) pins: BTreeMap<ContentId, u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) retirement_request: Option<UnixRetirementRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) retirement_clock: Option<Vec<crate::JournalStorageColumn>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnixRetirementRequest {
    pub request_digest: ContentId,
    pub snapshot: SnapshotId,
    pub minimum_days: u32,
}

pub(crate) const RETIREMENT_REQUEST_TAG: &str = "sync-extend.unix-recovered-retirement-request.v1";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UnixRecoveredRetentionRelease {
    pub(crate) tag: String,
    pub(crate) retention_id: EntryId,
    pub(crate) mapping: ContentId,
    pub(crate) pins: ContentId,
    pub(crate) generation: u32,
    pub(crate) generation_record: ContentId,
    pub(crate) before_rows: ContentId,
    pub(crate) native_keys: [NativeKey; 7],
    pub(crate) released_at_ms: u64,
    // v1/v2 canonical bytes omit this field. Only v3 describes transfer of
    // actual member custody, never successful original descriptor closure.
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) custody_transferred: bool,
}
fn is_false(value: &bool) -> bool { !*value }

pub(crate) struct UnixRecoveredRetentionAudit {
    pub(crate) mapping: UnixRecoveredRetentionMapping,
    pub(crate) release: Option<UnixRecoveredRetentionRelease>,
}

fn invalid() -> JournalError {
    JournalError::Invariant("exact bounded Unix recovered retention record required")
}

// This is an archived spelling check, independent of the inspecting host OS.
// It performs no filesystem operation and cannot grant access to either root.
fn path(value: &str) -> bool {
    value.starts_with('/') && value.len() <= 4096 && !value.contains(['\\', '\0'])
        && value.split('/').skip(1).all(|part| {
            !part.is_empty() && part.len() <= 255 && !matches!(part, "." | "..")
        })
}

fn valid_key(key: &NativeKey) -> bool {
    // Reuse the current core typed dev/inode domain (1..=i64::MAX), which
    // excludes generation-budget Key::future()'s all-MAX width placeholder.
    // UID is an equality expectation only: UID0 is legal, and no UID value
    // supplies owner authority or acquires a new standalone sentinel meaning.
    sync_extend_core_model::storage_retirement_unix::UnixStorageRetirementKey {
        device: key.0,
        inode: key.1,
    }.validate().is_ok()
}

fn keys(value: &[NativeKey; 7]) -> Result<()> {
    if value.iter().any(|key| !valid_key(key))
        || value.iter().map(|key| (key.0, key.1)).collect::<BTreeSet<_>>().len() != value.len()
    {
        return Err(invalid());
    }
    Ok(())
}

impl UnixRecoveredRetentionMapping {
    pub(crate) fn digest(&self) -> Result<ContentId> {
        Ok(ContentId::hash(&serde_json::to_vec(self)?))
    }

    pub(crate) fn pins_digest(&self) -> Result<ContentId> {
        Ok(ContentId::hash(&serde_json::to_vec(&self.pins)?))
    }

    pub(crate) fn validate(&self) -> Result<()> {
        keys(&self.native_keys)?;
        let tag = if self.retirement_request.is_some() {
            RETIREMENT_REQUEST_TAG
        } else {
            "sync-extend.unix-recovered-retention.v1"
        };
        if self.tag != tag || (self.retirement_clock.is_some() && self.retirement_request.is_none())
            || self.generation >= 64
            || self.pins.is_empty() || self.pins.len() > MAX_PINS
            || self.pins.values().any(|length| !(1..=MAX_CHUNK_BYTES).contains(length))
            || !path(&self.data) || !path(&self.worktree)
            || self.data == self.worktree
            || self.data.starts_with(&format!("{}/", self.worktree))
            || self.worktree.starts_with(&format!("{}/", self.data))
            || !valid_key(&self.worktree_key)
            || self.native_keys.iter().any(|key| (key.0, key.1) == (self.worktree_key.0, self.worktree_key.1))
            // Slot0 is the actual nsfs namespace key, whose st_uid need not
            // equal this process's euid. Only data + database slots share the
            // private worktree owner expectation; UID0 remains valid in either.
            || self.native_keys[1..].iter().any(|key| key.2 != self.worktree_key.2)
            || serde_json::to_vec(self)?.len() > MAX_RECORD_BYTES
        {
            return Err(invalid());
        }
        Ok(())
    }
}

impl UnixRecoveredRetentionRelease {
    pub(crate) fn validate(&self) -> Result<()> {
        keys(&self.native_keys)?;
        crate::sql_integer(self.released_at_ms)?;
        if !matches!(self.tag.as_str(), "sync-extend.unix-recovered-retention-release.v1" | "sync-extend.unix-recovered-retention-release.v2" | "sync-extend.unix-recovered-retention-release.v3" | "sync-extend.unix-recovered-retention-release.successor.v1")
            || self.custody_transferred != self.tag.ends_with(".v3")
            || self.generation >= 64
            || serde_json::to_vec(self)?.len() > MAX_RECORD_BYTES
        {
            return Err(invalid());
        }
        Ok(())
    }
}

#[derive(Default)]
struct Records {
    mappings: BTreeMap<EntryId, UnixRecoveredRetentionMapping>,
    releases: BTreeMap<EntryId, UnixRecoveredRetentionRelease>,
    controls: BTreeMap<u32, UnixRecoveredRetentionControl>,
    count: usize,
}

impl Records {
    fn insert(&mut self, key: &str, value: &str) -> Result<()> {
        self.count += 1;
        if self.count > MAX_RECORDS * 2 + MAX_CONTROLS as usize || key.len() > 256
            || value.is_empty() || value.len() > MAX_RECORD_BYTES
        {
            return Err(invalid());
        }
        if let Some(id) = key.strip_prefix(RETAIN) {
            let mapping: UnixRecoveredRetentionMapping = serde_json::from_str(value)?;
            mapping.validate()?;
            if id != mapping.retention_id.as_str()
                || serde_json::to_string(&mapping)? != value
                || self.mappings.insert(mapping.retention_id.clone(), mapping).is_some()
            {
                return Err(invalid());
            }
        } else if let Some(id) = key.strip_prefix(RELEASE) {
            let release: UnixRecoveredRetentionRelease = serde_json::from_str(value)?;
            release.validate()?;
            if id != release.retention_id.as_str()
                || serde_json::to_string(&release)? != value
                || self.releases.insert(release.retention_id.clone(), release).is_some()
            {
                return Err(invalid());
            }
        } else if let Some(revision) = key.strip_prefix(CONTROL) {
            let control: UnixRecoveredRetentionControl = serde_json::from_str(value)?;
            if revision != format!("{:04}", control.revision)
                || !(1..=MAX_CONTROLS).contains(&control.revision)
                || control.generation >= 64
                || !matches!(control.action.as_str(), "retain" | "release")
                || control.members.is_empty() || control.members.len() > MAX_PINS
                || control.members.values().any(|(member, parent)| !valid_key(member) || !valid_key(parent))
                || control.before_gc.len() > sync_extend_core_model::limits::MAX_ENTRIES
                || control.after_gc.len() > sync_extend_core_model::limits::MAX_ENTRIES
                || control.new_gc.len() > sync_extend_core_model::limits::MAX_ENTRIES
                || control.before_fingerprints.is_empty() != control.control_position.is_none()
                || control.effect_positions.is_empty() != control.control_position.is_none()
                || control.before_fingerprints.len() > sync_extend_core_model::limits::MAX_ENTRIES
                || control.control_position.is_some() && control.effect_positions.len() != control.new_gc.len() + 1
                || control.after_gc != control.before_gc.union(&control.new_gc).cloned().collect::<BTreeSet<_>>()
                || !control.before_gc.is_disjoint(&control.new_gc)
                || serde_json::to_string(&control)? != value
                || self.controls.insert(control.revision, control).is_some()
            { return Err(invalid()); }
        } else {
            return Err(invalid());
        }
        if self.mappings.len() > MAX_RECORDS || self.releases.len() > MAX_RECORDS {
            return Err(invalid());
        }
        Ok(())
    }

    fn finish(mut self) -> Result<Vec<UnixRecoveredRetentionAudit>> {
        let mut previous = None;
        let mut revision = 0;
        let mut retained = BTreeMap::new();
        let mut released = BTreeSet::new();
        let mut previous_endpoint: Option<(u32, ContentId, Option<ContentId>)> = None;
        for control in self.controls.values() {
            revision += 1;
            let mapping = self.mappings.get(&control.retention_id).ok_or_else(invalid)?;
            if control.revision != revision || control.previous != previous
                || control.mapping != mapping.digest()?
                || control.members.keys().ne(mapping.pins.keys())
                || control.control_position.is_none() && (previous_endpoint.as_ref().is_some_and(|(_, _, rows)| rows.is_some())
                    || control.action == "release" && self.releases.get(&control.retention_id).is_some_and(|r| r.custody_transferred))
            { return Err(invalid()); }
            if control.action == "retain" {
                if control.generation != mapping.generation || control.generation_record != mapping.generation_record || control.before_rows != mapping.before_rows
                    || retained.insert(control.retention_id.clone(), control).is_some()
                { return Err(invalid()); }
            } else if retained.get(&control.retention_id).is_none_or(|retained| retained.members != control.members)
                || !released.insert(control.retention_id.clone())
                || self.releases.get(&control.retention_id).is_none_or(|r| r.generation != control.generation || r.generation_record != control.generation_record || r.before_rows != control.before_rows)
                || !control.new_gc.is_empty()
            { return Err(invalid()); }
            let after = if control.control_position.is_some() {
                Some(control.after_rows(mapping, self.releases.get(&control.retention_id))?)
            } else { None };
            if previous_endpoint.as_ref().is_some_and(|(generation, record, rows)| {
                *generation > control.generation
                    || *generation == control.generation
                        && (record != &control.generation_record || rows.as_ref().is_some_and(|r| r != &control.before_rows))
            }) { return Err(invalid()); }
            previous_endpoint = Some((control.generation, control.generation_record.clone(), after));
            previous = Some(control.digest()?);
        }
        let mut result = Vec::new();
        let mut lengths = BTreeMap::new();
        let mut active = BTreeSet::new();
        for (id, mapping) in self.mappings {
            let release = self.releases.remove(&id);
            if let Some(release) = &release {
                if release.mapping != mapping.digest()?
                    || release.tag.ends_with(".successor.v1") && !released.contains(&id)
                    || release.pins != mapping.pins_digest()?
                    || if release.tag.ends_with(".v2") || release.tag.ends_with(".v3") {
                        release.generation != mapping.generation
                            || release.generation_record != mapping.generation_record
                            || !released.contains(&id)
                    } else { release.generation <= mapping.generation
                        || release.generation_record == mapping.generation_record }
                    || release.before_rows == mapping.before_rows
                    || release.native_keys != mapping.native_keys
                {
                    return Err(invalid());
                }
            }
            for (id, length) in &mapping.pins {
                if lengths.insert(id.clone(), *length).is_some_and(|old| old != *length) {
                    return Err(invalid());
                }
            }
            if release.is_none() {
                active.extend(mapping.pins.keys().cloned());
                if active.len() > MAX_PINS {
                    return Err(invalid());
                }
            }
            result.push(UnixRecoveredRetentionAudit { mapping, release });
        }
        if !self.releases.is_empty() {
            return Err(invalid());
        }
        Ok(result)
    }
}

/// Portable descriptive validation uses the same exact decoder on every host.
/// The caller retains its original readonly transaction, authorizer and budget.
pub(crate) fn audit_source(connection: &Connection) -> Result<Vec<UnixRecoveredRetentionAudit>> {
    audit(connection)
}

pub(crate) fn audit(connection: &Connection) -> Result<Vec<UnixRecoveredRetentionAudit>> {
    // The maintenance decoder calls the typed core below while validating its
    // records. Public consumers enter here, so retirement evidence is fully
    // checked once without effective-hold -> retention -> effective recursion.
    crate::native_history_retirement::audit(connection)?;
    audit_for_maintenance(connection)
}

pub(crate) fn audit_for_maintenance(connection: &Connection) -> Result<Vec<UnixRecoveredRetentionAudit>> {
    let mut query = connection.prepare(
        "SELECT CASE WHEN length(CAST(key AS BLOB))<=256 THEN key ELSE '' END,
         CASE WHEN length(CAST(value AS BLOB))<=65536 THEN value ELSE '' END
         FROM main.local_state WHERE instr(key,?1)=1 ORDER BY key LIMIT 513",
    )?;
    let mut records = Records::default();
    let mut baselines=BTreeMap::new();
    for row in query.query_map([PREFIX], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })? {
        let (key, value) = row?;
        records.insert(&key, &value)?;
        if key.starts_with(CONTROL){
            let control:UnixRecoveredRetentionControl=serde_json::from_str(&value)?;
            if control.action=="retain"{baselines.insert(control.retention_id,control.before_fingerprints.into_iter().collect::<BTreeSet<_>>());}
        }
    }
    let records = records.finish()?;
    if records.is_empty() {
        return Ok(records);
    }
    let version: u32 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if !matches!(version,76|77|78) {
        return Err(invalid());
    }
    let view = crate::JournalReadView { connection, dav_read_charge_cache: None };
    let space = view.state("space_id")?;
    let device = view.state("device_id")?;
    let worktree = view.state("worktree")?;
    for record in &records {
        let mapping = &record.mapping;
        if space.as_deref() != Some(mapping.space.as_str())
            || device.as_deref() != Some(mapping.device.as_str())
            || worktree.as_deref() != Some(mapping.worktree.as_str())
        {
            return Err(invalid());
        }
        let source: (String, String, String) = connection.query_row(
            "SELECT image_digest,catalog_digest,rows_digest FROM main.native_history_sources
             WHERE source_digest=?1 AND space_id=?2",
            params![mapping.source.as_str(), mapping.space.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        if source != (mapping.source_image.to_string(), mapping.source_catalog.to_string(), mapping.source_rows.to_string()) {
            return Err(invalid());
        }
        let root: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM main.snapshots WHERE space_id=?1 AND snapshot_id=?2)",
            params![mapping.space.as_str(), mapping.root.as_str()], |row| row.get(0),
        )?;
        if !root {
            return Err(invalid());
        }
        // Historical mappings remain unchanged. A later generation may omit
        // only an object whose exact completed-disposal row already belonged
        // to that mapping's complete before-row witness. The outer maintenance
        // audit validates every such completion, retirement and native key.
        let mut completed_before=BTreeSet::new();
        if matches!(version,77|78) {
            if let Some(baseline)=baselines.get(&mapping.retention_id){
                let mut disposals=connection.prepare("SELECT retirement_hash,content_id,record_hash,CASE WHEN length(CAST(record_json AS BLOB))<=4096 THEN record_json ELSE '' END FROM main.unix_original_cas_disposals WHERE stage='complete' ORDER BY retirement_hash,content_id LIMIT 513")?;
                for (index,value) in disposals.query_map([],|row|Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,String>(2)?,row.get::<_,String>(3)?)))?.enumerate(){
                    crate::backup_image::inspection_deadline::check()?;
                    if index>=crate::native_history_retirement::MAX_STEPS{return Err(invalid());}
                    let(retirement,content,hash,json)=value?;
                    let disposal:crate::native_history_retirement::DisposalRecord=serde_json::from_str(&json)?;
                    if disposal.stage!="complete" || disposal.retirement.as_str()!=retirement || disposal.content.as_str()!=content
                        || disposal.digest()?.as_str()!=hash || serde_json::to_string(&disposal)?!=json{return Err(invalid());}
                    let key=("unix_original_cas_disposals".into(),vec![retirement,content,"complete".into()]);
                    let fingerprint=row_fingerprint(&key,&crate::native_history_retirement::disposal_columns(&disposal)?)?;
                    if baseline.contains(&fingerprint){completed_before.insert(disposal.content);}
                }
            }
        }
        let mut holds = connection.prepare(
            "SELECT content_id,min(length),max(length) FROM main.native_history_hold_objects
             WHERE source_digest=?1 AND kind='cas_chunk'
             GROUP BY content_id ORDER BY content_id LIMIT 513",
        )?;
        let mut count = 0;
        for row in holds.query_map([mapping.source.as_str()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, u32>(1)?, row.get::<_, u32>(2)?))
        })? {
            let (id, minimum, maximum) = row?;
            count += 1;
            let id: ContentId = id.parse()?;
            if count > MAX_PINS || minimum != maximum || !(1..=MAX_CHUNK_BYTES).contains(&minimum)
                || mapping.pins.get(&id) != Some(&minimum) && !(mapping.pins.get(&id).is_none() && completed_before.contains(&id))
            {
                return Err(invalid());
            }
        }
    }
    Ok(records)
}

pub(crate) fn active_pins(connection: &Connection) -> Result<BTreeSet<ContentId>> {
    let mut pins = BTreeSet::new();
    for record in audit(connection)? {
        if record.release.is_none() {
            pins.extend(record.mapping.pins.into_keys());
        }
        if pins.len() > MAX_PINS {
            return Err(invalid());
        }
    }
    Ok(pins)
}

/// Exact lengths for the shared archive verifier after its complete registered
/// readonly source audit. This returns descriptive CAS data, never authority.
impl crate::JournalBackupImage {
    pub fn recovered_unix_source_chunk_lengths(
        rows: &[JournalStoredRow], maximum: usize,
    ) -> Result<BTreeMap<ContentId, u32>> {
        if maximum == 0 || maximum > sync_extend_core_model::limits::MAX_ENTRIES
            || rows.len() > maximum
        {
            return Err(invalid());
        }
        let text = |row: &JournalStoredRow, name: &str| -> Result<String> {
            match row.columns().iter().find(|column| column.name == name).map(|column| &column.value) {
                Some(JournalStorageColumnValue::Text(value)) => Ok(value.clone()),
                _ => Err(invalid()),
            }
        };
        let mut records = Records::default();
        let mut result = crate::native_history_retirement::required_chunk_lengths_from_audited_rows(rows,maximum)?;
        let mut visits = 0usize;
        let mut insert = |id: ContentId, length: u32| -> Result<()> {
            visits = visits.checked_add(1).filter(|n| *n <= maximum).ok_or_else(invalid)?;
            if !(1..=MAX_CHUNK_BYTES).contains(&length)
                || result.insert(id, length).is_some_and(|old| old != length)
                || result.len() > maximum
            {
                return Err(invalid());
            }
            Ok(())
        };
        for row in rows {
            if row.table() == "local_state" {
                let key = text(row, "key")?;
                if key.starts_with(PREFIX) {
                    records.insert(&key, &text(row, "value")?)?;
                }
            }
        }
        // Released top-level mappings still describe immutable historical
        // members; their typed lengths do not release any inert source hold.
        for record in records.finish()? {
            if record.release.is_some(){continue;}
            for (id, length) in record.mapping.pins {
                insert(id, length)?;
            }
        }
        Ok(result)
    }
}
