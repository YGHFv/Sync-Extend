//! Complete original persisted chain. Read-only evidence; no restart issuer.
use super::{Stored, phase_evidence};
use crate::{JournalError, JournalStoredRow, Result};
use rusqlite::{Connection, Transaction, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use sync_extend_core_model::{ContentId, EntryId, persisted_rename::RenameObservationMap};

pub(super) const PREFIX: &str = "original.native-create.cursor.v1.";
const NAMESPACE: &str = "original.native-create.cursor.";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    version: u32,
    attempt: EntryId,
    reservation_digest: ContentId,
    phase_count: u32,
    tail_digest: Option<ContentId>,
}

/// Issued only inside the original history transaction after complete validation.
/// Exact phase bytes remain available for independent inspection.
pub struct OriginalNativePhaseChain {
    attempt: EntryId,
    exact_phase_json: Vec<String>,
    exact_digest: ContentId,
    intent_digest: ContentId,
    file_key: (u64, u64),
    parent_key: (u64, u64),
    payload_digest: ContentId,
    payload_bytes: u64,
}

impl OriginalNativePhaseChain {
    pub fn original_attempt(&self) -> &EntryId {
        &self.attempt
    }
    pub fn exact_phase_json(&self) -> &[String] {
        &self.exact_phase_json
    }
    pub fn exact_digest(&self) -> &ContentId {
        &self.exact_digest
    }
    pub fn verify_original_native(
        &self,
        intent: &[u8],
        file_key: (u64, u64),
        parent_key: (u64, u64),
        payload: &[u8],
    ) -> Result<()> {
        if self.intent_digest != ContentId::hash(intent)
            || self.file_key != file_key
            || self.parent_key != parent_key
            || self.payload_bytes != payload.len() as u64
            || self.payload_digest != ContentId::hash(payload)
            || self.exact_digest
                != ContentId::hash(&serde_json::to_vec(&(
                    1u32,
                    &self.attempt,
                    &self.exact_phase_json,
                ))?)
        {
            return Err(JournalError::Invariant(
                "original Final native values differ from persisted chain",
            ));
        }
        Ok(())
    }
}

fn cursor(key: &str, json: &str, stored: &Stored) -> Result<Cursor> {
    if json.len() > 4096 {
        return Err(JournalError::Invariant("original native cursor byte bound"));
    }
    let value: Cursor = serde_json::from_str(json)?;
    if value.version != 1
        || value.attempt != stored.attempt
        || value.phase_count > 4
        || value.reservation_digest != ContentId::hash(serde_json::to_string(stored)?.as_bytes())
        || key != format!("{PREFIX}{}", stored.attempt)
        || value.tail_digest.is_none() != (value.phase_count == 0)
        || serde_json::to_string(&value)? != json
    {
        return Err(JournalError::Invariant(
            "original native cursor canonical scope or progress differs",
        ));
    }
    Ok(value)
}

pub(super) fn insert(tx: &Transaction<'_>, exact_json: &str) -> Result<()> {
    let stored: Stored = serde_json::from_str(exact_json)?;
    let value = Cursor {
        version: 1,
        attempt: stored.attempt.clone(),
        reservation_digest: ContentId::hash(exact_json.as_bytes()),
        phase_count: 0,
        tail_digest: None,
    };
    let key = format!("{PREFIX}{}", value.attempt);
    let json = serde_json::to_string(&value)?;
    cursor(&key, &json, &stored)?;
    tx.execute("INSERT INTO local_state VALUES (?1,?2)", params![key, json])?;
    Ok(())
}

#[cfg(any(windows, target_os = "linux", all(target_os = "android", target_arch = "aarch64")))]
pub(super) fn advance(
    tx: &Transaction<'_>,
    stored: &Stored,
    phase: &phase_evidence::Phase,
    json: &str,
) -> Result<()> {
    let key = format!("{PREFIX}{}", stored.attempt);
    let prior: String = tx.query_row(
        "SELECT value FROM local_state WHERE key=?1",
        [&key],
        |row| row.get(0),
    )?;
    let mut value = cursor(&key, &prior, stored)?;
    if value.phase_count != phase.sequence || value.tail_digest != phase.predecessor {
        return Err(JournalError::Invariant(
            "original native phase disagrees with retained cursor",
        ));
    }
    value.phase_count += 1;
    value.tail_digest = Some(ContentId::hash(json.as_bytes()));
    let next = serde_json::to_string(&value)?;
    cursor(&key, &next, stored)?;
    if tx.execute(
        "UPDATE local_state SET value=?1 WHERE key=?2 AND value=?3",
        params![next, key, prior],
    )? != 1
    {
        return Err(JournalError::Invariant(
            "original native cursor conditional update failed",
        ));
    }
    Ok(())
}

#[allow(dead_code)]
fn field<'a>(row: &'a JournalStoredRow, name: &str) -> Result<&'a str> {
    match row
        .columns()
        .iter()
        .find(|column| column.name == name)
        .map(|column| &column.value)
    {
        Some(crate::JournalStorageColumnValue::Text(value)) => Ok(value),
        _ => Err(JournalError::Invariant(
            "original native cursor inventory requires text",
        )),
    }
}

fn verify_inventory(values: &BTreeMap<String, String>) -> Result<()> {
    let mut expected = std::collections::BTreeSet::new();
    for (key, json) in values
        .iter()
        .filter(|(key, _)| key.starts_with("original.native-create.liability."))
    {
        let stored = super::liability::original_for_phase(key, json)?;
        let cursor_key = format!("{PREFIX}{}", stored.attempt);
        let cursor_json = values.get(&cursor_key).ok_or(JournalError::Invariant(
            "retained native liability cursor absent",
        ))?;
        let progress = cursor(&cursor_key, cursor_json, &stored)?;
        expected.insert(cursor_key);
        let mut tail = None;
        for sequence in 0..progress.phase_count {
            let phase_key = format!("{}{}.{sequence:04}", phase_evidence::PREFIX, stored.attempt);
            let phase_json = values.get(&phase_key).ok_or(JournalError::Invariant(
                "retained native cursor phase absent",
            ))?;
            tail = Some(ContentId::hash(phase_json.as_bytes()));
            expected.insert(phase_key);
        }
        if tail != progress.tail_digest {
            return Err(JournalError::Invariant(
                "retained native cursor tail differs",
            ));
        }
    }
    if values
        .keys()
        .filter(|key| {
            key.starts_with(NAMESPACE) || key.starts_with("original.native-create.phase.")
        })
        .any(|key| !expected.contains(key))
    {
        return Err(JournalError::Invariant(
            "unowned or extra original native cursor phase",
        ));
    }
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn validate_rows(rows: &[JournalStoredRow]) -> Result<()> {
    let mut values = BTreeMap::new();
    for row in rows.iter().filter(|row| {
        row.table() == "local_state"
            && row
                .primary_key()
                .first()
                .is_some_and(|key| key.starts_with("original.native-create."))
    }) {
        let key = row.primary_key().first().ok_or(JournalError::Invariant(
            "original native inventory key absent",
        ))?;
        if values
            .insert(key.clone(), field(row, "value")?.to_owned())
            .is_some()
        {
            return Err(JournalError::Invariant(
                "duplicate original native inventory row",
            ));
        }
    }
    verify_inventory(&values)
}

pub(crate) fn validate_connection(connection: &Connection) -> Result<()> {
    let mut query = connection.prepare_cached(
        "SELECT key,length(CAST(value AS BLOB)),value FROM local_state WHERE substr(key,1,?1)=?2 ORDER BY key LIMIT ?3",
    )?;
    let rows = query.query_map(
        params![
            i64::try_from("original.native-create.".len())
                .map_err(|_| JournalError::Invariant("original phase SQLite integer bound"))?,
            "original.native-create.",
            i64::try_from(sync_extend_core_model::limits::MAX_ENTRIES + 1)
                .map_err(|_| JournalError::Invariant("original phase SQLite integer bound"))?
        ],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
            ))
        },
    )?;
    let mut values = BTreeMap::new();
    for row in rows {
        let (key, bytes, json) = row?;
        if bytes < 0
            || bytes as u64 > crate::MAX_OPERATION_BYTES as u64
            || values.len() >= sync_extend_core_model::limits::MAX_ENTRIES
        {
            return Err(JournalError::Invariant(
                "original native cursor inventory bound",
            ));
        }
        values.insert(key, json);
    }
    verify_inventory(&values)
}

pub(super) fn complete(
    tx: &Transaction<'_>,
    reservation: &super::OriginalLocalHistoryReservation,
    observations: &RenameObservationMap,
) -> Result<OriginalNativePhaseChain> {
    phase_evidence::validate_connection(tx)?;
    let stored: Stored = serde_json::from_str(reservation.exact_json())?;
    if matches!(stored.version,5|6|7) { return Err(JournalError::Invariant("file chain rejects directory/delete purpose")); }
    let mut exact_phase_json = Vec::with_capacity(4);
    for sequence in 0..4 {
        let key = format!("{}{}.{sequence:04}", phase_evidence::PREFIX, stored.attempt);
        let json: String = tx.query_row(
            "SELECT value FROM local_state WHERE key=?1",
            [&key],
            |row| row.get(0),
        )?;
        exact_phase_json.push(json);
    }

    let issued = reservation
        .original_issued_phases
        .lock()
        .map_err(|_| JournalError::Invariant("original live native phase lock poisoned"))?;
    if issued.as_slice() != exact_phase_json.as_slice() {
        return Err(JournalError::Invariant(
            "persisted complete chain differs from original live issued bytes",
        ));
    }
    let last: phase_evidence::Phase = serde_json::from_str(&exact_phase_json[3])?;
    let file_key = last.original_file_key.ok_or(JournalError::Invariant(
        "complete original CREATE file key absent",
    ))?;
    let parent_key = last.original_parent_key.ok_or(JournalError::Invariant(
        "complete original CREATE parent key absent",
    ))?;
    let planned = stored
        .planned
        .entries
        .values()
        .find(|entry| entry.path == stored.future_path)
        .ok_or(JournalError::Invariant(
            "complete original CREATE entry absent",
        ))?;
    let actual = observations
        .entries
        .iter()
        .find(|record| record.entry_id == planned.entry_id)
        .ok_or(JournalError::Invariant(
            "complete original CREATE observation absent",
        ))?;
    if actual.observed.physical_identity
        != ContentId::hash(format!("inode:{}:{}", file_key.0, file_key.1).as_bytes())
        || !actual.observed.single_link
        || !last.original_create_slot_absent
    {
        return Err(JournalError::Invariant(
            "original history observation differs from persisted CREATE key",
        ));
    }
    let exact_digest = ContentId::hash(&serde_json::to_vec(&(
        1u32,
        &stored.attempt,
        &exact_phase_json,
    ))?);
    Ok(OriginalNativePhaseChain {
        attempt: stored.attempt,
        exact_phase_json,
        exact_digest,
        intent_digest: last.intent_digest,
        file_key,
        parent_key,
        payload_digest: last.payload_digest.ok_or(JournalError::Invariant(
            "complete original CREATE payload digest absent",
        ))?,
        payload_bytes: last.payload_bytes,
    })
}

#[cfg(any(windows, target_os = "linux", all(target_os = "android", target_arch = "aarch64")))]
pub(super) fn is_cursor_row(row: &JournalStoredRow, attempt: &EntryId) -> bool {
    row.table() == "local_state" && row.primary_key() == [format!("{PREFIX}{attempt}")]
}

#[cfg(any(windows, target_os = "linux", all(target_os = "android", target_arch = "aarch64")))]
pub(super) fn verify_live_prefix(
    connection: &Connection,
    reservation: &super::OriginalLocalHistoryReservation,
    issued: &[String],
) -> Result<()> {
    if issued.len() > 4 {
        return Err(JournalError::Invariant("original live phase count bound"));
    }
    phase_evidence::validate_connection(connection)?;
    let prefix = format!("{}{}.", phase_evidence::PREFIX, reservation.attempt());
    let mut query = connection.prepare_cached(
        "SELECT value FROM local_state WHERE substr(key,1,?1)=?2 ORDER BY key LIMIT 5",
    )?;
    let stored = query
        .query_map(
            params![
                i64::try_from(prefix.len())
                    .map_err(|_| JournalError::Invariant("original phase SQLite integer bound"))?,
                prefix
            ],
            |row| row.get::<_, String>(0),
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if stored != issued {
        return Err(JournalError::Invariant(
            "persisted native prefix differs from original live issued bytes",
        ));
    }
    Ok(())
}

/// Private issuance at original history COMMIT; persisted rows cannot mint it.
pub struct OriginalNativeDirectoryPhaseChain {
    attempt:EntryId, exact_phase_json:Vec<String>, exact_digest:ContentId,
    intent_digest:ContentId, inode:(u64,u64), marker:(u64,u64), target_parent:(u64,u64),
}
impl OriginalNativeDirectoryPhaseChain {
    pub fn original_attempt(&self)->&EntryId {&self.attempt}
    pub fn exact_phase_json(&self)->&[String] {&self.exact_phase_json}
    pub fn exact_digest(&self)->&ContentId {&self.exact_digest}
    pub fn directory_identity(&self)->(u64,u64) {self.inode}
    pub fn verify_original_directory(&self,intent:&[u8],inode:(u64,u64),marker:(u64,u64),target_parent:(u64,u64))->Result<()> {
        if self.intent_digest!=ContentId::hash(intent) || self.inode!=inode || self.marker!=marker || self.target_parent!=target_parent
            || self.exact_phase_json.len()!=4 || self.exact_digest!=ContentId::hash(&serde_json::to_vec(&(3u32,&self.attempt,&self.exact_phase_json))?) {
            return Err(JournalError::Invariant("directory completed chain differs from live facts"));
        } Ok(())
    }
}
#[cfg(any(target_os="linux",all(target_os="android",target_arch="aarch64")))]
pub(super) fn complete_directory(tx:&Transaction<'_>,reservation:&super::OriginalLocalHistoryReservation,observations:&RenameObservationMap)
    ->Result<OriginalNativeDirectoryPhaseChain> {
    super::directory::preflight(tx,sync_extend_core_model::limits::MAX_ENTRIES)?;
    phase_evidence::validate_connection(tx)?;
    validate_connection(tx)?;
    let stored:Stored=serde_json::from_str(reservation.exact_json())?;
    stored.validate(sync_extend_core_model::limits::MAX_ENTRIES)?;
    if stored.version!=5 {return Err(JournalError::Invariant("directory chain purpose"));}
    let issued=reservation.original_issued_phases.lock().map_err(|_|JournalError::Invariant("directory issued lock poisoned"))?;
    verify_live_prefix(tx,reservation,&issued)?;
    if issued.len()!=4 {return Err(JournalError::Invariant("directory complete requires four original phases"));}
    let last:phase_evidence::Phase=serde_json::from_str(&issued[3])?;
    let stage:phase_evidence::Phase=serde_json::from_str(&issued[2])?;
    let inode=last.original_file_key.ok_or(JournalError::Invariant("directory completed inode absent"))?;
    let lineage=stored.directory_lineage.as_ref().ok_or(JournalError::Invariant("directory completed lineage absent"))?;
    let entry=stored.planned.entries.values().find(|e|e.path==stored.future_path).ok_or(JournalError::Invariant("directory planned entry absent"))?;
    let actual=observations.entries.iter().find(|r|r.entry_id==entry.entry_id).ok_or(JournalError::Invariant("directory final observation absent"))?;
    if last.version!=3 || stage.original_file_key!=Some(inode) || !last.original_create_slot_absent
        || actual.observed.physical_identity!=ContentId::hash(format!("inode:{}:{}",inode.0,inode.1).as_bytes())
        || actual.observed.single_link || actual.observed.local_metadata.is_some()
        || stored.observations.entries.iter().any(|r|r.observed.physical_identity==actual.observed.physical_identity) {
        return Err(JournalError::Invariant("directory final map differs from completed original chain"));
    }
    let exact_phase_json=issued.clone();
    Ok(OriginalNativeDirectoryPhaseChain {attempt:stored.attempt.clone(),
        exact_digest:ContentId::hash(&serde_json::to_vec(&(3u32,&stored.attempt,&exact_phase_json))?),
        exact_phase_json,intent_digest:last.intent_digest,inode,marker:lineage.marker,target_parent:lineage.target_parent})
}

/// Issued only by the original Delete history transaction; no native authority.
pub struct OriginalNativeDeletePhaseChain {
    attempt:EntryId, exact_phase_json:Vec<String>, exact_digest:ContentId,
    intent_digest:ContentId, old:(u64,u64),target_parent:(u64,u64),marker:(u64,u64),content:ContentId,bytes:u64,
}
impl OriginalNativeDeletePhaseChain {
    pub fn original_attempt(&self)->&EntryId {&self.attempt}
    pub fn exact_phase_json(&self)->&[String] {&self.exact_phase_json}
    pub fn exact_digest(&self)->&ContentId {&self.exact_digest}
    pub fn verify_original_delete(&self,intent:&[u8],old:(u64,u64),target_parent:(u64,u64),marker:(u64,u64),content:&ContentId,bytes:u64)->Result<()> {
        if self.intent_digest!=ContentId::hash(intent) || self.old!=old || self.target_parent!=target_parent
            || self.marker!=marker || &self.content!=content || self.bytes!=bytes || self.exact_phase_json.len()!=4
            || self.exact_digest!=ContentId::hash(&serde_json::to_vec(&(4u32,&self.attempt,&self.exact_phase_json))?) {
            return Err(JournalError::Invariant("delete completed chain differs from original facts"));
        } Ok(())
    }
}
#[cfg(any(target_os="linux",all(target_os="android",target_arch="aarch64")))]
pub(super) fn complete_delete(tx:&Transaction<'_>,reservation:&super::OriginalLocalHistoryReservation,observations:&RenameObservationMap)
    ->Result<OriginalNativeDeletePhaseChain> {
    super::file_delete::preflight(tx,sync_extend_core_model::limits::MAX_ENTRIES,Some(&reservation.attempt))?;
    phase_evidence::validate_connection(tx)?;validate_connection(tx)?;
    let stored:Stored=serde_json::from_str(reservation.exact_json())?;
    stored.validate(sync_extend_core_model::limits::MAX_ENTRIES)?;
    if stored.version!=6 {return Err(JournalError::Invariant("delete chain purpose"));}
    let issued=reservation.original_issued_phases.lock().map_err(|_|JournalError::Invariant("delete issued lock poisoned"))?;
    verify_live_prefix(tx,reservation,&issued)?;
    if issued.len()!=4 {return Err(JournalError::Invariant("delete requires four original phases"));}
    let l=stored.delete_lineage.as_ref().ok_or(JournalError::Invariant("delete completed lineage absent"))?;
    let last:phase_evidence::Phase=serde_json::from_str(&issued[3])?;
    let mut expected=stored.observations.clone();expected.scope.prior_snapshot=stored.planned.root()?;
    expected.entries.retain(|r|r.entry_id!=l.entry_id);
    observations.validate(&stored.planned,sync_extend_core_model::limits::MAX_ENTRIES)?;
    if observations!=&expected || last.version!=4 || !last.original_create_slot_absent
        || last.original_file_key!=Some(l.old) || last.original_parent_key!=Some(l.marker)
        || last.payload_digest.as_ref()!=Some(&l.content) || last.payload_bytes!=l.bytes {
        return Err(JournalError::Invariant("delete final map or complete phase differs"));
    }
    let exact_phase_json=issued.clone();
    Ok(OriginalNativeDeletePhaseChain {attempt:stored.attempt.clone(),
        exact_digest:ContentId::hash(&serde_json::to_vec(&(4u32,&stored.attempt,&exact_phase_json))?),
        exact_phase_json,intent_digest:last.intent_digest,old:l.old,target_parent:l.target_parent,marker:l.marker,content:l.content.clone(),bytes:l.bytes})
}

/// Original transaction issuance only. JSON and hashes cannot mint this type.
pub struct OriginalNativeCopyPhaseChain {
    attempt:EntryId,exact_phase_json:Vec<String>,exact_digest:ContentId,intent_digest:ContentId,
    source:(u64,u64),new:(u64,u64),source_parent:(u64,u64),target_parent:(u64,u64),content:ContentId,bytes:u64,
}
impl OriginalNativeCopyPhaseChain {
    pub fn original_attempt(&self)->&EntryId{&self.attempt}
    pub fn exact_phase_json(&self)->&[String]{&self.exact_phase_json}
    pub fn exact_digest(&self)->&ContentId{&self.exact_digest}
    pub fn verify_original_copy(&self,intent:&[u8],source:(u64,u64),new:(u64,u64),source_parent:(u64,u64),target_parent:(u64,u64),content:&ContentId,bytes:u64)->Result<()> {
        if self.intent_digest!=ContentId::hash(intent)||self.source!=source||self.new!=new||source==new
            ||self.source_parent!=source_parent||self.target_parent!=target_parent||&self.content!=content||self.bytes!=bytes
            ||self.exact_phase_json.len()!=4||self.exact_digest!=ContentId::hash(&serde_json::to_vec(&(5u32,&self.attempt,&self.exact_phase_json))?) {
            return Err(JournalError::Invariant("copy completed chain differs from original facts"));
        } Ok(())
    }
}
#[cfg(any(target_os="linux",all(target_os="android",target_arch="aarch64")))]
pub(super) fn complete_copy(tx:&Transaction<'_>,r:&super::OriginalLocalHistoryReservation,observations:&RenameObservationMap)->Result<OriginalNativeCopyPhaseChain> {
    let max=sync_extend_core_model::limits::MAX_ENTRIES;
    super::file_copy::preflight(tx,max,Some(&r.attempt))?;phase_evidence::validate_connection(tx)?;validate_connection(tx)?;
    let s:Stored=serde_json::from_str(r.exact_json())?;s.validate(max)?;
    if s.version!=7 {return Err(JournalError::Invariant("copy chain purpose"));}
    let issued=r.original_issued_phases.lock().map_err(|_|JournalError::Invariant("copy issued lock poison"))?;
    verify_live_prefix(tx,r,&issued)?;
    if issued.len()!=4 {return Err(JournalError::Invariant("copy needs four original phases"));}
    let l=s.copy_lineage.as_ref().ok_or(JournalError::Invariant("copy completed lineage absent"))?;
    let f=super::file_copy::source_file(&s.baseline,&l.source_entry_id)?;
    let last:phase_evidence::Phase=serde_json::from_str(&issued[3])?;
    let new=last.original_file_key.ok_or(JournalError::Invariant("copy published inode absent"))?;
    if last.version!=5||!last.original_create_slot_absent||observations!=&super::file_copy::final_observations(&s,new,max)? {
        return Err(JournalError::Invariant("copy final map or phase differs"));
    }
    let exact_phase_json=issued.clone();Ok(OriginalNativeCopyPhaseChain {attempt:s.attempt.clone(),
        exact_digest:ContentId::hash(&serde_json::to_vec(&(5u32,&s.attempt,&exact_phase_json))?),exact_phase_json,
        intent_digest:last.intent_digest,source:l.source_before.identity,new,source_parent:l.source_parent,target_parent:l.target_parent,
        content:f.content_id.clone(),bytes:f.length})
}