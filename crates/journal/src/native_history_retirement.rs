//! Append-only retirement evidence and the sole effective immutable-hold view.
//! Records are inert descriptions. Only the consuming original Journal producer
//! may write them; no decoder returns a native owner or disposal capability.
pub(crate) mod schema;
use crate::{JournalError, Result, JournalStoredRow, JournalStorageColumn, JournalStorageColumnValue as Value};
use crate::backup_image::native_history_persistence;
use crate::unix_recovered_retention::{self as retention, UnixRecoveredRetentionMapping as Mapping,
    UnixRecoveredRetentionRelease as Release};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use sync_extend_core_model::{ContentId, SnapshotId};
pub(crate) const MAX_STEPS: usize = 512;
pub(crate) const MAX_RECORD_BYTES: usize = 268_435_456;
fn invalid() -> JournalError { JournalError::Invariant("exact native history maintenance evidence differs") }
fn check() -> Result<()> { crate::backup_image::inspection_deadline::check() }

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TransitionRow {
    pub table: String, pub primary_key: Vec<String>, pub columns: Vec<JournalStorageColumn>,
    pub logical_bytes: u64, pub fingerprint: ContentId,
}
impl TransitionRow {
    pub(crate) fn capture(row: &JournalStoredRow) -> Self {
        Self { table: row.table().into(), primary_key: row.primary_key().to_vec(), columns: row.columns().to_vec(),
            logical_bytes: row.logical_bytes(), fingerprint: row.fingerprint().clone() }
    }
    pub(crate) fn verify(&self) -> Result<()> {
        let registry = crate::backup_image::NativeHistoryFamilyRegistry::for_schema(crate::SCHEMA_VERSION)?;
        let spec = registry.tables().iter().find(|spec| spec.table == self.table).ok_or_else(invalid)?;
        if self.columns.len() != spec.columns.len() || self.columns.iter().zip(spec.columns).any(|(a,b)| a.name != b.name)
            || self.primary_key.is_empty() || self.fingerprint != retention::row_fingerprint(&(self.table.clone(), self.primary_key.clone()), &self.columns)?
        { return Err(invalid()); }
        let mut bytes = 0u64;
        let mut keys = Vec::new();
        for (column, expected) in self.columns.iter().zip(spec.columns) {
            use crate::backup_image::NativeHistoryColumnKind as Kind;
            let typed=match (&column.value,expected.kind){
                (Value::Null,_)=>!expected.not_null,
                (Value::Integer(value),Kind::NonnegativeInteger)=>*value<=i64::MAX as u64,
                (Value::Text(value),Kind::HexText(length))=>value.len()==length&&value.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),
                (Value::Text(value),Kind::Utf8{min,max})=>(min..=max).contains(&value.len()),
                (Value::Text(value),Kind::BoundedJson(max))=>!value.is_empty()&&value.len()<=max&&serde_json::from_str::<serde_json::Value>(value).is_ok(),
                (Value::Bytes(value),Kind::BoundedBlob{min,max})=>(min..=max).contains(&value.len()),_=>false};
            if !typed{return Err(invalid());}
            let length = match &column.value { Value::Null if !expected.not_null => 0,
                Value::Integer(_) => 8, Value::Text(v) => v.len() as u64, Value::Bytes(v) => v.len() as u64,
                _ => return Err(invalid()) };
            bytes = bytes.checked_add(length).ok_or_else(invalid)?;
            if expected.primary_key != 0 {
                let value = match &column.value { Value::Text(v) => v.clone(), Value::Integer(v) => v.to_string(), _ => return Err(invalid()) };
                keys.push((expected.primary_key, value));
            }
        }
        keys.sort_by_key(|(index,_)| *index);
        if bytes != self.logical_bytes || keys.into_iter().map(|(_,v)|v).ne(self.primary_key.iter().cloned()) { return Err(invalid()); }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PositionedRow { pub position: u32, pub row: TransitionRow }
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RowTransition {
    pub before_rows: ContentId, pub after_rows: ContentId,
    pub before_fingerprints: Vec<ContentId>, pub after_fingerprints: Vec<ContentId>,
    pub removed: Vec<PositionedRow>, pub inserted: Vec<PositionedRow>,
}
impl RowTransition {
    pub(crate) fn capture(before: &[JournalStoredRow], after: &[JournalStoredRow]) -> Result<Self> {
        let key = |r: &JournalStoredRow| (r.table().to_string(), r.primary_key().to_vec());
        let old: BTreeMap<_,_> = before.iter().map(|r|(key(r),r)).collect();
        let new: BTreeMap<_,_> = after.iter().map(|r|(key(r),r)).collect();
        if old.len()!=before.len() || new.len()!=after.len() { return Err(invalid()); }
        let capture = |rows: &[JournalStoredRow], other: &BTreeMap<_, &JournalStoredRow>| -> Result<Vec<PositionedRow>> {
            rows.iter().enumerate().filter(|(_,row)| other.get(&key(row)).is_none_or(|other| *other != *row))
                .map(|(position,row)| Ok(PositionedRow {position:u32::try_from(position).map_err(|_|invalid())?,row:TransitionRow::capture(row)})).collect()
        };
        let before_fingerprints = before.iter().map(|r|r.fingerprint().clone()).collect::<Vec<_>>();
        let after_fingerprints = after.iter().map(|r|r.fingerprint().clone()).collect::<Vec<_>>();
        let result=Self { before_rows:retention::fingerprints_digest(&before_fingerprints), after_rows:retention::fingerprints_digest(&after_fingerprints),
            before_fingerprints,after_fingerprints,removed:capture(before,&new)?,inserted:capture(after,&old)? };
        result.verify()?; Ok(result)
    }
    pub(crate) fn verify(&self) -> Result<()> {
        let max=sync_extend_core_model::limits::MAX_ENTRIES;
        if self.before_fingerprints.len()>max || self.after_fingerprints.len()>max
            || retention::fingerprints_digest(&self.before_fingerprints)!=self.before_rows
            || retention::fingerprints_digest(&self.after_fingerprints)!=self.after_rows { return Err(invalid()); }
        let mut values=self.before_fingerprints.clone(); let mut last=None;let mut removed_keys=BTreeSet::new();let mut inserted_keys=BTreeSet::new();
        for effect in &self.removed {
            check()?; effect.row.verify()?;
            if !removed_keys.insert((effect.row.table.clone(),effect.row.primary_key.clone())){return Err(invalid());}
            let index=effect.position as usize;
            if last.is_some_and(|old|old>=index) || values.get(index)!=Some(&effect.row.fingerprint) { return Err(invalid()); }
            last=Some(index);
        }
        for effect in self.removed.iter().rev() { values.remove(effect.position as usize); }
        last=None;
        for effect in &self.inserted {
            check()?; effect.row.verify()?;if !inserted_keys.insert((effect.row.table.clone(),effect.row.primary_key.clone())){return Err(invalid());} let index=effect.position as usize;
            if last.is_some_and(|old|old>=index) || index>values.len() { return Err(invalid()); }
            values.insert(index,effect.row.fingerprint.clone()); last=Some(index);
        }
        if values!=self.after_fingerprints { return Err(invalid()); } Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RetirementRecord {
    pub version:u32, pub source:ContentId, pub ordinal:u32, pub hold:ContentId,
    pub source_image:ContentId, pub source_catalog:ContentId, pub source_rows:ContentId,
    pub anchor:Vec<String>, pub mapping:Mapping, pub release:Release,
    pub pruning:crate::SnapshotPruning, pub pruning_transition:RowTransition, pub observed_at_ms:u64,
}
impl RetirementRecord {
    pub(crate) fn digest(&self)->Result<ContentId>{ crate::storage_inventory::reader::hash(&("sync-extend.native-history-retirement.v1",self)) }
    pub(crate) fn verify(&self, connection:&Connection)->Result<()> {
        check()?; self.mapping.validate()?; self.release.validate()?; self.pruning_transition.verify()?;
        if self.mapping.retirement_request.as_ref().is_some_and(|request| request.snapshot != self.pruning.snapshot_id)
            || self.version!=1 || self.source!=self.mapping.source || self.source_image!=self.mapping.source_image
            || self.source_catalog!=self.mapping.source_catalog || self.source_rows!=self.mapping.source_rows
            || self.release.mapping!=self.mapping.digest()? || self.release.retention_id!=self.mapping.retention_id
            || !self.release.custody_transferred || self.pruning.space_id!=self.mapping.space
            || self.pruning.baseline_root!=self.mapping.root || self.observed_at_ms<self.pruning.pruned_at_ms
            || self.pruning.pruned_at_ms<self.release.released_at_ms || self.observed_at_ms>i64::MAX as u64
        { return Err(invalid()); }
        let source=native_history_persistence::inspect_source(connection,&self.source)?;
        let hold=source.owners().get(self.ordinal as usize).ok_or_else(invalid)?;
        if source.source_image_digest()!=&self.source_image || source.source_catalog_digest()!=&self.source_catalog
            || source.source_rows_digest()!=&self.source_rows || hold.digest()!=&self.hold || hold.family()!="snapshot_retention"
            || hold.anchor_table()!="snapshots" || hold.anchor_key()!=self.anchor
        { return Err(invalid()); }
        let snapshot:SnapshotId=self.anchor.first().ok_or_else(invalid)?.parse()?;
        if snapshot!=self.pruning.snapshot_id || self.anchor.len()!=1 { return Err(invalid()); }
        let actual=crate::snapshot_pruning::pruning(connection,&self.mapping.space,&snapshot)?;
        if actual.as_ref()!=Some(&self.pruning) { return Err(invalid()); }
        for object in hold.objects() {
            if object.kind().is_cas_object() && self.mapping.pins.get(object.content_id()).copied().map(u64::from)!=Some(object.length()) { return Err(invalid()); }
        }
        if !retention::audit_for_maintenance(connection)?.iter().any(|r|r.mapping==self.mapping && r.release.as_ref()==Some(&self.release)){return Err(invalid());}
        // The exact release control reconstructs the complete before basis.
        // Self-consistent arbitrary fingerprint vectors cannot replace it.
        let mut release_endpoint=None;
        let mut controls=connection.prepare("SELECT value FROM main.local_state WHERE instr(key,?1)=1 ORDER BY key LIMIT 257")?;
        for value in controls.query_map([retention::CONTROL],|r|r.get::<_,String>(0))?{
            let control:retention::UnixRecoveredRetentionControl=serde_json::from_str(&value?)?;
            if control.action=="release"&&control.retention_id==self.mapping.retention_id{
                if release_endpoint.replace(control.after_rows(&self.mapping,Some(&self.release))?).is_some(){return Err(invalid());}
            }
        }
        if release_endpoint.as_ref()!=Some(&self.pruning_transition.before_rows){return Err(invalid());}
        let target=self.pruning.snapshot_id.as_str();
        for effect in &self.pruning_transition.removed {
            if !(effect.row.table=="snapshot_objects" && effect.row.primary_key.first().map(String::as_str)==Some(target)
                || effect.row.table=="deletion_retention_clock" && effect.row.primary_key==[self.mapping.space.to_string()]) { return Err(invalid()); }
        }
        let mut intents=0;
        for effect in &self.pruning_transition.inserted {
            if effect.row.table=="snapshot_prunings" && effect.row.primary_key==[target.to_string()] {intents+=1;}
            else if effect.row.table!="deletion_retention_clock" || effect.row.primary_key!=[self.mapping.space.to_string()] {return Err(invalid());}
        }
        if intents!=1 {return Err(invalid());}
        // Bind all six actual pruning cells, not just its table and key.
        let specs=crate::storage_inventory::tables();
        let spec=specs.iter().find(|spec|spec.name=="snapshot_prunings").ok_or_else(invalid)?;
        let counts=crate::storage_inventory::reader::preflight(connection,&[*spec],100_000,MAX_RECORD_BYTES as u64)?;
        let actual_rows=crate::storage_inventory::reader::read_table(connection,spec,counts.first().ok_or_else(invalid)?)?;
        let actual_pruning=actual_rows.iter().find(|row|row.primary_key()==[target.to_string()]).ok_or_else(invalid)?;
        let witnessed=self.pruning_transition.inserted.iter().find(|r|r.row.table=="snapshot_prunings").ok_or_else(invalid)?;
        if witnessed.row!=TransitionRow::capture(actual_pruning){return Err(invalid());}
        let mut expected_objects=source.rows().iter().filter(|r|r.table()=="snapshot_objects" && r.primary_key().first().map(String::as_str)==Some(target))
            .map(TransitionRow::capture).collect::<Vec<_>>();
        let mut removed_objects=self.pruning_transition.removed.iter().filter(|r|r.row.table=="snapshot_objects").map(|r|r.row.clone()).collect::<Vec<_>>();
        expected_objects.sort_by(|a,b|a.primary_key.cmp(&b.primary_key));removed_objects.sort_by(|a,b|a.primary_key.cmp(&b.primary_key));
        if expected_objects!=removed_objects {return Err(invalid());}
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MaintenanceStep {
    pub version:u32,pub revision:u32,pub previous:Option<ContentId>,pub action:String,
    pub retirement:ContentId,pub generation:u32,pub generation_record:ContentId,
    pub transition:RowTransition,pub step_position:u32,
}
impl MaintenanceStep {
    pub(crate) fn digest(&self)->Result<ContentId>{crate::storage_inventory::reader::hash(&("sync-extend.original-maintenance-step.v1",self))}
    pub(crate) fn after_rows(&self)->Result<ContentId>{
        self.transition.verify()?;
        let columns=self.columns()?; let key=("unix_original_maintenance_steps".into(),vec![self.revision.to_string()]);
        let mut values=self.transition.after_fingerprints.clone();let index=self.step_position as usize;
        if index>values.len(){return Err(invalid());}values.insert(index,retention::row_fingerprint(&key,&columns)?);
        Ok(retention::fingerprints_digest(&values))
    }
    pub(crate) fn columns(&self)->Result<Vec<JournalStorageColumn>>{
        Ok(vec![integer("revision",u64::from(self.revision)),text("record_hash",self.digest()?.to_string()),text("record_json",serde_json::to_string(self)?)])
    }
}
fn text(name:&str,value:String)->JournalStorageColumn{JournalStorageColumn{name:name.into(),value:Value::Text(value)}}
fn integer(name:&str,value:u64)->JournalStorageColumn{JournalStorageColumn{name:name.into(),value:Value::Integer(value)}}


pub(crate) fn retirement_columns(record:&RetirementRecord)->Result<Vec<JournalStorageColumn>>{
    Ok(vec![text("source_digest",record.source.to_string()),integer("hold_ordinal",u64::from(record.ordinal)),
        text("record_hash",record.digest()?.to_string()),text("record_json",serde_json::to_string(record)?)])
}

pub(crate) struct EffectiveNativeHistoryHolds { pub retired:BTreeSet<(ContentId,u32)> }
// A later generation may insert its fully audited retention controls between
// maintenance steps. Every complete endpoint must connect; a generation label
// or the action name alone never permits a noncontrol row change.
fn retention_bridge(connection:&Connection,previous:&MaintenanceStep,next:&MaintenanceStep)->Result<bool>{
    if next.action!="retire" || next.generation<=previous.generation{return Ok(false);}
    let records=retention::audit_for_maintenance(connection)?;
    let mut endpoint=previous.after_rows()?;let mut active=false;
    let mut generation=previous.generation;let mut generation_record=previous.generation_record.clone();
    let mut query=connection.prepare("SELECT CASE WHEN length(CAST(value AS BLOB))<=65536 THEN value ELSE '' END FROM main.local_state WHERE instr(key,?1)=1 ORDER BY key LIMIT 257")?;
    let mut count=0usize;
    for value in query.query_map([retention::CONTROL],|row|row.get::<_,String>(0))?{
        check()?;count+=1;if count>retention::MAX_CONTROLS as usize{return Err(invalid());}
        let control:retention::UnixRecoveredRetentionControl=serde_json::from_str(&value?)?;
        if !active {if control.before_rows!=endpoint{continue;}active=true;}
        if control.before_rows!=endpoint || control.generation<generation
            || control.generation==generation&&control.generation_record!=generation_record{return Err(invalid());}
        let record=records.iter().find(|record|record.mapping.retention_id==control.retention_id).ok_or_else(invalid)?;
        endpoint=control.after_rows(&record.mapping,record.release.as_ref())?;
        generation=control.generation;generation_record=control.generation_record;
        if endpoint==next.transition.before_rows{
            return Ok(generation==next.generation && generation_record==next.generation_record);
        }
    }
    Ok(false)
}
pub(crate) fn audit(connection:&Connection)->Result<EffectiveNativeHistoryHolds>{
    let version:u32=connection.pragma_query_value(None,"user_version",|r|r.get(0))?;
    if version<77{return Ok(EffectiveNativeHistoryHolds{retired:BTreeSet::new()});}
    if !matches!(version,77|78){return Err(invalid());}
    let mut steps=BTreeMap::new();let mut previous=None;let mut previous_after=None;let mut aggregate_bytes=0usize;
    let mut query=connection.prepare("SELECT revision,record_hash,CASE WHEN length(CAST(record_json AS BLOB))<=268435456 THEN record_json ELSE '' END FROM main.unix_original_maintenance_steps ORDER BY revision LIMIT 513")?;
    for value in query.query_map([],|r|Ok((r.get::<_,u32>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?)))?{
        check()?;let(revision,hash,json)=value?;aggregate_bytes=aggregate_bytes.checked_add(json.len()).filter(|n|*n<=MAX_RECORD_BYTES).ok_or_else(invalid)?;let step:MaintenanceStep=serde_json::from_str(&json)?;
        if steps.len()>=MAX_STEPS || revision as usize!=steps.len()+1 || step.version!=1 || step.revision!=revision
            || step.previous!=previous || step.digest()?.as_str()!=hash || serde_json::to_string(&step)?!=json
            || !matches!(step.action.as_str(),"retire"|"gc_intent"|"gc_complete")
        {return Err(invalid());}
        if previous_after.as_ref().is_some_and(|after|&step.transition.before_rows!=after){
            let prior=steps.get(previous.as_ref().ok_or_else(invalid)?).ok_or_else(invalid)?;
            if !retention_bridge(connection,prior,&step)?{return Err(invalid());}
        }
        previous_after=Some(step.after_rows()?);previous=Some(step.digest()?);steps.insert(step.digest()?,step);
    }
    let mut retired=BTreeSet::new();let mut records=BTreeMap::new();
    let mut query=connection.prepare("SELECT source_digest,hold_ordinal,record_hash,CASE WHEN length(CAST(record_json AS BLOB))<=268435456 THEN record_json ELSE '' END FROM main.native_history_hold_retirements ORDER BY source_digest,hold_ordinal LIMIT 513")?;
    for value in query.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,u32>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?)))?{
        check()?;let(source,ordinal,hash,json)=value?;aggregate_bytes=aggregate_bytes.checked_add(json.len()).filter(|n|*n<=MAX_RECORD_BYTES).ok_or_else(invalid)?;let record:RetirementRecord=serde_json::from_str(&json)?;
        if retired.len()>=MAX_STEPS || record.source.as_str()!=source || record.ordinal!=ordinal || record.digest()?.as_str()!=hash
            || serde_json::to_string(&record)?!=json || !retired.insert((record.source.clone(),ordinal)){return Err(invalid());}
        record.verify(connection)?;let digest=record.digest()?;
        let matching=steps.values().filter(|s|s.action=="retire" && s.retirement==digest).collect::<Vec<_>>();
        if matching.len()!=1 || matching[0].generation!=record.mapping.generation || matching[0].generation_record!=record.mapping.generation_record
            || matching[0].transition.before_rows!=record.pruning_transition.before_rows {return Err(invalid());}
        // Exactly the existing pruning transition plus this one retirement
        // row is permitted. Typed source rows are never rewritten/deleted.
        let step=matching[0];
        let old=step.transition.removed.iter().map(|r|r.row.clone()).collect::<Vec<_>>();
        let expected_old=record.pruning_transition.removed.iter().map(|r|r.row.clone()).collect::<Vec<_>>();
        if old!=expected_old{return Err(invalid());}
        let actual_effects=step.transition.inserted.iter().filter(|r|r.row.table!="native_history_hold_retirements").map(|r|r.row.clone()).collect::<Vec<_>>();
        let expected_effects=record.pruning_transition.inserted.iter().map(|r|r.row.clone()).collect::<Vec<_>>();
        if actual_effects!=expected_effects{return Err(invalid());}
        let own=step.transition.inserted.iter().filter(|r|r.row.table=="native_history_hold_retirements").collect::<Vec<_>>();
        if own.len()!=1 || own[0].row.primary_key!=[source.clone(),ordinal.to_string()]
            || own[0].row.columns!=retirement_columns(&record)? {return Err(invalid());}
        records.insert(digest,record);
    }
    for step in steps.values(){if !records.contains_key(&step.retirement){return Err(invalid());}}
    audit_disposals(connection,&steps,&records)?;
    Ok(EffectiveNativeHistoryHolds{retired})
}

#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DisposalRecord {
    pub version:u32,pub retirement:ContentId,pub content:ContentId,pub bytes:u32,
    pub original:retention::NativeKey,pub parent:retention::NativeKey,pub stage:String,
}
impl DisposalRecord{pub(crate) fn digest(&self)->Result<ContentId>{crate::storage_inventory::reader::hash(&("sync-extend.original-cas-disposal.v1",self))}}
pub(crate) fn disposal_columns(record:&DisposalRecord)->Result<Vec<JournalStorageColumn>>{
    Ok(vec![text("retirement_hash",record.retirement.to_string()),text("content_id",record.content.to_string()),text("stage",record.stage.clone()),
        text("record_hash",record.digest()?.to_string()),text("record_json",serde_json::to_string(record)?)])
}
fn audit_disposals(connection:&Connection,steps:&BTreeMap<ContentId,MaintenanceStep>,records:&BTreeMap<ContentId,RetirementRecord>)->Result<()>{
    let mut intents=BTreeMap::new();let mut completions=BTreeSet::new();
    let mut query=connection.prepare("SELECT retirement_hash,content_id,stage,record_hash,CASE WHEN length(CAST(record_json AS BLOB))<=4096 THEN record_json ELSE '' END FROM main.unix_original_cas_disposals ORDER BY retirement_hash,content_id,stage DESC LIMIT 1025")?;
    for value in query.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?)))?{
        check()?;let(retirement,content,stage,hash,json)=value?;let record:DisposalRecord=serde_json::from_str(&json)?;
        let owner=records.get(&record.retirement).ok_or_else(invalid)?;
        if record.version!=1 || record.retirement.as_str()!=retirement || record.content.as_str()!=content || record.stage!=stage
            || !matches!(stage.as_str(),"intent"|"complete") || record.digest()?.as_str()!=hash || serde_json::to_string(&record)?!=json
            || owner.mapping.pins.get(&record.content)!=Some(&record.bytes) || record.bytes==0 {return Err(invalid());}
        let key=(record.retirement.clone(),record.content.clone());
        let action=if stage=="intent"{"gc_intent"}else{"gc_complete"};
        let matching=steps.values().filter(|s|s.action==action && s.retirement==record.retirement
            && s.transition.inserted.iter().any(|r|r.row.table=="unix_original_cas_disposals" && r.row.primary_key==[retirement.clone(),content.clone(),stage.clone()])).count();
        let mut original_keys=None;
        let mut controls=connection.prepare("SELECT value FROM main.local_state WHERE instr(key,?1)=1 ORDER BY key LIMIT 257")?;
        for value in controls.query_map([retention::CONTROL],|r|r.get::<_,String>(0))?{
            let control:retention::UnixRecoveredRetentionControl=serde_json::from_str(&value?)?;
            if control.action=="release"&&control.retention_id==owner.mapping.retention_id{
                original_keys=control.members.get(&record.content).copied();
            }
        }
        if original_keys!=Some((record.original,record.parent)){return Err(invalid());}
        if matching!=1{return Err(invalid());}
        let step=steps.values().find(|s|s.action==action && s.retirement==record.retirement
            && s.transition.inserted.iter().any(|r|r.row.table=="unix_original_cas_disposals"&&r.row.primary_key==[retirement.clone(),content.clone(),stage.clone()])).ok_or_else(invalid)?;
        if !step.transition.removed.is_empty() || step.transition.inserted.len()!=1 || step.transition.inserted[0].row.columns!=disposal_columns(&record)?
            || step.generation!=owner.mapping.generation || step.generation_record!=owner.mapping.generation_record{return Err(invalid());}

        if stage=="intent"{if intents.insert(key,record).is_some(){return Err(invalid());}}
        else{let intent=intents.get(&key).ok_or_else(invalid)?;let mut expected=intent.clone();expected.stage="complete".into();
            if expected!=record || !completions.insert(key){return Err(invalid());}}
        if intents.len()>MAX_STEPS || completions.len()>MAX_STEPS{return Err(invalid());}
    }Ok(())
}

pub(crate) fn effective_chunk_lengths(connection:&Connection)->Result<BTreeMap<ContentId,u32>>{
    let audited=audit(connection)?;let mut result=BTreeMap::new();
    let mut query=connection.prepare("SELECT source_digest,hold_ordinal,content_id,length FROM main.native_history_hold_objects WHERE kind='cas_chunk' ORDER BY source_digest,hold_ordinal,ordinal LIMIT 100001")?;
    let mut visits=0usize;
    for value in query.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,u32>(1)?,r.get::<_,String>(2)?,r.get::<_,u32>(3)?)))?{
        check()?;visits+=1;if visits>100_000{return Err(invalid());}let(source,ordinal,id,length)=value?;
        if !(1..=4*1024*1024).contains(&length){return Err(invalid());}
        if audited.retired.contains(&(source.parse()?,ordinal)){continue;}
        let id=id.parse()?;if result.insert(id,length).is_some_and(|old|old!=length){return Err(invalid());}
    }Ok(result)
}
pub(crate) fn holds_content(connection:&Connection,content:&ContentId)->Result<bool>{Ok(effective_chunk_lengths(connection)?.contains_key(content))}


/// Caller has already completed the registered whole-image typed audit. Keep
/// bytes required until the exact native completion is in that audited chain;
/// retirement alone never permits an archive to omit an uncertain native effect.
pub(crate) fn required_chunk_lengths_from_audited_rows(rows:&[JournalStoredRow],maximum:usize)->Result<BTreeMap<ContentId,u32>>{
    let text_value=|row:&JournalStoredRow,name:&str|->Result<String>{match row.columns().iter().find(|c|c.name==name).map(|c|&c.value){Some(Value::Text(v))=>Ok(v.clone()),_=>Err(invalid())}};
    let integer_value=|row:&JournalStoredRow,name:&str|->Result<u32>{match row.columns().iter().find(|c|c.name==name).map(|c|&c.value){Some(Value::Integer(v))=>u32::try_from(*v).map_err(|_|invalid()),_=>Err(invalid())}};
    let mut retired=BTreeMap::new();let mut complete=BTreeSet::new();
    for row in rows{
        check()?;
        if row.table()=="native_history_hold_retirements"{let record:RetirementRecord=serde_json::from_str(&text_value(row,"record_json")?)?;
            let hash=record.digest()?;if text_value(row,"source_digest")?!=record.source.as_str()||integer_value(row,"hold_ordinal")?!=record.ordinal||text_value(row,"record_hash")?!=hash.as_str(){return Err(invalid());}
            if retired.insert((record.source,record.ordinal),hash).is_some(){return Err(invalid());}}
        else if row.table()=="unix_original_cas_disposals"&&text_value(row,"stage")?=="complete"{
            let record:DisposalRecord=serde_json::from_str(&text_value(row,"record_json")?)?;
            if record.stage!="complete"||text_value(row,"record_hash")?!=record.digest()?.as_str()||!complete.insert((record.retirement,record.content)){return Err(invalid());}}
    }
    let mut lengths=BTreeMap::new();let mut visits=0usize;
    for row in rows.iter().filter(|r|r.table()=="native_history_hold_objects"){
        check()?;if text_value(row,"kind")?!="cas_chunk"{continue;}visits+=1;if visits>maximum{return Err(invalid());}
        let source:ContentId=text_value(row,"source_digest")?.parse()?;let ordinal=integer_value(row,"hold_ordinal")?;
        let content:ContentId=text_value(row,"content_id")?.parse()?;let length=integer_value(row,"length")?;
        if !(1..=4*1024*1024).contains(&length){return Err(invalid());}
        if retired.get(&(source,ordinal)).is_some_and(|retirement|complete.contains(&(retirement.clone(),content.clone()))){continue;}
        if lengths.insert(content,length).is_some_and(|old|old!=length)||lengths.len()>maximum{return Err(invalid());}
    }Ok(lengths)
}


#[derive(Clone,Debug,Default,Eq,PartialEq)]
pub struct OriginalUnixMaintenanceBoundary{pub revision:u32,pub head:Option<ContentId>}
pub(crate) fn boundary(connection:&Connection)->Result<OriginalUnixMaintenanceBoundary>{
    audit(connection)?;
    let mut query=connection.prepare("SELECT revision,record_hash FROM main.unix_original_maintenance_steps ORDER BY revision DESC LIMIT 1")?;
    let mut rows=query.query([])?;
    match rows.next()?{None=>Ok(OriginalUnixMaintenanceBoundary::default()),Some(row)=>Ok(OriginalUnixMaintenanceBoundary{revision:row.get(0)?,head:Some(row.get::<_,String>(1)?.parse()?)})}
}
pub(crate) fn steps(connection:&Connection,from:u32,to:u32)->Result<Vec<MaintenanceStep>>{
    if from>=to||to as usize>MAX_STEPS{return Err(invalid());}
    let mut q=connection.prepare("SELECT record_json FROM main.unix_original_maintenance_steps WHERE revision>?1 AND revision<=?2 ORDER BY revision LIMIT 513")?;
    let values=q.query_map([from,to],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
    if values.len()!=(to-from)as usize{return Err(invalid());}
    values.into_iter().map(|json|serde_json::from_str(&json).map_err(JournalError::from)).collect()
}
