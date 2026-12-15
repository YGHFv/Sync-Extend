//! Persistent, bounded descriptions of explicit replica rounds. No transport
//! signature, content-closure, native-close or replay authority is minted here.
use crate::{Journal, JournalError, JournalStoredRow, JournalStorageColumnValue, Result};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, DropBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use sync_extend_core_model::{ContentId, DeviceId, EntryId, SpaceId};

pub(crate) const PREFIX: &str = "storage.replica-schedule.v1.";
const MAX_BYTES: usize = 16 * 1024 * 1024;
const PLAN_BYTES:usize=64*1024;
const MAX_ROWS: usize = 74 * 64;
fn invalid() -> JournalError { JournalError::Invariant("bounded persistent replica schedule") }
fn add(a:u64,b:u64)->Result<u64>{a.checked_add(b).ok_or_else(invalid)}
fn finish_read<T>(value:Result<T>,terminal:rusqlite::Result<()>)->Result<T> {
    match (value,terminal) {(Ok(v),Ok(()))=>Ok(v),(Err(e),Ok(()))=>Err(e),
        (Ok(_),Err(e))=>Err(e.into()),(Err(first),Err(later))=>Err(JournalError::Terminal{
            first:Box::new(first),later:vec![later.into()]})}
}

#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaScheduleTarget {
    pub device:DeviceId, pub image_key:[u64;2], pub local_binding:ContentId,
    pub config_fingerprint:ContentId, pub max_reserved_payload_bytes:u64,
    pub max_target_attempts:u32, pub max_peer_recheck_bytes:u64, pub max_peer_rechecks:u32,
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaScheduleDescriptor {
    pub format_version:u32, pub schedule_id:EntryId, pub space_id:SpaceId,
    pub source_device:DeviceId, pub source_config_fingerprint:ContentId, pub source_image_key:[u64;2],
    pub storage_id:ContentId, pub report_id:ContentId, pub targets:Vec<ReplicaScheduleTarget>,
    pub max_unique_bytes:u64, pub max_total_reserved_payload_bytes:u64,
    pub period_start_ms:u64, pub period_end_ms:u64, pub not_before_ms:u64,
    pub max_rounds:u32, pub max_schedule_rows:usize, pub max_schedule_record_bytes:usize,
    pub max_schedule_family_bytes:u64, pub max_evidence_bytes:usize, pub capacity_max_age_ms:u64,
    pub max_total_image_bytes:u64, pub max_total_metadata_bytes:u64, pub max_output_bytes:usize,
}
impl ReplicaScheduleDescriptor {
    pub fn validate(&self)->Result<()> {
        let positive=[self.max_unique_bytes,self.max_total_reserved_payload_bytes,
            self.period_start_ms,self.period_end_ms,self.not_before_ms,self.max_schedule_family_bytes,
            self.capacity_max_age_ms,self.max_total_image_bytes,self.max_total_metadata_bytes];
        if self.format_version!=1 || !(2..=8).contains(&self.targets.len())
            || !(1..=64).contains(&self.max_rounds)
            || self.max_schedule_rows!=2+self.targets.len()+self.max_rounds as usize
            || self.max_schedule_rows>74 || positive.iter().any(|v|*v==0||*v>i64::MAX as u64)
            || self.period_start_ms>self.not_before_ms || self.not_before_ms>self.period_end_ms
            || self.max_schedule_record_bytes==0 || self.max_schedule_record_bytes>MAX_BYTES
            || self.max_schedule_family_bytes>MAX_BYTES as u64
            || self.max_evidence_bytes==0 || self.max_evidence_bytes>MAX_BYTES
            || self.max_output_bytes==0 || self.max_output_bytes>1024*1024
            || self.source_image_key[1]==0 { return Err(invalid()); }
        let mut devices=BTreeSet::new(); let mut images=BTreeSet::new();
        for t in &self.targets {
            if t.device.as_str()<=self.source_device.as_str() || !devices.insert(t.device.clone())
                || t.image_key[1]==0 || t.image_key==self.source_image_key || !images.insert(t.image_key)
                || t.max_reserved_payload_bytes==0 || t.max_reserved_payload_bytes>i64::MAX as u64
                || t.max_peer_recheck_bytes==0 || t.max_peer_recheck_bytes>i64::MAX as u64
                || !(1..=64).contains(&t.max_target_attempts) || !(1..=64).contains(&t.max_peer_rechecks) {
                return Err(invalid());
            }
        }
        Ok(())
    }
}
#[derive(Clone,Copy,Debug,Eq,PartialEq,Serialize,Deserialize)]
pub enum ReplicaSchedulePeerState { Unattempted, Armed, Confirmed }
#[derive(Clone,Copy,Debug,Eq,PartialEq,Serialize,Deserialize)]
pub enum ReplicaScheduleHandoffState { NotArmed, Armed, Confirmed }
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaSchedulePeer {
    pub state:ReplicaSchedulePeerState, pub reserved_payload_bytes:u64, pub attempts:u32,
    pub recheck_bytes:u64, pub rechecks:u32,
    pub envelope_json:Option<String>,pub receipt_json:Option<String>,
    pub envelope_digest:Option<ContentId>,pub receipt_digest:Option<ContentId>,
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaScheduleHeader {
    pub generation:u64,pub round:u32,pub high_water_ms:u64,pub total_reserved_payload_bytes:u64,
    pub unique_payload_bytes:Option<u64>,
    pub handoff:ReplicaScheduleHandoffState,pub handoff_record_json:Option<String>,
    pub round_open:bool,
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaScheduleRound {
    pub nonce:EntryId,pub ordinal:u32,pub max_targets:u32,pub targets_armed:u32,
    pub started_at_ms:u64,pub yielded:bool,pub superseded_tail_unknown:bool,
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaScheduleDescription {
    pub descriptor:ReplicaScheduleDescriptor,pub header:ReplicaScheduleHeader,
    pub peers:Vec<ReplicaSchedulePeer>,pub rounds:Vec<ReplicaScheduleRound>,pub fingerprint:ContentId,
}
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct ReplicaScheduleExpectation {pub generation:u64,pub fingerprint:ContentId}
impl ReplicaScheduleDescription {
    pub fn expectation(&self)->ReplicaScheduleExpectation {ReplicaScheduleExpectation{
        generation:self.header.generation,fingerprint:self.fingerprint.clone()}}
}
#[derive(Debug)]
pub enum ReplicaScheduleMutation {
    BeginRound{nonce:EntryId,max_targets:u32}, ArmTarget{index:usize,payload_bytes:u64},
    ConfirmTarget{index:usize,envelope_json:String,receipt_json:String}, ReserveRecheck{index:usize,payload_bytes:u64},
    ArmHandoff, ConfirmHandoff{record_json:String}, Yield,
}
#[derive(Debug)]
pub struct ReplicaScheduleCommit {pub description:ReplicaScheduleDescription}
#[derive(Debug,Default)]
pub struct ReplicaScheduleCommitCapture {
    pub called:bool,pub actual_commit:Option<rusqlite::Result<()>>,
    pub rollback:Option<rusqlite::Result<()>>,pub committed:Option<ReplicaScheduleCommit>,
}

struct CapWriter {bytes:Vec<u8>,max:usize}
impl std::io::Write for CapWriter {
    fn write(&mut self,b:&[u8])->std::io::Result<usize> {
        let n=self.bytes.len().checked_add(b.len()).filter(|n|*n<=self.max)
            .ok_or_else(||std::io::Error::other("replica schedule encoded byte bound"))?;
        self.bytes.try_reserve(n-self.bytes.len()).map_err(|_|std::io::Error::other("replica schedule allocation"))?;
        self.bytes.extend_from_slice(b);Ok(b.len())
    }
    fn flush(&mut self)->std::io::Result<()> {Ok(())}
}
fn encode<T:Serialize>(v:&T,max:usize)->Result<String> {
    let mut w=CapWriter{bytes:Vec::new(),max};serde_json::to_writer(&mut w,v)?;
    String::from_utf8(w.bytes).map_err(|_|invalid())
}
fn decode<T:serde::de::DeserializeOwned+Serialize>(s:&str,max:usize)->Result<T> {
    if s.is_empty()||s.len()>max {return Err(invalid());}
    let v:T=serde_json::from_str(s)?;if encode(&v,max)?!=s {return Err(invalid());} Ok(v)
}
fn opaque(s:&str,max:usize)->Result<()> {
    if s.is_empty()||s.len()>max {return Err(invalid());}
    // Only bounded JSON well-formedness, NEVER transport semantics or signatures.
    let _:serde_json::Value=serde_json::from_str(s)?;Ok(())
}
type Rows=BTreeMap<String,String>;
fn stem(id:&EntryId)->String {format!("{PREFIX}{}.",id.as_str())}
fn rows_of(d:&ReplicaScheduleDescription)->Result<Rows> {
    let p=&d.descriptor;let s=stem(&p.schedule_id);let mut r=Rows::new();
    r.insert(format!("{s}plan"),encode(p,p.max_schedule_record_bytes.min(PLAN_BYTES))?);
    r.insert(format!("{s}header"),encode(&d.header,p.max_schedule_record_bytes)?);
    for (i,v) in d.peers.iter().enumerate(){r.insert(format!("{s}peer.{i:02}"),encode(v,p.max_schedule_record_bytes)?);}
    for (i,v) in d.rounds.iter().enumerate(){r.insert(format!("{s}round.{i:02}"),encode(v,p.max_schedule_record_bytes)?);}
    let bytes=r.iter().try_fold(0u64,|a,(k,v)|add(a,add(k.len() as u64,v.len() as u64)?))?;
    if r.len()>p.max_schedule_rows||bytes>p.max_schedule_family_bytes{return Err(invalid());} Ok(r)
}
fn fingerprint(r:&Rows)->Result<ContentId>{crate::storage_inventory::reader::hash(&(PREFIX,r))}
fn validate(d:&ReplicaScheduleDescription)->Result<()> {
    let p=&d.descriptor;p.validate()?;
    if d.peers.len()!=p.targets.len() || d.rounds.len()!=d.header.round as usize
        || d.header.round>p.max_rounds || d.header.high_water_ms<p.not_before_ms
        || d.header.high_water_ms>p.period_end_ms || d.header.generation>i64::MAX as u64
        || (d.header.round_open&&d.rounds.is_empty()) {return Err(invalid());}
    if d.header.unique_payload_bytes.is_some_and(|n|n>p.max_unique_bytes){return Err(invalid());}
    let actual=d.header.unique_payload_bytes.unwrap_or(0);
    let mut total=0;let mut evidence=0u64;let mut tail=false;
    for (i,v) in d.peers.iter().enumerate() {
        let t=&p.targets[i];total=add(total,v.reserved_payload_bytes)?;
        if v.state!=ReplicaSchedulePeerState::Confirmed {tail=true;}
        else if tail {return Err(invalid());}
        if v.attempts>t.max_target_attempts||v.rechecks>t.max_peer_rechecks
            || v.reserved_payload_bytes>t.max_reserved_payload_bytes||v.recheck_bytes>t.max_peer_recheck_bytes
            || v.reserved_payload_bytes!=actual.checked_mul(v.attempts as u64).ok_or_else(invalid)?
            || v.recheck_bytes!=actual.checked_mul(v.rechecks as u64).ok_or_else(invalid)?
            ||(v.attempts>0&&d.header.unique_payload_bytes.is_none()) {
            return Err(invalid());
        }
        match v.state {
            ReplicaSchedulePeerState::Unattempted if v.attempts==0&&v.rechecks==0
                &&v.envelope_json.is_none()&&v.receipt_json.is_none()&&v.envelope_digest.is_none()&&v.receipt_digest.is_none()=>(),
            ReplicaSchedulePeerState::Armed if v.attempts==1&&v.rechecks==0
                &&v.envelope_json.is_none()&&v.receipt_json.is_none()&&v.envelope_digest.is_none()&&v.receipt_digest.is_none()=>(),
            ReplicaSchedulePeerState::Confirmed if v.attempts==1=>{
                let e=v.envelope_json.as_deref().ok_or_else(invalid)?;
                let r=v.receipt_json.as_deref().ok_or_else(invalid)?;
                opaque(e,p.max_evidence_bytes)?;opaque(r,p.max_evidence_bytes)?;
                if v.envelope_digest.as_ref()!=Some(&ContentId::hash(e.as_bytes()))
                    ||v.receipt_digest.as_ref()!=Some(&ContentId::hash(r.as_bytes())) {return Err(invalid());}
                evidence=add(evidence,add(e.len() as u64,r.len() as u64)?)?;
            },_=>return Err(invalid()),
        }
    }
    if total!=d.header.total_reserved_payload_bytes||total>p.max_total_reserved_payload_bytes
        ||evidence>p.max_evidence_bytes as u64 {return Err(invalid());}
    let mut nonces=BTreeSet::new();let mut armed=0u64;
    for (i,r) in d.rounds.iter().enumerate() {
        if r.ordinal as usize!=i+1 || !(1..=8).contains(&r.max_targets)||r.targets_armed>r.max_targets
            ||r.started_at_ms<p.not_before_ms||r.started_at_ms>d.header.high_water_ms
            ||(i>0&&r.started_at_ms<d.rounds[i-1].started_at_ms)
            ||!nonces.insert(r.nonce.clone()) || (r.yielded&&r.superseded_tail_unknown)
            ||(i+1<d.rounds.len()&&!r.yielded&&!r.superseded_tail_unknown) {return Err(invalid());}
        armed=add(armed,r.targets_armed as u64)?;
    }
    if armed!=d.peers.iter().map(|v|v.attempts as u64).sum::<u64>() {return Err(invalid());}
    let mut generation=d.header.round as u64;
    generation=add(generation,armed)?;
    generation=add(generation,d.peers.iter().filter(|v|v.state==ReplicaSchedulePeerState::Confirmed).count() as u64)?;
    generation=add(generation,d.peers.iter().map(|v|v.rechecks as u64).sum())?;
    generation=add(generation,d.rounds.iter().filter(|v|v.yielded).count() as u64)?;
    generation=add(generation,match d.header.handoff {ReplicaScheduleHandoffState::NotArmed=>0,
        ReplicaScheduleHandoffState::Armed=>1,ReplicaScheduleHandoffState::Confirmed=>2})?;
    if generation!=d.header.generation{return Err(invalid());}
    if d.peers.iter().filter(|v|v.state==ReplicaSchedulePeerState::Armed).count()>1
        || (d.header.round_open&&d.rounds.last().is_some_and(|r|r.yielded||r.superseded_tail_unknown))
        || (!d.header.round_open&&d.header.handoff!=ReplicaScheduleHandoffState::Confirmed
            &&d.rounds.last().is_some_and(|r|!r.yielded)) {return Err(invalid());}
    if d.header.handoff!=ReplicaScheduleHandoffState::NotArmed
        &&d.peers.iter().any(|v|v.state!=ReplicaSchedulePeerState::Confirmed){return Err(invalid());}
    match d.header.handoff {
        ReplicaScheduleHandoffState::Confirmed=>opaque(d.header.handoff_record_json.as_deref().ok_or_else(invalid)?,p.max_evidence_bytes)?,
        _ if d.header.handoff_record_json.is_some()=>return Err(invalid()),_=>(),
    }
    Ok(())
}
fn parse_rows(rows:&Rows)->Result<Vec<ReplicaScheduleDescription>> {
    if rows.len()>MAX_ROWS{return Err(invalid());}
    let mut grouped:BTreeMap<EntryId,Rows>=BTreeMap::new();let mut total=0u64;
    for (k,v) in rows {
        total=add(total,add(k.len() as u64,v.len() as u64)?)?;
        if total>MAX_BYTES as u64||k.len()>128||v.len()>MAX_BYTES{return Err(invalid());}
        let tail=k.strip_prefix(PREFIX).ok_or_else(invalid)?;
        let (id,_)=tail.split_once('.').ok_or_else(invalid)?;let id:EntryId=id.parse()?;
        grouped.entry(id).or_default().insert(k.clone(),v.clone());
        if grouped.len()>64{return Err(invalid());}
    }
    let mut out=Vec::new();let mut owners=BTreeSet::new();
    for (id,r) in grouped {
        let s=stem(&id);let p:ReplicaScheduleDescriptor=decode(r.get(&format!("{s}plan")).ok_or_else(invalid)?,PLAN_BYTES)?;
        p.validate()?;if p.schedule_id!=id||!owners.insert((p.space_id.clone(),p.storage_id.clone())){return Err(invalid());}
        let bytes=r.iter().try_fold(0u64,|a,(k,v)|add(a,add(k.len() as u64,v.len() as u64)?))?;
        if bytes>p.max_schedule_family_bytes||r.len()>p.max_schedule_rows
            ||r.values().any(|v|v.len()>p.max_schedule_record_bytes){return Err(invalid());}
        let h:ReplicaScheduleHeader=decode(r.get(&format!("{s}header")).ok_or_else(invalid)?,p.max_schedule_record_bytes)?;
        if h.round>p.max_rounds{return Err(invalid());}
        let peers=(0..p.targets.len()).map(|i|decode(r.get(&format!("{s}peer.{i:02}")).ok_or_else(invalid)?,p.max_schedule_record_bytes)).collect::<Result<Vec<_>>>()?;
        let rounds=(0..h.round).map(|i|decode(r.get(&format!("{s}round.{i:02}")).ok_or_else(invalid)?,p.max_schedule_record_bytes)).collect::<Result<Vec<_>>>()?;
        let d=ReplicaScheduleDescription{descriptor:p,header:h,peers,rounds,fingerprint:fingerprint(&r)?};
        validate(&d)?;if rows_of(&d)?!=r{return Err(invalid());}out.push(d);
    } Ok(out)
}
fn read_rows(c:&Connection)->Result<Rows> {
    let (n,k,v,total):(i64,i64,i64,i64)=c.query_row(
        "SELECT count(*),coalesce(max(length(CAST(key AS BLOB))),0),coalesce(max(length(CAST(value AS BLOB))),0),coalesce(sum(length(CAST(key AS BLOB))+length(CAST(value AS BLOB))),0) FROM main.local_state WHERE instr(key,?1)=1",
        [PREFIX],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    if n<0||n as usize>MAX_ROWS||k>128||v>MAX_BYTES as i64||total>MAX_BYTES as i64{return Err(invalid());}
    // Read only bounded small immutable plans first; NO peer JSON is fetched
    // until every per-schedule caller-supplied row/record/aggregate cap passed.
    let mut plans=c.prepare("SELECT key,length(CAST(value AS BLOB)),CASE WHEN length(CAST(value AS BLOB))<=65536 THEN value ELSE '' END FROM main.local_state WHERE instr(key,?1)=1 AND substr(key,-5)='.plan' ORDER BY key LIMIT 65")?;
    let mut cursor=plans.query([PREFIX])?;let mut count=0usize;let mut covered=0i64;
    while let Some(row)=cursor.next()? {
        count+=1;if count>64{return Err(invalid());}
        let key:String=row.get(0)?;let len:i64=row.get(1)?;
        if len<=0||len>PLAN_BYTES as i64{return Err(invalid());}
        let raw:String=row.get(2)?;let p:ReplicaScheduleDescriptor=decode(&raw,PLAN_BYTES)?;p.validate()?;
        let s=stem(&p.schedule_id);if key!=format!("{s}plan"){return Err(invalid());}
        let (rows,max,bytes):(i64,i64,i64)=c.query_row("SELECT count(*),coalesce(max(length(CAST(value AS BLOB))),0),coalesce(sum(length(CAST(key AS BLOB))+length(CAST(value AS BLOB))),0) FROM main.local_state WHERE instr(key,?1)=1",[&s],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        if rows<2||rows as usize>p.max_schedule_rows||max>p.max_schedule_record_bytes as i64
            ||bytes<0||bytes as u64>p.max_schedule_family_bytes{return Err(invalid());}
        covered=covered.checked_add(rows).ok_or_else(invalid)?;
    }
    if covered!=n{return Err(invalid());}
    let mut s=c.prepare("SELECT key,value FROM main.local_state WHERE instr(key,?1)=1 ORDER BY key LIMIT ?2")?;
    let r=s.query_map(params![PREFIX,(MAX_ROWS+1) as i64],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?
        .collect::<rusqlite::Result<Rows>>()?;if r.len()!=n as usize{return Err(invalid());}Ok(r)
}
fn handoff_record(c:&Connection,p:&ReplicaScheduleDescriptor)->Result<Option<String>> {
    let row:Option<(String,String,String,i64,String)>=c.query_row(
        "SELECT space_id,storage_id,record_hash,length(CAST(record AS BLOB)),CASE WHEN length(CAST(record AS BLOB))<=16777216 THEN record ELSE '' END FROM main.storage_snapshot_handoffs WHERE owner_id=?1",
        [&p.storage_id.as_str()[..32]],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
    if let Some((space,id,hash,n,raw))=row {
        if space!=p.space_id.as_str()||id!=p.storage_id.as_str()||n<=0||n as usize>p.max_evidence_bytes
            ||n as usize!=raw.len()||hash!=ContentId::hash(raw.as_bytes()).as_str(){return Err(invalid());}
        opaque(&raw,p.max_evidence_bytes)?;return Ok(Some(raw));
    }Ok(None)
}
pub(crate) fn audit_connection(c:&Connection)->Result<Vec<ReplicaScheduleDescription>> {
    let ds=parse_rows(&read_rows(c)?)?;
    for d in &ds {scope(c,&d.descriptor)?;if d.header.handoff==ReplicaScheduleHandoffState::Confirmed
        &&handoff_record(c,&d.descriptor)?.as_ref()!=d.header.handoff_record_json.as_ref(){return Err(invalid());}}
    Ok(ds)
}
pub(crate) fn require_retirement_allowed(c:&Connection,storage:&ContentId)->Result<()> {
    if audit_connection(c)?.iter().any(|d|d.descriptor.storage_id==*storage
        &&d.header.handoff!=ReplicaScheduleHandoffState::Confirmed){return Err(invalid());}Ok(())
}
pub(crate) fn audit_rows(rows:&[JournalStoredRow])->Result<Vec<ReplicaScheduleDescription>> {
    // Inventory has its own complete SQL preflight. Apply the user's tighter
    // schedule caps to borrowed strings before copying/parsing opaque peers.
    let mut plans=BTreeMap::new();
    for r in rows.iter().filter(|r|r.table()=="local_state") {
        let text=|name:&str|r.columns().iter().find(|v|v.name==name).and_then(|v|if let JournalStorageColumnValue::Text(s)=&v.value{Some(s.as_str())}else{None}).ok_or_else(invalid);
        let k=text("key")?;if !k.starts_with(PREFIX)||!k.ends_with(".plan"){continue;}
        if plans.len()>=64{return Err(invalid());}
        let p:ReplicaScheduleDescriptor=decode(text("value")?,PLAN_BYTES)?;p.validate()?;
        if k!=format!("{}plan",stem(&p.schedule_id))||plans.insert(stem(&p.schedule_id),p).is_some(){return Err(invalid());}
    }
    let mut usage:BTreeMap<String,(usize,u64)>=BTreeMap::new();
    for r in rows.iter().filter(|r|r.table()=="local_state") {
        let text=|name:&str|r.columns().iter().find(|v|v.name==name).and_then(|v|if let JournalStorageColumnValue::Text(s)=&v.value{Some(s.as_str())}else{None}).ok_or_else(invalid);
        let k=text("key")?;if !k.starts_with(PREFIX){continue;}
        let value=text("value")?;let (s,p)=plans.iter().find(|(s,_)|k.starts_with(s.as_str())).ok_or_else(invalid)?;
        let u=usage.entry(s.clone()).or_default();u.0+=1;u.1=add(u.1,add(k.len() as u64,value.len() as u64)?)?;
        if u.0>p.max_schedule_rows||u.1>p.max_schedule_family_bytes||value.len()>p.max_schedule_record_bytes{return Err(invalid());}
    }
    let mut raw=Rows::new();let mut bytes=0u64;
    for r in rows.iter().filter(|r|r.table()=="local_state") {
        let k=r.columns().iter().find(|v|v.name=="key").and_then(|v|if let JournalStorageColumnValue::Text(s)=&v.value{Some(s)}else{None}).ok_or_else(invalid)?;
        if !k.starts_with(PREFIX){continue;}
        let v=r.columns().iter().find(|v|v.name=="value").and_then(|v|if let JournalStorageColumnValue::Text(s)=&v.value{Some(s)}else{None}).ok_or_else(invalid)?;
        bytes=add(bytes,add(k.len() as u64,v.len() as u64)?)?;
        if bytes>MAX_BYTES as u64||raw.len()>=MAX_ROWS||r.columns().len()!=2
            ||r.primary_key()!=[k.clone()]||raw.insert(k.clone(),v.clone()).is_some(){return Err(invalid());}
    }
    let ds=parse_rows(&raw)?;
    for d in &ds {
        let state=|name:&str|->Result<Option<&str>> {
            rows.iter().find(|r|r.table()=="local_state"&&r.primary_key()==[name])
                .map(|r|r.columns().iter().find(|v|v.name=="value")
                    .and_then(|v|if let JournalStorageColumnValue::Text(s)=&v.value{Some(s.as_str())}else{None})
                    .ok_or_else(invalid)).transpose()
        };
        if state("space_id")?!=Some(d.descriptor.space_id.as_str())
            ||state("device_id")?!=Some(d.descriptor.source_device.as_str())
            ||state("storage_role")?!=Some("storage-v1")||state("worktree")?.is_some(){return Err(invalid());}
        if d.header.handoff!=ReplicaScheduleHandoffState::Confirmed {continue;}
        let r=rows.iter().find(|r|r.table()=="storage_snapshot_handoffs"&&r.primary_key()==[d.descriptor.storage_id.as_str()[..32].to_owned()]).ok_or_else(invalid)?;
        let col=|name:&str|r.columns().iter().find(|v|v.name==name).and_then(|v|if let JournalStorageColumnValue::Text(s)=&v.value{Some(s.as_str())}else{None}).ok_or_else(invalid);
        let raw=col("record")?;
        if col("space_id")?!=d.descriptor.space_id.as_str()||col("storage_id")?!=d.descriptor.storage_id.as_str()
            ||col("record_hash")?!=ContentId::hash(raw.as_bytes()).as_str()
            ||Some(raw)!=d.header.handoff_record_json.as_deref(){return Err(invalid());}
    }Ok(ds)
}
fn scope(c:&Connection,p:&ReplicaScheduleDescriptor)->Result<()> {
    p.validate()?;
    let mut s=c.prepare("SELECT key,value FROM main.local_state WHERE instr(key,?1)!=1 ORDER BY key LIMIT 4")?;
    let r=s.query_map([PREFIX],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
    if r!=vec![("device_id".into(),p.source_device.to_string()),("space_id".into(),p.space_id.to_string()),("storage_role".into(),"storage-v1".into())]{return Err(invalid());}
    Ok(())
}
fn active_retirement(c:&Connection,p:&ReplicaScheduleDescriptor)->Result<()> {
    // An existing retirement fence must never be bypassed by introducing a new
    // scheduling family. Reuse its original complete typed family audit.
    // Query the original immutable request/cancellation relation, without
    // calling retained_scope recursively through the schedule family audit.
    let active:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM main.storage_retirement_requests r WHERE r.storage_id=?1 AND NOT EXISTS(SELECT 1 FROM main.storage_retirement_cancellations x WHERE x.request_id=r.request_id))",[p.storage_id.as_str()],|r|r.get(0))?;
    let unix:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM main.unix_storage_retirement_v1_requests r WHERE r.storage_id=?1 AND NOT EXISTS(SELECT 1 FROM main.unix_storage_retirement_v1_cancellations x WHERE x.request_id=r.request_id))",[p.storage_id.as_str()],|r|r.get(0))?;
    if active||unix {return Err(invalid());}
    Ok(())
}
fn transition(d:&mut ReplicaScheduleDescription,m:ReplicaScheduleMutation,at:u64)->Result<()> {
    let p=&d.descriptor;
    if at<d.header.high_water_ms||at<p.not_before_ms||at>p.period_end_ms||at>i64::MAX as u64{return Err(invalid());}
    let blocked=d.peers.iter().any(|v|v.state==ReplicaSchedulePeerState::Armed);
    match m {
        ReplicaScheduleMutation::BeginRound{nonce,max_targets}=>{
            if blocked||d.header.handoff!=ReplicaScheduleHandoffState::NotArmed
                ||d.header.round>=p.max_rounds||!(1..=8).contains(&max_targets)
                ||d.rounds.iter().any(|r|r.nonce==nonce){return Err(invalid());}
            if d.header.round_open {d.rounds.last_mut().ok_or_else(invalid)?.superseded_tail_unknown=true;}
            d.header.round+=1;d.header.round_open=true;
            d.rounds.push(ReplicaScheduleRound{nonce,ordinal:d.header.round,max_targets,targets_armed:0,started_at_ms:at,yielded:false,superseded_tail_unknown:false});
        },
        ReplicaScheduleMutation::ArmTarget{index,payload_bytes}=>{
            if blocked||!d.header.round_open||d.header.handoff!=ReplicaScheduleHandoffState::NotArmed{return Err(invalid());}
            let next=d.peers.iter().position(|v|v.state==ReplicaSchedulePeerState::Unattempted).ok_or_else(invalid)?;
            if next!=index{return Err(invalid());}
            let r=d.rounds.last_mut().ok_or_else(invalid)?;
            if r.targets_armed>=r.max_targets{return Err(invalid());}
            if payload_bytes>p.max_unique_bytes||d.header.unique_payload_bytes.is_some_and(|n|n!=payload_bytes){return Err(invalid());}
            let v=d.peers.get_mut(index).ok_or_else(invalid)?;let t=&p.targets[index];
            let reserved=add(v.reserved_payload_bytes,payload_bytes)?;let total=add(d.header.total_reserved_payload_bytes,payload_bytes)?;
            if v.attempts>=t.max_target_attempts||reserved>t.max_reserved_payload_bytes||total>p.max_total_reserved_payload_bytes{return Err(invalid());}
            v.state=ReplicaSchedulePeerState::Armed;v.attempts+=1;v.reserved_payload_bytes=reserved;
            d.header.unique_payload_bytes=Some(payload_bytes);d.header.total_reserved_payload_bytes=total;r.targets_armed+=1;
        },
        ReplicaScheduleMutation::ConfirmTarget{index,envelope_json,receipt_json}=>{
            if !d.header.round_open||d.header.handoff!=ReplicaScheduleHandoffState::NotArmed{return Err(invalid());}
            let v=d.peers.get_mut(index).ok_or_else(invalid)?;if v.state!=ReplicaSchedulePeerState::Armed{return Err(invalid());}
            opaque(&envelope_json,p.max_evidence_bytes)?;opaque(&receipt_json,p.max_evidence_bytes)?;
            v.envelope_digest=Some(ContentId::hash(envelope_json.as_bytes()));v.receipt_digest=Some(ContentId::hash(receipt_json.as_bytes()));
            v.envelope_json=Some(envelope_json);v.receipt_json=Some(receipt_json);v.state=ReplicaSchedulePeerState::Confirmed;
        },
        ReplicaScheduleMutation::ReserveRecheck{index,payload_bytes}=>{
            if blocked||!d.header.round_open||d.header.handoff!=ReplicaScheduleHandoffState::NotArmed{return Err(invalid());}
            let v=d.peers.get_mut(index).ok_or_else(invalid)?;let t=&p.targets[index];
            if v.state!=ReplicaSchedulePeerState::Confirmed||v.rechecks>=t.max_peer_rechecks{return Err(invalid());}
            if d.header.unique_payload_bytes!=Some(payload_bytes){return Err(invalid());}
            let bytes=add(v.recheck_bytes,payload_bytes)?;if bytes>t.max_peer_recheck_bytes{return Err(invalid());}
            v.rechecks+=1;v.recheck_bytes=bytes;
        },
        ReplicaScheduleMutation::ArmHandoff=>{
            if !d.header.round_open||d.header.handoff!=ReplicaScheduleHandoffState::NotArmed
                ||d.peers.iter().any(|v|v.state!=ReplicaSchedulePeerState::Confirmed){return Err(invalid());}
            d.header.handoff=ReplicaScheduleHandoffState::Armed;
        },
        ReplicaScheduleMutation::ConfirmHandoff{record_json}=>{
            if d.header.handoff!=ReplicaScheduleHandoffState::Armed{return Err(invalid());}
            opaque(&record_json,p.max_evidence_bytes)?;d.header.handoff=ReplicaScheduleHandoffState::Confirmed;
            d.header.handoff_record_json=Some(record_json);d.header.round_open=false;
        },
        ReplicaScheduleMutation::Yield=>{
            if blocked||!d.header.round_open||d.header.handoff!=ReplicaScheduleHandoffState::NotArmed{return Err(invalid());}
            d.rounds.last_mut().ok_or_else(invalid)?.yielded=true;d.header.round_open=false;
        },
    }
    d.header.generation=add(d.header.generation,1)?;d.header.high_water_ms=at;validate(d)?;Ok(())
}

impl Journal {
    pub fn read_replica_schedule(&self,id:&EntryId)->Result<Option<ReplicaScheduleDescription>> {
        let tx=if self.connection.is_autocommit(){let mut tx=Transaction::new_unchecked(&self.connection,TransactionBehavior::Deferred)?;tx.set_drop_behavior(DropBehavior::Ignore);Some(tx)}else{None};
        let value=(||{let value=audit_connection(&self.connection)?.into_iter().find(|d|&d.descriptor.schedule_id==id);
            if let Some(d)=&value{scope(&self.connection,&d.descriptor)?;}Ok(value)})();
        if let Some(tx)=tx{finish_read(value,tx.rollback())}else{value}
    }
    /// Bounded original-table observation only. The caller verifies the complete
    /// transport record/current signatures; this method grants no handoff right.
    pub fn replica_schedule_handoff_record(&self,id:&EntryId)->Result<Option<String>> {
        let tx=if self.connection.is_autocommit(){let mut tx=Transaction::new_unchecked(&self.connection,TransactionBehavior::Deferred)?;tx.set_drop_behavior(DropBehavior::Ignore);Some(tx)}else{None};
        let value=(||{let d=audit_connection(&self.connection)?.into_iter().find(|d|&d.descriptor.schedule_id==id).ok_or_else(invalid)?;
            scope(&self.connection,&d.descriptor)?;handoff_record(&self.connection,&d.descriptor)})();
        if let Some(tx)=tx{finish_read(value,tx.rollback())}else{value}
    }
    pub fn initialize_replica_schedule(&self,p:&ReplicaScheduleDescriptor,at_ms:u64,capture:&mut ReplicaScheduleCommitCapture)->Result<ReplicaScheduleDescription> {
        self.write_replica_schedule(p,None,None,at_ms,capture)
    }
    pub fn transition_replica_schedule(&self,id:&EntryId,expected:&ReplicaScheduleExpectation,m:ReplicaScheduleMutation,at_ms:u64,capture:&mut ReplicaScheduleCommitCapture)->Result<ReplicaScheduleDescription> {
        let p=self.read_replica_schedule(id)?.ok_or_else(invalid)?.descriptor;
        self.write_replica_schedule(&p,Some(expected),Some(m),at_ms,capture)
    }
    fn write_replica_schedule(&self,p:&ReplicaScheduleDescriptor,expected:Option<&ReplicaScheduleExpectation>,m:Option<ReplicaScheduleMutation>,at:u64,capture:&mut ReplicaScheduleCommitCapture)->Result<ReplicaScheduleDescription> {
        if capture.called||capture.actual_commit.is_some()||capture.rollback.is_some()||capture.committed.is_some()
            ||!self.connection.is_autocommit(){return Err(invalid());}
        p.validate()?;let _coordination=self.acquire_cas_coordination()?;
        let mut tx=Transaction::new_unchecked(&self.connection,TransactionBehavior::Immediate)?;tx.set_drop_behavior(DropBehavior::Ignore);
        let action=(||->Result<ReplicaScheduleDescription>{
            scope(&tx,p)?;let before_all=read_rows(&tx)?;let before=audit_connection(&tx)?;
            let bounds=self.writer_capacity_limits(self.max_storage_entries)?;
            let catalog_before=self.read_view().audit_original_provenance_capacity(
                &p.space_id,crate::limits::MAX_ENTRIES,bounds)?;
            if !catalog_before.report.within_accounted_limits(){return Err(invalid());}
            let prior=before.iter().find(|d|d.descriptor.schedule_id==p.schedule_id);
            let mut d=if let Some(old)=prior {
                if &old.descriptor!=p{return Err(invalid());}
                if let Some(e)=expected{if e.generation!=old.header.generation||e.fingerprint!=old.fingerprint{return Err(invalid());}}
                else {return Err(invalid());}
                old.clone()
            }else{
                if expected.is_some()||before.iter().any(|d|d.descriptor.space_id==p.space_id&&d.descriptor.storage_id==p.storage_id)
                    ||before.len()>=64||at<p.not_before_ms||at>p.period_end_ms{return Err(invalid());}
                active_retirement(&tx,p)?;
                ReplicaScheduleDescription{descriptor:p.clone(),header:ReplicaScheduleHeader{generation:0,round:0,high_water_ms:at,total_reserved_payload_bytes:0,unique_payload_bytes:None,handoff:ReplicaScheduleHandoffState::NotArmed,handoff_record_json:None,round_open:false},
                    peers:p.targets.iter().map(|_|ReplicaSchedulePeer{state:ReplicaSchedulePeerState::Unattempted,reserved_payload_bytes:0,attempts:0,recheck_bytes:0,rechecks:0,envelope_json:None,receipt_json:None,envelope_digest:None,receipt_digest:None}).collect(),rounds:Vec::new(),fingerprint:ContentId::hash(&[])}
            };
            if let Some(m)=m {transition(&mut d,m,at)?;}else if prior.is_some(){return Err(invalid());}
            validate(&d)?;
            if d.header.handoff==ReplicaScheduleHandoffState::Confirmed
                &&handoff_record(&tx,p)?.as_ref()!=d.header.handoff_record_json.as_ref(){return Err(invalid());}
            let desired=rows_of(&d)?;d.fingerprint=fingerprint(&desired)?;
            let old=prior.map(rows_of).transpose()?.unwrap_or_default();
            let bytes=desired.iter().try_fold(0u64,|a,(k,v)|add(a,add(k.len() as u64,v.len() as u64)?))?;
            if catalog_before.report.accounted_total().logical_bytes.checked_add(bytes)
                .is_none_or(|n|n>p.max_total_metadata_bytes){return Err(invalid());}
            // Original global metadata accounting plus full proposed rows is a
            // conservative old+new peak, never merely net growth.
            crate::check_storage_metadata_limit(&tx,self.max_storage_entries,desired.len() as u64,bytes)?;
            for (k,v) in &desired {
                let n=if let Some(previous)=old.get(k){tx.execute("UPDATE main.local_state SET value=?1 WHERE key=?2 AND value=?3",params![v,k,previous])?}
                    else{tx.execute("INSERT INTO main.local_state(key,value) VALUES(?1,?2)",params![k,v])?};
                if n!=1{return Err(invalid());}
            }
            let after_all=read_rows(&tx)?;let mut expected_all=before_all;
            for (k,v) in desired{expected_all.insert(k,v);}
            if after_all!=expected_all{return Err(invalid());}
            let after=audit_connection(&tx)?;let observed=after.into_iter().find(|v|v.descriptor.schedule_id==p.schedule_id).ok_or_else(invalid)?;
            if observed!=d{return Err(invalid());}crate::check_storage_metadata_limit(&tx,self.max_storage_entries,0,0)?;
            let catalog_after=self.read_view().audit_original_provenance_capacity(
                &p.space_id,crate::limits::MAX_ENTRIES,bounds)?;
            if !catalog_after.report.within_accounted_limits(){return Err(invalid());}
            // Complete original bounded catalog, not just the schedule prefix:
            // remove only this schedule's exact old/new rows, then every table,
            // key and fingerprint must match (including all other schedules).
            let mut old_catalog=catalog_before.rows.iter().map(|r|
                ((r.table().to_owned(),r.primary_key().to_vec()),r.fingerprint().clone())).collect::<BTreeMap<_,_>>();
            let mut new_catalog=catalog_after.rows.iter().map(|r|
                ((r.table().to_owned(),r.primary_key().to_vec()),r.fingerprint().clone())).collect::<BTreeMap<_,_>>();
            for key in old.keys(){if old_catalog.remove(&("local_state".into(),vec![key.clone()])).is_none(){return Err(invalid());}}
            for key in rows_of(&d)?.keys(){if new_catalog.remove(&("local_state".into(),vec![key.clone()])).is_none(){return Err(invalid());}}
            if old_catalog!=new_catalog{return Err(invalid());}
            Ok(d)
        })();
        let d=match action {Ok(v)=>v,Err(first)=>{capture.rollback=Some(tx.rollback());return Err(first);}};
        // Construct all fallible/allocating descriptions BEFORE COMMIT. The
        // original SQL Result and full success payload are assigned immediately.
        let committed=ReplicaScheduleCommit{description:d.clone()};
        capture.called=true;capture.actual_commit=Some(tx.commit());
        if capture.actual_commit.as_ref().is_some_and(|v|v.is_err()) {
            if !self.connection.is_autocommit(){capture.rollback=Some(self.connection.execute_batch("ROLLBACK"));}
            return Err(JournalError::Invariant("replica original COMMIT failure retained in capture"));
        }
        capture.committed=Some(committed);
        let observed=self.read_replica_schedule(&p.schedule_id)?.ok_or_else(invalid)?;
        if observed!=d{return Err(invalid());}Ok(d)
    }
}
