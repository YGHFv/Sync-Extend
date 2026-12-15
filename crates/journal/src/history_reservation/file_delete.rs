//! Exact causal single-file DELETE over original SQL; no native capability is minted.
use super::{Stored,OriginalLocalHistoryReservation,KEY,phase_evidence::Phase};
use crate::{JournalError,JournalReadView,JournalStoredRow,Result};
use rusqlite::{Connection,OptionalExtension,Transaction,TransactionBehavior,DropBehavior,params};
use serde::{Serialize,Deserialize};
use std::{sync::Arc,time::Instant};
use sync_extend_core_model::{ContentId,DeviceId,EntryKind,EntryId,Manifest,Operation,PortablePath,SpaceId,
    persisted_rename::RenameObservationMap};

pub(super) const STAGES:[&str;4]=["android_delete_intent_committed","android_delete_preimage_link_requested",
    "android_delete_preimage_retained","android_delete_source_absent_backup_verified"];
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeleteLineage {
    pub(crate) entry_id:EntryId,pub(crate) root:(u64,u64),pub(crate) namespace:(u64,u64),
    pub(crate) target_parent:(u64,u64),pub(crate) marker:(u64,u64),pub(crate) old:(u64,u64),
    pub(crate) parent_relative:String,pub(crate) component:String,pub(crate) content:ContentId,pub(crate) bytes:u64,
}
#[derive(Clone)]
pub struct AndroidFileDeleteHistoryPlan {
    pub baseline:Manifest,pub planned:Manifest,pub operation:Operation,pub timestamp:u64,
    pub original_device:DeviceId,pub prior:RenameObservationMap,pub target_path:PortablePath,pub entry_id:EntryId,
}
#[derive(Debug,Clone,Copy,Default,PartialEq,Eq)]
pub enum AndroidFileDeleteSqlOutcome {#[default] NotCalled,CalledNotConfirmed,Confirmed}
pub(super) fn old_entry(s:&Stored)->Result<&sync_extend_core_model::Entry> {
    s.baseline.entries.values().find(|e|e.path==s.future_path)
        .ok_or(JournalError::Invariant("delete old entry absent"))
}
pub(super) fn validate_stored(s:&Stored,max:usize)->Result<()> {
    if s.copy_footprint.is_some() || s.copy_lineage.is_some() || s.version!=6 || s.native_footprint.is_some() || s.android_lineage.is_some()
        || s.directory_footprint.is_some() || s.directory_lineage.is_some() || s.operations.len()!=1
        || s.baseline.space_id!=s.planned.space_id || s.baseline.policy_version!=s.planned.policy_version
        || s.baseline.entries.len()>128 || s.baseline.entries.len()>max || s.planned.entries.len()>max
        || s.planned.tombstones.len()>max {
        return Err(JournalError::Invariant("delete reservation purpose or bounds"));
    }
    s.baseline.validate()?;s.planned.validate()?;s.observations.validate(&s.baseline,max)?;crate::sql_integer(s.timestamp)?;
    let l=s.delete_lineage.as_ref().ok_or(JournalError::Invariant("delete lineage absent"))?;
    let e=old_entry(s)?;let file=e.content.as_ref().ok_or(JournalError::Invariant("delete old file absent"))?;
    if e.entry_id!=l.entry_id || e.kind!=EntryKind::File || e.metadata.is_some() || file.length>4*1024*1024
        || l.content!=file.content_id || l.bytes!=file.length || l.component.is_empty()
        || l.component.contains('/') || l.component.contains('\\')
        || PortablePath::new(if l.parent_relative.is_empty(){l.component.clone()}else{format!("{}/{}",l.parent_relative,l.component)})?!=s.future_path
        || [l.root,l.namespace,l.target_parent,l.marker,l.old].iter().any(|k|k.0==0||k.1==0)
        || [l.target_parent,l.marker,l.old].iter().any(|k|k.0!=l.root.0) || l.marker==l.target_parent
        || s.observations.scope.local_root_identity!=ContentId::hash(format!("inode:{}:{}",l.root.0,l.root.1).as_bytes())
        || s.observations.scope.platform_epoch!=ContentId::hash(format!("android-original-request-namespace:{}:{}",l.namespace.0,l.namespace.1).as_bytes()) {
        return Err(JournalError::Invariant("delete original lineage or file differs"));
    }
    let physical=ContentId::hash(format!("inode:{}:{}",l.old.0,l.old.1).as_bytes());
    let observed=s.observations.entries.iter().find(|r|r.entry_id==l.entry_id).ok_or(JournalError::Invariant("delete original observation absent"))?;
    if !observed.observed.single_link || observed.observed.local_metadata.is_some() || observed.observed.physical_identity!=physical
        || s.observations.entries.iter().any(|r|r.entry_id!=l.entry_id&&r.observed.physical_identity==physical)
        || (!l.parent_relative.is_empty() && !s.observations.entries.iter().any(|r|r.observed.path.as_str()==l.parent_relative
            && r.observed.kind==EntryKind::Directory && r.observed.physical_identity==ContentId::hash(format!("inode:{}:{}",l.target_parent.0,l.target_parent.1).as_bytes())))
        || (l.parent_relative.is_empty() && l.target_parent!=l.root) {
        return Err(JournalError::Invariant("delete original prior alias or parent differs"));
    }
    if s.delete_footprint.as_ref()!=Some(&super::OriginalNativeDeleteFootprint::plan(&s.baseline,&s.future_path)?) {
        return Err(JournalError::Invariant("delete footprint differs"));
    }
    let op=&s.operations[0];op.validate()?;
    let mut entries=s.baseline.entries.clone();entries.remove(&l.entry_id);
    let mut tombstones=s.baseline.tombstones.clone();
    if tombstones.insert(l.entry_id.clone(),op.op_id.clone()).is_some() {return Err(JournalError::Invariant("delete baseline tombstone collision"));}
    let mut vector=s.baseline.version_vector.clone();
    let seq=vector.get(&s.original_device).checked_add(1).ok_or(JournalError::Invariant("delete causal overflow"))?;
    vector.observe(s.original_device.clone(),seq);
    if s.planned.entries!=entries || s.planned.tombstones!=tombstones || s.planned.version_vector!=vector
        || op.payload.space_id!=s.planned.space_id || op.payload.origin_device_id!=s.original_device
        || op.payload.created_at_ms!=s.timestamp || op.payload.origin_seq!=seq || op.payload.causal!=s.baseline.version_vector
        || !matches!(&op.payload.change,sync_extend_core_model::Change::Delete{entry_id} if entry_id==&l.entry_id) {
        return Err(JournalError::Invariant("delete exact causal single operation differs"));
    }
    Ok(())
}

/// Exact descriptive DELETE family set. No prefix whitelist or restart issuer.
pub(super) fn recovered_keys(rows:&[JournalStoredRow],space:&SpaceId,max:usize)->Result<std::collections::BTreeSet<String>> {
    crate::storage_policy::validate(max)?;
    let local:Vec<_>=rows.iter().filter(|r|r.table()=="local_state").collect();
    if local.len()>max {return Err(JournalError::Invariant("delete diagnostic local-state count bound"));}
    let text=|r:&JournalStoredRow|->Result<String> {
        match r.columns().iter().find(|c|c.name=="value").map(|c|&c.value) {
            Some(crate::JournalStorageColumnValue::Text(v)) if !v.is_empty()&&v.len()<=crate::MAX_OPERATION_BYTES=>Ok(v.clone()),
            _=>Err(JournalError::Invariant("delete diagnostic state text")),
        }
    };
    let mut keys=std::collections::BTreeSet::new();let mut found=false;
    // Check lengths BEFORE phase JSON parsing by the shared validators below.
    for r in &local {
        if let [key]=r.primary_key() {
            let value=r.columns().iter().find(|c|c.name=="value").map(|c|&c.value);
            if key.starts_with(super::phase_evidence::PREFIX)||key.starts_with(super::phase_chain::PREFIX) {
                if !matches!(value,Some(crate::JournalStorageColumnValue::Text(v)) if !v.is_empty()&&v.len()<=4096) {
                    return Err(JournalError::Invariant("delete diagnostic phase byte bound"));
                }
            }
        }
    }
    for row in &local {
        let [key]=row.primary_key() else {return Err(JournalError::Invariant("delete diagnostic state key"));};
        if !key.starts_with(super::liability::PREFIX) {continue;}
        let raw=text(row)?;let s=super::liability::original_for_phase(key,&raw)?;
        if s.copy_footprint.is_some() || s.copy_lineage.is_some() || s.version!=6 {continue;}
        found=true;s.validate(max)?;
        if &s.baseline.space_id!=space {return Err(JournalError::Invariant("delete diagnostic foreign space"));}
        keys.insert(key.clone());let cursor=format!("{}{}",super::phase_chain::PREFIX,s.attempt);
        keys.insert(cursor);let prefix=format!("{}{}.",super::phase_evidence::PREFIX,s.attempt);
        let phases:Vec<_>=local.iter().filter_map(|r|r.primary_key().first()).filter(|k|k.starts_with(&prefix)).collect();
        if phases.len()>4 {return Err(JournalError::Invariant("delete diagnostic phase count"));}
        for (index,key) in phases.iter().enumerate() {
            if key.as_str()!=format!("{prefix}{index:04}") {return Err(JournalError::Invariant("delete diagnostic exact phase keys"));}
            keys.insert((*key).clone());
        }
    }
    if found {
        super::liability::validate_rows(rows)?;
        super::phase_chain::validate_rows(rows)?;super::phase_evidence::validate_rows(rows)?;
    }
    Ok(keys)
}
fn view(c:&Connection)->JournalReadView<'_>{JournalReadView{connection:c,dav_read_charge_cache:None}}
fn clock(deadline:Instant)->Result<()> {
    if Instant::now()>=deadline {return Err(JournalError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut,"delete original deadline")));} Ok(())
}
pub(super) fn preflight(c:&Connection,max:usize,attempt:Option<&EntryId>)->Result<()> {
    crate::storage_policy::validate(max)?;
    if let Some(attempt)=attempt {
        let prefix=format!("{}{}.",super::phase_evidence::PREFIX,attempt);
        let count:i64=c.query_row("SELECT count(*) FROM main.local_state WHERE instr(key,?1)=1",[prefix],|r|r.get(0))?;
        let cursors:i64=c.query_row("SELECT count(*) FROM main.local_state WHERE key=?1",[format!("{}{}",super::phase_chain::PREFIX,attempt)],|r|r.get(0))?;
        if count>4 || cursors>1 {return Err(JournalError::Invariant("delete requested phase or cursor count"));}
    }
    let (count,key,value,total):(i64,i64,i64,i64)=c.query_row(
        "SELECT count(*),coalesce(max(length(CAST(key AS BLOB))),0),coalesce(max(length(CAST(value AS BLOB))),0),coalesce(sum(length(CAST(key AS BLOB))+length(CAST(value AS BLOB))),0) FROM main.local_state",[],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    let extra:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM main.local_state WHERE instr(key,'original.native-create.phase.v1.')=1 GROUP BY substr(key,1,length('original.native-create.phase.v1.')+33) HAVING count(*)>4)",[],|r|r.get(0))?;
    let invalid:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM main.local_state WHERE typeof(key)!='text' OR typeof(value)!='text' OR ((instr(key,'original.native-create.phase.')=1 OR instr(key,'original.native-create.cursor.')=1) AND (length(CAST(value AS BLOB))=0 OR length(CAST(value AS BLOB))>4096)))",[],|r|r.get(0))?;
    if count<0 || count as usize>max || key>4096 || value>crate::MAX_OPERATION_BYTES as i64 || total<0
        || total as u64>(max as u64).saturating_mul(1024) || invalid || extra {
        return Err(JournalError::Invariant("delete SQL allocation bound"));
    } Ok(())
}
fn inventory(c:&Connection,space:&SpaceId,max:usize)->Result<Vec<JournalStoredRow>> {
    preflight(c,max,None)?;crate::backup_image::validate_current_catalog(c)?;
    let inv=view(c).audit_local_commit_capacity(space,crate::storage_policy::capacity_limits(max)?)?;
    super::phase_evidence::validate_connection(c)?;super::phase_chain::validate_connection(c)?;
    crate::storage_policy::receive::tree_gate(&inv)?;crate::storage_policy::receive::completion_gate(&inv)?;
    if !inv.report.within_accounted_limits() || !inv.report.coverage_gaps().is_empty()
        || inv.rows.iter().any(|r|r.table().starts_with("remote_")) {
        return Err(JournalError::Invariant("delete actual catalog coverage"));
    } Ok(inv.rows)
}
fn same_rows(a:&[JournalStoredRow],b:&[JournalStoredRow])->bool {
    a.len()==b.len() && a.iter().zip(b).all(|(a,b)|a.table()==b.table()&&a.primary_key()==b.primary_key()&&a.columns()==b.columns())
}
fn version(c:&Connection)->Result<i64>{Ok(c.pragma_query_value(Some("main"),"data_version",|r|r.get(0))?)}
fn merge<T>(first:Result<T>,later:Result<()>)->Result<T> {
    match (first,later){(Ok(v),Ok(()))=>Ok(v),(Err(e),Ok(()))=>Err(e),(Ok(_),Err(e))=>Err(e),
        (Err(first),Err(later))=>Err(JournalError::Terminal{first:Box::new(first),later:vec![later]})}
}

/// Actual original paired Deferred transactions, never raw VFS-loan-as-lease.
pub(crate) fn paired<T>(primary:&Connection,cas:&Connection,space:&SpaceId,max:usize,deadline:Instant,
    action:impl FnOnce(&Connection,&Connection)->Result<T>)->Result<T> {
    clock(deadline)?;
    if !primary.is_autocommit() || !cas.is_autocommit() || std::ptr::eq(primary,cas) {
        return Err(JournalError::Invariant("delete requires two distinct idle original SQL connections"));
    }
    let p0=version(primary)?;let c0=version(cas)?;
    let mut p=Transaction::new_unchecked(primary,TransactionBehavior::Deferred)?;p.set_drop_behavior(DropBehavior::Ignore);
    let mut c=match Transaction::new_unchecked(cas,TransactionBehavior::Deferred) {
        Ok(v)=>v,Err(e)=>return merge(Err(e.into()),p.rollback().map_err(Into::into)),
    };c.set_drop_behavior(DropBehavior::Ignore);
    let result=(|| {
        clock(deadline)?;
        let before=inventory(&p,space,max)?;let other=inventory(&c,space,max)?;
        if !same_rows(&before,&other) || version(&p)?!=p0 || version(&c)?!=c0 {return Err(JournalError::Invariant("delete paired baseline changed"));}
        let result=action(&p,&c);
        let tail=(|| {
            let after=inventory(&p,space,max)?;let other=inventory(&c,space,max)?;
            if !same_rows(&before,&after) || !same_rows(&before,&other) || version(&p)?!=p0 || version(&c)?!=c0 {
                return Err(JournalError::Invariant("delete native interval SQL changed"));
            } clock(deadline)
        })();merge(result,tail)
    })();
    let result=merge(result,p.rollback().map_err(Into::into));
    let result=merge(result,c.rollback().map_err(Into::into));
    let tail=(||{if version(primary)?!=p0 || version(cas)?!=c0 {return Err(JournalError::Invariant("delete SQL generation changed after read lease"));}clock(deadline)})();
    merge(result,tail)
}

pub(crate) fn read_baseline(primary:&Connection,cas:&Connection,space:&SpaceId,max:usize,deadline:Instant)
    ->Result<(Manifest,DeviceId,RenameObservationMap)> {
    paired(primary,cas,space,max,deadline,|p,c| {
        let baseline=view(p).current(space)?.ok_or(JournalError::Invariant("delete baseline absent"))?;
        let device=view(p).audited_state("device_id")?.ok_or(JournalError::Invariant("delete original device absent"))?.parse()?;
        let prior=crate::rename_observation::audit_observation(p,space,max)?.ok_or(JournalError::Invariant("delete baseline observations absent"))?;
        if view(p).audited_state(KEY)?.is_some() || view(c).audited_state(KEY)?.is_some()
            || view(p).audited_state("space_id")?.as_deref()!=Some(space.as_str())
            || view(p).audited_state("worktree")?.as_deref()!=Some("/data/adb/sync-extend-native/worktree")
            || view(c).current(space)?.as_ref()!=Some(&baseline)
            || crate::rename_observation::audit_observation(c,space,max)?.as_ref()!=Some(&prior) {
            return Err(JournalError::Invariant("delete original baseline scope differs"));
        } prior.validate(&baseline,max)?;Ok((baseline,device,prior))
    })
}

#[derive(Default)]
pub(crate) struct Attempt {
    pub(crate) reservation:Option<OriginalLocalHistoryReservation>,pub(crate) intent:Option<String>,pub(crate) saved_attempt:Option<EntryId>,
    pub(crate) reservation_outcome:AndroidFileDeleteSqlOutcome,pub(crate) phases:[AndroidFileDeleteSqlOutcome;4],
    pub(crate) captured_phases:[Option<String>;4],pub(crate) history_outcome:AndroidFileDeleteSqlOutcome,
    pub(crate) history:Option<crate::LocalHistoryCommitReceipt>,pub(crate) chain:Option<super::OriginalNativeDeletePhaseChain>,
    pub(crate) postcommit_verified:bool,
}

#[cfg(any(target_os="linux",all(target_os="android",target_arch="aarch64")))]
impl Attempt {
    pub(crate) fn attempt_id(&self)->Option<EntryId> {
        self.saved_attempt.clone()
    }
    pub(crate) fn reserve(&mut self,p:&Connection,c:&Connection,issuer:&Arc<()>,max:usize,plan:&AndroidFileDeleteHistoryPlan,
        lineage:DeleteLineage,deadline:Instant)->Result<()> {
        if self.reservation_outcome!=AndroidFileDeleteSqlOutcome::NotCalled {return Err(JournalError::Invariant("delete reserve once"));}
        if lineage.entry_id!=plan.entry_id {return Err(JournalError::Invariant("delete plan selected entry differs"));}
        let (baseline,device,prior)=read_baseline(p,c,&plan.baseline.space_id,max,deadline)?;
        if baseline!=plan.baseline || device!=plan.original_device || prior!=plan.prior {return Err(JournalError::Invariant("delete supplied plan baseline stale"));}
        clock(deadline)?;
        plan.planned.validate()?;plan.prior.validate(&plan.baseline,max)?;
        if plan.planned.entries.len()>max || plan.planned.entries.len()>128 || plan.target_path.as_str().len()>4096 {
            return Err(JournalError::Invariant("delete input graph count path bound"));
        }
        self.reservation_outcome=AndroidFileDeleteSqlOutcome::CalledNotConfirmed;
        let token=super::transaction::run(p,|tx| {
            let worktree=view(tx).audited_state("worktree")?.ok_or(JournalError::Invariant("delete original worktree absent"))?;
            let attempt=EntryId::random()?;self.saved_attempt=Some(attempt.clone());
            let stored=Stored {version:6,attempt,baseline:plan.baseline.clone(),planned:plan.planned.clone(),
                operations:vec![plan.operation.clone()],timestamp:plan.timestamp,original_device:plan.original_device.clone(),
                original_worktree_digest:ContentId::hash(worktree.as_bytes()),observations:plan.prior.clone(),future_path:plan.target_path.clone(),
                native_footprint:None,android_lineage:None,directory_footprint:None,directory_lineage:None,delete_footprint:Some(super::OriginalNativeDeleteFootprint::plan(&plan.baseline,&plan.target_path)?),delete_lineage:Some(lineage),copy_footprint:None,copy_lineage:None};
            stored.validate(max)?;let exact=serde_json::to_string(&stored)?;super::persisted_charge(&exact,max)?;
            self.intent=Some(exact.clone());
            if view(tx).audited_state(KEY)?.is_some() || view(tx).current(&plan.baseline.space_id)?.as_ref()!=Some(&plan.baseline)
                || view(tx).audited_state("device_id")?.as_deref()!=Some(plan.original_device.as_str())
                || crate::rename_observation::audit_observation(tx,&plan.baseline.space_id,max)?.as_ref()!=Some(&plan.prior) {
                return Err(JournalError::Invariant("delete original reserve scope changed"));
            }
            let before=inventory(tx,&plan.baseline.space_id,max)?;
            let audit=view(tx).audit_local_commit_capacity(&plan.baseline.space_id,crate::storage_policy::capacity_limits(max)?)?;
            super::verify_original_capacity_context(&exact,&before)?;
            let operations=[plan.operation.clone()];let operation_json=vec![serde_json::to_string(&plan.operation)?];
            let snapshot_json=serde_json::to_string(&plan.planned)?;
            crate::storage_policy::local_commit::project(&audit,crate::storage_policy::local_commit::Input {
                expected_root:Some(&plan.baseline.root()?),manifest:&plan.planned,operations:&operations,
                operation_json:&operation_json,snapshot_json:&snapshot_json,timestamp:plan.timestamp,observation_json:None})?;
            for id in super::liability::reservation_content(&stored)? {view(tx).require_cas_access(&id)?;}
            let marks:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM gc_marks m WHERE NOT EXISTS(SELECT 1 FROM gc_cancellations c WHERE c.mark_id=m.mark_id) AND NOT EXISTS(SELECT 1 FROM gc_invalidations i WHERE i.mark_id=m.mark_id))",[],|r|r.get(0))?;
            if marks {return Err(JournalError::Invariant("delete original active GC mark"));}
            tx.execute("INSERT INTO local_state VALUES (?1,?2)",params![KEY,exact])?;
            super::liability::insert(tx,&exact)?;super::phase_chain::insert(tx,&exact)?;
            let after=inventory(tx,&plan.baseline.space_id,max)?;
            if after.len()!=before.len()+3 || before.iter().any(|r|!after.iter().any(|n|r.table()==n.table()&&r.primary_key()==n.primary_key()&&r.columns()==n.columns())) {
                return Err(JournalError::Invariant("delete reserve collateral receipt"));
            }
            Ok(OriginalLocalHistoryReservation {exact_json:exact,attempt:stored.attempt,issuer:issuer.clone(),original_issued_phases:std::sync::Mutex::new(Vec::with_capacity(4))})
        })?;
        self.reservation=Some(token);self.reservation_outcome=AndroidFileDeleteSqlOutcome::Confirmed;
        paired(p,c,&plan.baseline.space_id,max,deadline,|p,c|{self.verify_pending(p,max)?;self.verify_pending(c,max)})
    }
    pub(crate) fn verify_pending(&self,c:&Connection,max:usize)->Result<()> {
        let r=self.reservation.as_ref().ok_or(JournalError::Invariant("delete original live token absent"))?;
        preflight(c,max,Some(&r.attempt))?;
        let exact=view(c).audited_state(KEY)?;
        if exact.as_deref()!=Some(r.exact_json()) {return Err(JournalError::Invariant("delete pending exact intent changed"));}
        super::liability::verify_pending_connection(c,r.exact_json())?;
        let issued=r.original_issued_phases.lock().map_err(|_|JournalError::Invariant("delete issued phase poison"))?;
        super::phase_chain::verify_live_prefix(c,r,&issued)?;
        let stored:Stored=serde_json::from_str(r.exact_json())?;
        if view(c).current(&stored.baseline.space_id)?.as_ref()!=Some(&stored.baseline)
            || crate::rename_observation::audit_observation(c,&stored.baseline.space_id,max)?.as_ref()!=Some(&stored.observations) {
            return Err(JournalError::Invariant("delete pending baseline changed"));
        } Ok(())
    }
    pub(crate) fn append(&mut self,p:&Connection,issuer:&Arc<()>,max:usize,sequence:usize)->Result<()> {
        if sequence>3 || self.phases[sequence]!=AndroidFileDeleteSqlOutcome::NotCalled {return Err(JournalError::Invariant("delete phase once"));}
        self.verify_pending(p,max)?;
        let r=self.reservation.as_ref().ok_or(JournalError::Invariant("delete phase live reservation absent"))?;
        let s:Stored=serde_json::from_str(r.exact_json())?;let l=s.delete_lineage.as_ref().ok_or(JournalError::Invariant("delete phase lineage absent"))?;
        let phase=Phase {version:4,attempt:r.attempt.clone(),sequence:sequence as u32,predecessor:None,stage:STAGES[sequence].to_owned(),
            original_reservation_digest:ContentId::hash(r.exact_json().as_bytes()),intent_digest:ContentId::hash(r.exact_json().as_bytes()),
            original_file_key:if sequence<2 {None}else{Some(l.old)},original_parent_key:if sequence<2 {None}else{Some(l.marker)},
            payload_digest:if sequence<2 {None}else{Some(l.content.clone())},payload_bytes:if sequence<2 {0}else{l.bytes},original_create_slot_absent:sequence==3};
        self.phases[sequence]=AndroidFileDeleteSqlOutcome::CalledNotConfirmed;
        let result=super::append::append_captured(p,issuer,max,r,phase,max,Some(&mut self.captured_phases[sequence]));
        if self.captured_phases[sequence].is_some() {self.phases[sequence]=AndroidFileDeleteSqlOutcome::Confirmed;}
        result?;Ok(())
    }
    pub(crate) fn commit(&mut self,p:&Connection,issuer:&Arc<()>,max:usize,observations:&RenameObservationMap)->Result<()> {
        if self.history_outcome!=AndroidFileDeleteSqlOutcome::NotCalled || self.phases.iter().any(|o|*o!=AndroidFileDeleteSqlOutcome::Confirmed) {
            return Err(JournalError::Invariant("delete history once and four confirmed phases"));
        }
        let r=self.reservation.as_ref().ok_or(JournalError::Invariant("delete commit original token absent"))?;
        let s:Stored=serde_json::from_str(r.exact_json())?;
        self.history_outcome=AndroidFileDeleteSqlOutcome::CalledNotConfirmed;
        let (receipt,chain)=super::commit::commit_delete(p,issuer,max,&s.planned,&s.operations,s.timestamp,observations,r)?;
        self.history=Some(receipt);self.chain=chain;self.history_outcome=AndroidFileDeleteSqlOutcome::Confirmed;
        if self.chain.is_none() {return Err(JournalError::Invariant("delete actual committed chain missing"));} Ok(())
    }
    pub(crate) fn read_committed(&mut self,p:&Connection,c:&Connection,max:usize,deadline:Instant,observations:&RenameObservationMap)->Result<()> {
        let r=self.reservation.as_ref().ok_or(JournalError::Invariant("delete readback token absent"))?;
        let s:Stored=serde_json::from_str(r.exact_json())?;
        let receipt=self.history.as_ref().ok_or(JournalError::Invariant("delete full receipt absent"))?;
        let chain=self.chain.as_ref().ok_or(JournalError::Invariant("delete full chain absent"))?;
        let baseline=s.baseline.root()?;let root=s.planned.root()?;
        let snapshot=serde_json::to_string(&s.planned)?;let operations=s.operations.iter().map(serde_json::to_string).collect::<std::result::Result<Vec<_>,_>>()?;
        let bytes=crate::rename_observation::serialize_observation(observations)?;let json=std::str::from_utf8(&bytes).map_err(|_|JournalError::Invariant("delete observation encoding"))?;
        let evidence=ContentId::hash(&serde_json::to_vec(&(1u32,Some(&baseline),&snapshot,&operations,Some(json),s.timestamp))?);
        if receipt.snapshot()!=&root || receipt.baseline()!=Some(&baseline) || receipt.snapshot_json()!=snapshot
            || receipt.operation_json()!=operations || receipt.observation_json()!=Some(json) || receipt.evidence_digest()!=&evidence {
            return Err(JournalError::Invariant("delete full receipt readback differs"));
        }
        paired(p,c,&s.baseline.space_id,max,deadline,|p,c| {
            for c in [p,c] {
                if view(c).audited_state(KEY)?.is_some() || view(c).current(&s.planned.space_id)?.as_ref()!=Some(&s.planned)
                    || view(c).snapshot(&s.baseline.space_id,&baseline)?!=s.baseline
                    || view(c).snapshot(&s.planned.space_id,&root)?!=s.planned
                    || crate::rename_observation::audit_observation(c,&s.planned.space_id,max)?.as_ref()!=Some(observations) {
                    return Err(JournalError::Invariant("delete actual committed history differs"));
                }
                for (operation,exact) in s.operations.iter().zip(receipt.operation_json()) {
                    let (space,device,seq,payload,state):(String,String,i64,String,String)=c.query_row(
                        "SELECT space_id,origin_device_id,origin_seq,payload,state FROM operations WHERE op_id=?1",[operation.op_id.as_str()],
                        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
                    let cursor:i64=c.query_row("SELECT contiguous_seq FROM receive_cursors WHERE space_id=?1 AND device_id=?2",params![space,device],|r|r.get(0))?;
                    if space!=operation.payload.space_id.as_str() || device!=operation.payload.origin_device_id.as_str() || seq!=crate::sql_integer(operation.payload.origin_seq)? || payload!=*exact || state!="materialized" || cursor!=seq {
                        return Err(JournalError::Invariant("delete original operation cursor differs"));
                    }
                }
                let (actual,created,state):(String,i64,String)=c.query_row("SELECT manifest,created_at_ms,state FROM snapshots WHERE space_id=?1 AND snapshot_id=?2",params![s.planned.space_id.as_str(),root.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
                if actual!=snapshot || created!=crate::sql_integer(s.timestamp)? || state!="materialized" {return Err(JournalError::Invariant("delete original snapshot receipt differs"));}
                let (snap,raw,digest):(String,String,String)=c.query_row("SELECT snapshot_id,observation,observation_hash FROM rename_observations WHERE space_id=?1",[s.planned.space_id.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
                if snap!=root.as_str() || raw!=json || digest!=ContentId::hash(raw.as_bytes()).as_str() {return Err(JournalError::Invariant("delete original observation receipt differs"));}
                for manifest in [&s.baseline,&s.planned] {
                    let expected:std::collections::BTreeSet<_>=manifest.entries.values().filter_map(|e|e.content.as_ref()).flat_map(|f|f.chunks.iter().map(|c|c.content_id.to_string())).collect();
                    let mut q=c.prepare("SELECT content_id FROM snapshot_objects WHERE snapshot_id=?1 ORDER BY content_id LIMIT ?2")?;
                    let actual=q.query_map(params![manifest.root()?.as_str(),i64::try_from(sync_extend_core_model::limits::MAX_CHUNKS+1).map_err(|_|JournalError::Invariant("delete ref count"))?],|r|r.get::<_,String>(0))?.collect::<std::result::Result<std::collections::BTreeSet<_>,_>>()?;
                    if actual!=expected {return Err(JournalError::Invariant("delete old/new content refs differ"));}
                }
                super::liability::verify_pending_connection(c,r.exact_json())?;
                let issued=r.original_issued_phases.lock().map_err(|_|JournalError::Invariant("delete issued lock poison"))?;
                super::phase_chain::verify_live_prefix(c,r,&issued)?;
                if issued.as_slice()!=chain.exact_phase_json() {return Err(JournalError::Invariant("delete completed live issued chain differs"));}
                let required=super::liability::reservation_content(&s)?;
                if !required.is_subset(&super::liability::protected_content(c)?) {return Err(JournalError::Invariant("delete baseline content liability absent"));}
            } Ok(())
        })?;
        self.postcommit_verified=true;Ok(())
    }
}

#[cfg(any(target_os="linux",all(target_os="android",target_arch="aarch64")))]
pub(super) fn consume(tx:&Transaction<'_>,issuer:&Arc<()>,r:&OriginalLocalHistoryReservation,manifest:&Manifest,
    operations:&[Operation],timestamp:u64,actual:&RenameObservationMap,max:usize)->Result<super::OriginalNativeDeletePhaseChain> {
    if !Arc::ptr_eq(issuer,&r.issuer) {return Err(JournalError::Invariant("delete requires exact original issuer"));}
    super::liability::verify_pending_connection(tx,r.exact_json())?;
    let s:Stored=serde_json::from_str(r.exact_json())?;s.validate(max)?;
    if s.copy_footprint.is_some() || s.copy_lineage.is_some() || s.version!=6 {return Err(JournalError::Invariant("delete consume purpose"));}
    let l=s.delete_lineage.as_ref().ok_or(JournalError::Invariant("delete consume lineage absent"))?;
    let mut expected=s.observations.clone();expected.scope.prior_snapshot=s.planned.root()?;
    let count=expected.entries.len();expected.entries.retain(|r|r.entry_id!=l.entry_id);
    actual.validate(manifest,max)?;
    if count!=expected.entries.len()+1 || actual!=&expected || manifest!=&s.planned || operations!=s.operations || timestamp!=s.timestamp {
        return Err(JournalError::Invariant("delete final complete map or plan differs"));
    }
    let chain=super::phase_chain::complete_delete(tx,r,actual)?;
    if tx.execute("DELETE FROM local_state WHERE key=?1 AND value=?2",params![KEY,r.exact_json()])?!=1 {
        return Err(JournalError::Invariant("delete original pending changed"));
    }
    Ok(chain)
}
