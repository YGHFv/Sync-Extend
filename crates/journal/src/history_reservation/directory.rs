//! Directory purpose over the real reservation, catalog and original SQL pair.
//! No file payload, future inode, restart issuer or native capability is made here.
use super::{Stored, OriginalLocalHistoryReservation, KEY, phase_evidence::Phase};
use crate::{JournalError, JournalReadView, JournalStoredRow, Result};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, DropBehavior, params};
use serde::{Serialize, Deserialize};
use std::{sync::Arc, time::Instant};
use sync_extend_core_model::{ContentId, DeviceId, EntryKind, EntryId, Manifest, Operation, PortablePath,
    SpaceId, persisted_rename::RenameObservationMap};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryLineage {
    pub(crate) root:(u64,u64), pub(crate) namespace:(u64,u64),
    pub(crate) target_parent:(u64,u64), pub(crate) marker:(u64,u64),
    pub(crate) parent_relative:String, pub(crate) component:String,
    pub(crate) target_absent:bool,
}

#[derive(Clone)]
pub struct AndroidDirectoryHistoryPlan {
    pub baseline:Manifest, pub planned:Manifest, pub operation:Operation, pub timestamp:u64,
    pub original_device:DeviceId, pub prior:RenameObservationMap, pub target_path:PortablePath,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AndroidDirectorySqlOutcome { #[default] NotCalled, CalledNotConfirmed, Confirmed }

pub(super) fn validate_stored(s:&Stored,max:usize)->Result<()> {
    if s.copy_footprint.is_some() || s.copy_lineage.is_some() || s.version!=5 || s.native_footprint.is_some() || s.android_lineage.is_some()
        || s.operations.len()!=1 || s.baseline.space_id!=s.planned.space_id
        || s.planned.policy_version!=s.baseline.policy_version || s.planned.entries.len()>max || s.planned.entries.len()>128 {
        return Err(JournalError::Invariant("directory reservation purpose"));
    }
    s.baseline.validate()?;s.planned.validate()?;s.observations.validate(&s.baseline,max)?;
    crate::sql_integer(s.timestamp)?;
    let footprint=s.directory_footprint.as_ref().ok_or(JournalError::Invariant("directory footprint missing"))?;
    if *footprint!=super::OriginalNativeDirectoryFootprint::plan(&s.future_path)? {
        return Err(JournalError::Invariant("directory footprint differs"));
    }
    let l=s.directory_lineage.as_ref().ok_or(JournalError::Invariant("directory lineage missing"))?;
    let component=PortablePath::new(l.component.clone())?;
    let full=if l.parent_relative.is_empty(){l.component.clone()}else{format!("{}/{}",l.parent_relative,l.component)};
    if component.as_str().contains('/') || component.as_str().contains('\\') || full!=s.future_path.as_str()
        || !l.target_absent || [l.root,l.namespace,l.target_parent,l.marker].iter().any(|k|k.0==0||k.1==0)
        || l.root.0!=l.target_parent.0 || l.root.0!=l.marker.0
        || s.observations.scope.local_root_identity!=ContentId::hash(format!("inode:{}:{}",l.root.0,l.root.1).as_bytes())
        || s.observations.scope.platform_epoch!=ContentId::hash(format!("android-original-request-namespace:{}:{}",l.namespace.0,l.namespace.1).as_bytes()) {
        return Err(JournalError::Invariant("directory bound lineage differs"));
    }
    if !l.parent_relative.is_empty() && !s.baseline.entries.values().any(|e|
        e.path.as_str()==l.parent_relative && e.kind==EntryKind::Directory) {
        return Err(JournalError::Invariant("directory logical parent absent"));
    }
    let e=s.planned.entries.values().find(|e|e.path==s.future_path)
        .ok_or(JournalError::Invariant("directory new logical entry absent"))?;
    let op=&s.operations[0];op.validate()?;
    if e.kind!=EntryKind::Directory || e.content.is_some() || e.metadata.is_some()
        || s.baseline.entries.contains_key(&e.entry_id) || s.baseline.tombstones.contains_key(&e.entry_id)
        || s.baseline.entries.values().any(|old|old.path.collision_key()==s.future_path.collision_key())
        || s.planned.entries.len()!=s.baseline.entries.len()+1
        || s.baseline.entries.iter().any(|(id,old)|s.planned.entries.get(id)!=Some(old))
        || s.baseline.tombstones!=s.planned.tombstones
        || op.payload.space_id!=s.planned.space_id || op.payload.origin_device_id!=s.original_device
        || op.payload.created_at_ms!=s.timestamp || !matches!(&op.payload.change,sync_extend_core_model::Change::Put{entry} if entry==e)
        || op.payload.causal!=s.baseline.version_vector
        || op.payload.origin_seq!=s.baseline.version_vector.get(&s.original_device).checked_add(1)
            .ok_or(JournalError::Invariant("directory causal overflow"))? {
        return Err(JournalError::Invariant("directory complete logical plan differs"));
    }
    let mut expected=s.baseline.version_vector.clone();expected.observe(s.original_device.clone(),op.payload.origin_seq);
    if expected!=s.planned.version_vector {return Err(JournalError::Invariant("directory planned causal vector"));}
    Ok(())
}
fn view(c:&Connection)->JournalReadView<'_>{JournalReadView{connection:c,dav_read_charge_cache:None}}
fn clock(deadline:Instant)->Result<()> {
    if Instant::now()>=deadline {return Err(JournalError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut,"directory original deadline")));} Ok(())
}
pub(super) fn preflight(c:&Connection,max:usize)->Result<()> {
    crate::storage_policy::validate(max)?;
    let (count,key,value,total):(i64,i64,i64,i64)=c.query_row(
        "SELECT count(*),coalesce(max(length(CAST(key AS BLOB))),0),coalesce(max(length(CAST(value AS BLOB))),0),coalesce(sum(length(CAST(key AS BLOB))+length(CAST(value AS BLOB))),0) FROM main.local_state",[],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    let extra:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM main.local_state WHERE instr(key,'original.native-create.phase.v1.')=1 GROUP BY substr(key,1,length('original.native-create.phase.v1.')+33) HAVING count(*)>4)",[],|r|r.get(0))?;
    let invalid:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM main.local_state WHERE typeof(key)!='text' OR typeof(value)!='text' OR ((instr(key,'original.native-create.phase.')=1 OR instr(key,'original.native-create.cursor.')=1) AND (length(CAST(value AS BLOB))=0 OR length(CAST(value AS BLOB))>4096)))",[],|r|r.get(0))?;
    if count<0 || count as usize>max || key>4096 || value>crate::MAX_OPERATION_BYTES as i64 || total<0
        || total as u64>(max as u64).saturating_mul(1024) || invalid || extra {
        return Err(JournalError::Invariant("directory SQL allocation bound"));
    } Ok(())
}
fn inventory(c:&Connection,space:&SpaceId,max:usize)->Result<Vec<JournalStoredRow>> {
    preflight(c,max)?;crate::backup_image::validate_current_catalog(c)?;
    let inv=view(c).audit_local_commit_capacity(space,crate::storage_policy::capacity_limits(max)?)?;
    super::phase_evidence::validate_connection(c)?;super::phase_chain::validate_connection(c)?;
    crate::storage_policy::receive::tree_gate(&inv)?;crate::storage_policy::receive::completion_gate(&inv)?;
    if !inv.report.within_accounted_limits() || !inv.report.coverage_gaps().is_empty()
        || inv.rows.iter().any(|r|r.table().starts_with("remote_")) {
        return Err(JournalError::Invariant("directory actual catalog coverage"));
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
        return Err(JournalError::Invariant("directory requires two distinct idle original SQL connections"));
    }
    let p0=version(primary)?;let c0=version(cas)?;
    let mut p=Transaction::new_unchecked(primary,TransactionBehavior::Deferred)?;p.set_drop_behavior(DropBehavior::Ignore);
    let mut c=match Transaction::new_unchecked(cas,TransactionBehavior::Deferred) {
        Ok(v)=>v,Err(e)=>return merge(Err(e.into()),p.rollback().map_err(Into::into)),
    };c.set_drop_behavior(DropBehavior::Ignore);
    let result=(|| {
        clock(deadline)?;
        let before=inventory(&p,space,max)?;let other=inventory(&c,space,max)?;
        if !same_rows(&before,&other) || version(&p)?!=p0 || version(&c)?!=c0 {return Err(JournalError::Invariant("directory paired baseline changed"));}
        let result=action(&p,&c);
        let tail=(|| {
            let after=inventory(&p,space,max)?;let other=inventory(&c,space,max)?;
            if !same_rows(&before,&after) || !same_rows(&before,&other) || version(&p)?!=p0 || version(&c)?!=c0 {
                return Err(JournalError::Invariant("directory native interval SQL changed"));
            } clock(deadline)
        })();merge(result,tail)
    })();
    let result=merge(result,p.rollback().map_err(Into::into));
    let result=merge(result,c.rollback().map_err(Into::into));
    let tail=(||{if version(primary)?!=p0 || version(cas)?!=c0 {return Err(JournalError::Invariant("directory SQL generation changed after read lease"));}clock(deadline)})();
    merge(result,tail)
}

pub(crate) fn read_baseline(primary:&Connection,cas:&Connection,space:&SpaceId,max:usize,deadline:Instant)
    ->Result<(Manifest,DeviceId,RenameObservationMap)> {
    paired(primary,cas,space,max,deadline,|p,c| {
        let baseline=view(p).current(space)?.ok_or(JournalError::Invariant("directory baseline absent"))?;
        let device=view(p).audited_state("device_id")?.ok_or(JournalError::Invariant("directory original device absent"))?.parse()?;
        let prior=crate::rename_observation::audit_observation(p,space,max)?.ok_or(JournalError::Invariant("directory baseline observations absent"))?;
        if view(p).audited_state(KEY)?.is_some() || view(c).audited_state(KEY)?.is_some()
            || view(p).audited_state("space_id")?.as_deref()!=Some(space.as_str())
            || view(p).audited_state("worktree")?.as_deref()!=Some("/data/adb/sync-extend-native/worktree")
            || view(c).current(space)?.as_ref()!=Some(&baseline)
            || crate::rename_observation::audit_observation(c,space,max)?.as_ref()!=Some(&prior) {
            return Err(JournalError::Invariant("directory original baseline scope differs"));
        } prior.validate(&baseline,max)?;Ok((baseline,device,prior))
    })
}

#[derive(Default)]
pub(crate) struct Attempt {
    pub(crate) reservation:Option<OriginalLocalHistoryReservation>,pub(crate) intent:Option<String>,pub(crate) saved_attempt:Option<EntryId>,
    pub(crate) reservation_outcome:AndroidDirectorySqlOutcome,pub(crate) phases:[AndroidDirectorySqlOutcome;4],
    pub(crate) captured_phases:[Option<String>;4],pub(crate) history_outcome:AndroidDirectorySqlOutcome,
    pub(crate) history:Option<crate::LocalHistoryCommitReceipt>,pub(crate) chain:Option<super::OriginalNativeDirectoryPhaseChain>,
    pub(crate) postcommit_verified:bool,
}

#[cfg(any(target_os="linux",all(target_os="android",target_arch="aarch64")))]
impl Attempt {
    pub(crate) fn attempt_id(&self)->Option<EntryId> {
        self.saved_attempt.clone()
    }
    pub(crate) fn reserve(&mut self,p:&Connection,c:&Connection,issuer:&Arc<()>,max:usize,plan:&AndroidDirectoryHistoryPlan,
        lineage:DirectoryLineage,deadline:Instant)->Result<()> {
        if self.reservation_outcome!=AndroidDirectorySqlOutcome::NotCalled {return Err(JournalError::Invariant("directory reserve once"));}
        let (baseline,device,prior)=read_baseline(p,c,&plan.baseline.space_id,max,deadline)?;
        if baseline!=plan.baseline || device!=plan.original_device || prior!=plan.prior {return Err(JournalError::Invariant("directory supplied plan baseline stale"));}
        clock(deadline)?;
        plan.planned.validate()?;plan.prior.validate(&plan.baseline,max)?;
        if plan.planned.entries.len()>max || plan.planned.entries.len()>128 || plan.target_path.as_str().len()>4096 {
            return Err(JournalError::Invariant("directory input graph count path bound"));
        }
        self.reservation_outcome=AndroidDirectorySqlOutcome::CalledNotConfirmed;
        let token=super::transaction::run(p,|tx| {
            let worktree=view(tx).audited_state("worktree")?.ok_or(JournalError::Invariant("directory original worktree absent"))?;
            let attempt=EntryId::random()?;self.saved_attempt=Some(attempt.clone());
            let stored=Stored {version:5,attempt,baseline:plan.baseline.clone(),planned:plan.planned.clone(),
                operations:vec![plan.operation.clone()],timestamp:plan.timestamp,original_device:plan.original_device.clone(),
                original_worktree_digest:ContentId::hash(worktree.as_bytes()),observations:plan.prior.clone(),future_path:plan.target_path.clone(),
                native_footprint:None,android_lineage:None,directory_footprint:Some(super::OriginalNativeDirectoryFootprint::plan(&plan.target_path)?),directory_lineage:Some(lineage),delete_footprint:None,delete_lineage:None,copy_footprint:None,copy_lineage:None};
            stored.validate(max)?;let exact=serde_json::to_string(&stored)?;super::persisted_charge(&exact,max)?;
            self.intent=Some(exact.clone());
            if view(tx).audited_state(KEY)?.is_some() || view(tx).current(&plan.baseline.space_id)?.as_ref()!=Some(&plan.baseline)
                || view(tx).audited_state("device_id")?.as_deref()!=Some(plan.original_device.as_str())
                || crate::rename_observation::audit_observation(tx,&plan.baseline.space_id,max)?.as_ref()!=Some(&plan.prior) {
                return Err(JournalError::Invariant("directory original reserve scope changed"));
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
            if marks {return Err(JournalError::Invariant("directory original active GC mark"));}
            tx.execute("INSERT INTO local_state VALUES (?1,?2)",params![KEY,exact])?;
            super::liability::insert(tx,&exact)?;super::phase_chain::insert(tx,&exact)?;
            let after=inventory(tx,&plan.baseline.space_id,max)?;
            if after.len()!=before.len()+3 || before.iter().any(|r|!after.iter().any(|n|r.table()==n.table()&&r.primary_key()==n.primary_key()&&r.columns()==n.columns())) {
                return Err(JournalError::Invariant("directory reserve collateral receipt"));
            }
            Ok(OriginalLocalHistoryReservation {exact_json:exact,attempt:stored.attempt,issuer:issuer.clone(),original_issued_phases:std::sync::Mutex::new(Vec::with_capacity(4))})
        })?;
        self.reservation=Some(token);self.reservation_outcome=AndroidDirectorySqlOutcome::Confirmed;
        paired(p,c,&plan.baseline.space_id,max,deadline,|p,c|{self.verify_pending(p,max)?;self.verify_pending(c,max)})
    }
    pub(crate) fn verify_pending(&self,c:&Connection,max:usize)->Result<()> {
        preflight(c,max)?;
        let r=self.reservation.as_ref().ok_or(JournalError::Invariant("directory original live token absent"))?;
        let exact=view(c).audited_state(KEY)?;
        if exact.as_deref()!=Some(r.exact_json()) {return Err(JournalError::Invariant("directory pending exact intent changed"));}
        super::liability::verify_pending_connection(c,r.exact_json())?;
        let issued=r.original_issued_phases.lock().map_err(|_|JournalError::Invariant("directory issued phase poison"))?;
        super::phase_chain::verify_live_prefix(c,r,&issued)?;
        let stored:Stored=serde_json::from_str(r.exact_json())?;
        if view(c).current(&stored.baseline.space_id)?.as_ref()!=Some(&stored.baseline)
            || crate::rename_observation::audit_observation(c,&stored.baseline.space_id,max)?.as_ref()!=Some(&stored.observations) {
            return Err(JournalError::Invariant("directory pending baseline changed"));
        } Ok(())
    }
    pub(crate) fn append(&mut self,p:&Connection,issuer:&Arc<()>,max:usize,sequence:usize,inode:Option<(u64,u64)>)->Result<()> {
        if sequence>3 || self.phases[sequence]!=AndroidDirectorySqlOutcome::NotCalled {return Err(JournalError::Invariant("directory phase once"));}
        self.verify_pending(p,max)?;
        let r=self.reservation.as_ref().ok_or(JournalError::Invariant("directory phase live reservation absent"))?;
        let s:Stored=serde_json::from_str(r.exact_json())?;let l=s.directory_lineage.as_ref().ok_or(JournalError::Invariant("directory phase lineage absent"))?;
        let stages=["android_directory_intent_committed","android_directory_stage_requested","android_directory_stage_observed_synced","android_directory_published_stage_absent"];
        let phase=Phase {version:3,attempt:r.attempt.clone(),sequence:sequence as u32,predecessor:None,stage:stages[sequence].to_owned(),
            original_reservation_digest:ContentId::hash(r.exact_json().as_bytes()),intent_digest:ContentId::hash(r.exact_json().as_bytes()),
            original_file_key:inode,original_parent_key:if sequence<2 {None}else{Some(if sequence==2 {l.marker}else{l.target_parent})},
            payload_digest:None,payload_bytes:0,original_create_slot_absent:sequence==3};
        self.phases[sequence]=AndroidDirectorySqlOutcome::CalledNotConfirmed;
        let result=super::append::append_captured(p,issuer,max,r,phase,max,Some(&mut self.captured_phases[sequence]));
        if self.captured_phases[sequence].is_some() {self.phases[sequence]=AndroidDirectorySqlOutcome::Confirmed;}
        result?;Ok(())
    }
    pub(crate) fn commit(&mut self,p:&Connection,issuer:&Arc<()>,max:usize,observations:&RenameObservationMap)->Result<()> {
        if self.history_outcome!=AndroidDirectorySqlOutcome::NotCalled || self.phases.iter().any(|o|*o!=AndroidDirectorySqlOutcome::Confirmed) {
            return Err(JournalError::Invariant("directory history once and four confirmed phases"));
        }
        let r=self.reservation.as_ref().ok_or(JournalError::Invariant("directory commit original token absent"))?;
        let s:Stored=serde_json::from_str(r.exact_json())?;
        self.history_outcome=AndroidDirectorySqlOutcome::CalledNotConfirmed;
        let (receipt,chain)=super::commit::commit_directory(p,issuer,max,&s.planned,&s.operations,s.timestamp,observations,r)?;
        self.history=Some(receipt);self.chain=chain;self.history_outcome=AndroidDirectorySqlOutcome::Confirmed;
        if self.chain.is_none() {return Err(JournalError::Invariant("directory actual committed chain missing"));} Ok(())
    }
    pub(crate) fn read_committed(&mut self,p:&Connection,c:&Connection,max:usize,deadline:Instant,observations:&RenameObservationMap)->Result<()> {
        let r=self.reservation.as_ref().ok_or(JournalError::Invariant("directory readback token absent"))?;
        let s:Stored=serde_json::from_str(r.exact_json())?;
        let receipt=self.history.as_ref().ok_or(JournalError::Invariant("directory full receipt absent"))?;
        let chain=self.chain.as_ref().ok_or(JournalError::Invariant("directory full chain absent"))?;
        let baseline=s.baseline.root()?;let root=s.planned.root()?;
        let snapshot=serde_json::to_string(&s.planned)?;let operations=s.operations.iter().map(serde_json::to_string).collect::<std::result::Result<Vec<_>,_>>()?;
        let bytes=crate::rename_observation::serialize_observation(observations)?;let json=std::str::from_utf8(&bytes).map_err(|_|JournalError::Invariant("directory observation encoding"))?;
        let evidence=ContentId::hash(&serde_json::to_vec(&(1u32,Some(&baseline),&snapshot,&operations,Some(json),s.timestamp))?);
        if receipt.snapshot()!=&root || receipt.baseline()!=Some(&baseline) || receipt.snapshot_json()!=snapshot
            || receipt.operation_json()!=operations || receipt.observation_json()!=Some(json) || receipt.evidence_digest()!=&evidence {
            return Err(JournalError::Invariant("directory full receipt readback differs"));
        }
        paired(p,c,&s.baseline.space_id,max,deadline,|p,c| {
            for c in [p,c] {
                if view(c).audited_state(KEY)?.is_some() || view(c).current(&s.planned.space_id)?.as_ref()!=Some(&s.planned)
                    || view(c).snapshot(&s.baseline.space_id,&baseline)?!=s.baseline
                    || view(c).snapshot(&s.planned.space_id,&root)?!=s.planned
                    || crate::rename_observation::audit_observation(c,&s.planned.space_id,max)?.as_ref()!=Some(observations) {
                    return Err(JournalError::Invariant("directory actual committed history differs"));
                }
                for (operation,exact) in s.operations.iter().zip(receipt.operation_json()) {
                    let (space,device,seq,payload,state):(String,String,i64,String,String)=c.query_row(
                        "SELECT space_id,origin_device_id,origin_seq,payload,state FROM operations WHERE op_id=?1",[operation.op_id.as_str()],
                        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
                    let cursor:i64=c.query_row("SELECT contiguous_seq FROM receive_cursors WHERE space_id=?1 AND device_id=?2",params![space,device],|r|r.get(0))?;
                    if space!=operation.payload.space_id.as_str() || device!=operation.payload.origin_device_id.as_str() || seq!=crate::sql_integer(operation.payload.origin_seq)? || payload!=*exact || state!="materialized" || cursor!=seq {
                        return Err(JournalError::Invariant("directory original operation cursor differs"));
                    }
                }
                let (actual,created,state):(String,i64,String)=c.query_row("SELECT manifest,created_at_ms,state FROM snapshots WHERE space_id=?1 AND snapshot_id=?2",params![s.planned.space_id.as_str(),root.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
                if actual!=snapshot || created!=crate::sql_integer(s.timestamp)? || state!="materialized" {return Err(JournalError::Invariant("directory original snapshot receipt differs"));}
                let (snap,raw,digest):(String,String,String)=c.query_row("SELECT snapshot_id,observation,observation_hash FROM rename_observations WHERE space_id=?1",[s.planned.space_id.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
                if snap!=root.as_str() || raw!=json || digest!=ContentId::hash(raw.as_bytes()).as_str() {return Err(JournalError::Invariant("directory original observation receipt differs"));}
                for manifest in [&s.baseline,&s.planned] {
                    let expected:std::collections::BTreeSet<_>=manifest.entries.values().filter_map(|e|e.content.as_ref()).flat_map(|f|f.chunks.iter().map(|c|c.content_id.to_string())).collect();
                    let mut q=c.prepare("SELECT content_id FROM snapshot_objects WHERE snapshot_id=?1 ORDER BY content_id LIMIT ?2")?;
                    let actual=q.query_map(params![manifest.root()?.as_str(),i64::try_from(sync_extend_core_model::limits::MAX_CHUNKS+1).map_err(|_|JournalError::Invariant("directory ref count"))?],|r|r.get::<_,String>(0))?.collect::<std::result::Result<std::collections::BTreeSet<_>,_>>()?;
                    if actual!=expected {return Err(JournalError::Invariant("directory old/new content refs differ"));}
                }
                super::liability::verify_pending_connection(c,r.exact_json())?;
                let issued=r.original_issued_phases.lock().map_err(|_|JournalError::Invariant("directory issued lock poison"))?;
                super::phase_chain::verify_live_prefix(c,r,&issued)?;
                if issued.as_slice()!=chain.exact_phase_json() {return Err(JournalError::Invariant("directory completed live issued chain differs"));}
                let required=super::liability::reservation_content(&s)?;
                if !required.is_subset(&super::liability::protected_content(c)?) {return Err(JournalError::Invariant("directory baseline content liability absent"));}
            } Ok(())
        })?;
        self.postcommit_verified=true;Ok(())
    }
}

#[cfg(any(target_os="linux",all(target_os="android",target_arch="aarch64")))]
pub(super) fn consume(tx:&Transaction<'_>,issuer:&Arc<()>,r:&OriginalLocalHistoryReservation,manifest:&Manifest,
    operations:&[Operation],timestamp:u64,actual:&RenameObservationMap,max:usize)->Result<super::OriginalNativeDirectoryPhaseChain> {
    if !Arc::ptr_eq(issuer,&r.issuer) {return Err(JournalError::Invariant("directory exact original issuer required"));}
    super::liability::verify_pending_connection(tx,r.exact_json())?;
    let s:Stored=serde_json::from_str(r.exact_json())?;s.validate(max)?;actual.validate(manifest,max)?;
    let mut normalized=actual.clone();normalized.scope.prior_snapshot=s.baseline.root()?;
    let selected=s.planned.entries.values().find(|e|e.path==s.future_path).ok_or(JournalError::Invariant("directory selected final entry absent"))?;
    let before=normalized.entries.len();normalized.entries.retain(|r|r.entry_id!=selected.entry_id);
    if s.copy_footprint.is_some() || s.copy_lineage.is_some() || s.version!=5 || manifest!=&s.planned || operations!=s.operations || timestamp!=s.timestamp
        || before!=normalized.entries.len()+1 || normalized!=s.observations
        || crate::rename_observation::serialize_observation(actual)?.len() as u64>
            (crate::rename_observation::serialize_observation(&s.observations)?.len() as u64).checked_add(65536).ok_or(JournalError::Invariant("directory observation bound overflow"))? {
        return Err(JournalError::Invariant("directory final complete map or plan differs"));
    }
    let chain=super::phase_chain::complete_directory(tx,r,actual)?;
    if tx.execute("DELETE FROM local_state WHERE key=?1 AND value=?2",params![KEY,r.exact_json()])?!=1 {return Err(JournalError::Invariant("directory live pending intent changed"));}
    Ok(chain)
}
