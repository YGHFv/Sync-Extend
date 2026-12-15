//! Consuming file_delete business owner. Every original graph, witness, receipt
//! and error remains in its preallocated heap even on unwind or outer Err drop.
use crate::{Journal,JournalError,JournalConnectionConstruction,LocalHistoryCommitReceipt,OriginalNativeDeletePhaseChain,Result};
use crate::history_reservation::file_delete::{self,Attempt,DeleteLineage};
pub use crate::history_reservation::file_delete::{AndroidFileDeleteHistoryPlan,AndroidFileDeleteSqlOutcome};
use std::{io,mem::ManuallyDrop,path::Path,sync::Arc,time::{Duration,Instant}};
use sync_extend_core_model::{SpaceId,Manifest,DeviceId,EntryId,ContentId,
    persisted_rename::{RenameObservationMap,PriorRenameObservation,RenamePathObservation}};
use sync_extend_platform_fs::{AndroidJournalSqlite,AndroidFileDeleteFacts,AndroidFileDeleteBinding,
    AndroidFileDeleteObservation,AndroidFileDeleteTerminal};

#[derive(Debug,Default)]
pub struct AndroidFileDeleteProgress {
    pub attempt:Option<EntryId>,pub reservation:AndroidFileDeleteSqlOutcome,
    pub phase_outcomes:[AndroidFileDeleteSqlOutcome;4],pub history:AndroidFileDeleteSqlOutcome,
    pub native:Option<AndroidFileDeleteFacts>,pub postcommit_verified:bool,pub close_attempted:bool,
}
struct Custody {
    sqlite:Option<AndroidJournalSqlite>,construction:Option<JournalConnectionConstruction>,
    native_terminal:Option<AndroidFileDeleteTerminal>,attempt:Attempt,progress:AndroidFileDeleteProgress,
    plan:Option<AndroidFileDeleteHistoryPlan>,
    first:Option<JournalError>,later:Vec<JournalError>,omitted:usize,
    issuer:Arc<()>,maximum:usize,deadline:Instant,work_end:Instant,
}
/// ManuallyDrop owns the complete allocation before effects; no narrower lower
/// Drop is mistaken for retention of closed witnesses or actual SQL receipts.
struct Root(ManuallyDrop<Box<Custody>>);
#[must_use="complete or close the actual file_delete originals once"]
pub struct AndroidFileDeleteJournal {root:Root}
#[must_use="retain all original close witnesses and confirmed/unknown effects"]
pub struct AndroidFileDeleteClose {root:Root}
#[must_use="retain the original failed file_delete graph and actual errors"]
pub struct AndroidFileDeleteFailure {root:Root}

impl Root {
    fn note(&mut self,error:JournalError) {
        if self.0.first.is_none(){self.0.first=Some(error);}
        else if self.0.later.len()<16 {self.0.later.push(error);}
        else {self.0.omitted=self.0.omitted.saturating_add(1);std::mem::forget(error);}
    }
    fn refresh(&mut self) {
        let c=&mut **self.0;let a=&c.attempt;
        c.progress.attempt=a.attempt_id();
        c.progress.reservation=a.reservation_outcome;c.progress.phase_outcomes=a.phases;
        c.progress.history=a.history_outcome;c.progress.postcommit_verified=a.postcommit_verified;
        if let Some(sqlite)=c.sqlite.as_ref(){c.progress.native=sqlite.file_delete_facts();}
        if let Some(terminal)=c.native_terminal.as_ref(){c.progress.native=terminal.facts().cloned();}
    }
    fn close_once(&mut self) {
        if self.0.progress.close_attempted {return;}
        self.refresh();self.0.progress.close_attempted=true;
        if let Some(sqlite)=self.0.sqlite.take(){self.0.native_terminal=Some(sqlite.close_file_delete_retaining());}
        self.refresh();
    }
    fn work_end(&self)->Result<Instant> {
        if self.0.first.is_some() || self.0.progress.close_attempted || Instant::now()>=self.0.work_end {
            return Err(JournalError::Io(io::Error::new(io::ErrorKind::TimedOut,"file_delete owner failed closed or original work deadline")));
        } Ok(self.0.work_end)
    }
}
macro_rules! terminal_getters {
    ($name:ty)=>{impl $name {
        pub fn progress(&self)->&AndroidFileDeleteProgress {&self.root.0.progress}
        pub fn committed_history(&self)->Option<&LocalHistoryCommitReceipt>{self.root.0.attempt.history.as_ref()}
        pub fn phase_chain(&self)->Option<&OriginalNativeDeletePhaseChain>{self.root.0.attempt.chain.as_ref()}
        pub fn actual_originals_closed(&self)->bool {self.root.0.native_terminal.as_ref().is_some_and(|t|t.closed().is_some())}
        pub fn native_terminal(&self)->Option<&AndroidFileDeleteTerminal>{self.root.0.native_terminal.as_ref()}
        pub fn first_error(&self)->Option<&(dyn std::error::Error+'static)> {
            self.root.0.first.as_ref().map(|e|e as &(dyn std::error::Error+'static))
                .or_else(||self.native_terminal().and_then(|t|t.first_error()).map(|e|e as &(dyn std::error::Error+'static)))
        }
        pub fn later_errors(&self)->&[JournalError]{&self.root.0.later}
        pub fn omitted_errors(&self)->usize {self.root.0.omitted.saturating_add(self.native_terminal().map_or(0,|t|t.omitted_errors()))}
    }};
}
terminal_getters!(AndroidFileDeleteClose);terminal_getters!(AndroidFileDeleteFailure);
impl std::fmt::Debug for AndroidFileDeleteFailure {fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
    f.debug_struct("AndroidFileDeleteFailure").field("progress",self.progress()).field("actual_closed",&self.actual_originals_closed()).finish()}}
impl std::fmt::Display for AndroidFileDeleteFailure {fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {f.write_str("file_delete operation incomplete; original terminal retained")}}
impl std::error::Error for AndroidFileDeleteFailure {fn source(&self)->Option<&(dyn std::error::Error+'static)>{self.first_error()}}
impl AndroidFileDeleteFailure {
    /// Complete/prepare already attempted the real close. Observe only; never
    /// take a second connection or invoke a second close after a failed one.
    pub fn close_retaining(self)->AndroidFileDeleteClose {AndroidFileDeleteClose{root:self.root}}
}

fn native_observation(o:&AndroidFileDeleteObservation,parent:(u64,u64),b:&AndroidFileDeleteBinding)->Result<()> {
    if o.identity!=b.original.identity || o.identity.0!=b.root.0 || o.parent!=parent || o.links!=2
        || o.logical_bytes!=b.original.length || o.allocated_bytes>4*1024*1024
        || o.mode&0o170000!=0o100000 || o.mode&0o7777!=0o600 || o.uid!=0 || o.gid!=0 || o.mount.is_none_or(|n|n==0) {
        return Err(JournalError::Invariant("delete actual original file differs"));
    } Ok(())
}
fn reads_complete(f:&AndroidFileDeleteFacts,count:usize)->bool {
    f.content_reads.len()==count && f.content_reads.iter().all(|r|r.bytes_read==f.binding.original.length
        &&r.eof_observed&&r.verified&&r.digest.as_deref()==f.binding.original.content.as_deref())
}
fn preserved_complete(f:&AndroidFileDeleteFacts)->bool {
    f.link_attempted&&f.link_succeeded&&f.preserve_slots_verified&&f.preserve_parents_verified
        &&f.preserve_membership_verified&&f.preserve_content_verified&&f.preserve_file_sync_attempted&&f.preserve_file_synced
        &&f.preserve_marker_sync_attempted&&f.preserve_marker_synced&&reads_complete(f,2)
        &&f.transition==sync_extend_platform_fs::AndroidFileDeleteTransition::PreservedObserved
}
fn removed_complete(f:&AndroidFileDeleteFacts)->bool {
    f.link_attempted&&f.link_succeeded&&f.preserve_slots_verified&&f.preserve_parents_verified
        &&f.preserve_membership_verified&&f.preserve_content_verified&&f.preserve_file_sync_attempted&&f.preserve_file_synced
        &&f.preserve_marker_sync_attempted&&f.preserve_marker_synced
        &&f.rename_attempted&&f.rename_succeeded&&f.user_absent&&f.retained_slots_verified
        &&f.remove_parents_verified&&f.remove_membership_verified&&f.final_content_verified
        &&f.final_file_sync_attempted&&f.final_file_synced&&f.target_sync_attempted&&f.target_synced
        &&f.final_marker_sync_attempted&&f.final_marker_synced&&f.final_verified&&reads_complete(f,4)
        &&f.transition==sync_extend_platform_fs::AndroidFileDeleteTransition::RemovedObserved
}
impl AndroidFileDeleteJournal {
    pub fn prepare(sqlite:AndroidJournalSqlite,maximum:usize,deadline:Instant)->std::result::Result<Self,AndroidFileDeleteFailure> {
        let work_end=deadline.checked_sub(Duration::from_secs(5)).unwrap_or(deadline);
        let mut owner=Self {root:Root(ManuallyDrop::new(Box::new(Custody {sqlite:Some(sqlite),construction:None,native_terminal:None,
            attempt:Attempt::default(),progress:AndroidFileDeleteProgress::default(),plan:None,first:None,later:Vec::with_capacity(16),omitted:0,
            issuer:Arc::new(()),maximum,deadline,work_end})))};
        let result=(||->Result<()> {
            let remaining=deadline.checked_duration_since(Instant::now()).ok_or(JournalError::Invariant("file_delete prepare original deadline"))?;
            if remaining<=Duration::from_secs(5)||remaining>Duration::from_secs(600){return Err(JournalError::Invariant("file_delete prepare bounded deadline"));}
            crate::storage_policy::validate(maximum)?;
            let c=&mut **owner.root.0;
            if c.sqlite.as_ref().and_then(|s|s.file_delete_binding()).is_none(){return Err(JournalError::Invariant("file_delete purpose acquisition required"));}
            let captured=&mut c.construction;
            c.sqlite.as_mut().expect("owned pair").with_work_io(work_end,true,|primary,cas| {
                crate::JournalBackupImage::with_original_inspection_deadline(work_end,||->Result<()> {
                    *captured=Some(Journal::initialize_connection_fields(Path::new(super::DATABASE),maximum,primary)?);
                    crate::backup_image::validate_current_catalog(cas)?;
                    let version:u32=cas.pragma_query_value(Some("main"),"user_version",|r|r.get(0))?;
                    if version!=crate::SCHEMA_VERSION {return Err(JournalError::Invariant("file_delete actual CAS schema differs"));} Ok(())
                }).map_err(io::Error::other)
            })?;Ok(())
        })();
        match result {Ok(())=>Ok(owner),Err(e)=>{owner.root.note(e);owner.root.close_once();Err(AndroidFileDeleteFailure{root:owner.root})}}
    }
    pub fn read_baseline(&mut self,space:&SpaceId)->Result<(Manifest,DeviceId,RenameObservationMap)> {
        let end=self.root.work_end()?;let c=&mut **self.root.0;let maximum=c.maximum;
        let result=c.sqlite.as_mut().ok_or(JournalError::Invariant("file_delete original pair absent"))?
            .with_work_io(end,false,|primary,cas|crate::JournalBackupImage::with_original_inspection_deadline(end,||
                file_delete::read_baseline(primary,cas,space,maximum,end)).map_err(io::Error::other));
        match result {Ok(v)=>Ok(v),Err(e)=> {
            let (reported,retained)=sync_extend_platform_fs::UnixOriginalCloseAttempt::share_error(e);
            self.root.note(retained.into());Err(reported.into())
        }}
    }
    fn sql(&mut self,action:impl FnOnce(&mut Attempt,&rusqlite::Connection,&rusqlite::Connection,&Arc<()>,usize,Instant)->Result<()>)->Result<()> {
        let end=self.root.work_end()?;let c=&mut **self.root.0;
        let attempt=&mut c.attempt;let issuer=&c.issuer;let maximum=c.maximum;
        let result=c.sqlite.as_mut().ok_or(JournalError::Invariant("file_delete original pair absent"))?
            .with_work_io(end,false,|primary,cas|crate::JournalBackupImage::with_original_inspection_deadline(end,||
                action(attempt,primary,cas,issuer,maximum,end)).map_err(io::Error::other));
        self.root.refresh();result.map_err(Into::into)
    }
    fn complete_inner(&mut self,plan:AndroidFileDeleteHistoryPlan)->Result<()> {
        let end=self.root.work_end()?;
        let binding=self.root.0.sqlite.as_ref().and_then(|s|s.file_delete_binding())
            .ok_or(JournalError::Invariant("delete original live binding absent"))?;
        let (parent,component)=plan.target_path.as_str().rsplit_once('/').unwrap_or(("",plan.target_path.as_str()));
        let old=plan.baseline.entries.get(&plan.entry_id).ok_or(JournalError::Invariant("delete selected baseline entry absent"))?;
        let file=old.content.as_ref().ok_or(JournalError::Invariant("delete selected baseline content absent"))?;
        if old.path!=plan.target_path || binding.target_component!=component || binding.original.path!=plan.target_path.as_str()
            || binding.original.directory || binding.original.content.as_deref()!=Some(file.content_id.as_str())
            || binding.original.length!=file.length {
            return Err(JournalError::Invariant("delete original binding differs from exact old file"));
        }
        let lineage=DeleteLineage {entry_id:plan.entry_id.clone(),root:binding.root,namespace:binding.namespace,
            target_parent:binding.target_parent,marker:binding.marker,old:binding.original.identity,
            parent_relative:parent.to_owned(),component:component.to_owned(),content:file.content_id.clone(),bytes:file.length};
        self.sql(|a,p,c,i,m,d|a.reserve(p,c,i,m,&plan,lineage,d))?;
        for seq in 0..2 {self.sql(|a,p,c,i,m,d| {
            file_delete::paired(p,c,&plan.baseline.space_id,m,d,|p,c|{a.verify_pending(p,m)?;a.verify_pending(c,m)})?;
            a.append(p,i,m,seq)
        })?;}
        let attempt=self.root.0.attempt.reservation.as_ref().ok_or(JournalError::Invariant("delete original token absent"))?.attempt().to_string();
        let preserved={
            let c=&mut **self.root.0;let a=&c.attempt;let capture=&mut c.progress.native;let maximum=c.maximum;
            c.sqlite.as_mut().ok_or(JournalError::Invariant("delete original pair absent"))?
                .with_file_delete_work_io(end,|primary,cas,io|crate::JournalBackupImage::with_original_inspection_deadline(end,|| {
                    file_delete::paired(primary,cas,&plan.baseline.space_id,maximum,end,|p,q| {
                        a.verify_pending(p,maximum)?;a.verify_pending(q,maximum)?;
                        let result=io.preserve(&attempt);*capture=Some(io.facts());
                        let observed=result?;native_observation(&observed,binding.target_parent,&binding)?;
                        let f=capture.as_ref().ok_or(JournalError::Invariant("delete actual preserve facts absent"))?;
                        if f.binding!=binding || f.attempt.as_deref()!=Some(attempt.as_str()) || !preserved_complete(f)
                            || f.preserved.as_ref()!=Some(&observed)
                            || f.preimage_component.as_deref()!=Some(format!("delete-preimage-{attempt}").as_str())
                            || f.retained_component.as_deref()!=Some(format!("delete-retained-{attempt}").as_str()) {
                            return Err(JournalError::Invariant("delete preserve actual confirmations absent"));
                        } Ok(observed)
                    })
                }).map_err(io::Error::other))?
        };
        self.sql(|a,p,c,i,m,d| {
            file_delete::paired(p,c,&plan.baseline.space_id,m,d,|p,c|{a.verify_pending(p,m)?;a.verify_pending(c,m)})?;
            a.append(p,i,m,2)
        })?;
        let removed={
            self.root.work_end()?;let c=&mut **self.root.0;let a=&c.attempt;let capture=&mut c.progress.native;let maximum=c.maximum;
            c.sqlite.as_mut().ok_or(JournalError::Invariant("delete original pair absent"))?
                .with_file_delete_work_io(end,|primary,cas,io|crate::JournalBackupImage::with_original_inspection_deadline(end,|| {
                    file_delete::paired(primary,cas,&plan.baseline.space_id,maximum,end,|p,q| {
                        a.verify_pending(p,maximum)?;a.verify_pending(q,maximum)?;
                        let result=io.remove_user_name();*capture=Some(io.facts());
                        let observed=result?;native_observation(&observed,binding.marker,&binding)?;
                        let f=capture.as_ref().ok_or(JournalError::Invariant("delete actual removal facts absent"))?;
                        if f.binding!=binding || f.attempt.as_deref()!=Some(attempt.as_str()) || !removed_complete(f)
                            || f.removed.as_ref()!=Some(&observed) || observed.identity!=preserved.identity || observed.mount!=preserved.mount
                            || f.preimage_component.as_deref()!=Some(format!("delete-preimage-{attempt}").as_str())
                            || f.retained_component.as_deref()!=Some(format!("delete-retained-{attempt}").as_str()) {
                            return Err(JournalError::Invariant("delete removal actual confirmations absent"));
                        } Ok(observed)
                    })
                }).map_err(io::Error::other))?
        };
        self.sql(|a,p,c,i,m,d| {
            file_delete::paired(p,c,&plan.baseline.space_id,m,d,|p,c|{a.verify_pending(p,m)?;a.verify_pending(c,m)})?;
            a.append(p,i,m,3)
        })?;
        let mut observations=plan.prior.clone();observations.scope.prior_snapshot=plan.planned.root()?;
        let count=observations.entries.len();observations.entries.retain(|r|r.entry_id!=plan.entry_id);
        if count!=observations.entries.len()+1 {return Err(JournalError::Invariant("delete original selected map entry missing"));}
        observations.validate(&plan.planned,self.root.0.maximum)?;
        self.sql(|a,p,_,i,m,_|a.commit(p,i,m,&observations))?;
        let c=&**self.root.0;
        c.attempt.chain.as_ref().ok_or(JournalError::Invariant("delete committed chain missing"))?
            .verify_original_delete(c.attempt.intent.as_ref().ok_or(JournalError::Invariant("delete original intent absent"))?.as_bytes(),
                removed.identity,binding.target_parent,binding.marker,&file.content_id,file.length)?;
        self.sql(|a,p,c,_,m,d|a.read_committed(p,c,m,d,&observations))?;
        Ok(())
    }
    pub fn complete_and_close(mut self,plan:AndroidFileDeleteHistoryPlan)->std::result::Result<AndroidFileDeleteClose,AndroidFileDeleteFailure> {
        // Install the exact transferred plan before validation, allocation or
        // original work. The retained whole root survives early error/unwind.
        self.root.0.plan=Some(plan);
        let work_plan=self.root.0.plan.as_ref().expect("installed complete plan").clone();
        if let Err(e)=self.complete_inner(work_plan){self.root.note(e);}
        self.root.close_once();
        let complete=self.root.0.first.is_none()&&self.root.0.later.is_empty()&&self.root.0.omitted==0
            &&self.root.0.progress.postcommit_verified&&self.root.0.attempt.chain.is_some()
            &&self.root.0.attempt.reservation_outcome==AndroidFileDeleteSqlOutcome::Confirmed
            &&self.root.0.attempt.phases.iter().all(|v|*v==AndroidFileDeleteSqlOutcome::Confirmed)
            &&self.root.0.attempt.history_outcome==AndroidFileDeleteSqlOutcome::Confirmed
            &&self.root.0.attempt.history.is_some()&&self.root.0.native_terminal.as_ref().is_some_and(|t|
                t.completed()&&t.closed().is_some()&&t.first_error().is_none()&&t.later_errors().is_empty()
                    &&t.omitted_errors()==0&&t.facts().is_some_and(removed_complete));
        if complete {Ok(AndroidFileDeleteClose{root:self.root})}else{Err(AndroidFileDeleteFailure{root:self.root})}
    }
    pub fn close_retaining(mut self)->AndroidFileDeleteClose {self.root.close_once();AndroidFileDeleteClose{root:self.root}}
}
