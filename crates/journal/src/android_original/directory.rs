//! Consuming directory business owner. Every original graph, witness, receipt
//! and error remains in its preallocated heap even on unwind or outer Err drop.
use crate::{Journal,JournalError,JournalConnectionConstruction,LocalHistoryCommitReceipt,OriginalNativeDirectoryPhaseChain,Result};
use crate::history_reservation::directory::{self,Attempt,DirectoryLineage};
pub use crate::history_reservation::directory::{AndroidDirectoryHistoryPlan,AndroidDirectorySqlOutcome};
use std::{io,mem::ManuallyDrop,path::Path,sync::Arc,time::{Duration,Instant}};
use sync_extend_core_model::{SpaceId,Manifest,DeviceId,EntryId,ContentId,
    persisted_rename::{RenameObservationMap,PriorRenameObservation,RenamePathObservation}};
use sync_extend_platform_fs::{AndroidJournalSqlite,AndroidDirectoryFacts,AndroidDirectoryBinding,
    AndroidDirectoryObservation,AndroidDirectoryTerminal};

#[derive(Debug,Default)]
pub struct AndroidDirectoryProgress {
    pub attempt:Option<EntryId>,pub reservation:AndroidDirectorySqlOutcome,
    pub phase_outcomes:[AndroidDirectorySqlOutcome;4],pub history:AndroidDirectorySqlOutcome,
    pub native:Option<AndroidDirectoryFacts>,pub postcommit_verified:bool,pub close_attempted:bool,
}
struct Custody {
    sqlite:Option<AndroidJournalSqlite>,construction:Option<JournalConnectionConstruction>,
    native_terminal:Option<AndroidDirectoryTerminal>,attempt:Attempt,progress:AndroidDirectoryProgress,
    plan:Option<AndroidDirectoryHistoryPlan>,
    first:Option<JournalError>,later:Vec<JournalError>,omitted:usize,
    issuer:Arc<()>,maximum:usize,deadline:Instant,work_end:Instant,
}
/// ManuallyDrop owns the complete allocation before effects; no narrower lower
/// Drop is mistaken for retention of closed witnesses or actual SQL receipts.
struct Root(ManuallyDrop<Box<Custody>>);
#[must_use="complete or close the actual directory originals once"]
pub struct AndroidDirectoryJournal {root:Root}
#[must_use="retain all original close witnesses and confirmed/unknown effects"]
pub struct AndroidDirectoryClose {root:Root}
#[must_use="retain the original failed directory graph and actual errors"]
pub struct AndroidDirectoryFailure {root:Root}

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
        if let Some(sqlite)=c.sqlite.as_ref(){c.progress.native=sqlite.directory_facts();}
        if let Some(terminal)=c.native_terminal.as_ref(){c.progress.native=terminal.facts().cloned();}
    }
    fn close_once(&mut self) {
        if self.0.progress.close_attempted {return;}
        self.refresh();self.0.progress.close_attempted=true;
        if let Some(sqlite)=self.0.sqlite.take(){self.0.native_terminal=Some(sqlite.close_directory_retaining());}
        self.refresh();
    }
    fn work_end(&self)->Result<Instant> {
        if self.0.first.is_some() || self.0.progress.close_attempted || Instant::now()>=self.0.work_end {
            return Err(JournalError::Io(io::Error::new(io::ErrorKind::TimedOut,"directory owner failed closed or original work deadline")));
        } Ok(self.0.work_end)
    }
}
macro_rules! terminal_getters {
    ($name:ty)=>{impl $name {
        pub fn progress(&self)->&AndroidDirectoryProgress {&self.root.0.progress}
        pub fn committed_history(&self)->Option<&LocalHistoryCommitReceipt>{self.root.0.attempt.history.as_ref()}
        pub fn phase_chain(&self)->Option<&OriginalNativeDirectoryPhaseChain>{self.root.0.attempt.chain.as_ref()}
        pub fn actual_originals_closed(&self)->bool {self.root.0.native_terminal.as_ref().is_some_and(|t|t.closed().is_some())}
        pub fn native_terminal(&self)->Option<&AndroidDirectoryTerminal>{self.root.0.native_terminal.as_ref()}
        pub fn first_error(&self)->Option<&(dyn std::error::Error+'static)> {
            self.root.0.first.as_ref().map(|e|e as &(dyn std::error::Error+'static))
                .or_else(||self.native_terminal().and_then(|t|t.first_error()).map(|e|e as &(dyn std::error::Error+'static)))
        }
        pub fn later_errors(&self)->&[JournalError]{&self.root.0.later}
        pub fn omitted_errors(&self)->usize {self.root.0.omitted.saturating_add(self.native_terminal().map_or(0,|t|t.omitted_errors()))}
    }};
}
terminal_getters!(AndroidDirectoryClose);terminal_getters!(AndroidDirectoryFailure);
impl std::fmt::Debug for AndroidDirectoryFailure {fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
    f.debug_struct("AndroidDirectoryFailure").field("progress",self.progress()).field("actual_closed",&self.actual_originals_closed()).finish()}}
impl std::fmt::Display for AndroidDirectoryFailure {fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {f.write_str("directory operation incomplete; original terminal retained")}}
impl std::error::Error for AndroidDirectoryFailure {fn source(&self)->Option<&(dyn std::error::Error+'static)>{self.first_error()}}
impl AndroidDirectoryFailure {
    /// Complete/prepare already attempted the real close. Observe only; never
    /// take a second connection or invoke a second close after a failed one.
    pub fn close_retaining(self)->AndroidDirectoryClose {AndroidDirectoryClose{root:self.root}}
}

fn native_observation(o:&AndroidDirectoryObservation,parent:(u64,u64),binding:&AndroidDirectoryBinding)->Result<()> {
    if !o.empty || o.identity.0==0 || o.identity.1==0 || o.identity.0!=binding.root.0
        || o.parent!=parent || o.links!=2 || o.logical_bytes>1048576 || o.allocated_bytes>1048576
        || o.mode&0o170000!=0o040000 || o.mode&0o7777!=0o700 || o.uid!=0 || o.gid!=0 || o.mount==0 {
        return Err(JournalError::Invariant("directory actual held inode security empty or size differs"));
    } Ok(())
}
fn stage_complete(f:&AndroidDirectoryFacts)->bool {
    f.mkdir_attempted&&f.mkdir_succeeded&&f.stage_open_attempted&&f.stage_open_succeeded
        &&f.stage_parent_transition_verified&&f.stage_sync_attempted&&f.stage_synced&&f.stage_marker_sync_attempted&&f.stage_marker_synced
}
fn published_complete(f:&AndroidDirectoryFacts)->bool {
    stage_complete(f)&&f.publish_attempted&&f.publish_succeeded&&f.final_verified
        &&f.final_directory_sync_attempted&&f.final_directory_synced&&f.target_sync_attempted&&f.target_synced
        &&f.final_marker_sync_attempted&&f.final_marker_synced&&f.stage_absent&&f.publish_parent_transition_verified
}
impl AndroidDirectoryJournal {
    pub fn prepare(sqlite:AndroidJournalSqlite,maximum:usize,deadline:Instant)->std::result::Result<Self,AndroidDirectoryFailure> {
        let work_end=deadline.checked_sub(Duration::from_secs(5)).unwrap_or(deadline);
        let mut owner=Self {root:Root(ManuallyDrop::new(Box::new(Custody {sqlite:Some(sqlite),construction:None,native_terminal:None,
            attempt:Attempt::default(),progress:AndroidDirectoryProgress::default(),plan:None,first:None,later:Vec::with_capacity(16),omitted:0,
            issuer:Arc::new(()),maximum,deadline,work_end})))};
        let result=(||->Result<()> {
            let remaining=deadline.checked_duration_since(Instant::now()).ok_or(JournalError::Invariant("directory prepare original deadline"))?;
            if remaining<=Duration::from_secs(5)||remaining>Duration::from_secs(600){return Err(JournalError::Invariant("directory prepare bounded deadline"));}
            crate::storage_policy::validate(maximum)?;
            let c=&mut **owner.root.0;
            if c.sqlite.as_ref().and_then(|s|s.directory_binding()).is_none(){return Err(JournalError::Invariant("directory purpose acquisition required"));}
            let captured=&mut c.construction;
            c.sqlite.as_mut().expect("owned pair").with_work_io(work_end,true,|primary,cas| {
                crate::JournalBackupImage::with_original_inspection_deadline(work_end,||->Result<()> {
                    *captured=Some(Journal::initialize_connection_fields(Path::new(super::DATABASE),maximum,primary)?);
                    crate::backup_image::validate_current_catalog(cas)?;
                    let version:u32=cas.pragma_query_value(Some("main"),"user_version",|r|r.get(0))?;
                    if version!=crate::SCHEMA_VERSION {return Err(JournalError::Invariant("directory actual CAS schema differs"));} Ok(())
                }).map_err(io::Error::other)
            })?;Ok(())
        })();
        match result {Ok(())=>Ok(owner),Err(e)=>{owner.root.note(e);owner.root.close_once();Err(AndroidDirectoryFailure{root:owner.root})}}
    }
    pub fn read_baseline(&mut self,space:&SpaceId)->Result<(Manifest,DeviceId,RenameObservationMap)> {
        let end=self.root.work_end()?;let c=&mut **self.root.0;let maximum=c.maximum;
        let result=c.sqlite.as_mut().ok_or(JournalError::Invariant("directory original pair absent"))?
            .with_work_io(end,false,|primary,cas|crate::JournalBackupImage::with_original_inspection_deadline(end,||
                directory::read_baseline(primary,cas,space,maximum,end)).map_err(io::Error::other));
        match result {Ok(v)=>Ok(v),Err(e)=> {
            let (reported,retained)=sync_extend_platform_fs::UnixOriginalCloseAttempt::share_error(e);
            self.root.note(retained.into());Err(reported.into())
        }}
    }
    fn sql(&mut self,action:impl FnOnce(&mut Attempt,&rusqlite::Connection,&rusqlite::Connection,&Arc<()>,usize,Instant)->Result<()>)->Result<()> {
        let end=self.root.work_end()?;let c=&mut **self.root.0;
        let attempt=&mut c.attempt;let issuer=&c.issuer;let maximum=c.maximum;
        let result=c.sqlite.as_mut().ok_or(JournalError::Invariant("directory original pair absent"))?
            .with_work_io(end,false,|primary,cas|crate::JournalBackupImage::with_original_inspection_deadline(end,||
                action(attempt,primary,cas,issuer,maximum,end)).map_err(io::Error::other));
        self.root.refresh();result.map_err(Into::into)
    }
    fn complete_inner(&mut self,plan:AndroidDirectoryHistoryPlan)->Result<()> {
        let end=self.root.work_end()?;
        let binding=self.root.0.sqlite.as_ref().and_then(|s|s.directory_binding()).ok_or(JournalError::Invariant("directory live binding missing"))?;
        let (parent,component)=plan.target_path.as_str().rsplit_once('/').unwrap_or(("",plan.target_path.as_str()));
        if binding.target_component!=component || binding.root.0==0 || binding.namespace.0==0 {return Err(JournalError::Invariant("directory requested component differs from original"));}
        if !parent.is_empty() {
            let observed=plan.prior.entries.iter().find(|r|r.observed.path.as_str()==parent).ok_or(JournalError::Invariant("directory target parent prior missing"))?;
            if observed.observed.physical_identity!=ContentId::hash(format!("inode:{}:{}",binding.target_parent.0,binding.target_parent.1).as_bytes()) {return Err(JournalError::Invariant("directory target parent native binding differs"));}
        } else if binding.target_parent!=binding.root {return Err(JournalError::Invariant("directory root target parent differs"));}
        let lineage=DirectoryLineage {root:binding.root,namespace:binding.namespace,target_parent:binding.target_parent,marker:binding.marker,
            parent_relative:parent.to_owned(),component:component.to_owned(),target_absent:true};
        self.sql(|a,p,c,i,m,d|a.reserve(p,c,i,m,&plan,lineage,d))?;
        for seq in 0..2 {self.sql(|a,p,c,i,m,d| {
            directory::paired(p,c,&plan.baseline.space_id,m,d,|p,c|{a.verify_pending(p,m)?;a.verify_pending(c,m)})?;
            a.append(p,i,m,seq,None)
        })?;}
        let attempt=self.root.0.attempt.reservation.as_ref().ok_or(JournalError::Invariant("directory original token absent"))?.attempt().to_string();
        let stage={
            let c=&mut **self.root.0;let a=&c.attempt;let captured=&mut c.progress.native;let maximum=c.maximum;
            c.sqlite.as_mut().ok_or(JournalError::Invariant("directory native pair absent"))?
                .with_directory_work_io(end,|primary,cas,io|crate::JournalBackupImage::with_original_inspection_deadline(end,|| {
                    directory::paired(primary,cas,&plan.baseline.space_id,maximum,end,|p,q| {
                        a.verify_pending(p,maximum)?;a.verify_pending(q,maximum)?;
                        let result=io.stage(&attempt);*captured=Some(io.facts());
                        let observed=result?;native_observation(&observed,binding.marker,&binding)?;
                        let facts=captured.as_ref().ok_or(JournalError::Invariant("directory stage facts absent"))?;
                        if !stage_complete(facts) || facts.stage.as_ref()!=Some(&observed) {return Err(JournalError::Invariant("directory stage confirmations absent"));}
                        Ok(observed)
                    })
                }).map_err(io::Error::other))?
        };
        self.sql(|a,p,c,i,m,d| {
            directory::paired(p,c,&plan.baseline.space_id,m,d,|p,c|{a.verify_pending(p,m)?;a.verify_pending(c,m)})?;
            a.append(p,i,m,2,Some(stage.identity))
        })?;
        let published={
            self.root.work_end()?;let c=&mut **self.root.0;let a=&c.attempt;let captured=&mut c.progress.native;let maximum=c.maximum;
            c.sqlite.as_mut().ok_or(JournalError::Invariant("directory original pair absent"))?
                .with_directory_work_io(end,|primary,cas,io|crate::JournalBackupImage::with_original_inspection_deadline(end,|| {
                    directory::paired(primary,cas,&plan.baseline.space_id,maximum,end,|p,q| {
                        a.verify_pending(p,maximum)?;a.verify_pending(q,maximum)?;
                        let result=io.publish();*captured=Some(io.facts());
                        let observed=result?;native_observation(&observed,binding.target_parent,&binding)?;
                        let facts=captured.as_ref().ok_or(JournalError::Invariant("directory publish facts absent"))?;
                        if observed.identity!=stage.identity || observed.mount!=stage.mount || !published_complete(facts)
                            || facts.published.as_ref()!=Some(&observed) {return Err(JournalError::Invariant("directory publish same original confirmation absent"));}
                        Ok(observed)
                    })
                }).map_err(io::Error::other))?
        };
        self.sql(|a,p,c,i,m,d| {
            directory::paired(p,c,&plan.baseline.space_id,m,d,|p,c|{a.verify_pending(p,m)?;a.verify_pending(c,m)})?;
            a.append(p,i,m,3,Some(published.identity))
        })?;
        let selected=plan.planned.entries.values().find(|e|e.path==plan.target_path).ok_or(JournalError::Invariant("directory final logical entry absent"))?;
        let mut observations=plan.prior.clone();observations.scope.prior_snapshot=plan.planned.root()?;
        observations.entries.push(PriorRenameObservation {entry_id:selected.entry_id.clone(),observed:RenamePathObservation {
            path:selected.path.clone(),kind:selected.kind,content:None,physical_identity:ContentId::hash(format!("inode:{}:{}",published.identity.0,published.identity.1).as_bytes()),
            single_link:false,local_metadata:None}});
        observations.validate(&plan.planned,self.root.0.maximum)?;
        self.sql(|a,p,_,i,m,_|a.commit(p,i,m,&observations))?;
        self.sql(|a,p,c,_,m,d|a.read_committed(p,c,m,d,&observations))?;
        Ok(())
    }
    pub fn complete_and_close(mut self,plan:AndroidDirectoryHistoryPlan)->std::result::Result<AndroidDirectoryClose,AndroidDirectoryFailure> {
        // Retain the complete transferred plan before clone, validation or original work.
        self.root.0.plan=Some(plan);
        let work_plan=self.root.0.plan.as_ref().expect("installed complete plan").clone();
        if let Err(e)=self.complete_inner(work_plan){self.root.note(e);}
        self.root.close_once();
        let complete=self.root.0.first.is_none()&&self.root.0.later.is_empty()&&self.root.0.omitted==0
            &&self.root.0.progress.postcommit_verified&&self.root.0.attempt.chain.is_some()
            &&self.root.0.attempt.history.is_some()&&self.root.0.native_terminal.as_ref().is_some_and(|t|t.completed());
        if complete {Ok(AndroidDirectoryClose{root:self.root})}else{Err(AndroidDirectoryFailure{root:self.root})}
    }
    pub fn close_retaining(mut self)->AndroidDirectoryClose {self.root.close_once();AndroidDirectoryClose{root:self.root}}
}
