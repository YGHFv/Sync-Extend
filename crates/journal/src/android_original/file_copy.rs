//! Consuming file_copy business owner. Every original graph, witness, receipt
//! and error remains in its preallocated heap even on unwind or outer Err drop.
use crate::{Journal,JournalError,JournalConnectionConstruction,LocalHistoryCommitReceipt,OriginalNativeCopyPhaseChain,Result};
use crate::history_reservation::file_copy::{self,Attempt,CopyLineage,CopySourceSnapshot};
pub use crate::history_reservation::file_copy::{AndroidFileCopyHistoryPlan,AndroidFileCopySqlOutcome};
use std::{io,mem::ManuallyDrop,path::Path,sync::Arc,time::{Duration,Instant}};
use sync_extend_core_model::{SpaceId,Manifest,DeviceId,EntryId,ContentId,
    persisted_rename::{RenameObservationMap,PriorRenameObservation,RenamePathObservation}};
use sync_extend_platform_fs::{AndroidJournalSqlite,AndroidFileCopyFacts,AndroidFileCopyBinding,
    AndroidFileCopyObservation,AndroidFileCopyTerminal};

#[derive(Debug,Default)]
pub struct AndroidFileCopyProgress {
    pub attempt:Option<EntryId>,pub reservation:AndroidFileCopySqlOutcome,
    pub phase_outcomes:[AndroidFileCopySqlOutcome;4],pub history:AndroidFileCopySqlOutcome,
    pub native:Option<AndroidFileCopyFacts>,pub postcommit_verified:bool,pub close_attempted:bool,
}
struct Custody {
    sqlite:Option<AndroidJournalSqlite>,construction:Option<JournalConnectionConstruction>,
    native_terminal:Option<AndroidFileCopyTerminal>,attempt:Attempt,progress:AndroidFileCopyProgress,
    plan:Option<AndroidFileCopyHistoryPlan>,
    cas_result:Option<io::Result<()>>,
    stage_result:Option<io::Result<AndroidFileCopyObservation>>,publish_result:Option<io::Result<AndroidFileCopyObservation>>,
    first:Option<JournalError>,later:Vec<JournalError>,omitted:usize,
    issuer:Arc<()>,maximum:usize,deadline:Instant,work_end:Instant,
}
/// ManuallyDrop owns the complete allocation before effects; no narrower lower
/// Drop is mistaken for retention of closed witnesses or actual SQL receipts.
struct Root(ManuallyDrop<Box<Custody>>);
#[must_use="complete or close the actual file_copy originals once"]
pub struct AndroidFileCopyJournal {root:Root}
#[must_use="retain all original close witnesses and confirmed/unknown effects"]
pub struct AndroidFileCopyClose {root:Root}
#[must_use="retain the original failed file_copy graph and actual errors"]
pub struct AndroidFileCopyFailure {root:Root}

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
        if let Some(sqlite)=c.sqlite.as_ref(){c.progress.native=sqlite.file_copy_facts();}
        if let Some(terminal)=c.native_terminal.as_ref(){c.progress.native=terminal.facts().cloned();}
    }
    fn close_once(&mut self) {
        if self.0.progress.close_attempted {return;}
        self.refresh();self.0.progress.close_attempted=true;
        if let Some(sqlite)=self.0.sqlite.take(){self.0.native_terminal=Some(sqlite.close_file_copy_retaining());}
        self.refresh();
    }
    fn work_end(&self)->Result<Instant> {
        if self.0.first.is_some() || self.0.progress.close_attempted || Instant::now()>=self.0.work_end {
            return Err(JournalError::Io(io::Error::new(io::ErrorKind::TimedOut,"file_copy owner failed closed or original work deadline")));
        } Ok(self.0.work_end)
    }
}
macro_rules! terminal_getters {
    ($name:ty)=>{impl $name {
        pub fn progress(&self)->&AndroidFileCopyProgress {&self.root.0.progress}
        pub fn committed_history(&self)->Option<&LocalHistoryCommitReceipt>{self.root.0.attempt.history.as_ref()}
        pub fn phase_chain(&self)->Option<&OriginalNativeCopyPhaseChain>{self.root.0.attempt.chain.as_ref()}
        pub fn actual_originals_closed(&self)->bool {self.root.0.native_terminal.as_ref().is_some_and(|t|t.closed().is_some())}
        pub fn native_terminal(&self)->Option<&AndroidFileCopyTerminal>{self.root.0.native_terminal.as_ref()}
        pub fn first_error(&self)->Option<&(dyn std::error::Error+'static)> {
            self.root.0.first.as_ref().map(|e|e as &(dyn std::error::Error+'static))
                .or_else(||self.native_terminal().and_then(|t|t.first_error()).map(|e|e as &(dyn std::error::Error+'static)))
        }
        pub fn later_errors(&self)->&[JournalError]{&self.root.0.later}
        pub fn omitted_errors(&self)->usize {self.root.0.omitted.saturating_add(self.native_terminal().map_or(0,|t|t.omitted_errors()))}
    }};
}
terminal_getters!(AndroidFileCopyClose);terminal_getters!(AndroidFileCopyFailure);
impl std::fmt::Debug for AndroidFileCopyFailure {fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
    f.debug_struct("AndroidFileCopyFailure").field("progress",self.progress()).field("actual_closed",&self.actual_originals_closed()).finish()}}
impl std::fmt::Display for AndroidFileCopyFailure {fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {f.write_str("file_copy operation incomplete; original terminal retained")}}
impl std::error::Error for AndroidFileCopyFailure {fn source(&self)->Option<&(dyn std::error::Error+'static)>{self.first_error()}}
impl AndroidFileCopyFailure {
    /// Complete/prepare already attempted the real close. Observe only; never
    /// take a second connection or invoke a second close after a failed one.
    pub fn close_retaining(self)->AndroidFileCopyClose {AndroidFileCopyClose{root:self.root}}
}

fn native_observation(o:&AndroidFileCopyObservation,b:&AndroidFileCopyBinding,links:u64)->Result<()> {
    if o.identity==b.source.identity || o.identity.0!=b.root.0 || o.identity.1==0 || o.parent!=b.target_parent || o.links!=links
        ||o.logical_bytes!=b.source.length||o.allocated_bytes.is_none_or(|n|n>5*1024*1024)||o.mode&0o170000!=0o100000||o.mode&0o7777!=0o600
        ||o.uid!=0||o.gid!=0||o.mount.is_none_or(|n|n==0) {return Err(JournalError::Invariant("copy actual new inode differs"));} Ok(())
}
fn reads_complete(f:&AndroidFileCopyFacts,source:usize,destination:usize)->bool {
    f.source_reads.len()==source&&f.destination_reads.len()==destination
        &&f.source_reads.iter().chain(&f.destination_reads).all(|r|r.bytes_read==f.binding.source.length
            &&r.eof_observed&&r.verified&&r.digest.as_deref()==f.binding.source.content.as_deref())
}
fn cas_complete(f:&AndroidFileCopyFacts,count:usize)->bool {
    if f.binding.source.length==0 {return !f.cas_required&&!f.cas_open_attempted&&!f.cas_open_succeeded&&f.cas_identity.is_none()&&f.cas_reads.is_empty();}
    f.cas_required&&f.cas_open_attempted&&f.cas_open_succeeded&&f.cas_identity.is_some()&&f.cas_verified
        &&f.cas_reads.len()==count&&f.cas_reads.iter().all(|r|r.verified&&r.eof_observed&&r.bytes_read==f.binding.source.length
            &&r.digest.as_deref()==f.binding.source.content.as_deref())
}
fn staged_complete(f:&AndroidFileCopyFacts)->bool {
    f.open_attempted&&f.open_succeeded&&f.bytes_written==f.binding.source.length
        &&(if f.binding.source.length==0 {!f.reservation_attempted&&!f.reservation_succeeded}else{f.reservation_attempted&&f.reservation_succeeded})
        &&f.stage_sync_attempted&&f.stage_synced&&f.stage_content_verified&&f.stage_source_verified
        &&cas_complete(f,3)&&reads_complete(f,2,1)&&f.transition==sync_extend_platform_fs::AndroidFileCopyTransition::StagedObserved
}
fn published_complete(f:&AndroidFileCopyFacts)->bool {
    f.open_attempted&&f.open_succeeded&&f.bytes_written==f.binding.source.length
        &&(if f.binding.source.length==0 {!f.reservation_attempted&&!f.reservation_succeeded}else{f.reservation_attempted&&f.reservation_succeeded})
        &&f.stage_sync_attempted&&f.stage_synced&&f.stage_content_verified&&f.stage_source_verified
        &&f.link_attempted&&f.link_succeeded&&f.slot_verified&&f.final_file_sync_attempted&&f.final_file_synced
        &&f.parent_sync_attempted&&f.parent_synced&&f.final_source_verified&&f.final_destination_verified
        &&f.final_membership_verified&&f.final_verified&&cas_complete(f,4)&&reads_complete(f,4,3)
        &&f.transition==sync_extend_platform_fs::AndroidFileCopyTransition::PublishedObserved
        &&f.staged.as_ref().zip(f.published.as_ref()).is_some_and(|(a,b)|a.identity==b.identity&&a.identity!=f.binding.source.identity
            &&a.mount==b.mount&&a.logical_bytes==f.binding.source.length&&b.logical_bytes==f.binding.source.length)
        &&!f.stage_memberships_after.is_empty()&&!f.publish_memberships_after.is_empty()
        &&f.stage_memberships_after.iter().chain(&f.publish_memberships_after).all(|m|m.eof_observed&&m.stable)
}impl AndroidFileCopyJournal {
    pub fn prepare(sqlite:AndroidJournalSqlite,maximum:usize,deadline:Instant)->std::result::Result<Self,AndroidFileCopyFailure> {
        let work_end=deadline.checked_sub(Duration::from_secs(5)).unwrap_or(deadline);
        let mut owner=Self {root:Root(ManuallyDrop::new(Box::new(Custody {sqlite:Some(sqlite),construction:None,native_terminal:None,
            attempt:Attempt::default(),progress:AndroidFileCopyProgress::default(),plan:None,cas_result:None,stage_result:None,publish_result:None,first:None,later:Vec::with_capacity(16),omitted:0,
            issuer:Arc::new(()),maximum,deadline,work_end})))};
        let result=(||->Result<()> {
            let remaining=deadline.checked_duration_since(Instant::now()).ok_or(JournalError::Invariant("file_copy prepare original deadline"))?;
            if remaining<=Duration::from_secs(5)||remaining>Duration::from_secs(600){return Err(JournalError::Invariant("file_copy prepare bounded deadline"));}
            crate::storage_policy::validate(maximum)?;
            let c=&mut **owner.root.0;
            if c.sqlite.as_ref().and_then(|s|s.file_copy_binding()).is_none(){return Err(JournalError::Invariant("file_copy purpose acquisition required"));}
            let captured=&mut c.construction;
            c.sqlite.as_mut().expect("owned pair").with_work_io(work_end,true,|primary,cas| {
                crate::JournalBackupImage::with_original_inspection_deadline(work_end,||->Result<()> {
                    *captured=Some(Journal::initialize_connection_fields(Path::new(super::DATABASE),maximum,primary)?);
                    crate::backup_image::validate_current_catalog(cas)?;
                    let version:u32=cas.pragma_query_value(Some("main"),"user_version",|r|r.get(0))?;
                    if version!=crate::SCHEMA_VERSION {return Err(JournalError::Invariant("file_copy actual CAS schema differs"));} Ok(())
                }).map_err(io::Error::other)
            })?;Ok(())
        })();
        match result {Ok(())=>Ok(owner),Err(e)=>{owner.root.note(e);owner.root.close_once();Err(AndroidFileCopyFailure{root:owner.root})}}
    }
    pub fn read_baseline(&mut self,space:&SpaceId)->Result<(Manifest,DeviceId,RenameObservationMap)> {
        let end=self.root.work_end()?;let c=&mut **self.root.0;let maximum=c.maximum;
        let result=c.sqlite.as_mut().ok_or(JournalError::Invariant("file_copy original pair absent"))?
            .with_work_io(end,false,|primary,cas|crate::JournalBackupImage::with_original_inspection_deadline(end,||
                file_copy::read_baseline(primary,cas,space,maximum,end)).map_err(io::Error::other));
        match result {Ok(v)=>Ok(v),Err(e)=> {
            let (reported,retained)=sync_extend_platform_fs::UnixOriginalCloseAttempt::share_error(e);
            self.root.note(retained.into());Err(reported.into())
        }}
    }
    fn sql(&mut self,action:impl FnOnce(&mut Attempt,&rusqlite::Connection,&rusqlite::Connection,&Arc<()>,usize,Instant)->Result<()>)->Result<()> {
        let end=self.root.work_end()?;let c=&mut **self.root.0;
        let attempt=&mut c.attempt;let issuer=&c.issuer;let maximum=c.maximum;
        let result=c.sqlite.as_mut().ok_or(JournalError::Invariant("file_copy original pair absent"))?
            .with_work_io(end,false,|primary,cas|crate::JournalBackupImage::with_original_inspection_deadline(end,||
                action(attempt,primary,cas,issuer,maximum,end)).map_err(io::Error::other));
        self.root.refresh();result.map_err(Into::into)
    }
    fn complete_inner(&mut self,plan:AndroidFileCopyHistoryPlan)->Result<()> {
        let end=self.root.work_end()?;
        let facts=self.root.0.sqlite.as_ref().and_then(|s|s.file_copy_facts()).ok_or(JournalError::Invariant("copy live facts absent"))?;
        let binding=facts.binding.clone();let before=&facts.source_before;
        let (parent,component)=plan.target_path.as_str().rsplit_once('/').unwrap_or(("",plan.target_path.as_str()));
        let file=file_copy::source_file(&plan.baseline,&plan.source_entry_id)?;
        if binding.source.path!=plan.source_path.as_str()||binding.source.directory||binding.source.length!=file.length
            ||binding.source.content.as_deref()!=Some(file.content_id.as_str())||binding.target_component!=component
            ||binding.target_parent_relative!=parent||!facts.destination_absent||before.identity!=binding.source.identity
            ||before.parent!=binding.source_parent||before.links!=1||before.mount.is_none_or(|m|m==0) {
            return Err(JournalError::Invariant("copy original source/destination binding differs"));
        }
        let lineage=CopyLineage {source_entry_id:plan.source_entry_id.clone(),destination_entry_id:plan.destination_entry_id.clone(),
            root:binding.root,namespace:binding.namespace,source_parent:binding.source_parent,target_parent:binding.target_parent,
            source_path:plan.source_path.clone(),target_parent_relative:parent.to_owned(),target_component:component.to_owned(),destination_absent:true,
            source_before:CopySourceSnapshot {identity:before.identity,parent:before.parent,mount:before.mount.ok_or(JournalError::Invariant("copy full mount absent"))?,
                mode:before.mode,uid:before.uid,gid:before.gid,links:before.links,logical_bytes:before.logical_bytes,allocated_bytes:before.allocated_bytes.ok_or(JournalError::Invariant("copy source allocation overflow"))?,
                modified_seconds:before.modified_seconds,modified_nanoseconds:before.modified_nanoseconds,changed_seconds:before.changed_seconds,changed_nanoseconds:before.changed_nanoseconds}};
        // Verify the separate immutable CAS original under actual paired SQL
        // read transactions BEFORE reservation or anonymous destination creation.
        {
            let c=&mut **self.root.0;let capture=&mut c.progress.native;let actual=&mut c.cas_result;let maximum=c.maximum;
            c.sqlite.as_mut().ok_or(JournalError::Invariant("copy original pair absent"))?.with_file_copy_work_io(end,|primary,cas,io|
                crate::JournalBackupImage::with_original_inspection_deadline(end,|| {
                    file_copy::paired(primary,cas,&plan.baseline.space_id,maximum,end,|p,q| {
                        for connection in [p,q] {let view=crate::JournalReadView {connection,dav_read_charge_cache:None};
                            for chunk in &file.chunks {view.require_cas_access(&chunk.content_id)?;}}
                        let result=io.verify_existing_cas();
                        match result {Ok(())=>*actual=Some(Ok(())),Err(e)=>{
                            let(view,owned)=sync_extend_platform_fs::UnixOriginalCloseAttempt::share_error(e);*actual=Some(Err(owned));
                            *capture=Some(io.facts());return Err(view.into());}}
                        *capture=Some(io.facts());
                        let f=capture.as_ref().ok_or(JournalError::Invariant("copy physical CAS facts absent"))?;
                        if !cas_complete(f,2) {return Err(JournalError::Invariant("copy existing verified CAS required"));}
                        for connection in [p,q] {let view=crate::JournalReadView {connection,dav_read_charge_cache:None};
                            for chunk in &file.chunks {view.require_cas_access(&chunk.content_id)?;}} Ok(())
                    })
                }).map_err(io::Error::other))?;
        }
        self.sql(|a,p,c,i,m,d|a.reserve(p,c,i,m,&plan,lineage,d))?;
        for seq in 0..2 {self.sql(|a,p,c,i,m,d| {
            file_copy::paired(p,c,&plan.baseline.space_id,m,d,|p,c|{a.verify_pending(p,m)?;a.verify_pending(c,m)})?;
            a.append(p,i,m,seq,None)
        })?;}
        let attempt=self.root.0.attempt.reservation.as_ref().ok_or(JournalError::Invariant("copy original token absent"))?.attempt().to_string();
        let staged={
            let c=&mut **self.root.0;let a=&c.attempt;let capture=&mut c.progress.native;let actual=&mut c.stage_result;let maximum=c.maximum;
            c.sqlite.as_mut().ok_or(JournalError::Invariant("copy original pair absent"))?.with_file_copy_work_io(end,|primary,cas,io|
                crate::JournalBackupImage::with_original_inspection_deadline(end,|| {
                    file_copy::paired(primary,cas,&plan.baseline.space_id,maximum,end,|p,q| {
                        a.verify_pending(p,maximum)?;a.verify_pending(q,maximum)?;
                        let result=io.stage_from_source(&attempt);
                        let observed=match result {Ok(v)=>{*actual=Some(Ok(v));actual.as_ref().expect("stage result captured").as_ref().expect("stage Ok").clone()},
                            Err(e)=>{let(view,owned)=sync_extend_platform_fs::UnixOriginalCloseAttempt::share_error(e);*actual=Some(Err(owned));*capture=Some(io.facts());return Err(view.into());}};
                        *capture=Some(io.facts());native_observation(&observed,&binding,0)?;
                        let f=capture.as_ref().ok_or(JournalError::Invariant("copy actual stage facts absent"))?;
                        if f.binding!=binding||f.attempt.as_deref()!=Some(attempt.as_str())||!staged_complete(f)||f.staged.as_ref()!=Some(&observed) {
                            return Err(JournalError::Invariant("copy stage confirmations absent"));
                        } Ok(observed)
                    })
                }).map_err(io::Error::other))?
        };
        self.sql(|a,p,c,i,m,d| {
            file_copy::paired(p,c,&plan.baseline.space_id,m,d,|p,c|{a.verify_pending(p,m)?;a.verify_pending(c,m)})?;
            a.append(p,i,m,2,Some(staged.identity))
        })?;
        self.root.work_end()?;
        let published={
            let c=&mut **self.root.0;let a=&c.attempt;let capture=&mut c.progress.native;let actual=&mut c.publish_result;let maximum=c.maximum;
            c.sqlite.as_mut().ok_or(JournalError::Invariant("copy original pair absent"))?.with_file_copy_work_io(end,|primary,cas,io|
                crate::JournalBackupImage::with_original_inspection_deadline(end,|| {
                    file_copy::paired(primary,cas,&plan.baseline.space_id,maximum,end,|p,q| {
                        a.verify_pending(p,maximum)?;a.verify_pending(q,maximum)?;
                        let result=io.publish();
                        let observed=match result {Ok(v)=>{*actual=Some(Ok(v));actual.as_ref().expect("publish captured").as_ref().expect("publish Ok").clone()},
                            Err(e)=>{let(view,owned)=sync_extend_platform_fs::UnixOriginalCloseAttempt::share_error(e);*actual=Some(Err(owned));*capture=Some(io.facts());return Err(view.into());}};
                        *capture=Some(io.facts());native_observation(&observed,&binding,1)?;
                        let f=capture.as_ref().ok_or(JournalError::Invariant("copy actual published facts absent"))?;
                        if f.binding!=binding||f.attempt.as_deref()!=Some(attempt.as_str())||!published_complete(f)
                            ||f.published.as_ref()!=Some(&observed)||observed.identity!=staged.identity||observed.mount!=staged.mount {
                            return Err(JournalError::Invariant("copy publication confirmations absent"));
                        } Ok(observed)
                    })
                }).map_err(io::Error::other))?
        };
        self.sql(|a,p,c,i,m,d| {
            file_copy::paired(p,c,&plan.baseline.space_id,m,d,|p,c|{a.verify_pending(p,m)?;a.verify_pending(c,m)})?;
            a.append(p,i,m,3,Some(published.identity))
        })?;
        let s:crate::history_reservation::Stored=serde_json::from_str(self.root.0.attempt.intent.as_ref().ok_or(JournalError::Invariant("copy exact intent absent"))?)?;
        let observations=file_copy::final_observations(&s,published.identity,self.root.0.maximum)?;
        self.sql(|a,p,_,i,m,_|a.commit(p,i,m,&observations))?;
        let c=&**self.root.0;
        c.attempt.chain.as_ref().ok_or(JournalError::Invariant("copy committed chain absent"))?.verify_original_copy(
            c.attempt.intent.as_ref().ok_or(JournalError::Invariant("copy intent absent"))?.as_bytes(),binding.source.identity,published.identity,
            binding.source_parent,binding.target_parent,&file.content_id,file.length)?;
        self.sql(|a,p,c,_,m,d|a.read_committed(p,c,m,d,&observations))?;Ok(())
    }
    pub fn complete_and_close(mut self,plan:AndroidFileCopyHistoryPlan)->std::result::Result<AndroidFileCopyClose,AndroidFileCopyFailure> {
        // Install the exact transferred plan before validation, allocation or
        // original work. The retained whole root survives early error/unwind.
        self.root.0.plan=Some(plan);
        let work_plan=self.root.0.plan.as_ref().expect("installed complete plan").clone();
        if let Err(e)=self.complete_inner(work_plan){self.root.note(e);}
        self.root.close_once();
        let complete=self.root.0.first.is_none()&&self.root.0.later.is_empty()&&self.root.0.omitted==0
            &&self.root.0.progress.postcommit_verified&&self.root.0.attempt.chain.is_some()
            &&self.root.0.attempt.reservation_outcome==AndroidFileCopySqlOutcome::Confirmed
            &&self.root.0.attempt.phases.iter().all(|v|*v==AndroidFileCopySqlOutcome::Confirmed)
            &&self.root.0.attempt.history_outcome==AndroidFileCopySqlOutcome::Confirmed
            &&self.root.0.attempt.history.is_some()&&self.root.0.native_terminal.as_ref().is_some_and(|t|
                t.completed()&&t.closed().is_some()&&t.first_error().is_none()&&t.later_errors().is_empty()
                    &&t.omitted_errors()==0&&t.facts().is_some_and(published_complete));
        if complete {Ok(AndroidFileCopyClose{root:self.root})}else{Err(AndroidFileCopyFailure{root:self.root})}
    }
    pub fn close_retaining(mut self)->AndroidFileCopyClose {self.root.close_once();AndroidFileCopyClose{root:self.root}}
}
