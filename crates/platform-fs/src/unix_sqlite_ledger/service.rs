//! Actual Linux StorageTraffic registration, distinct from metadata's SQL key.
//! This owning preparation does not implement Deref or become a legacy ledger.
use super::*;
use crate::linux_storage_service_envelope::ServiceNativeClosePurpose;
mod duplicate;
use duplicate::NativeDuplicate;

/// Actual SQL/VFS/duplicate closure for this preparation only. No node proof.
#[derive(Debug)]
pub struct LinuxServiceTrafficClosed { original:UnixSqliteLedgerObservation,
    duplicate:UnixSqliteLedgerFileObservation }
impl LinuxServiceTrafficClosed {
    pub fn original(&self)->&UnixSqliteLedgerObservation{&self.original}
    pub fn duplicate(&self)->&UnixSqliteLedgerFileObservation{&self.duplicate}
}
/// Diagnostic facts from actual attempts, not a successful close witness.
#[derive(Clone,Debug)]
pub struct LinuxServiceTrafficCloseObservation {
    pub sqlite_closed:bool,
    pub native_descriptors_closed:bool,
    pub duplicate_closed:bool,
    pub actual_closed_descriptors:usize,
    pub uncertain_close_attempts:usize,
    pub retained_originals:bool,
    pub original:Option<UnixSqliteLedgerObservation>,
    pub duplicate:Option<UnixSqliteLedgerFileObservation>,
}

/// Bounded actual callback failure custody: retain the first typed invocation's
/// action/audit/post chain, and count subsequent failures without storing an
/// unbounded callback log. No dynamic text is used for retry classification.
pub(super) struct CallbackErrors {
    first:std::sync::Mutex<Option<Arc<io::Error>>>,
    subsequent:AtomicU64,
}
#[derive(Debug)]
struct CallbackErrorObservation { first:Arc<io::Error>,subsequent:u64 }
impl std::fmt::Display for CallbackErrorObservation {
    fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        write!(out,"{}; subsequent callback refusals={}",self.first,self.subsequent)
    }
}
impl std::error::Error for CallbackErrorObservation {
    fn source(&self)->Option<&(dyn std::error::Error+'static)>{Some(self.first.as_ref())}
}
impl CallbackErrors {
    pub(super) fn new()->Self{Self{first:std::sync::Mutex::new(None),subsequent:AtomicU64::new(0)}}
    pub(super) fn record(&self,error:io::Error){
        if let Ok(mut first)=self.first.try_lock(){
            if first.is_none(){*first=Some(Arc::new(error));return}
        }
        let _=self.subsequent.fetch_update(Ordering::AcqRel,Ordering::Acquire,|count|Some(count.saturating_add(1)));
    }
    pub(super) fn result(&self)->io::Result<()>{
        let first=self.first.try_lock().map_err(|_|refused("actual callback error custody unavailable"))?;
        match first.as_ref(){None if self.subsequent.load(Ordering::Acquire)!=0=>
            Err(refused("actual callback failure counted; first typed custody unavailable")),
            None=>Ok(()),Some(first)=>Err(io::Error::new(first.kind(),CallbackErrorObservation{
            first:first.clone(),subsequent:self.subsequent.load(Ordering::Acquire)}))}
    }
}

#[derive(Clone)]
pub(super) struct ServiceAcquisition {
    pub(super) owner: Arc<crate::LinuxNamespaceCapability>,
    pub(super) probe: crate::LinuxStorageServiceProbe,
}
impl ServiceAcquisition {
    pub(super) fn check_work(&self) -> io::Result<()> {
        self.probe.check(crate::LinuxStorageServicePhase::Work)
    }
    pub(super) fn begin_current(&self) -> io::Result<crate::LinuxStorageServiceStamp> {
        self.probe.begin(self.probe.phase()?)
    }
}

pub struct LinuxServiceTrafficSqlite {
    connection: Option<crate::LinuxServiceSqliteConnection>,
    ledger: Option<UnixSqliteLedger>,
    open_failure: Option<crate::LinuxServiceSqliteOpenFailure>,
    purpose: Option<ServiceNativeClosePurpose>,
    budget: crate::LinuxStorageCloseBudget,
    first: Option<io::Error>,
    later: Vec<io::Error>,
    actual_closed_descriptors: usize,
    uncertain_close_attempts: usize,
    observation:Option<UnixSqliteLedgerObservation>,
    observed:bool,
    duplicate:Option<NativeDuplicate>,
    native_completed:bool,
}
/// Public failure custody contains no raw ledger/VFS accessor. The actual
/// backend is never returned between registration and sealed SQL selection.
#[derive(Debug)]
pub enum LinuxServiceTrafficOpenFailure {
    Acquisition(UnixSqliteLedgerOpenFailure),
    Sqlite(LinuxServiceTrafficSqlite),
}
impl LinuxServiceTrafficOpenFailure {
    pub fn has_retained_originals(&self)->bool{match self{
        Self::Acquisition(stage)=>stage.has_retained_originals(),
        Self::Sqlite(stage)=>stage.has_retained_originals(),
    }}
    pub fn into_error_pair(self)->(io::Error,Self){match self{
        Self::Acquisition(stage)=>{let(error,stage)=stage.into_error_pair();(error,Self::Acquisition(stage))},
        Self::Sqlite(stage)=>{let(error,stage)=stage.into_error_pair();(error,Self::Sqlite(stage))},
    }}
    pub fn close_remaining_with_budget(self,parent:crate::LinuxStorageCloseBudget)->Self{match self{
        Self::Acquisition(stage)=>Self::Acquisition(stage.close_remaining_with_budget(parent)),
        Self::Sqlite(stage)=>Self::Sqlite(stage.close_remaining(parent)),
    }}
}
impl LinuxServiceTrafficSqlite {
    fn note(&mut self,error:io::Error) {
        if self.first.is_none(){self.first=Some(error)}else{self.later.push(error)}
    }
    pub fn first_error(&self)->Option<&io::Error>{self.first.as_ref()}
    pub fn later_errors(&self)->&[io::Error]{&self.later}
    /// Share the real first/later typed chain without replacing it by text.
    /// The paired terminal continues to own exactly the same original graph.
    pub fn into_error_pair(mut self)->(io::Error,Self){
        let first=self.first.take().expect("same traffic terminal first error");
        let later=std::mem::take(&mut self.later);
        let chain=io::Error::new(first.kind(),crate::protected_artifact_unix::UnixIoErrorChain{
            first,later,actual_closed_descriptors:self.actual_closed_descriptors,
            uncertain_close_attempts:self.uncertain_close_attempts,
            retained_parent_scopes:usize::from(self.has_retained_originals())});
        let(reported,retained)=crate::protected_artifact_unix::share_io_error(chain);
        self.first=Some(retained);(reported,self)
    }
    pub fn has_retained_originals(&self)->bool {
        self.connection.as_ref().is_some_and(crate::LinuxServiceSqliteConnection::has_retained_originals)
            || self.open_failure.as_ref().is_some_and(crate::LinuxServiceSqliteOpenFailure::has_retained_originals)
            || self.ledger.is_some() || self.uncertain_close_attempts!=0
            || self.duplicate.as_ref().is_some_and(NativeDuplicate::retained)
    }
    fn verify_duplicate(&self)->io::Result<()>{
        self.duplicate.as_ref().ok_or_else(||refused("actual traffic duplicate not acquired"))?
            .verify_original().map(|_|())
    }
    fn acquire_duplicate(&mut self)->io::Result<()>{
        let ledger=self.ledger.as_ref().ok_or_else(||refused("same traffic registration absent"))?;
        let connection=self.connection.as_ref().ok_or_else(||refused("same traffic SQL child absent"))?;
        let duplicate=&mut self.duplicate;
        connection.with_work_io(|_|{
            ledger.verify()?;
            let context=ledger.state.service.as_ref().ok_or_else(||refused("same traffic service context absent"))?;
            context.check_work()?;
            if duplicate.is_some(){return Err(refused("actual traffic duplicate already acquired"))}
            // Source identity is the original registered slot, not metadata
            // reconstructed after a pathname reopen or at cleanup.
            let expected=ledger.state.files[0].as_ref().ok_or_else(||refused("same traffic main slot absent"))?.key;
            let result=ledger.main_file().try_clone().map(|file|{
                *duplicate=Some(NativeDuplicate::acquired(file,expected,ledger.state.max_bytes,context.clone()));
            });
            let result=finish(result,ledger.verify());
            finish(result,duplicate.as_ref().map_or(Ok(()),|original|original.verify_original().map(|_|())))
        })
    }
    /// A synchronous scoped facade only; never raw mutable ownership or await.
    /// Journal configuration must use these guarded loans, not legacy Deref.
    pub fn with_work<R,F>(&self,operation:F)->io::Result<R>
    where F:for<'a> FnOnce(&'a Connection)->rusqlite::Result<R> {
        self.with_work_io(|raw|operation(raw).map_err(io::Error::other))
    }
    pub fn with_work_loan<R,F>(&mut self,operation:F)->io::Result<R>
    where F:for<'a> FnOnce(&mut crate::LinuxServiceSqliteWork<'a>)->io::Result<R> {
        if self.first.is_some(){return Err(refused("failed traffic preparation cannot reenter business"))}
        let ledger=self.ledger.as_ref().ok_or_else(||refused("same traffic native registration unavailable"))?;
        let duplicate=self.duplicate.as_ref().ok_or_else(||refused("actual traffic duplicate not acquired"))?;
        self.connection.as_mut().ok_or_else(||refused("same traffic SQL original unavailable"))?
            .with_work_loan(|view|{
                let pre=ledger.verify().and_then(|()|duplicate.verify_original().map(|_|()));
                let result=pre.and_then(|()|operation(view));
                let post=finish(ledger.verify(),duplicate.verify_original().map(|_|()));
                finish(finish(result,post),ledger.state.service_errors.result())
            })
    }
    pub fn with_work_io<R,F>(&self,operation:F)->io::Result<R>
    where F:for<'a> FnOnce(&'a Connection)->io::Result<R> {
        if self.first.is_some(){return Err(refused("failed traffic preparation cannot reenter business"))}
        let ledger=self.ledger.as_ref().ok_or_else(||refused("same traffic native registration unavailable"))?;
        let connection=self.connection.as_ref().ok_or_else(||refused("same traffic SQL original unavailable"))?;
        connection.with_work_io(|raw|{
            let result=ledger.verify().and_then(|()|self.verify_duplicate()).and_then(|()|operation(raw));
            let post=finish(ledger.verify(),self.verify_duplicate());
            finish(finish(result,post),ledger.state.service_errors.result())
        })
    }
    pub fn root_budget(&self)->io::Result<crate::LinuxStorageCloseBudget>{
        self.ledger.as_ref().and_then(|ledger|ledger.state.service.as_ref())
            .ok_or_else(||refused("same traffic native registration unavailable"))?.probe.root_budget()
    }
    /// Complete original native audit admitted explicitly as business Work.
    /// This synchronous loan never exposes a cleanup-purpose current-phase
    /// audit as permission for SQL mutation.
    pub fn verify_work(&self)->io::Result<()>{self.with_work_io(|_|Ok(()))}
    /// Pair the actual SQL registration and native acquisition graph, with
    /// native/duplicate audits and the original Work pre/post checks retained.
    pub fn service_graph_identity_work(&self)->io::Result<crate::LinuxStorageServiceProbe>{
        self.with_work_io(|_|{
            let graph=self.connection.as_ref().ok_or_else(||refused("same traffic SQL original absent"))?
                .service_graph_identity_work()?;
            let native=&self.ledger.as_ref().and_then(|ledger|ledger.state.service.as_ref())
                .ok_or_else(||refused("same traffic acquisition graph absent"))?.probe;
            if !graph.same_graph(native){return Err(refused("traffic SQL/native invocation differs"))}
            Ok(graph)
        })
    }
    pub fn work_deadline(&self)->io::Result<Instant>{
        self.with_work_io(|_|self.ledger.as_ref().and_then(|ledger|ledger.state.service.as_ref())
            .ok_or_else(||refused("same traffic native registration unavailable"))?.probe.deadline())
    }
    pub fn actual_sqlite_closed(&self)->bool {
        self.connection.as_ref().is_some_and(crate::LinuxServiceSqliteConnection::actual_sqlite_closed)
    }
    pub fn actual_native_descriptors_closed(&self)->bool{self.native_completed}
    pub fn actual_duplicate_closed(&self)->bool{self.duplicate.as_ref().is_some_and(NativeDuplicate::actual_closed)}
    pub fn actual_closed_descriptors(&self)->usize{self.actual_closed_descriptors}
    pub fn uncertain_close_attempts(&self)->usize{self.uncertain_close_attempts}
    pub fn close_observation(&self)->LinuxServiceTrafficCloseObservation{
        LinuxServiceTrafficCloseObservation{sqlite_closed:self.actual_sqlite_closed(),
            native_descriptors_closed:self.native_completed,duplicate_closed:self.actual_duplicate_closed(),
            actual_closed_descriptors:self.actual_closed_descriptors,
            uncertain_close_attempts:self.uncertain_close_attempts,
            retained_originals:self.has_retained_originals(),original:self.observation.clone(),
            duplicate:self.duplicate.as_ref().and_then(NativeDuplicate::observation).cloned()}
    }
    fn advance(&mut self) {
        let admitted=(||->io::Result<Option<crate::LinuxStorageServiceStamp>> {
            if let Some(context)=self.ledger.as_ref().and_then(|ledger|ledger.state.service.as_ref()){
                context.probe.tighten_root(self.budget)?;
            }
            if self.purpose.is_none(){
                let Some(context)=self.ledger.as_ref().and_then(|ledger|ledger.state.service.as_ref())
                    else{return Err(refused("same native cleanup purpose missing"))};
                context.probe.tighten_root(self.budget)?;
                self.purpose=Some(ServiceNativeClosePurpose::capture(&context.probe)?);
            }
            if let Some(duplicate)=&self.duplicate{duplicate.tighten_root(self.budget)?;}
            self.purpose.as_ref().expect("same traffic native purpose").begin().map(Some)
        })();
        let stamp=match admitted {Ok(stamp)=>stamp,Err(error)=>{self.note(error);return}};
        self.advance_original();
        if let Err(error)=stamp.map_or(Ok(()),|stamp|stamp.finish()){self.note(error)}
    }
    fn advance_original(&mut self) {
        if self.budget.remaining().is_zero(){self.note(io::Error::new(io::ErrorKind::TimedOut,
            "same traffic native root exhausted; originals retained"));return}
        if let Some(failure)=self.open_failure.take(){
            let(error,failure)=failure.close_remaining().into_error_pair();
            let retained=failure.has_retained_originals();self.note(error);self.open_failure=Some(failure);
            if retained{return}
        }
        if let Some(connection)=&mut self.connection {
            let closed=connection.tighten_root(self.budget).and_then(|()|connection.close_original_in_place());
            let callbacks=self.ledger.as_ref().map_or(Ok(()),|ledger|ledger.state.service_errors.result());
            let closed=finish(closed,callbacks);
            let retained=connection.has_retained_originals();
            if let Err(error)=closed{self.note(error)}
            if retained{return}
        }
        // Preserve the old close path's original descriptor inventory gate
        // before its first native release. Retried partial prefixes keep the
        // same observation, not a fabricated inventory of already closed FDs.
        if !self.observed{
            if let Some(ledger)=&self.ledger{
                let observation=ledger.descriptor_inventory();
                self.observed=true;
                match observation{Ok(observation)=>self.observation=Some(observation),Err(error)=>self.note(error)}
            }
        }
        if let Some(ledger)=&mut self.ledger {
            // Propagate the already fixed parent purpose. Native descriptor
            // cleanup must not capture a newer phase after a retained SQL close.
            if ledger.service_descriptor_close.is_none(){ledger.service_descriptor_close=self.purpose.clone();}
            let deadline=Some(self.budget.deadline().checked_sub(self.budget.terminal_reserve())
                .unwrap_or(self.budget.deadline()));
            let(done,errors,closed,uncertain)=ledger.close_original_descriptors_step_before(deadline);
            self.actual_closed_descriptors+=closed;self.uncertain_close_attempts+=uncertain;
            for error in errors{self.note(error)}
            if done{self.native_completed=true;self.ledger=None}
        }
        // Only actual child/VFS completion authorizes releasing the duplicate
        // which still owns the shared open-description flock.
        if self.native_completed && self.actual_sqlite_closed(){
            if let (Some(duplicate),Some(purpose))=(&mut self.duplicate,&self.purpose){
                let step=duplicate.close_step(purpose,self.budget);
                self.actual_closed_descriptors+=step.actual_closed;
                self.uncertain_close_attempts+=step.uncertain;
                for error in step.errors{self.note(error)}
            }
        }
    }
    pub fn close_with_inventory_retaining(mut self,parent:crate::LinuxStorageCloseBudget)
        ->Result<LinuxServiceTrafficClosed,Self>{
        self.budget=self.budget.tighten(parent);self.advance();
        if self.first.is_some()||self.has_retained_originals(){return Err(self)}
        let duplicate=self.duplicate.as_ref().filter(|duplicate|duplicate.actual_closed())
            .and_then(NativeDuplicate::observation).cloned();
        if self.native_completed && self.actual_sqlite_closed(){
            if let (Some(original),Some(duplicate))=(self.observation.take(),duplicate){
                return Ok(LinuxServiceTrafficClosed{original,duplicate})
            }
        }
        self.note(refused("actual traffic close inventory incomplete"));Err(self)
    }
    pub fn close_retaining(self,parent:crate::LinuxStorageCloseBudget)->Result<(),Self>{
        self.close_with_inventory_retaining(parent).map(|_|())
    }
    pub fn close_remaining(mut self,parent:crate::LinuxStorageCloseBudget)->Self {
        self.budget=self.budget.tighten(parent);self.advance();self
    }
}
impl std::fmt::Debug for LinuxServiceTrafficSqlite {
    fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        out.debug_struct("LinuxServiceTrafficSqlite").field("first",&self.first)
            .field("later",&self.later).field("retained",&self.has_retained_originals()).finish()
    }
}
impl Drop for LinuxServiceTrafficSqlite {
    fn drop(&mut self){if self.ledger.is_some()||self.connection.is_some()||self.open_failure.is_some(){
        let _=Box::leak(Box::new((self.connection.take(),self.ledger.take(),self.open_failure.take())));
    }}
}
fn finish<T>(result:io::Result<T>,post:io::Result<()>)->io::Result<T>{
    match(result,post){
        (Ok(value),Ok(()))=>Ok(value),
        (Err(first),Err(later))=>Err(io::Error::new(first.kind(),crate::protected_artifact_unix::UnixIoErrorChain{
            first,later:vec![later],actual_closed_descriptors:0,uncertain_close_attempts:0,retained_parent_scopes:1})),
        (Err(error),_)|(_,Err(error))=>Err(error),
    }
}
impl UnixSqliteLedger {
    pub fn prepare_storage_traffic_service_retaining(owner:Arc<crate::LinuxNamespaceCapability>,
        path:&Path,max_bytes:u64,fresh:bool)->Result<LinuxServiceTrafficSqlite,LinuxServiceTrafficOpenFailure>{
        let backend=Self::open_storage_traffic_service_retaining(owner,path,max_bytes,fresh)
            .map_err(LinuxServiceTrafficOpenFailure::Acquisition)?;
        backend.open_service_connection().map_err(LinuxServiceTrafficOpenFailure::Sqlite)
    }
    /// Must receive the actual namespace capability, not a caller-made token,
    /// pathname-derived identity or a metadata VFS's registration owner.
    fn open_storage_traffic_service_retaining(owner:Arc<crate::LinuxNamespaceCapability>,
        path:&Path,max_bytes:u64,fresh:bool)->Result<Self,UnixSqliteLedgerOpenFailure> {
        let mut acquired=LedgerAcquiring::new();
        let result=(||->io::Result<Self>{
            let probe=owner.service_probe().ok_or_else(||refused("actual registered namespace required for traffic"))?;
            acquired.service=Some(ServiceAcquisition{owner,probe});
            let context=acquired.service.as_ref().expect("same service acquisition");
            let stamp=context.probe.begin(crate::LinuxStorageServicePhase::Work)?;
            let opened=context.owner.verify().and_then(|()|
                Self::open_kind_staged(LedgerKind::StorageTraffic,path,max_bytes,fresh,false,None,&mut acquired));
            let post=stamp.finish();
            match opened{
                Ok(ledger)=>match post{Ok(())=>Ok(ledger),Err(error)=>{
                    // Registration really succeeded before its late refusal.
                    // Keep that actual table/key/FD graph in the failure stage.
                    acquired.completed=Some(ledger);Err(error)
                }},
                Err(error)=>finish(Err(error),post),
            }
        })();
        result.map_err(|first|UnixSqliteLedgerOpenFailure{deadline:None,first:Some(first),later:Vec::new(),acquired,
            actual_closed_descriptors:0,uncertain_close_attempts:0})
    }
    /// Actual same-registration facade selected before the first configuring SQL.
    fn open_service_connection(mut self)->Result<LinuxServiceTrafficSqlite,LinuxServiceTrafficSqlite> {
        let root=self.state.service.as_ref().ok_or_else(||refused("actual service traffic acquisition absent"))
            .and_then(|context|context.probe.root_budget());
        let mut stage=LinuxServiceTrafficSqlite{connection:None,ledger:None,open_failure:None,
            purpose:None,budget:root.as_ref().copied().unwrap_or_else(|_|crate::LinuxStorageCloseBudget::compatibility()),
            first:None,later:Vec::new(),actual_closed_descriptors:0,uncertain_close_attempts:0,
            observation:None,observed:false,duplicate:None,native_completed:false};
        let owner=self.service_owner.take();
        stage.ledger=Some(self);
        let result=(||->io::Result<()>{
            let _same_root=root?;
            let owner=owner.ok_or_else(||refused("same service traffic unique SQL owner absent"))?;
            let ledger=stage.ledger.as_ref().expect("same service traffic ledger");
            if ledger.state.read_only{return Err(refused("service traffic writable root authority required"))}
            match crate::linux_storage_service_sqlite::LinuxServiceSqliteConnection::open_existing_retaining(
                &ledger.state.main_path,ledger.name.to_str().map_err(io::Error::other)?,owner) {
                Ok(connection)=>stage.connection=Some(connection),
                Err(failure)=>{let(error,failure)=failure.into_error_pair();
                    let callbacks=ledger.state.service_errors.result();
                    stage.open_failure=Some(failure);return finish(Err(error),callbacks)}
            }
            stage.acquire_duplicate()?;
            stage.with_work(|connection|{
                connection.pragma_update(None,"locking_mode","EXCLUSIVE")?;
                connection.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_ATTACHED,0)?;
                Ok(())
            })
        })();
        match result{Ok(())=>Ok(stage),Err(error)=>{stage.note(error);Err(stage)}}
    }
}
