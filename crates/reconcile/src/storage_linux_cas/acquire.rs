//! Exact callback Journals remain callable even before a CAS wrapper exists.
use super::*;
use sync_extend_journal::{LinuxStorageJournalOpenFailure, LinuxStorageJournalCloseFailure};
pub(crate) struct StorageCasAcquireFailure {
    budget:sync_extend_platform_fs::LinuxStorageCloseBudget,
    first:Option<ReconcileError>,later:Vec<ReconcileError>,owner:Option<Arc<LinuxStorageOwner>>,
    callbacks:Vec<Journal>,slots:Vec<Arc<Mutex<Option<Journal>>>>,
    opening:Option<LinuxStorageJournalOpenFailure>,closing:Vec<LinuxStorageJournalCloseFailure>,
}
impl StorageCasAcquireFailure{
    fn new(owner:Arc<LinuxStorageOwner>)->Self{let budget=owner.node_close_budget();Self{budget,first:None,later:Vec::new(),owner:Some(owner),callbacks:Vec::new(),slots:Vec::new(),opening:None,closing:Vec::new()}}
    fn note(&mut self,error:ReconcileError){if self.first.is_none(){self.first=Some(error)}else{self.later.push(error)}}
    pub(crate) fn has_retained_originals(&self)->bool{self.owner.is_some()||!self.callbacks.is_empty()
        ||self.slots.iter().any(|slot|slot.lock().map(|slot|slot.is_some()).unwrap_or(true))
        ||self.opening.as_ref().is_some_and(LinuxStorageJournalOpenFailure::has_retained_originals)
        ||self.closing.iter().any(LinuxStorageJournalCloseFailure::has_retained_originals)}
    pub(crate) fn close_remaining(self)->Self { let budget=self.budget;self.close_remaining_with_budget(budget) }
    pub(crate) fn close_remaining_with_budget(mut self,parent:sync_extend_platform_fs::LinuxStorageCloseBudget)->Self {
        self.budget=self.budget.tighten(parent);
        if self.budget.remaining().is_zero() { self.note(io::Error::new(io::ErrorKind::TimedOut,"CAS acquisition callback close deadline").into());return self; }
        if let Some(failure)=self.opening.take(){let(error,failure)=failure.close_remaining_with_budget(self.budget).into_error_pair();self.note(error.into());self.opening=Some(failure);}
        if self.opening.as_ref().is_some_and(LinuxStorageJournalOpenFailure::has_retained_originals){return self}
        for failure in std::mem::take(&mut self.closing){let(error,failure)=failure.close_remaining_with_budget(self.budget).into_error_pair();self.note(error.into());self.closing.push(failure);}
        let mut poisoned=false;
        for slot in &self.slots{match slot.lock(){Ok(mut slot)=>{if let Some(journal)=slot.take(){self.callbacks.push(journal)}},Err(_)=>{poisoned=true}}}
        if poisoned{self.note(ReconcileError::Invariant("original CAS acquisition callback mutex poisoned"));return self}
        while !self.callbacks.is_empty(){
            if self.budget.remaining().is_zero() { self.note(io::Error::new(io::ErrorKind::TimedOut,"CAS acquisition callback close deadline").into());return self; }
            let journal=self.callbacks.remove(0);
            if let Err(failure)=journal.close_storage_cas_callback_retaining_with_budget(self.budget){
            let(error,failure)=failure.into_error_pair();self.note(error.into());self.closing.push(failure);
        }}
        if self.closing.iter().any(LinuxStorageJournalCloseFailure::has_retained_originals){return self}
        self.owner=None;self
    }
    pub(crate) fn into_error_pair(mut self)->(ReconcileError,Self){
        let first=self.first.take().expect("CAS acquisition first error");let later=std::mem::take(&mut self.later);
        let error=if later.is_empty(){first}else{ReconcileError::Terminal{first:Box::new(first),later}};
        let shared=Arc::new(error);self.first=Some(ReconcileError::SharedStorageClose(shared.clone()));
        (ReconcileError::SharedStorageClose(shared),self)
    }
}
impl std::fmt::Debug for StorageCasAcquireFailure{fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
    out.debug_struct("StorageCasAcquireFailure").field("first",&self.first).field("later",&self.later).field("retained",&self.has_retained_originals()).finish()
}}
impl Drop for StorageCasAcquireFailure{fn drop(&mut self){if self.has_retained_originals(){
    let _=Box::leak(Box::new((self.owner.take(),std::mem::take(&mut self.callbacks),std::mem::take(&mut self.slots))));
}}}
impl StorageCas{
    pub(crate) fn acquire_retaining(owner:Arc<LinuxStorageOwner>,data_dir:&Path)->std::result::Result<Self,StorageCasAcquireFailure>{
        let mut stage=StorageCasAcquireFailure::new(owner);
        let result=(||->crate::Result<Self>{
            stage.owner.as_ref().expect("same owner").verify()?;
            for _ in 0..2{
                match stage.owner.as_ref().expect("same owner").open_journal_retaining(){
                    Ok(journal)=>stage.callbacks.push(journal),
                    Err(failure)=>{let(error,failure)=failure.into_error_pair();stage.opening=Some(failure);return Err(error.into())}
                }
            }
            let session_journal=stage.callbacks.pop().expect("actual session callback Journal");
            let access_journal=stage.callbacks.pop().expect("actual access callback Journal");
            if stage.owner.as_ref().expect("same owner").has_inside_cas(){return Ok(Self::Inside(LinuxManagedStorageCas{
                access_journal:Some(access_journal),session_journal:Some(session_journal),owner:stage.owner.take().expect("same original owner"),
            }))}
            let access=Arc::new(Mutex::new(Some(access_journal)));let session=Arc::new(Mutex::new(Some(session_journal)));
            stage.slots=vec![access.clone(),session.clone()];
            let access_callback=access.clone();let session_callback=session.clone();
            let close_tracker=sync_extend_journal::LinuxCasAccessCloseTracker::new();
            let access_close_tracker=close_tracker.clone();let session_close_tracker=close_tracker.clone();
            let cas=Cas::open_session_coordinated(&data_dir.join("cas"),move|id|{
                let original=access_callback.lock().map_err(|_|"original CAS access mutex poisoned".to_string())?;
                original.as_ref().ok_or_else(||"original CAS access callback closed".to_string())?
                    .acquire_cas_access(id).and_then(|mut guard|{guard.track_linux_storage_close(&access_close_tracker)?;Ok(guard)})
                    .map(|guard|->Box<dyn Send>{Box::new(guard)}).map_err(|error|error.to_string())
            },move||{
                let original=session_callback.lock().map_err(|_|"original CAS session mutex poisoned".to_string())?;
                original.as_ref().ok_or_else(||"original CAS session callback closed".to_string())?
                    .acquire_cas_session().and_then(|mut guard|{guard.track_linux_storage_close(&session_close_tracker)?;Ok(guard)})
                    .map(|guard|->Box<dyn Send>{Box::new(crate::SessionGuard{_guard:guard})}).map_err(|error|error.to_string())
            })?;
            stage.slots.clear();stage.owner=None;
            Ok(Self::Ordinary(OrdinaryStorageCas{cas,access,session,close_tracker}))
        })();
        match result{Ok(cas)=>Ok(cas),Err(error)=>{stage.note(error);Err(stage)}}
    }
}
