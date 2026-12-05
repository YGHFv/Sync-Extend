//! Failed native acquisition retains every returned original connection, VFS
//! and coordination loan. It has no pathname reopen or successful terminal.
use crate::{Journal, JournalError, Result, LinuxStorageJournalCloseFailure};
use sync_extend_platform_fs::{LinuxMetadataBudget, LinuxMetadataVfs,
    LinuxMetadataVfsCloseFailure, LinuxStorageCasCoordinationLoan,
    LinuxStorageCasCoordinationCloseFailure};

pub struct LinuxStorageJournalOpenFailure {
    budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    first: Option<JournalError>, later: Vec<JournalError>,
    connection: Option<rusqlite::Connection>, vfs: Option<LinuxMetadataVfs>,
    coordination: Option<LinuxStorageCasCoordinationLoan>, journal: Option<Journal>,
    journal_failure: Option<LinuxStorageJournalCloseFailure>,
    vfs_failure: Option<LinuxMetadataVfsCloseFailure>,
    coordination_failure: Option<LinuxStorageCasCoordinationCloseFailure>,
}
impl LinuxStorageJournalOpenFailure {
    pub fn before_acquisition(error:JournalError)->Self { let mut stage=Self::new();stage.note(error);stage }
    fn new() -> Self { Self { budget:sync_extend_platform_fs::LinuxStorageCloseBudget::compatibility(),first:None,later:Vec::new(),connection:None,vfs:None,
        coordination:None,journal:None,journal_failure:None,vfs_failure:None,coordination_failure:None } }
    fn note(&mut self,error:JournalError) { if self.first.is_none(){self.first=Some(error)}else{self.later.push(error)} }
    pub fn first_error(&self)->&JournalError { self.first.as_ref().expect("native acquisition first error") }
    pub fn later_errors(&self)->&[JournalError] { &self.later }
    pub fn has_retained_originals(&self)->bool { self.connection.is_some()||self.vfs.is_some()
        ||self.coordination.is_some()||self.journal.is_some()
        ||self.journal_failure.as_ref().is_some_and(LinuxStorageJournalCloseFailure::has_retained_originals)
        ||self.vfs_failure.as_ref().is_some_and(LinuxMetadataVfsCloseFailure::has_retained_originals)
        ||self.coordination_failure.as_ref().is_some_and(LinuxStorageCasCoordinationCloseFailure::has_retained_originals) }
    pub fn close_remaining(self)->Self { let budget=self.budget;self.close_remaining_with_budget(budget) }
    pub fn close_remaining_with_budget(mut self,parent:sync_extend_platform_fs::LinuxStorageCloseBudget)->Self {
        self.budget=self.budget.tighten(parent);
        macro_rules! deadline { () => { if self.budget.remaining().is_zero() {
            self.note(std::io::Error::new(std::io::ErrorKind::TimedOut,"Journal acquisition close parent deadline; same prefix retained").into());return self;
        } }; }
        deadline!();
        if let Some(failure)=self.journal_failure.take() {
            let (error,failure)=failure.close_remaining_with_budget(self.budget).into_error_pair();self.note(error);
            self.journal_failure=Some(failure);
            if self.journal_failure.as_ref().is_some_and(LinuxStorageJournalCloseFailure::has_retained_originals){return self}
        }else if let Some(journal)=self.journal.take(){
            if let Err(failure)=journal.close_storage_cas_callback_retaining_with_budget(self.budget){
                let(error,failure)=failure.into_error_pair();self.note(error);self.journal_failure=Some(failure);
                if self.journal_failure.as_ref().is_some_and(LinuxStorageJournalCloseFailure::has_retained_originals){return self}
            }
        }
        deadline!();
        if let Some(connection)=self.connection.take(){if let Err((connection,error))=connection.close(){
            self.connection=Some(connection);self.note(error.into());return self;
        }}
        deadline!();
        if let Some(failure)=self.vfs_failure.take(){
            let(error,failure)=failure.close_remaining_with_budget(self.budget).into_error_pair();self.note(error.into());self.vfs_failure=Some(failure);
        }else if let Some(vfs)=self.vfs.take(){if let Err(failure)=vfs.close_original_retaining_with_budget(self.budget){
            let(error,failure)=failure.into_error_pair();self.note(error.into());self.vfs_failure=Some(failure);
        }}
        if self.vfs_failure.as_ref().is_some_and(LinuxMetadataVfsCloseFailure::has_retained_originals){return self}
        deadline!();
        if let Some(failure)=self.coordination_failure.take(){
            let(error,failure)=failure.close_remaining_with_budget(self.budget).into_error_pair();self.note(error.into());self.coordination_failure=Some(failure);
        }else if let Some(original)=self.coordination.take(){if let Err(failure)=original.close_retaining_with_budget(self.budget){
            let(error,failure)=failure.into_error_pair();self.note(error.into());self.coordination_failure=Some(failure);
        }}
        self
    }
    pub fn into_error_pair(mut self)->(JournalError,Self){
        let first=self.first.take().expect("native acquisition first error");let later=std::mem::take(&mut self.later);
        let error=if later.is_empty(){first}else{JournalError::Terminal{first:Box::new(first),later}};
        let shared=std::sync::Arc::new(error);self.first=Some(JournalError::SharedOriginal(shared.clone()));
        (JournalError::SharedOriginal(shared),self)
    }
    pub fn retain_and_report(self)->JournalError{let(error,failure)=self.into_error_pair();let _=Box::leak(Box::new(failure));error}
}
impl std::fmt::Debug for LinuxStorageJournalOpenFailure {
    fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result { out.debug_struct("LinuxStorageJournalOpenFailure")
        .field("first",&self.first).field("later",&self.later).field("retained",&self.has_retained_originals()).finish() }
}
impl Drop for LinuxStorageJournalOpenFailure {fn drop(&mut self){
    if self.connection.is_some()||self.vfs.is_some()||self.coordination.is_some()||self.journal.is_some(){
        let _=Box::leak(Box::new((self.connection.take(),self.vfs.take(),self.coordination.take(),self.journal.take())));
    }
}}
impl Journal {
    pub fn open_linux_storage_retaining(budget:&LinuxMetadataBudget,maximum:usize,
        original:Option<LinuxStorageCasCoordinationLoan>)->std::result::Result<Self,LinuxStorageJournalOpenFailure>{
        let mut stage=LinuxStorageJournalOpenFailure::new();stage.coordination=original;
        let result=(||->Result<Self>{
            if budget.is_service_registered() {
                return Err(JournalError::Invariant("registered metadata requires sealed service SQLite opener"));
            }
            crate::storage_policy::validate(maximum)?;budget.verify()?;
            if let Some(original)=&stage.coordination{
                if !budget.is_storage_only(){return Err(JournalError::Invariant("storage-only original coordination required"))}
                original.verify()?;let receipt=budget.receipt()?;
                if receipt.parent!=original.parent_key()?||receipt.owner_generation!=original.owner_generation()?{
                    return Err(JournalError::Invariant("same actual metadata and CAS coordination required"));
                }
            }
            let mut exclusion=crate::unix_schema076_exclusion::Schema076Exclusion::pre_open(budget.database_path(),None,None)?;
            let configured=(||->Result<()>{
                stage.vfs=Some(budget.register_vfs()?);
                stage.connection=Some(rusqlite::Connection::open_with_flags_and_vfs(budget.database_path(),
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE|rusqlite::OpenFlags::SQLITE_OPEN_CREATE|rusqlite::OpenFlags::SQLITE_OPEN_FULL_MUTEX,
                    stage.vfs.as_ref().expect("same acquired VFS").name())?);
                let connection=stage.connection.as_ref().expect("same original connection");
                exclusion.complete_after_open(connection)?;
                connection.pragma_update(None,"temp_store","MEMORY")?;
                connection.pragma_update(None,"mmap_size",0)?;
                connection.pragma_update(None,"cache_size",-4096)?;
                if budget.is_storage_only(){connection.pragma_update(None,"cache_spill",false)?;connection.pragma_update(None,"auto_vacuum",0)?;}
                stage.vfs.as_ref().expect("same acquired VFS").verify()?;
                stage.journal=Some(Self::initialize_connection_in_place(budget.database_path(),maximum,&mut stage.connection,&mut stage.vfs,false)?);
                let journal=stage.journal.as_mut().expect("same initialized original journal");
                journal.original_linux_cas_coordination=stage.coordination.take();
                if journal.original_linux_cas_coordination.is_some(){journal.linux_storage_cas_coordination_key()?.ok_or(JournalError::Invariant("original coordination binding absent"))?;}
                Ok(())
            })();
            exclusion.finish(configured)?;
            Ok(stage.journal.take().expect("same completed Journal acquisition"))
        })();
        match result {Ok(journal)=>Ok(journal),Err(error)=>{stage.note(error);Err(stage)}}
    }
}
