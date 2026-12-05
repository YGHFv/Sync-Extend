//! Actual service-registered traffic preparation, never a legacy ledger loan.
//! Concrete traffic business actors must be selected separately before a node.
use super::*;
use sync_extend_platform_fs::{LinuxNamespaceCapability,LinuxServiceTrafficSqlite,
    LinuxStorageCloseBudget,UnixSqliteLedger,LinuxServiceTrafficOpenFailure,LinuxServiceTrafficClosed};

pub struct LinuxServiceTrafficPreparation {
    budget:Option<LinuxStorageCloseBudget>,
    pub(super) original:Option<LinuxServiceTrafficSqlite>,
    pub(super) configuration:Option<TrafficConfiguration>,
    configuration_attempted:bool,
    pub(super) binding:Option<(StorageNodeConfig,DeviceId)>,
}
pub struct LinuxServiceTrafficPreparationFailure {
    first:Option<JournalError>,
    later:Vec<JournalError>,
    preparation:LinuxServiceTrafficPreparation,
    acquisition:Option<LinuxServiceTrafficOpenFailure>,
    closed:Option<LinuxServiceTrafficClosed>,
}
impl LinuxServiceTrafficPreparation {
    fn empty()->Self{
        Self{budget:None,original:None,configuration:None,configuration_attempted:false,binding:None}
    }
    pub fn is_configured(&self)->bool{self.configuration.is_some()}
    // Configuration can commit its create transaction before a later refusal.
    // This is conservative, not evidence that such a commit actually happened.
    pub fn configuration_may_have_committed(&self)->bool{self.configuration_attempted}
    pub fn has_retained_originals(&self)->bool{
        self.original.as_ref().is_some_and(LinuxServiceTrafficSqlite::has_retained_originals)
    }
    pub fn close_retaining(self,parent:LinuxStorageCloseBudget)
        ->std::result::Result<(),LinuxServiceTrafficPreparationFailure>{
        self.close_with_inventory_retaining(parent).map(|_|())
    }
    pub fn close_with_inventory_retaining(self,parent:LinuxStorageCloseBudget)
        ->std::result::Result<LinuxServiceTrafficClosed,LinuxServiceTrafficPreparationFailure>{
        let mut terminal=LinuxServiceTrafficPreparationFailure{
            first:None,later:Vec::new(),preparation:self,acquisition:None,closed:None};
        terminal.advance(parent);
        if terminal.first.is_none()&&!terminal.has_retained_originals(){
            if let Some(closed)=terminal.closed.take(){return Ok(closed)}
            terminal.note(JournalError::Invariant("actual traffic native close inventory absent"));
        }
        Err(terminal)
    }
}
impl LinuxServiceTrafficPreparationFailure {
    pub(super) fn actor_admission_failure(preparation:LinuxServiceTrafficPreparation,error:JournalError)->Self{
        Self{first:Some(error),later:Vec::new(),preparation,acquisition:None,closed:None}
    }
    fn note(&mut self,error:JournalError){
        if self.first.is_none(){self.first=Some(error)}else{self.later.push(error)}
    }
    pub fn first_error(&self)->&JournalError{self.first.as_ref().expect("actual traffic preparation error")}
    pub fn later_errors(&self)->&[JournalError]{&self.later}
    pub fn configuration_may_have_committed(&self)->bool{
        self.preparation.configuration_may_have_committed()
    }
    pub fn actual_closed_inventory(&self)->Option<&LinuxServiceTrafficClosed>{self.closed.as_ref()}
    /// Transfer only the native terminal actually returned by the same close
    /// path; an absent value remains an incomplete close prefix.
    pub fn take_actual_closed_inventory(&mut self)->Option<LinuxServiceTrafficClosed>{self.closed.take()}
    pub fn actual_partial_close_observation(&self)
        ->Option<sync_extend_platform_fs::LinuxServiceTrafficCloseObservation>{
        self.preparation.original.as_ref().map(LinuxServiceTrafficSqlite::close_observation)
    }
    pub fn has_retained_originals(&self)->bool{
        self.preparation.has_retained_originals()
            ||self.acquisition.as_ref().is_some_and(LinuxServiceTrafficOpenFailure::has_retained_originals)
    }
    fn advance(&mut self,parent:LinuxStorageCloseBudget){
        let Some(budget)=self.preparation.budget.as_mut() else{return};
        *budget=budget.tighten(parent);
        let budget=*budget;
        if budget.remaining().is_zero(){self.note(std::io::Error::new(std::io::ErrorKind::TimedOut,
            "same traffic preparation root exhausted; originals retained").into());return}
        self.preparation.configuration.take();
        if let Some(acquisition)=self.acquisition.take(){
            let(error,acquisition)=acquisition.close_remaining_with_budget(budget).into_error_pair();
            let retained=acquisition.has_retained_originals();
            self.note(error.into());self.acquisition=Some(acquisition);
            if retained{return}
        }
        if let Some(original)=self.preparation.original.take(){
            match original.close_with_inventory_retaining(budget){
                Ok(closed)=>{self.closed=Some(closed)},
                Err(original)=>{
                    let(error,original)=original.into_error_pair();self.note(error.into());
                    self.preparation.original=Some(original);
                }
            }
        }
    }
    pub fn close_remaining_with_budget(mut self,parent:LinuxStorageCloseBudget)->Self{
        self.advance(parent);self
    }
    pub fn into_error_pair(mut self)->(JournalError,Self){
        let first=self.first.take().expect("same traffic preparation first error");
        let later=std::mem::take(&mut self.later);
        let error=if later.is_empty(){first}else{JournalError::Terminal{first:Box::new(first),later}};
        let shared=Arc::new(error);
        self.first=Some(JournalError::SharedOriginal(shared.clone()));
        (JournalError::SharedOriginal(shared),self)
    }
}
impl std::fmt::Debug for LinuxServiceTrafficPreparationFailure{
    fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        out.debug_struct("LinuxServiceTrafficPreparationFailure").field("first",&self.first)
            .field("later",&self.later).field("retained",&self.has_retained_originals())
            .field("configuration_may_have_committed",&self.configuration_may_have_committed()).finish()
    }
}
impl StorageTrafficLedger {
    /// Select only the actual namespace's pre-acquisition invocation probe.
    /// There is no legacy LedgerConnection conversion or raw async loan.
    pub fn prepare_linux_service_traffic_retaining(owner:Arc<LinuxNamespaceCapability>,
        config:&StorageNodeConfig,device:&DeviceId,create:bool,
    )->std::result::Result<LinuxServiceTrafficPreparation,LinuxServiceTrafficPreparationFailure>{
        let mut stage=LinuxServiceTrafficPreparationFailure{
            first:None,later:Vec::new(),preparation:LinuxServiceTrafficPreparation::empty(),acquisition:None,closed:None};
        let result=(||->Result<()>{
            let probe=owner.service_probe().ok_or(JournalError::Invariant("actual traffic service namespace required"))?;
            let root=probe.root_budget()?;
            stage.preparation.budget=Some(root);
            // Even early config/path admission is an actual Work unit. Every
            // normal error completes its stamp; panic remains abandoned.
            let stamp=probe.begin(sync_extend_platform_fs::LinuxStorageServicePhase::Work)?;
            let prepared=(||->Result<()>{
                owner.verify()?;
                config.validate()?;
                let path=config.data_dir.join(guard::FILE_NAME);
                guard::require_path(&path,config,create,false)?;
                let original=match UnixSqliteLedger::prepare_storage_traffic_service_retaining(
                    owner,&path,guard::max_file_bytes(config)?,create){
                    Ok(original)=>original,
                    Err(acquisition)=>{let(error,acquisition)=acquisition.into_error_pair();
                        stage.acquisition=Some(acquisition);return Err(error.into())}
                };
                stage.preparation.original=Some(original);
                stage.preparation.configuration_attempted=true;
                let original=stage.preparation.original.as_mut().expect("same prepared traffic SQL");
                let fields=original.with_work_loan(|view|Self::configure_fields(config,device,create,false,view)
                    .map_err(std::io::Error::other))?;
                stage.preparation.configuration=Some(fields);
                let fields=stage.preparation.configuration.as_ref().expect("same traffic gates");
                original.with_work_io(|connection|{
                    let verify=||original.verify_work().map_err(JournalError::from);
                    image::TrafficRead::service(connection,&fields.query_budget,&verify).audit(config,device)
                        .map(|_|()).map_err(std::io::Error::other)
                })?;
                stage.preparation.binding=Some((config.clone(),device.clone()));
                Ok(())
            })();
            let post=stamp.finish().map_err(JournalError::from);
            match(prepared,post){
                (Ok(()),Ok(()))=>Ok(()),
                (Err(first),Err(later))=>Err(JournalError::Terminal{first:Box::new(first),later:vec![later]}),
                (Err(error),_)|(_,Err(error))=>Err(error),
            }
        })();
        match result{Ok(())=>Ok(stage.preparation),Err(error)=>{stage.note(error);Err(stage)}}
    }
}
