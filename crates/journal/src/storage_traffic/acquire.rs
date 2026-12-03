//! Native traffic acquisition never drops an already returned child on error.
use super::*;
impl StorageTrafficLedgerCloseFailure {
    fn acquiring(max_file_bytes:u64)->Self{Self{budget:sync_extend_platform_fs::LinuxStorageCloseBudget::compatibility(),first:None,later:Vec::new(),connection:None,file:None,max_file_bytes,
        ledger_failure:None,ledger_acquisition:None,ledger_closed:None,duplicate_closed:None,native_failure:None}}
    fn take_native(&mut self,native:guard::NativeTrafficFiles){self.connection=Some(native.connection);self.file=Some(native.file);}
}
impl StorageTrafficLedger {
    pub fn open_linux_retaining(path:&Path,config:&StorageNodeConfig,device:&DeviceId,create:bool)
        ->std::result::Result<Self,StorageTrafficLedgerCloseFailure>{
        Self::open_linux_retaining_with_budget(path,config,device,create,sync_extend_platform_fs::LinuxStorageCloseBudget::compatibility())
    }
    pub fn open_linux_retaining_with_budget(path:&Path,config:&StorageNodeConfig,device:&DeviceId,create:bool,
        budget:sync_extend_platform_fs::LinuxStorageCloseBudget)->std::result::Result<Self,StorageTrafficLedgerCloseFailure>{
        let mut stage=StorageTrafficLedgerCloseFailure::acquiring(0);stage.budget=budget;
        let mut native=None;
        let result=crate::JournalBackupImage::with_original_inspection_deadline(budget.deadline(),||->Result<Self>{
            if budget.remaining().is_zero(){return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"Storage traffic acquisition parent deadline; originals retained").into());}
            config.validate()?;guard::require_path(path,config,create,false)?;
            stage.max_file_bytes=guard::max_file_bytes(config)?;
            let backend=match sync_extend_platform_fs::UnixSqliteLedger::open_storage_traffic_retaining(path,stage.max_file_bytes,create){
                Ok(backend)=>backend,Err(failure)=>{let(error,failure)=failure.into_error_pair();stage.ledger_acquisition=Some(failure);return Err(error.into())}
            };
            match backend.open_connection_retaining(){
                Ok(connection)=>stage.connection=Some(connection),
                Err(failure)=>{let(error,failure)=failure.into_error_pair();stage.ledger_failure=Some(failure);return Err(error.into())}
            }
            stage.file=Some(stage.connection.as_ref().expect("same original traffic connection").duplicate_original_main()?);
            Self::verify_file(stage.file.as_ref().expect("same actual duplicate"),path,stage.max_file_bytes)?;
            native=Some(guard::NativeTrafficFiles{connection:stage.connection.take().expect("actual traffic connection"),file:stage.file.take().expect("actual duplicate")});
            Self::configure_native(path,config,device,create,false,&mut native)
        });
        let error=match result{
            Ok(result)=>match crate::JournalBackupImage::with_original_inspection_deadline(budget.deadline(),||->Result<_>{
                let audit=result.audit(config,device)?;
                if budget.remaining().is_zero(){return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"Storage traffic acquisition deadline before success; originals retained").into());}
                Ok(audit)
            }){Ok(_)=>return Ok(result),Err(error)=>{
                let Self{connection,file,max_file_bytes,..}=result;
                stage.connection=Some(connection);stage.file=Some(file);stage.max_file_bytes=max_file_bytes;error
            }},
            Err(error)=>error,
        };
        if let Some(native)=native.take(){stage.take_native(native)}
        stage.note(error);Err(stage)
    }
}
