//! One actual dup of this registration's main description. No raw export.
use super::*;

pub(super) struct NativeDuplicate {
    original:Option<File>,
    expected:UnixFileKey,
    maximum:u64,
    context:ServiceAcquisition,
    purpose:Option<ServiceNativeClosePurpose>,
    observation:Option<UnixSqliteLedgerFileObservation>,
    synced:bool,
    unlocked:bool,
    actual_closed:bool,
    uncertain:bool,
}
pub(super) struct DuplicateStep {
    pub(super) errors:Vec<io::Error>,
    pub(super) actual_closed:usize,
    pub(super) uncertain:usize,
}
impl NativeDuplicate {
    /// Infallible custody transfer immediately after actual try_clone. The key
    /// came from the retained registration slot before that syscall.
    pub(super) fn acquired(original:File,expected:UnixFileKey,maximum:u64,
        context:ServiceAcquisition)->Self{
        Self{original:Some(original),expected,maximum,context,purpose:None,
            observation:None,synced:false,unlocked:false,actual_closed:false,uncertain:false}
    }
    pub(super) fn retained(&self)->bool{self.original.is_some()||self.uncertain}
    pub(super) fn actual_closed(&self)->bool{self.actual_closed}
    pub(super) fn observation(&self)->Option<&UnixSqliteLedgerFileObservation>{self.observation.as_ref()}
    pub(super) fn verify_original(&self)->io::Result<UnixSqliteLedgerFileObservation>{
        self.context.owner.verify()?;
        let file=self.original.as_ref().ok_or_else(||refused("same traffic duplicate original unavailable"))?;
        let metadata=file.metadata()?;
        // SAFETY: geteuid has no pointer arguments or preconditions.
        if !metadata.is_file()||metadata.uid()!=unsafe{libc::geteuid()}
            ||metadata.mode()&0o077!=0||metadata.nlink()!=1
            ||identity(file)?!=self.expected||metadata.len()>self.maximum{
            return Err(refused("same traffic duplicate identity or bounds changed"))
        }
        let observed=UnixSqliteLedgerFileObservation{class:"duplicate_main",identity:self.expected,
            actual_file_bytes:metadata.len(),allocated_bytes:metadata.blocks().checked_mul(512)
                .ok_or_else(||refused("traffic duplicate allocation count overflow"))?,capacity_bytes:self.maximum};
        self.context.owner.verify()?;
        Ok(observed)
    }
    pub(super) fn tighten_root(&self,budget:crate::LinuxStorageCloseBudget)->io::Result<()>{
        self.context.probe.tighten_root(budget)
    }
    fn begin(&self,budget:crate::LinuxStorageCloseBudget)->io::Result<crate::LinuxStorageServiceStamp>{
        self.context.probe.tighten_root(budget)?;
        let stamp=self.purpose.as_ref().ok_or_else(||refused("same duplicate first cleanup purpose absent"))?.begin()?;
        match self.verify_original(){
            Ok(_)=>Ok(stamp),Err(error)=>finish(Err(error),stamp.finish()),
        }
    }
    pub(super) fn close_step(&mut self,purpose:&ServiceNativeClosePurpose,
        budget:crate::LinuxStorageCloseBudget)->DuplicateStep{
        let mut step=DuplicateStep{errors:Vec::new(),actual_closed:0,uncertain:0};
        if self.actual_closed||self.uncertain{return step}
        // Copy authority only, never a descriptor. Once fixed, never recapture
        // a later phase after any native effect or partial terminal.
        if self.purpose.is_none(){self.purpose=Some(purpose.clone())}
        if self.observation.is_none(){
            let stamp=match self.begin(budget){Ok(stamp)=>stamp,Err(error)=>{step.errors.push(error);return step}};
            let observed=self.verify_original();
            if let Ok(observation)=&observed{self.observation=Some(observation.clone())}
            if let Err(error)=finish(observed.map(|_|()),stamp.finish()){step.errors.push(error);return step}
        }
        if !self.synced{
            let stamp=match self.begin(budget){Ok(stamp)=>stamp,Err(error)=>{step.errors.push(error);return step}};
            let synced=self.original.as_ref().expect("retained duplicate").sync_all();
            if synced.is_ok(){self.synced=true}
            if let Err(error)=finish(synced,stamp.finish()){step.errors.push(error);return step}
        }
        if !self.unlocked{
            let stamp=match self.begin(budget){Ok(stamp)=>stamp,Err(error)=>{step.errors.push(error);return step}};
            // SAFETY: only this owned duplicate; SQL and original VFS FDs
            // have actually ended before the parent admits this step.
            let unlocked=if unsafe{libc::flock(self.original.as_ref().expect("retained duplicate").as_raw_fd(),libc::LOCK_UN)}==0{
                Ok(())}else{Err(io::Error::last_os_error())};
            if unlocked.is_ok(){self.unlocked=true}
            if let Err(error)=finish(unlocked,stamp.finish()){step.errors.push(error);return step}
        }
        let stamp=match self.begin(budget){Ok(stamp)=>stamp,Err(error)=>{step.errors.push(error);return step}};
        let mut close=crate::UnixOriginalCloseAttempt::new();
        close.close_file(self.original.take().expect("same owned duplicate consumed once"));
        let result=match close.finish(){
            Ok(closed)=>{step.actual_closed=closed.actual_closed_descriptors();self.actual_closed=true;Ok(())},
            Err(failure)=>{
                step.actual_closed=failure.actual_closed_descriptors;
                step.uncertain=failure.uncertain_close_attempts;self.uncertain=step.uncertain!=0;
                // No parent resources in this attempt; preserve its real
                // typed errors/counts, never retry the consumed integer.
                Err(failure.retain_and_report())
            }
        };
        if let Err(error)=finish(result,stamp.finish()){step.errors.push(error)}
        step
    }
}
impl Drop for NativeDuplicate{
    fn drop(&mut self){if let Some(original)=self.original.take(){let _=Box::leak(Box::new(original));}}
}
