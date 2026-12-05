//! Actual durable page admission carrying its original traffic actor.
use super::*;
use sync_extend_platform_fs::LinuxStorageServiceProbe;

/// No public constructor, Clone, actor extraction, or caller-supplied graph.
/// Minted only after actual traffic SQL commit and successful Work postchecks.
pub struct LinuxServiceTrafficPageAdmission {
    actor:Option<LinuxServiceTrafficActor>,
    graph:LinuxStorageServiceProbe,
    config:StorageNodeConfig,
    fingerprint:ContentId,
    receiver:DeviceId,
    page_id:ContentId,
    envelope:ForwardedPageEnvelope,
    committed:bool,
}
impl LinuxServiceTrafficPageAdmission {
    pub(super) fn mint(actor:LinuxServiceTrafficActor,graph:LinuxStorageServiceProbe,
        config:StorageNodeConfig,fingerprint:ContentId,receiver:DeviceId,
        page_id:ContentId,envelope:ForwardedPageEnvelope)->Self{
        Self{actor:Some(actor),graph,config,fingerprint,receiver,page_id,envelope,committed:true}
    }
    pub(crate) fn envelope(&self)->&ForwardedPageEnvelope{&self.envelope}
    pub(crate) fn committed(&self)->bool{self.committed}
    pub(crate) fn verify_for_metadata(&self,graph:&LinuxStorageServiceProbe,
        config:&StorageNodeConfig,device:&DeviceId)->Result<()> {
        if !self.graph.same_graph(graph)||self.config!=*config||self.receiver!=*device
            ||self.fingerprint!=config.fingerprint()? {
            return Err(JournalError::Invariant("traffic admission same invocation/config/receiver differs"));
        }
        let actor=self.actor.as_ref().ok_or(JournalError::Invariant("actual admitted traffic actor absent"))?;
        actor.verify_admitted_page(&self.graph,&self.config,&self.receiver,&self.envelope,&self.page_id)?;
        Ok(())
    }
    pub(crate) fn into_actor(mut self)->LinuxServiceTrafficActor{
        self.actor.take().expect("actual admitted traffic actor")
    }
    /// Read-only failure-state query; it does not release or mint admission.
    pub fn has_retained_originals(&self)->bool{
        self.actor.as_ref().is_some_and(LinuxServiceTrafficActor::has_retained_originals)
    }
    /// Only actual original traffic close; not a whole-node close witness.
    pub fn close_retaining(mut self,parent:sync_extend_platform_fs::LinuxStorageCloseBudget)
        ->std::result::Result<sync_extend_platform_fs::LinuxServiceTrafficClosed,LinuxServiceTrafficPreparationFailure>{
        self.actor.take().expect("actual admitted traffic actor").close_with_inventory_retaining(parent)
    }
}
