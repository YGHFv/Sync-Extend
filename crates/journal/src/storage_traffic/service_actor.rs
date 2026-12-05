//! Synchronous owned business surface for one exact service traffic registration.
//! No raw/Deref/async Connection loan; errors retain the same actor for close.
use super::*;
use super::operations::{CommitFacts,TrafficOperations};
use sync_extend_platform_fs::LinuxStorageCloseBudget;

pub struct LinuxServiceTrafficActor { preparation:LinuxServiceTrafficPreparation }
pub struct LinuxServiceTrafficOperation<T> {
    pub value:T,
    pub committed:bool,
    pub may_have_committed:bool,
}
pub struct LinuxServiceTrafficActorFailure {
    first:Option<JournalError>,
    later:Vec<JournalError>,
    actor:Option<LinuxServiceTrafficActor>,
    closing:Option<LinuxServiceTrafficPreparationFailure>,
    committed:bool,
    may_have_committed:bool,
    reference:Option<StorageCoverageReferenceRecord>,
    closed:Option<sync_extend_platform_fs::LinuxServiceTrafficClosed>,
}
impl LinuxServiceTrafficPreparation {
    /// Consume the configured exact owner; do not accept a new caller policy,
    /// device, connection, gate or path at the Business boundary.
    pub fn into_actor(self)->std::result::Result<LinuxServiceTrafficActor,LinuxServiceTrafficPreparationFailure>{
        if self.is_configured()&&self.binding.is_some()&&self.original.is_some(){
            Ok(LinuxServiceTrafficActor{preparation:self})
        }else{
            Err(LinuxServiceTrafficPreparationFailure::actor_admission_failure(self,
                JournalError::Invariant("configured exact service traffic preparation required")))
        }
    }
}
impl LinuxServiceTrafficActor {
    /// Whole-page preflight before acquisition, repeated by the actual actor.
    /// This verifies provenance/approval only and never mints an admission.
    pub fn validate_content_free_page(config: &StorageNodeConfig, device: &DeviceId,
        envelope: &ForwardedPageEnvelope) -> Result<()> {
        envelope.signed_page.page.validate()
            .map_err(|_| JournalError::Invariant("content-free page shape/bounds"))?;
        if envelope.signed_page.page.operations.iter().any(|signed| matches!(
            &signed.operation.payload.change, sync_extend_core_model::Change::Put { entry }
                if entry.content.is_some())) {
            return Err(JournalError::Io(std::io::Error::new(std::io::ErrorKind::Unsupported,
                "content page requires actual CAS/reference custody")));
        }
        StorageTrafficLedger::approved_envelope(config, device, envelope)?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map_err(std::io::Error::other)?.as_millis();
        let now = u64::try_from(now).map_err(|_| JournalError::Invariant("page observed time overflow"))?;
        config.admits(&envelope.origin.device_id, &envelope.forwarder.device_id, now)?;
        Ok(())
    }
    /// Verify the exact configured actor against the owning invocation.
    /// Only a match result crosses the crate boundary; the actor's graph,
    /// connection, and configuration remain owned and unextractable.
    pub fn verify_service_registration_work(
        &self,
        graph: &sync_extend_platform_fs::LinuxStorageServiceProbe,
        config: &StorageNodeConfig,
        device: &DeviceId,
    ) -> std::result::Result<(), JournalError> {
        let (actual_config, actual_device) = self.preparation.binding.as_ref()
            .ok_or(JournalError::Invariant("traffic service binding absent"))?;
        let actual_graph = self.service_graph_identity_work()?;
        if !actual_graph.same_graph(graph) || actual_config != config || actual_device != device {
            return Err(JournalError::Invariant(
                "traffic actor registration/config/device differs from service invocation",
            ));
        }
        Ok(())
    }
    /// Exact SQL/native registration identity for crate-private node pairing.
    /// No path, serialized key, or copied probe is accepted as a substitute.
    pub(crate) fn service_graph_identity_work(&self)
        ->std::result::Result<sync_extend_platform_fs::LinuxStorageServiceProbe,JournalError>{
        self.preparation.original.as_ref()
            .ok_or(JournalError::Invariant("traffic service SQL original absent"))?
            .service_graph_identity_work().map_err(JournalError::from)
    }
    fn admission_refused(self,first:JournalError)->LinuxServiceTrafficActorFailure{
        LinuxServiceTrafficActorFailure{first:Some(first),later:Vec::new(),actor:Some(self),closing:None,
            committed:false,may_have_committed:false,reference:None,closed:None}
    }
    pub(crate) fn has_retained_originals(&self)->bool{self.preparation.has_retained_originals()}
    pub(crate) fn verify_admitted_page(&self,graph:&sync_extend_platform_fs::LinuxStorageServiceProbe,
        config:&StorageNodeConfig,device:&DeviceId,envelope:&ForwardedPageEnvelope,id:&ContentId)->Result<()> {
        let binding=self.preparation.binding.as_ref().ok_or(JournalError::Invariant("admitted traffic binding absent"))?;
        let original=self.preparation.original.as_ref().ok_or(JournalError::Invariant("admitted traffic original absent"))?;
        let actual=original.service_graph_identity_work()?;
        if !actual.same_graph(graph)||binding!=&(config.clone(),device.clone())
            ||envelope.signed_page.page.storage_id().map_err(|_|JournalError::Invariant("admitted page identity"))?!=*id {
            return Err(JournalError::Invariant("admitted traffic actual owner/config/page differs"));
        }
        StorageTrafficLedger::approved_envelope(config,device,envelope)
    }
    /// Reject the whole content-bearing page before retain_page effects. The
    /// successful receipt owns this original actor until metadata returns it.
    pub fn retain_content_free_page(self,envelope:ForwardedPageEnvelope)
        ->std::result::Result<super::LinuxServiceTrafficPageAdmission,LinuxServiceTrafficActorFailure>{
        let setup=(||->Result<_>{
            let(config,device)=self.preparation.binding.as_ref().ok_or(JournalError::Invariant("traffic admission binding absent"))?;
            Self::validate_content_free_page(config,device,&envelope)?;
            let fingerprint=config.fingerprint()?;
            let graph=self.preparation.original.as_ref().ok_or(JournalError::Invariant("traffic admission original absent"))?
                .service_graph_identity_work()?;
            Ok((config.clone(),fingerprint,device.clone(),graph))
        })();
        let(config,fingerprint,device,graph)=match setup{Ok(value)=>value,Err(error)=>return Err(self.admission_refused(error))};
        // All fallible identity preparation precedes commit. run cannot return
        // Ok before the actual transaction and mandatory native/Work postchecks.
        let(actor,operation)=self.run(|operations,config,device|{
            let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .map_err(std::io::Error::other)?.as_millis();
            let at=u64::try_from(now).map_err(|_|JournalError::Invariant("traffic page observed time overflow"))?;
            operations.retain_page(config,device,&envelope,at)
        })?;
        if !operation.committed||operation.may_have_committed {
            return Err(LinuxServiceTrafficActorFailure{first:Some(JournalError::Invariant("actual traffic admission commit missing")),
                later:Vec::new(),actor:Some(actor),closing:None,committed:operation.committed,
                may_have_committed:operation.may_have_committed,reference:None,closed:None});
        }
        Ok(super::admission::LinuxServiceTrafficPageAdmission::mint(actor,graph,config,fingerprint,
            device,operation.value,envelope))
    }
    // This closure is private. Only the explicit typed methods below can
    // select application SQL, and R cannot borrow the Connection loan.
    fn run<R>(self,operation:impl FnOnce(&TrafficOperations<'_>,&StorageNodeConfig,&DeviceId)->Result<R>)
        ->std::result::Result<(Self,LinuxServiceTrafficOperation<R>),LinuxServiceTrafficActorFailure>{
        let facts=CommitFacts::default();
        let result=(||->Result<R>{
            let (config,device)=self.preparation.binding.as_ref()
                .ok_or(JournalError::Invariant("same service traffic binding absent"))?;
            let fields=self.preparation.configuration.as_ref()
                .ok_or(JournalError::Invariant("same service traffic gates absent"))?;
            let original=self.preparation.original.as_ref()
                .ok_or(JournalError::Invariant("same service traffic original absent"))?;
            original.with_work_io(|connection|{
                let verify=||original.verify_work().map_err(JournalError::from);
                let audit=|policy:&StorageNodeConfig,peer:&DeviceId|
                    image::TrafficRead::service(connection,&fields.query_budget,&verify).audit(policy,peer);
                let operations=TrafficOperations{connection,gate:&fields.gate,page_gate:&fields.page_gate,
                    reference_gate:&fields.reference_gate,query_budget:&fields.query_budget,
                    audit_original:&audit,verify_original:&verify,commits:Some(&facts)};
                let result=operation(&operations,config,device);
                // Always clear permits before normal return, including SQL
                // failure. Rollback/drop has happened inside the shared body.
                // Cleanup errors remain later typed errors, never success.
                let mut later=Vec::new();
                match fields.gate.lock(){Ok(mut gate)=>*gate=None,Err(_)=>later.push(JournalError::Invariant("service traffic permit poisoned"))}
                match fields.page_gate.lock(){Ok(mut gate)=>*gate=None,Err(_)=>later.push(JournalError::Invariant("service page permit poisoned"))}
                match fields.reference_gate.lock(){Ok(mut gate)=>*gate=None,Err(_)=>later.push(JournalError::Invariant("service reference permit poisoned"))}
                let result=match(result,later.is_empty()){
                    (result,true)=>result,
                    (Err(first),false)=>Err(JournalError::Terminal{first:Box::new(first),later}),
                    (Ok(_),false)=>{let first=later.remove(0);Err(JournalError::Terminal{first:Box::new(first),later})},
                };
                result.map_err(std::io::Error::other)
            }).map_err(JournalError::from)
        })();
        let committed=facts.committed.get();
        let may_have_committed=facts.attempted.get()&&!committed;
        match result{
            Ok(value)=>Ok((self,LinuxServiceTrafficOperation{value,committed,may_have_committed})),
            Err(first)=>Err(LinuxServiceTrafficActorFailure{first:Some(first),later:Vec::new(),actor:Some(self),
                closing:None,committed,may_have_committed,reference:None,closed:None}),
        }
    }
    pub fn charge(self,request:&ContentId,chunk:&ContentId,direction:&str,bytes:u64,at:u64)
        ->std::result::Result<(Self,LinuxServiceTrafficOperation<()>),LinuxServiceTrafficActorFailure>{
        self.run(|operations,config,device|operations.charge(config,device,request,chunk,direction,bytes,at))
    }
    pub fn retain_page(self,envelope:&ForwardedPageEnvelope,at:u64)
        ->std::result::Result<(Self,LinuxServiceTrafficOperation<ContentId>),LinuxServiceTrafficActorFailure>{
        self.run(|operations,config,device|operations.retain_page(config,device,envelope,at))
    }
    pub fn retain_snapshot(self,envelope:&ForwardedSnapshotEnvelope,at:u64)
        ->std::result::Result<(Self,LinuxServiceTrafficOperation<ContentId>),LinuxServiceTrafficActorFailure>{
        self.run(|operations,config,device|operations.retain_snapshot(config,device,envelope,at))
    }
    pub fn record_coverage_reference(self,requested:u64,deadline:std::time::Instant)
        ->std::result::Result<(Self,StorageCoverageReferenceRecord),LinuxServiceTrafficActorFailure>{
        let mut output=StorageCoverageReferenceRecord{requested_reference_ms:requested,prior_reference_ms:None,
            admitted:false,committed:false,may_have_committed:false,status:"reference_record_failure",error:None};
        // Obtain a Work-only cutoff, not a new root or a future phase grant.
        let cutoff=self.preparation.original.as_ref()
            .ok_or(JournalError::Invariant("same service traffic original absent"))
            .and_then(|original|original.work_deadline().map_err(JournalError::from));
        let result=self.run(|operations,config,device|{
            operations.record_reference(config,device,requested,deadline.min(cutoff?),&mut output)
        });
        match result{
            Ok((actor,_))=>Ok((actor,output)),
            Err(mut failure)=>{
                output.admitted=false;
                output.committed|=failure.committed;
                output.may_have_committed|=failure.may_have_committed;
                if output.error.is_none(){output.status="reference_service_refusal";
                    output.error=Some(failure.first_error().to_string());}
                failure.reference=Some(output);Err(failure)
            }
        }
    }
    pub fn charged_bytes(self)
        ->std::result::Result<(Self,LinuxServiceTrafficOperation<u64>),LinuxServiceTrafficActorFailure>{
        self.run(|operations,config,device|operations.audit(config,device).map(|(bytes,_)|bytes))
    }
    pub fn pages(self)
        ->std::result::Result<(Self,LinuxServiceTrafficOperation<Vec<ForwardedPageEnvelope>>),LinuxServiceTrafficActorFailure>{
        self.run(|operations,config,device|{
            operations.audit(config,device)?;
            let verify=||operations.verify_native();
            image::TrafficRead::service(operations.connection,operations.query_budget,&verify).pages_inner(config,device)
        })
    }
    pub fn snapshots(self)
        ->std::result::Result<(Self,LinuxServiceTrafficOperation<Vec<ForwardedSnapshotEnvelope>>),LinuxServiceTrafficActorFailure>{
        self.run(|operations,config,device|{
            operations.audit(config,device)?;
            let verify=||operations.verify_native();
            image::TrafficRead::service(operations.connection,operations.query_budget,&verify).snapshots_inner(config,device)
        })
    }
    /// This closes actual prepared SQL/VFS/native/duplicate originals. The
    /// typed inventory below is this actor scope, never a whole-node prefix.
    pub fn close_retaining(self,parent:LinuxStorageCloseBudget)
        ->std::result::Result<(),LinuxServiceTrafficPreparationFailure>{self.preparation.close_retaining(parent)}
    pub fn close_with_inventory_retaining(self,parent:LinuxStorageCloseBudget)
        ->std::result::Result<sync_extend_platform_fs::LinuxServiceTrafficClosed,LinuxServiceTrafficPreparationFailure>{
        self.preparation.close_with_inventory_retaining(parent)
    }
}
impl LinuxServiceTrafficActorFailure {
    pub fn first_error(&self)->&JournalError{self.first.as_ref().expect("actual service traffic failure")}
    pub fn later_errors(&self)->&[JournalError]{&self.later}
    pub fn committed(&self)->bool{self.committed}
    pub fn may_have_committed(&self)->bool{self.may_have_committed}
    pub fn reference_record(&self)->Option<&StorageCoverageReferenceRecord>{self.reference.as_ref()}
    pub fn actual_partial_close_observation(&self)
        ->Option<sync_extend_platform_fs::LinuxServiceTrafficCloseObservation>{
        self.closing.as_ref().and_then(LinuxServiceTrafficPreparationFailure::actual_partial_close_observation)
    }
    pub fn actual_closed_inventory(&self)->Option<&sync_extend_platform_fs::LinuxServiceTrafficClosed>{
        self.closed.as_ref().or_else(||self.closing.as_ref()
            .and_then(LinuxServiceTrafficPreparationFailure::actual_closed_inventory))
    }
    /// Transfer the actual typed traffic terminal to the enclosing same-owner
    /// node. This never promotes a partial observation or an SQL-only close.
    pub fn take_actual_closed_inventory(&mut self)->Option<sync_extend_platform_fs::LinuxServiceTrafficClosed>{
        self.closed.take().or_else(|| self.closing.as_mut()
            .and_then(LinuxServiceTrafficPreparationFailure::take_actual_closed_inventory))
    }
    pub fn has_retained_originals(&self)->bool{
        self.actor.as_ref().is_some_and(|actor|actor.preparation.has_retained_originals())
            ||self.closing.as_ref().is_some_and(LinuxServiceTrafficPreparationFailure::has_retained_originals)
    }
    // No actor extraction or restart-as-Business API exists on a failure.
    // A later close success leaves the original business failure visible.
    pub fn close_remaining_with_budget(mut self,parent:LinuxStorageCloseBudget)->Self{
        if let Some(actor)=self.actor.take(){
            match actor.close_with_inventory_retaining(parent){
                Ok(closed)=>self.closed=Some(closed),
                Err(closing)=>{let(error,closing)=closing.into_error_pair();
                    self.later.push(error);self.closing=Some(closing);}
            }
        }else if let Some(closing)=self.closing.take(){
            let(error,closing)=closing.close_remaining_with_budget(parent).into_error_pair();
            self.later.push(error);self.closing=Some(closing);
        }
        self
    }
    pub fn into_error_pair(mut self)->(JournalError,Self){
        let first=self.first.take().expect("same actor first error");let later=std::mem::take(&mut self.later);
        let shared=Arc::new(if later.is_empty(){first}else{JournalError::Terminal{first:Box::new(first),later}});
        self.first=Some(JournalError::SharedOriginal(shared.clone()));
        (JournalError::SharedOriginal(shared),self)
    }
}
impl std::fmt::Debug for LinuxServiceTrafficActorFailure{
    fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        out.debug_struct("LinuxServiceTrafficActorFailure").field("first",&self.first).field("later",&self.later)
            .field("committed",&self.committed).field("may_have_committed",&self.may_have_committed)
            .field("retained",&self.has_retained_originals()).finish()
    }
}
