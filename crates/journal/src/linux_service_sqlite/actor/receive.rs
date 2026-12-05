//! Content-free receive on the original paired metadata and traffic actors.
use super::*;
use crate::{LinuxServiceTrafficActor,LinuxServiceTrafficPageAdmission,
    LinuxServiceTrafficPreparationFailure,receive_operations::ReceiveCommitFacts};
use sync_extend_core_model::Change;
use sync_extend_transport::ForwardedPageEnvelope;

/// Distinct commit observations; neither two databases nor all page operations
/// are one atomic transaction. A later error preserves earlier real commits.
pub struct LinuxServiceMetadataPageOutcome {
    pub traffic_committed:bool,
    pub metadata_commit_attempts:u64,
    pub metadata_committed_transactions:u64,
    pub metadata_may_have_committed:bool,
    pub provenance_commit_attempts:u64,
    pub provenance_committed_transactions:u64,
    pub provenance_may_have_committed:bool,
    pub received_operations:usize,
    pub duplicate_operations:usize,
    pub durable_cursor:Option<u64>,
}
pub struct LinuxServiceMetadataPageFailure {
    first:Option<JournalError>,later:Vec<JournalError>,
    metadata:Option<LinuxServiceMetadataActor>,
    admission:Option<LinuxServiceTrafficPageAdmission>,
    metadata_closing:Option<LinuxServiceJournalPreparationFailure>,
    traffic_closing:Option<LinuxServiceTrafficPreparationFailure>,
    traffic_closed:Option<sync_extend_platform_fs::LinuxServiceTrafficClosed>,
    metadata_sql_vfs_closed:bool,
    outcome:LinuxServiceMetadataPageOutcome,
}
fn observed_now()->Result<u64>{
    let ms=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_err(std::io::Error::other)?.as_millis();
    u64::try_from(ms).map_err(|_|JournalError::Invariant("metadata page observed time overflow"))
}
fn check_page(config:&StorageNodeConfig,device:&DeviceId,envelope:&ForwardedPageEnvelope)->Result<()> {
    if envelope.signed_page.page.operations.iter().any(|signed|matches!(
        &signed.operation.payload.change,Change::Put{entry} if entry.content.is_some())) {
        return Err(JournalError::Io(std::io::Error::new(std::io::ErrorKind::Unsupported,
            "content page requires actual CAS/reference custody")));
    }
    crate::storage_traffic::StorageTrafficLedger::approved_envelope(config,device,envelope)?;
    config.admits(&envelope.origin.device_id,&envelope.forwarder.device_id,observed_now()?)?;
    Ok(())
}
impl LinuxServiceMetadataActor {
    /// Consume real durable traffic admission, never an arbitrary Operation,
    /// caller boolean, stable-ID proof or callback. Success returns both owners.
    pub fn receive_content_free_page(self,admission:LinuxServiceTrafficPageAdmission)
        ->std::result::Result<(Self,LinuxServiceTrafficActor,LinuxServiceMetadataPageOutcome),LinuxServiceMetadataPageFailure>{
        let facts=ReceiveCommitFacts::default();
        let provenance=ReceiveCommitFacts::default();
        let mut outcome=LinuxServiceMetadataPageOutcome{traffic_committed:admission.committed(),
            metadata_commit_attempts:0,metadata_committed_transactions:0,metadata_may_have_committed:false,
            provenance_commit_attempts:0,provenance_committed_transactions:0,provenance_may_have_committed:false,
            received_operations:0,duplicate_operations:0,durable_cursor:None};
        let result=(||->Result<()> {
            let(config,device)=self.original.binding.as_ref().ok_or(JournalError::Invariant("metadata page binding absent"))?;
            let connection=self.original.connection.as_ref().ok_or(JournalError::Invariant("metadata page SQL original absent"))?;
            let vfs=self.original.vfs.as_ref().ok_or(JournalError::Invariant("metadata page VFS original absent"))?;
            let fields=self.original.construction.as_ref().ok_or(JournalError::Invariant("metadata page registered gate absent"))?;
            // This identity is derived from the actual SQL owner's registration.
            // The traffic receipt also retains its original actor and rechecks
            // its actual SQL/native graph, not merely the stored probe clone.
            let graph=connection.service_graph_identity_work()?;
            admission.verify_for_metadata(&graph,config,device)?;
            let envelope=admission.envelope();
            check_page(config,device,envelope)?;
            connection.with_work_io(|raw|{
                let result=(||->Result<()> {
                    vfs.verify()?;
                    let view=JournalReadView{connection:raw,dav_read_charge_cache:None};
                    verified_identity(&view,config,device)?;
                    let page=&envelope.signed_page.page;
                    let initial=crate::cursor(raw,&config.space_id,&envelope.origin.device_id)?;
                    if page.after_sequence>initial{return Err(JournalError::Invariant("metadata page skips durable prefix"))}
                    for signed in &page.operations {
                        // Work/keys/policy and signature are current at each
                        // operation. No mutation cache or async SQL loan.
                        connection.service_graph_identity_work()?;
                        admission.verify_for_metadata(&graph,config,device)?;
                        check_page(config,device,envelope)?;
                        let proof=crate::RemotePublicationProof{public_key:envelope.origin.public_key,
                            operation:signed.operation.clone(),signature:signed.signature.clone()};
                        view.retain_original_provenance_shared(config.max_metadata_entries,
                            &fields.service_original_operation_issuance,Some(&provenance),&proof,&envelope.origin.public_key)?;
                        match view.receive_shared(config.max_metadata_entries,Some(&facts),&signed.operation,true,None)? {
                            crate::ReceiveOutcome::Duplicate=>outcome.duplicate_operations+=1,
                            _=>outcome.received_operations+=1,
                        }
                    }
                    let last=page.operations.last().map_or(page.after_sequence,|signed|signed.operation.payload.origin_seq);
                    let final_cursor=crate::cursor(raw,&config.space_id,&envelope.origin.device_id)?;
                    outcome.durable_cursor=Some(final_cursor);
                    if final_cursor<last{return Err(JournalError::Invariant("metadata page prefix remains pending"))}
                    // A last commit can complete near expiry. Return current
                    // policy/post-Work failures with the real earlier facts.
                    check_page(config,device,envelope)?;
                    admission.verify_for_metadata(&graph,config,device)?;
                    Ok(())
                })();
                // Always execute cleanup/post checks, preserving all typed
                // errors and facts even if a commit already happened.
                let result=finish(result,fields.service_original_operation_issuance.clear_checked());
                finish(result,vfs.verify().map_err(JournalError::from)).map_err(std::io::Error::other)
            }).map_err(JournalError::from)
        })();
        outcome.metadata_commit_attempts=facts.attempts.get();
        outcome.metadata_committed_transactions=facts.committed.get();
        outcome.metadata_may_have_committed=facts.may_have_committed.get();
        outcome.provenance_commit_attempts=provenance.attempts.get();
        outcome.provenance_committed_transactions=provenance.committed.get();
        outcome.provenance_may_have_committed=provenance.may_have_committed.get();
        match result {
            Ok(())=>Ok((self,admission.into_actor(),outcome)),
            Err(first)=>Err(LinuxServiceMetadataPageFailure{first:Some(first),later:Vec::new(),
                metadata:Some(self),admission:Some(admission),metadata_closing:None,
                traffic_closing:None,traffic_closed:None,metadata_sql_vfs_closed:false,outcome}),
        }
    }
}
impl LinuxServiceMetadataPageFailure {
    pub fn first_error(&self)->&JournalError{self.first.as_ref().expect("actual page failure")}
    pub fn later_errors(&self)->&[JournalError]{&self.later}
    pub fn commit_observation(&self)->&LinuxServiceMetadataPageOutcome{&self.outcome}
    /// Only actual SQL/VFS preparation close returned Ok. Native MetadataBudget
    /// and namespace owners are not closed by this value, and it grants nothing.
    pub fn actual_metadata_sql_vfs_closed(&self)->bool{self.metadata_sql_vfs_closed}
    pub fn has_retained_originals(&self)->bool{
        self.metadata.as_ref().is_some_and(|actor|actor.original.has_retained_originals())
            ||self.admission.as_ref().is_some_and(LinuxServiceTrafficPageAdmission::has_retained_originals)
            ||self.metadata_closing.as_ref().is_some_and(LinuxServiceJournalPreparationFailure::has_retained_originals)
            ||self.traffic_closing.as_ref().is_some_and(LinuxServiceTrafficPreparationFailure::has_retained_originals)
    }
    pub fn actual_traffic_closed_inventory(&self)->Option<&sync_extend_platform_fs::LinuxServiceTrafficClosed>{
        self.traffic_closed.as_ref().or_else(||self.traffic_closing.as_ref()
            .and_then(LinuxServiceTrafficPreparationFailure::actual_closed_inventory))
    }
    /// Transfer the actual traffic terminal to the enclosing node while keeping
    /// the page failure and all metadata/provenance commit observations intact.
    pub fn take_actual_traffic_closed_inventory(&mut self)->Option<sync_extend_platform_fs::LinuxServiceTrafficClosed>{
        self.traffic_closed.take().or_else(|| self.traffic_closing.as_mut()
            .and_then(LinuxServiceTrafficPreparationFailure::take_actual_closed_inventory))
    }
    pub fn into_error_pair(mut self)->(JournalError,Self){
        let first=self.first.take().expect("same page failure first error");
        let later=std::mem::take(&mut self.later);
        let shared=std::sync::Arc::new(if later.is_empty(){first}else{JournalError::Terminal{first:Box::new(first),later}});
        self.first=Some(JournalError::SharedOriginal(shared.clone()));
        (JournalError::SharedOriginal(shared),self)
    }
    // No owner extraction/restart Business on failure. Retry only actual
    // retained fixed-purpose close under a tightened original parent root.
    pub fn close_remaining_with_budget(mut self,parent:LinuxStorageCloseBudget)->Self{
        if let Some(actor)=self.metadata.take(){
            match actor.close_retaining(parent){Ok(())=>self.metadata_sql_vfs_closed=true,
                Err(failure)=>{let(error,failure)=failure.into_error_pair();
                    self.later.push(error);self.metadata_closing=Some(failure)}}
        }else if let Some(failure)=self.metadata_closing.take(){
            let(error,failure)=failure.close_remaining_with_budget(parent).into_error_pair();
            self.later.push(error);self.metadata_closing=Some(failure)
        }
        if let Some(admission)=self.admission.take(){
            match admission.close_retaining(parent){Ok(closed)=>self.traffic_closed=Some(closed),
                Err(failure)=>{let(error,failure)=failure.into_error_pair();self.later.push(error);self.traffic_closing=Some(failure)}}
        }else if let Some(failure)=self.traffic_closing.take(){
            let(error,failure)=failure.close_remaining_with_budget(parent).into_error_pair();
            self.later.push(error);self.traffic_closing=Some(failure)
        }
        self
    }
}
impl std::fmt::Debug for LinuxServiceMetadataPageFailure{
    fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        out.debug_struct("LinuxServiceMetadataPageFailure").field("first",&self.first)
            .field("later",&self.later).field("metadata_commits",&self.outcome.metadata_committed_transactions)
            .field("metadata_may_have_committed",&self.outcome.metadata_may_have_committed)
            .field("retained",&self.has_retained_originals()).finish()
    }
}
