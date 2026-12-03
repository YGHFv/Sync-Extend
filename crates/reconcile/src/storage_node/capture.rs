//! Same actual stopped Storage graph. No Clone, serde, path or Closed issuer.
use super::StorageNode;
use crate::{LinuxStorageOwner,LinuxStorageNodeCloseFailure,LinuxStorageOwnerFinishFailure,
    LinuxStorageCasOperationCloseFailure,ReconcileError,Result};
use std::{sync::Arc,time::Instant,os::unix::fs::FileExt};
use sync_extend_core_model::{Change,ContentId,FileManifest};
use sync_extend_journal::{NodeInspectionBounds,OriginalStorageControlBudget};
use sync_extend_platform_fs::{LinuxStorageCloseBudget,LinuxStorageCasFileGuard,LinuxMetadataBudget};
use sync_extend_transport::ClosedOriginalListener;
use crate::unix_node_archive::layout::{ArchiveBounds,ArchiveRole,FramedNodeArchive,SourceSection};

#[derive(Clone,Copy)]
pub struct StorageCaptureBounds {
    pub archive:ArchiveBounds,
    pub inspection:NodeInspectionBounds,
    pub max_content_hash_bytes:u64,
}
/// An actual resource stage, retained with its original node on any refusal.
#[derive(Debug)]
pub enum StorageCaptureStage { Quiesce,Source,UnsupportedFamily(String),Content,Output,Closing }
struct State {
    node:Option<StorageNode>,owner:Option<Arc<LinuxStorageOwner>>,listener:Option<ClosedOriginalListener>,
    budget:LinuxStorageCloseBudget,thread:std::thread::ThreadId,bounds:StorageCaptureBounds,
    work:Option<OriginalStorageControlBudget>,first:Option<ReconcileError>,later:Vec<ReconcileError>,
    source_prefix:Vec<SourceSection>,stage:StorageCaptureStage,portable_prefix:Option<FramedNodeArchive>,read:Option<LinuxStorageCasFileGuard>,
    cas_failure:Option<LinuxStorageCasOperationCloseFailure>,node_failure:Option<LinuxStorageNodeCloseFailure>,
    owner_failure:Option<LinuxStorageOwnerFinishFailure>,
    node_closed:Option<crate::ClosedLinuxStorageNodeLoan>,owner_closed:Option<crate::LinuxStorageOwnerTerminal>,
}
impl State {
    fn note(&mut self,error:ReconcileError){if self.first.is_none(){self.first=Some(error)}else{self.later.push(error)}}
    fn check(&self)->Result<()> {
        if self.thread!=std::thread::current().id(){return Err(ReconcileError::Invariant("capture must remain on original acquiring executor thread"));}
        let work_end=self.budget.deadline().checked_sub(self.budget.terminal_reserve()).unwrap_or(self.budget.deadline());
        if Instant::now()>=work_end{return Err(ReconcileError::Invariant("original Storage capture absolute work deadline exhausted"));}
        Ok(())
    }
    fn close_read(&mut self)->Result<()> {
        if let Some(failure)=self.cas_failure.take(){
            let failure=failure.close_remaining_with_budget(self.budget);
            let message=failure.first_error().to_string();let retained=failure.has_retained_originals();
            self.cas_failure=Some(failure);
            if retained{return Err(std::io::Error::other(message).into());}
        }
        if let Some(read)=self.read.take(){
            match LinuxStorageCasOperationCloseFailure::close_capture_file(read,Arc::clone(self.owner.as_ref().expect("same capture owner")),self.budget){
                Ok(())=>{},Err(failure)=>{let message=failure.first_error().to_string();self.cas_failure=Some(failure);return Err(std::io::Error::other(message).into());}
            }
        }
        Ok(())
    }
    fn close_step(&mut self){
        if self.thread!=std::thread::current().id(){self.note(ReconcileError::Invariant("same acquiring Storage thread required for capture close"));return;}
        if self.first.is_none(){self.stage=StorageCaptureStage::Closing;}
        if let Err(error)=self.close_read(){self.note(error);return;}
        if self.budget.remaining().is_zero(){self.note(ReconcileError::Invariant("original capture parent close budget exhausted"));return;}
        if let Some(failure)=self.node_failure.take(){self.node_failure=Some(failure.close_remaining_with_budget(self.budget));}
        else if let Some(node)=self.node.take(){match node.close_linux_storage_owner_loan_retaining_with_budget(self.budget){
            Ok(closed)=>self.node_closed=Some(closed),Err(failure)=>{self.note(std::io::Error::other(failure.first_error().to_string()).into());self.node_failure=Some(failure);}
        }}
        if self.node_failure.as_ref().is_some_and(LinuxStorageNodeCloseFailure::has_retained_originals){return;}
        if let Some(failure)=self.owner_failure.take(){self.owner_failure=Some(failure.close_remaining_with_budget(self.budget));}
        else if let Some(owner)=self.owner.take(){let owner=match Arc::try_unwrap(owner){Ok(owner)=>owner,Err(owner)=>{
            self.owner=Some(owner);self.note(ReconcileError::Invariant("actual original Storage child loans remain after capture"));return;
        }};match owner.finish_terminal_retaining(self.budget){
            Ok(closed)=>self.owner_closed=Some(closed),Err(failure)=>{self.note(std::io::Error::other(failure.first_error().to_string()).into());self.owner_failure=Some(failure);}
        }}
    }
    fn retained(&self)->bool{self.node.is_some()||self.owner.is_some()||self.read.is_some()
        ||self.cas_failure.as_ref().is_some_and(LinuxStorageCasOperationCloseFailure::has_retained_originals)
        ||self.node_failure.as_ref().is_some_and(LinuxStorageNodeCloseFailure::has_retained_originals)
        ||self.owner_failure.as_ref().is_some_and(LinuxStorageOwnerFinishFailure::has_retained_originals)}
    fn capture_body(&mut self)->Result<FramedNodeArchive>{
        self.check()?;self.stage=StorageCaptureStage::Source;
        let node=self.node.as_ref().expect("same stopped Storage node");
        let owner=self.owner.as_ref().expect("same stopped Storage owner");
        node.verify_storage()?;
        owner.inside_cas()?.verify_closed_constraints()?;
        let before_permissions=owner.capture_permissions()?;
        let lock_permissions=LinuxMetadataBudget::capture_file_permissions(&node._lock)?;
        let identity=node.linux_identity_control.as_ref().ok_or(ReconcileError::Invariant("capture original identity FD absent"))?;
        let identity_permissions=LinuxMetadataBudget::capture_file_permissions(identity)?;
        owner.verify_original_identity_control(identity,&node.device)?;
        let mut secret=vec![0u8;32];identity.read_exact_at(&mut secret,0)?;
        let maximum=usize::try_from(self.bounds.archive.archive_bytes.min(256*1024*1024))
            .map_err(|_|ReconcileError::ResourceLimit("Storage capture image bound"))?;
        let snapshot=node.journal.capture_storage_image(&node.config.space_id,&node.device,maximum,self.bounds.inspection)?;
        for row in snapshot.rows(){
            if !matches!(row.table(),"local_state"|"operations"|"receive_cursors"|"original_operation_provenance"|
                "reference_reservations"|"reference_reservation_objects"|"storage_page_handoffs"|"storage_snapshot_handoffs"|
                "gc_clock"|"read_lease_clock"|"deletion_retention_clock"|"deletion_retention_policies") {
                self.stage=StorageCaptureStage::UnsupportedFamily(row.table().into());
                return Err(std::io::Error::new(std::io::ErrorKind::Unsupported,format!("Storage source family {} has no actual stopped-source producer",row.table())).into());
            }
        }
        let rows_digest=ContentId::hash(&serde_json::to_vec(snapshot.rows())?);
        let traffic=node.traffic.capture_storage_image(&node.config,&node.device,maximum)?;
        let traffic_digest=traffic.digest().clone();let traffic_rows=traffic.rows_digest().clone();
        let traffic_permissions=node.traffic.capture_permissions()?;
        let objects=owner.inside_cas()?.capture_objects()?;
        if objects.len().saturating_add(4)>self.bounds.archive.sections{return Err(ReconcileError::ResourceLimit("complete Storage archive section bound"));}
        let mut files=Vec::<FileManifest>::new();
        for reservation in node.journal.reference_reservations(&node.config.space_id,node.config.max_metadata_entries)?{
            if reservation.state=="reserved"{files.extend(reservation.intent.scope.files);}
        }
        for envelope in node.traffic.pages(&node.config,&node.device)?{
            for signed in envelope.signed_page.page.operations{
                if let Change::Put{entry}=signed.operation.payload.change{if let Some(file)=entry.content{files.push(file);}}
            }
        }
        for envelope in node.traffic.snapshots(&node.config,&node.device)?{
            files.extend(envelope.signed_report.report.manifest.entries.into_values().filter_map(|entry|entry.content));
        }
        let protected=node.journal.protected_objects()?.into_iter().collect::<std::collections::BTreeSet<_>>();
        let config=node.config.clone();let device=node.device.clone();let schema=snapshot.image().schema_version();
        let description=owner.capture_description()?;
        self.source_prefix=vec![SourceSection{role:ArchiveRole::Journal,bytes:snapshot.into_image().into_bytes()},
            SourceSection{role:ArchiveRole::StorageTraffic,bytes:traffic.into_bytes()},SourceSection{role:ArchiveRole::DeviceSecret,bytes:secret}];
        let mut bytes=self.source_prefix.iter().map(|source|source.bytes.len() as u64).sum::<u64>();
        if bytes>self.bounds.archive.archive_bytes{return Err(ReconcileError::ResourceLimit("Storage initial source byte bound"));}
        let metadata_limit=self.bounds.archive.metadata_bytes.min(16*1024*1024);
        let mut metadata_used=serde_json::to_vec(&(&before_permissions,&lock_permissions,&identity_permissions,&traffic_permissions,&description,&objects))?.len();
        if metadata_used>metadata_limit{return Err(ReconcileError::ResourceLimit("Storage descriptor initial metadata byte bound"));}
        let mut payload_permissions=Vec::new();
        for (content,length,expected_identity) in &objects{
            self.check()?;self.stage=StorageCaptureStage::Content;
            self.read=Some(self.owner.as_ref().expect("same source owner").inside_cas()?.original(content,*length)?);
            let original=self.read.as_ref().expect("actual original CAS payload retained before read");
            let observation=original.observation()?;
            if (observation.identity.device,observation.identity.inode)!=*expected_identity{return Err(ReconcileError::Invariant("captured same original CAS inode differs"));}
            let payload=original.read_bytes()?;
            let id:ContentId=content.parse()?;
            if payload.len() as u64!=*length || ContentId::hash(&payload)!=id{return Err(ReconcileError::Invariant("Storage actual source payload hash/length differs"));}
            let permissions=(content.clone(),original.capture_permissions()?);
            metadata_used=metadata_used.checked_add(serde_json::to_vec(&permissions)?.len())
                .filter(|value|*value<=metadata_limit).ok_or(ReconcileError::ResourceLimit("Storage descriptor cumulative permission bytes"))?;
            payload_permissions.push(permissions);
            bytes=bytes.checked_add(payload.len() as u64).filter(|value|*value<=self.bounds.archive.archive_bytes)
                .ok_or(ReconcileError::ResourceLimit("complete Storage source byte bound"))?;
            self.close_read()?;
            self.source_prefix.push(SourceSection{role:ArchiveRole::CasObject{content_id:id},bytes:payload});
        }
        self.stage=StorageCaptureStage::Source;self.check()?;
        let node=self.node.as_ref().expect("same original node");let owner=self.owner.as_ref().expect("same original owner");
        node.verify_storage()?;
        let after=node.journal.storage_inventory(&config.space_id,self.bounds.inspection.max_entries,self.bounds.inspection.capacity.inventory)?;
        if ContentId::hash(&serde_json::to_vec(after.rows())?)!=rows_digest || owner.inside_cas()?.capture_objects()?!=objects
            || owner.capture_permissions()?!=before_permissions
            || LinuxMetadataBudget::capture_file_permissions(&node._lock)?!=lock_permissions
            || LinuxMetadataBudget::capture_file_permissions(node.linux_identity_control.as_ref().expect("same identity"))?!=identity_permissions {
            return Err(ReconcileError::Invariant("complete Storage source/rows/CAS/permissions changed during capture"));
        }
        owner.verify_original_identity_control(node.linux_identity_control.as_ref().expect("same identity"),&device)?;
        let traffic_after=node.traffic.capture_storage_image(&config,&device,maximum)?;
        if traffic_after.digest()!=&traffic_digest || traffic_after.rows_digest()!=&traffic_rows || node.traffic.capture_permissions()?!=traffic_permissions{
            return Err(ReconcileError::Invariant("complete Storage traffic source changed during capture"));
        }
        let descriptor=serde_json::json!({"format_version":1,"role":"storage","source_platform":"linux",
            "storage":config,"owner_description":serde_json::from_slice::<serde_json::Value>(&description)?,
            "source_schema":schema,"all_journal_rows":rows_digest,"traffic_rows":traffic_rows,
            "permissions":before_permissions,"lock_permissions":lock_permissions,"identity_permissions":identity_permissions,
            "traffic_permissions":traffic_permissions,"payload_permissions":payload_permissions,"all_cas_objects":objects,
            "worktree":null,"native_target_issuer":false});
        self.source_prefix.push(SourceSection{role:ArchiveRole::StorageDescriptor,bytes:serde_json::to_vec(&descriptor)?});
        let archive=crate::unix_node_archive::storage_capture::assemble(config.space_id.clone(),device,schema,&self.source_prefix,
            self.bounds.archive,self.bounds.inspection.capacity.inventory.max_rows,self.bounds.max_content_hash_bytes,&files,&protected)?;
        self.portable_prefix=Some(archive);self.check()?;
        // Keep the original bytes/source if a complete standalone semantic re-read refuses.
        let portable = self.portable_prefix.as_ref().expect("retained complete archive");
        let verified = FramedNodeArchive::verify_framing(portable.bytes().to_vec(), portable.digest(), self.bounds.archive)?
            .verify_storage_state(self.bounds.archive, self.bounds.inspection, self.bounds.max_content_hash_bytes)?;
        if verified.digest() != portable.digest() { return Err(ReconcileError::Invariant("Storage standalone captured verification differs")); }
        self.source_prefix.clear();Ok(self.portable_prefix.take().expect("same complete actual archive"))
    }
}
/// Holds the same live Journal/CAS/controls; all listener children already joined.
pub struct StoppedStorageCapture{state:State}
pub struct StorageCaptureFailure{state:State}
/// Bytes are portable description. Source stays owned until an explicit typed close.
pub struct CapturedStorageArchive{archive:FramedNodeArchive,source:StoppedStorageCapture}
pub struct ClosedStoppedStorageCapture{_listener:ClosedOriginalListener,_node:crate::ClosedLinuxStorageNodeLoan,_owner:crate::LinuxStorageOwnerTerminal}
impl StorageNode{
    pub fn quiesce_linux_storage_for_capture(self,owner:Arc<LinuxStorageOwner>,listener:ClosedOriginalListener,
        budget:LinuxStorageCloseBudget,bounds:StorageCaptureBounds)->std::result::Result<StoppedStorageCapture,StorageCaptureFailure>{
        let mut state=State{node:Some(self),owner:Some(owner),listener:Some(listener),budget,thread:std::thread::current().id(),bounds,
            work:None,first:None,later:Vec::new(),source_prefix:Vec::new(),stage:StorageCaptureStage::Quiesce,portable_prefix:None,read:None,cas_failure:None,node_failure:None,
            owner_failure:None,node_closed:None,owner_closed:None};
        let result=(||->Result<()>{
            state.check()?;bounds.archive.validate()?;bounds.inspection.validate()?;
            if bounds.max_content_hash_bytes==0 || bounds.max_content_hash_bytes>1024*1024*1024{return Err(ReconcileError::ResourceLimit("original Storage complete-file hash byte policy"));}
            let node=state.node.as_ref().expect("consumed node");let owner=state.owner.as_ref().expect("same owner");
            if !state.listener.as_ref().expect("actual listener terminal").actual_original_socket_closed()
                || !node.linux_storage_owner.as_ref().is_some_and(|original|Arc::ptr_eq(original,owner))
                || Arc::strong_count(owner)!=3 || !owner.has_inside_cas(){
                return Err(ReconcileError::Invariant("same original Storage node/owner and no live external task/borrow required"));
            }
            node.verify_storage()?;owner.inside_cas()?.verify_closed_constraints()?;
            owner.bind_parent_close_budget(budget)?;
            state.budget=budget.tighten(owner.node_close_budget());
            let budget=state.budget;
            let deadline=budget.deadline().checked_sub(budget.terminal_reserve()).ok_or(ReconcileError::Invariant("capture original terminal reserve"))?;
            state.work=Some(OriginalStorageControlBudget::new(deadline,bounds.inspection.max_vm_instructions.min(100_000_000))?);Ok(())
        })();
        match result{Ok(())=>Ok(StoppedStorageCapture{state}),Err(error)=>{state.note(error);Err(StorageCaptureFailure{state})}}
    }
}
impl StoppedStorageCapture{
    pub fn capture(mut self)->std::result::Result<CapturedStorageArchive,StorageCaptureFailure>{
        let Some(work)=self.state.work.take()else{self.state.note(ReconcileError::Invariant("original capture cumulative SQL budget absent"));return Err(StorageCaptureFailure{state:self.state});};
        let result=work.with_scope(||self.state.capture_body());self.state.work=Some(work);
        match result{Ok(archive)=>Ok(CapturedStorageArchive{archive,source:self}),Err(error)=>{self.state.note(error);Err(StorageCaptureFailure{state:self.state})}}
    }
    pub fn close_retaining(mut self,parent:LinuxStorageCloseBudget)->std::result::Result<ClosedStoppedStorageCapture,StorageCaptureFailure>{
        self.state.budget=self.state.budget.tighten(parent);self.state.close_step();
        if self.state.first.is_none()&&!self.state.retained(){
            if let(Some(listener),Some(node),Some(owner))=(self.state.listener.take(),self.state.node_closed.take(),self.state.owner_closed.take()){
                return Ok(ClosedStoppedStorageCapture{_listener:listener,_node:node,_owner:owner});
            }
        }
        if self.state.first.is_none(){self.state.note(ReconcileError::Invariant("complete original stopped capture close prefix absent"));}
        Err(StorageCaptureFailure{state:self.state})
    }
}
impl CapturedStorageArchive{
    pub fn bytes(&self)->&[u8]{self.archive.bytes()}
    pub fn digest(&self)->&ContentId{self.archive.digest()}
    pub fn into_stopped_source(self)->StoppedStorageCapture{
        let mut source=self.source;source.state.portable_prefix=Some(self.archive);source
    }
    pub fn output_refused(self,error:ReconcileError)->StorageCaptureFailure{
        let mut state=self.source.state;state.portable_prefix=Some(self.archive);state.stage=StorageCaptureStage::Output;state.note(error);StorageCaptureFailure{state}
    }
}
impl StorageCaptureFailure{
    pub fn cas_failure(&self)->Option<&LinuxStorageCasOperationCloseFailure>{self.state.cas_failure.as_ref()}
    pub fn node_failure(&self)->Option<&LinuxStorageNodeCloseFailure>{self.state.node_failure.as_ref()}
    pub fn owner_failure(&self)->Option<&LinuxStorageOwnerFinishFailure>{self.state.owner_failure.as_ref()}
    pub fn actual_closed_prefix(&self)->(bool,bool,bool){(self.state.listener.is_some(),self.state.node_closed.is_some()||self.state.node_failure.as_ref().is_some_and(|failure|!failure.has_retained_originals()&&failure.actual_control_prefix_recorded()),self.state.owner_closed.is_some()||self.state.owner_failure.as_ref().is_some_and(LinuxStorageOwnerFinishFailure::actual_all_original_resources_closed))}
    pub fn first_error(&self)->&ReconcileError{self.state.first.as_ref().expect("capture first error")}
    pub fn later_errors(&self)->&[ReconcileError]{&self.state.later}
    pub fn stage(&self)->&StorageCaptureStage{&self.state.stage}
    pub fn captured_source_sections(&self)->usize{self.state.source_prefix.len()}
    pub fn archive_bytes_prefix(&self)->Option<&[u8]>{self.state.portable_prefix.as_ref().map(FramedNodeArchive::bytes)}
    pub fn has_retained_originals(&self)->bool{self.state.retained()}
    pub fn close_remaining(mut self,parent:LinuxStorageCloseBudget)->Self{self.state.budget=self.state.budget.tighten(parent);self.state.close_step();self}
}
impl std::fmt::Debug for StorageCaptureFailure{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
    f.debug_struct("StorageCaptureFailure").field("first",&self.state.first).field("later",&self.state.later).field("stage",&self.state.stage).field("retained",&self.has_retained_originals()).finish()}}
impl std::fmt::Display for StorageCaptureFailure{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{std::fmt::Display::fmt(self.first_error(),f)}}
impl std::error::Error for StorageCaptureFailure{}
impl Drop for State{fn drop(&mut self){if self.retained(){
    let original=(self.portable_prefix.take(),std::mem::take(&mut self.source_prefix),self.read.take(),self.cas_failure.take(),self.node.take(),self.node_failure.take(),self.owner.take(),self.owner_failure.take());
    let _=Box::leak(Box::new(original));
}}}
