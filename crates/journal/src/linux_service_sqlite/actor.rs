//! Small owned metadata actor. Only the exact configured storage identity.
use super::*;
use crate::{identity_operations::IdentityCommitFacts,JournalReadView};
use sync_extend_core_model::{SpaceId,DeviceId};
use sync_extend_core_model::storage_node::StorageNodeConfig;
mod receive;
pub use receive::{LinuxServiceMetadataPageOutcome,LinuxServiceMetadataPageFailure};

pub struct LinuxServiceMetadataActor { original:LinuxServiceJournalPreparation }
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct LinuxServiceStorageIdentity { pub space:SpaceId,pub device:DeviceId,pub role:&'static str }
pub struct LinuxServiceMetadataOperation<T> { pub value:T,pub committed:bool,pub may_have_committed:bool }
pub struct LinuxServiceMetadataActorFailure {
    first:Option<JournalError>,later:Vec<JournalError>,
    actor:Option<LinuxServiceMetadataActor>,closing:Option<LinuxServiceJournalPreparationFailure>,
    committed:bool,may_have_committed:bool,
}
impl LinuxServiceJournalPreparation {
    pub fn into_storage_metadata_actor(self)
        ->std::result::Result<LinuxServiceMetadataActor,LinuxServiceJournalPreparationFailure>{
        if self.is_configured()&&self.binding.is_some()&&self.connection.is_some()&&self.vfs.is_some(){
            Ok(LinuxServiceMetadataActor{original:self})
        }else{Err(LinuxServiceJournalPreparationFailure{first:Some(JournalError::Invariant(
            "exact configured storage metadata preparation required")),later:Vec::new(),original:self,
            sqlite_failure:None,vfs_failure:None,actual_sql_vfs_closed:false})}
    }
}
fn finish<T>(result:Result<T>,post:Result<()>)->Result<T>{
    match(result,post){
        (Ok(value),Ok(()))=>Ok(value),
        (Err(first),Err(later))=>Err(JournalError::Terminal{first:Box::new(first),later:vec![later]}),
        (Err(error),_)|(_,Err(error))=>Err(error),
    }
}
fn verified_identity(view:&JournalReadView<'_>,config:&StorageNodeConfig,device:&DeviceId)
    ->Result<LinuxServiceStorageIdentity>{
    // Hold one actual snapshot for the complete inventory/three identity
    // projection. Never cache these observed rows across mutation or await.
    let _snapshot=if view.connection.is_autocommit(){Some(rusqlite::Transaction::new_unchecked(
        view.connection,rusqlite::TransactionBehavior::Deferred)?)}else{None};
    let bounds=crate::storage_policy::capacity_limits(config.max_metadata_entries)?;
    // The inventory scans complete history, as ordinary provenance/receive do.
    // Current admission remains in bounds.max_rows/max_logical_bytes and
    // history::within below; never narrow history or enlarge current policy.
    let snapshot=view.audit_original_provenance_capacity(&config.space_id,crate::limits::MAX_ENTRIES,bounds)?;
    crate::storage_policy::history::within(&snapshot.report)?;
    let rows:Vec<_>=snapshot.rows.into_iter().filter(|row|row.table()=="local_state").collect();
    Journal::validate_fresh_storage_identity_rows(&rows,&config.space_id,device)?;
    // This projects current identity only; other supported history families
    // were audited, not erased or described as fresh/empty by this method.
    Ok(LinuxServiceStorageIdentity{space:config.space_id.clone(),device:device.clone(),role:"storage-v1"})
}
impl LinuxServiceMetadataActor {
    /// Verify the exact configured actor against the owning invocation.
    /// This exposes a comparison only: callers cannot extract the actor's
    /// graph, connection, or configuration as a substitute for admission.
    pub fn verify_service_registration_work(
        &self,
        graph: &sync_extend_platform_fs::LinuxStorageServiceProbe,
        config: &StorageNodeConfig,
        device: &DeviceId,
    ) -> std::result::Result<(), JournalError> {
        let (actual_config, actual_device) = self.original.binding.as_ref()
            .ok_or(JournalError::Invariant("metadata service binding absent"))?;
        let actual_graph = self.service_graph_identity_work()?;
        if !actual_graph.same_graph(graph) || actual_config != config || actual_device != device {
            return Err(JournalError::Invariant(
                "metadata actor registration/config/device differs from service invocation",
            ));
        }
        Ok(())
    }
    /// Exact registration identity for crate-private service-node pairing.
    /// This performs the original synchronous Work loan and native checks.
    pub(crate) fn service_graph_identity_work(&self)
        ->std::result::Result<sync_extend_platform_fs::LinuxStorageServiceProbe,JournalError>{
        self.original.connection.as_ref()
            .ok_or(JournalError::Invariant("metadata service SQL original absent"))?
            .service_graph_identity_work().map_err(JournalError::from)
    }
    // Internal synchronous closure only; no public arbitrary SQL callback,
    // raw/Deref/Connection extraction, or future carrying borrowed resources.
    fn run<T>(self,operation:impl FnOnce(&JournalReadView<'_>,&StorageNodeConfig,&DeviceId,&IdentityCommitFacts)->Result<T>)
        ->std::result::Result<(Self,LinuxServiceMetadataOperation<T>),LinuxServiceMetadataActorFailure>{
        let facts=IdentityCommitFacts::default();
        let result=(||->Result<T>{
            let(config,device)=self.original.binding.as_ref().ok_or(JournalError::Invariant("same metadata binding absent"))?;
            let connection=self.original.connection.as_ref().ok_or(JournalError::Invariant("same metadata SQL original absent"))?;
            let vfs=self.original.vfs.as_ref().ok_or(JournalError::Invariant("same metadata native VFS absent"))?;
            let fields=self.original.construction.as_ref().ok_or(JournalError::Invariant("same metadata registered gates absent"))?;
            connection.with_work_io(|raw|{
                let result=vfs.verify().map_err(JournalError::from).and_then(|()|{
                    operation(&JournalReadView{connection:raw,dav_read_charge_cache:None},config,device,&facts)
                });
                // Same actual registered permit handle, not a replacement
                // function/registration. Mandatory cleanup preserves a first
                // business error together with a later poisoned-gate refusal.
                let result=finish(result,fields.service_original_operation_issuance.clear_checked());
                finish(result,vfs.verify().map_err(JournalError::from)).map_err(std::io::Error::other)
            }).map_err(JournalError::from)
        })();
        let committed=facts.committed.get();let may_have_committed=facts.attempted.get()&&!committed;
        match result{
            Ok(value)=>Ok((self,LinuxServiceMetadataOperation{value,committed,may_have_committed})),
            Err(first)=>Err(LinuxServiceMetadataActorFailure{first:Some(first),later:Vec::new(),actor:Some(self),
                closing:None,committed,may_have_committed}),
        }
    }
    /// Shared ordinary producer, exact three immutable rows and full before/
    /// after capacity audit. A committed idempotent transaction is still real.
    pub fn initialize_storage(self)
        ->std::result::Result<(Self,LinuxServiceMetadataOperation<LinuxServiceStorageIdentity>),LinuxServiceMetadataActorFailure>{
        self.run(|view,config,device,facts|{
            view.initialize_storage_shared(config.max_metadata_entries,Some(facts),&config.space_id,device)?;
            verified_identity(view,config,device)
        })
    }
    pub fn storage_identity(self)
        ->std::result::Result<(Self,LinuxServiceMetadataOperation<LinuxServiceStorageIdentity>),LinuxServiceMetadataActorFailure>{
        self.run(|view,config,device,_|verified_identity(view,config,device))
    }
    /// Closes this actual SQL/VFS preparation only. MetadataBudget/native
    /// namespace owners remain outside; this is no whole-node close proof.
    pub fn close_retaining(self,parent:LinuxStorageCloseBudget)
        ->std::result::Result<(),LinuxServiceJournalPreparationFailure>{
        let mut original=self.original;original.budget=original.budget.tighten(parent);original.close_retaining()
    }
}
impl LinuxServiceMetadataActorFailure {
    pub fn first_error(&self)->&JournalError{self.first.as_ref().expect("actual metadata actor error")}
    pub fn later_errors(&self)->&[JournalError]{&self.later}
    pub fn committed(&self)->bool{self.committed}
    pub fn may_have_committed(&self)->bool{self.may_have_committed}
    pub fn has_retained_originals(&self)->bool{
        self.actor.as_ref().is_some_and(|actor|actor.original.has_retained_originals())
            ||self.closing.as_ref().is_some_and(LinuxServiceJournalPreparationFailure::has_retained_originals)
    }
    // No actor extraction or restart Business on this failed graph.
    pub fn close_remaining_with_budget(mut self,parent:LinuxStorageCloseBudget)->Self{
        if let Some(actor)=self.actor.take(){
            if let Err(closing)=actor.close_retaining(parent){let(error,closing)=closing.into_error_pair();
                self.later.push(error);self.closing=Some(closing);}
        }else if let Some(closing)=self.closing.take(){
            let(error,closing)=closing.close_remaining_with_budget(parent).into_error_pair();
            self.later.push(error);self.closing=Some(closing);
        }
        self
    }
    pub fn into_error_pair(mut self)->(JournalError,Self){
        let first=self.first.take().expect("same metadata first error");let later=std::mem::take(&mut self.later);
        let shared=std::sync::Arc::new(if later.is_empty(){first}else{JournalError::Terminal{first:Box::new(first),later}});
        self.first=Some(JournalError::SharedOriginal(shared.clone()));(JournalError::SharedOriginal(shared),self)
    }
}
impl std::fmt::Debug for LinuxServiceMetadataActorFailure{
    fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        out.debug_struct("LinuxServiceMetadataActorFailure").field("first",&self.first).field("later",&self.later)
            .field("committed",&self.committed).field("may_have_committed",&self.may_have_committed)
            .field("retained",&self.has_retained_originals()).finish()
    }
}
