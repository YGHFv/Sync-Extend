/// A failed partial acquisition owns exactly the stages actually reached.
/// Retrying closes that graph; it never reopens a path or returns a live node.
pub struct LinuxStorageNodeAcquireFailure { terminal: LinuxStorageNodeCloseFailure, stage: &'static str }
impl std::fmt::Debug for LinuxStorageNodeAcquireFailure{fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
    out.debug_struct("LinuxStorageNodeAcquireFailure").field("stage",&self.stage).field("terminal",&self.terminal).finish()
}}
impl LinuxStorageNodeAcquireFailure{
    pub(crate) fn before_owner(owner: Arc<LinuxStorageOwner>, config: StorageNodeConfig,
        budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
        error: ReconcileError, stage: &'static str) -> Self {
        let mut terminal=LinuxStorageNodeCloseFailure{
            service_probe:owner.service_probe(),
            first:None,later:Vec::new(),original:Some(Originals{journal:None,cas:None,traffic:None,
                lock:None,identity:None,owner:Some(owner),config,device:None}),
            cas_failure:None,journal_failure:None,traffic_failure:None,native_failures:Vec::new(),
            traffic_closed:None,lock_closed:None,identity_closed:None,controls_recorded:false,
            acquisition:true,had_traffic:false,had_lock:false,had_identity:false,
            acquiring_thread:std::thread::current().id(),budget,journal_acquisition:None,cas_acquisition:None,
        };
        terminal.note(error);
        Self{terminal,stage}
    }
    pub fn first_error(&self)->&ReconcileError{self.terminal.first_error()}
    pub fn later_errors(&self)->&[ReconcileError]{self.terminal.later_errors()}
    pub fn stage(&self)->&'static str{self.stage}
    pub fn has_retained_originals(&self)->bool{self.terminal.has_retained_originals()}
    pub fn actual_control_prefix_recorded(&self)->bool{self.terminal.actual_control_prefix_recorded()}
    pub fn terminal_failure(&self)->&LinuxStorageNodeCloseFailure{&self.terminal}
    pub(crate) fn service_closed_loan(&self,probe:&sync_extend_platform_fs::LinuxStorageServiceProbe)
        ->Option<ClosedLinuxStorageNodeLoan>{self.terminal.service_closed_loan(probe)}
    pub fn close_remaining_with_budget(mut self,parent:sync_extend_platform_fs::LinuxStorageCloseBudget)->Self{
        self.terminal.budget=self.terminal.budget.tighten(parent);self.terminal.advance();self
    }
    pub fn journal_acquisition_failure(&self)->Option<&sync_extend_journal::LinuxStorageJournalOpenFailure>{self.terminal.journal_acquisition.as_ref()}
    pub fn traffic_failure(&self)->Option<&StorageTrafficLedgerCloseFailure>{self.terminal.traffic_failure.as_ref()}
    pub fn retain_and_report(self)->ReconcileError{self.terminal.retain_and_report()}
}
impl StorageNode{
    pub(crate) fn retain_restore_failure(
        self,
        error: ReconcileError,
        stage: &'static str,
        budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> LinuxStorageNodeAcquireFailure {
        let Self{journal,cas,traffic,config,device,_lock,linux_identity_control,linux_storage_owner,..}=self;
        let service_probe=linux_storage_owner.as_ref().and_then(|owner|owner.service_probe());
        let mut terminal=LinuxStorageNodeCloseFailure{
            service_probe,
            first:None,later:Vec::new(),original:Some(Originals{journal:Some(journal),cas:Some(cas),
                traffic:Some(traffic),lock:Some(_lock),identity:linux_identity_control,
                owner:linux_storage_owner,config,device:Some(device)}),
            cas_failure:None,journal_failure:None,traffic_failure:None,native_failures:Vec::new(),
            traffic_closed:None,lock_closed:None,identity_closed:None,controls_recorded:false,
            acquisition:true,had_traffic:true,had_lock:true,had_identity:true,
            acquiring_thread:std::thread::current().id(),budget,journal_acquisition:None,cas_acquisition:None,
        };
        terminal.note(error);
        LinuxStorageNodeAcquireFailure{terminal,stage}
    }
    pub fn initialize_with_linux_storage_owner_retaining(config:StorageNodeConfig,owner:Arc<LinuxStorageOwner>,
        budget:sync_extend_platform_fs::LinuxStorageCloseBudget)->std::result::Result<Self,LinuxStorageNodeAcquireFailure>{
        Self::open_linux_owner_retaining(config,true,owner,budget)
    }
    /// Initialize a fresh target with the exact archived Storage identity.
    /// The secret is written only through the original fresh identity FD and
    /// remains absent from status, reports and diagnostics.
    pub fn initialize_restored_with_linux_storage_owner_retaining(config:StorageNodeConfig,
        owner:Arc<LinuxStorageOwner>,secret:[u8;32],budget:sync_extend_platform_fs::LinuxStorageCloseBudget)
        ->std::result::Result<Self,LinuxStorageNodeAcquireFailure>{
        Self::open_linux_owner_retaining_with_identity(config,true,owner,budget,Some(secret),None,None,None,None)
    }
    /// Same fresh creator, additionally consuming the audited Journal identity
    /// rows through `Journal::restore_fresh_storage_identity_rows`.
    pub fn initialize_restored_with_linux_storage_owner_retaining_and_rows(
        config: StorageNodeConfig,
        owner: Arc<LinuxStorageOwner>,
        secret: [u8;32],
        budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
        rows: Vec<sync_extend_journal::JournalStoredRow>,
        permissions: sync_extend_platform_fs::LinuxFilePermissions,
    ) -> std::result::Result<Self,LinuxStorageNodeAcquireFailure> {
        Self::open_linux_owner_retaining_with_identity(
            config, true, owner, budget, Some(secret), Some(permissions), Some(rows), None, None,
        )
    }
    /// Consume a prepared archive through one retained fresh creator: protected
    /// identity FD, Journal identity INSERT producer, traffic INSERT consumer,
    /// and CAS payload plus exact-FD metadata restore. A restore error returns
    /// the creator's typed failure graph with every acquired child still owned.
    pub(crate) fn initialize_prepared_storage_target_retaining(
        prepared: &crate::unix_node_archive::PreparedStorageTarget,
        owner: Arc<LinuxStorageOwner>,
        budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> std::result::Result<Self,LinuxStorageNodeAcquireFailure> {
        let config=prepared.target_config().storage.clone();
        let secret: [u8;32] = match prepared.archive().archive
            .section(&crate::unix_node_archive::ArchiveRole::DeviceSecret)
            .ok_or(ReconcileError::Invariant("Storage archived identity absent"))
            .and_then(|bytes| bytes.try_into().map_err(|_|ReconcileError::Invariant("Storage archived identity length differs"))) {
                Ok(secret)=>secret,
                Err(error)=>return Err(LinuxStorageNodeAcquireFailure::before_owner(owner,config,budget,error,"archive_identity")),
            };
        Self::open_linux_owner_retaining_with_identity(
            config,true,owner,budget,Some(secret),Some(prepared.archive().identity_permissions()),
            Some(prepared.journal().rows().to_vec()),
            Some((prepared.traffic(),prepared.archive().inspection)),Some(prepared.archive()),
        )
    }
    /// Initialize a restored target while applying the exact archived
    /// uid/gid/mode/xattr tuple to the same retained identity FD. Metadata
    /// failures leave the FD in the acquisition failure graph.
    pub fn initialize_restored_with_linux_storage_owner_retaining_and_permissions(
        config:StorageNodeConfig,
        owner:Arc<LinuxStorageOwner>,
        secret:[u8;32],
        budget:sync_extend_platform_fs::LinuxStorageCloseBudget,
        permissions:sync_extend_platform_fs::LinuxFilePermissions,
    )->std::result::Result<Self,LinuxStorageNodeAcquireFailure>{
        Self::open_linux_owner_retaining_with_identity(config,true,owner,budget,Some(secret),Some(permissions),None,None,None)
    }
    pub fn open_with_linux_storage_owner_retaining(config:StorageNodeConfig,owner:Arc<LinuxStorageOwner>,
        budget:sync_extend_platform_fs::LinuxStorageCloseBudget)->std::result::Result<Self,LinuxStorageNodeAcquireFailure>{
        Self::open_linux_owner_retaining(config,false,owner,budget)
    }
    pub(super) fn open_linux_owner_retaining(config:StorageNodeConfig,create:bool,owner:Arc<LinuxStorageOwner>,
        budget:sync_extend_platform_fs::LinuxStorageCloseBudget)->std::result::Result<Self,LinuxStorageNodeAcquireFailure>{
        Self::open_linux_owner_retaining_with_identity(config,create,owner,budget,None,None,None,None,None)
    }
    fn open_linux_owner_retaining_with_identity(config:StorageNodeConfig,create:bool,owner:Arc<LinuxStorageOwner>,
        budget:sync_extend_platform_fs::LinuxStorageCloseBudget,restored_secret:Option<[u8;32]>,
        restored_identity_permissions:Option<sync_extend_platform_fs::LinuxFilePermissions>,
        restored_journal_rows: Option<Vec<sync_extend_journal::JournalStoredRow>>,
        restored_traffic: Option<(&sync_extend_journal::VerifiedStorageTrafficImage,
            sync_extend_journal::NodeInspectionBounds)>,
        restored_archive: Option<&crate::unix_node_archive::VerifiedStorageArchive>)
        ->std::result::Result<Self,LinuxStorageNodeAcquireFailure>{
        let mut stage=LinuxStorageNodeCloseFailure{
            service_probe:owner.service_probe(),
            first:None,later:Vec::new(),original:Some(Originals{journal:None,cas:None,traffic:None,
                lock:None,identity:None,owner:Some(owner),config,device:None}),
            cas_failure:None,journal_failure:None,traffic_failure:None,native_failures:Vec::new(),
            traffic_closed:None,lock_closed:None,identity_closed:None,controls_recorded:false,
            acquisition:true,had_traffic:false,had_lock:false,had_identity:false,
            acquiring_thread:std::thread::current().id(),budget,journal_acquisition:None,cas_acquisition:None,
        };
        let mut phase="owner_policy";
        let result=sync_extend_journal::JournalBackupImage::with_original_inspection_deadline(budget.deadline(),||->crate::Result<Self>{
            use fs2::FileExt;
            use std::fs;
            let original=stage.original.as_mut().expect("same acquiring graph");
            let owner=original.owner.as_ref().expect("same acquired owner");
            owner.check_service_phase(sync_extend_platform_fs::LinuxStorageServicePhase::Work)?;
            owner.bind_parent_close_budget(budget)?;
            if budget.remaining().is_zero(){return Err(ReconcileError::Invariant("original Storage acquisition budget exhausted with owner retained"))}
            original.config.validate()?;owner.verify_config(&original.config,create)?;
            crate::check_ancestors(&original.config.data_dir)?;
            let metadata=fs::symlink_metadata(&original.config.data_dir)?;
            if !metadata.is_dir()||metadata.file_type().is_symlink()||sync_extend_cas::is_reparse(&metadata){
                return Err(ReconcileError::Invariant("storage data must be a real private directory"));
            }
            phase="storage_lock";
            original.lock=Some(if create {
                owner.create_original_storage_lock_file()?
            } else {
                owner.open_original_storage_lock_file()?
            });
            stage.had_lock=true;
            if create {
                owner.prepare_created_original_storage_lock_file(
                    original.lock.as_ref().expect("same retained fresh lock FD"),
                    restored_archive.map(|archive| archive.lock_permissions()),
                )?;
            } else {
                owner.verify_original_storage_lock_file(
                    original.lock.as_ref().expect("same retained original lock FD"),
                )?;
            }
            original.lock.as_ref().expect("actual acquired storage lock").try_lock_exclusive()?;
            phase="device_identity";
            use std::io::{Read,Write};
            let secret=if create {
                let secret=match restored_secret {
                    Some(secret)=>secret,
                    None=>{let mut secret=[0u8;32];getrandom::fill(&mut secret)
                        .map_err(|_|ReconcileError::Invariant("system RNG failed"))?;secret}
                };
                let identity=owner.create_original_identity_control_file()?;
                original.identity=Some(identity);stage.had_identity=true;
                owner.prepare_created_original_identity_control(
                    original.identity.as_ref().expect("same retained fresh identity FD"),
                    restored_identity_permissions.as_ref(),
                )?;
                let identity=original.identity.as_mut().expect("same fresh held identity FD");
                identity.write_all(&secret)?;
                identity.sync_all()?;
                secret
            } else {
                original.identity=Some(owner.issue_original_identity_control_loan()?);stage.had_identity=true;
                let identity=original.identity.as_mut().expect("same reopened held identity FD");
                let mut secret=[0u8;32];identity.read_exact(&mut secret)?;
                let mut extra=[0u8;1];
                if identity.read(&mut extra)?!=0 {
                    return Err(ReconcileError::Invariant("original Storage identity length differs"));
                }
                secret
            };
            let key=ed25519_dalek::SigningKey::from_bytes(&secret);
            original.device=Some(DeviceId::from_public_key(key.verifying_key().as_bytes()));
            let device=original.device.as_ref().expect("actual loaded device");
            if create {
                owner.finish_created_original_identity_control(
                    original.identity.as_ref().expect("same fresh held identity FD"),device,
                    restored_identity_permissions.as_ref())?;
            } else {
                owner.verify_original_identity_control(
                    original.identity.as_ref().expect("same reopened held identity FD"),device)?;
            }
            phase="journal";
            match owner.open_journal_retaining(){
                Ok(journal)=>original.journal=Some(journal),
                Err(failure)=>{let(error,failure)=failure.into_error_pair();stage.journal_acquisition=Some(failure);return Err(error.into())}
            }
            let journal=original.journal.as_mut().expect("actual acquired Journal");
            if create {
                if let Some(archive)=restored_archive {
                    let bytes=archive.journal_image()?;
                    let digest=sync_extend_core_model::ContentId::hash(bytes);
                    let proof=sync_extend_journal::JournalBackupImage::audit_native_history_source(
                        bytes.to_vec(),digest.as_str(),bytes.len(),&original.config.space_id,&[],archive.inspection)?;
                    let request=sync_extend_journal::StorageFreshWriterAdmissionRequest {
                        source_digest:proof.source_digest().clone(),capsule_digest:archive.digest().clone(),
                        target:original.config.clone(),device:device.clone(),
                    };
                    journal.restore_fresh_storage_history(proof,request)?;
                } else if let Some(rows) = restored_journal_rows.as_deref() {
                    journal.restore_fresh_storage_identity_rows(&original.config.space_id,device,rows)?;
                } else { journal.initialize_storage(&original.config.space_id,device)?; }
            }
            if journal.state("space_id")?.as_deref()!=Some(original.config.space_id.as_str())
                ||journal.state("device_id")?.as_deref()!=Some(device.as_str())
                ||journal.state("worktree")?.is_some()||journal.state("storage_role")?.as_deref()!=Some("storage-v1"){
                return Err(ReconcileError::Invariant("storage identity must have no worktree"));
            }
            phase="cas_callbacks";
            match crate::storage_linux_cas::StorageCas::acquire_retaining(owner.clone(),&original.config.data_dir){
                Ok(cas)=>original.cas=Some(cas),
                Err(failure)=>{let(error,failure)=failure.into_error_pair();stage.cas_acquisition=Some(failure);return Err(error)}
            }
            phase="traffic";
            match StorageTrafficLedger::open_linux_retaining_with_budget(&original.config.data_dir.join("storage-traffic.sqlite"),&original.config,device,create,budget){
                Ok(traffic)=>{original.traffic=Some(traffic);stage.had_traffic=true;},
                Err(failure)=>{let(error,failure)=failure.into_error_pair();stage.traffic_failure=Some(failure);return Err(error.into())}
            }
            if let Some((image, bounds)) = restored_traffic {
                phase="traffic_restore";
                original.traffic.as_mut().expect("actual acquired fresh traffic ledger")
                    .restore_verified_image(image, &original.config, device, bounds)?;
            }
            phase="file_identities";
            let data_identity=crate::filesystem::PathIdentity::capture(&original.config.data_dir)?;
            let mut file_identities=Vec::new();
            for name in ["storage.lock","device.secret","storage-traffic.sqlite"]{
                let path=original.config.data_dir.join(name);let metadata=fs::symlink_metadata(&path)?;
                if !metadata.is_file()||metadata.file_type().is_symlink()||sync_extend_cas::is_reparse(&metadata){return Err(ReconcileError::Invariant("storage owned file differs"))}
                file_identities.push((path.clone(),crate::filesystem::PathIdentity::capture(&path)?));
            }
            phase="identity_control";
            phase="final_original_journal_verification";owner.verify_journal(journal,device)?;
            let mut original=stage.original.take().expect("all actual node acquisition stages");
            let mut node=Self{config:original.config,device:original.device.take().expect("actual device"),
                journal:original.journal.take().expect("actual Journal"),cas:original.cas.take().expect("actual CAS"),
                traffic:original.traffic.take().expect("actual traffic"),_lock:original.lock.take().expect("actual lock"),
                linux_identity_control:original.identity.take(),linux_storage_owner:original.owner.take(),data_identity,file_identities};
            if let Some(archive)=restored_archive {
                phase="cas_restore";
                if let Err(error)=node.restore_verified_archive_payloads(archive) {
                    let Self{journal,cas,traffic,config,device,_lock,linux_identity_control,linux_storage_owner,..}=node;
                    stage.original=Some(Originals{journal:Some(journal),cas:Some(cas),traffic:Some(traffic),
                        lock:Some(_lock),identity:linux_identity_control,owner:linux_storage_owner,
                        config,device:Some(device)});
                    stage.had_traffic=true;stage.had_lock=true;stage.had_identity=true;
                    return Err(error);
                }
            }
            Ok(node)
        });
        match result{Ok(node)=>Ok(node),Err(error)=>{stage.note(error);Err(LinuxStorageNodeAcquireFailure{terminal:stage,stage:phase})}}
    }
}
