//! Explicit immutable source-policy/target-location mapping, without native effects.
use super::{layout::ArchiveRole, storage_verify::VerifiedStorageArchive};
use crate::{LinuxStorageOwnerConfig, ReconcileError, Result};
use sync_extend_core_model::{ContentId, storage_node::StorageNodeConfig};
use sync_extend_journal::{Journal, JournalBackupImage, JournalStoredRow};

/// Complete typed Journal rows re-audited under the unchanged historical and
/// mapped target identity. This remains an immutable plan, not a writer.
pub struct VerifiedStorageJournalProjection {
    rows: Vec<JournalStoredRow>,
    schema_version: u32,
    source_digest: ContentId,
    history_source_digest: ContentId,
    target_space: sync_extend_core_model::SpaceId,
    target_device: sync_extend_core_model::DeviceId,
}

impl VerifiedStorageJournalProjection {
    pub fn rows(&self) -> &[JournalStoredRow] { &self.rows }
    pub fn schema_version(&self) -> u32 { self.schema_version }
    pub fn source_digest(&self) -> &ContentId { &self.source_digest }
    pub fn history_source_digest(&self)->&ContentId {&self.history_source_digest}
    pub fn target_space(&self) -> &sync_extend_core_model::SpaceId { &self.target_space }
    pub fn target_device(&self) -> &sync_extend_core_model::DeviceId { &self.target_device }
}

/// Owns verified historical data and an independently validated fresh target
/// description. It cannot run a service, reopen files, or mint an owner.
pub struct PreparedStorageTarget {
    pub(crate) archive: VerifiedStorageArchive,
    pub(crate) target: LinuxStorageOwnerConfig,
    historical_policy: ContentId,
    target_policy: ContentId,
    traffic: sync_extend_journal::VerifiedStorageTrafficImage,
    journal: VerifiedStorageJournalProjection,
}

impl VerifiedStorageArchive {
    /// Only location and listener mapping may change. Limits, identity approval,
    /// expiry, role and enabled state retain their exact historical values.
    /// Actual freshness and original-resource custody require a native creator.
    pub fn prepare_fresh_target(
        self,
        target: LinuxStorageOwnerConfig,
    ) -> Result<PreparedStorageTarget> {
        // Native target creators currently preserve only the fixed private
        // modes they create; reject every unproducible archived tuple before
        // any fresh owner, namespace, metadata, Journal, traffic or CAS effect.
        self.preflight_reproducible_restore_metadata()?;
        target.validate(true)?;
        if target.format_version != 2 || target.inside_image_cas.is_none() {
            return Err(ReconcileError::Invariant(
                "Storage restore requires explicit fresh inside-image CAS target",
            ));
        }
        let historical_policy = self.config().fingerprint()?;
        let target_policy = target.storage.fingerprint()?;
        let mut mapped = self.config().clone();
        mapped.data_dir.clone_from(&target.storage.data_dir);
        mapped.bind = target.storage.bind;
        if mapped != target.storage {
            return Err(ReconcileError::Invariant(
                "Storage target mapping changed historical policy beyond location/listener",
            ));
        }
        if self.physical_cas_bytes() > target.storage.max_stored_bytes
            || self.charged_traffic_bytes() > target.storage.max_traffic_bytes
        {
            return Err(ReconcileError::ResourceLimit(
                "complete historical Storage bytes exceed fresh target policy",
            ));
        }
        // The original verified archive, including untouched source policies,
        // signatures, traffic charges and metadata, remains owned by this plan.
        let traffic=self.traffic.project_fresh_target(self.config(),&target.storage,self.device(),self.inspection)?;
        let journal = self.project_fresh_target_journal(&target.storage)?;
        Ok(PreparedStorageTarget {
            archive: self,
            target,
            historical_policy,
            target_policy,
            traffic,
            journal,
        })
    }

    fn project_fresh_target_journal(
        &self,
        target: &StorageNodeConfig,
    ) -> Result<VerifiedStorageJournalProjection> {
        target.validate()?;
        let mut mapped = self.config().clone();
        mapped.data_dir.clone_from(&target.data_dir);
        mapped.bind = target.bind;
        if &mapped != target
            || target.space_id != *self.space()
            || self.device() != self.archive.device_id()
        {
            return Err(ReconcileError::Invariant(
                "Storage Journal target identity/policy mapping differs",
            ));
        }
        let bytes = self.archive.section(&ArchiveRole::Journal)
            .ok_or(ReconcileError::Invariant("Storage Journal image absent"))?;
        // The installed Journal stores the entire immutable source image in one
        // BLOB. Its existing logical inventory policy charges every BLOB byte.
        if bytes.len() as u64 > (target.max_metadata_entries as u64).saturating_mul(1024) {
            return Err(ReconcileError::ResourceLimit(
                "historical Storage Journal image exceeds target logical inventory budget",
            ));
        }
        let digest = ContentId::hash(bytes);
        let maximum = bytes.len();
        let inspect = |space: &sync_extend_core_model::SpaceId,
                       device: &sync_extend_core_model::DeviceId|
         -> Result<(u32, Vec<JournalStoredRow>)> {
            JournalBackupImage::inspect_storage_image_with_references(
                bytes,
                digest.as_str(),
                maximum,
                space,
                device,
                self.inspection,
                |_, rows, _references| {
                    Ok(rows.to_vec())
                },
            ).map_err(Into::into)
        };
        let (source_schema, source_rows) = inspect(self.space(), self.device())?;
        if source_schema != self.schema() || source_rows != self.journal_rows {
            return Err(ReconcileError::Invariant(
                "Storage historical Journal rows changed during target audit",
            ));
        }
        let (target_schema, target_rows) = inspect(&target.space_id, self.device())?;
        if target_schema != source_schema || target_rows != source_rows {
            return Err(ReconcileError::Invariant(
                "Storage mapped target Journal identity changes historical rows",
            ));
        }
        let proof=JournalBackupImage::audit_native_history_source(
            bytes.to_vec(),digest.as_str(),maximum,&target.space_id,&[],self.inspection)?;
        if proof.rows()!=target_rows||proof.source_schema()!=source_schema {
            return Err(ReconcileError::Invariant("Storage source proof differs from complete verified archive"));
        }
        let history_source_digest=proof.source_digest().clone();
        let request=sync_extend_journal::StorageFreshWriterAdmissionRequest {
            source_digest:history_source_digest.clone(),capsule_digest:self.digest().clone(),
            target:target.clone(),device:self.device().clone(),
        };
        Journal::validate_fresh_storage_history_source(&proof,&request)?;
        Ok(VerifiedStorageJournalProjection {
            rows: target_rows,
            schema_version: target_schema,
            source_digest: digest,history_source_digest,
            target_space: target.space_id.clone(),
            target_device: self.device().clone(),
        })
    }
}

impl PreparedStorageTarget {
    pub fn source_config(&self) -> &StorageNodeConfig {
        self.archive.config()
    }
    pub fn target_config(&self) -> &LinuxStorageOwnerConfig {
        &self.target
    }
    pub fn historical_policy(&self) -> &ContentId {
        &self.historical_policy
    }
    pub fn target_policy(&self) -> &ContentId {
        &self.target_policy
    }
    pub fn archive(&self) -> &VerifiedStorageArchive {
        &self.archive
    }
    pub fn traffic(&self)->&sync_extend_journal::VerifiedStorageTrafficImage{
        &self.traffic
    }
    pub fn journal(&self) -> &VerifiedStorageJournalProjection { &self.journal }
    pub(crate) fn history_request(&self)->sync_extend_journal::StorageFreshWriterAdmissionRequest {
        sync_extend_journal::StorageFreshWriterAdmissionRequest {
            source_digest:self.journal.history_source_digest().clone(),capsule_digest:self.archive.digest().clone(),
            target:self.target.storage.clone(),device:self.archive.device().clone(),
        }
    }

    /// Create the target's real protected owner from the already validated
    /// target configuration, then consume the exact prepared archive through
    /// that owner's retained creator. Partial owner acquisition stays typed.
    #[cfg(target_os="linux")]
    pub fn install_fresh_linux(
        self,
        budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> std::result::Result<SealedStorageInstallation, StorageTargetInstallFailure> {
        let owner=match crate::LinuxStorageOwner::prepare_new_with_parent_budget(self.target.clone(),budget) {
            Ok(owner)=>std::sync::Arc::new(owner),
            Err(original)=>return Err(StorageTargetInstallFailure::Owner {
                original,prepared:Box::new(self),
            }),
        };
        self.install_with_fresh_linux_owner(owner,budget).map_err(StorageTargetInstallFailure::Node)
    }

    /// Consume the prepared archive on an independently acquired fresh Linux
    /// Storage owner. This is the only constructor of the sealed installation:
    /// it keeps the real owner graph while the same creator restores identity,
    /// Journal, traffic and CAS, then re-audits all three before returning.
    #[cfg(target_os = "linux")]
    pub fn install_with_fresh_linux_owner(
        self,
        owner: std::sync::Arc<crate::LinuxStorageOwner>,
        budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> std::result::Result<SealedStorageInstallation, StorageInstallFailure> {
        if let Err(error) = owner.verify_config(&self.target.storage, true) {
            let failure = crate::LinuxStorageNodeAcquireFailure::before_owner(
                std::sync::Arc::clone(&owner), self.target.storage.clone(), budget, error, "fresh_owner_binding",
            );
            return Err(StorageInstallFailure::new(failure, self, owner, budget));
        }
        if !owner.has_inside_cas() {
            let failure = crate::LinuxStorageNodeAcquireFailure::before_owner(
                std::sync::Arc::clone(&owner), self.target.storage.clone(), budget,
                ReconcileError::Invariant("fresh Storage install requires original inside CAS"),
                "fresh_owner_cas",
            );
            return Err(StorageInstallFailure::new(failure, self, owner, budget));
        }
        let mut node = match crate::StorageNode::initialize_prepared_storage_target_retaining(
            &self, std::sync::Arc::clone(&owner), budget,
        ) {
            Ok(node) => node,
            Err(acquisition) => return Err(StorageInstallFailure::new(acquisition, self, owner, budget)),
        };
        let final_audit = (|| -> Result<()> {
            if budget.remaining().is_zero(){return Err(ReconcileError::ResourceLimit("Storage install original parent deadline exhausted before final audit"));}
            node.verify_linux_service_config(&self.target.storage)?;
            // The target has its fresh safe projection plus complete inert
            // source persistence. Historical execution rows stay in that source.
            node.verify_restored_storage_history(&self)?;
            node.linux_storage_journal_inventory()?;
            node.linux_storage_cas_inventory()?;
            node.linux_traffic_descriptor_inventory()?;
            node.status()?;
            if budget.remaining().is_zero(){return Err(ReconcileError::ResourceLimit("Storage install original parent deadline exhausted after final audit"));}
            Ok(())
        })();
        if let Err(error) = final_audit {
            let acquisition = node.retain_restore_failure(error, "sealed_install_final_audit", budget);
            return Err(StorageInstallFailure::new(acquisition, self, owner, budget));
        }
        Ok(SealedStorageInstallation {
            node:Some(node), owner:Some(owner),budget,
            source_archive: self.archive.digest().clone(),
            target_policy: self.target_policy,
            target_config: self.target.storage,
        })
    }
}

/// The only successful result of Storage restore. Fields are private, and it
/// exposes read-only health plus explicit owner close; ordinary paths cannot
/// construct one from serialized image data.
#[cfg(target_os = "linux")]
pub struct SealedStorageInstallation {
    node: Option<crate::StorageNode>,
    owner: Option<std::sync::Arc<crate::LinuxStorageOwner>>,
    budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    source_archive: ContentId,
    target_policy: ContentId,
    target_config: StorageNodeConfig,
}

#[cfg(target_os = "linux")]
impl SealedStorageInstallation {
    pub fn source_archive_digest(&self) -> &ContentId { &self.source_archive }
    pub fn target_policy_fingerprint(&self) -> &ContentId { &self.target_policy }
    pub fn status(&self) -> Result<crate::StorageNodeStatus> {
        let node=self.node.as_ref().expect("same sealed node");
        node.verify_linux_service_config(&self.target_config)?;
        node.status()
    }
    pub fn close_retaining(mut self, parent:sync_extend_platform_fs::LinuxStorageCloseBudget)
        -> std::result::Result<crate::LinuxStorageOwnerTerminal,SealedStorageCloseFailure> {
        let mut failure=SealedStorageCloseFailure {
            first:None,later:Vec::new(),node:self.node.take(),owner:self.owner.take(),
            node_failure:None,owner_failure:None,node_closed:None,closed:None,budget:self.budget.tighten(parent),
        };
        failure.advance();
        if failure.first.is_none() && failure.deadline() {
            if let Some(closed)=failure.closed.take() { return Ok(closed); }
            failure.note(ReconcileError::Invariant("sealed Storage actual owner terminal absent"));
        }
        Err(failure)
    }
    pub fn close(self) -> Result<()> {
        let budget=self.budget;
        self.close_retaining(budget).map(|_|()).map_err(SealedStorageCloseFailure::retain_and_report)
    }
}

/// A failed installation retains the typed acquisition graph and the verified
/// archive inputs. Callers can inspect the first error or tighten and retry its
/// actual close path; dropping it preserves any still-open original resources.
#[cfg(target_os = "linux")]
pub struct StorageInstallFailure {
    acquisition: Option<crate::LinuxStorageNodeAcquireFailure>,
    prepared: Box<PreparedStorageTarget>,
    close: SealedStorageCloseFailure,
}

#[cfg(target_os = "linux")]
impl StorageInstallFailure {
    fn new(acquisition:crate::LinuxStorageNodeAcquireFailure,prepared:PreparedStorageTarget,
        owner:std::sync::Arc<crate::LinuxStorageOwner>,budget:sync_extend_platform_fs::LinuxStorageCloseBudget)->Self {
        Self { acquisition:Some(acquisition),prepared:Box::new(prepared),close:SealedStorageCloseFailure {
            first:None,later:Vec::new(),node:None,owner:Some(owner),node_failure:None,
            owner_failure:None,node_closed:None,closed:None,budget,
        }}
    }
    pub fn stage(&self) -> &str { self.acquisition.as_ref().expect("installation acquisition").stage() }
    pub fn first_error(&self) -> &ReconcileError { self.acquisition.as_ref().expect("installation acquisition").first_error() }
    pub fn later_errors(&self) -> &[ReconcileError] { self.acquisition.as_ref().expect("installation acquisition").later_errors() }
    pub fn owner_close_errors(&self)->impl Iterator<Item=&ReconcileError> { self.close.first.iter().chain(self.close.later.iter()) }
    pub fn has_retained_originals(&self) -> bool {
        self.acquisition.as_ref().is_some_and(crate::LinuxStorageNodeAcquireFailure::has_retained_originals)
            ||self.close.has_retained_originals()
    }
    pub fn prepared_archive_digest(&self) -> &ContentId { self.prepared.archive().digest() }
    pub fn owner_close_failure(&self)->&SealedStorageCloseFailure { &self.close }
    pub fn close_remaining_with_budget(mut self,parent:sync_extend_platform_fs::LinuxStorageCloseBudget)->Self {
        self.close.budget=self.close.budget.tighten(parent);
        let acquisition=self.acquisition.take().expect("installation acquisition")
            .close_remaining_with_budget(self.close.budget);
        let retained=acquisition.has_retained_originals();self.acquisition=Some(acquisition);
        if !retained {self.close.advance();}
        self
    }
    pub fn retain_and_report(self)->ReconcileError {
        let mut original=self;
        let acquisition=original.acquisition.take().expect("installation acquisition");
        let first=acquisition.retain_and_report();
        let mut later=std::mem::take(&mut original.close.later);
        if let Some(error)=original.close.first.take() {later.insert(0,error);}
        let reported=if later.is_empty(){first}else{ReconcileError::Terminal{first:Box::new(first),later}};
        let _=Box::leak(Box::new(original));reported
    }
}

/// Complete failure custody for the configuration-driven protected installer.
/// Both alternatives retain their exact archive and acquired native prefixes.
#[cfg(target_os="linux")]
pub enum StorageTargetInstallFailure {
    Owner { original:crate::LinuxStorageOwnerPrepareFailure,prepared:Box<PreparedStorageTarget> },
    Node(StorageInstallFailure),
}
#[cfg(target_os="linux")]
impl StorageTargetInstallFailure {
    pub fn first_error(&self)->&ReconcileError {
        match self { Self::Owner {original,..}=>original.first_error(),Self::Node(original)=>original.first_error() }
    }
    pub fn has_retained_originals(&self)->bool {
        match self { Self::Owner {original,..}=>original.has_retained_originals(),Self::Node(original)=>original.has_retained_originals() }
    }
    pub fn prepared_archive_digest(&self)->&ContentId {
        match self { Self::Owner {prepared,..}=>prepared.archive().digest(),Self::Node(original)=>original.prepared_archive_digest() }
    }
    pub fn close_remaining_with_budget(self,budget:sync_extend_platform_fs::LinuxStorageCloseBudget)->Self {
        match self {
            Self::Owner {original,prepared}=>Self::Owner {original:original.close_remaining_with_budget(budget),prepared},
            Self::Node(original)=>Self::Node(original.close_remaining_with_budget(budget)),
        }
    }
}
#[cfg(target_os="linux")]
impl std::fmt::Debug for StorageTargetInstallFailure {
    fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        out.debug_struct("StorageTargetInstallFailure").field("first_error",self.first_error())
            .field("archive",self.prepared_archive_digest()).field("retained",&self.has_retained_originals()).finish()
    }
}

#[cfg(target_os="linux")]
impl std::fmt::Display for StorageTargetInstallFailure {
    fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        match self {
            Self::Owner { original, .. } => write!(out, "Storage owner {:?}: {}", original.stage(), original.first_error()),
            Self::Node(original) => write!(out, "Storage installation {}: {}", original.stage(), original.first_error()),
        }
    }
}
#[cfg(target_os="linux")]
impl std::error::Error for StorageTargetInstallFailure {
    fn source(&self)->Option<&(dyn std::error::Error+'static)> {Some(self.first_error())}
}

#[cfg(target_os="linux")]
impl Drop for SealedStorageInstallation {
    fn drop(&mut self) {
        if self.node.is_some() || self.owner.is_some() {
            let _=Box::leak(Box::new((self.node.take(),self.owner.take())));
        }
    }
}
/// Same-node children close before the sealed installation's original owner.
#[cfg(target_os="linux")]
pub struct SealedStorageCloseFailure {
    first:Option<ReconcileError>,later:Vec<ReconcileError>,
    node:Option<crate::StorageNode>,owner:Option<std::sync::Arc<crate::LinuxStorageOwner>>,
    node_failure:Option<crate::LinuxStorageNodeCloseFailure>,
    owner_failure:Option<crate::LinuxStorageOwnerFinishFailure>,
    node_closed:Option<crate::ClosedLinuxStorageNodeLoan>,
    closed:Option<crate::LinuxStorageOwnerTerminal>,budget:sync_extend_platform_fs::LinuxStorageCloseBudget,
}
#[cfg(target_os="linux")]
impl SealedStorageCloseFailure {
    fn note(&mut self,error:ReconcileError) {if self.first.is_none(){self.first=Some(error)}else{self.later.push(error)}}
    fn deadline(&mut self)->bool {
        if self.budget.remaining().is_zero() {
            self.note(std::io::Error::new(std::io::ErrorKind::TimedOut,"sealed Storage parent close deadline; same graph retained").into());false
        }else{true}
    }
    fn advance(&mut self) {
        if !self.deadline(){return;}
        if let Some(failure)=self.node_failure.take() {
            let (error,failure)=failure.close_remaining_with_budget(self.budget).into_error_pair();
            let retained=failure.has_retained_originals();self.note(error);self.node_failure=Some(failure);
            if retained{return;}
        }else if let Some(node)=self.node.take() {
            match node.close_linux_storage_owner_loan_retaining_with_budget(self.budget) {
                Ok(closed)=>self.node_closed=Some(closed),
                Err(failure)=>{
                    let(error,failure)=failure.into_error_pair();let retained=failure.has_retained_originals();
                    self.note(error);self.node_failure=Some(failure);if retained{return;}
                }
            }
        }
        if !self.deadline(){return;}
        if let Some(failure)=self.owner_failure.take() {
            let(error,failure)=failure.close_remaining_with_budget(self.budget).into_error_pair();
            self.note(error);self.owner_failure=Some(failure);
        }else if let Some(owner)=self.owner.take() {
            let owner=match std::sync::Arc::try_unwrap(owner) {
                Ok(owner)=>owner,
                Err(owner)=>{self.owner=Some(owner);self.note(ReconcileError::Invariant("sealed Storage original owner still has child loans"));return;}
            };
            match owner.finish_terminal_retaining(self.budget) {
                Ok(closed)=>self.closed=Some(closed),
                Err(failure)=>{let(error,failure)=failure.into_error_pair();self.note(error);self.owner_failure=Some(failure);}
            }
        }
        self.deadline();
    }
    pub fn first_error(&self)->&ReconcileError {self.first.as_ref().expect("sealed close first error")}
    pub fn later_errors(&self)->&[ReconcileError] {&self.later}
    pub fn actual_node_closed_prefix(&self)->bool {
        self.node_closed.is_some()||self.node_failure.as_ref().is_some_and(|failure|
            !failure.has_retained_originals()&&failure.actual_control_prefix_recorded())
    }
    pub fn actual_owner_closed_prefix(&self)->Option<&crate::LinuxStorageOwnerClosed> {
        self.closed.as_ref().map(crate::LinuxStorageOwnerTerminal::observation)
            .or_else(||self.owner_failure.as_ref().and_then(crate::LinuxStorageOwnerFinishFailure::actual_closed_prefix))
    }
    pub fn has_retained_originals(&self)->bool {
        self.node.is_some()||self.owner.is_some()
            ||self.node_failure.as_ref().is_some_and(crate::LinuxStorageNodeCloseFailure::has_retained_originals)
            ||self.owner_failure.as_ref().is_some_and(crate::LinuxStorageOwnerFinishFailure::has_retained_originals)
    }
    pub fn close_remaining_with_budget(mut self,parent:sync_extend_platform_fs::LinuxStorageCloseBudget)->Self {
        self.budget=self.budget.tighten(parent);self.advance();self
    }
    pub fn retain_and_report(mut self)->ReconcileError {
        let first=self.first.take().expect("sealed close first error");let later=std::mem::take(&mut self.later);
        let error=if later.is_empty(){first}else{ReconcileError::Terminal{first:Box::new(first),later}};
        let _=Box::leak(Box::new(self));error
    }
}
#[cfg(target_os="linux")]
impl std::fmt::Debug for SealedStorageCloseFailure {
    fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        out.debug_struct("SealedStorageCloseFailure").field("first",&self.first).field("later",&self.later)
            .field("retained",&self.has_retained_originals()).finish()
    }
}
#[cfg(target_os="linux")]
impl Drop for SealedStorageCloseFailure {
    fn drop(&mut self) {
        if self.has_retained_originals() {
            let _=Box::leak(Box::new((self.node.take(),self.owner.take(),self.node_failure.take(),self.owner_failure.take())));
        }
    }
}
