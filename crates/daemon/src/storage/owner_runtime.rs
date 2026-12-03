//! Explicit acquired Linux Storage service. This is not a sealed installation.
use super::{serve_session_observed, Result};
use std::{fmt, sync::Arc, time::{Duration, Instant}};
use sync_extend_core_model::storage_node::StorageNodeConfig;
use sync_extend_platform_fs::LinuxStorageCloseBudget;
use sync_extend_reconcile::{
    ClosedLinuxStorageNodeLoan, LinuxStorageNodeCloseFailure, LinuxStorageOwner,
    LinuxStorageOwnerFinishFailure, LinuxStorageOwnerTerminal, StorageNode,
};
use sync_extend_transport::{
    ClosedOriginalListener, OriginalListener, OriginalListenerCloseFailure, PeerIdentity,
};

struct Active {
    node: Option<StorageNode>, owner: Option<Arc<LinuxStorageOwner>>,
    listener: Option<OriginalListener>, config: StorageNodeConfig, forwarder: PeerIdentity,
    budget: LinuxStorageCloseBudget, max_sessions: u32, session_timeout: Duration,
    completed: u32,
}
impl Drop for Active {
    fn drop(&mut self) {
        if self.node.is_some() || self.owner.is_some() || self.listener.is_some() {
            let retained = (self.listener.take(), self.node.take(), self.owner.take());
            let _ = Box::leak(Box::new(retained));
        }
    }
}

/// Only this consuming native chain can issue the service terminal.
pub(crate) struct ClosedAcquiredStorageService {
    listener: ClosedOriginalListener, _node: ClosedLinuxStorageNodeLoan,
    owner: LinuxStorageOwnerTerminal, completed: u32,
}
impl ClosedAcquiredStorageService {
    pub(crate) fn output_refused(self, error: Box<dyn std::error::Error>) -> Box<dyn std::error::Error> {
        Box::new(ClosedOutputFailure { error, _actual_closed:self })
    }
    pub(crate) fn output_failure_report(&self, error:&dyn std::error::Error) -> serde_json::Value {
        let owner=self.owner.observation();
        serde_json::json!({
            "acquired_storage_service":"output_failed",
            "first_error":error.to_string().chars().take(512).collect::<String>(),
            "successful_terminal":false,
            "actual_closed_service_prefix":{
                "completed_storage_sessions":self.completed,
                "original_socket_closed":self.listener.actual_original_socket_closed(),
                "owner_closed":{
                    "all_sqlite_connections_closed":owner.all_sqlite_connections_closed,
                    "original_mount_released":owner.original_mount_released,
                    "original_loop_released":owner.original_loop_released,
                    "original_control_close":owner.original_control_close.as_ref().map(|control|serde_json::json!({
                        "actual_traffic_sqlite_and_vfs_closed":control.actual_traffic_sqlite_and_vfs_closed,
                        "actual_all_control_descriptors_closed":control.actual_all_control_descriptors_closed,
                    })),
                    "inside_cas":owner.inside_cas.as_ref().map(|inside|serde_json::json!({
                        "original_realm_file_and_lease_closed":inside.original_realm_file_and_lease_closed,
                        "original_inside_directory_fds_closed":inside.original_inside_directory_fds_closed,
                        "original_cooperative_sentinel_fds_closed":inside.original_cooperative_sentinel_fds_closed,
                    })),
                },
            },
        })
    }
    pub(crate) fn report(&self) -> serde_json::Value {
        serde_json::json!({
            "completed_storage_sessions":self.completed,
            "original_socket_closed":self.listener.actual_original_socket_closed(),
            "listening":self.listener.local_address(),
            "owner_closed":self.owner.observation(),
            "sealed_install_authority":false,"backup_complete":false,"worktree":null,
        })
    }
}

struct ClosedOutputFailure { error:Box<dyn std::error::Error>, _actual_closed:ClosedAcquiredStorageService }
impl fmt::Debug for ClosedOutputFailure {
    fn fmt(&self,out:&mut fmt::Formatter<'_>)->fmt::Result { out.debug_struct("ClosedOutputFailure").field("error",&self.error).field("actual_closed_prefix",&true).finish() }
}
impl fmt::Display for ClosedOutputFailure {
    fn fmt(&self,out:&mut fmt::Formatter<'_>)->fmt::Result { fmt::Display::fmt(&self.error,out) }
}
impl std::error::Error for ClosedOutputFailure {
    fn source(&self)->Option<&(dyn std::error::Error+'static)> { Some(self.error.as_ref()) }
}

#[derive(Clone, Copy, Debug)]
enum FailureStage { Operation(usize), Listener, Node, Owner }
pub(crate) struct AcquiredStorageServiceFailure {
    order: Vec<FailureStage>, errors: Vec<Box<dyn std::error::Error>>,
    original: Option<Active>, listener: Option<OriginalListenerCloseFailure>,
    node: Option<LinuxStorageNodeCloseFailure>, owner: Option<LinuxStorageOwnerFinishFailure>,
    listener_closed: Option<ClosedOriginalListener>, node_closed: Option<ClosedLinuxStorageNodeLoan>,
    owner_closed: Option<LinuxStorageOwnerTerminal>, budget: LinuxStorageCloseBudget,
}
impl AcquiredStorageServiceFailure {
    fn note(&mut self, error: Box<dyn std::error::Error>) {
        self.order.push(FailureStage::Operation(self.errors.len())); self.errors.push(error);
    }
    fn listener_blocks_parent(&self) -> bool {
        self.listener.as_ref().is_some_and(|failure| {
            failure.has_retained_originals() || failure.native_failure().is_some()
        })
    }
    async fn advance(&mut self) {
        let Some(mut original) = self.original.take() else { return; };
        let socket_deadline = self.budget.deadline().checked_sub(self.budget.terminal_reserve())
            .unwrap_or(self.budget.deadline());
        if let Some(failure) = self.listener.take() {
            self.listener = Some(failure.close_remaining(socket_deadline).await);
        } else if let Some(listener) = original.listener.take() {
            match listener.close_retaining(socket_deadline).await {
                Ok(closed) => self.listener_closed = Some(closed),
                Err(failure) => { self.order.push(FailureStage::Listener); self.listener = Some(failure); }
            }
        }
        if self.listener_blocks_parent() { self.original = Some(original); return; }
        if Instant::now() >= self.budget.deadline() && original.node.is_some() {
            self.note("Storage parent close deadline expired with node retained".into());
            self.original = Some(original); return;
        }
        if let Some(failure) = self.node.take() {
            self.node = Some(failure.close_remaining_with_budget(self.budget));
        } else if let Some(node) = original.node.take() {
            match node.close_linux_storage_owner_loan_retaining_with_budget(self.budget) {
                Ok(closed) => self.node_closed = Some(closed),
                Err(failure) => { self.order.push(FailureStage::Node); self.node = Some(failure); }
            }
        }
        if self.node.as_ref().is_some_and(LinuxStorageNodeCloseFailure::has_retained_originals) {
            self.original = Some(original); return;
        }
        if let Some(failure) = self.owner.take() {
            self.owner = Some(failure.close_remaining_with_budget(self.budget));
        } else if let Some(owner) = original.owner.take() {
            let owner = match Arc::try_unwrap(owner) {
                Ok(owner) => owner,
                Err(owner) => {
                    self.note("same acquired Storage owner still has actual child loans".into());
                    original.owner = Some(owner); self.original = Some(original); return;
                }
            };
            match owner.finish_terminal_retaining(self.budget) {
                Ok(closed) => self.owner_closed = Some(closed),
                Err(failure) => { self.order.push(FailureStage::Owner); self.owner = Some(failure); }
            }
        }
        if self.owner.as_ref().is_some_and(LinuxStorageOwnerFinishFailure::has_retained_originals) {
            self.original = Some(original);
        }
    }
    pub(crate) fn has_retained_originals(&self) -> bool {
        self.original.is_some() || self.listener_blocks_parent()
            || self.node.as_ref().is_some_and(LinuxStorageNodeCloseFailure::has_retained_originals)
            || self.owner.as_ref().is_some_and(LinuxStorageOwnerFinishFailure::has_retained_originals)
    }
    pub(crate) async fn close_remaining(mut self, parent: LinuxStorageCloseBudget) -> Self {
        self.budget = self.budget.tighten(parent); self.advance().await; self
    }
    fn first_error(&self) -> &(dyn std::error::Error + 'static) {
        match self.order.first().expect("service failure has first error") {
            FailureStage::Operation(index) => self.errors[*index].as_ref(),
            FailureStage::Listener => self.listener.as_ref().expect("same listener failure").first_error(),
            FailureStage::Node => self.node.as_ref().expect("same node failure").first_error(),
            FailureStage::Owner => self.owner.as_ref().expect("same owner failure").first_error(),
        }
    }
    fn report(&self) -> serde_json::Value {
        let first = self.first_error().to_string();
        let socket = self.listener_closed.as_ref().is_some_and(ClosedOriginalListener::actual_original_socket_closed)
            || self.listener.as_ref().and_then(OriginalListenerCloseFailure::actual_closed_prefix)
                .is_some_and(ClosedOriginalListener::actual_original_socket_closed);
        let node = self.node_closed.is_some() || self.node.as_ref().is_some_and(|failure| {
            !failure.has_retained_originals() && failure.actual_control_prefix_recorded()
        });
        let owner = self.owner_closed.is_some() || self.owner.as_ref()
            .is_some_and(LinuxStorageOwnerFinishFailure::actual_all_original_resources_closed);
        serde_json::json!({
            "acquired_storage_service":"failed",
            "first_error":first.chars().take(1024).collect::<String>(),
            "first_error_diagnostic_truncated":first.chars().count()>1024,
            "ordered_failure_stages":self.order.iter().take(64).map(|stage| match stage {
                FailureStage::Operation(_)=>"operation",FailureStage::Listener=>"listener",
                FailureStage::Node=>"node",FailureStage::Owner=>"owner",
            }).collect::<Vec<_>>(),
            "failure_stage_diagnostics_truncated":self.order.len()>64,
            "operation_errors":self.errors.iter().take(16).map(|error| error.to_string().chars().take(512).collect::<String>()).collect::<Vec<_>>(),
            "operation_errors_truncated":self.errors.len()>16,
            "same_original_graph_retained":self.has_retained_originals(),
            "original_socket_closed_prefix":socket,
            "actual_node_control_closed_prefix":node,
            "actual_outer_owner_closed_prefix":owner,
            "successful_terminal":false,"sealed_install_authority":false,
        })
    }
}
impl fmt::Debug for AcquiredStorageServiceFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcquiredStorageServiceFailure").field("order", &self.order)
            .field("errors", &self.errors).field("listener", &self.listener)
            .field("node", &self.node).field("owner", &self.owner)
            .field("retained", &self.has_retained_originals()).finish()
    }
}
impl fmt::Display for AcquiredStorageServiceFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.first_error()) }
}
impl std::error::Error for AcquiredStorageServiceFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(self.first_error()) }
}

/// A failed service retains its exact executor with its native graph. A later
/// same-thread Stop can drive the same tasks; a new executor is no substitute.
pub(crate) struct RetainedAcquiredStorageService {
    failed: Option<AcquiredStorageServiceFailure>,
    executor: Option<tokio::runtime::Runtime>,
    acquiring_thread: std::thread::ThreadId,
}
impl RetainedAcquiredStorageService {
    pub(crate) fn new(failed: AcquiredStorageServiceFailure, executor: tokio::runtime::Runtime) -> Self {
        Self { failed: Some(failed), executor: Some(executor), acquiring_thread: std::thread::current().id() }
    }
    pub(crate) fn has_retained_originals(&self) -> bool {
        self.failed.as_ref().expect("retained original failure").has_retained_originals()
    }
    pub(crate) fn report(&self) -> serde_json::Value {
        self.failed.as_ref().expect("same retained service failure").report()
    }
    pub(crate) fn report_bounded(&mut self, output:&mut super::owner_output::BoundedStorageOutput) {
        if std::thread::current().id() != self.acquiring_thread {
            self.note_output_failure("retained output must use actual acquiring thread".into()); return;
        }
        let report = self.report();
        if let Err(error) = self.executor.as_ref().expect("same retained executor").block_on(output.diagnostic(&report)) {
            self.note_output_failure(error);
        }
    }
    pub(crate) fn note_output_failure(&mut self, error: Box<dyn std::error::Error>) {
        self.failed.as_mut().expect("same retained service failure").note(error);
    }
    pub(crate) fn close_remaining(mut self, parent: LinuxStorageCloseBudget) -> Self {
        if std::thread::current().id() != self.acquiring_thread {
            self.failed.as_mut().expect("retained failure")
                .note("retained Storage executor must be driven on its acquiring thread".into());
            return self;
        }
        let failed = self.failed.take().expect("same retained service");
        let executor = self.executor.as_ref().expect("same retained executor");
        self.failed = Some(executor.block_on(failed.close_remaining(parent)));
        self
    }
}
impl fmt::Debug for RetainedAcquiredStorageService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetainedAcquiredStorageService").field("failure", &self.failed)
            .field("retained", &self.has_retained_originals()).finish()
    }
}
impl fmt::Display for RetainedAcquiredStorageService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.failed.as_ref().expect("retained service failure"), f)
    }
}
impl std::error::Error for RetainedAcquiredStorageService {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.failed.as_ref().expect("retained service failure"))
    }
}
impl Drop for RetainedAcquiredStorageService {
    fn drop(&mut self) {
        let Some(failed) = self.failed.take() else {
            // If unwinding interrupted a same-object retry, the native failure
            // itself already retained its graph. Do not cancel its executor.
            if let Some(executor) = self.executor.take() { let _ = Box::leak(Box::new(executor)); }
            return;
        };
        if failed.has_retained_originals() {
            // Never cancel actual original drivers or abandon their native
            // parents through Runtime::drop/shutdown on a refused Stop.
            let _ = Box::leak(Box::new((self.executor.take(), failed)));
        } else if let Some(executor) = self.executor.take() {
            executor.shutdown_background();
        }
    }
}

async fn sessions(active: &mut Active, output: &mut super::owner_output::BoundedStorageOutput) -> Result<()> {
    let node = active.node.as_mut().expect("actual acquired Storage node");
    node.verify_linux_service_config(&active.config)?;
    node.verify_forwarding_peer(&active.forwarder)?;
    let identity = node.transport_identity()?;
    super::super::shutdown::ready()?;
    // One bounded actual-resource status frame; no per-session output growth.
    output.write(&serde_json::json!({
        "acquired_storage_service":"running",
        "listening":active.listener.as_ref().expect("same acquired listener").local_address(),
        "storage_device":identity.peer_identity().device_id,
        "max_sessions":active.max_sessions,"worktree":null,
        "sealed_install_authority":false,
    }),false).await?;
    let shutdown = super::super::shutdown::requested();
    tokio::pin!(shutdown);
    let work_deadline = active.budget.deadline().checked_sub(active.budget.terminal_reserve())
        .ok_or("Storage terminal reserve exceeds parent deadline")?;
    for _ in 0..active.max_sessions {
        let listener = active.listener.as_ref().expect("same original listener");
        listener.verify_driver_admission()?;
        node.verify_linux_service_config(&active.config)?;
        let accepted = tokio::select! {
            result = &mut shutdown => { result?; return Ok(()); }
            result = tokio::time::timeout_at(work_deadline.into(),
                listener.listener().accept(&identity, &active.forwarder)) => {
                result.map_err(|_| "Storage service parent deadline")??
            }
        };
        let mut connection = accepted;
        tokio::task::yield_now().await;
        output.phase_diagnostic("session_peer_audit",None)?;
        let began=Instant::now();
        let result=node.verify_forwarding_peer(connection.peer_identity());
        let diagnostic=output.phase_diagnostic("session_peer_audit",Some(began.elapsed()));
        result?;
        diagnostic?;
        tokio::task::yield_now().await;
        let deadline = (Instant::now() + active.session_timeout).min(work_deadline);
        let result: Result<bool> = tokio::select! {
            result = &mut shutdown => result.map(|_| false).map_err(Into::into),
            result = tokio::time::timeout_at(deadline.into(),
                serve_session_observed(&active.config, node, &mut connection, |phase,elapsed| output.phase_diagnostic(phase,elapsed))) => {
                result.map_err(|_| -> Box<dyn std::error::Error> {
                    "Storage session parent deadline".into()
                }).and_then(|result| result).map(|_| true)
            }
        };
        // This drops a child endpoint loan, never claims the underlying socket
        // has closed. The same original listener/driver chain proves that later.
        drop(connection);
        if !result? { return Ok(()); }
        active.completed += 1;
    }
    Ok(())
}

/// Caller has acquired this actual owner before starting any runtime thread.
/// The caller must drive this future on that same thread and retain it on error.
pub(crate) async fn run_acquired(
    node: StorageNode, owner: Arc<LinuxStorageOwner>, config: StorageNodeConfig,
    forwarder: PeerIdentity, max_sessions: u32, session_timeout_secs: u64,
    budget: LinuxStorageCloseBudget, output: &mut super::owner_output::BoundedStorageOutput,
) -> std::result::Result<ClosedAcquiredStorageService, AcquiredStorageServiceFailure> {
    let mut failed = AcquiredStorageServiceFailure {
        order: Vec::new(), errors: Vec::new(), original: Some(Active {
            node: Some(node), owner: Some(owner), listener: None, config, forwarder,
            budget, max_sessions, session_timeout: Duration::from_secs(session_timeout_secs), completed: 0,
        }), listener: None, node: None, owner: None,
        listener_closed: None, node_closed: None, owner_closed: None, budget,
    };
    let prepared: Result<_> = (|| {
        if !(1..=1_000_000).contains(&max_sessions)
        || !(1..=86_400).contains(&session_timeout_secs) || budget.remaining().is_zero() {
            return Err("explicit bounded acquired Storage lifecycle required".into());
        }
        let active = failed.original.as_mut().expect("retained service");
        active.owner.as_ref().expect("same acquired owner").bind_parent_close_budget(budget)?;
        let node = active.node.as_mut().expect("actual acquired node");
        node.verify_linux_service_config(&active.config)?;
        node.verify_forwarding_peer(&active.forwarder)?;
        sync_extend_transport::ApplicationBudget::require_unselected_ledger_absent(&active.config.data_dir)?;
        node.recover_forwarded_pages()?;
        node.recover_forwarded_snapshots()?;
        let drivers = usize::try_from(max_sessions)?.checked_mul(2)
            .and_then(|count| count.checked_add(8)).ok_or("Storage driver bound overflow")?;
        Ok((node.transport_identity()?, drivers))
    })();
    match prepared {
        Err(error) => failed.note(error),
        Ok((identity, drivers)) => {
            let active = failed.original.as_mut().expect("retained service");
            match OriginalListener::bind(active.config.bind, &identity, &active.forwarder, None, drivers) {
                Ok(listener) => active.listener = Some(listener),
                Err(error) => { failed.order.push(FailureStage::Listener); failed.listener = Some(error); }
            }
            if failed.order.is_empty() {
                if let Err(error) = sessions(failed.original.as_mut().expect("retained service"), output).await {
                    failed.note(error);
                }
            }
        }
    }
    let completed = failed.original.as_ref().expect("retained service").completed;
    failed.advance().await;
    if failed.order.is_empty() {
        match (failed.listener_closed.take(), failed.node_closed.take(), failed.owner_closed.take()) {
            (Some(listener), Some(node), Some(owner)) => Ok(ClosedAcquiredStorageService {
                listener, _node: node, owner, completed,
            }),
            _ => { failed.note("complete actual acquired Storage terminal absent".into()); Err(failed) }
        }
    } else { Err(failed) }
}

// Capture is a distinct consuming terminal: the actual node never enters close.
#[derive(Debug)]
enum CaptureFailure {
    Service(AcquiredStorageServiceFailure),
    Source(sync_extend_reconcile::StorageCaptureFailure),
}
impl CaptureFailure {
    fn retained(&self)->bool{match self{Self::Service(failed)=>failed.has_retained_originals(),Self::Source(failed)=>failed.has_retained_originals()}}
}
enum CaptureTerminal {
    Stopped(sync_extend_reconcile::StoppedStorageCapture),
    Captured(sync_extend_reconcile::CapturedStorageArchive),
    Failed(CaptureFailure),
    Closed(sync_extend_reconcile::ClosedStoppedStorageCapture),
}
/// Exact actual Runtime custody survives capture, output refusal and close retry.
/// This is a library integration surface, not a sealed installation or CLI claim.
pub(crate) struct RetainedStoppedStorageService {
    executor:Option<tokio::runtime::Runtime>,terminal:Option<CaptureTerminal>,
    acquiring_thread:std::thread::ThreadId,output_errors:Vec<Box<dyn std::error::Error>>,
}
impl AcquiredStorageServiceFailure {
    async fn drain_listener_for_capture(&mut self){
        let Some(original)=self.original.as_mut()else{return;};
        let deadline=self.budget.deadline().checked_sub(self.budget.terminal_reserve()).unwrap_or(self.budget.deadline());
        if let Some(failure)=self.listener.take(){self.listener=Some(failure.close_remaining(deadline).await);}
        else if let Some(listener)=original.listener.take(){match listener.close_retaining(deadline).await{
            Ok(closed)=>self.listener_closed=Some(closed),
            Err(failure)=>{self.order.push(FailureStage::Listener);self.listener=Some(failure);}
        }}
        if self.listener_blocks_parent(){return;}
        if self.order.is_empty()&&self.listener_closed.is_none(){self.note("actual listener child-join/socket terminal absent for capture".into());}
    }
}
async fn quiesce_acquired(
    node:StorageNode,owner:Arc<LinuxStorageOwner>,config:StorageNodeConfig,forwarder:PeerIdentity,
    max_sessions:u32,session_timeout_secs:u64,budget:LinuxStorageCloseBudget,
    bounds:sync_extend_reconcile::StorageCaptureBounds,output:&mut super::owner_output::BoundedStorageOutput,
)->std::result::Result<sync_extend_reconcile::StoppedStorageCapture,CaptureFailure>{
    let mut failed = AcquiredStorageServiceFailure {
        order: Vec::new(), errors: Vec::new(), original: Some(Active {
            node: Some(node), owner: Some(owner), listener: None, config, forwarder,
            budget, max_sessions, session_timeout: Duration::from_secs(session_timeout_secs), completed: 0,
        }), listener: None, node: None, owner: None,
        listener_closed: None, node_closed: None, owner_closed: None, budget,
    };
    let prepared: Result<_> = (|| {
        if tokio::runtime::Handle::current().runtime_flavor()!=tokio::runtime::RuntimeFlavor::CurrentThread{
            return Err("actual original current-thread executor required for Storage capture".into());
        }
        bounds.archive.validate()?;bounds.inspection.validate()?;
        if bounds.max_content_hash_bytes==0 || bounds.max_content_hash_bytes>1024*1024*1024{return Err("bounded Storage capture full-file hash work required".into());}
        if max_sessions > 1_000_000
        || !(1..=86_400).contains(&session_timeout_secs) || budget.remaining().is_zero() {
            return Err("explicit bounded acquired Storage lifecycle required".into());
        }
        let active = failed.original.as_mut().expect("retained service");
        active.owner.as_ref().expect("same acquired owner").bind_parent_close_budget(budget)?;
        let node = active.node.as_mut().expect("actual acquired node");
        node.verify_linux_service_config(&active.config)?;
        node.verify_forwarding_peer(&active.forwarder)?;
        sync_extend_transport::ApplicationBudget::require_unselected_ledger_absent(&active.config.data_dir)?;
        node.recover_forwarded_pages()?;
        node.recover_forwarded_snapshots()?;
        let drivers = usize::try_from(max_sessions)?.checked_mul(2)
            .and_then(|count| count.checked_add(8)).ok_or("Storage driver bound overflow")?;
        Ok((node.transport_identity()?, drivers))
    })();
    match prepared {
        Err(error) => failed.note(error),
        Ok((identity, drivers)) => {
            let active = failed.original.as_mut().expect("retained service");
            match OriginalListener::bind(active.config.bind, &identity, &active.forwarder, None, drivers) {
                Ok(listener) => active.listener = Some(listener),
                Err(error) => { failed.order.push(FailureStage::Listener); failed.listener = Some(error); }
            }
            if failed.order.is_empty() && max_sessions != 0 {
                if let Err(error) = sessions(failed.original.as_mut().expect("retained service"), output).await {
                    failed.note(error);
                }
            }
        }
    }

    // sessions has returned and dropped every actual Connection child loan.
    // This call waits idle and joins every actual registered QUIC driver.
    failed.drain_listener_for_capture().await;
    if !failed.order.is_empty(){return Err(CaptureFailure::Service(failed));}
    let mut original=failed.original.take().expect("same original Storage graph");
    let listener=failed.listener_closed.take().expect("actual joined listener terminal");
    let node=original.node.take().expect("same original node before ANY node close");
    let owner=original.owner.take().expect("same original owner before ANY parent close");
    node.quiesce_linux_storage_for_capture(owner,listener,budget,bounds).map_err(CaptureFailure::Source)
}
impl RetainedStoppedStorageService {
    pub(crate) fn quiesce_for_capture(
        executor:tokio::runtime::Runtime,node:StorageNode,owner:Arc<LinuxStorageOwner>,
        config:StorageNodeConfig,forwarder:PeerIdentity,max_sessions:u32,session_timeout_secs:u64,
        budget:LinuxStorageCloseBudget,bounds:sync_extend_reconcile::StorageCaptureBounds,
        output:&mut super::owner_output::BoundedStorageOutput,
    )->Self{
        let acquiring_thread=std::thread::current().id();
        let terminal=executor.block_on(quiesce_acquired(node,owner,config,forwarder,max_sessions,session_timeout_secs,budget,bounds,output));
        Self{executor:Some(executor),terminal:Some(match terminal{Ok(source)=>CaptureTerminal::Stopped(source),Err(failed)=>CaptureTerminal::Failed(failed)}),
            acquiring_thread,output_errors:Vec::new()}
    }
    fn same_thread(&self)->bool{self.acquiring_thread==std::thread::current().id()}
    pub(crate) fn has_retained_originals(&self)->bool{match self.terminal.as_ref(){
        Some(CaptureTerminal::Stopped(_)|CaptureTerminal::Captured(_))=>true,
        Some(CaptureTerminal::Failed(failed))=>failed.retained(),_=>false,
    }}
    pub(crate) fn capture(mut self)->Self{
        if !self.output_errors.is_empty(){return self;}
        if !self.same_thread(){self.output_errors.push("same actual Storage executor thread required for capture".into());return self;}
        let terminal=self.terminal.take().expect("same actual capture terminal");
        self.terminal=Some(match terminal{
            CaptureTerminal::Stopped(source)=>match self.executor.as_ref().expect("same executor").block_on(async move{source.capture()}){
                Ok(captured)=>CaptureTerminal::Captured(captured),Err(failed)=>CaptureTerminal::Failed(CaptureFailure::Source(failed)),
            },other=>other,
        });self
    }
    pub(crate) fn archive_bytes(&self)->Option<&[u8]>{match self.terminal.as_ref(){
        Some(CaptureTerminal::Captured(captured))=>Some(captured.bytes()),
        Some(CaptureTerminal::Failed(CaptureFailure::Source(failed)))=>failed.archive_bytes_prefix(),_=>None,
    }}
    pub(crate) fn report_capture(mut self,output:&mut super::owner_output::BoundedStorageOutput)->Self{
        if !self.same_thread(){self.output_errors.push("same actual Storage executor thread required for capture output".into());return self;}
        if !self.output_errors.is_empty(){return self;}
        let Some(CaptureTerminal::Captured(captured))=self.terminal.as_ref()else{return self;};
        let report=serde_json::json!({"storage_capture":"captured_description","archive_digest":captured.digest(),
            "archive_bytes":captured.bytes().len(),"source_still_retained":true,"native_target_issuer":false,"worktree":null});
        if let Err(error)=self.executor.as_ref().expect("same executor").block_on(output.write(&report,false)){
            let message=error.to_string();self.output_errors.push(error);
            if let Some(CaptureTerminal::Captured(captured))=self.terminal.take(){
                self.terminal=Some(CaptureTerminal::Failed(CaptureFailure::Source(captured.output_refused(std::io::Error::other(message).into()))));
            }
        }
        self
    }
    pub(crate) fn close_remaining(mut self,parent:LinuxStorageCloseBudget)->Self{
        if !self.same_thread(){self.output_errors.push("same actual Storage executor thread required for capture close".into());return self;}
        let terminal=self.terminal.take().expect("same retained capture graph");
        self.terminal=Some(self.executor.as_ref().expect("same actual original executor").block_on(async move{
            let close_source=|source:sync_extend_reconcile::StoppedStorageCapture|match source.close_retaining(parent){
                Ok(closed)=>CaptureTerminal::Closed(closed),Err(failed)=>CaptureTerminal::Failed(CaptureFailure::Source(failed)),
            };
            match terminal{
                CaptureTerminal::Stopped(source)=>close_source(source),
                CaptureTerminal::Captured(captured)=>close_source(captured.into_stopped_source()),
                CaptureTerminal::Failed(CaptureFailure::Service(failed))=>CaptureTerminal::Failed(CaptureFailure::Service(failed.close_remaining(parent).await)),
                CaptureTerminal::Failed(CaptureFailure::Source(failed))=>CaptureTerminal::Failed(CaptureFailure::Source(failed.close_remaining(parent))),
                other=>other,
            }
        }));self
    }
}
impl Drop for RetainedStoppedStorageService{fn drop(&mut self){
    if self.has_retained_originals(){let original=(self.executor.take(),self.terminal.take(),std::mem::take(&mut self.output_errors));let _=Box::leak(Box::new(original));}
    else if let Some(executor)=self.executor.take(){executor.shutdown_background();}
}}

impl RetainedStoppedStorageService {
    pub(crate) fn write_archive(mut self, path: &std::path::Path, budget: LinuxStorageCloseBudget) -> Self {
        if !self.same_thread() { self.output_errors.push("Storage archive output must remain on acquiring thread".into()); return self; }
        if !self.output_errors.is_empty() { return self; }
        let Some(CaptureTerminal::Captured(captured)) = self.terminal.as_ref() else { return self; };
        let result = (|| -> Result<()> {
            use std::{io::Write, os::unix::fs::{MetadataExt, OpenOptionsExt}};
            if !path.is_absolute() || path.components().any(|part| matches!(part, std::path::Component::ParentDir | std::path::Component::CurDir)) {
                return Err("explicit normalized absolute archive output required".into());
            }
            for parent in path.parent().ok_or("archive parent absent")?.ancestors() {
                let metadata = std::fs::symlink_metadata(parent)?;
                if !metadata.is_dir() || metadata.file_type().is_symlink() { return Err("archive output has a non-directory/symlink parent".into()); }
            }
            let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
                .custom_flags(0x2_0000 | 0x8_0000).open(path)?;
            for bytes in captured.bytes().chunks(65_536) {
                if std::time::Instant::now() >= budget.deadline().checked_sub(budget.terminal_reserve()).unwrap_or(budget.deadline()) {
                    return Err("original Storage archive output deadline exhausted".into());
                }
                file.write_all(bytes)?;
            }
            file.sync_all()?;
            let metadata = file.metadata()?;
            let slot = std::fs::symlink_metadata(path)?;
            if metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 || metadata.dev() != slot.dev()
                || metadata.ino() != slot.ino() || metadata.len() != captured.bytes().len() as u64 {
                return Err("Storage archive output original private file/length changed".into());
            }
            std::fs::File::open(path.parent().expect("validated parent"))?.sync_all()?;
            Ok(())
        })();
        if let Err(error) = result { self.output_errors.push(error); }
        self
    }
    pub(crate) fn finish_capture(self, budget: LinuxStorageCloseBudget, output: &mut super::owner_output::BoundedStorageOutput) -> std::result::Result<(), Self> {
        let mut retained = self.close_remaining(budget);
        let successful = matches!(retained.terminal, Some(CaptureTerminal::Closed(_))) && retained.output_errors.is_empty();
        let first = (match retained.terminal.as_ref() {
            Some(CaptureTerminal::Failed(CaptureFailure::Service(failed))) => Some(failed.first_error().to_string()),
            Some(CaptureTerminal::Failed(CaptureFailure::Source(failed))) => Some(failed.first_error().to_string()), _ => None,
        }).or_else(|| retained.output_errors.first().map(|error| error.to_string()));
        let report = serde_json::json!({"storage_capture":if successful {"closed"} else {"failed"},
            "source_originals_retained":retained.has_retained_originals(),"actual_source_closed":matches!(retained.terminal,Some(CaptureTerminal::Closed(_))),
            "first_error":first.map(|message|message.chars().take(1024).collect::<String>()),"native_target_issuer":false,"worktree":null});
        let result = if successful { retained.executor.as_ref().expect("original executor").block_on(output.write(&report,true)) }
            else { retained.executor.as_ref().expect("original executor").block_on(output.diagnostic(&report)) };
        if let Err(error)=result { retained.output_errors.push(error); }
        if successful && retained.output_errors.is_empty() { Ok(()) } else { Err(retained) }
    }
    pub(crate) fn note_output_failure(&mut self, error: Box<dyn std::error::Error>) { self.output_errors.push(error); }
}
impl std::fmt::Debug for RetainedStoppedStorageService {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { out.debug_struct("RetainedStoppedStorageService")
        .field("originals_retained", &self.has_retained_originals()).field("output_errors", &self.output_errors).finish() }
}
impl std::fmt::Display for RetainedStoppedStorageService {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.terminal.as_ref() {
            Some(CaptureTerminal::Failed(CaptureFailure::Service(failed))) => std::fmt::Display::fmt(failed.first_error(), out),
            Some(CaptureTerminal::Failed(CaptureFailure::Source(failed))) => std::fmt::Display::fmt(failed.first_error(), out),
            _ => if let Some(error) = self.output_errors.first() { std::fmt::Display::fmt(error, out) }
                else { out.write_str("Storage capture did not produce a successful actual close terminal") },
        }
    }
}
impl std::error::Error for RetainedStoppedStorageService {}
