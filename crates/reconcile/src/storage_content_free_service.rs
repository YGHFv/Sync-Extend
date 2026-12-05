//! Owned same-invocation content-free service node.
//!
//! This is deliberately a crate-private assembly layer, not a selectable
//! general daemon factory. It accepts only the real controller, owner, paired actors,
//! and original control descriptors produced by the crate-private registered
//! acquisition path below. It is not a public daemon entry point.
//! The child listener module selects a finite registered bind/drain lifecycle;
//! it does not select application sessions, content CAS, or the complete native
//! phase enforcement map.
use crate::{LinuxStorageOwner, LinuxStorageOwnerFinishFailure, LinuxStorageOwnerPrepareFailure,
    LinuxStorageOwnerConfig, ReconcileError, Result};
use std::{fs::File, os::unix::fs::MetadataExt, sync::Arc};
use sync_extend_core_model::{storage_node::StorageNodeConfig, DeviceId};
use sync_extend_journal::{
    Journal, StorageTrafficLedger,
    LinuxServiceJournalPreparationFailure, LinuxServiceMetadataActor,
    LinuxServiceMetadataPageFailure,
    LinuxServiceMetadataPageOutcome, LinuxServiceTrafficActor,
    LinuxServiceTrafficActorFailure, LinuxServiceTrafficPageAdmission,
    LinuxServiceTrafficPreparationFailure,
};
use sync_extend_platform_fs::{
    LinuxStorageCasCoordination, LinuxStorageCloseBudget, LinuxStorageOutsideFileClosed,
    LinuxStorageServiceController, LinuxStorageServicePhase, LinuxStorageServiceProbe,
    LinuxServiceTrafficClosed, UnixFileKey, UnixOriginalResourceCloseFailure,
};
use sync_extend_transport::ForwardedPageEnvelope;

/// One exact registration graph. The fields stay private so no caller can
/// substitute a probe, stable ID, Boolean admission, or copied configuration.
#[must_use]
pub(crate) struct LinuxContentFreeStorageNode {
    controller: Option<LinuxStorageServiceController>,
    probe: LinuxStorageServiceProbe,
    owner: Option<Arc<LinuxStorageOwner>>,
    owner_failure: Option<LinuxStorageOwnerFinishFailure>,
    owner_terminal: Option<crate::LinuxStorageOwnerTerminal>,
    config: StorageNodeConfig,
    device: Option<DeviceId>,
    owner_prepare_failure: Option<LinuxStorageOwnerPrepareFailure>,
    owner_prepare_closed: bool,
    acquisition_stage: LinuxContentFreeAcquisitionStage,
    metadata: Option<LinuxServiceMetadataActor>,
    traffic: Option<LinuxServiceTrafficActor>,
    page_failure: Option<LinuxServiceMetadataPageFailure>,
    completed_page: Option<LinuxServiceMetadataPageOutcome>,
    traffic_operation_failure: Option<LinuxServiceTrafficActorFailure>,
    unconsumed_admission: Option<LinuxServiceTrafficPageAdmission>,
    metadata_close_failure: Option<LinuxServiceJournalPreparationFailure>,
    traffic_close_failure: Option<LinuxServiceTrafficPreparationFailure>,
    metadata_prepare_failure: Option<LinuxServiceJournalPreparationFailure>,
    traffic_prepare_failure: Option<LinuxServiceTrafficPreparationFailure>,
    lock: Option<File>,
    identity: Option<File>,
    traffic_closed: Option<LinuxServiceTrafficClosed>,
    lock_closed: Option<LinuxStorageOutsideFileClosed>,
    identity_closed: Option<LinuxStorageOutsideFileClosed>,
    native_failures: Vec<UnixOriginalResourceCloseFailure>,
    first_error: Option<ReconcileError>,
    later_errors: Vec<ReconcileError>,
    metadata_closed: bool,
    controls_recorded: Option<crate::storage_linux_owner::LinuxServiceControlCloseRecord>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LinuxContentFreeAcquisitionStage {
    Preflight,
    Owner,
    StorageLock,
    IdentityControl,
    Metadata,
    Traffic,
    Ready,
}

/// Exact node and owner terminals. The invocation remains in Output; this
/// value does not claim listener/session completion or output completion.
pub(crate) struct ClosedLinuxContentFreeStorageNode {
    _controller: LinuxStorageServiceController,
    _probe: LinuxStorageServiceProbe,
    // The original control terminals were transferred into the original
    // owner. Keep that actual handoff, not their now-empty source slots.
    _controls: crate::storage_linux_owner::LinuxServiceControlCloseRecord,
    owner: crate::LinuxStorageOwnerTerminal,
}
impl ClosedLinuxContentFreeStorageNode {
    pub(crate) fn owner(&self) -> &crate::LinuxStorageOwnerTerminal { &self.owner }
    pub(crate) fn native_phase_enforcement(&self) -> bool { false }
}

/// Failed operations keep their typed actor/close prefix on this same graph.
#[must_use]
pub(crate) struct LinuxContentFreeStorageNodeFailure {
    node: Option<Box<LinuxContentFreeStorageNode>>,
    before_native: Option<ReconcileError>,
}

impl LinuxContentFreeStorageNode {
    fn empty_registered(
        controller: LinuxStorageServiceController,
        config: StorageNodeConfig,
        device: DeviceId,
    ) -> Self {
        let probe = controller.probe();
        Self {
            controller: Some(controller), probe, owner: None,
            owner_failure: None, owner_terminal: None,
            config, device: Some(device), owner_prepare_failure: None,
            owner_prepare_closed: false, acquisition_stage: LinuxContentFreeAcquisitionStage::Preflight,
            metadata: None, traffic: None,
            page_failure: None, completed_page: None, traffic_operation_failure: None, unconsumed_admission: None,
            metadata_close_failure: None, traffic_close_failure: None,
            metadata_prepare_failure: None, traffic_prepare_failure: None,
            lock: None, identity: None, traffic_closed: None,
            lock_closed: None, identity_closed: None, native_failures: Vec::new(),
            first_error: None, later_errors: Vec::new(), metadata_closed: false, controls_recorded: None,
        }
    }

    /// The one service acquisition factory. The controller is consumed so the
    /// probe, original owner, lock/identity descriptors, and both SQL actors
    /// are minted under a single invocation. Callers cannot assemble a node
    /// from copied probes, paths, or caller-created admissions.
    pub(crate) fn acquire_registered(
        controller: LinuxStorageServiceController,
        owner_config: LinuxStorageOwnerConfig,
        parent: LinuxStorageCloseBudget,
    ) -> std::result::Result<Self, LinuxContentFreeStorageNodeFailure> {
        if let Err(error) = owner_config.validate(false) {
            return Err(LinuxContentFreeStorageNodeFailure {
                node: None,
                before_native: Some(error),
            });
        }
        let Some(device) = owner_config.expected_device.clone() else {
            return Err(LinuxContentFreeStorageNodeFailure {
                node: None,
                before_native: Some(ReconcileError::Invariant(
                    "registered reopen requires the exact configured device identity",
                )),
            });
        };
        let mut node = Self::empty_registered(
            controller,
            owner_config.storage.clone(),
            device,
        );
        let stamp = match node.probe.begin(LinuxStorageServicePhase::Work) {
            Ok(stamp) => stamp,
            Err(error) => {
                node.note(error.into());
                return Err(node.failure());
            }
        };
        let acquired = node.acquire_registered_resources(owner_config, parent);
        let completed = stamp.finish();
        if let Err(error) = acquired {
            node.note(error);
        }
        if let Err(error) = completed {
            node.note(error.into());
        }
        if node.first_error.is_some() {
            Err(node.failure())
        } else {
            node.acquisition_stage = LinuxContentFreeAcquisitionStage::Ready;
            Ok(node)
        }
    }

    fn acquire_registered_resources(
        &mut self,
        owner_config: LinuxStorageOwnerConfig,
        parent: LinuxStorageCloseBudget,
    ) -> Result<()> {
        let device = self.device.as_ref().expect("preflight exact device").clone();
        self.acquisition_stage = LinuxContentFreeAcquisitionStage::Owner;
        let owner = match LinuxStorageOwner::prepare_service_registered(
            owner_config,
            false,
            parent,
            self.probe.clone(),
        ) {
            Ok(owner) => Arc::new(owner),
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                self.owner_prepare_failure = Some(failure);
                return Err(error);
            }
        };
        self.owner = Some(Arc::clone(&owner));
        owner.bind_parent_close_budget(parent)?;

        self.acquisition_stage = LinuxContentFreeAcquisitionStage::StorageLock;
        self.lock = Some(owner.open_original_storage_lock_file()?);

        self.acquisition_stage = LinuxContentFreeAcquisitionStage::IdentityControl;
        self.identity = Some(owner.issue_original_identity_control_loan()?);

        self.acquisition_stage = LinuxContentFreeAcquisitionStage::Metadata;
        let metadata_preparation = match Journal::prepare_linux_service_storage_sqlite_retaining(
            owner.budget(),
            &self.config,
            &device,
        ) {
            Ok(preparation) => preparation,
            Err(failure) => {
                self.metadata_prepare_failure = Some(failure);
                return Err(ReconcileError::Invariant("registered metadata preparation failed; typed SQL/VFS prefix retained"));
            }
        };
        self.metadata = match metadata_preparation.into_storage_metadata_actor() {
            Ok(actor) => Some(actor),
            Err(failure) => {
                self.metadata_prepare_failure = Some(failure);
                return Err(ReconcileError::Invariant("registered metadata actor admission failed; typed SQL/VFS prefix retained"));
            }
        };

        self.acquisition_stage = LinuxContentFreeAcquisitionStage::Traffic;
        let namespace = owner.service_namespace()?;
        let traffic_preparation = match StorageTrafficLedger::prepare_linux_service_traffic_retaining(
            namespace,
            &self.config,
            &device,
            false,
        ) {
            Ok(preparation) => preparation,
            Err(failure) => {
                self.traffic_prepare_failure = Some(failure);
                return Err(ReconcileError::Invariant("registered traffic preparation failed; typed SQL/VFS prefix retained"));
            }
        };
        self.traffic = match traffic_preparation.into_actor() {
            Ok(actor) => Some(actor),
            Err(failure) => {
                self.traffic_prepare_failure = Some(failure);
                return Err(ReconcileError::Invariant("registered traffic actor admission failed; typed SQL/VFS prefix retained"));
            }
        };

        self.verify_registered_bindings()?;
        self.acquisition_stage = LinuxContentFreeAcquisitionStage::Ready;
        Ok(())
    }

    fn verify_registered_bindings(&self) -> Result<()> {
        let owner = self.owner.as_ref().ok_or(ReconcileError::Invariant("same acquired owner absent"))?;
        let device = self.device.as_ref().ok_or(ReconcileError::Invariant("exact service device absent"))?;
        let owner_config = owner.service_config()?;
        if !owner_config.storage.eq(&self.config) {
            return Err(ReconcileError::Invariant("registered owner storage config differs"));
        }
        if !owner.required_service_probe()?.same_graph(&self.probe) {
            return Err(ReconcileError::Invariant(
                "metadata, traffic, owner and controller must share actual registration/config/device",
            ));
        }
        self.metadata.as_ref().expect("acquired metadata actor")
            .verify_service_registration_work(&self.probe, &self.config, device)?;
        self.traffic.as_ref().expect("acquired traffic actor")
            .verify_service_registration_work(&self.probe, &self.config, device)?;
        owner.verify_original_storage_lock_file(self.lock.as_ref().ok_or(ReconcileError::Invariant("original lock FD absent"))?)?;
        owner.verify_original_identity_control(
            self.identity.as_ref().ok_or(ReconcileError::Invariant("original identity-control FD absent"))?,
            device,
        )?;
        owner.verify()
    }

    fn failure(self) -> LinuxContentFreeStorageNodeFailure {
        LinuxContentFreeStorageNodeFailure { node: Some(Box::new(self)), before_native: None }
    }

    pub(crate) fn config(&self) -> &StorageNodeConfig { &self.config }
    pub(crate) fn device(&self) -> Option<&DeviceId> { self.device.as_ref() }
    pub(crate) fn acquisition_stage(&self) -> LinuxContentFreeAcquisitionStage { self.acquisition_stage }
    pub(crate) fn native_phase_enforcement(&self) -> bool { false }

    /// Accept only the opaque admission minted by the actual paired traffic
    /// actor. The traffic actor refuses any content-bearing page before SQL.
    pub(crate) fn receive_content_free_page(
        mut self, envelope: ForwardedPageEnvelope,
    ) -> std::result::Result<(Self, LinuxServiceMetadataPageOutcome), LinuxContentFreeStorageNodeFailure> {
        let stamp = match self.probe.begin(LinuxStorageServicePhase::Work) {
            Ok(stamp) => stamp,
            Err(error) => {
                self.note(error.into());
                return Err(self.failure());
            }
        };
        if self.first_error.is_some() || self.page_failure.is_some()
            || self.traffic_operation_failure.is_some()
        {
            self.note(ReconcileError::Invariant("content-free service node is not in Business"));
            if let Err(error) = stamp.finish() { self.note(error.into()); }
            return Err(self.failure());
        }
        let Some(traffic) = self.traffic.take() else {
            self.note(ReconcileError::Invariant("same registered traffic actor is absent"));
            if let Err(error) = stamp.finish() { self.note(error.into()); }
            return Err(self.failure());
        };
        let admission = match traffic.retain_content_free_page(envelope) {
            Ok(admission) => admission,
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                self.note(ReconcileError::Journal(error));
                self.traffic_operation_failure = Some(failure);
                if let Err(error) = stamp.finish() { self.note(error.into()); }
                return Err(self.failure());
            }
        };
        let Some(metadata) = self.metadata.take() else {
            self.note(ReconcileError::Invariant("same registered metadata actor is absent"));
            // Keep the admission and its same traffic actor; no metadata SQL
            // has run and no synthetic page-failure/admission token is minted.
            self.unconsumed_admission = Some(admission);
            if let Err(error) = stamp.finish() { self.note(error.into()); }
            return Err(self.failure());
        };
        match metadata.receive_content_free_page(admission) {
            Ok((metadata, traffic, outcome)) => {
                self.metadata = Some(metadata);
                self.traffic = Some(traffic);
                match stamp.finish() {
                    Ok(()) => Ok((self, outcome)),
                    Err(error) => {
                        // Late outer refusal retains all actual page commits.
                        self.completed_page = Some(outcome);
                        self.note(error.into());
                        Err(self.failure())
                    }
                }
            }
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                self.note(ReconcileError::Journal(error));
                self.page_failure = Some(failure);
                if let Err(error) = stamp.finish() { self.note(error.into()); }
                Err(self.failure())
            }
        }
    }

    /// Close each actual child under the same Node phase, then controls, then
    /// the original owner under Owner. A failure retains the node and never
    /// treats a missing actor, SQL count, or process exit as a close receipt.
    pub(crate) fn close_retaining(
        mut self, parent: LinuxStorageCloseBudget,
    ) -> std::result::Result<ClosedLinuxContentFreeStorageNode, LinuxContentFreeStorageNodeFailure> {
        let budget = self.owner.as_ref().map_or(parent, |owner| owner.node_close_budget().tighten(parent));
        if let Err(error) = self.probe.tighten_root(budget) {
            self.note(error.into());
            return Err(self.failure());
        }

        match self.probe.phase() {
            Ok(LinuxStorageServicePhase::Work) => {
                let owner_prepare_only = self.owner.is_none()
                    && self.owner_prepare_failure.is_some()
                    && self.metadata.is_none() && self.traffic.is_none()
                    && self.page_failure.is_none() && self.traffic_operation_failure.is_none()
                    && self.metadata_prepare_failure.is_none() && self.traffic_prepare_failure.is_none()
                    && self.lock.is_none() && self.identity.is_none();
                let controller = self.controller.as_mut().expect("same invocation controller");
                let transition = if owner_prepare_only {
                    controller.stop_without_listener_or_node()
                } else {
                    controller.stop_without_listener()
                };
                if let Err(error) = transition {
                    self.note(error.into());
                    return Err(self.failure());
                }
            }
            Ok(LinuxStorageServicePhase::Node | LinuxStorageServicePhase::Owner) => {}
            _ => {
                self.note(ReconcileError::Invariant("content-free node close has wrong invocation phase"));
                return Err(self.failure());
            }
        }

        if self.probe.phase().ok() == Some(LinuxStorageServicePhase::Node) {
            let stamp = match self.probe.begin(LinuxStorageServicePhase::Node) {
                Ok(stamp) => stamp,
                Err(error) => {
                    self.note(error.into());
                    return Err(self.failure());
                }
            };
            let node_closed = self.close_node_resources(budget);
            if let Err(error) = stamp.finish() { self.note(error.into()); }
            if !node_closed {
                return Err(self.failure());
            }
            if let Err(error) = self.controller.as_mut().expect("same invocation controller").node_closed() {
                self.note(error.into());
                return Err(self.failure());
            }
        }

        if self.probe.phase().ok() == Some(LinuxStorageServicePhase::Owner) {
            let stamp = match self.probe.begin(LinuxStorageServicePhase::Owner) {
                Ok(stamp) => stamp,
                Err(error) => {
                    self.note(error.into());
                    return Err(self.failure());
                }
            };
            self.finish_owner(budget);
            if let Err(error) = stamp.finish() { self.note(error.into()); }
            if (self.owner_terminal.is_none() && !self.owner_prepare_closed)
                || self.owner_failure.as_ref().is_some_and(
                    LinuxStorageOwnerFinishFailure::has_retained_originals,
                )
            {
                return Err(self.failure());
            }
            if let Err(error) = self.controller.as_mut().expect("same invocation controller").owner_closed() {
                self.note(error.into());
                return Err(self.failure());
            }
        }

        if self.first_error.is_some() || !self.later_errors.is_empty() {
            return Err(self.failure());
        }
        if self.probe.phase().ok() != Some(LinuxStorageServicePhase::Output) {
            self.note(ReconcileError::Invariant("owner terminal did not reach Output phase"));
            return Err(self.failure());
        }
        if !self.actual_complete_node_owner_close() {
            self.note(ReconcileError::Invariant("same-graph recorded controls and actual owner terminal required"));
            return Err(self.failure());
        }
        let (Some(controls), Some(owner)) = (
            self.controls_recorded.take(), self.owner_terminal.take(),
        ) else {
            self.note(ReconcileError::Invariant("complete actual node and owner terminals required"));
            return Err(self.failure());
        };
        Ok(ClosedLinuxContentFreeStorageNode {
            _controller: self.controller.take().expect("same invocation controller"),
            _probe: self.probe.clone(), _controls: controls, owner,
        })
    }

    fn actual_complete_node_owner_close(&self) -> bool {
        self.metadata_closed
            && self.controls_recorded.as_ref().is_some_and(|record| record.matches_service(&self.probe))
            && self.owner_terminal.as_ref().is_some_and(|terminal|
                terminal.matches_service(&self.probe)
                    && terminal.observation().original_control_close.as_ref().is_some_and(|controls|
                        controls.actual_traffic_sqlite_and_vfs_closed
                            && controls.actual_all_control_descriptors_closed))
    }

    fn close_node_resources(&mut self, budget: LinuxStorageCloseBudget) -> bool {
        if let Some(record) = &self.controls_recorded {
            // The owner holds the actual transferred terminals. A retry does
            // not reconstruct them or treat empty source slots as non-acquire.
            if self.metadata_closed && record.matches_service(&self.probe) { return true; }
            self.note(ReconcileError::Invariant("recorded controls differ from original metadata graph"));
            return false;
        }
        // Preparation can fail before an actor is minted.  Retry its exact
        // retained prefix first; never manufacture an actor or a close
        // inventory from an empty Option.
        if let Some(failure) = self.metadata_prepare_failure.take() {
            let failure = failure.close_remaining_with_budget(budget);
            self.metadata_closed |= failure.actual_metadata_sql_vfs_closed();
            let complete = self.metadata_closed && !failure.has_retained_originals();
            self.metadata_prepare_failure = Some(failure);
            if !complete { return false; }
        }
        if let Some(mut failure) = self.traffic_prepare_failure.take() {
            failure = failure.close_remaining_with_budget(budget);
            if self.traffic_closed.is_none() {
                self.traffic_closed = failure.take_actual_closed_inventory();
            }
            // A preparation failure with no actual traffic terminal cannot be
            // promoted to a node close.  Keep it retained for the caller.
            let complete = self.traffic_closed.is_some() && !failure.has_retained_originals();
            self.traffic_prepare_failure = Some(failure);
            if !complete { return false; }
        }

        if let Some(mut failure) = self.page_failure.take() {
            let prior_later = failure.later_errors().len();
            failure = failure.close_remaining_with_budget(budget);
            self.metadata_closed |= failure.actual_metadata_sql_vfs_closed();
            if self.traffic_closed.is_none() {
                self.traffic_closed = failure.take_actual_traffic_closed_inventory();
            }
            if failure.later_errors().len() > prior_later {
                self.note(ReconcileError::Invariant("content-free page failure also had a close failure"));
            }
            let closed_both = self.metadata_closed && self.traffic_closed.is_some();
            self.page_failure = Some(failure);
            if !closed_both { return false; }
        }

        if let Some(mut failure) = self.traffic_operation_failure.take() {
            let prior_later = failure.later_errors().len();
            failure = failure.close_remaining_with_budget(budget);
            if self.traffic_closed.is_none() {
                self.traffic_closed = failure.take_actual_closed_inventory();
            }
            if failure.later_errors().len() > prior_later {
                self.note(ReconcileError::Invariant("traffic actor close failed after operation failure"));
            }
            let closed = self.traffic_closed.is_some() && !failure.has_retained_originals();
            self.traffic_operation_failure = Some(failure);
            if !closed { return false; }
        }

        if let Some(admission) = self.unconsumed_admission.take() {
            match admission.close_retaining(budget) {
                Ok(closed) => self.traffic_closed = Some(closed),
                Err(mut failure) => {
                    self.traffic_closed = failure.take_actual_closed_inventory();
                    let complete = self.traffic_closed.is_some() && !failure.has_retained_originals();
                    self.traffic_close_failure = Some(failure);
                    if !complete { return false; }
                }
            }
        }

        if !self.metadata_closed {
            if let Some(metadata) = self.metadata.take() {
                match metadata.close_retaining(budget) {
                    Ok(()) => self.metadata_closed = true,
                    Err(failure) => {
                        self.note(ReconcileError::Invariant("metadata SQL/VFS close did not return success"));
                        self.metadata_close_failure = Some(failure);
                        return false;
                    }
                }
            } else if let Some(failure) = self.metadata_close_failure.take() {
                self.metadata_close_failure = Some(failure.close_remaining_with_budget(budget));
                // A retained error value or an empty-resource observation is
                // not the successful SQL/VFS terminal returned by close.
                return false;
            } else {
                self.note(ReconcileError::Invariant("metadata actor absent without typed close receipt"));
                return false;
            }
        }

        if self.traffic_closed.is_none() {
            if let Some(traffic) = self.traffic.take() {
                match traffic.close_with_inventory_retaining(budget) {
                    Ok(closed) => self.traffic_closed = Some(closed),
                    Err(mut failure) => {
                        self.traffic_closed = failure.take_actual_closed_inventory();
                        self.note(ReconcileError::Invariant("traffic close did not return an unconditional terminal"));
                        let complete = self.traffic_closed.is_some() && !failure.has_retained_originals();
                        self.traffic_close_failure = Some(failure);
                        if !complete { return false; }
                    }
                }
            } else if let Some(failure) = self.traffic_close_failure.take() {
                let mut failure = failure.close_remaining_with_budget(budget);
                if self.traffic_closed.is_none() {
                    self.traffic_closed = failure.take_actual_closed_inventory();
                }
                let complete = self.traffic_closed.is_some() && !failure.has_retained_originals();
                self.traffic_close_failure = Some(failure);
                if !complete { return false; }
            } else {
                self.note(ReconcileError::Invariant("traffic actor absent without typed close receipt"));
                return false;
            }
        }

        let Some(owner) = self.owner.as_ref() else {
            self.note(ReconcileError::Invariant("same original owner absent before control close"));
            return false;
        };
        let Some(device) = self.device.as_ref() else {
            self.note(ReconcileError::Invariant("same receiving device absent before control close"));
            return false;
        };
        if let Err(error) = owner.verify_original_storage_lock_file(self.lock.as_ref().expect("same storage lock")) {
            self.note(error);
            return false;
        }
        if let Err(error) = owner.verify_original_identity_control(
            self.identity.as_ref().expect("same identity control"), device,
        ) {
            self.note(error);
            return false;
        }
        if self.lock_closed.is_none() {
            let Some(lock) = self.lock.take() else { self.note(ReconcileError::Invariant("storage lock FD absent")); return false; };
            let key = match file_key(&lock) {
                Ok(key) => key,
                Err(error) => { self.note(error.into()); self.lock = Some(lock); return false; }
            };
            match LinuxStorageCasCoordination::close_outside_regular_file_retaining(lock, key, 0) {
                Ok(closed) => self.lock_closed = Some(closed),
                Err(failure) => { self.native_failures.push(failure); self.note(ReconcileError::Invariant("storage lock close uncertain")); return false; }
            }
        }
        if self.identity_closed.is_none() {
            let Some(identity) = self.identity.take() else { self.note(ReconcileError::Invariant("identity control FD absent")); return false; };
            let key = match file_key(&identity) {
                Ok(key) => key,
                Err(error) => { self.note(error.into()); self.identity = Some(identity); return false; }
            };
            match LinuxStorageCasCoordination::close_outside_regular_file_retaining(identity, key, 32) {
                Ok(closed) => self.identity_closed = Some(closed),
                Err(failure) => { self.native_failures.push(failure); self.note(ReconcileError::Invariant("identity control close uncertain")); return false; }
            }
        }
        let owner = self.owner.as_ref().expect("same original owner");
        match owner.record_original_service_control_close_retaining(
            &mut self.traffic_closed, &mut self.lock_closed, &mut self.identity_closed,
        ) {
            Ok(record) => self.controls_recorded = Some(record),
            Err(error) => { self.note(error); return false; }
        }
        true
    }

    fn finish_owner(&mut self, budget: LinuxStorageCloseBudget) {
        if self.owner_terminal.is_some() { return; }
        if let Some(failure) = self.owner_prepare_failure.take() {
            let failure = failure.close_remaining_with_budget(budget);
            self.owner_prepare_closed = failure.service_prefix_closed(&self.probe).is_some();
            if !self.owner_prepare_closed && !failure.has_retained_originals() {
                self.note(ReconcileError::Invariant("owner preparation cleanup lacks a same-graph close prefix"));
            }
            self.owner_prepare_failure = Some(failure);
            return;
        }
        if let Some(mut failure) = self.owner_failure.take() {
            let prior_later = failure.later_errors().len();
            failure = failure.close_remaining_with_budget(budget);
            if let Some(terminal) = failure.take_service_terminal(&self.probe) {
                self.owner_terminal = Some(terminal);
            }
            if failure.later_errors().len() > prior_later {
                self.note(ReconcileError::Invariant("owner close retry added a typed failure"));
            }
            self.owner_failure = Some(failure);
            return;
        }
        let Some(owner) = self.owner.take() else {
            self.note(ReconcileError::Invariant("owner absent before actual owner terminal"));
            return;
        };
        let owner = match Arc::try_unwrap(owner) {
            Ok(owner) => owner,
            Err(owner) => {
                self.owner = Some(owner);
                self.note(ReconcileError::Invariant("same original owner still has actual loans"));
                return;
            }
        };
        match owner.finish_terminal_retaining(budget) {
            Ok(terminal) => self.owner_terminal = Some(terminal),
            Err(failure) => {
                let (error, mut failure) = failure.into_error_pair();
                self.note(error);
                if let Some(terminal) = failure.take_service_terminal(&self.probe) {
                    self.owner_terminal = Some(terminal);
                }
                self.owner_failure = Some(failure);
            }
        }
    }

    fn note(&mut self, error: ReconcileError) {
        if self.first_error.is_none() { self.first_error = Some(error); }
        else { self.later_errors.push(error); }
    }
    fn has_live_originals(&self) -> bool {
        self.owner.is_some()
            || self.owner_failure.as_ref().is_some_and(LinuxStorageOwnerFinishFailure::has_retained_originals)
            || self.owner_prepare_failure.as_ref().is_some_and(LinuxStorageOwnerPrepareFailure::has_retained_originals)
            || self.metadata.is_some() || self.traffic.is_some()
            || self.page_failure.as_ref().is_some_and(LinuxServiceMetadataPageFailure::has_retained_originals)
            || self.traffic_operation_failure.as_ref().is_some_and(LinuxServiceTrafficActorFailure::has_retained_originals)
            || self.unconsumed_admission.as_ref().is_some_and(LinuxServiceTrafficPageAdmission::has_retained_originals)
            || self.metadata_close_failure.as_ref().is_some_and(LinuxServiceJournalPreparationFailure::has_retained_originals)
            || self.traffic_close_failure.as_ref().is_some_and(LinuxServiceTrafficPreparationFailure::has_retained_originals)
            || self.metadata_prepare_failure.as_ref().is_some_and(LinuxServiceJournalPreparationFailure::has_retained_originals)
            || self.traffic_prepare_failure.as_ref().is_some_and(LinuxServiceTrafficPreparationFailure::has_retained_originals)
            || self.lock.is_some() || self.identity.is_some() || !self.native_failures.is_empty()
    }
}

fn file_key(file: &File) -> std::io::Result<UnixFileKey> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(std::io::Error::other("exact original control file required"));
    }
    Ok(UnixFileKey { device: metadata.dev(), inode: metadata.ino() })
}

impl LinuxContentFreeStorageNodeFailure {
    pub(crate) fn first_error(&self) -> Option<&ReconcileError> {
        self.before_native.as_ref().or_else(|| self.node.as_ref().and_then(|node| node.first_error.as_ref()))
    }
    pub(crate) fn later_errors(&self) -> &[ReconcileError] {
        self.node.as_ref().map_or(&[], |node| node.later_errors.as_slice())
    }
    pub(crate) fn commit_observation(&self) -> Option<&LinuxServiceMetadataPageOutcome> {
        self.node.as_ref().and_then(|node| node.completed_page.as_ref().or_else(||
            node.page_failure.as_ref().map(LinuxServiceMetadataPageFailure::commit_observation)))
    }
    pub(crate) fn has_retained_originals(&self) -> bool {
        self.node.as_deref().is_some_and(LinuxContentFreeStorageNode::has_live_originals)
    }
    pub(crate) fn acquisition_stage(&self) -> Option<LinuxContentFreeAcquisitionStage> {
        self.node.as_ref().map(|node| node.acquisition_stage)
    }
    pub(crate) fn owner_preparation_failure(&self) -> Option<&LinuxStorageOwnerPrepareFailure> {
        self.node.as_ref().and_then(|node| node.owner_prepare_failure.as_ref())
    }
    pub(crate) fn traffic_commit_facts(&self) -> Option<(bool, bool)> {
        self.node.as_ref().and_then(|node| node.traffic_operation_failure.as_ref()
            .map(|failure| (failure.committed(), failure.may_have_committed())))
    }
    pub(crate) fn actual_node_owner_closed(&self) -> bool {
        self.node.as_ref().is_some_and(|node| node.actual_complete_node_owner_close())
    }
    /// Always retry the same owned graph; no replacement owner or phase clock.
    pub(crate) fn close_same_graph(mut self, parent: LinuxStorageCloseBudget) -> Self {
        match self.node.take() {
            Some(node) => match node.close_retaining(parent) {
                Err(failure) => failure,
                Ok(_) => unreachable!("failed graph retains its first error"),
            },
            None => self,
        }
    }
    pub(crate) fn before_native(&self) -> Option<&ReconcileError> { self.before_native.as_ref() }
    pub(crate) fn native_phase_enforcement(&self) -> bool { false }
}
impl std::fmt::Debug for LinuxContentFreeStorageNodeFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("LinuxContentFreeStorageNodeFailure")
            .field("before_native", &self.before_native)
            .field("acquisition_stage", &self.acquisition_stage())
            .field("first", &self.first_error()).field("later", &self.later_errors())
            .field("retained", &self.has_retained_originals()).finish()
    }
}
impl Drop for LinuxContentFreeStorageNode {
    fn drop(&mut self) {
        if self.has_live_originals() {
            let retained = (
                self.controller.take(), self.owner.take(), self.owner_failure.take(),
                self.owner_prepare_failure.take(), self.owner_terminal.take(), self.controls_recorded.take(), self.metadata.take(), self.traffic.take(),
                self.page_failure.take(), self.traffic_operation_failure.take(), self.unconsumed_admission.take(),
                self.metadata_close_failure.take(), self.traffic_close_failure.take(),
                self.metadata_prepare_failure.take(), self.traffic_prepare_failure.take(),
                self.lock.take(), self.identity.take(), self.traffic_closed.take(),
                self.lock_closed.take(), self.identity_closed.take(), std::mem::take(&mut self.native_failures),
            );
            let _ = Box::leak(Box::new(retained));
        }
    }
}
