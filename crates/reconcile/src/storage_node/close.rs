//! Same-original Storage node terminal; children always precede parent controls.
use super::StorageNode;
use crate::{
    storage_linux_cas::{StorageCas, StorageCasCloseFailure},
    LinuxStorageOwner, ReconcileError,
};
use std::{fs::File, sync::Arc};
use sync_extend_core_model::{storage_node::StorageNodeConfig, DeviceId};
use sync_extend_journal::{
    Journal, LinuxStorageJournalCloseFailure, StorageTrafficLedger,
    StorageTrafficLedgerCloseFailure, StorageTrafficLedgerClosed,
};
use sync_extend_platform_fs::{
    LinuxStorageCasCoordination, LinuxStorageOutsideFileClosed, UnixOriginalResourceCloseFailure,
};

/// A same-node loan close, never a replacement installation or generation.
pub struct ClosedLinuxStorageNodeLoan {
    service_probe: Option<sync_extend_platform_fs::LinuxStorageServiceProbe>,
}
impl ClosedLinuxStorageNodeLoan {
    pub(crate) fn matches_service(&self,probe:&sync_extend_platform_fs::LinuxStorageServiceProbe)->bool {
        self.service_probe.as_ref().is_some_and(|actual|actual.same_graph(probe))
    }
    pub fn actual_children_and_control_descriptors_closed(&self) -> bool {
        true
    }
}

struct Originals {
    journal: Option<Journal>,
    cas: Option<StorageCas>,
    traffic: Option<StorageTrafficLedger>,
    lock: Option<File>,
    identity: Option<File>,
    owner: Option<Arc<LinuxStorageOwner>>,
    config: StorageNodeConfig,
    device: Option<DeviceId>,
}

pub struct LinuxStorageNodeCloseFailure {
    service_probe: Option<sync_extend_platform_fs::LinuxStorageServiceProbe>,
    first: Option<ReconcileError>,
    later: Vec<ReconcileError>,
    original: Option<Originals>,
    cas_failure: Option<StorageCasCloseFailure>,
    journal_failure: Option<LinuxStorageJournalCloseFailure>,
    traffic_failure: Option<StorageTrafficLedgerCloseFailure>,
    native_failures: Vec<UnixOriginalResourceCloseFailure>,
    traffic_closed: Option<StorageTrafficLedgerClosed>,
    lock_closed: Option<LinuxStorageOutsideFileClosed>,
    identity_closed: Option<LinuxStorageOutsideFileClosed>,
    controls_recorded: bool,
    acquisition: bool, had_traffic: bool, had_lock: bool, had_identity: bool,
    acquiring_thread: std::thread::ThreadId,
    budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    journal_acquisition: Option<sync_extend_journal::LinuxStorageJournalOpenFailure>,
    cas_acquisition: Option<crate::storage_linux_cas::StorageCasAcquireFailure>,
}
impl std::fmt::Debug for LinuxStorageNodeCloseFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("LinuxStorageNodeCloseFailure")
            .field("first", &self.first)
            .field("later", &self.later)
            .field("cas", &self.cas_failure)
            .field("journal", &self.journal_failure)
            .field("traffic", &self.traffic_failure)
            .field("native_failures", &self.native_failures)
            .field("controls_recorded", &self.controls_recorded)
            .field("has_retained_originals", &self.has_retained_originals())
            .finish()
    }
}
impl LinuxStorageNodeCloseFailure {
    fn note(&mut self, error: ReconcileError) {
        if self.first.is_none() {
            self.first = Some(error);
        } else {
            self.later.push(error);
        }
    }
    fn close_control(
        &mut self,
        file: &mut Option<File>,
        maximum: u64,
    ) -> Option<LinuxStorageOutsideFileClosed> {
        use std::os::unix::fs::MetadataExt;
        let original = file.take()?;
        let key = match original.metadata() {
            Ok(metadata) => sync_extend_platform_fs::UnixFileKey {
                device: metadata.dev(),
                inode: metadata.ino(),
            },
            Err(error) => {
                self.note(error.into());
                *file = Some(original);
                return None;
            }
        };
        if self.budget.remaining().is_zero() {
            self.note(ReconcileError::ResourceLimit("Storage control parent deadline after identity audit; original retained"));
            *file=Some(original);return None;
        }
        match LinuxStorageCasCoordination::close_outside_regular_file_retaining(
            original, key, maximum,
        ) {
            Ok(closed) => Some(closed),
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                self.note(error.into());
                self.native_failures.push(failure);
                None
            }
        }
    }
    fn advance(&mut self) {
        if self.original.is_none(){return;}
        if let Some(probe)=&self.service_probe {
            let result=probe.tighten_root(self.budget).and_then(|()|
                probe.check(sync_extend_platform_fs::LinuxStorageServicePhase::Node));
            if let Err(error)=result { self.note(error.into()); return; }
        }
        if std::thread::current().id()!=self.acquiring_thread {
            self.note(ReconcileError::Invariant("same acquiring thread required for Storage node terminal"));return;
        }
        if self.budget.remaining().is_zero() {
            self.note(ReconcileError::Invariant("original Storage node parent budget exhausted; actual graph retained"));return;
        }
        let Some(mut original) = self.original.take() else {
            return;
        };
        macro_rules! retain_on_deadline {
            () => {
                if self.budget.remaining().is_zero() {
                    self.note(ReconcileError::ResourceLimit(
                        "original Storage node close deadline exhausted; same graph retained"));
                    self.original = Some(original);
                    return;
                }
            };
        }
        if original.owner.is_none() {
            self.original = Some(original);
            return;
        }
        retain_on_deadline!();
        if let Some(failure)=self.cas_acquisition.take(){
            let(error,failure)=failure.close_remaining_with_budget(self.budget).into_error_pair();self.note(error);
            let retained=failure.has_retained_originals();self.cas_acquisition=Some(failure);
            if retained { self.original=Some(original);return; }
        }
        retain_on_deadline!();
        if let Some(failure)=self.journal_acquisition.take(){
            let(error,failure)=failure.close_remaining_with_budget(self.budget).into_error_pair();self.note(error.into());
            let retained=failure.has_retained_originals();self.journal_acquisition=Some(failure);
            if retained { self.original=Some(original);return; }
        }
        retain_on_deadline!();
        if let Some(failure) = self.cas_failure.take() {
            let (error, failure) = failure.close_remaining_with_budget(self.budget).into_error_pair();
            let retained = failure.has_retained_originals();
            self.note(error);
            self.cas_failure = Some(failure);
            if retained {
                self.original = Some(original);
                return;
            }
        } else if let Some(cas) = original.cas.take() {
            if let Err(failure) = cas.close_retaining_with_budget(self.budget) {
                let (error, failure) = failure.into_error_pair();
                let retained = failure.has_retained_originals();
                self.note(error);
                self.cas_failure = Some(failure);
                if retained {
                    self.original = Some(original);
                    return;
                }
            }
        }
        retain_on_deadline!();
        if let Some(failure) = self.journal_failure.take() {
            let (error, failure) = failure.close_remaining_with_budget(self.budget).into_error_pair();
            let retained = failure.has_retained_originals();
            self.note(error.into());
            self.journal_failure = Some(failure);
            if retained {
                self.original = Some(original);
                return;
            }
        } else if let Some(journal) = original.journal.take() {
            if let Err(failure) = journal.close_linux_storage_owner_connection_retaining_with_budget(self.budget) {
                let (error, failure) = failure.into_error_pair();
                let retained = failure.has_retained_originals();
                self.note(error.into());
                self.journal_failure = Some(failure);
                if retained {
                    self.original = Some(original);
                    return;
                }
            }
        }
        retain_on_deadline!();
        if let Some(failure) = self.traffic_failure.take() {
            let (error, mut failure) = failure.close_remaining_with_budget(self.budget).into_error_pair();
            let retained = failure.has_retained_originals();
            if !retained && self.traffic_closed.is_none() {
                self.traffic_closed = failure.take_actual_closed_prefix();
            }
            self.note(error.into());
            self.traffic_failure = Some(failure);
            if retained {
                self.original = Some(original);
                return;
            }
        } else if let Some(traffic) = original.traffic.take() {
            match traffic.close_linux_original_retaining_with_budget(&original.config, original.device.as_ref().expect("device before acquired traffic"),self.budget) {
                Ok(closed) => self.traffic_closed = Some(closed),
                Err(failure) => {
                    let (error, mut failure) = failure.into_error_pair();
                    let retained = failure.has_retained_originals();
                    if !retained {
                        self.traffic_closed = failure.take_actual_closed_prefix();
                    }
                    self.note(error.into());
                    self.traffic_failure = Some(failure);
                    if retained {
                        self.original = Some(original);
                        return;
                    }
                }
            }
        }
        // These cooperative controls can only end after every original
        // SQLite child and callback registration has actually finished.
        if self.traffic_failure.as_ref().is_some_and(|failure|failure.native_failure().is_some()){
            self.original=Some(original);return;
        }
        retain_on_deadline!();
        if original.lock.is_some() {
            self.lock_closed = self.close_control(&mut original.lock, 0);
        }
        retain_on_deadline!();
        if original.identity.is_some() {
            self.identity_closed = self.close_control(&mut original.identity, 32);
        }
        retain_on_deadline!();
        let owner = original
            .owner
            .as_ref()
            .expect("same acquired owner retained");
        if self.had_traffic && self.traffic_closed.is_none()
            || self.had_lock && self.lock_closed.is_none()
            || self.had_identity && self.identity_closed.is_none() {
            self.original=Some(original);return;
        }
        // A partial acquisition records only controls actually issued. In
        // particular absence of the identity loan never mints its close proof.
        if self.had_identity && !self.controls_recorded {
            match owner.record_original_control_close_retaining(
                &mut self.traffic_closed,
                &mut self.lock_closed,
                &mut self.identity_closed,
            ) {
                Ok(()) => self.controls_recorded = true,
                Err(error) => {
                    self.note(error);
                    self.original = Some(original);
                    return;
                }
            }
        }
        if let Err(error) = owner.verify() {
            self.note(error);
        }
        if !self.acquisition {
            if let Some(error) = &self.first { owner.poison_inside_cas(error); }
        }
        if self.budget.remaining().is_zero() {
            self.note(ReconcileError::ResourceLimit("original Storage node deadline exhausted after final owner audit"));
        }
        // Every node child and control original is actually closed and its
        // prefix registered. The first error still prevents a successful token.
    }
    pub(crate) fn service_closed_loan(&self,probe:&sync_extend_platform_fs::LinuxStorageServiceProbe)
        -> Option<ClosedLinuxStorageNodeLoan> {
        if self.original.is_some() || !self.native_failures.is_empty()
            || (!self.acquisition && !self.controls_recorded)
            || (self.had_identity && !self.controls_recorded)
            || !self.service_probe.as_ref().is_some_and(|actual|actual.same_graph(probe)) { return None; }
        Some(ClosedLinuxStorageNodeLoan { service_probe:self.service_probe.clone() })
    }
    pub fn first_error(&self) -> &ReconcileError {
        self.first.as_ref().expect("storage node close first error")
    }
    pub fn later_errors(&self) -> &[ReconcileError] {
        &self.later
    }
    pub fn journal_failure(&self) -> Option<&LinuxStorageJournalCloseFailure> {
        self.journal_failure.as_ref()
    }
    pub fn traffic_failure(&self) -> Option<&StorageTrafficLedgerCloseFailure> {
        self.traffic_failure.as_ref()
    }
    pub fn native_failures(&self) -> &[UnixOriginalResourceCloseFailure] {
        &self.native_failures
    }
    pub fn has_retained_originals(&self) -> bool {
        self.original.is_some()
    }
    pub fn actual_control_prefix_recorded(&self) -> bool {
        self.controls_recorded
    }
    pub fn close_remaining(mut self) -> Self {
        self.advance();
        self
    }
    pub fn close_remaining_with_budget(mut self,parent:sync_extend_platform_fs::LinuxStorageCloseBudget)->Self{
        self.budget=self.budget.tighten(parent);self.advance();self
    }
    pub fn into_error_pair(mut self) -> (ReconcileError, Self) {
        let first = self.first.take().expect("node close first error");
        let later = std::mem::take(&mut self.later);
        let error = if later.is_empty() {
            first
        } else {
            ReconcileError::Terminal {
                first: Box::new(first),
                later,
            }
        };
        let shared = Arc::new(error);
        self.first = Some(ReconcileError::SharedStorageClose(Arc::clone(&shared)));
        (ReconcileError::SharedStorageClose(shared), self)
    }
    pub fn retain_and_report(self) -> ReconcileError {
        let (reported, retained) = self.into_error_pair();
        let _ = Box::leak(Box::new(retained));
        reported
    }
}
impl Drop for LinuxStorageNodeCloseFailure {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            let _ = Box::leak(Box::new(original));
        }
    }
}

impl StorageNode {
    pub(crate) fn matches_service_invocation(&self,probe:&sync_extend_platform_fs::LinuxStorageServiceProbe)->bool {
        self.linux_storage_owner.as_ref().and_then(|owner|owner.service_probe())
            .is_some_and(|actual|actual.same_graph(probe))
    }
    pub fn close_linux_storage_owner_loan_retaining(
        self,
    ) -> std::result::Result<ClosedLinuxStorageNodeLoan, LinuxStorageNodeCloseFailure> {
        let budget=self.linux_storage_owner.as_ref().map_or_else(
            ||sync_extend_platform_fs::LinuxStorageCloseBudget::from_deadline(std::time::Instant::now(),std::time::Duration::ZERO),
            |owner|owner.node_close_budget());
        self.close_linux_storage_owner_loan_retaining_with_budget(budget)
    }
    /// The parent deadline is tightened before retirement inventory or any close.
    pub fn close_linux_storage_owner_loan_retaining_with_budget(
        self,
        parent: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> std::result::Result<ClosedLinuxStorageNodeLoan, LinuxStorageNodeCloseFailure> {
        let budget=self.linux_storage_owner.as_ref().map_or(parent, |owner|owner.node_close_budget().tighten(parent));
        let service_probe=self.linux_storage_owner.as_ref().and_then(|owner|owner.service_probe());
        let phase_error=self.linux_storage_owner.as_ref().and_then(|owner|
            owner.check_service_phase(sync_extend_platform_fs::LinuxStorageServicePhase::Node).err());
        let first = if phase_error.is_some() { phase_error } else if budget.remaining().is_zero() {
            Some(ReconcileError::Invariant("original Storage node close budget exhausted before inventory"))
        } else if self.linux_storage_owner.is_none() {
            Some(ReconcileError::Invariant(
                "explicit acquired Linux storage owner required at node close",
            ))
        } else {
            // Bind the actual owner before its synchronous inventory begins;
            // child methods read this same tightened parent, never a new clock.
            self.linux_storage_owner.as_ref().expect("checked original owner")
                .bind_parent_close_budget(budget)
                .and_then(|()|sync_extend_journal::JournalBackupImage::with_original_inspection_deadline(
                    budget.deadline(),||self.cas.remember_retirement_inventory(&self.journal)))
                .err()
        };
        let Self {
            journal,
            cas,
            traffic,
            config,
            device,
            _lock,
            linux_identity_control,
            linux_storage_owner,
            ..
        } = self;
        let mut terminal = LinuxStorageNodeCloseFailure {
            service_probe,
            first,
            later: Vec::new(),
            original: Some(Originals {
                journal: Some(journal),
                cas: Some(cas),
                traffic: Some(traffic),
                lock: Some(_lock),
                identity: linux_identity_control,
                owner: linux_storage_owner,
                config,
                device: Some(device),
            }),
            cas_failure: None,
            journal_failure: None,
            traffic_failure: None,
            native_failures: Vec::new(),
            traffic_closed: None,
            lock_closed: None,
            identity_closed: None,
            controls_recorded: false,
            acquisition: false, had_traffic: true, had_lock: true, had_identity: true,
            acquiring_thread: std::thread::current().id(), budget,
            journal_acquisition: None, cas_acquisition: None,
        };
        terminal.advance();
        if terminal.first.is_none() && terminal.original.is_none() && terminal.controls_recorded {
            return Ok(ClosedLinuxStorageNodeLoan { service_probe:terminal.service_probe.clone() });
        }
        if terminal.first.is_none() {
            terminal.note(ReconcileError::Invariant(
                "complete actual storage node close prefix absent",
            ));
        }
        Err(terminal)
    }
}

include!("acquire.rs");
