//! Bounded invocation custody at the storage-owner/namespace boundary.
//! Child CAS/metadata APIs still expose consuming closes; any such error is
//! terminal uncertainty and never authorizes a parent namespace release.
use super::*;
use sync_extend_platform_fs::{
    LinuxNamespaceAcquireFailure, LinuxNamespaceCloseFailure, LinuxStorageCloseBudget,
};

pub(super) fn check_budget(budget: LinuxStorageCloseBudget) -> Result<()> {
    if budget.remaining().is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "original storage owner invocation deadline",
        )
        .into());
    }
    Ok(())
}

pub(super) enum NamespaceOriginal {
    Live(Arc<LinuxNamespaceCapability>),
    Acquire(LinuxNamespaceAcquireFailure),
    Close(LinuxNamespaceCloseFailure),
}

/// Actual owners enter slots before their next fallible validation. No path or
/// serialized observation can rebuild these resources after a failure.
#[derive(Default)]
pub(super) struct OwnerOriginals {
    pub root: Option<File>,
    pub namespace: Option<NamespaceOriginal>,
    pub children: OwnerChildren,
    // A consuming child close returned an error. Its integer FDs are never
    // retried, and the namespace remains retained rather than called Closed.
    pub uncertain_child_closes: usize,
}

#[derive(Default)]
pub(super) struct OwnerChildren {
    pub metadata: Option<LinuxMetadataBudget>,
    pub inside_cas: Option<LinuxStorageCas>,
    pub coordination: Option<LinuxStorageCasCoordination>,
    pub inventory: Option<LinuxStorageRetirementInventoryContext>,
}

impl OwnerOriginals {
    fn has_retained_originals(&self) -> bool {
        self.root.is_some()
            || self.children.metadata.is_some()
            || self.children.inside_cas.is_some()
            || self.children.coordination.is_some()
            || self.uncertain_child_closes != 0
            || self
                .namespace
                .as_ref()
                .is_some_and(|original| match original {
                    NamespaceOriginal::Live(_) => true,
                    NamespaceOriginal::Acquire(failure) => !failure.actual_closed(),
                    NamespaceOriginal::Close(failure) => !failure.actual_closed(),
                })
    }

    pub(super) fn open_root(&mut self, path: &Path, budget: LinuxStorageCloseBudget) -> Result<()> {
        check_budget(budget)?;
        absolute(path)?;
        crate::check_ancestors(path)?;
        let before = fs::symlink_metadata(path)?;
        private(&before, true)?;
        check_budget(budget)?;
        self.root = Some(
            OpenOptions::new()
                .read(true)
                .custom_flags(NO_FOLLOW | CLOSE_ON_EXEC | NONBLOCK | DIRECTORY)
                .open(path)?,
        );
        // The exact successful File is already retained even if metadata,
        // identity, private policy, budget, or the later flock refuses.
        let opened = self
            .root
            .as_ref()
            .expect("original outside root")
            .metadata()?;
        private(&opened, true)?;
        if before.file_type().is_symlink() || identity(&before) != identity(&opened) {
            return Err(ReconcileError::Unstable);
        }
        check_budget(budget)
    }
}

/// Ordered real failures and the original partial acquisition/close graph.
/// Dropping it retains outstanding resources until process exit; it performs
/// no implicit replacement opens, close retries, or mount effects.
#[must_use]
pub struct LinuxStorageOwnerFailure {
    first: Option<ReconcileError>,
    later: Vec<ReconcileError>,
    budget: LinuxStorageCloseBudget,
    originals: Option<OwnerOriginals>,
    shared_owner: Option<Arc<LinuxStorageOwner>>,
}

impl std::fmt::Debug for LinuxStorageOwnerFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("LinuxStorageOwnerFailure")
            .field("first", &self.first)
            .field("later", &self.later)
            .field("budget", &self.budget)
            .field("has_retained_originals", &self.has_retained_originals())
            .field("has_shared_owner", &self.shared_owner.is_some())
            .field("uncertain_child_closes", &self.uncertain_child_closes())
            .finish()
    }
}

impl std::fmt::Display for LinuxStorageOwnerFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            out,
            "{}; later storage failures: {:?}; retained originals: {}; uncertain child closes: {}",
            self.first_error(),
            self.later_errors(),
            self.has_retained_originals(),
            self.uncertain_child_closes()
        )
    }
}

impl std::error::Error for LinuxStorageOwnerFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.first_error())
    }
}

impl LinuxStorageOwnerFailure {
    pub(super) fn new(
        first: ReconcileError,
        originals: OwnerOriginals,
        budget: LinuxStorageCloseBudget,
    ) -> Self {
        Self {
            first: Some(first),
            later: Vec::new(),
            budget,
            originals: Some(originals),
            shared_owner: None,
        }
    }

    pub fn first_error(&self) -> &ReconcileError {
        self.first.as_ref().expect("original storage failure")
    }

    pub fn later_errors(&self) -> &[ReconcileError] {
        &self.later
    }

    pub fn budget(&self) -> LinuxStorageCloseBudget {
        self.budget
    }

    pub fn has_retained_originals(&self) -> bool {
        self.shared_owner.is_some()
            || self
                .originals
                .as_ref()
                .is_some_and(OwnerOriginals::has_retained_originals)
    }

    pub fn has_shared_owner(&self) -> bool {
        self.shared_owner.is_some()
    }

    pub fn uncertain_child_closes(&self) -> usize {
        self.originals
            .as_ref()
            .map_or(0, |original| original.uncertain_child_closes)
    }

    fn note(&mut self, error: ReconcileError) {
        if self.first.is_none() {
            self.first = Some(error);
        } else {
            self.later.push(error);
        }
    }

    /// Preserve a prior command/observation failure as the real first object;
    /// this close graph and its original error become later failures.
    pub fn with_prior_error(mut self, prior: ReconcileError) -> Self {
        if let Some(first) = self.first.replace(prior) {
            self.later.insert(0, first);
        }
        self
    }

    /// Retry ending the same graph, with the original deadline only tightened.
    /// Consuming child close APIs are invoked once even after the operation
    /// expires. Namespace effects still require the unexpired original parent.
    pub fn close_remaining_with_budget(mut self, parent: LinuxStorageCloseBudget) -> Self {
        self.budget = self.budget.tighten(parent);
        if let Some(owner) = self.shared_owner.take() {
            match Arc::try_unwrap(owner) {
                Ok(owner) => {
                    if let Err(mut failure) = owner.finish_retaining(self.budget) {
                        if let Some(error) = failure.first.take() {
                            self.note(error);
                        }
                        for error in std::mem::take(&mut failure.later) {
                            self.note(error);
                        }
                        self.originals = failure.originals.take();
                        self.shared_owner = failure.shared_owner.take();
                    }
                    return self;
                }
                Err(owner) => {
                    self.shared_owner = Some(owner);
                    self.note(ReconcileError::Invariant(
                        "actual storage owner still has live original loans",
                    ));
                    return self;
                }
            }
        }
        self.advance();
        self
    }

    fn advance(&mut self) {
        let Some(mut original) = self.originals.take() else {
            return;
        };
        if let Err(error) = check_budget(self.budget) {
            self.note(error);
        }
        // Do not consume a parent while a real child still borrows it. Failed
        // child-consuming APIs cannot provide a new close certificate.
        if let Some(NamespaceOriginal::Live(owner)) = &original.namespace {
            let base = 1
                + usize::from(original.children.inside_cas.is_some())
                + usize::from(original.children.coordination.is_some());
            if Arc::strong_count(owner) != base {
                self.note(ReconcileError::Invariant(
                    "original namespace still has active Journal/CAS/guard loans",
                ));
                self.originals = Some(original);
                return;
            }
        }
        if let Some(metadata) = &original.children.metadata {
            match metadata.receipt() {
                Ok(receipt) if receipt.storage_active_sqlite_files == Some(0) => {}
                Ok(_) => {
                    self.note(ReconcileError::Invariant(
                        "actual full-FD SQLite files remain active",
                    ));
                    self.originals = Some(original);
                    return;
                }
                Err(error) => {
                    self.note(error.into());
                    self.originals = Some(original);
                    return;
                }
            }
        }
        let mut child_errors = Vec::new();
        if let Some(cas) = original.children.inside_cas.take() {
            let closed = if let Some(inventory) = &original.children.inventory {
                cas.close_with_retirement_prefixes(inventory)
            } else {
                cas.close()
            };
            if let Err(error) = closed {
                child_errors.push(error);
            }
        }
        if let Some(coordination) = original.children.coordination.take() {
            if let Err(error) = coordination.close() {
                child_errors.push(error);
            }
        }
        if let Some(metadata) = original.children.metadata.take() {
            if let Err(error) = metadata.close_original() {
                child_errors.push(error);
            }
        }
        original.uncertain_child_closes += child_errors.len();
        for error in child_errors {
            self.note(error.into());
        }
        // The child APIs above have no retaining failure type. Their refusal
        // therefore cannot authorize closing the enclosing root/namespace.
        if original.uncertain_child_closes != 0 {
            self.originals = Some(original);
            return;
        }
        if let Some(root) = original.root.take() {
            if let Err(error) = LinuxStorageCasCoordination::close_outside_root(root) {
                original.uncertain_child_closes += 1;
                self.note(error.into());
                self.originals = Some(original);
                return;
            }
        }
        if let Some(namespace) = original.namespace.take() {
            original.namespace = match namespace {
                NamespaceOriginal::Live(owner) => match Arc::try_unwrap(owner) {
                    Ok(owner) => match owner.release_unarmed_mount_retaining(self.budget) {
                        Ok(_) => None,
                        Err(failure) => {
                            let (error, failure) = failure.into_error_pair();
                            self.note(error.into());
                            Some(NamespaceOriginal::Close(failure))
                        }
                    },
                    Err(owner) => {
                        self.note(ReconcileError::Invariant(
                            "original namespace loan survived child closure",
                        ));
                        Some(NamespaceOriginal::Live(owner))
                    }
                },
                NamespaceOriginal::Acquire(failure) => {
                    let failure = failure.close_remaining_with_budget(self.budget);
                    let (error, failure) = failure.into_error_pair();
                    self.note(error.into());
                    Some(NamespaceOriginal::Acquire(failure))
                }
                NamespaceOriginal::Close(failure) => {
                    let failure = failure.close_remaining_with_budget(self.budget);
                    let (error, failure) = failure.into_error_pair();
                    self.note(error.into());
                    Some(NamespaceOriginal::Close(failure))
                }
            };
        }
        self.originals = Some(original);
    }

    pub fn retain_and_report(mut self) -> ReconcileError {
        let first = self.first.take().expect("original storage error");
        let later = std::mem::take(&mut self.later);
        // Drop retains just outstanding resources, while the error keeps the
        // actual ReconcileError/io::Error objects and their source chains.
        ReconcileError::Terminal {
            first: Box::new(first),
            later,
        }
    }
}

impl Drop for LinuxStorageOwnerFailure {
    fn drop(&mut self) {
        if let Some(owner) = self.shared_owner.take() {
            let _ = Arc::into_raw(owner);
        }
        if let Some(original) = self.originals.take() {
            if original.has_retained_originals() {
                let _ = Box::leak(Box::new(original));
            }
        }
    }
}

struct CloseObservation {
    process_start_ticks: u64,
    inside: bool,
    layout: Option<LinuxStorageInsideCasObservation>,
    control: Option<LinuxStorageControlClosedObservation>,
}

impl LinuxStorageOwner {
    pub fn prepare_new_retaining(
        config: LinuxStorageOwnerConfig,
        parent: LinuxStorageCloseBudget,
    ) -> std::result::Result<Self, LinuxStorageOwnerFailure> {
        Self::prepare_with_custody(config, true, parent)
    }

    pub fn reopen_existing_retaining(
        config: LinuxStorageOwnerConfig,
        parent: LinuxStorageCloseBudget,
    ) -> std::result::Result<Self, LinuxStorageOwnerFailure> {
        Self::prepare_with_custody(config, false, parent)
    }

    pub fn invocation_budget(&self) -> Option<LinuxStorageCloseBudget> {
        self.invocation_budget
    }

    fn verify_original_close_loans_ended(&self) -> Result<()> {
        let base = 1
            + usize::from(self.inside_cas.is_some())
            + usize::from(self.cas_coordination.is_some());
        if Arc::strong_count(&self.owner) != base {
            return Err(ReconcileError::Invariant(
                "actual original namespace child loans remain active",
            ));
        }
        if self.budget.receipt()?.storage_active_sqlite_files != Some(0) {
            return Err(ReconcileError::Invariant(
                "actual full-FD SQLite files remain active",
            ));
        }
        if self.control_loan_issued.load(Ordering::Acquire)
            && self
                .control_closed
                .lock()
                .map_err(|_| ReconcileError::Invariant("original control close mutex poisoned"))?
                .is_none()
        {
            return Err(ReconcileError::Invariant(
                "actual original traffic, lock and identity closes absent",
            ));
        }
        Ok(())
    }

    pub fn finish_shared_retaining(
        owner: Arc<Self>,
        parent: LinuxStorageCloseBudget,
    ) -> std::result::Result<LinuxStorageOwnerClosed, LinuxStorageOwnerFailure> {
        let budget = owner
            .invocation_budget
            .map_or(parent, |budget| budget.tighten(parent));
        match Arc::try_unwrap(owner) {
            Ok(owner) => owner.finish_retaining(budget),
            Err(owner) => Err(LinuxStorageOwnerFailure {
                first: Some(ReconcileError::Invariant(
                    "storage-only node retained its live original owner",
                )),
                later: Vec::new(),
                budget,
                originals: None,
                shared_owner: Some(owner),
            }),
        }
    }

    fn into_close_originals(self) -> (OwnerOriginals, CloseObservation, Vec<ReconcileError>) {
        let inside = self.has_inside_cas();
        let mut errors = Vec::new();
        let verified = if inside {
            self.verify_finish_constraints()
        } else {
            self.verify()
        };
        if let Err(error) = verified {
            errors.push(error);
        }
        let layout = match self.inside_cas_observation() {
            Ok(layout) => layout,
            Err(error) => {
                errors.push(error);
                None
            }
        };
        let Self {
            owner,
            budget,
            root,
            inside_cas,
            cas_coordination,
            process_start_ticks,
            retirement_inventory,
            control_loan_issued,
            control_closed,
            ..
        } = self;
        let inventory = match retirement_inventory.into_inner() {
            Ok(value) => value,
            Err(poisoned) => {
                errors.push(ReconcileError::Invariant(
                    "original retirement accounting mutex poisoned",
                ));
                poisoned.into_inner()
            }
        };
        let control_closed = match control_closed.into_inner() {
            Ok(value) => value,
            Err(poisoned) => {
                errors.push(ReconcileError::Invariant(
                    "original control close mutex poisoned",
                ));
                poisoned.into_inner()
            }
        };
        if control_loan_issued.load(Ordering::Acquire) && control_closed.is_none() {
            errors.push(ReconcileError::Invariant(
                "actual original traffic, lock and identity closes absent",
            ));
        }
        let control = control_closed
            .as_ref()
            .map(|closed| LinuxStorageControlClosedObservation {
                traffic_original_file_count: closed._traffic.original().files.len(),
                traffic_original_directory_descriptor_count: closed
                    ._traffic
                    .original()
                    .retained_directory_descriptors,
                traffic_duplicate_main: closed._traffic.original_duplicate_identity().into(),
                storage_lock: closed._lock.identity().into(),
                device_secret: closed._identity.identity().into(),
                actual_traffic_sqlite_and_vfs_closed: true,
                actual_all_control_descriptors_closed: true,
            });
        (
            OwnerOriginals {
                root: Some(root),
                namespace: Some(NamespaceOriginal::Live(owner)),
                children: OwnerChildren {
                    metadata: Some(budget),
                    inside_cas,
                    coordination: cas_coordination,
                    inventory,
                },
                uncertain_child_closes: 0,
            },
            CloseObservation {
                process_start_ticks,
                inside,
                layout,
                control,
            },
            errors,
        )
    }

    /// One bounded terminal invocation. Legacy finish remains a distinct later
    /// epoch; typed owners preserve their original acquisition parent here.
    pub fn finish_retaining(
        self,
        parent: LinuxStorageCloseBudget,
    ) -> std::result::Result<LinuxStorageOwnerClosed, LinuxStorageOwnerFailure> {
        let budget = self
            .invocation_budget
            .map_or(parent, |budget| budget.tighten(parent));
        if let Err(error) = self.verify_original_close_loans_ended() {
            return Err(LinuxStorageOwnerFailure {
                first: Some(error),
                later: Vec::new(),
                budget,
                originals: None,
                shared_owner: Some(Arc::new(self)),
            });
        }
        let (mut originals, observation, mut errors) = self.into_close_originals();
        // Capture the real receipt only from the actual consuming metadata
        // close. No failed observation is a replacement close certificate.
        let mut metadata = None;
        let mut failure = LinuxStorageOwnerFailure {
            first: None,
            later: Vec::new(),
            budget,
            originals: None,
            shared_owner: None,
        };
        for error in errors.drain(..) {
            failure.note(error);
        }
        if let Err(error) = check_budget(budget) {
            failure.note(error);
        }
        let base = 1
            + usize::from(originals.children.inside_cas.is_some())
            + usize::from(originals.children.coordination.is_some());
        let loans = matches!(&originals.namespace, Some(NamespaceOriginal::Live(owner)) if Arc::strong_count(owner) != base);
        let active = originals
            .children
            .metadata
            .as_ref()
            .map(|metadata| metadata.receipt());
        let can_close = match active {
            Some(Ok(receipt)) if receipt.storage_active_sqlite_files == Some(0) => !loans,
            Some(Err(error)) => {
                failure.note(error.into());
                false
            }
            _ => false,
        };
        if !can_close {
            failure.note(ReconcileError::Invariant(
                "actual storage child loans prevent original close",
            ));
            failure.originals = Some(originals);
            return Err(failure);
        }
        if let Some(cas) = originals.children.inside_cas.take() {
            let closed = if let Some(inventory) = &originals.children.inventory {
                cas.close_with_retirement_prefixes(inventory)
            } else {
                cas.close()
            };
            if let Err(error) = closed {
                originals.uncertain_child_closes += 1;
                failure.note(error.into());
            }
        }
        if let Some(coordination) = originals.children.coordination.take() {
            if let Err(error) = coordination.close() {
                originals.uncertain_child_closes += 1;
                failure.note(error.into());
            }
        }
        if let Some(original) = originals.children.metadata.take() {
            let persistent = original.persistent_owner_generation();
            match original.close_original() {
                Ok(receipt) => metadata = Some(metadata_observation(receipt, persistent)),
                Err(error) => {
                    originals.uncertain_child_closes += 1;
                    failure.note(error.into());
                }
            }
        }
        failure.originals = Some(originals);
        failure.advance();
        if let Err(error) = check_budget(budget) {
            failure.note(error);
        }
        if failure.has_retained_originals() {
            if failure.first.is_none() {
                failure.note(ReconcileError::Invariant(
                    "original storage graph remains retained",
                ));
            }
            return Err(failure);
        }
        if failure.first.is_some() {
            return Err(failure);
        }
        let Some(metadata) = metadata else {
            failure.note(ReconcileError::Invariant(
                "actual original metadata close receipt absent",
            ));
            return Err(failure);
        };
        let inside_cas = if observation.inside {
            let Some(original_layout) = observation.layout else {
                failure.note(ReconcileError::Invariant(
                    "actual original inside layout absent at close",
                ));
                return Err(failure);
            };
            Some(LinuxStorageInsideCasClosed {
                original_layout,
                original_realm_file_and_lease_closed: true,
                original_inside_directory_fds_closed: true,
                original_cooperative_sentinel_fds_closed: true,
                retired_native_cleanup_authority: false,
            })
        } else {
            None
        };
        Ok(LinuxStorageOwnerClosed {
            format_version: if observation.inside { 2 } else { 1 },
            process_id: std::process::id(),
            process_start_ticks: observation.process_start_ticks,
            metadata,
            all_sqlite_connections_closed: true,
            original_mount_released: true,
            original_loop_released: true,
            helpers_started: false,
            pending_resume_authority: false,
            inside_cas,
            original_control_close: observation.control,
        })
    }
}
