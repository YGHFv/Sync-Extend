//! Compatibility custody for ordinary callers of the typed Storage owner.
use super::*;

pub(super) fn check_budget(budget: LinuxStorageCloseBudget) -> Result<()> {
    if budget.remaining().is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "original storage owner invocation deadline",
        ).into());
    }
    Ok(())
}

enum Retained {
    Prepare(Box<LinuxStorageOwnerPrepareFailure>),
    Finish(Box<LinuxStorageOwnerFinishFailure>),
    Shared(Arc<LinuxStorageOwner>),
}

#[must_use]
pub struct LinuxStorageOwnerFailure {
    first: Option<ReconcileError>,
    later: Vec<ReconcileError>,
    budget: LinuxStorageCloseBudget,
    retained: Option<Retained>,
}

impl LinuxStorageOwnerFailure {
    fn new(error: ReconcileError, budget: LinuxStorageCloseBudget, retained: Option<Retained>) -> Self {
        Self { first: Some(error), later: Vec::new(), budget, retained }
    }

    fn prepare(error: ReconcileError, budget: LinuxStorageCloseBudget) -> Self {
        match error {
            ReconcileError::StorageOwnerPrepare(mut failure) => {
                let error = std::mem::replace(&mut failure.first, ReconcileError::Invariant("retained Storage acquisition"));
                let shared = Arc::new(error);
                failure.first = ReconcileError::SharedStorageClose(Arc::clone(&shared));
                let later = std::mem::take(&mut failure.later);
                let mut result = Self::new(ReconcileError::SharedStorageClose(shared),budget,Some(Retained::Prepare(failure)));
                result.later = later;
                result
            }
            error => Self::new(error, budget, None),
        }
    }

    pub fn first_error(&self) -> &ReconcileError { self.first.as_ref().expect("original error") }
    pub fn later_errors(&self) -> &[ReconcileError] { &self.later }
    pub fn budget(&self) -> LinuxStorageCloseBudget { self.budget }
    pub fn has_shared_owner(&self) -> bool { matches!(self.retained, Some(Retained::Shared(_))) }
    pub fn has_retained_originals(&self) -> bool {
        match &self.retained {
            Some(Retained::Shared(_)) => true,
            Some(Retained::Prepare(failure)) => failure.has_retained_originals(),
            Some(Retained::Finish(failure)) => failure.has_retained_originals(),
            None => false,
        }
    }
    pub fn uncertain_child_closes(&self) -> usize {
        match &self.retained {
            Some(Retained::Finish(failure)) => failure.native_failures().len()
                + usize::from(failure.metadata_failure().is_some())
                + usize::from(failure.cas_failure().is_some())
                + usize::from(failure.coordination_failure().is_some()),
            Some(Retained::Prepare(failure)) => failure.originals.as_ref().map_or(0, |originals| {
                usize::from(originals.native_failure.is_some()) + usize::from(originals.metadata_failure.is_some())
                    + usize::from(originals.cas_failure.is_some()) + usize::from(originals.coordination_failure.is_some())
            }),
            _ => 0,
        }
    }
    pub fn with_prior_error(mut self, prior: ReconcileError) -> Self {
        if let Some(first) = self.first.replace(prior) { self.later.insert(0, first); }
        self
    }
    pub fn close_remaining_with_budget(mut self, requested: LinuxStorageCloseBudget) -> Self {
        self.budget = self.budget.tighten(requested);
        self.retained = match self.retained.take() {
            Some(Retained::Prepare(failure)) => {
                let mut failure = failure.close_remaining_with_budget(self.budget);
                self.later.append(&mut failure.later);
                Some(Retained::Prepare(Box::new(failure)))
            }
            Some(Retained::Shared(owner)) => match Arc::try_unwrap(owner) {
                Ok(owner) => match owner.finish_terminal_retaining(self.budget) {
                    Ok(_) => None,
                    Err(failure) => {
                        let (error, retained) = failure.into_error_pair();
                        self.later.push(error);
                        Some(Retained::Finish(Box::new(retained)))
                    }
                },
                Err(owner) => {
                    self.later.push(ReconcileError::Invariant("actual storage owner still has live original loans"));
                    Some(Retained::Shared(owner))
                }
            },
            Some(Retained::Finish(failure)) => {
                let mut failure = failure.close_remaining_with_budget(self.budget);
                self.later.append(&mut failure.later);
                Some(Retained::Finish(Box::new(failure)))
            }
            None => None,
        };
        self
    }
    pub fn retain_and_report(mut self) -> ReconcileError {
        ReconcileError::Terminal { first: Box::new(self.first.take().expect("original error")), later: std::mem::take(&mut self.later) }
    }
}

impl Drop for LinuxStorageOwnerFailure {
    fn drop(&mut self) {
        if let Some(Retained::Shared(owner)) = self.retained.take() { let _ = Arc::into_raw(owner); }
    }
}
impl std::fmt::Debug for LinuxStorageOwnerFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("LinuxStorageOwnerFailure").field("first", &self.first).field("later", &self.later)
            .field("budget", &self.budget).field("retained", &self.has_retained_originals()).finish()
    }
}
impl std::fmt::Display for LinuxStorageOwnerFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{}; later storage failures: {:?}; retained originals: {}; uncertain child closes: {}",
            self.first_error(), self.later_errors(), self.has_retained_originals(), self.uncertain_child_closes())
    }
}
impl std::error::Error for LinuxStorageOwnerFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(self.first_error()) }
}

impl LinuxStorageOwner {
    pub fn prepare_new_retaining(config: LinuxStorageOwnerConfig, parent: LinuxStorageCloseBudget) -> std::result::Result<Self, LinuxStorageOwnerFailure> {
        Self::prepare(config, true, Some(parent)).map_err(|error| LinuxStorageOwnerFailure::prepare(error,parent))
    }
    pub fn reopen_existing_retaining(config: LinuxStorageOwnerConfig, parent: LinuxStorageCloseBudget) -> std::result::Result<Self, LinuxStorageOwnerFailure> {
        Self::prepare(config, false, Some(parent)).map_err(|error| LinuxStorageOwnerFailure::prepare(error,parent))
    }
    pub fn invocation_budget(&self) -> Option<LinuxStorageCloseBudget> { self.invocation_budget }
    pub fn finish_shared_retaining(owner: Arc<Self>, parent: LinuxStorageCloseBudget) -> std::result::Result<LinuxStorageOwnerClosed,LinuxStorageOwnerFailure> {
        let budget = owner.tighten_original_close_budget(parent);
        match Arc::try_unwrap(owner) {
            Ok(owner) => owner.finish_retaining(budget),
            Err(owner) => Err(LinuxStorageOwnerFailure::new(ReconcileError::Invariant("storage-only node retained its live original owner"),budget,Some(Retained::Shared(owner)))),
        }
    }
    pub fn finish_retaining(self, parent: LinuxStorageCloseBudget) -> std::result::Result<LinuxStorageOwnerClosed,LinuxStorageOwnerFailure> {
        let budget = self.tighten_original_close_budget(parent);
        self.finish_terminal_retaining(budget).map(|terminal| terminal.observation).map_err(|failure| {
            let (error, retained) = failure.into_error_pair();
            LinuxStorageOwnerFailure::new(error,budget,Some(Retained::Finish(Box::new(retained))))
        })
    }
}
