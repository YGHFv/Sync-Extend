//! Acquisition custody for the original outside CAS coordination sentinel.
use super::*;

#[derive(Clone, Copy, Debug)]
pub enum LinuxStorageCasCoordinationAcquireStage {
    Preflight,
    Parent,
    Sentinel,
    Sync,
    Audit,
}

#[must_use]
pub struct LinuxStorageCasCoordinationAcquireFailure {
    first: Option<io::Error>,
    later: Vec<io::Error>,
    stage: LinuxStorageCasCoordinationAcquireStage,
    budget: crate::LinuxStorageCloseBudget,
    owner: Option<Arc<LinuxNamespaceCapability>>,
    parent: Option<File>,
    original: Option<File>,
    native_failure: Option<crate::UnixOriginalResourceCloseFailure>,
    actual_closed_descriptors: usize,
}

impl LinuxStorageCasCoordinationAcquireFailure {
    pub fn stage(&self) -> LinuxStorageCasCoordinationAcquireStage { self.stage }
    pub fn actual_closed_descriptors(&self) -> usize {
        self.actual_closed_descriptors + self.native_failure.as_ref().map_or(0, |failure| failure.actual_closed_descriptors)
    }
    pub fn first_error(&self) -> &io::Error { self.first.as_ref().expect("coordination acquisition error") }
    pub fn has_retained_originals(&self) -> bool {
        self.owner.is_some() || self.parent.is_some() || self.original.is_some() || self.native_failure.is_some()
    }
    pub fn close_remaining_with_budget(mut self, parent: crate::LinuxStorageCloseBudget) -> Self {
        self.budget = self.budget.tighten(parent);
        // This accumulator is constructed only from close_file, never from an
        // artifact-parent creator. An uncertain numeric FD is consumed and must
        // never be retried; keep the actual native failure and every parent.
        if self.native_failure.as_ref().is_some_and(|failure|
            failure.uncertain_close_attempts != 0 || failure.retained_parent_scopes() != 0) { return self; }
        for sentinel in [true, false] {
            if self.budget.remaining().is_zero() {
                self.later.push(io::Error::new(io::ErrorKind::TimedOut,
                    "coordination acquisition close deadline exhausted; same original prefix retained"));
                return self;
            }
            let file = if sentinel { self.original.take() } else { self.parent.take() };
            if let Some(file) = file {
                let mut close = crate::UnixOriginalCloseAttempt::new();
                close.close_file(file);
                match close.finish() {
                    Ok(closed) => self.actual_closed_descriptors += closed.actual_closed_descriptors(),
                    Err(failure) => {
                        let (error, failure) = failure.into_error_pair();
                        self.later.push(error);
                        self.native_failure = Some(failure);
                        return self;
                    }
                }
            }
        }
        self.owner = None;
        self
    }
    pub fn into_error_pair(mut self) -> (io::Error, Self) {
        let first = self.first.take().expect("coordination acquisition first error");
        let native = self.native_failure.as_ref();
        let error = io::Error::new(first.kind(), crate::protected_artifact_unix::UnixIoErrorChain {
            first,
            later: std::mem::take(&mut self.later),
            actual_closed_descriptors: self.actual_closed_descriptors + native.map_or(0, |failure| failure.actual_closed_descriptors),
            uncertain_close_attempts: native.map_or(0, |failure| failure.uncertain_close_attempts),
            retained_parent_scopes: usize::from(self.has_retained_originals()),
        });
        let (reported, retained) = crate::protected_artifact_unix::share_io_error(error);
        self.first = Some(retained);
        (reported, self)
    }
    pub fn retain_and_report(self) -> io::Error {
        let (error, retained) = self.into_error_pair();
        if retained.has_retained_originals() { let _ = Box::leak(Box::new(retained)); }
        error
    }
}
impl std::fmt::Debug for LinuxStorageCasCoordinationAcquireFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("LinuxStorageCasCoordinationAcquireFailure")
            .field("stage", &self.stage).field("first", &self.first)
            .field("later", &self.later).field("retained", &self.has_retained_originals()).finish()
    }
}
impl Drop for LinuxStorageCasCoordinationAcquireFailure {
    fn drop(&mut self) {
        if self.has_retained_originals() {
            let _ = Box::leak(Box::new((self.original.take(), self.parent.take(),
                self.owner.take(), self.native_failure.take())));
        }
    }
}

impl LinuxStorageCasCoordination {
    pub fn create_new_retaining(
        owner: Arc<LinuxNamespaceCapability>, parent: &File,
        budget: crate::LinuxStorageCloseBudget,
    ) -> Result<Self, LinuxStorageCasCoordinationAcquireFailure> {
        Self::acquire_retaining(owner, parent, None, budget)
    }
    pub fn reopen_existing_retaining(
        owner: Arc<LinuxNamespaceCapability>, parent: &File, expected: UnixFileKey,
        budget: crate::LinuxStorageCloseBudget,
    ) -> Result<Self, LinuxStorageCasCoordinationAcquireFailure> {
        Self::acquire_retaining(owner, parent, Some(expected), budget)
    }
    fn acquire_retaining(
        owner: Arc<LinuxNamespaceCapability>, parent: &File, expected: Option<UnixFileKey>,
        budget: crate::LinuxStorageCloseBudget,
    ) -> Result<Self, LinuxStorageCasCoordinationAcquireFailure> {
        use LinuxStorageCasCoordinationAcquireStage as Stage;
        let mut prefix = LinuxStorageCasCoordinationAcquireFailure {
            first: None, later: Vec::new(), stage: Stage::Preflight, budget,
            owner: Some(owner), parent: None, original: None, native_failure: None, actual_closed_descriptors: 0,
        };
        let acquired = (|| -> io::Result<_> {
            let deadline = || {
                if budget.remaining().is_zero() { Err(io::Error::new(io::ErrorKind::TimedOut,
                    "coordination acquisition parent deadline exhausted")) } else { Ok(()) }
            };
            deadline()?;
            prefix.owner.as_ref().expect("same namespace loan").verify()?;
            if let Some(expected) = expected { Self::preflight_existing(parent, expected)?; }
            else { Self::preflight_new(parent)?; }
            prefix.stage = Stage::Parent;
            deadline()?;
            prefix.parent = Some(parent.try_clone()?);
            prefix.stage = Stage::Sentinel;
            deadline()?;
            prefix.original = Some(open_file_at(prefix.parent.as_ref().expect("same parent"),
                &name(COORDINATION)?, true, expected.is_none())?);
            if let Some(expected) = expected {
                if key(prefix.original.as_ref().expect("same sentinel"))? != expected {
                    return Err(refuse("original outside CAS cooperative sentinel substituted"));
                }
            } else {
                prefix.stage = Stage::Sync;
                deadline()?;
                prefix.original.as_ref().expect("same sentinel").sync_all()?;
                deadline()?;
                prefix.parent.as_ref().expect("same parent").sync_all()?;
            }
            prefix.stage = Stage::Audit;
            deadline()?;
            let parent_key = key(prefix.parent.as_ref().expect("same parent"))?;
            let original_key = key(prefix.original.as_ref().expect("same sentinel"))?;
            Ok((parent_key, original_key))
        })();
        let (parent_key, original_key) = match acquired {
            Ok(keys) => keys,
            Err(error) => { prefix.first = Some(error); return Err(prefix); }
        };
        let result = Self {
            owner: prefix.owner.take().expect("same namespace loan"),
            parent: prefix.parent.take().expect("same parent"),
            original: prefix.original.take().expect("same sentinel"), parent_key, original_key,
        };
        let audit = result.verify().and_then(|_| if budget.remaining().is_zero() {
            Err(io::Error::new(io::ErrorKind::TimedOut, "coordination final audit parent deadline"))
        } else { Ok(()) });
        if let Err(error) = audit {
            prefix.first = Some(error);
            prefix.owner = Some(result.owner); prefix.parent = Some(result.parent);
            prefix.original = Some(result.original);
            return Err(prefix);
        }
        Ok(result)
    }
}
