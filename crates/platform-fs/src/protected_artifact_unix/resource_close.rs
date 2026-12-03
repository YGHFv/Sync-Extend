//! End each actual Unix descriptor once; never retry a possibly reused number.
use super::{refuse, UnixProtectedArtifactParent};
use std::{
    error::Error,
    fmt,
    fs::File,
    io,
    os::fd::IntoRawFd,
    sync::Arc,
};

/// Typed ordered diagnostics carried as the source of a returned io::Error.
/// The first and every later error remain downcastable; no text-only flattening
/// is used when an API must return io::Result.
pub struct UnixIoErrorChain {
    pub first: io::Error,
    pub later: Vec<io::Error>,
    pub actual_closed_descriptors: usize,
    pub uncertain_close_attempts: usize,
    pub retained_parent_scopes: usize,
}

impl fmt::Debug for UnixIoErrorChain {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("UnixIoErrorChain")
            .field("first", &self.first)
            .field("later", &self.later)
            .field("actual_closed_descriptors", &self.actual_closed_descriptors)
            .field("uncertain_close_attempts", &self.uncertain_close_attempts)
            .field("retained_parent_scopes", &self.retained_parent_scopes)
            .finish()
    }
}

impl fmt::Display for UnixIoErrorChain {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}", self.first)?;
        for later in &self.later {
            write!(out, "; later: {later}")?;
        }
        write!(
            out,
            " (closed={}, uncertain={}, retained_parents={})",
            self.actual_closed_descriptors,
            self.uncertain_close_attempts,
            self.retained_parent_scopes,
        )

    }
}

impl Error for UnixIoErrorChain {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.first)
    }
}

/// A shared typed first error allows two public failure layers to expose the
/// same actual io::Error without cloning or replacing it with text.
pub struct UnixSharedIoError(pub Arc<io::Error>);

impl fmt::Debug for UnixSharedIoError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.0.as_ref(), out)
    }
}

impl fmt::Display for UnixSharedIoError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.0.as_ref(), out)
    }
}

impl Error for UnixSharedIoError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}

pub fn share_io_error(error: io::Error) -> (io::Error, io::Error) {
    let kind = error.kind();
    let shared = Arc::new(error);
    (
        io::Error::new(kind, UnixSharedIoError(Arc::clone(&shared))),
        io::Error::new(kind, UnixSharedIoError(shared)),
    )
}

/// Constructed only after successful native closure of every supplied original.
/// This is a resource witness, not a replacement owner or restart capability.
#[derive(Debug)]
pub struct ClosedUnixOriginalResources {
    descriptors: usize,
}

impl ClosedUnixOriginalResources {
    pub fn actual_closed_descriptors(&self) -> usize {
        self.descriptors
    }
}

/// A first error stays visible even after all remaining resources are closed.
/// Linux close errors consume the attempted descriptor: its integer is never
/// retained or retried, because it may already identify an unrelated object.
pub struct UnixOriginalResourceCloseFailure {
    pub error: io::Error,
    pub later_errors: Vec<io::Error>,
    pub actual_closed_descriptors: usize,
    pub uncertain_close_attempts: usize,
    original_parents: Vec<UnixProtectedArtifactParent>,
}

impl std::fmt::Debug for UnixOriginalResourceCloseFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("UnixOriginalResourceCloseFailure")
            .field("error_kind", &self.error.kind())
            .field("later_errors", &self.later_errors.len())
            .field("actual_closed_descriptors", &self.actual_closed_descriptors)
            .field("uncertain_close_attempts", &self.uncertain_close_attempts)
            .field("retained_parent_scopes", &self.original_parents.len())
            .finish()
    }
}

impl UnixOriginalResourceCloseFailure {
    /// A consumed but uncertain descriptor cannot authorize parent closure.
    pub fn has_retained_originals(&self) -> bool {
        self.uncertain_close_attempts != 0 || !self.original_parents.is_empty()
            || std::iter::once(&self.error).chain(self.later_errors.iter()).any(|error|
                UnixOriginalCloseAttempt::error_retains_originals(error))
    }

    pub fn retained_parent_scopes(&self) -> usize {
        self.original_parents.len()
    }

    pub fn later_errors(&self) -> &[io::Error] {
        &self.later_errors
    }

    pub fn close_remaining(mut self) -> Self {
        let mut attempt = UnixOriginalCloseAttempt::new();
        attempt.actual_closed_descriptors = self.actual_closed_descriptors;
        attempt.uncertain_close_attempts = self.uncertain_close_attempts;
        let error = std::mem::replace(&mut self.error, refuse("consumed Unix close failure"));
        attempt.note_error(error);
        attempt.later_errors.append(&mut self.later_errors);
        for parent in std::mem::take(&mut self.original_parents) {
            attempt.close_artifact_parent(parent);
        }
        match attempt.finish() {
            Err(failure) => failure,
            Ok(_) => unreachable!("first Unix close error is never erased"),
        }
    }

    pub fn retain_until_process_exit(self) {
        let _ = Box::leak(Box::new(self));
    }

    /// Both views refer to the same original typed error. The temporary
    /// replacement exists only inside this call and never escapes as a report.
    pub fn into_error_pair(mut self) -> (io::Error, Self) {
        let first = std::mem::replace(&mut self.error, refuse("consumed Unix close error slot"));
        let later = std::mem::take(&mut self.later_errors);
        let error = if later.is_empty() { first } else {
            io::Error::new(first.kind(), UnixIoErrorChain {
                first, later,
                actual_closed_descriptors: self.actual_closed_descriptors,
                uncertain_close_attempts: self.uncertain_close_attempts,
                retained_parent_scopes: self.original_parents.len(),
            })
        };
        let (reported, retained) = share_io_error(error);
        self.error = retained;
        (reported, self)
    }

    pub fn retain_and_report(mut self) -> io::Error {
        // This type has Drop: take its fields rather than moving out of self.
        // Only the consumed shell sees this replacement; first is authoritative.
        let first = std::mem::replace(&mut self.error, refuse("consumed Unix close error slot"));
        let later = std::mem::take(&mut self.later_errors);
        let original_parents = std::mem::take(&mut self.original_parents);
        let retained_parent_scopes = original_parents.len();
        if retained_parent_scopes != 0 {
            let _ = Box::leak(Box::new(original_parents));
        }
        io::Error::new(
            first.kind(),
            UnixIoErrorChain {
                first,
                later,
                actual_closed_descriptors: self.actual_closed_descriptors,
                uncertain_close_attempts: self.uncertain_close_attempts,
                retained_parent_scopes,
            },
        )
    }
}

impl Drop for UnixOriginalResourceCloseFailure {
    fn drop(&mut self) {
        if !self.original_parents.is_empty() {
            let _ = Box::leak(Box::new(std::mem::take(&mut self.original_parents)));
        }
    }
}

/// Keeps outstanding parent loans and attempts every independent native close.
pub struct UnixOriginalCloseAttempt {
    first_error: Option<io::Error>,
    later_errors: Vec<io::Error>,
    actual_closed_descriptors: usize,
    uncertain_close_attempts: usize,
    original_parents: Vec<UnixProtectedArtifactParent>,
}

impl Default for UnixOriginalCloseAttempt {
    fn default() -> Self { Self::new() }
}

impl UnixOriginalCloseAttempt {
    fn error_retains_originals(error: &io::Error) -> bool {
        Self::error_chain(error).is_some_and(|chain|
            chain.uncertain_close_attempts != 0 || chain.retained_parent_scopes != 0
                || Self::error_retains_originals(&chain.first)
                || chain.later.iter().any(Self::error_retains_originals))
    }

    pub fn has_retained_originals(&self) -> bool {
        self.uncertain_close_attempts != 0 || !self.original_parents.is_empty()
            || self.first_error.iter().chain(self.later_errors.iter()).any(|error|
                Self::error_retains_originals(error))
    }

    pub fn new() -> Self {
        Self { first_error: None, later_errors: Vec::new(), actual_closed_descriptors: 0,
            uncertain_close_attempts: 0, original_parents: Vec::new() }
    }

    /// Share a diagnostic through the existing exported accumulator type.
    /// Neither view creates a resource, owner, or successful close witness.
    pub fn share_error(error: io::Error) -> (io::Error, io::Error) {
        share_io_error(error)
    }

    /// Inspect a typed terminal chain through any shared IO views. Diagnostic
    /// snapshots are aliases: count closures through the failure getter/fields,
    /// never by summing repeated source-chain snapshots.
    pub fn error_chain(error: &io::Error) -> Option<&UnixIoErrorChain> {
        let source = error.get_ref()?;
        if let Some(chain) = source.downcast_ref::<UnixIoErrorChain>() {
            Some(chain)
        } else if let Some(shared) = source.downcast_ref::<UnixSharedIoError>() {
            Self::error_chain(shared.0.as_ref())
        } else {
            None
        }
    }

    pub fn note_error(&mut self, error: io::Error) {
        if self.first_error.is_none() {
            self.first_error = Some(error);
        } else {
            self.later_errors.push(error);
        }
    }

    pub fn close_file(&mut self, file: File) {
        let descriptor = file.into_raw_fd();
        // SAFETY: this is the single close of the owned descriptor transferred
        // above. Even EINTR must not cause a second close of this integer.
        if unsafe { libc::close(descriptor) } == 0 {
            self.actual_closed_descriptors += 1;
        } else {
            self.uncertain_close_attempts += 1;
            self.note_error(io::Error::last_os_error());
        }
    }

    pub fn close_artifact_parent(&mut self, parent: UnixProtectedArtifactParent) {
        if let Err(error) = parent.verify_original() { self.note_error(error); }
        match Arc::try_unwrap(parent.original) {
            Ok(original) => original.close_into_attempt(self),
            Err(original) => {
                self.note_error(refuse("deployment parent still has original creator loans"));
                self.original_parents.push(UnixProtectedArtifactParent { original });
            }
        }
    }

    pub fn append_result(&mut self, result: Result<ClosedUnixOriginalResources, UnixOriginalResourceCloseFailure>) {
        match result {
            Ok(closed) => self.actual_closed_descriptors += closed.descriptors,
            Err(mut failure) => {
                self.actual_closed_descriptors += failure.actual_closed_descriptors;
                self.uncertain_close_attempts += failure.uncertain_close_attempts;
                self.note_error(std::mem::replace(&mut failure.error, refuse("consumed Unix close failure")));
                self.later_errors.append(&mut failure.later_errors);
                self.original_parents.append(&mut failure.original_parents);
            }
        }
    }

    pub fn finish(mut self) -> Result<ClosedUnixOriginalResources, UnixOriginalResourceCloseFailure> {
        if self.first_error.is_none() && (!self.later_errors.is_empty()
            || self.uncertain_close_attempts != 0 || !self.original_parents.is_empty()) {
            self.note_error(refuse("Unix close state is not a clean terminal"));
        }
        match self.first_error.take() {
            Some(error) => Err(UnixOriginalResourceCloseFailure { error,
                later_errors: std::mem::take(&mut self.later_errors),
                actual_closed_descriptors: self.actual_closed_descriptors,
                uncertain_close_attempts: self.uncertain_close_attempts,
                original_parents: std::mem::take(&mut self.original_parents) }),
            None => Ok(ClosedUnixOriginalResources { descriptors: self.actual_closed_descriptors }),
        }
    }
}

impl Drop for UnixOriginalCloseAttempt {
    fn drop(&mut self) {
        if !self.original_parents.is_empty() {
            let _ = Box::leak(Box::new(std::mem::take(&mut self.original_parents)));
        }
    }
}
