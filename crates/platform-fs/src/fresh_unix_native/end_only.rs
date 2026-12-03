//! Consumed original ownership with no read, path, identity or native grant.
use super::{namespace::EndOnlyNamespace, AcquiredUnixChildDirectory, OriginalUnixNativeRoot};
use super::super::{refuse, AnchoredParent, ClosedUnixOriginalResources, UnixOriginalCloseAttempt,
    UnixOriginalResourceCloseFailure, UnixProtectedArtifactParent};
use std::{fs::File, sync::Arc};

/// Only original owners can construct this value. The exact namespace Rc is
/// moved into it, so it remains !Send/!Sync and prevents enclosing namespace
/// closure until every consumed original has a definite terminal outcome.
pub struct EndOnlyUnixOriginal {
    namespace: Option<EndOnlyNamespace>,
    file: Option<File>,
    parent: Option<Arc<AnchoredParent>>,
    parent_is_loan: bool,
    failure: Option<UnixOriginalResourceCloseFailure>,
}

impl EndOnlyUnixOriginal {
    pub(super) fn from_parts(namespace: EndOnlyNamespace, file: Option<File>,
        parent: Option<Arc<AnchoredParent>>) -> Self {
        Self { namespace: Some(namespace), parent_is_loan: file.is_some(), file, parent, failure: None }
    }
    pub fn has_retained_originals(&self) -> bool {
        self.namespace.is_some() || self.file.is_some() || self.parent.is_some()
            || self.failure.as_ref().is_some_and(UnixOriginalResourceCloseFailure::has_retained_originals)
    }
    /// End actual originals once. A failed close keeps this complete end-only
    /// value; consumed descriptor integers are never retained or retried.
    pub fn close_retaining(mut self) -> Result<ClosedUnixOriginalResources, Self> {
        let mut close = UnixOriginalCloseAttempt::new();
        if let Some(namespace) = &self.namespace {
            if let Err(error) = namespace.require_original_thread() {
                if let Some(failure) = self.failure.take() { close.append_result(Err(failure)); }
                close.note_error(error);
                self.failure = close.finish().err();
                return Err(self);
            }
        }
        if let Some(failure) = self.failure.take() { close.append_result(Err(failure.close_remaining())); }
        if close.has_retained_originals() {
            self.failure = close.finish().err();
            return Err(self);
        }
        if let Some(namespace) = &self.namespace {
            if let Err(error) = namespace.verify_terminal() { close.note_error(error); }
        }
        if !close.has_retained_originals() {
            if let Some(file) = self.file.take() { close.close_file(file); }
        }
        if !close.has_retained_originals() {
            if let Some(parent) = self.parent.take() {
                // Other graph owners hold their actual Arc; this loan can end
                // after its own file. The last owner ends the actual chain.
                match Arc::try_unwrap(parent) {
                    Ok(original) => original.close_into_attempt(&mut close),
                    Err(original) if self.parent_is_loan => drop(original),
                    Err(original) => {
                        self.parent = Some(original);
                        close.note_error(refuse("end-only directory still has actual original loans"));
                    }
                }
            }
        }
        if !close.has_retained_originals() && self.file.is_none() && self.parent.is_none() {
            self.namespace.take();
        }
        match close.finish() {
            Ok(closed) => Ok(closed),
            Err(failure) => { self.failure = Some(failure); Err(self) }
        }
    }
}
impl std::fmt::Debug for EndOnlyUnixOriginal {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("EndOnlyUnixOriginal")
            .field("retained", &self.has_retained_originals()).field("failure", &self.failure).finish()
    }
}
impl std::fmt::Display for EndOnlyUnixOriginal {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(failure) = &self.failure { write!(out, "{failure:?}") }
        else { write!(out, "end-only original remains retained") }
    }
}
impl std::error::Error for EndOnlyUnixOriginal {}
impl Drop for EndOnlyUnixOriginal {
    fn drop(&mut self) {
        if self.has_retained_originals() {
            let _ = Box::leak(Box::new((self.namespace.take(), self.file.take(),
                self.parent.take(), self.failure.take())));
        }
    }
}
impl OriginalUnixNativeRoot<'_> {
    pub fn into_end_only(mut self) -> EndOnlyUnixOriginal {
        let UnixProtectedArtifactParent { original } = self.original;
        EndOnlyUnixOriginal::from_parts(self.namespace.take_end_only(), None, Some(original))
    }
}
impl AcquiredUnixChildDirectory<'_> {
    pub fn into_end_only(mut self) -> EndOnlyUnixOriginal {
        let UnixProtectedArtifactParent { original } = self.original;
        EndOnlyUnixOriginal::from_parts(self.namespace.take_end_only(), None, Some(original))
    }
}
