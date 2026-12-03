//! Consuming custody for one same-session original CAS member.
//!
//! The session's CAS flock coordinates cooperating writers. Exact slot checks
//! are pre-effect observations, not an atomic compare-and-unlink operation or
//! protection from an arbitrary same-UID native namespace writer.
use super::super::{
    mount_identity, observe_fd, observe_slot, refuse, AnchoredParent,
    ClosedUnixOriginalResources, FileObservation, UnixOriginalResourceCloseFailure,
    UnixProtectedArtifactKey, UnixOriginalCloseAttempt, UnixIoErrorChain, UnixSharedIoError,
};
use super::{
    namespace::NamespaceLoan, ObservedUnixNativeFile, OriginalUnixSqliteSessionBinding,
    OriginalUnixSqliteSessionLoan, SealedUnixNativeFile,
};
use std::{
    ffi::CString, fs::File, io, os::{fd::AsRawFd, unix::fs::FileExt}, sync::Arc,
};

enum Original<'n> {
    Observed(ObservedUnixNativeFile<'n>),
    Created(SealedUnixNativeFile<'n>),
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum NativePrefix { Unattempted, Quarantined, UnlinkAttempted, Unlinked, ParentSynced }

/// No Clone/serde or constructor from a pathname, digest or closed report.
/// Every constructor consumes the actual member and a live-session binding.
/// The whole original member, namespace and retained parent chain stay owned.
pub struct OriginalUnixCasDisposalMember<'n> {
    original: Option<Original<'n>>,
    binding: OriginalUnixSqliteSessionBinding,
    digest: [u8; 32],
    prefix: NativePrefix,
    quarantine: Option<CString>,
    first_error: Option<Arc<io::Error>>,
    later_errors: Vec<Arc<io::Error>>,
}

impl<'n> OriginalUnixCasDisposalMember<'n> {
    pub fn retain_observed(
        original: ObservedUnixNativeFile<'n>, binding: OriginalUnixSqliteSessionBinding,
        digest: [u8; 32],
    ) -> Self {
        Self { original: Some(Original::Observed(original)), binding, digest,
            prefix: NativePrefix::Unattempted, quarantine: None, first_error: None, later_errors: Vec::new() }
    }

    pub fn retain_created(
        original: SealedUnixNativeFile<'n>, binding: OriginalUnixSqliteSessionBinding,
        digest: [u8; 32],
    ) -> Self {
        Self { original: Some(Original::Created(original)), binding, digest,
            prefix: NativePrefix::Unattempted, quarantine: None, first_error: None, later_errors: Vec::new() }
    }

    fn retained_error(&self) -> Option<io::Error> {
        let first = self.first_error.as_ref()?;
        Some(io::Error::new(first.kind(), UnixIoErrorChain {
            first: io::Error::new(first.kind(), UnixSharedIoError(Arc::clone(first))),
            later: self.later_errors.iter().map(|error|
                io::Error::new(error.kind(), UnixSharedIoError(Arc::clone(error)))).collect(),
            actual_closed_descriptors: 0, uncertain_close_attempts: 0,
            retained_parent_scopes: usize::from(self.original.is_some()),
        }))
    }

    fn retain_result(&mut self, result: io::Result<()>) -> io::Result<()> {
        if let Err(error) = result {
            let error = Arc::new(error);
            if self.first_error.is_none() { self.first_error = Some(error); }
            else { self.later_errors.push(error); }
        }
        match self.retained_error() { Some(error) => Err(error), None => Ok(()) }
    }

    pub fn has_native_errors(&self) -> bool { self.first_error.is_some() }
    pub fn later_native_error_count(&self) -> usize { self.later_errors.len() }

    fn parts(&self) -> io::Result<(
        &NamespaceLoan<'n>, &Arc<AnchoredParent>, &CString, &File, FileObservation,
    )> {
        match self.original.as_ref().ok_or_else(|| refuse("original CAS disposal member closed"))? {
            Original::Observed(member) => member.cas_disposal_parts(),
            Original::Created(member) => member.cas_disposal_parts(),
        }
    }

    fn relative(&self) -> String {
        let mut digest = String::with_capacity(64);
        for byte in self.digest { use std::fmt::Write; write!(&mut digest, "{byte:02x}").expect("String write"); }
        format!("cas/objects/{}/{}", &digest[..2], digest)
    }

    fn verify_ancestry(&self, loan: &OriginalUnixSqliteSessionLoan<'_, '_>) -> io::Result<()> {
        loan.verify_binding(&self.binding)?;
        let relative = self.relative();
        match self.original.as_ref().ok_or_else(|| refuse("original CAS disposal member closed"))? {
            Original::Observed(member) => loan.verify_cas_disposal_observed(member, &relative)?,
            Original::Created(member) => loan.verify_cas_disposal_creator(member, &relative)?,
        }
        loan.verify()
    }

    pub fn verify_retained(&self) -> io::Result<()> {
        if self.prefix == NativePrefix::Unattempted {
            return match self.original.as_ref().ok_or_else(|| refuse("original CAS disposal member closed"))? {
                Original::Observed(member) => member.verify(),
                Original::Created(member) => member.verify(),
            };
        }
        let (namespace, parent, _, file, captured) = self.parts()?;
        namespace.verify_current()?;
        parent.verify()?;
        let actual = observe_fd(file.as_raw_fd())?;
        if actual.key != captured.key || actual.mode != captured.mode || actual.bytes != captured.bytes
            || self.original_was_unlinked() && actual.links != 0
        { return Err(refuse("retained original CAS disposal descriptor differs")); }
        Ok(())
    }

    /// Verify the still-named original before a Journal retirement transfer.
    pub fn verify_named(&self, loan: &OriginalUnixSqliteSessionLoan<'_, '_>) -> io::Result<()> {
        if self.prefix != NativePrefix::Unattempted {
            return Err(refuse("original CAS disposal already attempted"));
        }
        self.verify_ancestry(loan)
    }

    pub fn original_key(&self) -> io::Result<UnixProtectedArtifactKey> { Ok(self.parts()?.4.key) }
    pub fn parent_key(&self) -> io::Result<UnixProtectedArtifactKey> { self.parts()?.1.key() }
    pub fn original_bytes(&self) -> io::Result<u64> { Ok(self.parts()?.4.bytes) }
    pub fn unlink_was_attempted(&self) -> bool { self.prefix != NativePrefix::Unattempted }
    pub fn original_was_unlinked(&self) -> bool {
        matches!(self.prefix, NativePrefix::Unlinked | NativePrefix::ParentSynced)
    }
    pub fn parent_was_synced(&self) -> bool { self.prefix == NativePrefix::ParentSynced }
    pub fn has_retained_originals(&self) -> bool { self.original.is_some() }

    pub fn quarantine_name(content: &str, retirement: &str) -> io::Result<String> {
        if [content, retirement].iter().any(|hash| hash.len()!=64 || !hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))) {
            return Err(refuse("invalid CAS quarantine digest"));
        }
        Ok(format!(".retired-{retirement}-{content}"))
    }

    pub fn quarantine_original(&mut self, loan: &OriginalUnixSqliteSessionLoan<'_, '_>, retirement: &str) -> io::Result<()> {
        let result = (|| {
            if self.prefix == NativePrefix::Quarantined { return self.verify_quarantine(loan); }
            self.verify_named(loan)?;
            self.hash_original()?;
            let (_, parent, name, _, _) = self.parts()?;
            let target = CString::new(Self::quarantine_name(name.to_str().map_err(|_| refuse("invalid original CAS name"))?, retirement)?).expect("validated digest spelling");
            move_no_replace(parent, name, &target)?;
            self.quarantine = Some(target);
            self.prefix = NativePrefix::Quarantined;
            self.verify_quarantine(loan)
        })();
        self.retain_result(result)
    }

    fn verify_quarantine(&self, loan: &OriginalUnixSqliteSessionLoan<'_, '_>) -> io::Result<()> {
        loan.verify_binding(&self.binding)?;
        let (namespace, parent, name, file, captured) = self.parts()?;
        namespace.verify_current()?;
        parent.verify()?;
        ensure_absent(parent, name)?;
        let target = self.quarantine.as_ref().ok_or_else(|| refuse("actual CAS quarantine absent"))?;
        let actual = observe_fd(file.as_raw_fd())?;
        if actual.key != captured.key || actual.mode != captured.mode || actual.bytes != captured.bytes || actual.links != 1
            || observe_slot(parent.fd()?, target)? != actual || mount_identity::slot_mount_id(parent.fd()?, target)? != mount_identity::mount_id(file.as_raw_fd())? {
            return Err(refuse("original quarantined CAS slot differs"));
        }
        hash_file(file, actual, &self.digest)?;
        sync_parent(parent)
    }

    pub fn remove_quarantined(&mut self, loan: &OriginalUnixSqliteSessionLoan<'_, '_>) -> io::Result<()> {
        let result = (|| {
            if self.prefix != NativePrefix::Quarantined { return Err(refuse("verified CAS quarantine required")); }
            self.verify_quarantine(loan)?;
            let (_, parent, _, _, _) = self.parts()?;
            let fd = parent.fd()?;
            let name = self.quarantine.clone().expect("verified quarantine");
            self.prefix = NativePrefix::UnlinkAttempted;
            // SAFETY: the actual original parent is retained and name is a validated component.
            if unsafe { libc::unlinkat(fd, name.as_ptr(), 0) } != 0 { return Err(io::Error::last_os_error()); }
            self.prefix = NativePrefix::Unlinked;
            self.finish_unlinked_inner(loan)
        })();
        self.retain_result(result)
    }

    fn hash_original(&self) -> io::Result<()> {
        let (_, _, _, file, captured) = self.parts()?;
        hash_file(file, captured, &self.digest)
    }
}

fn move_no_replace(parent: &AnchoredParent, from: &CString, to: &CString) -> io::Result<()> {
    let fd = parent.fd()?;
    // SAFETY: both names are validated components relative to the same live parent.
    if unsafe { libc::syscall(libc::SYS_renameat2, fd, from.as_ptr(), fd, to.as_ptr(), libc::RENAME_NOREPLACE) } != 0 { return Err(io::Error::last_os_error()); }
    Ok(())
}

fn ensure_absent(parent: &AnchoredParent, name: &CString) -> io::Result<()> {
    match observe_slot(parent.fd()?, name) {
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(refuse("original CAS slot is occupied")),
    }
}

fn sync_parent(parent: &AnchoredParent) -> io::Result<()> {
    parent.directories.last().ok_or_else(|| refuse("CAS parent absent"))?.file.sync_all()
}

impl ObservedUnixNativeFile<'_> {
    pub fn recover_cas_quarantine(&self, loan: &OriginalUnixSqliteSessionLoan<'_, '_>, data: &super::OriginalUnixNativeRoot<'_>, content: &str, retirement: &str, complete: bool) -> io::Result<()> {
        let quarantine = OriginalUnixCasDisposalMember::quarantine_name(content, retirement)?;
        let relative = format!("cas/objects/{}/{}", &content[..2], quarantine);
        loan.verify_retention_member(data, self, &relative)?;
        let (_, parent, name, file, captured) = self.cas_disposal_parts()?;
        let digest = blake3::Hash::from_hex(content).map_err(|_| refuse("invalid CAS digest"))?;
        hash_file(file, captured, digest.as_bytes())?;
        let target = CString::new(content).expect("validated digest spelling");
        ensure_absent(parent, &target)?;
        if observe_slot(parent.fd()?, name)? != captured { return Err(refuse("quarantined CAS changed before recovery")); }
        if complete {
            // SAFETY: the verified original quarantine name and parent are still owned.
            if unsafe { libc::unlinkat(parent.fd()?, name.as_ptr(), 0) } != 0 { return Err(io::Error::last_os_error()); }
        } else {
            move_no_replace(parent, name, &target)?;
        }
        ensure_absent(parent, name)?;
        let actual = observe_fd(file.as_raw_fd())?;
        if actual.key != captured.key || actual.mode != captured.mode || actual.bytes != captured.bytes || actual.links != if complete { 0 } else { 1 } { return Err(refuse("quarantined CAS recovery identity changed")); }
        if !complete && observe_slot(parent.fd()?, &target)? != actual { return Err(refuse("restored original CAS slot differs")); }
        sync_parent(parent)?;
        loan.verify()
    }
}

fn hash_file(file: &File, captured: FileObservation, digest: &[u8;32]) -> io::Result<()> {
        if captured.bytes == 0 || captured.bytes > 4 * 1024 * 1024 {
            return Err(refuse("bounded nonempty original CAS disposal bytes required"));
        }
        let mut hash = blake3::Hasher::new();
        let mut offset = 0u64;
        let mut buffer = [0u8; 64 * 1024];
        while offset < captured.bytes {
            let length = usize::try_from((captured.bytes - offset).min(buffer.len() as u64))
                .map_err(|_| refuse("original CAS disposal read length"))?;
            file.read_exact_at(&mut buffer[..length], offset)?;
            hash.update(&buffer[..length]);
            offset += length as u64;
        }
        if hash.finalize().as_bytes() != digest || observe_fd(file.as_raw_fd())? != captured {
            return Err(refuse("actual original CAS disposal bytes or identity changed"));
        }
        Ok(())
}

impl<'n> OriginalUnixCasDisposalMember<'n> {

    /// At most one native unlink attempt. The caller retains the complete
    /// generation writer/CAS/Journal graph and checks shared protection first.
    /// A later error keeps the real prefix; this method never unlinks again.
    pub fn unlink_original(&mut self, loan: &OriginalUnixSqliteSessionLoan<'_, '_>) -> io::Result<()> {
        let result = self.unlink_once(loan);
        self.retain_result(result)
    }

    fn unlink_once(&mut self, loan: &OriginalUnixSqliteSessionLoan<'_, '_>) -> io::Result<()> {
        self.verify_named(loan)?;
        self.hash_original()?;
        let (namespace, parent, component, file, captured) = self.parts()?;
        namespace.verify_current()?;
        parent.verify()?;
        if observe_fd(file.as_raw_fd())? != captured
            || observe_slot(parent.fd()?, component)? != captured
            || mount_identity::mount_id(file.as_raw_fd())?
                != mount_identity::slot_mount_id(parent.fd()?, component)?
        { return Err(refuse("original CAS disposal exact slot changed before unlink")); }
        loan.verify_binding(&self.binding)?;
        // Retain raw arguments only within this synchronous borrow. The owner
        // and original parent remain live; no descriptor is reconstructed.
        let parent_fd = parent.fd()?;
        let component = component.clone();
        self.prefix = NativePrefix::UnlinkAttempted;
        // SAFETY: the retained actual parent FD and original checked component
        // remain owned. Cooperative same-session writer/CAS exclusion is held.
        if unsafe { libc::unlinkat(parent_fd, component.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // Record actual success before the first subsequent fallible action.
        self.prefix = NativePrefix::Unlinked;
        self.finish_unlinked_inner(loan)
    }

    /// Retry only post-unlink checks/sync on this same original. An uncertain
    /// or failed unlink attempt cannot target a later occupant of the name.
    pub fn finish_unlinked(&mut self, loan: &OriginalUnixSqliteSessionLoan<'_, '_>) -> io::Result<()> {
        let result = self.finish_unlinked_inner(loan);
        self.retain_result(result)
    }

    fn finish_unlinked_inner(&mut self, loan: &OriginalUnixSqliteSessionLoan<'_, '_>) -> io::Result<()> {
        if !self.original_was_unlinked() {
            return Err(refuse("actual original CAS unlink success is absent"));
        }
        loan.verify_binding(&self.binding)?;
        let (namespace, parent, component, file, captured) = self.parts()?;
        namespace.verify_current()?;
        parent.verify()?;
        let actual = observe_fd(file.as_raw_fd())?;
        if actual.key != captured.key || actual.mode != captured.mode
            || actual.bytes != captured.bytes || actual.links != 0
        { return Err(refuse("unlinked original CAS descriptor differs")); }
        if let Some(quarantine) = &self.quarantine { ensure_absent(parent, quarantine)?; }
        match observe_slot(parent.fd()?, component) {
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => (),
            Err(error) => return Err(error),
            Ok(_) => return Err(refuse("original CAS disposal slot is occupied after unlink")),
        }
        parent.directories.last().ok_or_else(|| refuse("original CAS disposal parent absent"))?.file.sync_all()?;
        loan.verify_binding(&self.binding)?;
        self.prefix = NativePrefix::ParentSynced;
        Ok(())
    }

    /// Actual descriptor closure. This issues no new generation or unlink
    /// permission and checks namespace without reopening the old pathname.
    pub fn close_retaining(mut self) -> Result<ClosedUnixOriginalResources, UnixOriginalResourceCloseFailure> {
        let mut close = UnixOriginalCloseAttempt::new();
        if let Some(error) = self.retained_error() { close.note_error(error); }
        close.append_result(match self.original.take().expect("original CAS disposal custody retained") {
            Original::Observed(member) => member.end_observation(),
            Original::Created(member) => member.end_observation(),
        });
        close.finish()
    }
}

impl Drop for OriginalUnixCasDisposalMember<'_> {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() { let _ = Box::leak(Box::new(original)); }
    }
}
