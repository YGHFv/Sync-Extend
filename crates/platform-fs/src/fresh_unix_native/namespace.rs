//! A live kernel namespace handle; numeric observations cannot construct it.
use super::super::{
    current_uid, observe_fd, refuse, ClosedUnixOriginalResources, UnixIoErrorChain,
    UnixOriginalCloseAttempt, UnixOriginalResourceCloseFailure, UnixProtectedArtifactKey,
};
use std::{
    cell::Cell,
    fs::File,
    io,
    marker::PhantomData,
    mem::MaybeUninit,
    os::fd::{AsRawFd, FromRawFd},
    rc::Rc,
};

const NSFS_MAGIC: u64 = 0x6e736673;
const NS_GET_NSTYPE: libc::Ioctl = 0xb703;

fn current_tid() -> io::Result<libc::pid_t> {
    // SAFETY: gettid has no pointer arguments and returns this kernel thread ID.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) };
    libc::pid_t::try_from(tid)
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| refuse("current Unix namespace thread unavailable"))
}

fn open_current() -> io::Result<File> {
    // SAFETY: the fixed proc link deliberately resolves to a kernel nsfs object.
    // Its fs type and namespace kind are checked before it grants any scope.
    let fd = unsafe {
        libc::open(
            c"/proc/thread-self/ns/mnt".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful open transfers this fresh descriptor to the File.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn observed(file: &File) -> io::Result<UnixProtectedArtifactKey> {
    let mut fs = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the retained descriptor is live and statfs output is correctly sized.
    if unsafe { libc::fstatfs(file.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstatfs initialized this complete structure.
    if u64::try_from(unsafe { fs.assume_init() }.f_type).ok() != Some(NSFS_MAGIC) {
        return Err(refuse("actual nsfs mount namespace descriptor required"));
    }
    // SAFETY: NS_GET_NSTYPE has no pointer argument; it interrogates this nsfs FD.
    let kind = unsafe { libc::ioctl(file.as_raw_fd(), NS_GET_NSTYPE) };
    if kind < 0 {
        return Err(io::Error::last_os_error());
    }
    if kind != libc::CLONE_NEWNS {
        return Err(refuse("actual original mount namespace required"));
    }
    let key = observe_fd(file.as_raw_fd())?.key;
    if key.inode == 0 {
        return Err(refuse("mount namespace inode unavailable"));
    }
    Ok(key)
}

/// Acquired from the calling thread's actual mount namespace. This is neither
/// a private mount capability nor protection from another same-UID process.
/// The !Send/!Sync marker and explicit thread/process checks bind every use.
pub struct OriginalUnixNamespace {
    state: Rc<NamespaceState>,
}

pub struct OriginalUnixNamespaceCloseFailure {
    pub error: io::Error,
    pub later_errors: Vec<io::Error>,
    // Only successful closes not already owned by original_close belong here.
    actual_closed_descriptors: usize,
    original: Option<Rc<NamespaceState>>,
    pub original_close: Option<UnixOriginalResourceCloseFailure>,
}

impl std::fmt::Debug for OriginalUnixNamespaceCloseFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("OriginalUnixNamespaceCloseFailure")
            .field("error", &self.error)
            .field("later_errors", &self.later_errors)
            .field("actual_closed_descriptors", &self.actual_closed_descriptors())
            .field("uncertain_close_attempts", &self.uncertain_close_attempts())
            .field("original_retained", &self.original.is_some())
            .field("original_close_uncertain", &self.original_close.is_some())
            .finish()
    }
}

impl OriginalUnixNamespaceCloseFailure {
    pub fn retains_original_namespace(&self) -> bool {
        self.original.is_some()
    }

    pub fn later_errors(&self) -> &[io::Error] {
        &self.later_errors
    }

    pub fn actual_closed_descriptors(&self) -> usize {
        self.actual_closed_descriptors
            + self
                .original_close
                .as_ref()
                .map_or(0, |failure| failure.actual_closed_descriptors)
    }

    pub fn uncertain_close_attempts(&self) -> usize {
        self.original_close
            .as_ref()
            .map_or(0, |failure| failure.uncertain_close_attempts)
    }

    pub fn retained_parent_scopes(&self) -> usize {
        self.original_close
            .as_ref()
            .map_or(0, UnixOriginalResourceCloseFailure::retained_parent_scopes)
    }

    // This type has Drop. Replace a consumed slot only until both shared views
    // of its actual error are installed; the replacement never becomes a report.
    fn share_error(error: &mut io::Error) -> io::Error {
        let first = std::mem::replace(error, refuse("consumed namespace close error slot"));
        let (reported, retained) = UnixOriginalCloseAttempt::share_error(first);
        *error = retained;
        reported
    }

    fn from_close_failure(mut failure: UnixOriginalResourceCloseFailure) -> Self {
        let error = Self::share_error(&mut failure.error);
        let later_errors = failure
            .later_errors
            .iter_mut()
            .map(Self::share_error)
            .collect();
        Self {
            error,
            later_errors,
            actual_closed_descriptors: 0,
            original: None,
            original_close: Some(failure),
        }
    }

    /// The returned chain and retained failure share the same actual errors.
    /// Inspect the chain with UnixOriginalCloseAttempt::error_chain; its counts
    /// are a snapshot of these getters, not additional successful closes.
    pub fn into_error_pair(mut self) -> (io::Error, Self) {
        let first = Self::share_error(&mut self.error);
        let later = self
            .later_errors
            .iter_mut()
            .map(Self::share_error)
            .collect();
        let reported = io::Error::new(
            first.kind(),
            UnixIoErrorChain {
                first,
                later,
                actual_closed_descriptors: self.actual_closed_descriptors(),
                uncertain_close_attempts: self.uncertain_close_attempts(),
                retained_parent_scopes: self.retained_parent_scopes(),
            },
        );
        (reported, self)
    }

    fn append_close_failure(&mut self, mut failure: UnixOriginalResourceCloseFailure) {
        self.later_errors.push(Self::share_error(&mut failure.error));
        self.later_errors
            .extend(failure.later_errors.iter_mut().map(Self::share_error));
        let mut close = UnixOriginalCloseAttempt::new();
        if let Some(previous) = self.original_close.take() {
            close.append_result(Err(previous));
        }
        close.append_result(Err(failure));
        self.original_close = Some(
            close
                .finish()
                .expect_err("namespace later close error retained"),
        );
    }

    /// Retry only retained owners, once each in this call. The original first
    /// error remains authoritative even after every descriptor has been closed.
    pub fn close_remaining(mut self) -> Self {
        // Retry existing parents before adding a new failure, so newly retained
        // parents are not attempted a second time during the same call.
        if let Some(original) = self.original_close.take() {
            let previous_later = original.later_errors.len();
            let mut retried = original.close_remaining();
            self.later_errors.extend(
                retried
                    .later_errors
                    .iter_mut()
                    .skip(previous_later)
                    .map(Self::share_error),
            );
            self.original_close = Some(retried);
        }
        if let Some(original) = self.original.take() {
            match Rc::try_unwrap(original) {
                Ok(state) => {
                    let mut close = UnixOriginalCloseAttempt::new();
                    if let Err(error) = state.verify_current() {
                        close.note_error(error);
                    }
                    close.close_file(state.original);
                    match close.finish() {
                        Ok(closed) => {
                            self.actual_closed_descriptors += closed.actual_closed_descriptors();
                        }
                        Err(failure) => self.append_close_failure(failure),
                    }
                }
                Err(original) => {
                    self.original = Some(original);
                    self.later_errors.push(refuse(
                        "original namespace still has retained actual resource loans",
                    ));
                }
            }
        }
        self
    }
}
impl std::fmt::Display for OriginalUnixNamespaceCloseFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{}; original namespace retained: {}; native close: {:?}", self.error,
            self.retains_original_namespace(), self.original_close)
    }
}
impl std::error::Error for OriginalUnixNamespaceCloseFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(&self.error) }
}

impl Drop for OriginalUnixNamespaceCloseFailure {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            let _ = Box::leak(Box::new(original));
        }
        if let Some(original) = self.original_close.take() {
            original.retain_until_process_exit();
        }
    }
}

pub(super) struct NamespaceState {
    original: File,
    key: UnixProtectedArtifactKey,
    process: u32,
    uid: u32,
    thread: libc::pid_t,
    failed: Cell<bool>,
    observation_active: Cell<bool>,
    _thread_scope: PhantomData<Rc<()>>,
}

impl OriginalUnixNamespace {
    pub fn acquire_current() -> io::Result<Self> {
        let process = std::process::id();
        let uid = current_uid();
        let thread = current_tid()?;
        let original = open_current()?;
        let checked = observed(&original);
        let key = match checked {
            Ok(key) => key,
            Err(error) => {
                let mut close = UnixOriginalCloseAttempt::new();
                close.note_error(error);
                close.close_file(original);
                return Err(close
                    .finish()
                    .err()
                    .expect("namespace first error")
                    .retain_and_report());
            }
        };
        let result = Self {
            state: Rc::new(NamespaceState {
                original,
                key,
                process,
                uid,
                thread,
                failed: Cell::new(false),
                observation_active: Cell::new(false),
                _thread_scope: PhantomData,
            }),
        };
        if let Err(error) = result.verify_current() {
            let mut close = UnixOriginalCloseAttempt::new();
            close.note_error(error);
            close.close_file(
                Rc::try_unwrap(result.state)
                    .ok()
                    .expect("unloaned original namespace")
                    .original,
            );
            return Err(close
                .finish()
                .err()
                .expect("namespace first error")
                .retain_and_report());
        }
        Ok(result)
    }

    pub fn verify_current(&self) -> io::Result<()> {
        self.state.verify_current()
    }
    pub fn observed_key(&self) -> io::Result<UnixProtectedArtifactKey> {
        self.verify_current()?;
        Ok(self.state.key)
    }

    pub(super) fn loan(&self) -> NamespaceLoan<'_> {
        NamespaceLoan {
            process: self.state.process,
            thread: self.state.thread,
            state: Some(Rc::clone(&self.state)),
            _scope: PhantomData,
        }
    }

    pub fn close_retaining(
        self,
    ) -> Result<ClosedUnixOriginalResources, OriginalUnixNamespaceCloseFailure> {
        let mut close = UnixOriginalCloseAttempt::new();
        let first = self.verify_current().err();
        match Rc::try_unwrap(self.state) {
            Ok(state) => {
                if let Some(error) = first {
                    close.note_error(error);
                }
                close.close_file(state.original);
            }
            Err(state) => {
                let rejection = refuse(
                    "original namespace still has retained actual resource loans",
                );
                let (error, later_errors) = match first {
                    Some(first) => (first, vec![rejection]),
                    None => (rejection, Vec::new()),
                };
                return Err(OriginalUnixNamespaceCloseFailure {
                    error,
                    later_errors,
                    actual_closed_descriptors: 0,
                    original: Some(state),
                    original_close: None,
                });
            }
        }
        close
            .finish()
            .map_err(OriginalUnixNamespaceCloseFailure::from_close_failure)
    }
}

#[derive(Clone)]
pub(super) struct NamespaceLoan<'namespace> {
    // Immutable dispatch identity can reject a foreign caller before Rc/Cell.
    process: u32,
    thread: libc::pid_t,
    state: Option<Rc<NamespaceState>>,
    _scope: PhantomData<&'namespace OriginalUnixNamespace>,
}
impl NamespaceLoan<'_> {
    fn state(&self) -> io::Result<&Rc<NamespaceState>> {
        self.state.as_ref().ok_or_else(|| refuse("original namespace loan consumed for ending"))
    }
    pub(super) fn take_end_only(&mut self) -> EndOnlyNamespace {
        EndOnlyNamespace { process: self.process, thread: self.thread,
            state: self.state.take().expect("unconsumed original namespace loan") }
    }
    pub(super) fn key(&self) -> io::Result<UnixProtectedArtifactKey> {
        self.verify_current()?;
        Ok(self.state()?.key)
    }
    pub(super) fn verify_current(&self) -> io::Result<()> {
        self.require_original_thread()?;
        self.state()?.verify_current()
    }
    pub(super) fn same_original(&self, other: &Self) -> bool {
        self.on_original_thread() && other.on_original_thread()
            && matches!((&self.state, &other.state), (Some(first), Some(second)) if Rc::ptr_eq(first, second))
    }
    pub(super) fn on_original_thread(&self) -> bool {
        self.process == std::process::id() && current_tid().ok() == Some(self.thread)
    }
    fn require_original_thread(&self) -> io::Result<()> {
        if self.on_original_thread() { Ok(()) }
        else { Err(refuse("original Unix namespace used by foreign process/thread")) }
    }

    /// Only one fixed, synchronous resource verification may borrow this
    /// observation. Unit output and the higher-ranked borrow prevent escape;
    /// no callback action, SQL, wait or resource mutation belongs in the body.
    pub(super) fn with_observation(
        &self,
        verify: impl for<'phase> FnOnce(&NamespaceObservation<'phase>) -> io::Result<()>,
    ) -> io::Result<()> {
        self.require_original_thread()?;
        let state = self.state()?;
        if state.observation_active.get() {
            state.failed.set(true);
            return Err(refuse("original namespace observation cannot nest"));
        }
        state.verify_current()?;
        state.observation_active.set(true);
        let phase = NamespaceObservation {
            state, process: self.process, thread: self.thread, finished: false,
        };
        let result = verify(&phase);
        phase.finish(result)
    }
}

/// Consumes the exact loan Rc. It has no namespace identity or observation
/// grant and can only check the thread while the enclosing original ends.
pub(super) struct EndOnlyNamespace {
    process: u32,
    thread: libc::pid_t,
    state: Rc<NamespaceState>,
}
impl EndOnlyNamespace {
    pub(super) fn require_original_thread(&self) -> io::Result<()> {
        if self.process == std::process::id() && current_tid().ok() == Some(self.thread) { Ok(()) }
        else { Err(refuse("end-only Unix original used by foreign process/thread")) }
    }
    pub(super) fn verify_terminal(&self) -> io::Result<()> {
        self.require_original_thread()?;
        self.state.verify_current()
    }
}

/// A live loan of the actual Rc, never a key, boolean, clone or cached result.
/// Rc-backed borrowing makes this token !Send/!Sync; its fields are private.
pub(super) struct NamespaceObservation<'phase> {
    state: &'phase Rc<NamespaceState>,
    process: u32,
    thread: libc::pid_t,
    finished: bool,
}

#[derive(Debug)]
struct NamespaceObservationFailure {
    first: io::Error,
    terminal: io::Error,
}
impl std::fmt::Display for NamespaceObservationFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "original namespace observation failed: {}; terminal observation: {}",
            self.first, self.terminal)
    }
}
impl std::error::Error for NamespaceObservationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(&self.first) }
}

impl NamespaceObservation<'_> {
    fn on_original_thread(&self) -> bool {
        self.process == std::process::id() && current_tid().ok() == Some(self.thread)
    }
    pub(super) fn require_same(&self, original: &NamespaceLoan<'_>) -> io::Result<()> {
        // In particular, registration has not yet certified its resource set.
        // Reject foreign callers before reading either actual Rc or any Cell.
        if !self.on_original_thread() || !original.on_original_thread() {
            return Err(refuse("namespace observation used by foreign process/thread"));
        }
        if self.finished || !Rc::ptr_eq(self.state, original.state()?)
            || !self.state.observation_active.get() || self.state.failed.get() {
            return Err(refuse("same live original namespace observation required"));
        }
        Ok(())
    }
    fn finish(mut self, result: io::Result<()>) -> io::Result<()> {
        if !self.on_original_thread() {
            return Err(refuse("namespace observation ended on foreign process/thread"));
        }
        // Even a failed resource check gets the complete terminal observation.
        // A poisoned/nested phase must not suppress that actual observation or
        // turn a prior failure into success by opening a new token.
        let failed = self.state.failed.get() || !self.state.observation_active.get();
        let terminal = self.state.verify_current_once().and_then(|()| {
            if failed { Err(refuse("original namespace observation already failed")) }
            else { Ok(()) }
        });
        if result.is_err() || terminal.is_err() { self.state.failed.set(true); }
        self.state.observation_active.set(false);
        self.finished = true;
        match (result, terminal) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(first), Ok(())) | (Ok(()), Err(first)) => Err(first),
            (Err(first), Err(terminal)) => {
                Err(io::Error::new(first.kind(), NamespaceObservationFailure { first, terminal }))
            }
        }
    }
}
impl Drop for NamespaceObservation<'_> {
    fn drop(&mut self) {
        // Unwinding never certifies a missing terminal observation. The outer
        // native callback catch also poisons its State and reports IO failure.
        if !self.finished && self.on_original_thread() {
            self.state.failed.set(true);
            self.state.observation_active.set(false);
        }
    }
}

impl NamespaceState {
    fn on_original_thread(&self) -> bool {
        self.process == std::process::id() && current_tid().ok() == Some(self.thread)
    }
    fn verify_current(&self) -> io::Result<()> {
        // A VFS registration is process-global. Foreign threads may discover
        // its name; reject them before touching any thread-local Cell or Rc.
        if !self.on_original_thread() {
            return Err(refuse(
                "original Unix namespace used by foreign process/thread",
            ));
        }
        if self.failed.get() {
            return Err(refuse(
                "original Unix namespace observation previously failed",
            ));
        }
        let checked = self.verify_current_once();
        if checked.is_err() {
            self.failed.set(true);
        }
        checked
    }

    fn verify_current_once(&self) -> io::Result<()> {
        if self.process != std::process::id()
            || self.uid != current_uid()
            || self.thread != current_tid()?
            || observed(&self.original)? != self.key
        {
            return Err(refuse("original Unix namespace process/thread/UID changed"));
        }
        let current = open_current()?;
        let checked = observed(&current).and_then(|key| {
            if key == self.key {
                Ok(())
            } else {
                Err(refuse("current thread left its original mount namespace"))
            }
        });
        let mut close = UnixOriginalCloseAttempt::new();
        if let Err(error) = checked {
            close.note_error(error);
        }
        close.close_file(current);
        close
            .finish()
            .map(|_| ())
            .map_err(UnixOriginalResourceCloseFailure::retain_and_report)
    }
}
