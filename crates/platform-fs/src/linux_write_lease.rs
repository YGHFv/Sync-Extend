//! Mandatory open exclusion on an exact original regular file.
//! A break permanently invalidates this lease; it is never renewed.
use std::{
    fs::File,
    io,
    os::fd::{AsRawFd, IntoRawFd},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

const F_SETOWN_EX: libc::c_int = 15;
const F_OWNER_TID: libc::c_int = 0;
const F_SETLEASE: libc::c_int = 1024;
const F_GETLEASE: libc::c_int = 1025;

#[repr(C)]
struct Owner {
    kind: libc::c_int,
    pid: libc::pid_t,
}

/// Immutable absolute parent limit for original-resource terminal work.
/// Tightening a nested/retried close can never grant it a later deadline.
#[derive(Clone, Copy, Debug)]
pub struct LinuxStorageCloseBudget {
    deadline: Instant,
    terminal_reserve: Duration,
}
impl LinuxStorageCloseBudget {
    pub fn from_deadline(deadline: Instant, terminal_reserve: Duration) -> Self {
        Self {
            deadline,
            terminal_reserve,
        }
    }
    pub fn deadline(&self) -> Instant {
        self.deadline
    }
    pub fn terminal_reserve(&self) -> Duration {
        self.terminal_reserve
    }
    pub fn remaining(&self) -> Duration {
        self.deadline
            .saturating_duration_since(Instant::now())
            .saturating_sub(self.terminal_reserve)
    }
    pub fn tighten(self, parent: Self) -> Self {
        Self {
            deadline: self.deadline.min(parent.deadline),
            terminal_reserve: self.terminal_reserve.max(parent.terminal_reserve),
        }
    }
    /// Legacy entry points without an actor budget use one finite initial
    /// bound. An owned Storage graph must pass its existing parent budget to
    /// `*_with_budget`; retries tighten that same value instead of calling this.
    pub fn compatibility() -> Self {
        Self::from_deadline(
            Instant::now() + Duration::from_secs(2),
            Duration::from_millis(40),
        )
    }
}

pub(crate) fn check_optional_storage_budget(
    parent: Option<LinuxStorageCloseBudget>,
) -> io::Result<()> {
    if parent.is_some_and(|budget| budget.remaining().is_zero()) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "original storage child invocation deadline",
        ));
    }
    Ok(())
}

pub(crate) fn write_storage_original(
    file: &File,
    input: &[u8],
    offset: u64,
    parent: Option<LinuxStorageCloseBudget>,
) -> io::Result<()> {
    check_optional_storage_budget(parent)?;
    match parent {
        Some(parent) => crate::unix_descriptor_io::write_all_until(
            file,
            input,
            offset,
            parent
                .deadline()
                .checked_sub(parent.terminal_reserve())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "original storage child deadline reserve",
                    )
                })?,
        ),
        None => crate::unix_descriptor_io::write_all(file, input, offset),
    }
}
/// Additional phase cutoff remains an operation Instant, never a ParentBudget.
pub(crate) fn write_storage_original_for_service(file: &File, input: &[u8], offset: u64,
    parent: Option<LinuxStorageCloseBudget>, service: Option<&crate::LinuxStorageServiceProbe>) -> io::Result<()> {
    let Some(probe) = service else { return write_storage_original(file, input, offset, parent); };
    check_optional_storage_budget(parent)?;
    let stamp = probe.begin(probe.phase()?)?;
    let result = (|| {
        let mut deadline = probe.deadline()?;
        if let Some(parent) = parent {
            deadline = deadline.min(parent.deadline().checked_sub(parent.terminal_reserve())
                .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "original storage write reserve"))?);
        }
        crate::unix_descriptor_io::write_all_until(file, input, offset, deadline)
    })();
    let post = stamp.finish();
    if crate::LinuxStorageRetirementCustodyFailure::auxiliary_active(){match(result,post){(Err(first),Err(later))=>{crate::LinuxStorageRetirementCustodyFailure::auxiliary_note_later(later);Err(first)},(Err(e),_)|(_,Err(e))=>Err(e),(Ok(v),Ok(()))=>Ok(v)}}else{result.and(post)}
}

pub(crate) fn storage_child_errors(
    errors: Vec<io::Error>,
    actual_closed_descriptors: usize,
    uncertain_close_attempts: usize,
    retained_parent_scopes: usize,
) -> Option<io::Error> {
    let mut errors = errors.into_iter();
    let first = errors.next()?;
    Some(io::Error::new(
        first.kind(),
        crate::protected_artifact_unix::UnixIoErrorChain {
            first,
            later: errors.collect(),
            actual_closed_descriptors,
            uncertain_close_attempts,
            retained_parent_scopes,
        },
    ))
}

pub(crate) struct OriginalWriteLease {
    invocation_budget: Option<LinuxStorageCloseBudget>,
    service_probe: Option<crate::LinuxStorageServiceProbe>,
    service_close: Arc<Mutex<Option<crate::linux_storage_service_envelope::ServiceNativeClosePurpose>>>,
    file: Option<File>,
    broken: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    watcher: Option<JoinHandle<io::Result<()>>>,
    // The thread takes this only after spawn succeeds. A rejected spawn
    // therefore returns the exact watched FD in the typed prefix.
    watcher_file: Arc<Mutex<Option<File>>>,
    setup_confirmed: bool,
}

impl OriginalWriteLease {
    pub(crate) fn complete_daemon_startup(&mut self) {
        if self.service_probe.is_some() { return; }
        self.invocation_budget = None;
    }

    pub(crate) fn acquire(original: &File) -> io::Result<Self> {
        let mut lease = Self::acquire_until(original, LinuxStorageCloseBudget::compatibility())?;
        lease.invocation_budget = None;
        Ok(lease)
    }

    pub(crate) fn acquire_until(
        original: &File,
        budget: LinuxStorageCloseBudget,
    ) -> io::Result<Self> {
        let mut lease = Self::acquire_retaining(original, budget).map_err(|failure| {
            failure
                .close_remaining_with_budget(budget)
                .retain_and_report()
        })?;
        lease.invocation_budget = Some(budget);
        Ok(lease)
    }

    /// Retain every acquired descriptor and the actual watcher task on refusal.
    /// Startup and terminal work share the caller's absolute deadline.
    pub(crate) fn acquire_retaining(
        original: &File,
        budget: LinuxStorageCloseBudget,
    ) -> Result<Self, OriginalWriteLeaseAcquireFailure> {
        Self::acquire_retaining_for_service(original, budget, None)
    }
    pub(crate) fn acquire_until_for_service(original: &File, budget: LinuxStorageCloseBudget,
        service: Option<crate::LinuxStorageServiceProbe>) -> io::Result<Self> {
        Self::acquire_retaining_for_service(original, budget, service)
            .map_err(OriginalWriteLeaseAcquireFailure::retain_and_report)
    }
    pub(crate) fn acquire_retaining_for_service(original: &File, budget: LinuxStorageCloseBudget,
        service: Option<crate::LinuxStorageServiceProbe>) -> Result<Self, OriginalWriteLeaseAcquireFailure> {
        let stamp = service.as_ref().map(|probe| probe.begin(crate::LinuxStorageServicePhase::Work))
            .transpose().map_err(|error| OriginalWriteLeaseAcquireFailure::new(
                OriginalWriteLeaseAcquireStage::KernelPolicy, error, None, budget))?;
        let result = Self::acquire_original_impl(original, budget, service);
        let post = stamp.map_or(Ok(()), |stamp| stamp.finish());
        match (result, post) {
            (Ok(lease), Ok(())) => Ok(lease),
            (Ok(lease), Err(error)) => Err(OriginalWriteLeaseAcquireFailure::new(
                OriginalWriteLeaseAcquireStage::Verify, error, Some(lease), budget)),
            (Err(mut failure), post) => {
                if let Err(error) = post { failure.terminal.note(error); }
                Err(failure)
            }
        }
    }
    fn acquire_original_impl(original: &File, budget: LinuxStorageCloseBudget,
        service_probe: Option<crate::LinuxStorageServiceProbe>) -> Result<Self, OriginalWriteLeaseAcquireFailure> {
        use OriginalWriteLeaseAcquireStage as Stage;
        let before =
            |stage, error| OriginalWriteLeaseAcquireFailure::new(stage, error, None, budget);
        let check_service = |stage| {
            if let Some(probe) = &service_probe {
                probe.check(crate::LinuxStorageServicePhase::Work).map_err(|error| before(stage, error))?;
            }
            Ok::<(), OriginalWriteLeaseAcquireFailure>(())
        };
        check_service(Stage::KernelPolicy)?;
        if budget.remaining().is_zero() {
            return Err(before(
                Stage::KernelPolicy,
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "original lease acquisition parent budget exhausted",
                ),
            ));
        }
        let timeout = (if crate::LinuxStorageRetirementCustodyFailure::auxiliary_active(){crate::LinuxStorageRetirementCustodyFailure::auxiliary_read("/proc/sys/fs/lease-break-time",4096)}else{std::fs::read_to_string("/proc/sys/fs/lease-break-time")})
            .map_err(|error| before(Stage::KernelPolicy, error))?
            .trim()
            .parse::<u64>()
            .map_err(|_| {
                before(
                    Stage::KernelPolicy,
                    io::Error::other("kernel lease break timeout is invalid"),
                )
            })?;
        if timeout < 10 {
            return Err(before(
                Stage::KernelPolicy,
                io::Error::other("kernel lease break timeout is below the native deadline"),
            ));
        }
        check_service(Stage::CloneOriginal)?;
        let file = original
            .try_clone()
            .map_err(|error| before(Stage::CloneOriginal, error))?;
        let mut lease = Self {
            invocation_budget: service_probe.as_ref().map(|_| budget),
            service_probe,
            service_close: Arc::new(Mutex::new(None)),
            file: Some(file),
            broken: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(AtomicBool::new(false)),
            watcher: None,
            watcher_file: Arc::new(Mutex::new(None)),
            setup_confirmed: false,
        };
        if let Err(error) = lease.remaining_original_budget(budget) {
            return Err(OriginalWriteLeaseAcquireFailure::new(Stage::CloneWatcher, error, Some(lease), budget));
        }
        let watched = match lease.file.as_ref().expect("retained original").try_clone() {
            Ok(file) => file,
            Err(error) => {
                return Err(OriginalWriteLeaseAcquireFailure::new(
                    Stage::CloneWatcher,
                    error,
                    Some(lease),
                    budget,
                ))
            }
        };
        *lease
            .watcher_file
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(watched);
        if let Err(error) = lease.remaining_original_budget(budget) {
            return Err(OriginalWriteLeaseAcquireFailure::new(
                Stage::SpawnWatcher,
                error,
                Some(lease),
                budget,
            ));
        }
        let watcher_broken = Arc::clone(&lease.broken);
        let watcher_stop = Arc::clone(&lease.stop);
        let watcher_file = Arc::clone(&lease.watcher_file);
        let watcher_service = lease.service_probe.clone();
        let watcher_close = Arc::clone(&lease.service_close);
        let (ready, startup) = mpsc::sync_channel(1);
        let watcher = std::thread::Builder::new()
            .name("sync-original-write-lease".into())
            .spawn(move || {
                let watched = watcher_file
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .take()
                    .ok_or_else(|| io::Error::other("original lease watcher handoff absent"))?;
                let mut signals = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
                // SAFETY: valid output storage and one fixed valid signal number.
                unsafe {
                    libc::sigemptyset(signals.as_mut_ptr());
                    libc::sigaddset(signals.as_mut_ptr(), libc::SIGIO);
                }
                // SAFETY: sigemptyset initialized the full set; old mask is optional.
                let mask = unsafe {
                    libc::pthread_sigmask(libc::SIG_BLOCK, signals.as_ptr(), std::ptr::null_mut())
                };
                let setup_stamp = watcher_service.as_ref()
                    .map(|probe| probe.begin(crate::LinuxStorageServicePhase::Work)).transpose();
                let setup = setup_stamp.and_then(|stamp| {
                let result = if watcher_stop.load(Ordering::Acquire) {
                    Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "original lease startup cancelled",
                    ))
                } else if mask != 0 {
                    Err(io::Error::from_raw_os_error(mask))
                } else {
                    // SAFETY: gettid has no pointer arguments.
                    let tid = unsafe { libc::syscall(libc::SYS_gettid) };
                    libc::pid_t::try_from(tid)
                        .map_err(|_| io::Error::other("original lease watcher task identity"))
                        .and_then(|pid| {
                            let owner = Owner {
                                kind: F_OWNER_TID,
                                pid,
                            };
                            if let Some(probe) = &watcher_service { probe.check(crate::LinuxStorageServicePhase::Work)?; }
                            // SAFETY: live original fd and correctly laid out f_owner_ex.
                            if unsafe { libc::fcntl(watched.as_raw_fd(), F_SETOWN_EX, &owner) } < 0
                            {
                                return Err(io::Error::last_os_error());
                            }
                            if let Some(probe) = &watcher_service { probe.check(crate::LinuxStorageServicePhase::Work)?; }
                            // SAFETY: write lease is acquired on this exact original description.
                            if unsafe {
                                libc::fcntl(watched.as_raw_fd(), F_SETLEASE, libc::F_WRLCK)
                            } < 0
                            {
                                return Err(io::Error::last_os_error());
                            }
                            Ok(())
                        })
                };
                let post = stamp.map_or(Ok(()), |stamp| stamp.finish());
                if crate::LinuxStorageRetirementCustodyFailure::auxiliary_active(){match(result,post){(Err(first),Err(later))=>{crate::LinuxStorageRetirementCustodyFailure::auxiliary_note_later(later);Err(first)},(Err(e),_)|(_,Err(e))=>Err(e),(Ok(v),Ok(()))=>Ok(v)}}else{result.and(post)}
                });
                let active = setup.is_ok();
                if ready.send(setup).is_ok() && active {
                    // SAFETY: the signal set was completely initialized above.
                    let signals = unsafe { signals.assume_init() };
                    while !watcher_stop.load(Ordering::Acquire) {
                        let wait = libc::timespec {
                            tv_sec: 0,
                            tv_nsec: 20_000_000,
                        };
                        // SAFETY: initialized set and bounded wait; output is optional.
                        let signal =
                            unsafe { libc::sigtimedwait(&signals, std::ptr::null_mut(), &wait) };
                        if signal == libc::SIGIO {
                            watcher_broken.store(true, Ordering::Release);
                        } else if signal == -1 {
                            let error = io::Error::last_os_error();
                            if !matches!(
                                error.raw_os_error(),
                                Some(libc::EAGAIN) | Some(libc::EINTR)
                            ) {
                                watcher_broken.store(true, Ordering::Release);
                                break;
                            }
                        } else {
                            watcher_broken.store(true, Ordering::Release);
                            break;
                        }
                    }
                }
                // The parent joins this task before unlocking the shared open
                // description, including a startup timeout racing F_SETLEASE.
                let close_stamp = (|| {
                    let purpose = watcher_close.try_lock()
                        .map_err(|_| io::Error::other("original lease close purpose unavailable"))?.clone();
                    if let Some(purpose) = purpose { return purpose.begin().map(Some); }
                    watcher_service.as_ref().map(|probe| probe.begin(crate::LinuxStorageServicePhase::Work)).transpose()
                })();
                match close_stamp {
                    Ok(stamp) => {
                        let result = close_original(watched);
                        let post = stamp.map_or(Ok(()), |stamp| stamp.finish());
                        if crate::LinuxStorageRetirementCustodyFailure::auxiliary_active(){match(result,post){(Err(first),Err(later))=>{crate::LinuxStorageRetirementCustodyFailure::auxiliary_note_later(later);Err(first)},(Err(e),_)|(_,Err(e))=>Err(e),(Ok(v),Ok(()))=>Ok(v)}}else{result.and(post)}
                    }
                    Err(error) => {
                        // No close admission: retain the actual original. The
                        // join returns a real failure, never an actual-close count.
                        let _ = Box::leak(Box::new((watched, watcher_service)));
                        Err(error)
                    }
                }
            });
        match watcher {
            Ok(watcher) => lease.watcher = Some(watcher),
            Err(error) => {
                return Err(OriginalWriteLeaseAcquireFailure::new(
                    Stage::SpawnWatcher,
                    error,
                    Some(lease),
                    budget,
                ))
            }
        }
        let startup_remaining = match &lease.service_probe {
            Some(probe) => match probe.deadline() {
                Ok(deadline) => budget.remaining().min(deadline.saturating_duration_since(Instant::now())),
                Err(error) => return Err(OriginalWriteLeaseAcquireFailure::new(
                    Stage::Startup, error, Some(lease), budget)),
            },
            None => budget.remaining(),
        };
        match startup.recv_timeout(startup_remaining) {
            Ok(Ok(())) => lease.setup_confirmed = true,
            result => {
                let first = match result {
                    Ok(Err(error)) => error,
                    Err(mpsc::RecvTimeoutError::Timeout) => io::Error::new(
                        io::ErrorKind::TimedOut,
                        "original write lease watcher startup deadline",
                    ),
                    _ => io::Error::other("original write lease watcher did not become ready"),
                };
                return Err(OriginalWriteLeaseAcquireFailure::new(
                    Stage::Startup,
                    first,
                    Some(lease),
                    budget,
                ));
            }
        }
        if let Err(error) = lease.verify() {
            return Err(OriginalWriteLeaseAcquireFailure::new(
                Stage::Verify,
                error,
                Some(lease),
                budget,
            ));
        }
        if budget.remaining().is_zero() {
            return Err(OriginalWriteLeaseAcquireFailure::new(
                Stage::Verify,
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "original lease acquisition parent budget exhausted after readiness",
                ),
                Some(lease),
                budget,
            ));
        }
        Ok(lease)
    }

    pub(crate) fn verify(&self) -> io::Result<()> {
        let stamp = self.service_probe.as_ref().map(|probe| probe.begin(probe.phase()?)).transpose()?;
        let result = self.verify_original();
        let post = stamp.map_or(Ok(()), |stamp| stamp.finish());
        if crate::LinuxStorageRetirementCustodyFailure::auxiliary_active(){match(result,post){(Err(first),Err(later))=>{crate::LinuxStorageRetirementCustodyFailure::auxiliary_note_later(later);Err(first)},(Err(e),_)|(_,Err(e))=>Err(e),(Ok(v),Ok(()))=>Ok(v)}}else{result.and(post)}
    }
    fn verify_original(&self) -> io::Result<()> {
        let file = self.file.as_ref().ok_or_else(|| {
            io::Error::other("original mandatory write lease description has closed")
        })?;
        // SAFETY: pointer-free query on this retained original file description.
        let state = unsafe { libc::fcntl(file.as_raw_fd(), F_GETLEASE) };
        if state < 0 {
            return Err(io::Error::last_os_error());
        }
        if state != libc::F_WRLCK || self.broken.load(Ordering::Acquire) {
            return Err(io::Error::other(
                "original mandatory write lease was broken",
            ));
        }
        Ok(())
    }

    fn remaining_original_budget(&self, budget: LinuxStorageCloseBudget) -> io::Result<Duration> {
        let mut remaining = budget.remaining();
        if let Some(probe) = &self.service_probe {
            let purpose = self.service_close.try_lock()
                .map_err(|_| io::Error::other("original lease close purpose busy or poisoned"))?.clone();
            let service_remaining = match purpose {
                Some(purpose) => purpose.remaining()?,
                None => {
                    probe.check(crate::LinuxStorageServicePhase::Work)?;
                    probe.deadline()?.saturating_duration_since(Instant::now())
                }
            };
            remaining = remaining.min(service_remaining);
        }
        if remaining.is_zero() { return Err(io::Error::new(io::ErrorKind::TimedOut,
            "original lease root or fixed service phase exhausted")); }
        Ok(remaining)
    }

    /// Release only this original lease, join its actual owner task, and close
    /// both retained duplicates. A broken lease is never renewed or forgiven.
    pub(crate) fn close(self) -> io::Result<()> {
        self.close_retaining()
            .map(|_| ())
            .map_err(OriginalWriteLeaseCloseFailure::retain_and_report)
    }

    pub(crate) fn close_until(self, budget: LinuxStorageCloseBudget) -> io::Result<()> {
        self.close_retaining_with_budget(budget)
            .map(|_| ())
            .map_err(OriginalWriteLeaseCloseFailure::retain_and_report)
    }

    pub(crate) fn close_retaining(self) -> Result<usize, OriginalWriteLeaseCloseFailure> {
        let budget = self
            .invocation_budget
            .unwrap_or_else(LinuxStorageCloseBudget::compatibility);
        self.close_retaining_with_budget(budget)
    }

    pub(crate) fn close_retaining_with_budget(
        self,
        budget: LinuxStorageCloseBudget,
    ) -> Result<usize, OriginalWriteLeaseCloseFailure> {
        let budget = self
            .invocation_budget
            .map_or(budget, |original| original.tighten(budget));
        let mut terminal = OriginalWriteLeaseCloseFailure {
            first: None,
            later: Vec::new(),
            original: Some(self),
            released: false,
            uncertain: false,
            budget,
            actual_closed_descriptors: 0,
        };
        terminal.advance();
        if terminal.first.is_none() {
            Ok(terminal.actual_closed_descriptors)
        } else {
            Err(terminal)
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum OriginalWriteLeaseAcquireStage {
    KernelPolicy,
    CloneOriginal,
    CloneWatcher,
    SpawnWatcher,
    Startup,
    Verify,
}

/// A partial creator prefix, including spawn handoff and startup-timeout task.
/// This is never a complete lease and cannot authorize parent release until
/// its actual close graph has become closed.
#[must_use]
pub(crate) struct OriginalWriteLeaseAcquireFailure {
    stage: OriginalWriteLeaseAcquireStage,
    terminal: OriginalWriteLeaseCloseFailure,
}
impl OriginalWriteLeaseAcquireFailure {
    fn new(
        stage: OriginalWriteLeaseAcquireStage,
        error: io::Error,
        original: Option<OriginalWriteLease>,
        budget: LinuxStorageCloseBudget,
    ) -> Self {
        Self {
            stage,
            terminal: OriginalWriteLeaseCloseFailure {
                first: Some(error),
                later: Vec::new(),
                original,
                released: false,
                uncertain: false,
                budget,
                actual_closed_descriptors: 0,
            },
        }
    }
    pub(crate) fn actual_closed(&self) -> bool {
        self.terminal.actual_closed()
    }
    pub(crate) fn close_remaining_with_budget(mut self, parent: LinuxStorageCloseBudget) -> Self {
        self.terminal = self.terminal.close_remaining_with_budget(parent);
        self
    }
    pub(crate) fn into_error_pair(mut self) -> (io::Error, Self) {
        let (error, terminal) = self.terminal.into_error_pair();
        self.terminal = terminal;
        (error, self)
    }
    pub(crate) fn retain_and_report(self) -> io::Error {
        let (error, retained) = self.into_error_pair();
        if !retained.actual_closed() {
            let _ = Box::leak(Box::new(retained));
        }
        error
    }
}
impl std::fmt::Debug for OriginalWriteLeaseAcquireFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("OriginalWriteLeaseAcquireFailure")
            .field("stage", &self.stage)
            .field("terminal", &self.terminal)
            .finish()
    }
}

/// Same lease and watcher custody. A failed numeric close is never retried.
pub(crate) struct OriginalWriteLeaseCloseFailure {
    first: Option<io::Error>,
    later: Vec<io::Error>,
    original: Option<OriginalWriteLease>,
    released: bool,
    uncertain: bool,
    budget: LinuxStorageCloseBudget,
    actual_closed_descriptors: usize,
}
impl std::fmt::Debug for OriginalWriteLeaseCloseFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("OriginalWriteLeaseCloseFailure")
            .field("first", &self.first)
            .field("later", &self.later)
            .field("released", &self.released)
            .field("uncertain", &self.uncertain)
            .field("retained", &self.original.is_some())
            .finish()
    }
}
impl OriginalWriteLeaseCloseFailure {
    fn note(&mut self, error: io::Error) {
        if self.first.is_none() {
            self.first = Some(error);
        } else {
            self.later.push(error);
        }
    }
    fn advance(&mut self) {
        let stamp = (|| -> io::Result<_> {
            let Some(original) = &self.original else { return Ok(None); };
            let Some(probe) = &original.service_probe else { return Ok(None); };
            let mut purpose = original.service_close.try_lock()
                .map_err(|_| io::Error::other("original lease close purpose busy or poisoned"))?;
            if purpose.is_none() {
                *purpose = Some(crate::linux_storage_service_envelope::ServiceNativeClosePurpose::capture(probe)?);
            }
            purpose.as_ref().expect("captured original lease close purpose").begin().map(Some)
        })();
        let stamp = match stamp { Ok(stamp) => stamp, Err(error) => { self.note(error); return; } };
        self.advance_original();
        if let Err(error) = stamp.map_or(Ok(()), |stamp| stamp.finish()) { self.note(error); }
    }
    fn advance_original(&mut self) {
        if self.uncertain {
            return;
        }
        if self.budget.remaining().is_zero() {
            self.note(io::Error::new(
                io::ErrorKind::TimedOut,
                "original lease close parent budget",
            ));
            return;
        }
        let Some(mut original) = self.original.take() else {
            return;
        };
        macro_rules! retain_on_deadline {
            () => {
                if let Err(error) = original.remaining_original_budget(self.budget) {
                    self.note(error);
                    self.original = Some(original);
                    return;
                }
            };
        }
        original.stop.store(true, Ordering::Release);
        // The watcher polls at 20 ms. Wait for its observable finished state
        // only within this finite budget; an unfinished task stays owned.
        while original
            .watcher
            .as_ref()
            .is_some_and(|task| !task.is_finished())
        {
            let remaining = match original.remaining_original_budget(self.budget) {
                Ok(remaining) => remaining,
                Err(error) => { self.note(error); self.original = Some(original); return; }
            };
            std::thread::sleep(remaining.min(Duration::from_millis(20)));
        }
        retain_on_deadline!();
        if let Some(watcher) = original.watcher.take() {
            match watcher.join() {
                Ok(Ok(())) => {
                    self.actual_closed_descriptors += 1;
                }
                Ok(Err(error)) => {
                    self.note(error);
                    self.uncertain = true;
                }
                Err(_) => {
                    self.note(io::Error::other(
                        "original lease watcher panicked without close proof",
                    ));
                    self.uncertain = true;
                }
            }
        }
        if self.uncertain {
            self.original = Some(original);
            return;
        }
        retain_on_deadline!();
        let pending = original
            .watcher_file
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .take();
        if let Some(file) = pending {
            match close_original(file) {
                Ok(()) => self.actual_closed_descriptors += 1,
                Err(error) => {
                    self.note(error);
                    self.uncertain = true;
                }
            }
        }
        if self.uncertain {
            self.original = Some(original);
            return;
        }
        retain_on_deadline!();
        if !self.released {
            if original.setup_confirmed {
                if let Err(error) = original.verify() {
                    self.note(error);
                }
            }
            retain_on_deadline!();
            if let Some(file) = &original.file {
                // The actual watcher and pending handoff have already ended
                // above. Startup refusal can leave this description without a
                // lease: F_SETLEASE(F_UNLCK) would then fail EAGAIN on Linux.
                // Observe the same retained description before deciding whether
                // an unlock is needed; never infer this from startup history.
                // SAFETY: pointer-free query of this exact live original.
                let state = unsafe { libc::fcntl(file.as_raw_fd(), F_GETLEASE) };
                if state < 0 {
                    self.note(io::Error::last_os_error());
                    self.original = Some(original);
                    return;
                }
                if state != libc::F_UNLCK {
                    retain_on_deadline!();
                    // SAFETY: same live description; this releases no parent.
                    if unsafe { libc::fcntl(file.as_raw_fd(), F_SETLEASE, libc::F_UNLCK) } < 0 {
                        self.note(io::Error::last_os_error());
                        self.original = Some(original);
                        return;
                    }
                    retain_on_deadline!();
                    // SAFETY: recheck the same description after actual unlock.
                    let state = unsafe { libc::fcntl(file.as_raw_fd(), F_GETLEASE) };
                    if state != libc::F_UNLCK {
                        self.note(if state < 0 {
                            io::Error::last_os_error()
                        } else {
                            io::Error::other("original kernel lease still active")
                        });
                        self.original = Some(original);
                        return;
                    }
                }
            }
            self.released = true;
        }
        retain_on_deadline!();
        if let Some(file) = original.file.take() {
            match close_original(file) {
                Ok(()) => self.actual_closed_descriptors += 1,
                Err(error) => {
                    self.note(error);
                    self.uncertain = true;
                }
            }
        }
        if self.uncertain {
            self.original = Some(original);
        }
    }
    pub(crate) fn actual_closed_descriptors(&self) -> usize {
        self.actual_closed_descriptors
    }
    pub(crate) fn actual_closed(&self) -> bool {
        self.original.is_none() && !self.uncertain
    }
    pub(crate) fn close_remaining(mut self) -> Self {
        self.advance();
        self
    }
    pub(crate) fn close_remaining_with_budget(mut self, parent: LinuxStorageCloseBudget) -> Self {
        self.budget = self.budget.tighten(parent);
        self.close_remaining()
    }
    pub(crate) fn into_error_pair(mut self) -> (io::Error, Self) {
        let first = self.first.take().expect("lease close first error");
        let later = std::mem::take(&mut self.later);
        let error = io::Error::new(
            first.kind(),
            crate::protected_artifact_unix::UnixIoErrorChain {
                first,
                later,
                actual_closed_descriptors: self.actual_closed_descriptors,
                uncertain_close_attempts: usize::from(self.uncertain),
                retained_parent_scopes: usize::from(self.original.is_some()),
            },
        );
        let (reported, retained) = crate::protected_artifact_unix::share_io_error(error);
        self.first = Some(retained);
        (reported, self)
    }
    pub(crate) fn retain_and_report(self) -> io::Error {
        let (error, retained) = self.into_error_pair();
        let _ = Box::leak(Box::new(retained));
        error
    }
}
impl Drop for OriginalWriteLeaseCloseFailure {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            let _ = Box::leak(Box::new(original));
        }
    }
}

impl Drop for OriginalWriteLease {
    fn drop(&mut self) {
        // Abandonment attempts only a finite compatibility close and never
        // supplies a Closed. Same-parent callers use the explicit budget API.
        if self.file.is_none()
            && self.watcher.is_none()
            && self
                .watcher_file
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .is_none()
        {
            return;
        }
        let original = Self {
            invocation_budget: self.invocation_budget,
            service_probe: self.service_probe.clone(),
            service_close: Arc::clone(&self.service_close),
            file: self.file.take(),
            broken: Arc::clone(&self.broken),
            stop: Arc::clone(&self.stop),
            watcher: self.watcher.take(),
            watcher_file: Arc::clone(&self.watcher_file),
            setup_confirmed: self.setup_confirmed,
        };
        if let Err(failure) = original.close_retaining() {
            let _ = Box::leak(Box::new(failure));
        }
    }
}

fn close_original(file: File) -> io::Result<()> {
    let descriptor = file.into_raw_fd();
    // SAFETY: consume this original descriptor exactly once. Never retry EINTR,
    // because Linux may already have closed and reused the descriptor number.
    if unsafe { libc::close(descriptor) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
