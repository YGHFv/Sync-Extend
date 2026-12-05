//! Private registration authority, not a path/file-number SQLite identity.
//! D2A: callers must mint this once inside the actual unique VFS registration.
//! The connection owner never leaves the platform's sealed SQLite owner facade.
use super::{refusal, LinuxStorageServicePhase as Phase,
    LinuxStorageServiceProbe, LinuxStorageServiceStamp};
use std::{io, sync::{Arc, Mutex, MutexGuard, atomic::{AtomicBool, Ordering}},
    thread::ThreadId};

#[derive(Clone, Copy)]
enum Mode { Business, Closing { phase: Phase, generation: u64 }, Closed, NeverEntered }
/// Factory history, not an observation of native file counters. Entering the
/// real SQLite constructor is irreversible even if it returns no Connection.
#[derive(Clone, Copy)]
enum ConstructorHistory { NeverEntered, EnteredSqlite, SealedNeverEntered }
struct State { mode: Mode, constructor: ConstructorHistory,
    main_claimed: bool, active: u64, close_attempt: bool }
struct Registration { graph: LinuxStorageServiceProbe, state: Mutex<State>,
    refused: AtomicBool, thread: ThreadId }

/// Read-only callback/progress authority shared by the actual registration.
#[derive(Clone)]
pub(crate) struct ServiceConnectionProbe(Arc<Registration>);
/// Unique, non-Clone owner. No public constructor/extraction or generic advance.
pub(crate) struct ServiceConnectionOwner { probe: ServiceConnectionProbe }
/// Synchronous callback unit. It cannot cross an await/thread or grant cleanup.
#[must_use]
pub(crate) struct ServiceConnectionUnit { probe: ServiceConnectionProbe,
    stamp: Option<LinuxStorageServiceStamp>, generation: u64, active: bool }
/// The same original's active SQLite close. Retained failure stays Closing.
#[must_use]
pub(crate) struct ServiceConnectionCloseLoan { probe: ServiceConnectionProbe,
    stamp: Option<LinuxStorageServiceStamp>, phase: Phase, generation: u64,
    active: bool }
/// Actual SQLite-close prefix only; not VFS/native/graph-close authority.
pub(crate) struct ServiceConnectionClosed { _registration: Arc<Registration>,
    pub(crate) postcheck_error: Option<io::Error> }
/// Same-registration factory proof of no SQLite constructor invocation. It is
/// never an actual SQLite close prefix or permission to advance a graph phase.
pub(crate) struct ServiceConnectionNeverEntered { _registration: Arc<Registration> }

impl ServiceConnectionOwner {
    /// Only an actual new VFS registration may call this before sqlite open.
    pub(crate) fn for_registration(graph: LinuxStorageServiceProbe) -> io::Result<Self> {
        graph.check(Phase::Work)?;
        Ok(Self { probe: ServiceConnectionProbe(Arc::new(Registration {
            graph, state: Mutex::new(State { mode: Mode::Business,
                constructor: ConstructorHistory::NeverEntered,
                main_claimed: false, active: 0, close_attempt: false }),
            refused: AtomicBool::new(false), thread: std::thread::current().id(),
        })) })
    }
    pub(crate) fn probe(&self) -> ServiceConnectionProbe { self.probe.clone() }

    /// Called immediately before the real open_with_flags_and_vfs invocation,
    /// inside its already admitted registration unit. Even open Err permanently
    /// prevents the no-constructor branch; zero live files cannot undo this.
    pub(crate) fn enter_sqlite_constructor(&mut self) -> io::Result<()> {
        if self.probe.0.thread != std::thread::current().id() {
            self.probe.refuse(); return Err(refusal("SQLite constructor requires acquiring thread"));
        }
        self.probe.0.graph.check(Phase::Work)?;
        let mut state = self.probe.lock()?;
        if !matches!(state.mode, Mode::Business)
            || !matches!(state.constructor, ConstructorHistory::NeverEntered)
            || state.main_claimed || state.active != 1 || state.close_attempt {
            return Err(refusal("same SQLite constructor history is not pristine"));
        }
        state.constructor = ConstructorHistory::EnteredSqlite;
        Ok(())
    }

    /// Unique-owner factory operation only: no raw SQL slot is accepted here.
    /// It may seal absence after Work expired because no native action or phase
    /// advance occurs; the actual VFS unregister still needs its own original
    /// close purpose and root/phase gates. Abandoned/live units remain fatal.
    pub(crate) fn seal_never_entered(&mut self) -> io::Result<ServiceConnectionNeverEntered> {
        if self.probe.0.thread != std::thread::current().id() {
            self.probe.refuse(); return Err(refusal("SQLite non-acquisition requires acquiring thread"));
        }
        let mut state = self.probe.lock()?;
        if state.active != 0 || state.close_attempt || state.main_claimed {
            return Err(refusal("SQLite non-acquisition has live or uncertain child history"));
        }
        match (state.mode, state.constructor) {
            (Mode::Business, ConstructorHistory::NeverEntered) => {
                state.mode = Mode::NeverEntered;
                state.constructor = ConstructorHistory::SealedNeverEntered;
            }
            (Mode::NeverEntered, ConstructorHistory::SealedNeverEntered) => {}
            _ => return Err(refusal("actual SQLite constructor entered; non-acquisition unavailable")),
        }
        Ok(ServiceConnectionNeverEntered { _registration: self.probe.0.clone() })
    }

    /// Work may close a temporary/bootstrap original under its original W.
    /// A long-lived original first closed at Node captures N, never a fresh root.
    /// Even a failed actual close cannot restore this registration to Business.
    pub(crate) fn begin_original_close(&mut self) -> io::Result<ServiceConnectionCloseLoan> {
        if self.probe.0.thread != std::thread::current().id() {
            self.probe.refuse(); return Err(refusal("SQLite close requires acquiring thread"));
        }
        let mut state = self.probe.lock()?;
        if state.active != 0 || state.close_attempt {
            return Err(refusal("SQLite close has active callback or prior close loan"));
        }
        let (phase, generation, stamp) = match state.mode {
            Mode::Business => {
                let phase = self.probe.0.graph.phase()?;
                if !matches!(phase, Phase::Work | Phase::Node | Phase::Owner) {
                    return Err(refusal("SQLite original close has wrong custody phase"));
                }
                let stamp = self.probe.0.graph.begin(phase)?;
                (phase, stamp.generation, stamp)
            }
            Mode::Closing { phase, generation } => {
                let stamp = self.probe.0.graph.begin(phase)?;
                if stamp.generation != generation {
                    // Finish a normally admitted stamp even on a stale-loan error.
                    let _ = stamp.finish();
                    return Err(refusal("SQLite retained close cannot acquire a later generation"));
                }
                (phase, generation, stamp)
            }
            Mode::Closed => return Err(refusal("SQLite original already actually closed")),
            Mode::NeverEntered => return Err(refusal("SQLite constructor never entered; no actual close loan")),
        };
        state.mode = Mode::Closing { phase, generation };
        state.close_attempt = true;
        Ok(ServiceConnectionCloseLoan { probe: self.probe.clone(), stamp: Some(stamp),
            phase, generation, active: true })
    }
}

impl ServiceConnectionProbe {
    /// Identity of this actual registration's original invocation, observed
    /// under its Business unit. No caller-supplied graph or registration ID.
    pub(crate) fn graph_identity_work(&self)->io::Result<LinuxStorageServiceProbe>{
        let unit=self.begin_business_operation()?;
        let graph=self.0.graph.clone();
        unit.finish()?;Ok(graph)
    }
    pub(crate) fn root_budget(&self) -> io::Result<crate::LinuxStorageCloseBudget> { self.0.graph.root_budget() }
    pub(crate) fn tighten_root(&self, parent: crate::LinuxStorageCloseBudget) -> io::Result<()> {
        self.0.graph.tighten_root(parent)
    }
    fn refuse(&self) {
        self.0.refused.store(true, Ordering::Release);
        self.0.graph.0.refused.store(true, Ordering::Release);
    }
    fn lock(&self) -> io::Result<MutexGuard<'_, State>> {
        if self.0.refused.load(Ordering::Acquire) {
            return Err(refusal("SQLite registration permanently refused"));
        }
        self.0.state.try_lock().map_err(|_| {
            self.refuse(); refusal("SQLite registration busy or poisoned")
        })
    }
    pub(crate) fn same_registration(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    pub(crate) fn require_sqlite_child_ended(&self) -> io::Result<()> {
        let state = self.lock()?;
        let proven = matches!((state.mode, state.constructor),
            (Mode::Closed, ConstructorHistory::EnteredSqlite)
                | (Mode::NeverEntered, ConstructorHistory::SealedNeverEntered));
        if !proven || state.active != 0 || state.close_attempt {
            return Err(refusal("registered VFS requires actual SQLite close or same-owner non-acquisition"));
        }
        Ok(())
    }
    /// Called only for this registration's actual MAIN_DB xOpen. Never reset,
    /// including after xOpen failure/xClose: reuse/ATTACH/second main is refused.
    pub(crate) fn claim_main_open(&self) -> io::Result<()> {
        let stamp = self.0.graph.begin(Phase::Work)?;
        let result = (|| {
            let mut state = self.lock()?;
            if !matches!(state.mode, Mode::Business) || state.main_claimed
                || !matches!(state.constructor, ConstructorHistory::EnteredSqlite) {
                self.refuse(); return Err(refusal("registered SQLite main xOpen is exactly once"));
            }
            state.main_claimed = true;
            Ok(())
        })();
        let post = stamp.finish();
        result.and(post)
    }
    /// WAL/journal/SHM use this same registration, not a filename-derived loan.
    /// The actual facade must prevent application SQL while close_attempt=true.
    pub(crate) fn begin_callback(&self) -> io::Result<ServiceConnectionUnit> {
        self.begin_unit(true, false)
    }
    /// SQL application admission is never granted by an active cleanup loan.
    pub(crate) fn begin_business_operation(&self) -> io::Result<ServiceConnectionUnit> {
        self.begin_unit(true, true)
    }
    /// VFS registration callbacks such as xFullPathname run before first main
    /// xOpen. They still need Work (or the same active original close loan).
    pub(crate) fn begin_registration_callback(&self) -> io::Result<ServiceConnectionUnit> {
        self.begin_unit(false, false)
    }
    fn begin_unit(&self, require_main: bool, business_only: bool) -> io::Result<ServiceConnectionUnit> {
        let mut state = self.lock()?;
        if business_only && !matches!(state.mode, Mode::Business) {
            return Err(refusal("SQLite business cannot borrow an original close loan"));
        }
        let (phase, expected_generation) = match state.mode {
            Mode::Business => (Phase::Work, None),
            Mode::Closing { phase, generation } if state.close_attempt => (phase, Some(generation)),
            _ => return Err(refusal("SQLite callback has no live original purpose")),
        };
        if require_main && !state.main_claimed { return Err(refusal("SQLite callback precedes original main enrollment")); }
        let stamp = self.0.graph.begin(phase)?;
        if expected_generation.is_some_and(|generation| generation != stamp.generation) {
            let _ = stamp.finish();
            return Err(refusal("SQLite callback has another close generation"));
        }
        state.active = match state.active.checked_add(1) {
            Some(value) => value,
            None => {
                self.refuse(); let _ = stamp.finish();
                return Err(refusal("SQLite callback active count overflow"));
            }
        };
        Ok(ServiceConnectionUnit { probe: self.clone(), generation: stamp.generation,
            stamp: Some(stamp), active: true })
    }
    /// Persistent progress entry, including pure CPU SQL without a VFS callback.
    /// Hook replacement/composition and raw-Connection encapsulation are D2B.
    pub(crate) fn interrupt(&self) -> bool {
        self.begin_callback().and_then(ServiceConnectionUnit::finish).is_err()
    }

    /// Install the returned pair only through the sealed connection facade.
    /// SQLite's raw progress_hook is a single slot: replacing a temporary hook
    /// must reinstall this composition even for progress_handler(0, None).
    /// GCD cadence preserves the temporary callback's exact instruction period;
    /// min(1000, period) alone could delay a 1500-op callback until 2000 ops.
    pub(crate) fn compose_progress<F>(&self, requested: i32, mut handler: Option<F>)
        -> (i32, impl FnMut() -> bool + Send + 'static)
    where F: FnMut() -> bool + Send + 'static {
        const SERVICE_PERIOD: u32 = 1000;
        let local_period = if requested > 0 && handler.is_some() {
            Some(requested as u32)
        } else { None };
        let cadence = local_period.map_or(SERVICE_PERIOD, |mut period| {
            let mut divisor = SERVICE_PERIOD;
            while period != 0 {
                let remainder = divisor % period;
                divisor = period;
                period = remainder;
            }
            divisor
        });
        let probe = self.clone();
        let mut elapsed = 0u32;
        (cadence as i32, move || {
            let unit = match probe.begin_callback() { Ok(unit) => unit, Err(_) => return true };
            let mut local_refused = false;
            if let Some(period) = local_period {
                match elapsed.checked_add(cadence) {
                    Some(value) => elapsed = value,
                    None => local_refused = true,
                }
                if elapsed >= period {
                    elapsed -= period;
                    local_refused |= handler.as_mut().is_some_and(|callback| callback());
                }
            }
            // Do not short circuit the mandatory service postcheck on a local
            // refusal. A panic abandons this stamp and permanently refuses it.
            let service_refused = unit.finish().is_err();
            local_refused || service_refused
        })
    }
}

impl ServiceConnectionUnit {
    pub(crate) fn finish(mut self) -> io::Result<()> {
        let result = (|| {
            let mut state = self.probe.lock()?;
            let expected = match state.mode {
                Mode::Business => self.stamp.as_ref().map(|stamp| stamp.generation),
                Mode::Closing { generation, .. } => Some(generation),
                Mode::Closed | Mode::NeverEntered => None,
            };
            if state.active == 0 || expected != Some(self.generation) {
                self.probe.refuse(); return Err(refusal("SQLite callback generation/count mismatch"));
            }
            state.active -= 1;
            self.active = false;
            Ok(())
        })();
        let post = self.stamp.take().expect("same callback stamp").finish();
        result.and(post)
    }
}
impl Drop for ServiceConnectionUnit {
    fn drop(&mut self) { if self.active { self.probe.refuse(); } }
}
impl ServiceConnectionCloseLoan {
    fn finish_attempt(&mut self, actual_closed: bool) -> io::Result<()> {
        let result = (|| {
            let mut state = self.probe.lock()?;
            if !state.close_attempt || state.active != 0 || !matches!(state.mode,
                Mode::Closing { phase, generation } if phase == self.phase && generation == self.generation) {
                self.probe.refuse(); return Err(refusal("SQLite close lost same-original custody"));
            }
            state.close_attempt = false;
            if actual_closed { state.mode = Mode::Closed; }
            self.active = false;
            Ok(())
        })();
        let post = self.stamp.take().expect("same original close stamp").finish();
        result.and(post)
    }
    /// Only the platform facade's actual Connection::close Ok branch calls this.
    /// A late actual close preserves its actual prefix and the postcheck error.
    pub(crate) fn sqlite_closed(mut self) -> ServiceConnectionClosed {
        let postcheck_error = self.finish_attempt(true).err();
        ServiceConnectionClosed { _registration: self.probe.0.clone(), postcheck_error }
    }
    /// Connection::close Err returns the exact raw original to the same facade.
    /// This completes only the attempt; its mode remains irreversibly Closing.
    pub(crate) fn sqlite_retained(mut self) -> io::Result<()> {
        self.finish_attempt(false)
    }
}
impl Drop for ServiceConnectionCloseLoan {
    fn drop(&mut self) { if self.active { self.probe.refuse(); } }
}
