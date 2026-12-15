//! Keep one local writer per configured space, shared by polling and HTTP.
use super::Runtime;
use std::{
    collections::BTreeMap,
    ops::ControlFlow,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use sync_extend_core_model::{limits::LocalLimits, SpaceId};
use sync_extend_reconcile::{LocalSpace, ReconcileError, OwnerScanAttempt, OwnerScanProgress, OwnerScanTerminal};
use crate::management::{RestorePreviewOwnerTurn, RestorePreviewScanEpoch};

// The listener permits up to 64 exports; multiple exports can share a space.
pub(super) const MAX_SPACES: usize = 64;

pub(super) struct Polling {
    spaces: BTreeMap<SpaceId, Space>,
    interval: Option<Duration>,
    last_preview_space: Option<SpaceId>,
}

enum SpaceOwner {
    Idle(LocalSpace),
    Pending { local: LocalSpace, epoch: RestorePreviewScanEpoch },
    Scanning { attempt: OwnerScanAttempt, epoch: RestorePreviewScanEpoch },
}
struct Space {
    // None exists only during a same-stack move; no caller is invoked in it.
    owner: Option<SpaceOwner>,
    ready: bool,
    observation_pending: bool,
    last_scan_error: Option<ReconcileError>,
    next_scan: Instant,
    #[cfg(target_os = "linux")]
    linux_owned: bool,
}

impl Polling {
    pub(super) fn open(
        runtime: &Runtime,
        limits: &LocalLimits,
        interval_secs: Option<u64>,
        #[cfg(target_os = "linux")] linux_owner: Option<
            &super::super::linux_namespace::LinuxDaemonOwner,
        >,
    ) -> Result<Self, ReconcileError> {
        let mut spaces = BTreeMap::new();
        for (id, path) in &runtime.spaces {
            let local = {
                #[cfg(target_os = "linux")]
                if let Some(owner) = linux_owner.filter(|owner| owner.owns_metadata_root(path)) {
                    owner.open(path, limits.clone())?
                } else {
                    LocalSpace::open_with_limits(path, limits.clone())?
                }
                #[cfg(not(target_os = "linux"))]
                {
                    LocalSpace::open_with_limits(path, limits.clone())?
                }
            };
            if &local.space_id != id {
                return Err(ReconcileError::Invariant(
                    "WebDAV polling space identity differs from configuration",
                ));
            }
            spaces.insert(
                id.clone(),
                Space {
                    owner: Some(SpaceOwner::Idle(local)),
                    ready: interval_secs.is_none(),
                    observation_pending: false,
                    last_scan_error: None,
                    next_scan: Instant::now(),
                    #[cfg(target_os = "linux")]
                    linux_owned: linux_owner.is_some_and(|owner| owner.owns_metadata_root(path)),
                },
            );
        }
        for space in spaces.values_mut().filter(|space| space.ready) {
            if let Some(SpaceOwner::Idle(local)) = space.owner.as_mut() {
                super::super::management::register_restore_preview_context(local);
            }
        }
        Ok(Self {
            spaces,
            interval: interval_secs.map(Duration::from_secs),
            last_preview_space: None,
        })
    }

    pub(super) fn service_previews(&mut self, shutdown: &AtomicBool) {
        if shutdown.load(Ordering::Acquire) || self.has_active_scan() {
            return;
        }
        // One registered owner per turn. A pending request takes priority over
        // optional cache refreshes; otherwise rotate, retaining all contexts.
        let pending = super::super::management::restore_preview_pending_space();
        // process_restore_preview performs original registration itself. A
        // first completed polling scan must not be excluded as unregistered.
        let eligible = |_id: &SpaceId, space: &Space| space.ready;
        let next = pending.filter(|id| self.spaces.get(id).is_some_and(|space| eligible(id, space)))
            .or_else(|| self.spaces.iter()
                .filter(|(id, space)| eligible(id, space))
                .find(|(id, _)| self.last_preview_space.as_ref().is_none_or(|last| *id > last))
                .map(|(id, _)| id.clone()))
            .or_else(|| self.spaces.iter()
                .find(|(id, space)| eligible(id, space))
                .map(|(id, _)| id.clone()));
        if let Some(id) = next {
            self.last_preview_space = Some(id.clone());
            if let Some(space) = self.spaces.get_mut(&id) {
                if let Some(SpaceOwner::Idle(local)) = space.owner.as_mut() {
                    super::super::management::process_restore_preview(local);
                }
            }
        }
    }

    /// Deferred original post-scan preview/dashboard work is a later owner
    /// turn. Never perform this optional synchronous work inside scan readiness.
    pub(super) fn service_owner_observation(
        &mut self, shutdown: &AtomicBool, current: &mut dyn FnMut() -> bool,
    ) -> bool {
        if self.has_active_scan() { return false; }
        let Some(space) = self.spaces.values_mut().find(|space| space.ready && space.observation_pending) else { return false; };
        space.observation_pending = false;
        if shutdown.load(Ordering::Acquire) || !current() { return true; }
        let Some(SpaceOwner::Idle(local)) = space.owner.as_mut() else { return true; };
        super::super::management::process_restore_preview(local);
        if shutdown.load(Ordering::Acquire) || !current() { return true; }
        super::super::management::observe_local_dashboard(local);
        true
    }

    pub(super) fn has_due_scan(&self) -> bool {
        self.interval.is_some()
            && self.spaces.values().any(|space| space.next_scan <= Instant::now())
    }

    pub(super) fn resources_ready(&self) -> bool {
        self.spaces.values().all(|space| space.ready)
    }

    /// True only after a due scheduling turn (including a publisher refusal).
    /// An idle check must not reset the serve loop's bounded request counter.
    pub(super) fn scan_due(
        &mut self,
        shutdown: &AtomicBool,
        #[cfg(target_os = "linux")] linux_owner: Option<
            &super::super::linux_namespace::LinuxDaemonOwner,
        >,
    ) -> bool {
        if shutdown.load(Ordering::Acquire) || self.has_active_scan() {
            return false;
        }
        let Some(interval) = self.interval else {
            return false;
        };
        let Some((id, space)) = self
            .spaces
            .iter_mut()
            .min_by_key(|(_, space)| space.next_scan)
        else {
            return false;
        };
        if space.next_scan > Instant::now() {
            return false;
        }
        #[cfg(target_os = "linux")]
        if space.linux_owned && linux_owner.is_none_or(|owner| !owner.publication_ready_for_scan())
        {
            space.next_scan = Instant::now() + interval;
            return true;
        }
        // One complete due scan per turn, retaining every original scan gate.
        // The serve loop bounds queued connections before forcing this turn.
        let Some(SpaceOwner::Idle(local)) = space.owner.as_mut() else { return false; };
        space.ready = match local.scan() {
            Ok(scan) => {
                super::super::management::observe_local_space(local);
                if let Ok(report) = serde_json::to_string(&scan) {
                    println!("{report}");
                }
                true
            }
            Err(error) => {
                eprintln!("syncd: WebDAV polling deferred for {id}: {error}");
                false
            }
        };
        space.next_scan = Instant::now() + interval;
        super::super::shutdown::set_resources_ready(self.spaces.values().all(|space| space.ready));
        true
    }

    pub(super) fn local(&mut self, id: &SpaceId) -> Result<&mut LocalSpace, u16> {
        if self.has_active_scan() { return Err(503); }
        let space = self.spaces.get_mut(id).filter(|space| space.ready).ok_or(503u16)?;
        match space.owner.as_mut() {
            Some(SpaceOwner::Idle(local)) => { space.observation_pending = true; Ok(local) }
            _ => Err(503),
        }
    }

    /// Same retained owner, after the original HTTP connection has returned.
    /// A bool per configured space cannot grow with requests. The serve loop
    /// bounds ready connections between due scan turns, preserving fairness.
    pub(super) fn observe_after_connection(&mut self, shutdown: &AtomicBool) {
        if self.has_active_scan() { return; }
        for space in self.spaces.values_mut() {
            if !std::mem::take(&mut space.observation_pending) {
                continue;
            }
            // Preview's existing stop/cancel checks remain authoritative. Do
            // not start optional dashboard work after stop has been requested.
            if shutdown.load(Ordering::Acquire)
                || super::super::management::control_stop_requested()
            {
                // Invalidate the existing preview generation and deliver its
                // bounded pending refusal before skipping optional observation.
                super::super::management::resources_deferred();
                continue;
            }
            let Some(SpaceOwner::Idle(local)) = space.owner.as_mut() else { continue; };
            super::super::management::process_restore_preview(local);
            if shutdown.load(Ordering::Acquire)
                || super::super::management::control_stop_requested()
            {
                super::super::management::resources_deferred();
                continue;
            }
            super::super::management::observe_local_dashboard(local);
        }
    }
    pub(super) fn has_active_scan(&self) -> bool {
        self.spaces.values().any(|space| !matches!(space.owner.as_ref(), Some(SpaceOwner::Idle(_))))
    }

    /// Revocation/serial poison must not leave a logical keeper waiting for
    /// another authorizing Turn. Only the same actor's acquired objects drain.
    pub(super) fn collect_invalid_scan_step(&mut self) {
        let id = self.spaces.iter().find(|(_, space)| match space.owner.as_ref() {
            Some(SpaceOwner::Pending { epoch, .. }) | Some(SpaceOwner::Scanning { epoch, .. }) => !epoch.still_configured(),
            _ => false,
        }).map(|(id, _)| id.clone());
        let Some(id) = id else { return; };
        let Some(space) = self.spaces.get_mut(&id) else { return; };
        let Some(owner) = space.owner.take() else { return; };
        space.ready = false;
        match owner {
            SpaceOwner::Pending { local, .. } => {
                if !super::super::management::control_stop_requested() && space.last_scan_error.is_none() {
                    space.last_scan_error = Some(ReconcileError::Invariant("scan admission epoch revoked before resource work"));
                }
                space.owner = Some(SpaceOwner::Idle(local));
                space.next_scan = Instant::now() + self.interval.unwrap_or_default();
            }
            SpaceOwner::Scanning { mut attempt, epoch } => {
                if super::super::management::control_stop_requested() { attempt.cancel(); }
                else { attempt.refuse(ReconcileError::Invariant("original scan epoch revoked; collection only")); }
                let mut no_work = || Err(ReconcileError::Invariant("revoked scan cannot start new work"));
                if matches!(attempt.advance(&mut no_work), OwnerScanProgress::Terminal) {
                    match attempt.into_terminal() {
                        Ok(terminal) => { Self::settle(space, terminal, &id, self.interval.unwrap_or_default()); }
                        Err(attempt) => space.owner = Some(SpaceOwner::Scanning { attempt, epoch }),
                    }
                } else { space.owner = Some(SpaceOwner::Scanning { attempt, epoch }); }
            }
            idle @ SpaceOwner::Idle(_) => space.owner = Some(idle),
        }
        // No success publication or new observation in this collector.
    }

    pub(super) fn scan_owner_step(
        &mut self, shutdown: &AtomicBool, turn: &RestorePreviewOwnerTurn,
        current: &mut dyn FnMut() -> bool,
        #[cfg(target_os = "linux")] linux_owner: Option<&super::super::linux_namespace::LinuxDaemonOwner>,
    ) -> bool {
        let Some(interval) = self.interval else { return false; };
        let active = self.spaces.iter().find(|(_, space)| !matches!(space.owner.as_ref(), Some(SpaceOwner::Idle(_))))
            .map(|(id, _)| id.clone());
        let id = active.or_else(|| self.spaces.iter().min_by_key(|(_, space)| space.next_scan)
            .filter(|(_, space)| space.next_scan <= Instant::now()).map(|(id, _)| id.clone()));
        let Some(id) = id else { return false; };
        let Some(space) = self.spaces.get_mut(&id) else { return false; };
        let Some(owner) = space.owner.take() else { return false; };
        match owner {
            SpaceOwner::Idle(local) => {
                #[cfg(target_os = "linux")]
                if space.linux_owned && linux_owner.is_none_or(|owner| !owner.publication_ready_for_scan()) {
                    space.owner = Some(SpaceOwner::Idle(local));
                    space.next_scan = Instant::now() + interval;
                    return true;
                }
                if shutdown.load(Ordering::Acquire) || !current() {
                    space.owner = Some(SpaceOwner::Idle(local)); return false;
                }
                space.ready = false;
                space.last_scan_error = None;
                space.observation_pending = false;
                // This invalidates THIS turn intentionally. No root/file IO
                // follows until a new turn matches the returned post-defer epoch.
                match turn.defer_for_scan() {
                    Some(epoch) => space.owner = Some(SpaceOwner::Pending { local, epoch }),
                    None => {
                        space.owner = Some(SpaceOwner::Idle(local));
                        space.next_scan = Instant::now() + interval;
                        eprintln!("syncd: scan admission invalidated for {id}");
                    }
                }
                return true;
            }
            SpaceOwner::Pending { local, epoch } => {
                // Existing caller has no absolute scan end: None, never client5/600.
                let attempt = local.into_owner_scan(None);
                space.owner = Some(SpaceOwner::Scanning { attempt, epoch });
            }
            already @ SpaceOwner::Scanning { .. } => space.owner = Some(already),
        }
        let Some(SpaceOwner::Scanning { mut attempt, epoch }) = space.owner.take() else { return true; };
        let mut gate = || {
            let admission = scan_admission(&mut || scan_stop_requested(shutdown),
                &mut || current() && epoch.current(turn))?;
            if admission.is_break() { return Ok(admission); }
            #[cfg(target_os = "linux")]
            if space.linux_owned && linux_owner.is_none_or(|owner| !owner.publication_ready_for_scan()) {
                return Err(ReconcileError::Invariant("original Linux scan publisher unavailable"));
            }
            Ok(ControlFlow::Continue(()))
        };
        if matches!(attempt.advance_with_admission(&mut gate), OwnerScanProgress::Pending) {
            space.owner = Some(SpaceOwner::Scanning { attempt, epoch });
            return true;
        }
        let candidate = match attempt.into_terminal() {
            Ok(terminal) => Self::settle(space, terminal, &id, interval),
            Err(attempt) => { space.owner = Some(SpaceOwner::Scanning { attempt, epoch }); return true; }
        };
        // settle's stdout is a candidate report, never the readiness authority.
        // No planned IO follows this final current/epoch publication gate.
        space.ready = candidate && !scan_stop_requested(shutdown) && current() && epoch.current(turn);
        if candidate && !space.ready && space.last_scan_error.is_none() {
            if !scan_stop_requested(shutdown) {
                space.last_scan_error = Some(ReconcileError::Invariant("scan ready publication invalidated after collection"));
            }
            space.observation_pending = false;
        }
        if self.spaces.values().all(|space| space.ready) {
            if !current() || !epoch.publish_ready(turn) {
                if let Some(space) = self.spaces.get_mut(&id) {
                    space.ready = false;
                    if space.last_scan_error.is_none() && !scan_stop_requested(shutdown) {
                        space.last_scan_error = Some(ReconcileError::Invariant("scan final readiness epoch refused"));
                    }
                }
                super::super::shutdown::set_resources_ready(false);
            }
        } else { super::super::shutdown::set_resources_ready(false); }
        true
    }

    fn settle(space: &mut Space, terminal: OwnerScanTerminal, id: &SpaceId, interval: Duration) -> bool {
        let OwnerScanTerminal { local, error, cancelled, committed, stats } = terminal;
        let candidate = scan_candidate_complete(error.is_some(), cancelled, committed.is_some());
        space.ready = false;
        if let Some(error) = error.as_ref() {
            eprintln!("syncd: original owner scan deferred for {id}: {error}");
            if let Some(scan) = committed.as_ref() {
                eprintln!("syncd: scan history committed before later refusal: {}", scan.snapshot_id);
            }
        }
        if let Ok(report) = serde_json::to_string(&serde_json::json!({
            "owner_scan_space":id,"candidate_complete_before_ready_gate":candidate,"original_committed_result":committed,
            "cooperative_stats":stats,"hard_realtime_claimed":false,
            "voluntary_cancelled":cancelled,"native_close_certified":false
        })) { println!("{report}"); }
        space.last_scan_error = error;
        space.observation_pending = candidate;
        space.owner = Some(SpaceOwner::Idle(local));
        space.next_scan = Instant::now() + interval;
        // Preview/dashboard is serviced only on a later independently gated turn.
        candidate
    }

    /// Called on the original actor before it can drop LocalSpace/intake. No
    /// new scan admission or root IO is allowed; only originals are drained.
    pub(super) fn close_scan(&mut self) -> Result<(), ReconcileError> {
        let mut first = None;
        for (id, space) in &mut self.spaces {
            // A genuine error may already have settled before stop; it must
            // not disappear just because this owner's state is now Idle.
            if let Some(error) = space.last_scan_error.take() {
                if first.is_none() { first = Some(error); }
            }
            let Some(owner) = space.owner.take() else { continue; };
            space.ready = false;
            space.observation_pending = false;
            match owner {
                SpaceOwner::Idle(local) | SpaceOwner::Pending { local, .. } => {
                    space.owner = Some(SpaceOwner::Idle(local));
                }
                SpaceOwner::Scanning { mut attempt, epoch } => {
                    // Voluntary shutdown has no fabricated error. Existing
                    // IO/SQL/epoch/thread/deadline failures survive cancel().
                    attempt.cancel();
                    let mut refuse = || Ok(());
                    while matches!(attempt.advance(&mut refuse), OwnerScanProgress::Pending) {
                        // Work is cleanup only after typed cancellation. The
                        // actor never detaches or creates a replacement worker.
                        std::thread::yield_now();
                    }
                    match attempt.into_terminal() {
                        Ok(terminal) => {
                            if let Some(error) = terminal.error {
                                if first.is_none() { first = Some(error); }
                            }
                            if let Some(scan) = terminal.committed {
                                eprintln!("syncd: original scan shutdown retained committed history for {id}: {}", scan.snapshot_id);
                            }
                            space.ready = false;
                            space.owner = Some(SpaceOwner::Idle(terminal.local));
                        }
                        Err(attempt) => space.owner = Some(SpaceOwner::Scanning { attempt, epoch }),
                    }
                }
            }
        }
        if let Some(error) = first.as_ref() {
            // A diagnostic snapshot, never cancellation/close authority. The
            // exact original first error remains below even if stderr fails.
            report_scan_shutdown_error(error);
        }
        first.map_or(Ok(()), Err)
    }

}

fn scan_stop_requested(shutdown: &AtomicBool) -> bool {
    shutdown.load(Ordering::Acquire) || super::super::management::control_stop_requested()
}

fn scan_admission(
    stopping: &mut dyn FnMut() -> bool, current: &mut dyn FnMut() -> bool,
) -> Result<ControlFlow<()>, ReconcileError> {
    if stopping() { return Ok(ControlFlow::Break(())); }
    if !current() {
        // Stop intentionally invalidates the same tokens. A separately returned
        // real Err is never inspected or downgraded by this memory-only check.
        if stopping() { return Ok(ControlFlow::Break(())); }
        return Err(ReconcileError::Invariant("original owner scan generation/turn invalidated"));
    }
    Ok(ControlFlow::Continue(()))
}

fn scan_candidate_complete(has_error: bool, cancelled: bool, committed: bool) -> bool {
    !has_error && !cancelled && committed
}

/// Static codes only: do not format Error/Display/source, paths, IDs or IO text.
/// In particular, a stop flag alongside an error does not prove its causality.
fn scan_shutdown_error_code(error: &ReconcileError) -> &'static str {
    match error {
        ReconcileError::Io(_) => "IO_ERROR",
        ReconcileError::Journal(_) => "JOURNAL_ERROR",
        ReconcileError::Cas(_) => "CAS_ERROR",
        ReconcileError::Model(_) => "MODEL_ERROR",
        ReconcileError::Json(_) => "JSON_ERROR",
        ReconcileError::Transport(_) => "TRANSPORT_ERROR",
        ReconcileError::Terminal { .. } => "TERMINAL_FIRST_AND_LATER_ERRORS",
        #[cfg(target_os = "linux")]
        ReconcileError::StorageOwnerPrepare(_) => "STORAGE_OWNER_PREPARE_ERROR",
        #[cfg(target_os = "linux")]
        ReconcileError::SharedStorageClose(_) => "SHARED_STORAGE_CLOSE_ERROR",
        #[cfg(target_os = "linux")]
        ReconcileError::UnixClosedPrefix { .. } => "UNIX_CLOSED_PREFIX_WITH_ERROR",
        ReconcileError::Invariant("original scan stopped during owner shutdown") => "OWNER_SHUTDOWN_SCAN_GATE_REFUSED",
        ReconcileError::Invariant("original scan epoch revoked; collection only") => "SCAN_EPOCH_REVOKED_COLLECTION_ONLY",
        ReconcileError::Invariant("original owner scan generation/turn invalidated") => "SCAN_GENERATION_TURN_INVALIDATED",
        ReconcileError::Invariant("scan attempted outside original owner thread") => "ORIGINAL_OWNER_THREAD_REFUSED",
        ReconcileError::Invariant(_) => "OTHER_INVARIANT",
        ReconcileError::Unstable => "UNSTABLE_SCAN",
        ReconcileError::ResourceLimit("original scan absolute deadline") => "ORIGINAL_SCAN_DEADLINE_EXPIRED",
        ReconcileError::ResourceLimit(_) => "RESOURCE_LIMIT",
    }
}

fn report_scan_shutdown_error(error: &ReconcileError) {
    use std::io::Write;
    let management_stop_requested = super::super::management::control_stop_requested();
    let stderr = std::io::stderr();
    let mut output = stderr.lock();
    // Best effort only, with no println!/eprintln! panic replacing the original
    // error. This reports no scan/root ID and no native-close certificate.
    let _ = writeln!(output,
        "SYNC_EXTEND_OWNER_SCAN_TERMINAL_V1 phase=shutdown_scan_collection code={} management_stop_requested={} error_preserved=true native_close_certified=false",
        scan_shutdown_error_code(error), management_stop_requested);
}
