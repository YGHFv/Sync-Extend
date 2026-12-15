//! Bounded socket admission to the existing, single retained resource actor.
//! No LocalSpace, Journal, native publisher or borrowed transaction moves here.
use super::*;
use std::{
    io,
    sync::{mpsc, Mutex},
    thread::JoinHandle,
};

struct GateState {
    current: Option<Arc<()>>,
    owner_due: bool,
    accepting: bool,
}

#[derive(Clone)]
struct OwnerGate(Arc<Mutex<GateState>>);

/// A move-only reservation. Its separate generation-bound preview token and
/// identity are never reused, including after stop, reconfiguration or panic.
struct Turn {
    gate: OwnerGate,
    identity: Arc<()>,
    preview: Option<crate::management::RestorePreviewOwnerTurn>,
}

impl OwnerGate {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(GateState {
            current: None,
            owner_due: false,
            accepting: true,
        })))
    }

    fn take(&self, http: bool) -> Option<Turn> {
        let mut state = self.0.lock().ok()?;
        if state.current.is_some() || (http && (!state.accepting || state.owner_due)) {
            return None;
        }
        // A Reading/Pending/Flight preview has priority over another socket.
        // The owning actor's turn can consume its own pending preview instead.
        let preview = if http {
            crate::management::try_restore_preview_http_turn()?
        } else {
            crate::management::try_restore_preview_owner_turn()?
        };
        let identity = Arc::new(());
        state.current = Some(identity.clone());
        Some(Turn {
            gate: self.clone(),
            identity,
            preview: Some(preview),
        })
    }

    fn due(&self, due: bool) {
        if let Ok(mut state) = self.0.lock() {
            state.owner_due = due;
        }
    }

    fn stop_accepting(&self) {
        if let Ok(mut state) = self.0.lock() {
            state.accepting = false;
        }
    }
}

impl Turn {
    fn current(&self) -> bool {
        self.preview.as_ref().is_some_and(|turn| turn.current())
            && self.gate.0.lock().ok().is_some_and(|state| {
                state
                    .current
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, &self.identity))
            })
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        if let Ok(mut state) = self.gate.0.lock() {
            if state
                .current
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &self.identity))
            {
                state.current = None;
            }
        }
        // End the exact registry token after unlocking the socket gate. A
        // stale turn cannot remove another generation's quota or reservation.
        self.preview.take();
    }
}

struct Accepted {
    stream: std::net::TcpStream,
    peer: SocketAddr,
    turn: Turn,
}

struct Intake {
    receiver: mpsc::Receiver<Accepted>,
    stop: Arc<AtomicBool>,
    gate: OwnerGate,
    thread: Option<JoinHandle<io::Result<()>>>,
}

fn close_queued(accepted: Accepted) -> io::Result<()> {
    let Accepted { stream, turn, .. } = accepted;
    #[cfg(windows)]
    let result = sync_extend_platform_fs::close_original_tcp_stream(stream)
        .map(|_| ())
        .map_err(|(original, error)| {
            // Custody of this exact queued socket survives a close failure.
            let _ = Box::leak(Box::new(original));
            error
        });
    #[cfg(not(windows))]
    let result = {
        drop(stream);
        Ok(())
    };
    drop(turn);
    result
}

fn refuse(
    runtime: &Runtime,
    credentials: &Credentials,
    stream: std::net::TcpStream,
    peer: SocketAddr,
    tls: Option<&Arc<rustls::ServerConfig>>,
) -> io::Result<()> {
    // The original TLS, peer, framing, authentication and Host checks run
    // before the same ordinary refusal encoder. No busy state is disclosed to
    // an unauthenticated caller, and no body/owner capability is admitted.
    #[cfg(not(windows))]
    {
        super::with_authenticated_connection(runtime, credentials, stream, peer, tls, |_, _, _| {
            Err(503)
        })
    }
    #[cfg(windows)]
    {
        super::with_authenticated_connection_retaining(
            runtime,
            credentials,
            stream,
            peer,
            tls,
            |_, _, _| Err(503),
        )
        .map_err(|failure| {
            let error = super::copy_original_io_error(&failure.error);
            // Preserve all original retained sockets and the first error;
            // a thread exit or join is never a typed-close certificate.
            let _ = Box::leak(Box::new(failure));
            error
        })
    }
}

impl Intake {
    fn start(
        runtime: Arc<Runtime>,
        active: &Gateway,
        tls: Option<Arc<rustls::ServerConfig>>,
        shutdown: Arc<AtomicBool>,
        gate: OwnerGate,
    ) -> io::Result<Self> {
        let listener = active.listener.clone();
        let credentials = active.credentials.clone();
        let (sender, receiver) = mpsc::sync_channel(1);
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let thread_gate = gate.clone();
        let thread = std::thread::Builder::new()
            .name("syncd-dav-intake".into())
            .spawn(move || {
                let mut accepted_count = 0u64;
                while !thread_stop.load(Ordering::Acquire)
                    && !shutdown.load(Ordering::Acquire)
                    && !crate::management::control_stop_requested()
                    && accepted_count < runtime.listener.max_requests
                {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            // Refusals consume the existing listener budget too.
                            accepted_count += 1;
                            if let Some(turn) = thread_gate.take(true) {
                                let accepted = Accepted { stream, peer, turn };
                                match sender.try_send(accepted) {
                                    Ok(()) => {}
                                    Err(mpsc::TrySendError::Disconnected(accepted)) => {
                                        close_queued(accepted)?;
                                        break;
                                    }
                                    Err(mpsc::TrySendError::Full(accepted)) => {
                                        close_queued(accepted)?;
                                        return Err(io::Error::other(
                                            "DAV reservation queue differs",
                                        ));
                                    }
                                }
                            } else {
                                refuse(&runtime, &credentials, stream, peer, tls.as_ref())?;
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(25));
                        }
                        Err(error) => return Err(error),
                    }
                }
                thread_gate.stop_accepting();
                Ok(())
            })?;
        Ok(Self {
            receiver,
            stop,
            gate,
            thread: Some(thread),
        })
    }

    fn close(&mut self) -> io::Result<()> {
        self.stop.store(true, Ordering::Release);
        self.gate.stop_accepting();
        // Never detach, including on early return or unwinding. TLS/header
        // refusal work uses the existing finite connection deadline. There is
        // no blocking queue send and no resource owner on this thread.
        let joined = self
            .thread
            .take()
            .map(|thread| {
                thread
                    .join()
                    .map_err(|_| io::Error::other("DAV intake thread panicked"))?
            })
            .unwrap_or(Ok(()));
        let mut close_error = None;
        while let Ok(accepted) = self.receiver.try_recv() {
            if let Err(error) = close_queued(accepted) {
                close_error.get_or_insert(error);
            }
        }
        match (joined, close_error) {
            (Err(first), Some(later)) => {
                eprintln!("syncd: retained DAV queued socket later close error: {later}");
                Err(first)
            }
            (Err(first), None) => Err(first),
            (Ok(()), Some(error)) => Err(error),
            (Ok(()), None) => Ok(()),
        }
    }
}

impl Drop for Intake {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            eprintln!("syncd: retained DAV intake terminal failed: {error}");
        }
    }
}

pub(super) fn serve_retained(
    runtime: Runtime,
    limits: LocalLimits,
    scan_interval_secs: Option<u64>,
    shutdown: Arc<AtomicBool>,
    #[cfg(any(target_os = "linux", target_os = "android"))] control: Option<
        crate::local_control::GatewaySlot,
    >,
    #[cfg(target_os = "linux")] linux_owner: Option<Arc<crate::linux_namespace::LinuxDaemonOwner>>,
    mut polling: polling::Polling,
    mut gateway: Option<Gateway>,
    tls: Option<Arc<rustls::ServerConfig>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let runtime = Arc::new(runtime);
    let gate = OwnerGate::new();
    let mut intake = gateway
        .as_ref()
        .map(|active| {
            Intake::start(
                runtime.clone(),
                active,
                tls.clone(),
                shutdown.clone(),
                gate.clone(),
            )
        })
        .transpose()?;
    let mut locks = Locks::default();
    const MAX_CONNECTIONS_BEFORE_SCAN: u8 = 4;
    let mut connections_before_scan = 0u8;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let mut registration = gateway.as_ref().and_then(|active| {
        (tls.is_none()).then_some(())?;
        control.map(|slot| {
            crate::local_control::GatewayRegistration::register(
                slot,
                GatewayProbe::new(
                    active.listener.clone(),
                    runtime.listener.clone(),
                    active.credentials.clone(),
                ),
            )
        })
    });
    super::super::shutdown::started(scan_interval_secs.is_none())?;
    if let Some(active) = &gateway {
        super::super::management::observe_gateway(Some(&runtime.listener), runtime.scheme());
        println!(
            "{}",
            serde_json::json!({"webdav_listening":active.listener.local_addr()?,
            "listener_id":runtime.listener.listener_id,"authenticated":true,
            "scheme":runtime.scheme(),"authority":runtime.listener.address,
            "remote_backup_complete":false})
        );
    }
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        while !shutdown.load(Ordering::Acquire) && !crate::management::control_stop_requested() {
            polling.collect_invalid_scan_step();
            gate.due(polling.has_active_scan()
                || (connections_before_scan >= MAX_CONNECTIONS_BEFORE_SCAN && polling.has_due_scan()));
            let next = intake.as_ref().map(|intake| intake.receiver.try_recv());
            match next {
                Some(Ok(accepted)) => {
                    let Accepted { stream, peer, turn } = accepted;
                    let active = gateway.as_ref().ok_or("retained DAV listener absent")?;
                    let handled = super::with_authenticated_connection(
                        &runtime,
                        &active.credentials,
                        stream,
                        peer,
                        tls.as_ref(),
                        |account, request, connection| {
                            // Recheck after the original TLS/auth/header phase:
                            // a queued or handshaking old generation cannot
                            // start resource work for its replacement owner.
                            if !turn.current() || shutdown.load(Ordering::Acquire) {
                                return Err(503);
                            }
                            super::dispatch(
                                &runtime,
                                &limits,
                                &mut locks,
                                account,
                                request,
                                connection,
                                Some(&mut polling),
                                #[cfg(target_os = "linux")]
                                linux_owner.as_deref(),
                            )
                        },
                    );
                    // Keep this exact owner turn reserved through all optional
                    // work. The original HTTP connection has already returned.
                    if turn.current() {
                        polling.observe_after_connection(&shutdown);
                    }
                    connections_before_scan = connections_before_scan
                        .saturating_add(1)
                        .min(MAX_CONNECTIONS_BEFORE_SCAN);
                    // Publish due priority before releasing this reservation;
                    // intake cannot slip a fifth socket into this owner turn.
                    gate.due(
                        connections_before_scan >= MAX_CONNECTIONS_BEFORE_SCAN
                            && polling.has_due_scan(),
                    );
                    drop(turn);
                    handled?;
                    continue;
                }
                Some(Err(mpsc::TryRecvError::Disconnected)) => {
                    if let Some(mut original) = intake.take() {
                        original.close()?;
                    }
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    drop(registration.take());
                    gateway = None;
                    super::super::management::observe_gateway(None, runtime.scheme());
                    if scan_interval_secs.is_none() {
                        break;
                    }
                }
                Some(Err(mpsc::TryRecvError::Empty)) | None => {}
            }
            if let Some(turn) = gate.take(false) {
                if turn.current() {
                    if !polling.has_active_scan() {
                        let mut current = || turn.current();
                        if !polling.service_owner_observation(&shutdown, &mut current) && turn.current() {
                            polling.service_previews(&shutdown);
                        }
                    }
                    if turn.current() {
                        // Publish refusal before the readiness transition drops
                        // this reservation. Busy stays set across ALL slices.
                        gate.due(polling.has_active_scan() || polling.has_due_scan());
                        if let Some(preview) = turn.preview.as_ref() {
                            let mut current = || turn.current();
                            if polling.scan_owner_step(
                                &shutdown, preview, &mut current,
                                #[cfg(target_os = "linux")]
                                linux_owner.as_deref(),
                            ) { connections_before_scan = 0; }
                        }
                    }
                }
                gate.due(polling.has_active_scan()
                    || (connections_before_scan >= MAX_CONNECTIONS_BEFORE_SCAN && polling.has_due_scan()));
                drop(turn);
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Ok(())
    })();
    // Shutdown/join before releasing the retained polling/resource actor. No
    // successful native close is inferred from either thread termination.
    // Preserve the original actor until any suspended scan has drained its
    // original readers/session/frames. This never starts recovery or a new scan.
    let result = match (result, polling.close_scan()) {
        (Err(first), Err(later)) => {
            eprintln!("syncd: retained scan later collection error: {later}"); Err(first)
        }
        (Err(first), _) => Err(first),
        (Ok(()), Err(error)) => Err(error.into()),
        (Ok(()), Ok(())) => Ok(()),
    };
    let joined = intake.as_mut().map(Intake::close).unwrap_or(Ok(()));
    match (result, joined) {
        (Err(error), Err(later)) => {
            eprintln!("syncd: retained DAV intake later terminal error: {later}");
            Err(error)
        }
        (Err(error), _) => Err(error),
        (Ok(()), Err(error)) => Err(error.into()),
        (Ok(()), Ok(())) => Ok(()),
    }
}
