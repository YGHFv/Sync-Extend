//! Linux listener custody includes the original UDP descriptor and Quinn drivers.
//! Endpoint idle and a released port are not socket-close witnesses.
use crate::{ApplicationBudget, Listener, PeerIdentity, TransportError, TransportIdentity};
use quinn::{AsyncTimer, AsyncUdpSocket, Runtime, UdpPoller};
use std::{
    fmt, future::Future, io::{self, IoSliceMut}, net::{SocketAddr, UdpSocket},
    os::fd::{AsRawFd, OwnedFd, RawFd}, pin::Pin,
    sync::{Arc, Mutex}, task::{Context, Poll, ready}, time::{Duration, Instant},
};
use sync_extend_platform_fs::{
    ClosedUnixOriginalResources, UnixOriginalCloseAttempt, UnixOriginalResourceCloseFailure,
};
use tokio::io::{Interest, unix::AsyncFd};

#[derive(Debug)]
struct SharedSocket(Arc<UdpSocket>);
impl AsRawFd for SharedSocket {
    fn as_raw_fd(&self) -> RawFd { self.0.as_raw_fd() }
}

#[derive(Debug)]
struct OriginalUdp {
    io: AsyncFd<SharedSocket>,
    state: quinn::udp::UdpSocketState,
}
impl AsyncUdpSocket for OriginalUdp {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SocketPoller { socket: self, waiting: None })
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        self.io.try_io(Interest::WRITABLE, |io| {
            self.state.send((&*io.0).into(), transmit)
        })
    }
    fn poll_recv(&self, cx: &mut Context<'_>, bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta]) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = ready!(self.io.poll_read_ready(cx))?;
            match guard.try_io(|io| self.state.recv((&*io.get_ref().0).into(), bufs, meta)) {
                Ok(result) => return Poll::Ready(result),
                Err(_) => continue,
            }
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> { self.io.get_ref().0.local_addr() }
    fn max_transmit_segments(&self) -> usize { self.state.max_gso_segments() }
    fn max_receive_segments(&self) -> usize { self.state.gro_segments() }
    fn may_fragment(&self) -> bool { self.state.may_fragment() }
}

type Writable = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>;
struct SocketPoller { socket: Arc<OriginalUdp>, waiting: Option<Writable> }
impl fmt::Debug for SocketPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OriginalUdpPoller").finish_non_exhaustive()
    }
}
impl UdpPoller for SocketPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.waiting.is_none() {
            let socket = Arc::clone(&self.socket);
            self.waiting = Some(Box::pin(async move {
                let guard = socket.io.writable().await?;
                drop(guard);
                Ok(())
            }));
        }
        let result = self.waiting.as_mut().expect("stored writable future").as_mut().poll(cx);
        if result.is_ready() { self.waiting = None; }
        result
    }
}

#[derive(Debug)]
struct Drivers {
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    refused: std::sync::atomic::AtomicBool,
    maximum: usize,
}
#[derive(Debug)]
struct OriginalRuntime(Arc<Drivers>);
impl Runtime for OriginalRuntime {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn AsyncTimer>> {
        quinn::TokioRuntime.new_timer(at)
    }
    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        let Ok(mut tasks) = self.0.tasks.lock() else {
            self.0.refused.store(true, std::sync::atomic::Ordering::Release);
            return;
        };
        if tasks.len() >= self.0.maximum {
            self.0.refused.store(true, std::sync::atomic::Ordering::Release);
            return;
        }
        tasks.push(tokio::spawn(future));
    }
    fn wrap_udp_socket(&self, _socket: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        Err(io::Error::other("original listener cannot replace its acquired socket"))
    }
}

struct Graph {
    listener: Option<Listener>,
    socket: Option<Arc<OriginalUdp>>,
    original: Option<Arc<UdpSocket>>,
    drivers: Arc<Drivers>,
    address: SocketAddr,
    close_requested: bool,
}
impl Drop for Graph {
    fn drop(&mut self) {
        // A canceled close or an ignored error keeps the exact live graph.
        if self.listener.is_some() || self.socket.is_some() || self.original.is_some() {
            let retained = (self.listener.take(), self.socket.take(), self.original.take(),
                Arc::clone(&self.drivers));
            let _ = Box::leak(Box::new(retained));
        }
    }
}

/// No Clone, serde or public constructor from an address/hash/receipt.
pub struct OriginalListener { graph: Option<Graph> }
impl OriginalListener {
    pub fn bind(address: SocketAddr, identity: &TransportIdentity, peer: &PeerIdentity,
        budget: Option<Arc<ApplicationBudget>>, maximum_driver_tasks: usize)
        -> std::result::Result<Self, OriginalListenerCloseFailure> {
        if !(2..=2_000_008).contains(&maximum_driver_tasks) {
            return Err(OriginalListenerCloseFailure::before_socket(
                TransportError::Limit("explicit original driver bound required")));
        }
        let config = Listener::original_server_config(identity, peer, budget.as_ref())
            .map_err(OriginalListenerCloseFailure::before_socket)?;
        tokio::runtime::Handle::try_current().map_err(|_| {
            OriginalListenerCloseFailure::before_socket(TransportError::Protocol(
                "original listener requires the already selected runtime"))
        })?;
        let socket = UdpSocket::bind(address).map_err(|error| {
            OriginalListenerCloseFailure::before_socket(error.into())
        })?;
        let mut graph = Graph { listener: None, socket: None, original: Some(Arc::new(socket)),
            drivers: Arc::new(Drivers { tasks: Mutex::new(Vec::new()), maximum: maximum_driver_tasks,
                refused: std::sync::atomic::AtomicBool::new(false) }),
            address, close_requested: false };
        let prepared = (|| -> crate::Result<()> {
            let original = graph.original.as_ref().expect("acquired original socket");
            original.set_nonblocking(true)?;
            graph.address = original.local_addr()?;
            let state = quinn::udp::UdpSocketState::new((&**original).into())?;
            // Registration owns an Arc loan, not a duplicated descriptor. On an
            // error the outer original Arc is still in this same graph.
            // This private wrapper's descriptor is immutable and cannot close
            // while its Arc loan lives. It upholds the registration contract of
            // the safe constructor retained by the locked Tokio version.
            #[expect(deprecated, reason = "private immutable original-FD wrapper upholds locked Tokio registration contract")]
            let io = AsyncFd::new(SharedSocket(Arc::clone(original)))?;
            graph.socket = Some(Arc::new(OriginalUdp { io, state }));
            let socket: Arc<dyn AsyncUdpSocket> = graph.socket.as_ref().expect("registered socket").clone();
            let endpoint = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(), Some(config), socket,
                Arc::new(OriginalRuntime(Arc::clone(&graph.drivers))))?;
            graph.listener = Some(Listener::from_original_endpoint(endpoint, budget));
            Ok(())
        })();
        match prepared {
            Ok(()) => Ok(Self { graph: Some(graph) }),
            Err(error) => {
                let mut failed = OriginalListenerCloseFailure::before_socket(error);
                failed.original = Some(graph);
                failed.close_unborrowed_socket();
                Err(failed)
            }
        }
    }
    pub fn listener(&self) -> &Listener {
        self.graph.as_ref().expect("live original graph").listener.as_ref().expect("live endpoint")
    }
    pub fn local_address(&self) -> SocketAddr { self.graph.as_ref().expect("live graph").address }
    pub fn verify_driver_admission(&self) -> crate::Result<()> {
        if self.graph.as_ref().expect("live graph").drivers.refused.load(std::sync::atomic::Ordering::Acquire) {
            Err(TransportError::Limit("original QUIC driver admission failed"))
        } else { Ok(()) }
    }
    pub async fn close_retaining(mut self, deadline: Instant)
        -> std::result::Result<ClosedOriginalListener, OriginalListenerCloseFailure> {
        let mut failed = OriginalListenerCloseFailure { first: None, later: Vec::new(),
            original: self.graph.take(), deadline, closed: None, native_failure: None };
        failed.advance().await;
        if failed.first.is_none() {
            Ok(failed.closed.take().expect("actual original UDP close"))
        } else { Err(failed) }
    }
}
impl Drop for OriginalListener {
    fn drop(&mut self) { if let Some(graph) = self.graph.take() { let _ = Box::leak(Box::new(graph)); } }
}

pub struct ClosedOriginalListener { address: SocketAddr, resources: ClosedUnixOriginalResources }
impl ClosedOriginalListener {
    pub fn local_address(&self) -> SocketAddr { self.address }
    pub fn actual_original_socket_closed(&self) -> bool {
        self.resources.actual_closed_descriptors() == 1
    }
}

/// Historical failures remain errors even if a retry physically closes all resources.
pub struct OriginalListenerCloseFailure {
    first: Option<TransportError>, later: Vec<TransportError>, original: Option<Graph>,
    deadline: Instant, closed: Option<ClosedOriginalListener>,
    native_failure: Option<UnixOriginalResourceCloseFailure>,
}
impl OriginalListenerCloseFailure {
    fn before_socket(error: TransportError) -> Self {
        Self { first: Some(error), later: Vec::new(), original: None,
            deadline: Instant::now(), closed: None, native_failure: None }
    }
    fn note(&mut self, error: TransportError) {
        if self.first.is_none() { self.first = Some(error); } else { self.later.push(error); }
    }
    fn close_unborrowed_socket(&mut self) {
        let Some(graph) = self.original.as_mut() else { return; };
        if graph.listener.is_some() { return; }
        if graph.socket.as_ref().is_some_and(|socket| Arc::strong_count(socket) != 1) { return; }
        drop(graph.socket.take()); // deregister the actual same descriptor before native close
        let Some(original) = graph.original.take() else { return; };
        let original = match Arc::try_unwrap(original) {
            Ok(original) => original,
            Err(original) => { graph.original = Some(original); return; }
        };
        let address = graph.address;
        let descriptor: OwnedFd = original.into();
        let mut attempt = UnixOriginalCloseAttempt::new();
        attempt.close_file(std::fs::File::from(descriptor));
        match attempt.finish() {
            Ok(resources) => self.closed = Some(ClosedOriginalListener { address, resources }),
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                self.note(error.into());
                self.native_failure = Some(failure);
            }
        }
        self.original = None;
    }
    async fn advance(&mut self) {
        let Some(graph) = self.original.as_mut() else { return; };
        if !graph.close_requested {
            if let Some(listener) = &graph.listener {
                listener.original_endpoint().close(0u32.into(), b"storage owner stopping");
            }
            graph.close_requested = true;
        }
        if let Some(listener) = &graph.listener {
            if tokio::time::timeout_at(self.deadline.into(), listener.original_endpoint().wait_idle()).await.is_err() {
                self.note(TransportError::Protocol("original QUIC endpoint close deadline"));
                return;
            }
        }
        drop(graph.listener.take());
        loop {
            let task = {
                let graph = self.original.as_ref().expect("retained original graph");
                let result = graph.drivers.tasks.lock().map(|mut tasks| {
                    let finished = tasks.iter().position(tokio::task::JoinHandle::is_finished);
                    finished.map(|position| tasks.swap_remove(position))
                });
                result.map_err(|_| TransportError::Protocol("original driver custody mutex poisoned"))
            };
            let task = match task { Ok(task) => task, Err(error) => { self.note(error); return; } };
            if let Some(task) = task {
                if let Err(error) = task.await {
                    self.note(TransportError::OriginalDriverJoin(error));
                }
                continue;
            }
            let ended = {
                let graph = self.original.as_ref().expect("retained graph");
                let unique = graph.socket.as_ref().is_none_or(|socket| Arc::strong_count(socket) == 1);
                let result = graph.drivers.tasks.lock().map(|tasks| tasks.is_empty() && unique);
                result.map_err(|_| TransportError::Protocol("original driver custody mutex poisoned"))
            };
            match ended { Ok(true) => break, Ok(false) => {}, Err(error) => { self.note(error); return; } }
            if Instant::now() >= self.deadline {
                self.note(TransportError::Protocol("original QUIC driver/socket deadline"));
                return;
            }
            tokio::time::sleep_until((Instant::now() + Duration::from_millis(2)).min(self.deadline).into()).await;
        }
        if self.original.as_ref().expect("retained graph").drivers.refused.load(std::sync::atomic::Ordering::Acquire) {
            self.note(TransportError::Limit("original QUIC driver admission failed"));
        }
        self.close_unborrowed_socket();
        if self.original.is_some() && self.first.is_none() {
            self.note(TransportError::Protocol("original socket remains borrowed"));
        }
    }
    pub fn first_error(&self) -> &TransportError { self.first.as_ref().expect("first transport failure") }
    pub fn later_errors(&self) -> &[TransportError] { &self.later }
    pub fn has_retained_originals(&self) -> bool { self.original.is_some() }
    pub fn actual_closed_prefix(&self) -> Option<&ClosedOriginalListener> { self.closed.as_ref() }
    pub fn native_failure(&self) -> Option<&UnixOriginalResourceCloseFailure> { self.native_failure.as_ref() }
    pub async fn close_remaining(mut self, parent_deadline: Instant) -> Self {
        self.deadline = self.deadline.min(parent_deadline);
        self.advance().await;
        self
    }
}
impl fmt::Debug for OriginalListenerCloseFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OriginalListenerCloseFailure").field("first", &self.first)
            .field("later", &self.later).field("retained", &self.has_retained_originals())
            .field("native", &self.native_failure).finish()
    }
}
impl fmt::Display for OriginalListenerCloseFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.first_error()) }
}
impl std::error::Error for OriginalListenerCloseFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(self.first_error()) }
}
