//! Same-invocation phase authority. This module performs no native IO.
//! A phase cutoff is never a replacement LinuxStorageCloseBudget.
use crate::LinuxStorageCloseBudget;
mod connection;
pub(crate) use connection::{ServiceConnectionOwner, ServiceConnectionProbe,
    ServiceConnectionUnit, ServiceConnectionCloseLoan, ServiceConnectionClosed,
    ServiceConnectionNeverEntered};
use std::{io, marker::PhantomData, rc::Rc, sync::{Arc, Mutex, MutexGuard,
    atomic::{AtomicBool, Ordering}}, thread::ThreadId, time::{Duration, Instant}};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinuxStorageServicePhase { Work, Listener, Node, Owner, Output, Terminal }
#[derive(Clone, Copy)]
struct Schedule { work: Instant, listener: Instant, node: Instant, owner: Instant }
struct State { phase: LinuxStorageServicePhase, generation: u64,
    root: LinuxStorageCloseBudget, active: u64 }
struct Envelope { schedule: Schedule, state: Mutex<State>, refused: AtomicBool }

/// Read-only authority of this actual graph; pointer identity is not serializable.
#[derive(Clone)]
pub struct LinuxStorageServiceProbe(Arc<Envelope>);
/// Unique transition capability. Reconcile keeps it private to its service factory.
/// The named transitions below are low-level custody operations, not native proofs.
pub struct LinuxStorageServiceController { probe: LinuxStorageServiceProbe,
    thread: ThreadId, _local: PhantomData<Rc<()>> }
/// One synchronous unit only. Never retain across await or reuse for another unit.
#[must_use]
pub struct LinuxStorageServiceStamp { probe: LinuxStorageServiceProbe,
    phase: LinuxStorageServicePhase, generation: u64, active: bool, _local:PhantomData<Rc<()>> }
/// A lower native owner's first actual close purpose. Read-only retries retain
/// the same phase/generation; this cannot transition the invocation controller.
#[derive(Clone)]
pub(crate) struct ServiceNativeClosePurpose { probe: LinuxStorageServiceProbe,
    phase: LinuxStorageServicePhase, generation: u64 }
impl ServiceNativeClosePurpose {
    pub(crate) fn capture(probe: &LinuxStorageServiceProbe) -> io::Result<Self> {
        let phase = probe.phase()?;
        if !matches!(phase, LinuxStorageServicePhase::Work | LinuxStorageServicePhase::Node
            | LinuxStorageServicePhase::Owner) {
            return Err(refusal("native original close has wrong custody phase"));
        }
        let stamp = probe.begin(phase)?;
        let purpose = Self { probe: probe.clone(), phase, generation: stamp.generation };
        stamp.finish()?;
        Ok(purpose)
    }
    pub(crate) fn begin(&self) -> io::Result<LinuxStorageServiceStamp> {
        let stamp = self.probe.begin(self.phase)?;
        if stamp.generation != self.generation {
            let _ = stamp.finish();
            return Err(refusal("native retained close cannot acquire a later generation"));
        }
        Ok(stamp)
    }
    pub(crate) fn remaining(&self) -> io::Result<Duration> {
        let stamp = self.begin()?;
        let result = self.probe.deadline().map(|deadline| deadline.saturating_duration_since(Instant::now()));
        let post = stamp.finish();
        result.and_then(|remaining| post.map(|()| remaining))
    }
}
fn refusal(message: &'static str) -> io::Error { io::Error::other(message) }
fn expired() -> io::Error { io::Error::new(io::ErrorKind::TimedOut, "original service phase deadline") }
impl LinuxStorageServiceProbe {
    fn lock(&self) -> io::Result<MutexGuard<'_, State>> {
        if self.0.refused.load(Ordering::Acquire) { return Err(refusal("service authority permanently refused")); }
        self.0.state.try_lock().map_err(|_| {
            self.0.refused.store(true, Ordering::Release);
            refusal("service authority busy or poisoned")
        })
    }
    fn cutoff(&self, state: &State) -> io::Result<Instant> {
        use LinuxStorageServicePhase::*;
        let root = state.root.deadline().checked_sub(state.root.terminal_reserve()).ok_or_else(expired)?;
        Ok(match state.phase { Work => self.0.schedule.work.min(root),
            Listener => self.0.schedule.listener.min(root), Node => self.0.schedule.node.min(root),
            Owner => self.0.schedule.owner.min(root), Output => state.root.deadline(),
            Terminal => return Err(refusal("service authority already terminal")) })
    }
    pub fn same_graph(&self, other: &Self) -> bool { Arc::ptr_eq(&self.0, &other.0) }
    pub fn phase(&self) -> io::Result<LinuxStorageServicePhase> { Ok(self.lock()?.phase) }
    pub fn deadline(&self) -> io::Result<Instant> { let state=self.lock()?; self.cutoff(&state) }
    /// Inspection only; knowing a future cutoff grants no access in that phase.
    pub fn reserved_deadline(&self, phase:LinuxStorageServicePhase) -> io::Result<Instant> {
        let state=self.lock()?;
        self.cutoff(&State{phase,generation:state.generation,root:state.root,active:state.active})
    }
    pub fn root_budget(&self) -> io::Result<LinuxStorageCloseBudget> { Ok(self.lock()?.root) }
    /// Root authority can only tighten, including through compatibility entries.
    pub fn tighten_root(&self, parent: LinuxStorageCloseBudget) -> io::Result<()> {
        let mut state = self.lock()?; state.root = state.root.tighten(parent); Ok(())
    }
    pub fn check(&self, required: LinuxStorageServicePhase) -> io::Result<()> {
        let state=self.lock()?;
        if state.phase != required { return Err(refusal("service operation has wrong custody phase")); }
        if Instant::now() >= self.cutoff(&state)? { return Err(expired()); }
        Ok(())
    }
    /// Audits retain the active phase; a later cleanup phase grants no Work writes.
    pub fn check_current(&self) -> io::Result<()> {
        if Instant::now() >= self.deadline()? { Err(expired()) } else { Ok(()) }
    }
    pub fn begin(&self, required: LinuxStorageServicePhase) -> io::Result<LinuxStorageServiceStamp> {
        let mut state=self.lock()?;
        if state.phase != required { return Err(refusal("service unit has wrong custody phase")); }
        if Instant::now() >= self.cutoff(&state)? { return Err(expired()); }
        state.active=state.active.checked_add(1).ok_or_else(|| {
            self.0.refused.store(true, Ordering::Release); refusal("service unit count overflow")
        })?;
        Ok(LinuxStorageServiceStamp { probe:self.clone(), phase:state.phase,
            generation:state.generation, active:true, _local:PhantomData })
    }
}
impl LinuxStorageServiceStamp {
    pub fn finish(mut self) -> io::Result<()> { self.release(true) }
    fn release(&mut self, check_deadline: bool) -> io::Result<()> {
        if !self.active { return Err(refusal("service unit already completed")); }
        // Even refusal must not turn a live unit into permission to advance.
        let mut state=match self.probe.0.state.try_lock() { Ok(state)=>state, Err(_)=>{
            self.probe.0.refused.store(true,Ordering::Release);
            return Err(refusal("service unit terminal mutex unavailable"));
        }};
        if state.phase!=self.phase || state.generation!=self.generation || state.active==0 {
            self.probe.0.refused.store(true,Ordering::Release);
            return Err(refusal("service unit generation mismatch"));
        }
        state.active-=1; self.active=false;
        if self.probe.0.refused.load(Ordering::Acquire) { return Err(refusal("service unit authority refused")); }
        if check_deadline && Instant::now()>=self.probe.cutoff(&state)? { return Err(expired()); }
        Ok(())
    }
}
impl Drop for LinuxStorageServiceStamp { fn drop(&mut self) { if self.active {
    // An abandoned unit did not run its mandatory postcheck. Never silently
    // convert cancellation/panic into permission to advance the live graph.
    self.probe.0.refused.store(true,Ordering::Release); let _=self.release(false);
} } }
impl LinuxStorageServiceController {
    /// The original born, root and fixed proportions are validated before IO.
    pub fn checked(born: Instant, lifetime: Duration, reserve: Duration) -> io::Result<Self> {
        let total=u64::try_from(lifetime.as_millis()).map_err(|_|refusal("service lifetime overflow"))?;
        let output=u64::try_from(reserve.as_millis()).map_err(|_|refusal("service reserve overflow"))?;
        if total>86_400_000 { return Err(refusal("service lifetime exceeds existing maximum")); }
        if Duration::from_millis(total)!=lifetime || Duration::from_millis(output)!=reserve || output==0 {
            return Err(refusal("service limits require positive exact milliseconds"));
        }
        let usable=total.checked_sub(output).ok_or_else(||refusal("service reserve exceeds lifetime"))?;
        let w=usable.checked_mul(3).ok_or_else(||refusal("service partition overflow"))?/4;
        let q=usable/8; let n=usable/16;
        let through_q=w.checked_add(q).ok_or_else(||refusal("service partition overflow"))?;
        let through_n=through_q.checked_add(n).ok_or_else(||refusal("service partition overflow"))?;
        let o=usable.checked_sub(through_n).ok_or_else(||refusal("service partition underflow"))?;
        if [w,q,n,o].contains(&0) { return Err(refusal("service lifetime cannot reserve all phases")); }
        let at=|ms|born.checked_add(Duration::from_millis(ms)).ok_or_else(||refusal("service Instant overflow"));
        let probe=LinuxStorageServiceProbe(Arc::new(Envelope {
            schedule:Schedule{work:at(w)?,listener:at(through_q)?,node:at(through_n)?,owner:at(usable)?},
            state:Mutex::new(State{phase:LinuxStorageServicePhase::Work,generation:0,
                root:LinuxStorageCloseBudget::from_deadline(at(total)?,reserve),active:0}),
            refused:AtomicBool::new(false) }));
        Ok(Self{probe,thread:std::thread::current().id(),_local:PhantomData})
    }
    pub fn probe(&self) -> LinuxStorageServiceProbe { self.probe.clone() }
    fn transition(&mut self, from:LinuxStorageServicePhase, to:LinuxStorageServicePhase) -> io::Result<()> {
        if self.thread!=std::thread::current().id() { return Err(refusal("service transition requires acquiring thread")); }
        let mut state=self.probe.lock()?;
        if state.phase!=from || state.active!=0 { return Err(refusal("service transition has wrong phase or live units")); }
        // A late actual child terminal can permit its live parent's cleanup.
        // Never recheck the expired child as if it were still live.
        let mut candidate=State{phase:to,generation:state.generation,root:state.root,active:0};
        if to!=LinuxStorageServicePhase::Terminal && Instant::now()>=self.probe.cutoff(&candidate)? { return Err(expired()); }
        candidate.generation=state.generation.checked_add(1).ok_or_else(||refusal("service generation overflow"))?;
        *state=candidate; Ok(())
    }
    /// Reconcile alone holds this key; it must supply its own constructor history
    /// before selecting these concrete cleanup paths. No skip flag is accepted.
    pub fn stop_without_listener(&mut self) -> io::Result<()> {
        self.transition(LinuxStorageServicePhase::Work,LinuxStorageServicePhase::Node)
    }
    pub fn stop_without_listener_or_node(&mut self) -> io::Result<()> {
        self.transition(LinuxStorageServicePhase::Work,LinuxStorageServicePhase::Owner)
    }
    pub fn listener_closed_without_node(&mut self) -> io::Result<()> {
        self.transition(LinuxStorageServicePhase::Listener,LinuxStorageServicePhase::Owner)
    }
    pub fn stop_work(&mut self) -> io::Result<()> { self.transition(LinuxStorageServicePhase::Work,LinuxStorageServicePhase::Listener) }
    pub fn listener_closed(&mut self) -> io::Result<()> { self.transition(LinuxStorageServicePhase::Listener,LinuxStorageServicePhase::Node) }
    pub fn node_closed(&mut self) -> io::Result<()> { self.transition(LinuxStorageServicePhase::Node,LinuxStorageServicePhase::Owner) }
    pub fn owner_closed(&mut self) -> io::Result<()> { self.transition(LinuxStorageServicePhase::Owner,LinuxStorageServicePhase::Output) }
    pub fn output_completed(&mut self) -> io::Result<()> { self.transition(LinuxStorageServicePhase::Output,LinuxStorageServicePhase::Terminal) }
}
