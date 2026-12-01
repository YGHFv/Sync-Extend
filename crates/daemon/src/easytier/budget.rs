//! One original deadline and consumable command/output allowance per invocation.
use super::{EasyTierConfig, Terminal};
use std::{
    fmt,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

#[derive(Clone)]
pub(super) struct Budget(Arc<State>);

struct State {
    deadline: Instant,
    command_timeout: Duration,
    invocations: AtomicU64,
    output_bytes: AtomicU64,
    cancel: Arc<AtomicBool>,
    terminal: Terminal,
}

#[derive(Debug)]
pub(super) enum Exhausted {
    Cancelled,
    RuntimeDeadline,
    CommandDeadline,
    Invocations,
    OutputBytes,
    Terminal,
}

impl Exhausted {
    pub(super) fn stopping(&self) -> bool {
        matches!(self, Self::Cancelled | Self::RuntimeDeadline)
    }
}

impl fmt::Display for Exhausted {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(match self {
            Self::Cancelled => "EasyTier command cancelled",
            Self::RuntimeDeadline => "EasyTier original invocation deadline exhausted",
            Self::CommandDeadline => "EasyTier command timeout",
            Self::Invocations => "EasyTier invocation command budget exhausted",
            Self::OutputBytes => "EasyTier invocation output budget exhausted",
            Self::Terminal => "original EasyTier terminal already failed",
        })
    }
}

impl std::error::Error for Exhausted {}

impl Budget {
    pub(super) fn new(
        config: &EasyTierConfig,
        started: Instant,
        duration: Duration,
        cancel: Arc<AtomicBool>,
        terminal: Terminal,
    ) -> Self {
        Self(Arc::new(State {
            deadline: started + duration,
            command_timeout: Duration::from_secs(config.command_timeout_secs),
            invocations: AtomicU64::new(config.max_command_invocations),
            output_bytes: AtomicU64::new(config.max_command_output_bytes),
            cancel,
            terminal,
        }))
    }

    pub(super) fn expired(&self) -> bool {
        Instant::now() >= self.0.deadline
    }

    pub(super) fn stopping(&self, cancel: Option<&AtomicBool>) -> bool {
        self.0.cancel.load(Ordering::Acquire)
            || cancel.is_some_and(|value| value.load(Ordering::Acquire))
            || self.expired()
    }

    pub(super) fn check(&self, cancel: Option<&AtomicBool>) -> Result<(), Exhausted> {
        // A later cancellation cannot erase an earlier failed original resource.
        if !self.0.terminal.succeeded() {
            return Err(Exhausted::Terminal);
        }
        if self.0.cancel.load(Ordering::Acquire)
            || cancel.is_some_and(|value| value.load(Ordering::Acquire))
        {
            return Err(Exhausted::Cancelled);
        }
        if self.expired() {
            return Err(Exhausted::RuntimeDeadline);
        }
        Ok(())
    }

    pub(super) fn command_deadline(&self) -> Instant {
        self.0.deadline.min(Instant::now() + self.0.command_timeout)
    }

    pub(super) fn begin_command(
        &self,
        earlier: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> Result<Instant, Exhausted> {
        let deadline = earlier.map_or_else(
            || self.command_deadline(),
            |earlier| earlier.min(self.command_deadline()),
        );
        self.check_command(deadline, cancel)?;
        self.begin_process(cancel)?;
        self.check_command(deadline, cancel)?;
        Ok(deadline)
    }

    pub(super) fn begin_process(&self, cancel: Option<&AtomicBool>) -> Result<(), Exhausted> {
        self.check(cancel)?;
        self.0
            .invocations
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |left| {
                left.checked_sub(1)
            })
            .map_err(|_| Exhausted::Invocations)?;
        // Reservations are never refunded, including a spawn failure or cancellation.
        self.check(cancel)
    }

    pub(super) fn check_command(
        &self,
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), Exhausted> {
        self.check(cancel)?;
        if Instant::now() >= deadline {
            return Err(Exhausted::CommandDeadline);
        }
        Ok(())
    }

    pub(super) fn consume_output(&self, bytes: usize) -> Result<(), Exhausted> {
        self.0
            .output_bytes
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |left| {
                left.checked_sub(bytes as u64)
            })
            .map_err(|_| Exhausted::OutputBytes)?;
        Ok(())
    }
}
