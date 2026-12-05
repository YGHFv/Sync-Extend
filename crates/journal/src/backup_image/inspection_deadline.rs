//! A synchronous execution cap, separate from canonical source proof bounds.
//! It is not an owner, receipt, lease, or authority to issue native effects.
use crate::{JournalError, Result};
use std::{
    cell::{Cell, RefCell},
    marker::PhantomData,
    rc::Rc,
    time::Instant,
};

thread_local! {
    static CURRENT: Cell<Option<Instant>> = const { Cell::new(None) };
    static WORK: RefCell<Vec<Rc<WorkBudget>>> = const { RefCell::new(Vec::new()) };
}
struct WorkBudget {
    deadline: Instant,
    remaining: Cell<u64>,
    exhausted: Cell<bool>,
}
/// Synchronous query limits only. This cannot supply a storage or native owner.
/// Re-entering the same budget preserves its real instruction consumption.
pub struct OriginalStorageControlBudget {
    budget: Rc<WorkBudget>,
}
struct WorkScope {
    budget: Rc<WorkBudget>,
}
impl Drop for WorkScope {
    fn drop(&mut self) {
        WORK.with(|stack| {
            let mut stack = stack.borrow_mut();
            if stack
                .last()
                .is_some_and(|last| Rc::ptr_eq(last, &self.budget))
            {
                stack.pop();
            } else {
                // An impossible scope order never restores usable allowance.
                self.budget.exhausted.set(true);
                for budget in stack.iter() {
                    budget.exhausted.set(true);
                }
            }
        });
    }
}
impl OriginalStorageControlBudget {
    /// Inspect existing enclosing work meters without issuing or replenishing
    /// any allowance. Immutable projections execute no SQL progress callback,
    /// so their fast path must still refuse an already exhausted outer meter.
    pub fn check_enclosing() -> Result<()> {
        check()?;
        let now = Instant::now();
        WORK.with(|stack| {
            let mut refused = false;
            for budget in stack.borrow().iter() {
                if budget.exhausted.get() || budget.remaining.get() < 1_000
                    || now >= budget.deadline
                {
                    budget.exhausted.set(true);
                    refused = true;
                }
            }
            if refused {
                Err(JournalError::Invariant("original storage control work exhausted"))
            } else {
                Ok(())
            }
        })
    }

    pub fn new(deadline: Instant, max_vm_instructions: u64) -> Result<Self> {
        if !(1_000..=100_000_000).contains(&max_vm_instructions) || Instant::now() >= deadline {
            return Err(JournalError::Invariant(
                "bounded original storage control work required",
            ));
        }
        Ok(Self {
            budget: Rc::new(WorkBudget {
                deadline: cap(deadline),
                remaining: Cell::new(max_vm_instructions),
                exhausted: Cell::new(false),
            }),
        })
    }
    /// The already validated node policy permits its existing 250M ceiling.
    /// Public storage-control construction retains its independent 100M limit.
    pub(crate) fn for_node_inspection(
        deadline: Instant,
        bounds: crate::NodeInspectionBounds,
    ) -> Result<Self> {
        bounds.validate()?;
        let deadline = cap(deadline);
        if Instant::now() >= deadline {
            return Err(JournalError::Invariant(
                "bounded original node planning deadline required",
            ));
        }
        Ok(Self {
            budget: Rc::new(WorkBudget {
                deadline,
                remaining: Cell::new(bounds.max_vm_instructions),
                exhausted: Cell::new(false),
            }),
        })
    }
    pub fn check(&self) -> Result<()> {
        if self.budget.exhausted.get()
            || self.budget.remaining.get() < 1_000
            || Instant::now() >= self.budget.deadline
        {
            return Err(JournalError::Invariant(
                "original storage control work exhausted",
            ));
        }
        check()
    }
    /// Returns immutable results or typed failures only. Native failure draining
    /// belongs outside this scope so an exhausted SQL budget cannot block close.
    /// Callers must check before publishing success. There is no automatic
    /// post-check that could discard an actual capability-bearing result.
    pub fn with_scope<T, E: From<JournalError>>(
        &self,
        work: impl FnOnce() -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        self.check().map_err(E::from)?;
        WORK.with(|stack| {
            if stack
                .borrow()
                .iter()
                .any(|budget| Rc::ptr_eq(budget, &self.budget))
            {
                Err(JournalError::Invariant(
                    "same original storage control scope cannot nest",
                ))
            } else {
                Ok(())
            }
        })
        .map_err(E::from)?;
        WORK.with(|stack| stack.borrow_mut().push(self.budget.clone()));
        let _scope = WorkScope {
            budget: self.budget.clone(),
        };
        super::JournalBackupImage::with_original_inspection_deadline(self.budget.deadline, || {
            check().map_err(E::from)?;
            work()
        })
    }
}
pub(crate) struct Scope {
    previous: Option<Instant>,
    _same_thread: PhantomData<Rc<()>>,
}
/// Native original owners retain the same end in their state and enter it only
/// for one synchronous operation. No work result is cancelled or discarded.
pub(crate) fn enter(deadline: Instant) -> Scope {
    let previous = CURRENT.with(|current| {
        let previous = current.get();
        current.set(Some(previous.map_or(deadline, |outer| outer.min(deadline))));
        previous
    });
    Scope {
        previous,
        _same_thread: PhantomData,
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|current| current.set(self.previous));
    }
}
pub(crate) fn expired() -> bool {
    CURRENT.with(|current| current.get().is_some_and(|end| Instant::now() >= end))
        || WORK.with(|stack| {
            stack.borrow().iter().any(|budget| {
                budget.exhausted.get()
                    || budget.remaining.get() < 1_000
                    || Instant::now() >= budget.deadline
            })
        })
}
/// Charge the instructions already executed before a progress callback, even
/// when another enclosing deadline or meter has independently refused.
pub(crate) fn charge_local(remaining: &mut u64) -> bool {
    let refused = *remaining < 1_000;
    *remaining = remaining.saturating_sub(1_000);
    refused
}
pub(crate) fn charge_shared(remaining: &std::sync::atomic::AtomicU64) -> bool {
    use std::sync::atomic::Ordering;
    remaining
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            Some(value.saturating_sub(1_000))
        })
        .map_or(true, |prior| prior < 1_000)
}
/// All 1000-op progress hooks charge every enclosing control scope once.
/// Nested scopes keep shared outer balances rather than restoring stale copies.
pub(crate) fn progress() -> bool {
    let mut interrupted =
        CURRENT.with(|current| current.get().is_some_and(|end| Instant::now() >= end));
    WORK.with(|stack| {
        for budget in stack.borrow().iter() {
            let remaining = budget.remaining.get();
            let refused =
                budget.exhausted.get() || remaining < 1_000 || Instant::now() >= budget.deadline;
            budget.remaining.set(remaining.saturating_sub(1_000));
            if refused {
                budget.exhausted.set(true);
            }
            interrupted |= refused;
        }
    });
    interrupted
}
pub(crate) fn check() -> Result<()> {
    if expired() {
        Err(JournalError::Invariant(
            "original inspection absolute deadline expired",
        ))
    } else {
        Ok(())
    }
}
pub(crate) fn cap(deadline: Instant) -> Instant {
    CURRENT.with(|current| current.get().map_or(deadline, |outer| outer.min(deadline)))
}
/// Only for a newly opened independent memory connection or a just-cleared
/// internal hook. Existing native/VM hooks must call `progress()` once per
/// 1000-op callback and retain their own independent limits.
pub(crate) fn install_memory(connection: &mut rusqlite::Connection) -> Result<()> {
    check()?;
    connection.progress_handler(1_000, Some(progress))?;
    check()
}

/// Migrations clear their own private hook. A caller with no capture scope
/// keeps the existing default behavior; a scoped caller restores only the cap.
pub(crate) fn restore_after_migration(connection: &mut rusqlite::Connection) -> Result<()> {
    if CURRENT.with(|current| current.get().is_some()) {
        install_memory(connection)?;
    }
    Ok(())
}

/// The actual mutable owner decides how a hook is composed. A scoped service
/// view must keep its guard even when a migration cleared its local handler.
pub(crate) fn restore_after_owned_migration<C: crate::sqlite_mutation::SqliteMutation>(connection: &mut C) -> Result<()> {
    check()?;
    if CURRENT.with(|current| current.get().is_some()) {
        connection.progress_handler(1_000, Some(progress))?;
    }
    check()
}
impl super::JournalBackupImage {
    /// Keep one absolute inspection cap while an existing same-thread future
    /// runs. The cap is installed only during each poll, never across a yield.
    /// Expiry does not cancel/drop the future: its original cleanup must still
    /// run. SQL inspections and explicit stage checks reject further work.
    pub async fn with_original_inspection_future<F: std::future::Future>(
        deadline: Instant,
        future: F,
    ) -> F::Output {
        let mut future = Box::pin(future);
        let same_thread = Rc::new(());
        std::future::poll_fn(move |context| {
            // Capture Rc in the actual poll closure so this wrapper itself is
            // !Send, independently of the wrapped original-owner future.
            let _same_thread = &same_thread;
            let previous = CURRENT.with(|current| {
                let previous = current.get();
                current.set(Some(previous.map_or(deadline, |outer| outer.min(deadline))));
                previous
            });
            let _scope = Scope {
                previous,
                _same_thread: PhantomData,
            };
            future.as_mut().poll(context)
        })
        .await
    }

    /// Run synchronous inspection with an absolute execution cap. Nested calls
    /// can only shorten it. Canonical audit bounds and source digests stay exact.
    /// SQLite VM progress is interrupted; finite existing busy waits and native
    /// filesystem calls are checked when they return, not preempted by this cap.
    /// Callbacks must finish all work here and return immutable data or typed
    /// failures only. No live terminal, borrow, future, or owner may be returned.
    pub fn with_original_inspection_deadline<T, E: From<JournalError>>(
        deadline: Instant,
        work: impl FnOnce() -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        let previous = CURRENT.with(|current| {
            let previous = current.get();
            current.set(Some(previous.map_or(deadline, |outer| outer.min(deadline))));
            previous
        });
        let _scope = Scope {
            previous,
            _same_thread: PhantomData,
        };
        check().map_err(E::from)?;
        let result = work();
        match result {
            Err(first) => Err(first),
            Ok(value) => {
                // Each capability-consuming caller checks before minting its
                // result. Do not discard an owned result after the callback.
                Ok(value)
            }
        }
    }
}

/// Preserve canonical bytes while making a large immutable hash cooperative.
pub(crate) fn hash_bytes(bytes: &[u8]) -> Result<sync_extend_core_model::ContentId> {
    let mut hash = blake3::Hasher::new();
    for part in bytes.chunks(64 * 1024) {
        check()?;
        hash.update(part);
    }
    check()?;
    Ok(sync_extend_core_model::ContentId::from_hasher(&hash))
}
