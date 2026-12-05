//! Owning SQL slot for one actual, unique service VFS registration.
//! There is deliberately no Deref, raw extraction or mutable Connection loan.
use crate::linux_storage_service_envelope::{ServiceConnectionOwner,
    ServiceConnectionProbe, ServiceConnectionNeverEntered};
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};
use std::{error::Error, fmt, io, ops::Deref, path::Path, sync::Arc};

/// A synchronous, non-owning view created only inside with_work_loan. Its raw
/// target is shared, while actual mutable methods always compose the guard.
/// The HRTB caller cannot return this view or any borrow/future derived from it.
pub struct LinuxServiceSqliteWork<'a> {
    original: &'a mut Connection,
    probe: ServiceConnectionProbe,
}
impl Deref for LinuxServiceSqliteWork<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection { self.original }
}
impl LinuxServiceSqliteWork<'_> {
    pub fn progress_handler<F>(&mut self, num_ops: i32, handler: Option<F>) -> rusqlite::Result<()>
    where F: FnMut() -> bool + Send + 'static {
        let (cadence, composed) = self.probe.compose_progress(num_ops, handler);
        self.original.progress_handler(cadence, Some(composed))
    }
    pub fn transaction(&mut self) -> rusqlite::Result<Transaction<'_>> {
        self.original.transaction()
    }
    pub fn transaction_with_behavior(&mut self, behavior: TransactionBehavior)
        -> rusqlite::Result<Transaction<'_>> {
        self.original.transaction_with_behavior(behavior)
    }
    pub fn authorizer<F>(&mut self, callback: Option<F>) -> rusqlite::Result<()>
    where F: for<'a> FnMut(rusqlite::hooks::AuthContext<'a>) -> rusqlite::hooks::Authorization
        + Send + 'static {
        self.original.authorizer(callback)
    }
}

pub struct LinuxServiceSqliteConnection {
    original: Option<Connection>,
    owner: Option<ServiceConnectionOwner>,
    // An open refusal can have created a native SQLite context internally.
    // Without an actual returned Connection::close result it is not a proof
    // that the registration has closed, even when no raw slot was returned.
    uncertain_open: bool,
    actual_closed: bool,
    never_entered: Option<ServiceConnectionNeverEntered>,
    terminal_error: Option<Arc<io::Error>>,
}

pub struct LinuxServiceSqliteOpenFailure {
    error: io::Error,
    original: Option<LinuxServiceSqliteConnection>,
}

#[derive(Debug)]
struct OperationAndPostcheck { first: io::Error, later: io::Error }
impl fmt::Display for OperationAndPostcheck {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}; later service postcheck: {}", self.first, self.later)
    }
}
impl Error for OperationAndPostcheck {
    fn source(&self) -> Option<&(dyn Error + 'static)> { Some(&self.first) }
}
fn finish<T>(result: io::Result<T>, post: io::Result<()>) -> io::Result<T> {
    match (result, post) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(first), Err(later)) => Err(io::Error::other(OperationAndPostcheck { first, later })),
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

impl LinuxServiceSqliteConnection {
    /// Only the actual VFS registration may move its unique owner here.
    /// The path/name are selected from that registration's original State.
    pub(crate) fn open_retaining(path: &Path, name: &str, owner: ServiceConnectionOwner)
        -> Result<Self, LinuxServiceSqliteOpenFailure>
    {
        Self::open_registration_retaining(path,name,owner,OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_FULL_MUTEX)
    }
    /// Traffic's actual retained main already exists. Preserve its old flags,
    /// without introducing CREATE or a caller-selected path/registration key.
    pub(crate) fn open_existing_retaining(path:&Path,name:&str,owner:ServiceConnectionOwner)
        -> Result<Self,LinuxServiceSqliteOpenFailure>
    {
        Self::open_registration_retaining(path,name,owner,OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX)
    }
    fn open_registration_retaining(path:&Path,name:&str,owner:ServiceConnectionOwner,flags:OpenFlags)
        -> Result<Self,LinuxServiceSqliteOpenFailure>
    {
        let mut original = Self { original: None, owner: Some(owner),
            uncertain_open: false, actual_closed: false, never_entered: None, terminal_error: None };
        let result = (|| -> io::Result<()> {
            let probe = original.probe()?;
            let unit = probe.begin_registration_callback()?;
            let admitted = original.owner.as_mut()
                .ok_or_else(|| io::Error::other("same SQLite constructor owner absent"))
                .and_then(ServiceConnectionOwner::enter_sqlite_constructor);
            // Finish the live unit even when the last pre-open admission fails.
            // A recorded entry followed by panic remains uncertain, not absent.
            if let Err(error) = admitted { return finish(Err(error), unit.finish()); }
            original.uncertain_open = true;
            let opened = Connection::open_with_flags_and_vfs(path,flags,name);
            let opened = match opened {
                Ok(connection) => {
                    original.original = Some(connection);
                    original.uncertain_open = false;
                    // First hook is installed before any configuring PRAGMA,
                    // exclusion query, catalog check, migration or application SQL.
                    original.install_progress(0, None::<fn() -> bool>)
                }
                Err(error) => { original.uncertain_open = true; Err(io::Error::other(error)) }
            };
            finish(opened, unit.finish())
        })();
        match result {
            Ok(()) => Ok(original),
            Err(error) => Err(LinuxServiceSqliteOpenFailure { error, original: Some(original) }),
        }
    }
    fn probe(&self) -> io::Result<ServiceConnectionProbe> {
        self.owner.as_ref().map(ServiceConnectionOwner::probe)
            .ok_or_else(|| io::Error::other("same SQLite registration owner absent"))
    }
    fn original(&self) -> io::Result<&Connection> {
        self.original.as_ref().ok_or_else(|| io::Error::other("same actual SQLite connection absent"))
    }
    /// Read-only pairing identity from the actual original SQL registration.
    /// This does not grant a later phase or prove native resource closure.
    pub fn service_graph_identity_work(&self)->io::Result<crate::LinuxStorageServiceProbe>{
        self.original()?;
        self.probe()?.graph_identity_work()
    }
    /// Synchronous shared borrow only. R cannot contain a borrow of the actual
    /// Connection or a future/Statement/Transaction that retains that borrow.
    /// There is no mutable raw callback, so mem::replace cannot extract it.
    pub fn with_work<R, F>(&self, operation: F) -> io::Result<R>
    where F: for<'a> FnOnce(&'a Connection) -> rusqlite::Result<R> {
        self.with_work_io(|connection| operation(connection).map_err(io::Error::other))
    }
    /// Same non-escaping shared SQL loan, preserving a caller's typed error in
    /// io::Error's source chain rather than converting it into error text.
    pub fn with_work_io<R, F>(&self, operation: F) -> io::Result<R>
    where F: for<'a> FnOnce(&'a Connection) -> io::Result<R> {
        let unit = self.probe()?.begin_business_operation()?;
        let result = self.original().and_then(operation);
        finish(result, unit.finish())
    }
    /// Controlled mutable *view*, never a mutable raw Connection. This permits
    /// existing migrations to keep their exact transactions and local hooks
    /// while each hook replacement still includes this registration guard.
    pub fn with_work_loan<R, F>(&mut self, operation: F) -> io::Result<R>
    where F: for<'a> FnOnce(&mut LinuxServiceSqliteWork<'a>) -> io::Result<R> {
        let probe = self.probe()?;
        let unit = probe.begin_business_operation()?;
        let result = self.original.as_mut()
            .ok_or_else(|| io::Error::other("same SQLite work owner absent"))
            .and_then(|original| operation(&mut LinuxServiceSqliteWork { original, probe }));
        finish(result, unit.finish())
    }
    /// The entire transaction, including rollback/commit, remains inside one
    /// Work unit. A caller may inspect/mutate the borrowed Transaction but may
    /// not return it, its Statement, or an async borrow to another phase.
    pub fn with_work_transaction<R, F>(&self, behavior: TransactionBehavior, operation: F)
        -> io::Result<R>
    where F: for<'a> FnOnce(&'a Transaction<'a>) -> rusqlite::Result<R> {
        self.with_work(|connection| {
            let transaction = Transaction::new_unchecked(connection, behavior)?;
            let value = operation(&transaction)?;
            transaction.commit()?;
            Ok(value)
        })
    }
    fn install_progress<F>(&mut self, num_ops: i32, handler: Option<F>) -> io::Result<()>
    where F: FnMut() -> bool + Send + 'static {
        let (cadence, composed) = self.probe()?.compose_progress(num_ops, handler);
        self.original.as_mut().ok_or_else(|| io::Error::other("same SQLite hook owner absent"))?
            .progress_handler(cadence, Some(composed)).map_err(io::Error::other)
    }
    /// Temporary hooks are composed with the persistent service guard. In
    /// particular (0,None) clears only the local callback, never that guard.
    pub fn progress_handler<F>(&mut self, num_ops: i32, handler: Option<F>) -> io::Result<()>
    where F: FnMut() -> bool + Send + 'static {
        let unit = self.probe()?.begin_business_operation()?;
        let result = self.install_progress(num_ops, handler);
        finish(result, unit.finish())
    }
    pub fn authorizer<F>(&mut self, callback: Option<F>) -> io::Result<()>
    where F: for<'a> FnMut(rusqlite::hooks::AuthContext<'a>) -> rusqlite::hooks::Authorization
        + Send + 'static {
        let unit = self.probe()?.begin_business_operation()?;
        let result = self.original.as_mut().ok_or_else(|| io::Error::other("same SQLite authorizer owner absent"))
            .and_then(|connection| connection.authorizer(callback).map_err(io::Error::other));
        finish(result, unit.finish())
    }
    pub fn has_retained_originals(&self) -> bool {
        self.original.is_some() || self.uncertain_open
    }
    pub fn root_budget(&self) -> io::Result<crate::LinuxStorageCloseBudget> { self.probe()?.root_budget() }
    pub fn tighten_root(&self, parent: crate::LinuxStorageCloseBudget) -> io::Result<()> {
        self.probe()?.tighten_root(parent)
    }
    /// Observation only, not a native/VFS/graph close receipt or transition.
    pub fn actual_sqlite_closed(&self) -> bool { self.actual_closed }
    /// Constructor-history observation only; deliberately separate from an
    /// actual SQLite close and from native/VFS/whole-graph close prefixes.
    pub fn actual_sqlite_never_entered(&self) -> bool { self.never_entered.is_some() }
    /// Actual close uses exactly this registration's unique key. First failure
    /// keeps its Closing phase/generation forever, including SQLITE_BUSY. No
    /// restored raw connection can become Business or capture later N/O time.
    pub fn close_original_in_place(&mut self) -> io::Result<()> {
        if self.actual_closed {
            return match &self.terminal_error { Some(error) => Err(io::Error::other(error.clone())), None => Ok(()) };
        }
        if self.uncertain_open {
            return Err(io::Error::other("uncertain actual SQLite open retained without close proof"));
        }
        if self.original.is_none() {
            self.never_entered = Some(self.owner.as_mut()
                .ok_or_else(|| io::Error::other("same SQLite non-acquisition owner absent"))?
                .seal_never_entered()?);
            return Ok(());
        }
        let loan = self.owner.as_mut().ok_or_else(|| io::Error::other("same SQLite close owner absent"))?
            .begin_original_close()?;
        let original = self.original.take().expect("checked same original SQLite slot");
        match original.close() {
            Ok(()) => {
                let closed = loan.sqlite_closed();
                self.actual_closed = true;
                match closed.postcheck_error {
                    Some(error) => {
                        let error = Arc::new(error);
                        self.terminal_error = Some(error.clone());
                        Err(io::Error::other(error))
                    }
                    None => Ok(()),
                }
            }
            Err((original, error)) => {
                self.original = Some(original);
                finish(Err(io::Error::other(error)), loan.sqlite_retained())
            }
        }
    }
}
impl fmt::Debug for LinuxServiceSqliteOpenFailure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("LinuxServiceSqliteOpenFailure").field("error", &self.error)
            .field("has_retained_originals", &self.has_retained_originals()).finish()
    }
}
impl LinuxServiceSqliteOpenFailure {
    pub(crate) fn before_open(error: io::Error) -> Self { Self { error, original: None } }
    pub fn first_error(&self) -> &io::Error { &self.error }
    pub fn has_retained_originals(&self) -> bool {
        self.original.as_ref().is_some_and(LinuxServiceSqliteConnection::has_retained_originals)
    }
    pub fn close_remaining(mut self) -> Self {
        if let Some(original) = &mut self.original {
            if let Err(later) = original.close_original_in_place() {
                self.error = io::Error::other(OperationAndPostcheck { first: self.error, later });
            }
        }
        self
    }
    pub fn into_error_pair(mut self) -> (io::Error, Self) {
        let error = std::mem::replace(&mut self.error, io::Error::other("retained service SQLite open failure"));
        let (reported, retained) = crate::protected_artifact_unix::share_io_error(error);
        self.error = retained;
        (reported, self)
    }
}
impl Drop for LinuxServiceSqliteConnection {
    fn drop(&mut self) {
        // Drop is not an actual close receipt and cannot create a later phase.
        // No raw Connection Drop may silently run outside the same loan.
        if self.has_retained_originals() {
            let _ = Box::leak(Box::new((self.original.take(), self.owner.take(), self.uncertain_open)));
        }
    }
}
