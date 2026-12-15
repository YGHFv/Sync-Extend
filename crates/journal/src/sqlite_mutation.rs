//! Internal mutable SQL operations without exposing &mut Connection.
//! Shared SQL validation keeps its original &Connection API. Hook ownership is
//! selected by the actual receiver: an ordinary raw slot or a scoped service
//! view whose setter permanently composes its original registration guard.
use rusqlite::{Connection, Transaction, TransactionBehavior};
use std::ops::Deref;

pub(crate) trait SqliteMutation: Deref<Target = Connection> {
    fn progress_handler<F>(&mut self, num_ops: i32, handler: Option<F>) -> rusqlite::Result<()>
    where F: FnMut() -> bool + Send + 'static;
    fn transaction(&mut self) -> rusqlite::Result<Transaction<'_>>;
    fn transaction_with_behavior(&mut self, behavior: TransactionBehavior)
        -> rusqlite::Result<Transaction<'_>>;
}
pub(crate) struct OrdinarySqliteMutation<'a>(pub(crate) &'a mut Connection);
impl Deref for OrdinarySqliteMutation<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection { self.0 }
}

#[cfg(all(target_os = "android", target_arch = "aarch64"))]
impl SqliteMutation for sync_extend_platform_fs::AndroidJournalSqliteWork<'_> {
    fn progress_handler<F>(&mut self, num_ops: i32, handler: Option<F>) -> rusqlite::Result<()>
    where F: FnMut() -> bool + Send + 'static { Self::progress_handler(self, num_ops, handler) }
    fn transaction(&mut self) -> rusqlite::Result<Transaction<'_>> { Self::transaction(self) }
    fn transaction_with_behavior(&mut self, behavior: TransactionBehavior) -> rusqlite::Result<Transaction<'_>> {
        Self::transaction_with_behavior(self, behavior)
    }
}
impl SqliteMutation for OrdinarySqliteMutation<'_> {
    fn progress_handler<F>(&mut self, num_ops: i32, handler: Option<F>) -> rusqlite::Result<()>
    where F: FnMut() -> bool + Send + 'static { self.0.progress_handler(num_ops, handler) }
    fn transaction(&mut self) -> rusqlite::Result<Transaction<'_>> { self.0.transaction() }
    fn transaction_with_behavior(&mut self, behavior: TransactionBehavior)
        -> rusqlite::Result<Transaction<'_>> { self.0.transaction_with_behavior(behavior) }
}
#[cfg(target_os = "linux")]
impl SqliteMutation for sync_extend_platform_fs::LinuxServiceSqliteWork<'_> {
    fn progress_handler<F>(&mut self, num_ops: i32, handler: Option<F>) -> rusqlite::Result<()>
    where F: FnMut() -> bool + Send + 'static { Self::progress_handler(self, num_ops, handler) }
    fn transaction(&mut self) -> rusqlite::Result<Transaction<'_>> { Self::transaction(self) }
    fn transaction_with_behavior(&mut self, behavior: TransactionBehavior)
        -> rusqlite::Result<Transaction<'_>> { Self::transaction_with_behavior(self, behavior) }
}

// Ordinary Unix ledger ownership is intentionally not DerefMut. Its original
// guarded owned hook setter is enough; transactions remain scoped shared loans.
// Actual service registrations cannot construct this legacy ledger owner.
#[cfg(any(target_os="linux",target_os="android"))]
impl SqliteMutation for sync_extend_platform_fs::UnixSqliteLedgerConnection {
    fn progress_handler<F>(&mut self,num_ops:i32,handler:Option<F>)->rusqlite::Result<()>
    where F:FnMut()->bool+Send+'static{Self::progress_handler(self,num_ops,handler)}
    fn transaction(&mut self)->rusqlite::Result<Transaction<'_>>{
        Transaction::new_unchecked(self,TransactionBehavior::Deferred)
    }
    fn transaction_with_behavior(&mut self,behavior:TransactionBehavior)->rusqlite::Result<Transaction<'_>>{
        Transaction::new_unchecked(self,behavior)
    }
}
