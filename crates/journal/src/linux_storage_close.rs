//! Consuming closure of one actual original storage Journal. Failed SQLite
//! children retain the same VFS and namespace loans for an explicit retry.
use crate::{Journal, JournalError, Result};
use sync_extend_platform_fs::{
    LinuxMetadataVfsCloseFailure, LinuxStorageCasCoordinationCloseFailure,
};

/// This token is issued only after sqlite3_close and the same VFS/optional
/// coordination loan have actually completed. It grants no reopen authority.
pub struct ClosedLinuxStorageJournal {
    coordination: bool,
    vfs: bool,
}
impl ClosedLinuxStorageJournal {
    pub fn original_sqlite_and_vfs_closed(&self) -> bool {
        self.vfs
    }
    pub fn original_sqlite_closed(&self) -> bool {
        true
    }
    pub fn original_coordination_closed(&self) -> bool {
        self.coordination
    }
}

pub struct LinuxStorageJournalCloseFailure {
    first: Option<JournalError>,
    budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    later: Vec<JournalError>,
    original: Option<Journal>,
    vfs_failure: Option<LinuxMetadataVfsCloseFailure>,
    coordination_failure: Option<LinuxStorageCasCoordinationCloseFailure>,
    require_vfs: bool,
    had_vfs: bool,
    sqlite_closed: bool,
    vfs_closed: bool,
    coordination_closed: bool,
}
impl std::fmt::Debug for LinuxStorageJournalCloseFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("LinuxStorageJournalCloseFailure")
            .field("first", &self.first)
            .field("later", &self.later)
            .field("sqlite_closed", &self.sqlite_closed)
            .field("vfs_closed", &self.vfs_closed)
            .field("coordination_closed", &self.coordination_closed)
            .field("has_retained_originals", &self.has_retained_originals())
            .finish()
    }
}
impl LinuxStorageJournalCloseFailure {
    fn note(&mut self, error: JournalError) {
        if self.first.is_none() {
            self.first = Some(error);
        } else {
            self.later.push(error);
        }
    }
    fn advance(&mut self) {
        let Some(mut journal) = self.original.take() else {
            return;
        };
        macro_rules! deadline { () => { if self.budget.remaining().is_zero() {
            self.note(std::io::Error::new(std::io::ErrorKind::TimedOut,"original Journal parent deadline; same graph retained").into());
            self.original=Some(journal);return;
        } }; }
        deadline!();
        if !self.sqlite_closed {
            if let Err(error) = journal.connection.close_original_in_place() {
                self.note(error.into());
                self.original = Some(journal);
                return;
            }
            self.sqlite_closed = true;
        }
        deadline!();
        if let Some(failure) = self.vfs_failure.take() {
            let (error, failure) = failure.close_remaining_with_budget(self.budget).into_error_pair();
            let retained = failure.has_retained_originals();
            self.note(error.into());
            self.vfs_failure = Some(failure);
            if retained {
                self.original = Some(journal);
                return;
            }
            self.vfs_closed = true;
        } else if let Some(vfs) = journal.linux_metadata_vfs.take() {
            match vfs.close_original_retaining_with_budget(self.budget) {
                Ok(()) => self.vfs_closed = true,
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    let retained = failure.has_retained_originals();
                    self.note(error.into());
                    self.vfs_failure = Some(failure);
                    if retained {
                        self.original = Some(journal);
                        return;
                    }
                    self.vfs_closed = true;
                }
            }
        } else if self.require_vfs && !self.vfs_closed {
            self.note(JournalError::Invariant(
                "original Linux storage VFS absent at close",
            ));
        }
        if !self.require_vfs && !self.had_vfs {
            self.vfs_closed = true;
        }
        // Parent namespace coordination stays held until the same child and
        // its callback table have ended. Uncertain native close retains its loan.
        deadline!();
        if let Some(failure) = self.coordination_failure.take() {
            let (error, failure) = failure.close_remaining_with_budget(self.budget).into_error_pair();
            let retained = failure.has_retained_originals();
            self.note(error.into());
            self.coordination_failure = Some(failure);
            if retained {
                self.original = Some(journal);
                return;
            }
            self.coordination_closed = true;
        }
        if let Some(coordination) = journal.original_linux_cas_coordination.take() {
            match coordination.close_retaining_with_budget(self.budget) {
                Ok(()) => self.coordination_closed = true,
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    let retained = failure.has_retained_originals();
                    self.note(error.into());
                    self.coordination_failure = Some(failure);
                    if retained {
                        self.original = Some(journal);
                        return;
                    }
                    self.coordination_closed = true;
                }
            }
        }
        // All owned native resources in this Journal have explicitly ended.
        // Keeping an error does not recreate them or issue a success token.
    }
    pub fn first_error(&self) -> &JournalError {
        self.first.as_ref().expect("storage close first error")
    }
    pub fn later_errors(&self) -> &[JournalError] {
        &self.later
    }
    pub fn has_retained_originals(&self) -> bool {
        self.original.is_some()
            || self
                .vfs_failure
                .as_ref()
                .is_some_and(LinuxMetadataVfsCloseFailure::has_retained_originals)
            || self
                .coordination_failure
                .as_ref()
                .is_some_and(LinuxStorageCasCoordinationCloseFailure::has_retained_originals)
    }
    pub fn actual_sqlite_closed(&self) -> bool {
        self.sqlite_closed
    }
    pub fn actual_vfs_closed(&self) -> bool {
        self.had_vfs && self.vfs_closed
    }
    pub fn vfs_failure(&self) -> Option<&LinuxMetadataVfsCloseFailure> {
        self.vfs_failure.as_ref()
    }
    pub fn coordination_failure(&self) -> Option<&LinuxStorageCasCoordinationCloseFailure> {
        self.coordination_failure.as_ref()
    }
    pub fn close_remaining_with_budget(mut self, parent: sync_extend_platform_fs::LinuxStorageCloseBudget) -> Self {
        self.budget=self.budget.tighten(parent);self.advance();self
    }
    pub fn close_remaining(mut self) -> Self {
        self.advance();
        self
    }
    pub fn into_error_pair(mut self) -> (JournalError, Self) {
        let first = self.first.take().expect("storage close first error");
        let later = std::mem::take(&mut self.later);
        let error = if later.is_empty() {
            first
        } else {
            JournalError::Terminal {
                first: Box::new(first),
                later,
            }
        };
        let shared = std::sync::Arc::new(error);
        self.first = Some(JournalError::SharedOriginal(std::sync::Arc::clone(&shared)));
        (JournalError::SharedOriginal(shared), self)
    }
    pub fn retain_and_report(self) -> JournalError {
        let (reported, retained) = self.into_error_pair();
        let _ = Box::leak(Box::new(retained));
        reported
    }
}
impl Drop for LinuxStorageJournalCloseFailure {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            let _ = Box::leak(Box::new(original));
        }
    }
}

impl Journal {
    fn close_linux_storage_original(
        self,
        require_coordination: bool,
        require_vfs: bool,
        budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> std::result::Result<ClosedLinuxStorageJournal, LinuxStorageJournalCloseFailure> {
        let check = (|| -> Result<()> {
            if budget.remaining().is_zero() { return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"Journal close entry deadline").into()); }
            if require_vfs {
                self.linux_metadata_receipt()?
                    .ok_or(JournalError::Invariant(
                        "original full-FD Linux storage Journal required at close",
                    ))?;
            }
            if require_coordination {
                self.linux_storage_cas_coordination_key()?
                    .ok_or(JournalError::Invariant(
                        "original Linux CAS Journal binding required at close",
                    ))?;
            }
            Ok(())
        })();
        let had_vfs = self.linux_metadata_vfs.is_some();
        let mut terminal = LinuxStorageJournalCloseFailure {
            budget, require_vfs,
            had_vfs,
            first: check.err(),
            later: Vec::new(),
            original: Some(self),
            vfs_failure: None,
            coordination_failure: None,
            sqlite_closed: false,
            vfs_closed: false,
            coordination_closed: false,
        };
        terminal.advance();
        if terminal.first.is_none()
            && terminal.original.is_none()
            && terminal.sqlite_closed
            && terminal.vfs_closed
        {
            return Ok(ClosedLinuxStorageJournal {
                coordination: terminal.coordination_closed,
                vfs: terminal.had_vfs && terminal.vfs_closed,
            });
        }
        if terminal.first.is_none() {
            terminal.note(JournalError::Invariant(
                "complete actual original storage Journal close absent",
            ));
        }
        Err(terminal)
    }
    /// Consume the same ordinary or held-VFS callback Journal; no open occurs.
    pub fn close_storage_cas_callback_retaining(
        self,
    ) -> std::result::Result<ClosedLinuxStorageJournal, LinuxStorageJournalCloseFailure> {
        self.close_storage_cas_callback_retaining_with_budget(sync_extend_platform_fs::LinuxStorageCloseBudget::compatibility())
    }
    pub fn close_storage_cas_callback_retaining_with_budget(self, budget: sync_extend_platform_fs::LinuxStorageCloseBudget)
        -> std::result::Result<ClosedLinuxStorageJournal, LinuxStorageJournalCloseFailure> {
        self.close_linux_storage_original(false, false, budget)
    }

    pub fn close_linux_storage_owner_connection_retaining(
        self,
    ) -> std::result::Result<ClosedLinuxStorageJournal, LinuxStorageJournalCloseFailure> {
        self.close_linux_storage_owner_connection_retaining_with_budget(sync_extend_platform_fs::LinuxStorageCloseBudget::compatibility())
    }
    pub fn close_linux_storage_owner_connection_retaining_with_budget(self, budget: sync_extend_platform_fs::LinuxStorageCloseBudget)
        -> std::result::Result<ClosedLinuxStorageJournal, LinuxStorageJournalCloseFailure> {
        self.close_linux_storage_original(false, true, budget)
    }

    pub fn close_linux_storage_cas_coordination_retaining(
        self,
    ) -> std::result::Result<ClosedLinuxStorageJournal, LinuxStorageJournalCloseFailure> {
        self.close_linux_storage_cas_coordination_retaining_with_budget(sync_extend_platform_fs::LinuxStorageCloseBudget::compatibility())
    }
    pub fn close_linux_storage_cas_coordination_retaining_with_budget(self, budget: sync_extend_platform_fs::LinuxStorageCloseBudget)
        -> std::result::Result<ClosedLinuxStorageJournal, LinuxStorageJournalCloseFailure> {
        self.close_linux_storage_original(true, true, budget)
    }
}
