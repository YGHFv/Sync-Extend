//! Actual registered connection preparation, with its exact partial custody.
//! This is not a StorageNode or permission to use the legacy Journal Deref.
use crate::{Journal, JournalConnectionConstruction, JournalError, Result};
mod actor;
pub use actor::{LinuxServiceMetadataActor,LinuxServiceMetadataActorFailure,
    LinuxServiceMetadataOperation,LinuxServiceStorageIdentity,LinuxServiceMetadataPageOutcome,LinuxServiceMetadataPageFailure};
use sync_extend_platform_fs::{LinuxMetadataBudget, LinuxMetadataVfs,
    LinuxMetadataVfsCloseFailure, LinuxServiceSqliteConnection,
    LinuxServiceSqliteOpenFailure, LinuxStorageCloseBudget};

pub struct LinuxServiceJournalPreparation {
    budget: LinuxStorageCloseBudget,
    connection: Option<LinuxServiceSqliteConnection>,
    vfs: Option<LinuxMetadataVfs>,
    construction: Option<JournalConnectionConstruction>,
    binding:Option<(sync_extend_core_model::storage_node::StorageNodeConfig,sync_extend_core_model::DeviceId)>,
}
pub struct LinuxServiceJournalPreparationFailure {
    first: Option<JournalError>,
    later: Vec<JournalError>,
    original: LinuxServiceJournalPreparation,
    sqlite_failure: Option<LinuxServiceSqliteOpenFailure>,
    vfs_failure: Option<LinuxMetadataVfsCloseFailure>,
    // True only after the exact preparation path has observed its SQL/VFS
    // originals closed (or has proved that the preparation never entered
    // either resource).  This is deliberately narrower than owner/node close.
    actual_sql_vfs_closed: bool,
}
impl LinuxServiceJournalPreparation {
    fn empty(budget: LinuxStorageCloseBudget) -> Self {
        Self { budget, connection: None, vfs: None, construction: None, binding:None }
    }
    pub fn has_retained_originals(&self) -> bool {
        self.connection.as_ref().is_some_and(LinuxServiceSqliteConnection::has_retained_originals)
            || self.vfs.is_some()
    }
    /// Prepared SQL/catalog/gates are owned, with no raw or async SQL loan.
    /// D2C must still provide concrete business actors before assembling a node.
    pub fn is_configured(&self) -> bool { self.construction.is_some() }
    /// Temporary retirement inspection on this actual sealed registration.
    /// It consumes the configured preparation and closes under the same Work
    /// purpose before returning accounting expectations. It exposes no SQL loan.
    pub fn retirement_inventory_context_and_close(self,
        expected: sync_extend_platform_fs::LinuxStorageCasExpectedLayout)
        -> std::result::Result<sync_extend_platform_fs::LinuxStorageRetirementInventoryContext,
            LinuxServiceJournalPreparationFailure>
    {
        let result = crate::JournalBackupImage::with_original_inspection_deadline(
            self.budget.deadline(), || -> Result<_> {
            if !self.is_configured() || self.binding.is_none() {
                return Err(JournalError::Invariant("configured storage retirement inspector required"));
            }
            let connection = self.connection.as_ref()
                .ok_or(JournalError::Invariant("same retirement inspection SQL absent"))?;
            let vfs = self.vfs.as_ref()
                .ok_or(JournalError::Invariant("same retirement inspection VFS absent"))?;
            connection.with_work_io(|raw| {
                let result = vfs.verify().map_err(JournalError::from).and_then(|()|
                    crate::storage_retirement_unix::native::inventory_context(raw, expected));
                // Mandatory postcheck on both paths. Preserve the typed first
                // audit error together with any later original-VFS refusal.
                let post = vfs.verify().map_err(JournalError::from);
                match (result, post) {
                    (Ok(value), Ok(())) => Ok(value),
                    (Err(first), Err(later)) => Err(std::io::Error::other(JournalError::Terminal {
                        first: Box::new(first), later: vec![later],
                    })),
                    (Err(error), _) | (_, Err(error)) => Err(std::io::Error::other(error)),
                }
            }).map_err(JournalError::from)
        });
        match result {
            Ok(value) => self.close_retaining().map(|()| value),
            Err(first) => {
                let mut failure = LinuxServiceJournalPreparationFailure {
                    first: Some(first), later: Vec::new(), original: self,
                    sqlite_failure: None, vfs_failure: None, actual_sql_vfs_closed: false,
                };
                failure.advance();
                Err(failure)
            }
        }
    }
    pub fn close_retaining(self) -> std::result::Result<(), LinuxServiceJournalPreparationFailure> {
        let mut terminal = LinuxServiceJournalPreparationFailure {
            first: None, later: Vec::new(), original: self,
            sqlite_failure: None, vfs_failure: None, actual_sql_vfs_closed: false,
        };
        terminal.advance();
        if terminal.first.is_none() && !terminal.has_retained_originals() { Ok(()) }
        else { Err(terminal) }
    }
}
impl Drop for LinuxServiceJournalPreparation {
    fn drop(&mut self) {
        if self.connection.is_some() || self.vfs.is_some() {
            // Never let field Drop unregister a VFS under an actual child or
            // run raw SQLite close without its original connection CloseLoan.
            let _ = Box::leak(Box::new((self.connection.take(), self.vfs.take(), self.construction.take())));
        }
    }
}
impl LinuxServiceJournalPreparationFailure {
    fn note(&mut self, error: JournalError) {
        if self.first.is_none() { self.first = Some(error); } else { self.later.push(error); }
    }
    pub fn first_error(&self) -> &JournalError { self.first.as_ref().expect("actual preparation failure") }
    pub fn later_errors(&self) -> &[JournalError] { &self.later }
    pub fn has_retained_originals(&self) -> bool {
        self.original.has_retained_originals()
            || self.sqlite_failure.as_ref().is_some_and(LinuxServiceSqliteOpenFailure::has_retained_originals)
            || self.vfs_failure.as_ref().is_some_and(LinuxMetadataVfsCloseFailure::has_retained_originals)
    }
    pub fn actual_metadata_sql_vfs_closed(&self) -> bool {
        self.actual_sql_vfs_closed
            || (!self.has_retained_originals()
                && self.original.connection.is_none()
                && self.original.vfs.is_none()
                && self.sqlite_failure.is_none()
                && self.vfs_failure.is_none())
    }
    fn check_root(&mut self) -> bool {
        if self.original.budget.remaining().is_zero() {
            self.note(std::io::Error::new(std::io::ErrorKind::TimedOut,
                "same registered preparation root exhausted; actual prefix retained").into());
            false
        } else { true }
    }
    fn advance(&mut self) {
        if !self.check_root() { return; }
        if let Some(Err(error))=self.original.construction.as_ref()
            .map(|fields|fields.service_original_operation_issuance.clear_checked()) {
            // The first operation error remains in this exact failure owner.
            // A permit cleanup refusal does not manufacture a SQL close proof.
            self.note(error);
        }
        self.original.construction.take();
        if let Some(failure) = self.sqlite_failure.take() {
            let (error, failure) = failure.close_remaining().into_error_pair();
            let retained = failure.has_retained_originals();
            self.note(error.into());
            if retained {
                self.sqlite_failure = Some(failure);
                return;
            }
            self.actual_sql_vfs_closed = true;
        }
        if let Some(connection) = &mut self.original.connection {
            let result = connection.tighten_root(self.original.budget)
                .and_then(|()| connection.close_original_in_place());
            let retained = connection.has_retained_originals();
            if let Err(error) = result { self.note(error.into()); }
            if retained { return; }
            self.original.connection.take();
        }
        if !self.check_root() { return; }
        if let Some(failure) = self.vfs_failure.take() {
            let (error, failure) = failure.close_remaining_with_budget(self.original.budget).into_error_pair();
            self.note(error.into());
            if failure.has_retained_originals() {
                self.vfs_failure = Some(failure);
            } else {
                self.actual_sql_vfs_closed = true;
            }
        } else if let Some(vfs) = self.original.vfs.take() {
            if let Err(failure) = vfs.close_original_retaining_with_budget(self.original.budget) {
                let (error, failure) = failure.into_error_pair();
                self.note(error.into());
                if failure.has_retained_originals() {
                    self.vfs_failure = Some(failure);
                } else {
                    self.actual_sql_vfs_closed = true;
                }
            } else {
                self.actual_sql_vfs_closed = true;
            }
        }
        if self.original.connection.is_none() && self.original.vfs.is_none()
            && self.sqlite_failure.is_none() && self.vfs_failure.is_none()
        {
            self.actual_sql_vfs_closed = true;
        }
    }
    pub fn close_remaining_with_budget(mut self, parent: LinuxStorageCloseBudget) -> Self {
        self.original.budget = self.original.budget.tighten(parent);
        self.advance(); self
    }
    pub fn into_error_pair(mut self) -> (JournalError, Self) {
        let first = self.first.take().expect("actual preparation first error");
        let later = std::mem::take(&mut self.later);
        let error = if later.is_empty() { first }
            else { JournalError::Terminal { first: Box::new(first), later } };
        let shared = std::sync::Arc::new(error);
        self.first = Some(JournalError::SharedOriginal(shared.clone()));
        (JournalError::SharedOriginal(shared), self)
    }
}
impl std::fmt::Debug for LinuxServiceJournalPreparationFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("LinuxServiceJournalPreparationFailure")
            .field("first", &self.first).field("later", &self.later)
            .field("has_retained_originals", &self.has_retained_originals()).finish()
    }
}
impl Journal {
    /// Registered service path only. Every returned SQLite original belongs to
    /// its one actual VFS registration. Legacy Journal APIs cannot borrow it.
    pub fn prepare_linux_service_sqlite_retaining(budget: &LinuxMetadataBudget, maximum: usize)
        -> std::result::Result<LinuxServiceJournalPreparation, LinuxServiceJournalPreparationFailure>
    {
        Self::prepare_linux_service_sqlite_inner(budget,maximum,None)
    }
    /// Bind the original explicit policy/device before configuring SQL. The
    /// acquired metadata budget remains native authority, never this path text.
    pub fn prepare_linux_service_storage_sqlite_retaining(budget:&LinuxMetadataBudget,
        config:&sync_extend_core_model::storage_node::StorageNodeConfig,device:&sync_extend_core_model::DeviceId)
        ->std::result::Result<LinuxServiceJournalPreparation,LinuxServiceJournalPreparationFailure>{
        Self::prepare_linux_service_sqlite_inner(budget,config.max_metadata_entries,Some((config.clone(),device.clone())))
    }
    fn prepare_linux_service_sqlite_inner(budget:&LinuxMetadataBudget,maximum:usize,
        binding:Option<(sync_extend_core_model::storage_node::StorageNodeConfig,sync_extend_core_model::DeviceId)>)
        ->std::result::Result<LinuxServiceJournalPreparation,LinuxServiceJournalPreparationFailure>{
        let root = match budget.service_root_budget() {
            Ok(root) => root,
            Err(error) => return Err(LinuxServiceJournalPreparationFailure {
                first: Some(error.into()), later: Vec::new(),
                original: LinuxServiceJournalPreparation::empty(LinuxStorageCloseBudget::compatibility()),
                sqlite_failure: None, vfs_failure: None, actual_sql_vfs_closed: false,
            }),
        };
        let mut stage = LinuxServiceJournalPreparationFailure { first: None, later: Vec::new(),
            original: LinuxServiceJournalPreparation::empty(root), sqlite_failure: None, vfs_failure: None,
            actual_sql_vfs_closed: false };
        // Fixed once, before any VFS/SQL configuration and retained on every
        // partial failure. There is no later rebind API.
        stage.original.binding=binding;
        let result = (|| -> Result<()> {
            if let Some((config,_))=&stage.original.binding{
                config.validate()?;
                if !budget.is_storage_only()||config.max_metadata_entries!=maximum{
                    return Err(JournalError::Invariant("storage metadata exact preparation scope differs"));
                }
            }
            crate::storage_policy::validate(maximum)?;
            budget.verify()?;
            let mut exclusion = crate::unix_schema076_exclusion::Schema076Exclusion::pre_open(
                budget.database_path(), None, None)?;
            let configured = (|| -> Result<()> {
                stage.original.vfs = Some(budget.register_vfs()?);
                let vfs = stage.original.vfs.as_mut().expect("same actual service VFS");
                if !vfs.is_service_registered() {
                    return Err(JournalError::Invariant("registered service VFS required"));
                }
                match vfs.open_service_connection() {
                    Ok(connection) => stage.original.connection = Some(connection),
                    Err(failure) => {
                        let (error, failure) = failure.into_error_pair();
                        stage.sqlite_failure = Some(failure);
                        return Err(error.into());
                    }
                }
                let connection = stage.original.connection.as_mut().expect("same actual service SQLite");
                connection.with_work_io(|raw| {
                    (|| -> Result<()> {
                        exclusion.complete_after_open(raw)?;
                        raw.pragma_update(None, "temp_store", "MEMORY")?;
                        raw.pragma_update(None, "mmap_size", 0)?;
                        raw.pragma_update(None, "cache_size", -4096)?;
                        if budget.is_storage_only() {
                            raw.pragma_update(None, "cache_spill", false)?;
                            raw.pragma_update(None, "auto_vacuum", 0)?;
                        }
                        Ok(())
                    })().map_err(std::io::Error::other)
                })?;
                stage.original.vfs.as_ref().expect("same retained service VFS").verify()?;
                let vfs = &mut stage.original.vfs;
                let construct = connection.with_work_loan(|view| {
                    Self::initialize_connection_fields(budget.database_path(), maximum, view, vfs, false)
                        .map_err(std::io::Error::other)
                })?;
                stage.original.construction = Some(construct);
                Ok(())
            })();
            exclusion.finish(configured)
        })();
        match result {
            Ok(()) => {
                let mut prepared = LinuxServiceJournalPreparation::empty(root);
                std::mem::swap(&mut prepared, &mut stage.original);
                Ok(prepared)
            }
            Err(error) => { stage.note(error); Err(stage) }
        }
    }
}
