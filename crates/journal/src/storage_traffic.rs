//! Storage-role traffic is an independent bounded durable ledger, with no worktree mutation.
mod guard;
mod capture;
mod issuance;
mod project;
mod restore;
mod image;
mod reference;
pub use reference::StorageCoverageReferenceRecord;
pub use image::VerifiedStorageTrafficImage;
pub use capture::StorageTrafficCapture;
#[cfg(target_os = "linux")]
mod acquire;

use crate::{JournalError, Result};
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use rusqlite::Connection;
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use sync_extend_core_model::{storage_node::StorageNodeConfig, ContentId, DeviceId};
use sync_extend_transport::{ForwardedPageEnvelope, ForwardedSnapshotEnvelope};

type TrafficPermit = (String, String, String, u64, u64);
#[cfg(any(target_os = "linux", target_os = "android"))]
type LedgerConnection = sync_extend_platform_fs::UnixSqliteLedgerConnection;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
type LedgerConnection = Connection;

pub struct StorageTrafficLedger {
    connection: LedgerConnection,
    gate: Arc<Mutex<Option<TrafficPermit>>>,
    page_gate: Arc<Mutex<Option<(String, String, u64)>>>,
    reference_gate: reference::ReferenceGate,
    path: PathBuf,
    file: File,
    max_file_bytes: u64,
    query_budget: guard::QueryBudget,
    #[cfg(windows)]
    parents: Vec<(PathBuf, sync_extend_platform_fs::LockedDirectory)>,
    #[cfg(windows)]
    readonly_files: Vec<(PathBuf, sync_extend_platform_fs::GuardedReadFile)>,
    #[cfg(windows)]
    absent_sidecars: Vec<PathBuf>,
}

#[cfg(target_os = "linux")]
pub struct StorageTrafficLedgerClosed {
    ledger: sync_extend_platform_fs::UnixSqliteLedgerClosed,
    duplicate: sync_extend_platform_fs::LinuxStorageOutsideFileClosed,
}

#[cfg(target_os = "linux")]
impl StorageTrafficLedgerClosed {
    pub fn original(&self) -> &sync_extend_platform_fs::UnixSqliteLedgerObservation {
        self.ledger.original()
    }

    pub fn original_duplicate_identity(&self) -> sync_extend_platform_fs::UnixFileKey {
        self.duplicate.identity()
    }
}

#[cfg(target_os = "linux")]
pub struct StorageTrafficLedgerCloseFailure {
    budget:sync_extend_platform_fs::LinuxStorageCloseBudget,
    first: Option<JournalError>,
    later: Vec<JournalError>,
    connection: Option<LedgerConnection>,
    file: Option<File>,
    max_file_bytes: u64,
    ledger_failure: Option<sync_extend_platform_fs::UnixSqliteLedgerCloseFailure>,
    ledger_acquisition: Option<sync_extend_platform_fs::UnixSqliteLedgerOpenFailure>,
    ledger_closed: Option<sync_extend_platform_fs::UnixSqliteLedgerClosed>,
    duplicate_closed: Option<sync_extend_platform_fs::LinuxStorageOutsideFileClosed>,
    native_failure: Option<sync_extend_platform_fs::UnixOriginalResourceCloseFailure>,
}
#[cfg(target_os = "linux")]
impl std::fmt::Debug for StorageTrafficLedgerCloseFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("StorageTrafficLedgerCloseFailure")
            .field("first", &self.first)
            .field("later", &self.later)
            .field("ledger_failure", &self.ledger_failure)
            .field("has_retained_originals", &self.has_retained_originals())
            .finish()
    }
}
#[cfg(target_os = "linux")]
impl StorageTrafficLedgerCloseFailure {
    fn note(&mut self, error: JournalError) {
        if self.first.is_none() {
            self.first = Some(error);
        } else {
            self.later.push(error);
        }
    }
    fn allowed(&mut self)->bool {
        if self.budget.remaining().is_zero(){self.note(std::io::Error::new(std::io::ErrorKind::TimedOut,
            "Storage traffic original parent close deadline exhausted").into());false}else{true}
    }
    fn advance(&mut self) {
        use std::os::unix::fs::MetadataExt;
        if !self.allowed()||self.native_failure.is_some(){return;}
        if let Some(failure)=self.ledger_acquisition.take(){
            let(error,failure)=failure.close_remaining_with_budget(self.budget).into_error_pair();self.note(error.into());
            let retained=failure.has_retained_originals();self.ledger_acquisition=Some(failure);if retained{return}
        }
        if !self.allowed(){return;}
        if let Some(failure) = self.ledger_failure.take() {
            let (error, mut failure) = failure.close_remaining_with_budget(self.budget).into_error_pair();
            let retained = failure.has_retained_originals();
            if !retained && self.ledger_closed.is_none() {
                self.ledger_closed = failure.take_actual_closed_prefix();
            }
            self.note(error.into());
            self.ledger_failure = Some(failure);
            if retained {
                return;
            }
        } else if let Some(connection) = self.connection.take() {
            match connection.close_retaining_with_budget(self.budget) {
                Ok(closed) => self.ledger_closed = Some(closed),
                Err(failure) => {
                    let (error, mut failure) = failure.into_error_pair();
                    let retained = failure.has_retained_originals();
                    if !retained && self.ledger_closed.is_none() {
                        self.ledger_closed = failure.take_actual_closed_prefix();
                    }
                    self.note(error.into());
                    self.ledger_failure = Some(failure);
                    if retained {
                        return;
                    }
                }
            }
        }
        if !self.allowed(){return;}
        if let Some(file) = self.file.take() {
            let expected = match file.metadata() {
                Ok(metadata) => sync_extend_platform_fs::UnixFileKey {
                    device: metadata.dev(),
                    inode: metadata.ino(),
                },
                Err(error) => {
                    self.note(error.into());
                    self.file = Some(file);
                    return;
                }
            };
            if !self.allowed() { self.file=Some(file); return; }
            match sync_extend_platform_fs::LinuxStorageCasCoordination::close_outside_regular_file_retaining(
                file, expected, self.max_file_bytes,
            ) {
                Ok(closed) => self.duplicate_closed = Some(closed),
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    self.note(error.into()); self.native_failure = Some(failure);
                }
            }
        }
    }
    pub fn first_error(&self) -> &JournalError {
        self.first.as_ref().expect("traffic close first error")
    }
    pub fn later_errors(&self) -> &[JournalError] {
        &self.later
    }
    pub fn ledger_failure(&self) -> Option<&sync_extend_platform_fs::UnixSqliteLedgerCloseFailure> {
        self.ledger_failure.as_ref()
    }
    pub fn ledger_acquisition_failure(&self)->Option<&sync_extend_platform_fs::UnixSqliteLedgerOpenFailure>{self.ledger_acquisition.as_ref()}
    pub fn native_failure(
        &self,
    ) -> Option<&sync_extend_platform_fs::UnixOriginalResourceCloseFailure> {
        self.native_failure.as_ref()
    }
    pub fn has_retained_originals(&self) -> bool {
        self.connection.is_some()
            || self.file.is_some()
            || self.ledger_acquisition.as_ref().is_some_and(sync_extend_platform_fs::UnixSqliteLedgerOpenFailure::has_retained_originals)
            || self.ledger_failure.as_ref().is_some_and(
                sync_extend_platform_fs::UnixSqliteLedgerCloseFailure::has_retained_originals,
            )
    }
    /// Actual child/duplicate resource closure may complete after an earlier
    /// refusal. Taking its prefix does not erase or promote this failure.
    pub fn take_actual_closed_prefix(&mut self) -> Option<StorageTrafficLedgerClosed> {
        if self.has_retained_originals()
            || self.ledger_closed.is_none()
            || self.duplicate_closed.is_none()
        {
            return None;
        }
        Some(StorageTrafficLedgerClosed {
            ledger: self.ledger_closed.take().expect("actual ledger prefix"),
            duplicate: self
                .duplicate_closed
                .take()
                .expect("actual duplicate prefix"),
        })
    }
    pub fn close_remaining_with_budget(mut self,parent:sync_extend_platform_fs::LinuxStorageCloseBudget)->Self {
        self.budget=self.budget.tighten(parent);self.advance();self
    }
    pub fn close_remaining(mut self) -> Self {
        self.advance();
        self
    }
    pub fn into_error_pair(mut self) -> (JournalError, Self) {
        let first = self.first.take().expect("traffic close first error");
        let later = std::mem::take(&mut self.later);
        let error = if later.is_empty() {
            first
        } else {
            JournalError::Terminal {
                first: Box::new(first),
                later,
            }
        };
        let shared = Arc::new(error);
        self.first = Some(JournalError::SharedOriginal(Arc::clone(&shared)));
        (JournalError::SharedOriginal(shared), self)
    }
    pub fn retain_and_report(self) -> JournalError {
        let (reported, retained) = self.into_error_pair();
        let _ = Box::leak(Box::new(retained));
        reported
    }
}
#[cfg(target_os = "linux")]
impl Drop for StorageTrafficLedgerCloseFailure {
    fn drop(&mut self) {
        if self.connection.is_some() || self.file.is_some() {
            let _ = Box::leak(Box::new((self.connection.take(), self.file.take())));
        }
    }
}

fn sql_nonnegative(value: i64, index: usize) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}

impl StorageTrafficLedger {
    /// Every retained writable traffic class has the same enforced future cap.
    /// This is capacity arithmetic, never a VFS, namespace or file authority.
    pub fn control_file_capacities(config: &StorageNodeConfig) -> Result<[(&'static str, u64); 3]> {
        config.validate()?;
        let maximum = guard::max_file_bytes(config)?;
        Ok([
            ("storage_traffic_main", maximum),
            ("storage_traffic_wal", maximum),
            ("storage_traffic_rollback_journal", maximum),
        ])
    }

    #[cfg(target_os = "linux")]
    pub fn linux_descriptor_inventory(
        &self,
    ) -> Result<sync_extend_platform_fs::UnixSqliteLedgerObservation> {
        self.connection.descriptor_inventory().map_err(Into::into)
    }

    /// Preserve the same SQLite/VFS child and duplicate main if any close
    /// refuses. A busy child cannot release the parent's shared flock.
    #[cfg(target_os = "linux")]
    pub fn close_linux_original_retaining(
        self,
        config: &StorageNodeConfig,
        device: &DeviceId,
    ) -> std::result::Result<StorageTrafficLedgerClosed, StorageTrafficLedgerCloseFailure> {
        self.close_linux_original_retaining_with_budget(config,device,sync_extend_platform_fs::LinuxStorageCloseBudget::compatibility())
    }
    #[cfg(target_os="linux")]
    pub fn close_linux_original_retaining_with_budget(self,config:&StorageNodeConfig,device:&DeviceId,
        budget:sync_extend_platform_fs::LinuxStorageCloseBudget,
    )->std::result::Result<StorageTrafficLedgerClosed,StorageTrafficLedgerCloseFailure> {
        let first=crate::JournalBackupImage::with_original_inspection_deadline(
            budget.deadline(),||->Result<_>{
                if budget.remaining().is_zero(){return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"Storage traffic deadline before close audit").into());}
                self.audit(config,device)
            }).err();
        let Self {
            connection,
            file,
            max_file_bytes,
            ..
        } = self;
        let mut terminal = StorageTrafficLedgerCloseFailure {
            budget,first,
            later: Vec::new(),
            connection: Some(connection),
            file: Some(file),
            max_file_bytes,
            ledger_failure: None,
            ledger_acquisition: None,
            ledger_closed: None,
            duplicate_closed: None,
            native_failure: None,
        };
        terminal.advance();
        if terminal.first.is_none(){terminal.allowed();}
        if terminal.first.is_none() {
            return Ok(StorageTrafficLedgerClosed {
                ledger: terminal
                    .ledger_closed
                    .take()
                    .expect("actual original traffic ledger close"),
                duplicate: terminal
                    .duplicate_closed
                    .take()
                    .expect("actual duplicate main close"),
            });
        }
        Err(terminal)
    }

    #[cfg(target_os = "linux")]
    pub fn close_linux_original(
        self,
        config: &StorageNodeConfig,
        device: &DeviceId,
    ) -> Result<StorageTrafficLedgerClosed> {
        self.close_linux_original_retaining(config, device)
            .map_err(StorageTrafficLedgerCloseFailure::retain_and_report)
    }

    pub fn open(
        path: &Path,
        config: &StorageNodeConfig,
        device: &DeviceId,
        create: bool,
    ) -> Result<Self> {
        Self::open_inner(path, config, device, create, false)
    }

    /// Linux and Android observe a closed main through retained O_NOATIME descriptors.
    /// Active writers, WAL recovery and SHM are refused without advancing state.
    /// Other platforms return unsupported before any ledger I/O.
    pub fn read_charged_bytes(
        path: &Path,
        config: &StorageNodeConfig,
        device: &DeviceId,
    ) -> Result<u64> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            Self::open_inner(path, config, device, false, true)?.charged_bytes(config, device)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (path, config, device);
            Err(JournalError::Invariant(
                "storage traffic zero-effect status requires retained Unix no-atime descriptors",
            ))
        }
    }

    fn open_inner(path:&Path,config:&StorageNodeConfig,device:&DeviceId,create:bool,read_only:bool)->Result<Self>{
        config.validate()?;
        guard::require_path(path,config,create,read_only)?;
        let mut native=Some(guard::open_native(path,config,create,read_only)?);
        let result=Self::configure_native(path,config,device,create,read_only,&mut native)?;
        result.audit(config,device)?;Ok(result)
    }
    fn configure_native(path:&Path,config:&StorageNodeConfig,device:&DeviceId,create:bool,read_only:bool,
        native:&mut Option<guard::NativeTrafficFiles>)->Result<Self>{
        let connection = &mut native.as_mut().expect("same acquired traffic originals").connection;
        let query_budget = guard::configure_limits(&mut *connection, config, read_only)?;
        let (gate, page_gate) = issuance::install(connection)?;
        let reference_gate = reference::install(connection)?;
        if create {
            let tx = connection.unchecked_transaction()?;
            tx.execute_batch(journal_sql!("storage-traffic-schema.sql"))?;
            tx.execute(
                "INSERT INTO owner VALUES(?1,?2,?3,?4,?5)",
                params![
                    config.space_id.as_str(),
                    device.as_str(),
                    config.fingerprint()?.as_str(),
                    crate::sql_integer(config.max_traffic_bytes)?,
                    crate::sql_integer(config.expires_at_ms)?
                ],
            )?;
            tx.commit()?;
        }
        let max_file_bytes = guard::max_file_bytes(config)?;
        let native = native.take().expect("configured original traffic files");
        let result = Self {
            connection: native.connection,
            gate,
            page_gate,
            reference_gate,
            path: path.to_path_buf(),
            file: native.file,
            max_file_bytes,
            query_budget,
            #[cfg(windows)]
            parents: native.parents,
            #[cfg(windows)]
            readonly_files: native.readonly_files,
            #[cfg(windows)]
            absent_sidecars: native.absent_sidecars,
        };
        Ok(result)
    }

    fn audit(&self, config: &StorageNodeConfig, device: &DeviceId) -> Result<(u64, usize)> {
        image::TrafficRead::native(self).audit(config, device)
    }

    fn verify_file(file: &File, path: &Path, max_bytes: u64) -> Result<()> {
        let slot = std::fs::symlink_metadata(path)?;
        let held = file.metadata()?;
        if !slot.is_file()
            || !held.is_file()
            || slot.file_type().is_symlink()
            || held.len() > max_bytes
        {
            return Err(JournalError::Invariant("storage ledger slot differs"));
        }
        #[cfg(windows)]
        if !sync_extend_platform_fs::regular_file_matches_path(file, path)? {
            return Err(JournalError::Invariant(
                "storage ledger native slot differs",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if slot.dev() != held.dev()
                || slot.ino() != held.ino()
                || held.nlink() != 1
                || held.mode() & 0o077 != 0
                || slot.len() != held.len()
            {
                return Err(JournalError::Invariant(
                    "storage ledger inode/privacy differs",
                ));
            }
        }
        Ok(())
    }

    /// Charge before content I/O; failures retain charges and cannot reset budget on restart.
    /// Exact immutable-chunk retry is idempotent, so this is a logical delivery quota.
    // Keep policy, owner, request, object, direction, charge and time explicit at admission.
    #[allow(clippy::too_many_arguments)]
    pub fn charge(
        &self,
        config: &StorageNodeConfig,
        device: &DeviceId,
        request: &ContentId,
        chunk: &ContentId,
        direction: &str,
        bytes: u64,
        at: u64,
    ) -> Result<()> {
        config.validate()?;
        if !config.enabled
            || !matches!(direction, "ingress" | "egress")
            || (direction == "ingress" && at >= config.expires_at_ms)
            || bytes > config.max_request_bytes
        {
            return Err(JournalError::Invariant(
                "storage traffic expired/invalid charge",
            ));
        }
        let tx =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let (before, count) = self.audit(config, device)?;
        let old: Option<u64> = tx
            .query_row(
                "SELECT bytes FROM traffic WHERE request=?1 AND content=?2 AND direction=?3",
                params![request.as_str(), chunk.as_str(), direction],
                |row| sql_nonnegative(row.get::<_, i64>(0)?, 0),
            )
            .optional()?;
        if let Some(old) = old {
            if old != bytes {
                return Err(JournalError::Invariant("traffic retry charge differs"));
            }
            tx.commit()?;
            return Ok(());
        }
        if count >= config.max_metadata_entries
            || before
                .checked_add(bytes)
                .is_none_or(|sum| sum > config.max_traffic_bytes)
        {
            return Err(JournalError::Invariant("storage traffic quota exhausted"));
        }
        *self
            .gate
            .lock()
            .map_err(|_| JournalError::Invariant("storage traffic gate poisoned"))? = Some((
            request.to_string(),
            chunk.to_string(),
            direction.to_owned(),
            bytes,
            at,
        ));
        let outcome = tx.execute(
            "INSERT INTO traffic VALUES(?1,?2,?3,?4,?5)",
            params![
                request.as_str(),
                chunk.as_str(),
                direction,
                crate::sql_integer(bytes)?,
                crate::sql_integer(at)?
            ],
        );
        *self
            .gate
            .lock()
            .map_err(|_| JournalError::Invariant("storage traffic gate poisoned"))? = None;
        if outcome? != 1 {
            return Err(JournalError::Invariant("storage traffic exact insert"));
        }
        let (after, rows) = self.audit(config, device)?;
        if after != before + bytes || rows != count + 1 {
            return Err(JournalError::Invariant(
                "storage traffic exact postwrite receipt",
            ));
        }
        tx.commit()?;
        Ok(())
    }

    pub fn charged_bytes(&self, config: &StorageNodeConfig, device: &DeviceId) -> Result<u64> {
        self.audit(config, device).map(|(bytes, _)| bytes)
    }

    /// Retain the signed restart envelope before Journal receive or content I/O.
    pub fn retain_page(
        &self,
        config: &StorageNodeConfig,
        device: &DeviceId,
        envelope: &ForwardedPageEnvelope,
        at: u64,
    ) -> Result<ContentId> {
        config.admits(
            &envelope.origin.device_id,
            &envelope.forwarder.device_id,
            at,
        )?;
        Self::approved_envelope(config, device, envelope)?;
        let id = envelope
            .signed_page
            .page
            .storage_id()
            .map_err(|_| JournalError::Invariant("storage page stable identity"))?;
        let json = serde_json::to_string(envelope)?;
        if json.len() > 2 * 1024 * 1024 {
            return Err(JournalError::Invariant("storage page envelope bytes"));
        }
        let digest = ContentId::hash(json.as_bytes());
        let tx =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        self.audit(config, device)?;
        let old: Option<String> = tx
            .query_row(
                "SELECT envelope FROM pages WHERE storage_id=?1",
                [id.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(old) = old {
            let prior: ForwardedPageEnvelope = serde_json::from_str(&old)?;
            // A new channel envelope must preserve the exact independently signed page.
            if prior
                .signed_page
                .page
                .storage_id()
                .map_err(|_| JournalError::Invariant("storage prior page identity"))?
                != id
                || prior.signed_page.page.operations != envelope.signed_page.page.operations
                || prior.origin.public_key != envelope.origin.public_key
                || prior.receiver.public_key != envelope.receiver.public_key
            {
                return Err(JournalError::Invariant("storage page collision"));
            }
            tx.commit()?;
            return Ok(id);
        }
        let (_, count) = self.audit(config, device)?;
        let bytes: u64 = tx.query_row(
            "SELECT COALESCE(SUM(length(CAST(envelope AS BLOB))),0) FROM
             (SELECT envelope FROM pages UNION ALL SELECT envelope FROM snapshots)",
            [],
            |row| sql_nonnegative(row.get::<_, i64>(0)?, 0),
        )?;
        if count >= config.max_metadata_entries
            || bytes
                .checked_add(json.len() as u64)
                .is_none_or(|sum| sum > config.max_metadata_entries as u64 * 1024)
        {
            return Err(JournalError::Invariant(
                "storage durable page metadata quota",
            ));
        }
        *self
            .page_gate
            .lock()
            .map_err(|_| JournalError::Invariant("storage page gate poisoned"))? =
            Some((id.to_string(), digest.to_string(), at));
        let outcome = tx.execute(
            "INSERT INTO pages VALUES(?1,?2,?3,?4)",
            params![id.as_str(), json, digest.as_str(), crate::sql_integer(at)?],
        );
        *self
            .page_gate
            .lock()
            .map_err(|_| JournalError::Invariant("storage page gate poisoned"))? = None;
        if outcome? != 1 {
            return Err(JournalError::Invariant("storage durable page exact insert"));
        }
        self.audit(config, device)?;
        tx.commit()?;
        Ok(id)
    }

    fn approved_envelope(
        config: &StorageNodeConfig,
        device: &DeviceId,
        envelope: &ForwardedPageEnvelope,
    ) -> Result<()> {
        envelope
            .validate()
            .map_err(|_| JournalError::Invariant("storage retained page signature"))?;
        let public = |bytes: &[u8; 32]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        if envelope.origin.space_id != config.space_id
            || &envelope.receiver.device_id != device
            || config
                .approved_origins
                .get(&envelope.origin.device_id)
                .map(ContentId::as_str)
                != Some(public(&envelope.origin.public_key).as_str())
            || config
                .approved_forwarders
                .get(&envelope.forwarder.device_id)
                .map(ContentId::as_str)
                != Some(public(&envelope.forwarder.public_key).as_str())
        {
            return Err(JournalError::Invariant(
                "storage retained page independent approval",
            ));
        }
        Ok(())
    }

    pub fn pages(
        &self,
        config: &StorageNodeConfig,
        device: &DeviceId,
    ) -> Result<Vec<ForwardedPageEnvelope>> {
        self.begin_query(config, device)?;
        self.pages_inner(config, device)
    }

    fn pages_inner(
        &self,
        config: &StorageNodeConfig,
        device: &DeviceId,
    ) -> Result<Vec<ForwardedPageEnvelope>> {
        image::TrafficRead::native(self).pages_inner(config, device)
    }

    /// Immutable last-reported manifests retain origin signatures independently of forwarder.
    pub fn retain_snapshot(
        &self,
        config: &StorageNodeConfig,
        device: &DeviceId,
        envelope: &ForwardedSnapshotEnvelope,
        at: u64,
    ) -> Result<ContentId> {
        config.admits(
            &envelope.origin.device_id,
            &envelope.forwarder.device_id,
            at,
        )?;
        Self::approved_snapshot(config, device, envelope)?;
        let id = envelope
            .report_id()
            .map_err(|_| JournalError::Invariant("storage snapshot durable identity"))?;
        let json = serde_json::to_string(envelope)?;
        if json.len() > 8 * 1024 * 1024 + 128 * 1024 {
            return Err(JournalError::Invariant("storage snapshot metadata bytes"));
        }
        let digest = ContentId::hash(json.as_bytes());
        let tx =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let (_, count) = self.audit(config, device)?;
        let old: Option<String> = tx
            .query_row(
                "SELECT envelope FROM snapshots WHERE storage_id=?1",
                [id.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(old) = old {
            let prior: ForwardedSnapshotEnvelope = serde_json::from_str(&old)?;
            if prior.signed_report != envelope.signed_report {
                return Err(JournalError::Invariant(
                    "storage snapshot identity collision",
                ));
            }
            tx.commit()?;
            return Ok(id);
        }
        let bytes: u64 = tx.query_row(
            "SELECT COALESCE(SUM(length(CAST(envelope AS BLOB))),0) FROM
             (SELECT envelope FROM pages UNION ALL SELECT envelope FROM snapshots)",
            [],
            |row| sql_nonnegative(row.get::<_, i64>(0)?, 0),
        )?;
        if count >= config.max_metadata_entries
            || bytes
                .checked_add(json.len() as u64)
                .is_none_or(|sum| sum > config.max_metadata_entries as u64 * 1024)
        {
            return Err(JournalError::Invariant(
                "storage snapshot aggregate metadata quota",
            ));
        }
        *self
            .page_gate
            .lock()
            .map_err(|_| JournalError::Invariant("storage snapshot gate poisoned"))? =
            Some((id.to_string(), digest.to_string(), at));
        let outcome = tx.execute(
            "INSERT INTO snapshots VALUES(?1,?2,?3,?4)",
            params![id.as_str(), json, digest.as_str(), crate::sql_integer(at)?],
        );
        *self
            .page_gate
            .lock()
            .map_err(|_| JournalError::Invariant("storage snapshot gate poisoned"))? = None;
        if outcome? != 1 {
            return Err(JournalError::Invariant("storage snapshot exact insert"));
        }
        self.audit(config, device)?;
        tx.commit()?;
        Ok(id)
    }

    fn approved_snapshot(
        config: &StorageNodeConfig,
        device: &DeviceId,
        envelope: &ForwardedSnapshotEnvelope,
    ) -> Result<()> {
        envelope
            .verify(
                &envelope.origin,
                &envelope.forwarder,
                &envelope.receiver,
                &envelope.channel_binding,
            )
            .map_err(|_| JournalError::Invariant("storage retained snapshot signatures"))?;
        let public = |key: &[u8; 32]| {
            key.iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        if envelope.origin.space_id != config.space_id
            || &envelope.receiver.device_id != device
            || config
                .approved_origins
                .get(&envelope.origin.device_id)
                .map(ContentId::as_str)
                != Some(public(&envelope.origin.public_key).as_str())
            || config
                .approved_forwarders
                .get(&envelope.forwarder.device_id)
                .map(ContentId::as_str)
                != Some(public(&envelope.forwarder.public_key).as_str())
        {
            return Err(JournalError::Invariant(
                "storage snapshot independent approval",
            ));
        }
        Ok(())
    }

    pub fn snapshots(
        &self,
        config: &StorageNodeConfig,
        device: &DeviceId,
    ) -> Result<Vec<ForwardedSnapshotEnvelope>> {
        self.begin_query(config, device)?;
        self.snapshots_inner(config, device)
    }

    fn snapshots_inner(
        &self,
        config: &StorageNodeConfig,
        device: &DeviceId,
    ) -> Result<Vec<ForwardedSnapshotEnvelope>> {
        image::TrafficRead::native(self).snapshots_inner(config, device)
    }
}
