//! Storage v2 payload access through the acquired original image FDs only.
//! Ordinary/v1 CAS and every retired native boundary keep their original scope.
mod acquire;
pub(super) use acquire::StorageCasAcquireFailure;
use crate::{LinuxStorageOwner, ReconcileError};
use std::{
    io,
    path::Path,
    sync::{Arc, Mutex},
};
use sync_extend_cas::{Cas, CasError, CasSessionGuard, Result, MAX_CHUNK};
use sync_extend_core_model::{ChunkRef, ContentId, FileManifest};
use sync_extend_journal::{CasAccessGuard, Journal};
use sync_extend_platform_fs::{
    LinuxStorageCasDirectoryGuard, LinuxStorageCasFileGuard, LinuxStorageCasFileObservation,
    LinuxStorageCasInventory,
};

pub(super) enum StorageCas {
    Ordinary(OrdinaryStorageCas),
    Inside(LinuxManagedStorageCas),
}

pub(super) struct StorageCasSessionGuard {
    _ordinary: Option<CasSessionGuard>,
    _inside: Option<LinuxStorageCasSessionGuard>,
}

pub(super) struct OrdinaryStorageCas {
    cas: Cas,
    access: Arc<Mutex<Option<Journal>>>,
    session: Arc<Mutex<Option<Journal>>>,
    close_tracker: sync_extend_journal::LinuxCasAccessCloseTracker,
}

impl StorageCas {
    pub(super) fn ordinary(
        data_dir: &Path,
        budget: Option<&sync_extend_platform_fs::LinuxMetadataBudget>,
        maximum: usize,
    ) -> crate::Result<Self> {
        let open = || match budget {
            Some(budget) => Journal::open_with_linux_metadata_budget(budget, maximum),
            None => Journal::open(&data_dir.join("journal.sqlite")),
        };
        let access_journal = open()?;
        let session_journal = match open() {
            Ok(journal) => journal,
            Err(error) => {
                let first = ReconcileError::from(error);
                return match access_journal.close_storage_cas_callback_retaining() {
                    Ok(_) => Err(first),
                    Err(failure) => Err(ReconcileError::Terminal {
                        first: Box::new(first),
                        later: vec![failure.retain_and_report().into()],
                    }),
                };
            }
        };
        let access = Arc::new(Mutex::new(Some(access_journal)));
        let session = Arc::new(Mutex::new(Some(session_journal)));
        let access_callback = Arc::clone(&access);
        let session_callback = Arc::clone(&session);
        let close_tracker = sync_extend_journal::LinuxCasAccessCloseTracker::new();
        let access_close_tracker = close_tracker.clone();
        let session_close_tracker = close_tracker.clone();
        let cas = Cas::open_session_coordinated(
            &data_dir.join("cas"),
            move |id| {
                let original = access_callback
                    .lock()
                    .map_err(|_| "original CAS access mutex poisoned".to_string())?;
                original
                    .as_ref()
                    .ok_or_else(|| "original CAS access callback closed".to_string())?
                    .acquire_cas_access(id)
                    .and_then(|mut guard| {
                        guard.track_linux_storage_close(&access_close_tracker)?;
                        Ok(guard)
                    })
                    .map(|guard| -> Box<dyn Send> { Box::new(guard) })
                    .map_err(|error| error.to_string())
            },
            move || {
                let original = session_callback
                    .lock()
                    .map_err(|_| "original CAS session mutex poisoned".to_string())?;
                original
                    .as_ref()
                    .ok_or_else(|| "original CAS session callback closed".to_string())?
                    .acquire_cas_session()
                    .and_then(|mut guard| {
                        guard.track_linux_storage_close(&session_close_tracker)?;
                        Ok(guard)
                    })
                    .map(|guard| -> Box<dyn Send> {
                        Box::new(crate::SessionGuard { _guard: guard })
                    })
                    .map_err(|error| error.to_string())
            },
        );
        let cas = match cas {
            Ok(cas) => cas,
            Err(error) => {
                let mut later = Vec::new();
                for slot in [&access, &session] {
                    if let Some(journal) = slot
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .take()
                    {
                        if let Err(failure) = journal.close_storage_cas_callback_retaining() {
                            later.push(failure.retain_and_report().into());
                        }
                    }
                }
                return Err(ReconcileError::Terminal {
                    first: Box::new(error.into()),
                    later,
                });
            }
        };
        Ok(Self::Ordinary(OrdinaryStorageCas {
            cas,
            access,
            session,
            close_tracker,
        }))
    }
    pub(super) fn retirement_owner_observation(
        &self,
    ) -> crate::Result<crate::LinuxStorageOwnerObservation> {
        match self {
            Self::Inside(cas) => cas.owner.observation(),
            Self::Ordinary(_) => Err(ReconcileError::Invariant(
                "Unix retirement requires an acquired original v2 inside-image owner",
            )),
        }
    }

    pub(super) fn inspect_retirement_original(
        &self,
        exclusive: &sync_extend_platform_fs::LinuxStorageCasExclusiveCoordination<'_>,
        reference: &ChunkRef,
    ) -> crate::Result<sync_extend_platform_fs::LinuxStorageCasRetirementInspection> {
        match self {
            Self::Ordinary(_) => Err(ReconcileError::Invariant(
                "ordinary/v1 storage cannot inspect an original inside-image payload",
            )),
            Self::Inside(cas) => {
                cas.verify_owner()?;
                let original = cas
                    .owner
                    .inside_cas()?
                    .inspect_retirement_original(
                        exclusive,
                        reference.content_id.as_str(),
                        u64::from(reference.length),
                    )
                    .map_err(|error| cas.actual_io(error))?;
                cas.verify_owner()?;
                Ok(original)
            }
        }
    }


    pub(super) fn inspect_retirement_original_retaining(
        &self,exclusive:&sync_extend_platform_fs::LinuxStorageCasExclusiveCoordination<'_>,reference:&ChunkRef,
        retained:&mut Vec<sync_extend_platform_fs::LinuxStorageRetirementCustodyFailure>,
    )->crate::Result<sync_extend_platform_fs::LinuxStorageCasRetirementInspection>{
        match self {
            Self::Ordinary(_)=>Err(ReconcileError::Invariant("ordinary/v1 storage cannot inspect an original inside-image payload")),
            Self::Inside(cas)=>{
                cas.verify_owner()?;
                let original=match cas.owner.inside_cas()?.inspect_retirement_original_retaining(exclusive,reference.content_id.as_str(),u64::from(reference.length)){
                    Ok(original)=>original,
                    Err(failure)=>{let(error,failure)=failure.into_error_pair();retained.push(failure);return Err(cas.actual_io(error).into());}
                };
                if let Err(error)=cas.verify_owner(){
                    // Preserve actual CAS first error while the original inspection
                    // remains in the opaque carrier. No substitute diagnostic is created.
                    retained.push(original.retain_retirement_inspection());
                    return Err(error.into());
                }
                Ok(original)
            }
        }
    }
    pub(super) fn retirement_failure(&self, error: &impl std::fmt::Display) {
        if let Self::Inside(cas) = self {
            cas.owner.poison_inside_cas(error);
        }
    }

    pub(super) fn inside(owner: Arc<LinuxStorageOwner>) -> crate::Result<Self> {
        if !owner.has_inside_cas() {
            return Err(ReconcileError::Invariant(
                "actual v2 inside-image owner required for storage CAS",
            ));
        }
        owner.verify()?;
        let access_journal = owner.open_journal()?;
        let session_journal = match owner.open_journal() {
            Ok(journal) => journal,
            Err(error) => {
                return match access_journal.close_linux_storage_cas_coordination_retaining() {
                    Ok(_) => Err(error),
                    Err(failure) => Err(ReconcileError::Terminal {
                        first: Box::new(error),
                        later: vec![failure.retain_and_report().into()],
                    }),
                }
            }
        };
        Ok(Self::Inside(LinuxManagedStorageCas {
            access_journal: Some(access_journal),
            session_journal: Some(session_journal),
            owner,
        }))
    }

    pub(super) fn read(&self, reference: &ChunkRef) -> Result<Vec<u8>> {
        match self {
            Self::Ordinary(cas) => combine(
                cas.cas.read(reference),
                ordinary_operation_close(&cas.close_tracker),
            ),
            Self::Inside(cas) => cas.read(reference),
        }
    }

    pub(super) fn put(&self, bytes: &[u8]) -> Result<ChunkRef> {
        match self {
            Self::Ordinary(cas) => combine(
                cas.cas.put(bytes),
                ordinary_operation_close(&cas.close_tracker),
            ),
            Self::Inside(cas) => cas.put(bytes),
        }
    }

    pub(super) fn finish_reserved_chunk_ingest(
        &self,
        ingested: crate::Result<(CasAccessGuard, ())>,
    ) -> crate::Result<()> {
        match self {
            Self::Ordinary(_) => {
                let (guard, ()) = ingested?;
                guard.close_storage_access().map_err(Into::into)
            }
            Self::Inside(cas) => {
                let (guard, ()) = match ingested {
                    Ok(ingested) => ingested,
                    Err(error) => {
                        // A whole-budget refusal before the CREATE callback
                        // stays clean. Once armed, retain the original receive
                        // failure through the outer reservation transaction.
                        if cas.owner.has_pending_inside_cas_receive() {
                            cas.owner.poison_inside_cas(&error);
                        }
                        return Err(error);
                    }
                };
                if let Err(error) = guard.close_linux_storage_original() {
                    cas.owner.poison_inside_cas(&error);
                    return Err(error.into());
                }
                cas.owner.complete_inside_cas_receive().map_err(|error| {
                    cas.owner.poison_inside_cas(&error);
                    error.into()
                })
            }
        }
    }

    pub(super) fn verify(&self, manifest: &FileManifest) -> Result<()> {
        match self {
            Self::Ordinary(cas) => combine(
                cas.cas.verify(manifest),
                ordinary_operation_close(&cas.close_tracker),
            ),
            Self::Inside(cas) => cas.verify(manifest),
        }
    }

    pub(super) fn acquire_session(&self) -> Result<StorageCasSessionGuard> {
        match self {
            Self::Ordinary(cas) => Ok(StorageCasSessionGuard {
                _ordinary: Some(cas.cas.acquire_session()?),
                _inside: None,
            }),
            Self::Inside(cas) => Ok(StorageCasSessionGuard {
                _ordinary: None,
                _inside: Some(cas.acquire_session()?),
            }),
        }
    }

    pub(super) fn verify_inside_owner(&self) -> Result<()> {
        match self {
            Self::Ordinary(_) => Ok(()),
            Self::Inside(cas) => cas.verify_owner(),
        }
    }

    pub(super) fn inside_inventory(&self) -> Result<Option<LinuxStorageCasInventory>> {
        match self {
            Self::Ordinary(_) => Ok(None),
            Self::Inside(cas) => {
                cas.verify_owner()?;
                let original = cas.owner.inside_cas().map_err(owner_error)?;
                let context = cas
                    .journal(false)?
                    .unix_storage_retirement_inventory_context(
                        original
                            .observation()
                            .map_err(|error| cas.actual_io(error))?
                            .expected_layout,
                    )
                    .map_err(|error| CasError::Io(io::Error::other(error)))?;
                let inventory = original
                    .inventory_with_retirement_prefixes(&context)
                    .map_err(|error| cas.actual_io(error))?;
                cas.verify_owner()?;
                Ok(Some(inventory))
            }
        }
    }

    pub(super) fn remember_retirement_inventory(&self, journal: &Journal) -> crate::Result<()> {
        if let Self::Inside(cas) = self {
            cas.owner.remember_retirement_inventory(journal)?;
        }
        Ok(())
    }

    pub(super) fn close_retaining(self) -> std::result::Result<(), StorageCasCloseFailure> {
        self.close_retaining_with_budget(sync_extend_platform_fs::LinuxStorageCloseBudget::compatibility())
    }
    pub(super) fn close_retaining_with_budget(self, budget:sync_extend_platform_fs::LinuxStorageCloseBudget) -> std::result::Result<(), StorageCasCloseFailure> {
        let mut terminal = StorageCasCloseFailure {
            budget, first: None,
            later: Vec::new(),
            original: Some(self),
            failures: Vec::new(),
        };
        terminal.advance();
        if terminal.first.is_none() {
            Ok(())
        } else {
            Err(terminal)
        }
    }

    pub(super) fn close(self) -> crate::Result<()> {
        self.close_retaining()
            .map_err(StorageCasCloseFailure::retain_and_report)
    }

    pub(super) fn hold_inside_session(&self) -> Result<LinuxStorageCasSessionGuard> {
        match self {
            Self::Inside(cas) => cas.acquire_session(),
            Self::Ordinary(_) => Err(CasError::AccessDeferred(
                "ordinary/v1 storage has no inside-image CAS session capability".into(),
            )),
        }
    }

    pub(super) fn hold_inside_read(
        &self,
        reference: &ChunkRef,
    ) -> Result<LinuxStorageCasReadGuard> {
        match self {
            Self::Inside(cas) => cas.read_guard(reference),
            Self::Ordinary(_) => Err(CasError::AccessDeferred(
                "ordinary/v1 storage has no inside-image CAS file capability".into(),
            )),
        }
    }
}

/// The exact callback Journals and their outer loan survive a refused close.
pub(super) struct StorageCasCloseFailure {
    budget:sync_extend_platform_fs::LinuxStorageCloseBudget,
    first: Option<ReconcileError>,
    later: Vec<ReconcileError>,
    original: Option<StorageCas>,
    failures: Vec<sync_extend_journal::LinuxStorageJournalCloseFailure>,
}
impl std::fmt::Debug for StorageCasCloseFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("StorageCasCloseFailure")
            .field("first", &self.first)
            .field("later", &self.later)
            .field("callbacks", &self.failures)
            .field("has_retained_originals", &self.has_retained_originals())
            .finish()
    }
}
impl StorageCasCloseFailure {
    fn note(&mut self, error: ReconcileError) {
        if self.first.is_none() {
            self.first = Some(error);
        } else {
            self.later.push(error);
        }
    }
    fn advance(&mut self) {
        let Some(original) = self.original.take() else {
            return;
        };
        if self.budget.remaining().is_zero() {
            self.note(io::Error::new(io::ErrorKind::TimedOut,"original callback close parent deadline").into());self.original=Some(original);return;
        }
        let mut cas = match original {
            StorageCas::Inside(cas) => cas,
            StorageCas::Ordinary(cas) => {
                for error in cas.close_tracker.close_remaining() {
                    self.note(error.into())
                }
                if cas.close_tracker.has_retained_originals() {
                    self.original = Some(StorageCas::Ordinary(cas));
                    return;
                }
                self.advance_callbacks(&cas);
                if self.failures.iter().any(
                    sync_extend_journal::LinuxStorageJournalCloseFailure::has_retained_originals,
                ) || [&cas.access, &cas.session]
                    .iter()
                    .any(|slot| slot.lock().map(|journal| journal.is_some()).unwrap_or(true))
                {
                    self.original = Some(StorageCas::Ordinary(cas));
                }
                return;
            }
        };
        for failure in std::mem::take(&mut self.failures) {
            let (error, failure) = failure.close_remaining_with_budget(self.budget).into_error_pair();
            self.note(error.into());
            self.failures.push(failure);
        }
        for index in 0..2 {
            if self.budget.remaining().is_zero() {
                self.note(io::Error::new(io::ErrorKind::TimedOut,"original callback close parent deadline").into());self.original=Some(StorageCas::Inside(cas));return;
            }
            let journal=if index==0 { &mut cas.access_journal } else { &mut cas.session_journal };
            if let Some(journal) = journal.take() {
                if let Err(failure) = journal.close_linux_storage_cas_coordination_retaining_with_budget(self.budget) {
                    let (error, failure) = failure.into_error_pair();
                    self.note(error.into());
                    self.failures.push(failure);
                }
            }
        }
        if self
            .failures
            .iter()
            .any(sync_extend_journal::LinuxStorageJournalCloseFailure::has_retained_originals)
        {
            self.original = Some(StorageCas::Inside(cas));
            return;
        }
        if let Err(error) = cas.owner.verify() {
            self.note(error);
        }
        // Callback resources have explicitly closed. The enclosing node keeps
        // its independent parent loan and every historical error.
    }
    fn advance_callbacks(&mut self, cas: &OrdinaryStorageCas) {
        for failure in std::mem::take(&mut self.failures) {
            let (error, failure) = failure.close_remaining_with_budget(self.budget).into_error_pair();
            self.note(error.into());
            self.failures.push(failure);
        }
        for slot in [&cas.access, &cas.session] {
            let journal = match slot.lock() {
                Ok(mut slot) => slot.take(),
                Err(_) => {
                    self.note(ReconcileError::Invariant(
                        "original CAS callback mutex poisoned",
                    ));
                    continue;
                }
            };
            if let Some(journal) = journal {
                if let Err(failure) = journal.close_storage_cas_callback_retaining_with_budget(self.budget) {
                    let (error, failure) = failure.into_error_pair();
                    self.note(error.into());
                    self.failures.push(failure);
                }
            }
        }
    }
    pub(super) fn has_retained_originals(&self) -> bool {
        self.original.is_some()
    }
    pub(super) fn close_remaining_with_budget(mut self,parent:sync_extend_platform_fs::LinuxStorageCloseBudget)->Self {
        self.budget=self.budget.tighten(parent);self.advance();self
    }
    pub(super) fn close_remaining(mut self) -> Self {
        self.advance();
        self
    }
    pub(super) fn into_error_pair(mut self) -> (ReconcileError, Self) {
        let first = self.first.take().expect("CAS close first error");
        let later = std::mem::take(&mut self.later);
        let error = if later.is_empty() {
            first
        } else {
            ReconcileError::Terminal {
                first: Box::new(first),
                later,
            }
        };
        let shared = Arc::new(error);
        self.first = Some(ReconcileError::SharedStorageClose(Arc::clone(&shared)));
        (ReconcileError::SharedStorageClose(shared), self)
    }
    pub(super) fn retain_and_report(self) -> ReconcileError {
        let (reported, retained) = self.into_error_pair();
        let _ = Box::leak(Box::new(retained));
        reported
    }
}
impl Drop for StorageCasCloseFailure {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            let _ = Box::leak(Box::new(original));
        }
    }
}

fn ordinary_operation_close(
    tracker: &sync_extend_journal::LinuxCasAccessCloseTracker,
) -> Result<()> {
    let mut errors = tracker.operation_errors().into_iter();
    let Some(first) = errors.next() else {
        return Ok(());
    };
    let later: Vec<_> = errors.collect();
    let error = if later.is_empty() {
        first
    } else {
        sync_extend_journal::JournalError::Terminal {
            first: Box::new(first),
            later,
        }
    };
    Err(CasError::Io(io::Error::other(error)))
}

fn owner_error(error: ReconcileError) -> CasError {
    CasError::Io(io::Error::other(error))
}

fn combine<T>(operation: Result<T>, close: Result<()>) -> Result<T> {
    match (operation, close) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(close)) => {
            Err(CasError::Io(io::Error::other(StorageCasOperationErrors {
                first: error,
                later: close,
            })))
        }
    }
}

#[derive(Debug)]
struct StorageCasOperationErrors {
    first: CasError,
    later: CasError,
}
impl std::fmt::Display for StorageCasOperationErrors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}; later actual terminal: {}", self.first, self.later)
    }
}
impl std::error::Error for StorageCasOperationErrors {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.first)
    }
}

fn checked_bytes(reference: &ChunkRef, bytes: &[u8]) -> Result<()> {
    if reference.length == 0
        || reference.length as usize > MAX_CHUNK
        || bytes.len() != reference.length as usize
        || ContentId::hash(bytes) != reference.content_id
    {
        return Err(CasError::Integrity);
    }
    Ok(())
}

pub(super) struct LinuxManagedStorageCas {
    // Both real full-FD Journal callbacks close before their outer owner loan.
    access_journal: Option<Journal>,
    session_journal: Option<Journal>,
    owner: Arc<LinuxStorageOwner>,
}

impl LinuxManagedStorageCas {
    fn actual_io(&self, error: io::Error) -> CasError {
        if error.kind() != io::ErrorKind::NotFound {
            self.owner.poison_inside_cas(&error);
        }
        CasError::Io(error)
    }

    fn verify_owner(&self) -> Result<()> {
        self.owner.verify().map_err(|error| {
            self.owner.poison_inside_cas(&error);
            owner_error(error)
        })
    }

    fn journal(&self, session: bool) -> Result<&Journal> {
        let journal = if session {
            &self.session_journal
        } else {
            &self.access_journal
        };
        journal.as_ref().ok_or_else(|| {
            CasError::AccessDeferred("original inside CAS Journal callback already closed".into())
        })
    }

    fn acquire_access(&self, reference: &ChunkRef) -> Result<CasAccessGuard> {
        self.verify_owner()?;
        let acquired = self
            .journal(false)?
            .acquire_cas_access(&reference.content_id);
        // Fence refusal is an ordinary deferral. An actual owner/slot/lease
        // failure retains its first diagnostic and cannot become a cache miss.
        self.verify_owner()?;
        acquired.map_err(|error| CasError::AccessDeferred(error.to_string()))
    }

    fn close_access(&self, guard: CasAccessGuard) -> Result<()> {
        guard.close_linux_storage_original().map_err(|error| {
            self.owner.poison_inside_cas(&error);
            CasError::Io(io::Error::other(error))
        })
    }

    fn read_guard(&self, reference: &ChunkRef) -> Result<LinuxStorageCasReadGuard> {
        if reference.length == 0 || reference.length as usize > MAX_CHUNK {
            return Err(CasError::Integrity);
        }
        let access = self.acquire_access(reference)?;
        let original = self
            .owner
            .inside_cas()
            .map_err(owner_error)
            .and_then(|cas| {
                cas.original(reference.content_id.as_str(), u64::from(reference.length))
                    .map_err(|error| self.actual_io(error))
            });
        let original = match original {
            Ok(original) => original,
            Err(error) => return combine(Err(error), self.close_access(access)),
        };
        let guard = LinuxStorageCasReadGuard {
            original: Some(original),
            access: Some(access),
            reference: reference.clone(),
            owner: Some(Arc::clone(&self.owner)),
        };
        if let Err(error) = guard.read_bytes() {
            return combine(Err(error), guard.close());
        }
        Ok(guard)
    }

    fn read(&self, reference: &ChunkRef) -> Result<Vec<u8>> {
        let guard = self.read_guard(reference)?;
        let bytes = guard.read_bytes();
        combine(bytes, guard.close())
    }

    fn put(&self, bytes: &[u8]) -> Result<ChunkRef> {
        if bytes.is_empty() || bytes.len() > MAX_CHUNK {
            return Err(CasError::Integrity);
        }
        let reference = ChunkRef {
            content_id: ContentId::hash(bytes),
            length: bytes.len() as u32,
        };
        let access = self.acquire_access(&reference)?;
        let original = (|| {
            let cas = self.owner.inside_cas().map_err(owner_error)?;
            if cas
                .contains(reference.content_id.as_str())
                .map_err(|error| self.actual_io(error))?
            {
                cas.original(reference.content_id.as_str(), bytes.len() as u64)
                    .map_err(|error| self.actual_io(error))
            } else {
                let staged = cas
                    .stage_new_with_before_create(reference.content_id.as_str(), bytes, || {
                        self.owner.begin_inside_cas_receive()
                    })
                    .map_err(|error| {
                        if error.kind() == io::ErrorKind::StorageFull {
                            CasError::Io(error)
                        } else {
                            self.actual_io(error)
                        }
                    })?;
                let actual = staged.read_bytes().map_err(|error| self.actual_io(error))?;
                checked_bytes(&reference, &actual)?;
                staged.publish().map_err(|error| self.actual_io(error))
            }
        })();
        let original = match original {
            Ok(original) => original,
            Err(error) => return combine(Err(error), self.close_access(access)),
        };
        let guard = LinuxStorageCasReadGuard {
            original: Some(original),
            access: Some(access),
            reference: reference.clone(),
            owner: Some(Arc::clone(&self.owner)),
        };
        let verified = guard.read_bytes().map(|_| reference);
        combine(verified, guard.close())
    }

    fn acquire_session(&self) -> Result<LinuxStorageCasSessionGuard> {
        self.verify_owner()?;
        let acquired = self.journal(true)?.acquire_cas_session();
        self.verify_owner()?;
        let access = acquired.map_err(|error| CasError::AccessDeferred(error.to_string()))?;
        let original = self
            .owner
            .inside_cas()
            .map_err(owner_error)
            .and_then(|cas| cas.directory_guard().map_err(|error| self.actual_io(error)));
        let original = match original {
            Ok(original) => original,
            Err(error) => return combine(Err(error), self.close_access(access)),
        };
        let guard = LinuxStorageCasSessionGuard {
            original: Some(original),
            access: Some(access),
            owner: Some(Arc::clone(&self.owner)),
        };
        guard.verify()?;
        Ok(guard)
    }

    fn verify(&self, manifest: &FileManifest) -> Result<()> {
        manifest.validate()?;
        let session = self.acquire_session()?;
        let operation = (|| {
            let mut hasher = blake3::Hasher::new();
            for chunk in &manifest.chunks {
                let actual = self.read(chunk)?;
                hasher.update(&actual);
            }
            if ContentId::from_hasher(&hasher) != manifest.content_id {
                return Err(CasError::Integrity);
            }
            self.verify_owner()
        })();
        combine(operation, session.close())
    }
}

impl Drop for LinuxManagedStorageCas {
    fn drop(&mut self) {
        for journal in [&mut self.access_journal, &mut self.session_journal] {
            if let Some(journal) = journal.take() {
                if let Err(error) = journal.close_linux_storage_cas_coordination() {
                    self.owner.poison_inside_cas(error);
                }
            }
        }
    }
}

/// A real original shared Journal session, original inside directory FDs and
/// outer storage owner Arc. It cannot be cloned or deserialized from a report.
pub struct LinuxStorageCasSessionGuard {
    original: Option<LinuxStorageCasDirectoryGuard>,
    access: Option<CasAccessGuard>,
    owner: Option<Arc<LinuxStorageOwner>>,
}

impl LinuxStorageCasSessionGuard {
    pub fn verify(&self) -> Result<()> {
        let owner = self.owner.as_ref().ok_or_else(|| {
            CasError::AccessDeferred("original inside CAS session is closed".into())
        })?;
        let operation = (|| {
            owner.verify().map_err(owner_error)?;
            self.access
                .as_ref()
                .ok_or_else(|| {
                    CasError::AccessDeferred(
                        "original inside CAS session coordinator guard is closed".into(),
                    )
                })?
                .verify_linux_storage_original()
                .map_err(|error| CasError::Io(io::Error::other(error)))?;
            self.original
                .as_ref()
                .ok_or_else(|| {
                    CasError::AccessDeferred(
                        "original inside CAS session directory loan is closed".into(),
                    )
                })?
                .verify()?;
            owner.verify().map_err(owner_error)
        })();
        if let Err(error) = &operation {
            owner.poison_inside_cas(error);
        }
        operation
    }

    fn release(&mut self) -> Result<()> {
        if self.owner.is_none() {
            return Ok(());
        }
        let budget = self.owner.as_ref().expect("retained operation owner").operation_close_budget();
        self.take_terminal(budget)
        .map_err(|failure| CasError::Io(failure.retain_and_report()))
    }
    fn take_terminal(
        &mut self,
        budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> std::result::Result<(), LinuxStorageCasOperationCloseFailure> {
        let budget = self.owner.as_ref().map_or(budget, |owner| owner.tighten_original_close_budget(budget));
        LinuxStorageCasOperationCloseFailure::start(
            None,
            self.original.take(),
            self.access.take(),
            self.owner.take(),
            budget,
        )
    }
    pub fn close_retaining(
        mut self,
        budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> std::result::Result<(), LinuxStorageCasOperationCloseFailure> {
        self.take_terminal(budget)
    }
    pub fn close(mut self) -> Result<()> {
        self.release()
    }
}

impl Drop for LinuxStorageCasSessionGuard {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// Exact original payload FD and mandatory kernel lease, true Journal access
/// guard/fence and outer storage owner Arc. No pathname CAS is hidden here.
pub struct LinuxStorageCasReadGuard {
    original: Option<LinuxStorageCasFileGuard>,
    access: Option<CasAccessGuard>,
    reference: ChunkRef,
    owner: Option<Arc<LinuxStorageOwner>>,
}

impl LinuxStorageCasReadGuard {
    pub fn read_bytes(&self) -> Result<Vec<u8>> {
        let owner = self.owner.as_ref().ok_or_else(|| {
            CasError::AccessDeferred("original inside CAS read guard is closed".into())
        })?;
        let operation = (|| {
            owner.verify().map_err(owner_error)?;
            self.access
                .as_ref()
                .ok_or_else(|| {
                    CasError::AccessDeferred(
                        "original inside CAS read coordinator guard is closed".into(),
                    )
                })?
                .verify_linux_storage_original()
                .map_err(|error| CasError::Io(io::Error::other(error)))?;
            let bytes = self
                .original
                .as_ref()
                .ok_or_else(|| {
                    CasError::AccessDeferred("original inside CAS file loan is closed".into())
                })?
                .read_bytes()?;
            checked_bytes(&self.reference, &bytes)?;
            owner.verify().map_err(owner_error)?;
            Ok(bytes)
        })();
        if let Err(error) = &operation {
            owner.poison_inside_cas(error);
        }
        operation
    }

    pub fn observation(&self) -> Result<LinuxStorageCasFileObservation> {
        self.read_bytes()?;
        Ok(self
            .original
            .as_ref()
            .ok_or_else(|| {
                CasError::AccessDeferred("original inside CAS file loan is closed".into())
            })?
            .observation()?)
    }

    fn release(&mut self) -> Result<()> {
        if self.owner.is_none() {
            return Ok(());
        }
        let budget = self.owner.as_ref().expect("retained operation owner").operation_close_budget();
        self.take_terminal(budget)
        .map_err(|failure| CasError::Io(failure.retain_and_report()))
    }
    fn take_terminal(
        &mut self,
        budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> std::result::Result<(), LinuxStorageCasOperationCloseFailure> {
        let budget = self.owner.as_ref().map_or(budget, |owner| owner.tighten_original_close_budget(budget));
        LinuxStorageCasOperationCloseFailure::start(
            self.original.take(),
            None,
            self.access.take(),
            self.owner.take(),
            budget,
        )
    }
    pub fn close_retaining(
        mut self,
        budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> std::result::Result<(), LinuxStorageCasOperationCloseFailure> {
        self.take_terminal(budget)
    }
    pub fn close(mut self) -> Result<()> {
        self.release()
    }
}

impl Drop for LinuxStorageCasReadGuard {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// Same payload -> access description -> directory loan -> outer owner custody.
pub struct LinuxStorageCasOperationCloseFailure {
    first: Option<io::Error>,
    later: Vec<io::Error>,
    budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    file: Option<LinuxStorageCasFileGuard>,
    directories: Option<LinuxStorageCasDirectoryGuard>,
    access: Option<CasAccessGuard>,
    owner: Option<Arc<LinuxStorageOwner>>,
    file_failure: Option<sync_extend_platform_fs::LinuxStorageCasFileCloseFailure>,
    access_failure: Option<sync_extend_journal::LinuxCasAccessCloseFailure>,
    directory_failure: Option<sync_extend_platform_fs::LinuxStorageCasDirectoryCloseFailure>,
    verified: bool,
    file_closed_descriptors: usize,
    access_closed_descriptors: usize,
    directory_closed_descriptors: usize,
}
impl LinuxStorageCasOperationCloseFailure {
    pub(crate) fn close_capture_file(file:LinuxStorageCasFileGuard,owner:Arc<LinuxStorageOwner>,budget:sync_extend_platform_fs::LinuxStorageCloseBudget)->std::result::Result<(),Self>{
        Self::start(Some(file),None,None,Some(owner),budget)
    }
    fn start(
        file: Option<LinuxStorageCasFileGuard>,
        directories: Option<LinuxStorageCasDirectoryGuard>,
        access: Option<CasAccessGuard>,
        owner: Option<Arc<LinuxStorageOwner>>,
        budget: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> std::result::Result<(), Self> {
        let mut failure = Self {
            first: None,
            later: Vec::new(),
            budget,
            file,
            directories,
            access,
            owner,
            file_failure: None,
            access_failure: None,
            directory_failure: None,
            verified: false,
            file_closed_descriptors: 0,
            access_closed_descriptors: 0,
            directory_closed_descriptors: 0,
        };
        failure.advance();
        if failure.first.is_none() {
            Ok(())
        } else {
            Err(failure)
        }
    }
    fn note(&mut self, error: io::Error) {
        if self.first.is_none() {
            self.first = Some(error)
        } else {
            self.later.push(error)
        }
    }
    fn advance(&mut self) {
        if let Some(owner) = &self.owner {
            self.budget = owner.tighten_original_close_budget(self.budget);
        }
        if !self.verified {
            if let Some(owner) = &self.owner {
                if let Err(error) = owner.verify() {
                    self.note(io::Error::other(error))
                }
            }
            self.verified = true;
        }
        if let Some(failure) = self.file_failure.take() {
            let (error, mut failure) = failure
                .close_remaining_with_budget(self.budget)
                .into_error_pair();
            self.note(error);
            if let Some(directory) = failure.take_actual_directory_prefix() {
                self.directories = Some(directory)
            }
            let retained = failure.has_retained_originals();
            self.file_failure = Some(failure);
            if retained {
                return;
            }
        } else if let Some(file) = self.file.take() {
            match file.close_file_retaining(self.budget) {
                Ok(directory) => {
                    self.file_closed_descriptors = 4;
                    self.directories = Some(directory)
                }
                Err(failure) => {
                    let (error, mut failure) = failure.into_error_pair();
                    self.note(error);
                    if let Some(directory) = failure.take_actual_directory_prefix() {
                        self.directories = Some(directory)
                    }
                    let retained = failure.has_retained_originals();
                    self.file_failure = Some(failure);
                    if retained {
                        return;
                    }
                }
            }
        }
        if let Some(failure) = self.access_failure.take() {
            let (error, failure) = failure.close_remaining().into_error_pair();
            let retained = failure.has_retained_originals();
            self.note(io::Error::other(error));
            self.access_failure = Some(failure);
            if retained {
                return;
            }
        } else if let Some(access) = self.access.take() {
            match access.close_storage_access_retaining() {
                Ok(()) => self.access_closed_descriptors = 2,
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    let retained = failure.has_retained_originals();
                    self.note(io::Error::other(error));
                    self.access_failure = Some(failure);
                    if retained {
                        return;
                    }
                }
            }
        }
        if let Some(failure) = self.directory_failure.take() {
            let (error, failure) = failure.close_remaining_with_budget(self.budget).into_error_pair();
            let retained = failure.has_retained_originals();
            self.note(error);
            self.directory_failure = Some(failure);
            if retained {
                return;
            }
        } else if let Some(directory) = self.directories.take() {
            let count = directory.retained_descriptor_count();
            match directory.close_retaining_with_budget(self.budget) {
                Ok(()) => self.directory_closed_descriptors = count,
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    let retained = failure.has_retained_originals();
                    self.note(error);
                    self.directory_failure = Some(failure);
                    if retained {
                        return;
                    }
                }
            }
        }
        if let (Some(owner), Some(error)) = (&self.owner, &self.first) {
            owner.poison_inside_cas(error)
        }
        // Ending this loan follows every explicit actual child terminal.
        self.owner = None;
    }
    pub fn has_retained_originals(&self) -> bool {
        self.owner.is_some()||self.file.is_some()||self.directories.is_some()||self.access.is_some()
        ||self.file_failure.as_ref().is_some_and(sync_extend_platform_fs::LinuxStorageCasFileCloseFailure::has_retained_originals)
        ||self.access_failure.as_ref().is_some_and(sync_extend_journal::LinuxCasAccessCloseFailure::has_retained_originals)
        ||self.directory_failure.as_ref().is_some_and(sync_extend_platform_fs::LinuxStorageCasDirectoryCloseFailure::has_retained_originals)
    }
    pub fn actual_closed_descriptors(&self) -> usize {
        self.file_closed_descriptors.max(
            self.file_failure
                .as_ref()
                .map_or(0, |failure| failure.actual_closed_descriptors()),
        ) + self.access_closed_descriptors.max(
            self.access_failure
                .as_ref()
                .map_or(0, |failure| failure.actual_closed_descriptors()),
        ) + self.directory_closed_descriptors.max(
            self.directory_failure
                .as_ref()
                .map_or(0, |failure| failure.actual_closed_descriptors()),
        )
    }
    pub fn first_error(&self) -> &io::Error {
        self.first
            .as_ref()
            .expect("CAS operation terminal first error")
    }
    pub fn later_errors(&self) -> &[io::Error] {
        &self.later
    }
    pub fn close_remaining(mut self) -> Self {
        self.advance();
        self
    }
    pub fn close_remaining_with_budget(
        mut self,
        parent: sync_extend_platform_fs::LinuxStorageCloseBudget,
    ) -> Self {
        self.budget = self.budget.tighten(parent);
        self.advance();
        self
    }
    pub fn into_error_pair(mut self) -> (io::Error, Self) {
        let first = self
            .first
            .take()
            .expect("CAS operation terminal first error");
        let later = std::mem::take(&mut self.later);
        let mut close = sync_extend_platform_fs::UnixOriginalCloseAttempt::new();
        close.note_error(first);
        for error in later {
            close.note_error(error)
        }
        let (error, _diagnostics) = close
            .finish()
            .expect_err("historical first error persists")
            .into_error_pair();
        let (error, retained) =
            sync_extend_platform_fs::UnixOriginalCloseAttempt::share_error(error);
        self.first = Some(retained);
        (error, self)
    }
    pub fn retain_and_report(self) -> io::Error {
        let (error, retained) = self.into_error_pair();
        let _ = Box::leak(Box::new(retained));
        error
    }
}
impl std::fmt::Debug for LinuxStorageCasOperationCloseFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxStorageCasOperationCloseFailure")
            .field("first", &self.first)
            .field("later", &self.later)
            .field("retained", &self.has_retained_originals())
            .finish()
    }
}
impl Drop for LinuxStorageCasOperationCloseFailure {
    fn drop(&mut self) {
        if self.has_retained_originals() {
            let _ = Box::leak(Box::new((
                self.file.take(),
                self.directories.take(),
                self.access.take(),
                self.owner.take(),
                self.file_failure.take(),
                self.access_failure.take(),
                self.directory_failure.take(),
            )));
        }
    }
}
