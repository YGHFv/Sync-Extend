//! Immutable original-page inputs for stopped native acquisition. No authority
//! or Applied receipt is issued by this ordinary LocalSpace inspection.
use crate::{LocalSpace, ReconcileError, Result};
use serde::Serialize;
use std::{collections::BTreeMap, time::Instant};
use sync_extend_core_model::{Change, ContentId, EntryKind, Manifest, SnapshotId};
use sync_extend_journal::{OriginalPageEnvelope, RemotePublicationProof};

/// A finite input-copy budget, independent of the later native owner budget.
#[derive(Clone, Copy)]
pub struct OriginalNativeInputBounds {
    pub maximum_operations: usize,
    pub maximum_content_bytes: u64,
}

/// Byte-owned input, never a native permission. Acquisition must independently
/// compare the stopped originals, current approvals and complete Journal rows.
pub struct PreparedOriginalNativePage {
    envelope: OriginalPageEnvelope,
    baseline: Manifest,
    target: Manifest,
    contents: BTreeMap<ContentId, Vec<u8>>,
    received_cursor: u64,
}

#[derive(Serialize)]
pub struct OriginalNativeInputSummary {
    pub request_id: ContentId,
    pub baseline: SnapshotId,
    pub target: SnapshotId,
    pub operations: usize,
    pub content_bytes: u64,
    pub received_cursor: u64,
    pub native_authority: bool,
    pub signed_applied_receipt_issued: bool,
}

impl PreparedOriginalNativePage {
    #[cfg(target_os = "linux")]
    pub(crate) fn require_supported_mutating_shape(&self) -> Result<()> {
        let operations = &self.envelope.signed_page.page.operations;
        if operations.len() == 1 { return Ok(()); }
        if !(2..=128).contains(&operations.len()) {
            return Err(ReconcileError::Invariant("original prefix complete operation bound"));
        }
        if matches!(&operations[0].operation.payload.change, Change::Put { entry } if entry.kind == EntryKind::Directory) {
            sync_extend_journal::OriginalUnixSubtreeDescription::validate_page(&self.envelope, &self.baseline)?;
            return Ok(());
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut paths = std::collections::BTreeSet::new();
        for signed in operations {
            let Change::Put { entry } = &signed.operation.payload.change else {
                return Err(ReconcileError::Invariant("original multiop requires complete distinct file Put page"));
            };
            if entry.kind != EntryKind::File || entry.content.as_ref().is_none_or(|c| c.length == 0)
                || !ids.insert(entry.entry_id.clone()) || !paths.insert(entry.path.clone())
                || entry.path.parent().is_some_and(|parent| !self.baseline.entries.values().any(|old|
                    old.kind == EntryKind::Directory && old.path == parent))
                || self.baseline.entries.values().any(|old| old.path == entry.path && old.entry_id != entry.entry_id) {
                return Err(ReconcileError::Invariant("original prefix nonempty files/distinct targets/existing parents required"));
            }
        }
        if paths.iter().any(|p| paths.iter().any(|q| p != q && q.as_str().starts_with(&format!("{}/", p.as_str())))) {
            return Err(ReconcileError::Invariant("original prefix target ancestry overlap"));
        }
        Ok(())
    }
    pub(crate) fn envelope(&self) -> &OriginalPageEnvelope {
        &self.envelope
    }
    pub(crate) fn baseline(&self) -> &Manifest {
        &self.baseline
    }
    pub(crate) fn contents(&self) -> &BTreeMap<ContentId, Vec<u8>> {
        &self.contents
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn from_stopped(
        envelope: OriginalPageEnvelope,
        baseline: Manifest,
        received_cursor: u64,
    ) -> Result<Self> {
        let page = &envelope.signed_page.page;
        envelope
            .signed_page
            .verify(
                &envelope.source,
                &envelope.receiver,
                &page.channel_binding,
                page.after_sequence,
            )
            .map_err(|_| ReconcileError::Invariant("stopped original signature domain"))?;
        if page.operations.is_empty() || page.operations.len() > 128
            || received_cursor < page.operations.last().unwrap().operation.payload.origin_seq
        {
            return Err(ReconcileError::Invariant(
                "stopped bounded complete received original input",
            ));
        }
        for signed in &page.operations {
            if let Change::Put { entry } = &signed.operation.payload.change {
                if let Some(metadata) = &entry.metadata {
                    crate::filesystem::platform_metadata_for_apply(
                        &crate::filesystem::projected_metadata(metadata)?,
                    )?;
                }
            }
        }
        let mut target = baseline.clone();
        for signed in &page.operations { project_step(&mut target, &signed.operation)?; }
        let prepared = Self {
            envelope,
            baseline,
            target,
            contents: BTreeMap::new(),
            received_cursor,
        };
        prepared.require_supported_mutating_shape()?;
        Ok(prepared)
    }
    pub fn summary(&self) -> Result<OriginalNativeInputSummary> {
        Ok(OriginalNativeInputSummary {
            request_id: self.envelope.signed_page.page.request_id().map_err(|_| {
                ReconcileError::Invariant("original native prepared request identity")
            })?,
            baseline: self.baseline.root()?,
            target: self.target.root()?,
            operations: self.envelope.signed_page.page.operations.len(),
            content_bytes: self.contents.values().map(|bytes| bytes.len() as u64).sum(),
            received_cursor: self.received_cursor,
            native_authority: false,
            signed_applied_receipt_issued: false,
        })
    }
}

pub(crate) fn remaining(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(ReconcileError::ResourceLimit(
            "original native input deadline",
        ));
    }
    Ok(())
}

impl LocalSpace {
    /// Prepare exact retained and already-received inputs. The caller's same
    /// absolute deadline must continue through stopped owner acquisition. This
    /// does not preempt native reads, nor mutate a received cursor or manifest.
    pub fn prepare_original_native_page_until(
        &self,
        request: &ContentId,
        bounds: OriginalNativeInputBounds,
        deadline: Instant,
    ) -> Result<PreparedOriginalNativePage> {
        remaining(deadline)?;
        if !(1..=128).contains(&bounds.maximum_operations)
            || bounds.maximum_content_bytes == 0
            || bounds.maximum_content_bytes > self.limits.max_staging_bytes.min(32 * 1024 * 1024)
        {
            return Err(ReconcileError::ResourceLimit(
                "original native input budget",
            ));
        }
        self.verify_root()?;
        let envelope = self
            .original_content_inbox(self.limits.max_storage_entries)?
            .into_iter()
            .find(|envelope| envelope.signed_page.page.request_id().ok().as_ref() == Some(request))
            .ok_or(ReconcileError::Invariant(
                "original native input inbox absent",
            ))?;
        let page = &envelope.signed_page.page;
        if page.operations.is_empty() || page.operations.len() > bounds.maximum_operations {
            return Err(ReconcileError::ResourceLimit(
                "original native input operation count",
            ));
        }
        let baseline = self.manifest()?.ok_or(ReconcileError::Invariant(
            "original native input requires an applied baseline; explicitly run scan on this ordinary data directory first",
        ))?;
        if baseline.version_vector.get(&page.origin_device) != page.after_sequence {
            return Err(ReconcileError::Invariant(
                "original native input applied predecessor differs",
            ));
        }
        let received = self.journal.operations(&self.space_id)?;
        let mut target = baseline.clone();
        let mut contents = BTreeMap::new();
        let mut reserved_bytes = 0u64;
        let mut verified_chunks = 0usize;
        for signed in &page.operations {
            remaining(deadline)?;
            let op = &signed.operation;
            signed.verify(&envelope.source).map_err(|_| {
                ReconcileError::Invariant("original native input individual signature")
            })?;
            if self.journal.original_provenance(
                &self.space_id,
                &page.origin_device,
                op.payload.origin_seq,
            )? != Some(RemotePublicationProof {
                public_key: envelope.source.public_key,
                operation: op.clone(),
                signature: signed.signature.clone(),
            }) || !received.contains(op)
                || self.journal.cursor(&self.space_id, &page.origin_device)? < op.payload.origin_seq
            {
                return Err(ReconcileError::Invariant(
                    "original native input exact received provenance",
                ));
            }
            if target.version_vector != op.payload.causal {
                return Err(ReconcileError::Invariant(
                    "original native input exact applied dependencies",
                ));
            }
            if let Change::Put { entry } = &op.payload.change {
                if let Some(metadata) = &entry.metadata {
                    crate::filesystem::platform_metadata_for_apply(
                        &crate::filesystem::projected_metadata(metadata)?,
                    )?;
                }
                if entry.kind == EntryKind::File {
                    let content = entry.content.as_ref().ok_or(ReconcileError::Invariant(
                        "original native input file manifest absent",
                    ))?;
                    self.check_publication_limits(content)?;
                    // Charge every layout, including repeated whole-file hashes,
                    // before any CAS reads or allocations. A duplicate cannot
                    // turn this admission into unbounded verification work.
                    reserved_bytes = reserved_bytes
                        .checked_add(content.length)
                        .filter(|bytes| *bytes <= bounds.maximum_content_bytes)
                        .ok_or(ReconcileError::ResourceLimit(
                            "original native complete content budget",
                        ))?;
                    verified_chunks = verified_chunks
                        .checked_add(content.chunks.len())
                        .filter(|chunks| *chunks <= self.limits.max_scan_chunks.min(4096))
                        .ok_or(ReconcileError::ResourceLimit(
                            "original native verification chunk budget",
                        ))?;
                    {
                        let mut bytes = Vec::new();
                        bytes
                            .try_reserve_exact(usize::try_from(content.length).map_err(|_| {
                                ReconcileError::ResourceLimit("original native input content size")
                            })?)
                            .map_err(|_| {
                                ReconcileError::ResourceLimit("original native input allocation")
                            })?;
                        for chunk in &content.chunks {
                            remaining(deadline)?;
                            bytes.extend_from_slice(&self.cas.read(chunk)?);
                        }
                        if bytes.len() as u64 != content.length
                            || ContentId::hash(&bytes) != content.content_id
                        {
                            return Err(ReconcileError::Unstable);
                        }
                        if contents
                            .get(&content.content_id)
                            .is_some_and(|previous| previous != &bytes)
                        {
                            return Err(ReconcileError::Unstable);
                        }
                        contents.entry(content.content_id.clone()).or_insert(bytes);
                    }
                }
            }
            project_step(&mut target, op)?;
        }
        // Observation does not populate CAS or refresh local rename inference.
        let observed = crate::scan::observe(&self.worktree, &self.limits)?;
        if observed.len() != baseline.entries.len() {
            return Err(ReconcileError::Invariant(
                "original native input baseline membership differs",
            ));
        }
        for entry in baseline.entries.values() {
            remaining(deadline)?;
            let actual = observed.get(&entry.path).ok_or(ReconcileError::Invariant(
                "original native input baseline member absent",
            ))?;
            if entry.kind != actual.kind
                || entry.content != actual.content
                || entry.kind == EntryKind::File && !actual.single_link
                || match (&entry.metadata, &actual.metadata) {
                    (Some(expected), Some(actual)) => {
                        !crate::filesystem::projected_metadata_matches(expected, actual)?
                    }
                    (Some(_), None) => true,
                    _ => false,
                }
            {
                return Err(ReconcileError::Invariant(
                    "original native input baseline content or metadata differs",
                ));
            }
        }
        remaining(deadline)?;
        if crate::scan::observe(&self.worktree, &self.limits)? != observed
            || self.manifest()?.as_ref() != Some(&baseline)
            || self.read_transport_peer(&page.origin_device)? != envelope.source
            || self.transport_identity()?.peer_identity() != &envelope.receiver
        {
            return Err(ReconcileError::Unstable);
        }
        self.verify_root()?;
        remaining(deadline)?;
        let received_cursor = self.journal.cursor(&self.space_id, &page.origin_device)?;
        Ok(PreparedOriginalNativePage {
            envelope,
            baseline,
            target,
            contents,
            received_cursor,
        })
    }
}

/// Shared exact original-page projection for the stopped native planner. This
/// accepts file operations and empty directories. Nonempty subtree groups need
/// their separately bounded indivisible native collection plan.
pub(crate) fn project_step(
    manifest: &mut Manifest,
    op: &sync_extend_core_model::Operation,
) -> Result<()> {
    op.validate()?;
    if manifest.space_id != op.payload.space_id || manifest.version_vector != op.payload.causal {
        return Err(ReconcileError::Invariant(
            "original native projection causal baseline",
        ));
    }
    let target = match &op.payload.change {
        Change::Put { entry } => Some(&entry.path),
        Change::Rename { path, .. } => Some(path),
        _ => None,
    };
    if target.is_some_and(|path| {
        [".sync-extend", ".git", ".sync-tmp"].iter().any(|name| {
            path.as_str()
                .split('/')
                .next()
                .unwrap_or("")
                .eq_ignore_ascii_case(name)
        })
    }) {
        return Err(ReconcileError::Invariant(
            "original native reserved target path",
        ));
    }
    match &op.payload.change {
        Change::Put { entry } => {
            if entry.kind == EntryKind::Directory && entry.metadata.is_some()
                || manifest.tombstones.contains_key(&entry.entry_id)
                || manifest.entries.get(&entry.entry_id).is_some_and(|old| {
                    old.path != entry.path
                        || old.kind != entry.kind
                        || old.kind == EntryKind::Directory
                })
            {
                return Err(ReconcileError::Invariant(
                    "original native projection Put identity",
                ));
            }
            manifest
                .entries
                .insert(entry.entry_id.clone(), entry.clone());
        }
        Change::Rename { entry_id, path } => {
            let old = manifest
                .entries
                .get(entry_id)
                .ok_or(ReconcileError::Invariant(
                    "original native projection rename source absent",
                ))?;
            if old.path == *path || has_children(manifest, old) {
                return Err(ReconcileError::Invariant(
                    "original native projection requires indivisible subtree plan",
                ));
            }
            manifest
                .entries
                .get_mut(entry_id)
                .expect("same original entry")
                .path = path.clone();
        }
        Change::Delete { entry_id } => {
            let old = manifest
                .entries
                .get(entry_id)
                .ok_or(ReconcileError::Invariant(
                    "original native projection delete source absent",
                ))?;
            if has_children(manifest, old) {
                return Err(ReconcileError::Invariant(
                    "original native projection requires indivisible subtree plan",
                ));
            }
            manifest.entries.remove(entry_id);
            manifest
                .tombstones
                .insert(entry_id.clone(), op.op_id.clone());
        }
    }
    manifest
        .version_vector
        .observe(op.payload.origin_device_id.clone(), op.payload.origin_seq);
    manifest.validate()?;
    Ok(())
}

fn has_children(manifest: &Manifest, entry: &sync_extend_core_model::Entry) -> bool {
    entry.kind == EntryKind::Directory
        && manifest.entries.values().any(|child| {
            child
                .path
                .as_str()
                .starts_with(&format!("{}/", entry.path.as_str()))
        })
}

#[cfg(target_os = "linux")]
pub struct StoppedOrdinaryOriginalPage {
    page: PreparedOriginalNativePage,
}
#[cfg(target_os = "linux")]
impl StoppedOrdinaryOriginalPage {
    pub fn page(&self) -> &PreparedOriginalNativePage {
        &self.page
    }
}
#[cfg(target_os = "linux")]
pub struct OrdinaryOriginalStopFailure {
    pub error: ReconcileError,
    owner: Option<OrdinaryOriginalStopOwner>,
}
#[cfg(target_os = "linux")]
enum OrdinaryOriginalStopOwner {
    Preparing(LocalSpace),
    Stopping(OrdinaryOriginalStoppingWriter),
}
#[cfg(target_os = "linux")]
struct OrdinaryOriginalStoppingWriter {
    journal: sync_extend_journal::Journal,
    _lock: std::fs::File,
    _worktree_lock: std::fs::File,
}
#[cfg(target_os = "linux")]
impl OrdinaryOriginalStopOwner {
    fn journal(&mut self) -> &mut sync_extend_journal::Journal {
        match self {
            Self::Preparing(local) => &mut local.journal,
            Self::Stopping(writer) => &mut writer.journal,
        }
    }
}
#[cfg(target_os = "linux")]
impl std::fmt::Debug for OrdinaryOriginalStopFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrdinaryOriginalStopFailure")
            .field("error", &self.error)
            .field("owner_retained", &self.owner.is_some())
            .finish()
    }
}
#[cfg(target_os = "linux")]
impl std::fmt::Display for OrdinaryOriginalStopFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}; original ordinary owner retained", self.error)
    }
}
#[cfg(target_os = "linux")]
impl std::error::Error for OrdinaryOriginalStopFailure {}
#[cfg(target_os = "linux")]
impl OrdinaryOriginalStopFailure {
    /// Close the retained same connection before dropping its ordinary writer
    /// guards. No failed/closed Journal is handed back to ordinary scan APIs.
    pub fn close_remaining(mut self) -> std::result::Result<(), Self> {
        let result = self
            .owner
            .as_mut()
            .expect("same ordinary owner")
            .journal()
            .close_ordinary_unix_adoption_connection();
        match result {
            Ok(()) => {
                drop(self.owner.take());
                Ok(())
            }
            Err(error) => {
                self.error = ReconcileError::Terminal {
                    first: Box::new(std::mem::replace(
                        &mut self.error,
                        ReconcileError::Invariant("consumed stop error"),
                    )),
                    later: vec![error.into()],
                };
                Err(self)
            }
        }
    }
}
#[cfg(target_os = "linux")]
impl Drop for OrdinaryOriginalStopFailure {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.take() {
            let _ = Box::leak(Box::new(owner));
        }
    }
}
#[cfg(target_os = "linux")]
impl LocalSpace {
    /// Explicitly stop the same ordinary WAL writer before archive capture and
    /// typed adoption. Existing protected/native metadata owners are excluded.
    pub fn stop_for_original_native_adoption_until(
        self,
        request: &ContentId,
        bounds: OriginalNativeInputBounds,
        inspection: sync_extend_journal::NodeInspectionBounds,
        deadline: Instant,
    ) -> std::result::Result<StoppedOrdinaryOriginalPage, OrdinaryOriginalStopFailure> {
        let prepared = (|| -> Result<_> {
            if self.linux_namespace.is_some() || self.linux_metadata.is_some() {
                return Err(ReconcileError::Invariant(
                    "ordinary stop excludes protected metadata owners",
                ));
            }
            let page = self.prepare_original_native_page_until(request, bounds, deadline)?;
            page.require_supported_mutating_shape()?;
            Ok(page)
        })();
        let page = match prepared {
            Ok(page) => page,
            Err(error) => {
                return Err(OrdinaryOriginalStopFailure {
                    error,
                    owner: Some(OrdinaryOriginalStopOwner::Preparing(self)),
                })
            }
        };
        // Consuming transition: CAS callbacks own two additional ordinary
        // SQLite connections. Close them before changing the main connection's
        // WAL mode, while retaining both actual ordinary writer locks. No CAS
        // view or ordinary LocalSpace survives this transition.
        let LocalSpace {
            space_id,
            journal,
            cas,
            _lock,
            _worktree_lock,
            ..
        } = self;
        drop(cas);
        let mut writer = OrdinaryOriginalStoppingWriter {
            journal,
            _lock,
            _worktree_lock,
        };
        match writer
            .journal
            .stop_ordinary_for_unix_adoption_until(&space_id, inspection, deadline)
        {
            Ok(()) => Ok(StoppedOrdinaryOriginalPage { page }),
            Err(error) => Err(OrdinaryOriginalStopFailure {
                error: error.into(),
                owner: Some(OrdinaryOriginalStopOwner::Stopping(writer)),
            }),
        }
    }
}
