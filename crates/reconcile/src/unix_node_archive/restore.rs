//! Actual Unix restoration retains every created prefix and the sole Journal.
use super::plan::{PreparedUnixNodeRestore, Slot};
use crate::{ReconcileError, Result};
use std::collections::BTreeMap;
use sync_extend_journal::{OriginalUnixRestoredJournal, OriginalUnixRestoredJournalFailure};
use sync_extend_platform_fs::{
    AcquiredUnixChildDirectory, AcquiredUnixChildDirectoryFailure, ClosedUnixOriginalResources,
    FreshUnixNativeFile, FreshUnixNativeFileFailure, FreshUnixNativeSqliteIo,
    FreshUnixNativeSqliteIoFailure, OriginalUnixCasSentinel, OriginalUnixNamespace,
    OriginalUnixNativeRoot, OriginalUnixWriterLock, SealedUnixNativeFile,
    UnixNativeFileSealFailure, UnixOriginalCloseAttempt, UnixOriginalResourceCloseFailure,
};
mod generation;

fn write_original(
    file: &mut FreshUnixNativeFile<'_>,
    chunks: &[&[u8]],
    deadline: Option<std::time::Instant>,
) -> std::io::Result<()> {
    match deadline {
        Some(end) => file.write_ordered_and_sync_until(chunks, end),
        None => file.write_ordered_and_sync(chunks),
    }
}
fn seal_original<'namespace>(
    file: FreshUnixNativeFile<'namespace>,
    chunks: &[&[u8]],
    metadata: Option<&sync_extend_platform_fs::CapturedFileMetadata>,
    deadline: Option<std::time::Instant>,
) -> std::result::Result<SealedUnixNativeFile<'namespace>, UnixNativeFileSealFailure<'namespace>> {
    match deadline {
        Some(end) => file.seal_projected_metadata_until(chunks, metadata, end),
        None => file.seal_projected_metadata(chunks, metadata),
    }
}
fn verify_original(
    file: &SealedUnixNativeFile<'_>,
    chunks: &[&[u8]],
    deadline: Option<std::time::Instant>,
) -> std::io::Result<()> {
    match deadline {
        Some(end) => file.verify_ordered_bytes_until(chunks, end),
        None => file.verify_ordered_bytes(chunks),
    }
}

pub struct OriginalUnixRestoredNode<'archive, 'namespace> {
    plan: PreparedUnixNodeRestore<'archive>,
    data: Option<OriginalUnixNativeRoot<'namespace>>,
    worktree: Option<OriginalUnixNativeRoot<'namespace>>,
    directories: BTreeMap<Slot, AcquiredUnixChildDirectory<'namespace>>,
    files: BTreeMap<Slot, SealedUnixNativeFile<'namespace>>,
    pending: Vec<FreshUnixNativeFile<'namespace>>,
    locks: Vec<OriginalUnixWriterLock<'namespace>>,
    cas: Option<OriginalUnixCasSentinel<'namespace>>,
    journal: Option<OriginalUnixRestoredJournal<'namespace>>,
    journal_failures: Vec<OriginalUnixRestoredJournalFailure<'namespace>>,
    io_failures: Vec<FreshUnixNativeSqliteIoFailure<'namespace>>,
    file_failures: Vec<FreshUnixNativeFileFailure<'namespace>>,
    directory_failures: Vec<AcquiredUnixChildDirectoryFailure<'namespace>>,
    seal_failures: Vec<UnixNativeFileSealFailure<'namespace>>,
    intent: Option<SealedUnixNativeFile<'namespace>>,
    intent_bytes: Vec<u8>,
    generation_frames: Option<sync_extend_platform_fs::OriginalUnixCloseFrames<'namespace>>,
    completed: bool,
}

pub struct OriginalUnixRestoreFailure<'archive, 'namespace> {
    pub error: ReconcileError,
    original: Option<OriginalUnixRestoredNode<'archive, 'namespace>>,
    pub original_close: Option<UnixOriginalResourceCloseFailure>,
}

impl std::fmt::Debug for OriginalUnixRestoreFailure<'_, '_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("OriginalUnixRestoreFailure")
            .field("error", &self.error)
            .field("original_retained", &self.original.is_some())
            .field("original_close_uncertain", &self.original_close.is_some())
            .finish()
    }
}

pub struct ClosedOriginalUnixRestore {
    resources: ClosedUnixOriginalResources,
    archive_digest: sync_extend_core_model::ContentId,
    generation: Option<(std::path::PathBuf, sync_extend_core_model::ContentId)>,
}
impl ClosedOriginalUnixRestore {
    pub fn actual_closed_descriptors(&self) -> usize {
        self.resources.actual_closed_descriptors()
    }
    pub fn archive_digest(&self) -> &sync_extend_core_model::ContentId {
        &self.archive_digest
    }
    /// Describes the record written after actual runtime closure. Reading this
    /// record alone never grants a new session or restart permission.
    pub fn generation_record(
        &self,
    ) -> Option<(&std::path::Path, &sync_extend_core_model::ContentId)> {
        self.generation
            .as_ref()
            .map(|(path, digest)| (path.as_path(), digest))
    }
}

impl<'archive, 'namespace> OriginalUnixRestoreFailure<'archive, 'namespace> {
    pub fn actual_closed_descriptors(&self) -> usize {
        closed_error_prefix(&self.error)
            + self.original_close.as_ref().map_or(0, |c| c.actual_closed_descriptors)
            + self.original.as_ref().map_or(0, OriginalUnixRestoredNode::nested_closed_descriptors)
    }
    pub fn journal_failures(&self) -> &[OriginalUnixRestoredJournalFailure<'namespace>] {
        self.original.as_ref().map_or(&[], |node| node.journal_failures.as_slice())
    }
    pub fn io_failures(&self) -> &[FreshUnixNativeSqliteIoFailure<'namespace>] {
        self.original.as_ref().map_or(&[], |node| node.io_failures.as_slice())
    }
    pub fn has_retained_originals(&self) -> bool {
        self.original.as_ref().is_some_and(OriginalUnixRestoredNode::has_retained_originals)
            || self
                .original_close
                .as_ref()
                .is_some_and(|failure| failure.retained_parent_scopes() != 0)
    }
    pub fn close_remaining(mut self) -> Self {
        if let Some(mut original) = self.original.take() {
            let mut close = UnixOriginalCloseAttempt::new();
            original.close_resources(&mut close);
            match close.finish() {
                Ok(closed) => keep_closed_prefix(&mut self.error, closed),
                Err(failure) => {
                    let failure = keep_close_error(&mut self.error, failure);
                    let mut combined = UnixOriginalCloseAttempt::new();
                    if let Some(previous) = self.original_close.take() { combined.append_result(Err(previous)); }
                    combined.append_result(Err(failure));
                    self.original_close = combined.finish().err();
                }
            }
            // Ownerless failure shells still carry typed diagnostics and bare
            // prefixes; the getter below checks actual owners, not this Option.
            self.original = Some(original);
        }
        if let Some(original) = self.original_close.take() {
            self.original_close = Some(original.close_remaining());
        }
        self
    }
}
impl Drop for OriginalUnixRestoreFailure<'_, '_> {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            let _ = Box::leak(Box::new(original));
        }
        if let Some(original) = self.original_close.take() {
            original.retain_until_process_exit();
        }
    }
}

pub(super) fn share_native_error(error: &mut std::io::Error) -> std::io::Error {
    let original = std::mem::replace(error, std::io::Error::other("consumed native diagnostic slot"));
    let (reported, retained) = UnixOriginalCloseAttempt::share_error(original);
    *error = retained;
    reported
}

pub(super) fn share_native_io(error: &mut std::io::Error) -> ReconcileError {
    ReconcileError::Io(share_native_error(error))
}

pub(super) fn append_terminal(first: ReconcileError, next: ReconcileError) -> ReconcileError {
    match first {
        ReconcileError::Terminal { first, mut later } => {
            later.push(next);
            ReconcileError::Terminal { first, later }
        },
        first => ReconcileError::Terminal { first: Box::new(first), later: vec![next] },
    }
}

pub(super) fn closed_error_prefix(error: &ReconcileError) -> usize {
    match error {
        ReconcileError::UnixClosedPrefix { first, closed } => closed.actual_closed_descriptors() + closed_error_prefix(first),
        ReconcileError::Terminal { first, later } => closed_error_prefix(first) + later.iter().map(closed_error_prefix).sum::<usize>(),
        _ => 0,
    }
}

pub(super) fn keep_closed_prefix(error: &mut ReconcileError, closed: ClosedUnixOriginalResources) {
    if closed.actual_closed_descriptors() == 0 { return; }
    let first = std::mem::replace(error, ReconcileError::Invariant("consumed terminal diagnostic slot"));
    *error = ReconcileError::UnixClosedPrefix { first: Box::new(first), closed };
}

pub(super) fn keep_close_error(error: &mut ReconcileError, failure: UnixOriginalResourceCloseFailure) -> UnixOriginalResourceCloseFailure {
    let (reported, failure) = failure.into_error_pair();
    let first = std::mem::replace(error, ReconcileError::Invariant("consumed terminal diagnostic slot"));
    *error = append_terminal(first, ReconcileError::Io(reported));
    failure
}

// Legacy display adapter is used only by the unchanged generation wrapper.
// Its callers are an explicit L3/L4 gap, outside this selected root closure.
fn io_error(error: &impl std::fmt::Display) -> ReconcileError {
    ReconcileError::Io(std::io::Error::other(error.to_string()))
}

impl<'archive> PreparedUnixNodeRestore<'archive> {
    pub fn restore_originals<'namespace>(
        self,
        namespace: &'namespace OriginalUnixNamespace,
    ) -> std::result::Result<
        OriginalUnixRestoredNode<'archive, 'namespace>,
        OriginalUnixRestoreFailure<'archive, 'namespace>,
    > {
        let intent_bytes = serde_json::to_vec(
            &serde_json::json!({"format":1,"platform":"unix_acquired_directory",
            "archive_digest":self.archive.digest(),"mapped_journal":self.mapped.digest(),"data":self.data,
            "worktree":self.worktree,"planned_files":self.files.len(),"planned_directories":self.directories.len(),
            "prepared_native_projection":self.native_projection,
            "state":"original_acquisition_intent","restart_authority":false}),
        );
        let mut original = OriginalUnixRestoredNode {
            plan: self,
            data: None,
            worktree: None,
            directories: BTreeMap::new(),
            files: BTreeMap::new(),
            pending: Vec::new(),
            locks: Vec::new(),
            cas: None,
            journal: None,
            journal_failures: Vec::new(),
            io_failures: Vec::new(),
            file_failures: Vec::new(),
            directory_failures: Vec::new(),
            seal_failures: Vec::new(),
            intent: None,
            intent_bytes: Vec::new(),
            generation_frames: None,
            completed: false,
        };
        let restored = (|| -> Result<()> {
            original.plan.check_execution()?;
            original.intent_bytes = intent_bytes?;
            if original.intent_bytes.len() > 65_536 {
                return Err(ReconcileError::ResourceLimit(
                    "original Unix restore intent bytes",
                ));
            }
            namespace.verify_current()?;
            original.plan.check_execution()?;
            original.data = Some(OriginalUnixNativeRoot::acquire_private(
                namespace,
                &original.plan.data,
            )?);
            original.plan.check_execution()?;
            original.worktree = Some(OriginalUnixNativeRoot::acquire_private(
                namespace,
                &original.plan.worktree,
            )?);
            original.plan.check_execution()?;
            let data = original.data.as_ref().expect("acquired original data");
            let worktree = original
                .worktree
                .as_ref()
                .expect("acquired original worktree");
            data.require_empty()?;
            original.plan.check_execution()?;
            worktree.require_empty()?;
            original.plan.check_execution()?;
            if data.key()? == worktree.key()? {
                return Err(ReconcileError::Invariant(
                    "Unix target roots alias one actual directory",
                ));
            }
            match data.create_writer_lock() {
                Ok(lock) => original.locks.push(lock),
                Err(mut failure) => {
                    let error = share_native_io(&mut failure.error);
                    original.file_failures.push(failure);
                    return Err(error);
                }
            }
            original.plan.check_execution()?;
            let intent_slot = Slot::new(true, &["unix-restore.intent"]);
            let file = original.create_file(&intent_slot, 65_536)?;
            original.pending.push(file);
            write_original(
                original
                .pending
                .last_mut()
                .expect("actual intent creator"),
                &[&original.intent_bytes],
                original.plan.execution_deadline,
            )?;
            let file = original.pending.pop().expect("actual intent creator");
            match seal_original(
                file,
                &[&original.intent_bytes], None,
                original.plan.execution_deadline,
            ) {
                Ok(file) => original.intent = Some(file),
                Err(mut failure) => {
                    let error = share_native_io(&mut failure.error);
                    original.seal_failures.push(failure);
                    return Err(error);
                }
            }
            for slot in original.plan.directories.clone() {
                original.plan.check_execution()?;
                original.acquire_directory(slot)?;
            }
            original.plan.check_execution()?;
            let marker = original
                .directories
                .get(&Slot::new(false, &[".sync-extend"]))
                .expect("acquired marker directory");
            match marker.create_writer_lock() {
                Ok(lock) => original.locks.push(lock),
                Err(mut failure) => {
                    let error = share_native_io(&mut failure.error);
                    original.file_failures.push(failure);
                    return Err(error);
                }
            }
            let slots: Vec<_> = original.plan.files.keys().cloned().collect();
            for slot in slots {
                original.plan.check_execution()?;
                let maximum = original.plan.files[&slot].bytes.max(1);
                let file = original.create_file(&slot, maximum)?;
                original.pending.push(file);
                let planned = &original.plan.files[&slot];
                let chunks = original.plan.chunks(planned)?;
                write_original(
                    original
                    .pending
                    .last_mut()
                    .expect("original file creator"),
                    &chunks,
                    original.plan.execution_deadline,
                )?;
                let metadata = planned
                    .projected
                    .as_ref()
                    .map(crate::filesystem::platform_metadata_for_apply)
                    .transpose()?;
                let file = original.pending.pop().expect("original file creator");
                let sealed = match seal_original(
                    file,
                    &chunks, metadata.as_ref(),
                    original.plan.execution_deadline,
                ) {
                    Ok(file) => file,
                    Err(mut failure) => {
                        let error = share_native_io(&mut failure.error);
                        original.seal_failures.push(failure);
                        return Err(error);
                    }
                };
                original.files.insert(slot, sealed);
                original.plan.check_execution()?;
            }
            for name in [
                "journal.sqlite",
                "journal.sqlite-wal",
                "journal.sqlite-journal",
                "journal.sqlite-shm",
            ] {
                let maximum = if name == "journal.sqlite" {
                    original.plan.bounds.maximum_journal_bytes as u64
                } else {
                    original.plan.bounds.journal_sidecar_bytes
                };
                let file = original.create_file(&Slot::new(true, &[name]), maximum)?;
                original.pending.push(file);
            }
            write_original(
                &mut original.pending[0],
                &[original.plan.mapped.bytes()],
                original.plan.execution_deadline,
            )?;
            original.plan.check_execution()?;
            match original
                .data
                .as_ref()
                .expect("actual data")
                .create_cas_sentinel()
            {
                Ok(cas) => original.cas = Some(cas),
                Err(mut failure) => {
                    let error = share_native_io(&mut failure.error);
                    original.file_failures.push(failure);
                    return Err(error);
                }
            }
            original.plan.check_execution()?;
            let files: [FreshUnixNativeFile<'namespace>; 4] = std::mem::take(&mut original.pending)
                .try_into()
                .ok()
                .expect("exact planned four original SQLite creators");
            let io = match FreshUnixNativeSqliteIo::acquire(
                files,
                original.cas.take().expect("actual CAS sentinel"),
            ) {
                Ok(io) => io,
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    original.io_failures.push(failure);
                    return Err(ReconcileError::Io(error));
                }
            };
            let opened = match original.plan.execution_deadline {
                Some(end) => OriginalUnixRestoredJournal::open_original_until(
                    io,
                    &original.plan.mapped,
                    original.plan.archive.space(),
                    original.plan.inspection,
                    end,
                ),
                None => OriginalUnixRestoredJournal::open_original(
                io,
                &original.plan.mapped,
                original.plan.archive.space(),
                original.plan.inspection,
            ),
            };
            match opened {
                Ok(journal) => original.journal = Some(journal),
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    original.journal_failures.push(failure);
                    return Err(ReconcileError::Journal(error));
                }
            }
            crate::fault::checkpoint("unix_restore_original_journal_opened");
            original.verify()?;
            original.plan.check_execution()?;
            original.completed = true;
            Ok(())
        })();
        match restored {
            Ok(()) => Ok(original),
            Err(error) => Err(OriginalUnixRestoreFailure {
                error,
                original: Some(original),
                original_close: None,
            }),
        }
    }
}

impl<'archive, 'namespace> OriginalUnixRestoredNode<'archive, 'namespace> {
    fn create_file(
        &mut self,
        slot: &Slot,
        maximum: u64,
    ) -> Result<FreshUnixNativeFile<'namespace>> {
        self.plan.check_execution()?;
        let parent = slot.parent();
        let created = if parent.parts.is_empty() {
            let root = if slot.data {
                self.data.as_ref()
            } else {
                self.worktree.as_ref()
            }
            .expect("original root");
            root.create_file(slot.name(), maximum)
        } else {
            self.directories
                .get(&parent)
                .expect("planned acquired parent")
                .create_file(slot.name(), maximum)
        };
        created.map_err(|mut failure| {
            let error = share_native_io(&mut failure.error);
            self.file_failures.push(failure);
            error
        })
    }
    fn acquire_directory(&mut self, slot: Slot) -> Result<()> {
        self.plan.check_execution()?;
        let parent = slot.parent();
        let acquired = if parent.parts.is_empty() {
            let root = if slot.data {
                self.data.as_ref()
            } else {
                self.worktree.as_ref()
            }
            .expect("original root");
            root.acquire_new_child(slot.name())
        } else {
            self.directories
                .get(&parent)
                .expect("planned acquired parent")
                .acquire_new_child(slot.name())
        };
        match acquired {
            Ok(directory) => {
                self.directories.insert(slot, directory);
                self.plan.check_execution()
            }
            Err(mut failure) => {
                let error = share_native_io(&mut failure.error);
                self.directory_failures.push(failure);
                Err(error)
            }
        }
    }
    pub fn verify(&mut self) -> Result<()> {
        self.plan.check_execution()?;
        self.data
            .as_ref()
            .ok_or(ReconcileError::Invariant("original Unix data closed"))?
            .verify()?;
        self.worktree
            .as_ref()
            .ok_or(ReconcileError::Invariant("original Unix worktree closed"))?
            .verify()?;
        for lock in &self.locks {
            self.plan.check_execution()?;
            lock.verify()?;
        }
        if self.directories.len() != self.plan.directories.len()
            || self.files.len() != self.plan.files.len()
        {
            return Err(ReconcileError::Invariant(
                "complete original Unix object membership differs",
            ));
        }
        for directory in self.directories.values() {
            self.plan.check_execution()?;
            directory.verify()?;
        }
        for (slot, file) in &self.files {
            self.plan.check_execution()?;
            let planned = &self.plan.files[slot];
            let chunks = self.plan.chunks(planned)?;
            verify_original(file, &chunks, self.plan.execution_deadline)?;
            if file.bytes()? != planned.bytes {
                return Err(ReconcileError::Invariant(
                    "sealed original Unix file bytes differ",
                ));
            }
            let mut hash = blake3::Hasher::new();
            for chunk in chunks {
                for part in chunk.chunks(64 * 1024) {
                    self.plan.check_execution()?;
                    hash.update(part);
            }
            }
            self.plan.check_execution()?;
            if sync_extend_core_model::ContentId::from_hasher(&hash) != planned.digest {
                return Err(ReconcileError::Invariant(
                    "sealed original Unix ordered digest differs",
                ));
            }
            if let Some(expected) = &planned.projected {
                let observed = crate::filesystem::portable_metadata_from_capture(file.metadata()?)?;
                if !expected.matches_observed(&observed) {
                    return Err(ReconcileError::Unstable);
                }
            }
        }
        verify_original(
            self.intent
            .as_ref()
            .ok_or(ReconcileError::Invariant("original Unix intent absent"))?,
            &[&self.intent_bytes],
            self.plan.execution_deadline,
        )?;
        self.journal
            .as_mut()
            .ok_or(ReconcileError::Invariant("original Unix Journal absent"))?
            .verify()?;
        self.plan.check_execution()
    }
    fn has_retained_originals(&self) -> bool {
        self.data.is_some() || self.worktree.is_some() || self.journal.is_some()
            || self.cas.is_some() || self.intent.is_some() || self.generation_frames.is_some()
            || !self.directories.is_empty() || !self.files.is_empty() || !self.pending.is_empty() || !self.locks.is_empty()
            || self.journal_failures.iter().any(OriginalUnixRestoredJournalFailure::has_retained_originals)
            || self.io_failures.iter().any(FreshUnixNativeSqliteIoFailure::has_retained_originals)
            || self.file_failures.iter().any(|f| f.original.is_some() || f.failed_create.is_some())
            || self.seal_failures.iter().any(|f| f.original.is_some())
            || self.directory_failures.iter().any(|f| f.acquired.is_some() || f.original_close.as_ref().is_some_and(|c| c.retained_parent_scopes() != 0))
    }

    fn nested_closed_descriptors(&self) -> usize {
        self.journal_failures.iter().map(OriginalUnixRestoredJournalFailure::actual_closed_descriptors).sum::<usize>()
            + self.io_failures.iter().map(FreshUnixNativeSqliteIoFailure::actual_closed_descriptors).sum::<usize>()
            + self.directory_failures.iter().filter_map(|f| f.original_close.as_ref()).map(|c| c.actual_closed_descriptors).sum::<usize>()
    }

    fn close_resources(&mut self, close: &mut UnixOriginalCloseAttempt) {
        let previous_journal = std::mem::take(&mut self.journal_failures);
        let previous_io = std::mem::take(&mut self.io_failures);
        if let Some(journal) = self.journal.take() {
            match journal.close_retaining() {
                Ok(closed) => close.append_result(Ok(closed)),
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    close.note_error(std::io::Error::other(error));
                    self.journal_failures.push(failure);
                }
            }
        }
        // A newly failed terminal is retained, not immediately replayed. Only
        // failures from an earlier explicit attempt enter close_remaining.
        for failure in previous_journal {
            let (error, failure) = failure.close_remaining().into_error_pair();
            close.note_error(std::io::Error::other(error));
            self.journal_failures.push(failure);
        }
        for failure in previous_io {
            let (error, failure) = failure.close_remaining().into_error_pair();
            close.note_error(error);
            self.io_failures.push(failure);
        }
        if self
            .journal_failures
            .iter()
            .any(OriginalUnixRestoredJournalFailure::has_retained_originals)
            || self
                .io_failures
                .iter()
                .any(FreshUnixNativeSqliteIoFailure::has_retained_originals)
        {
            // Live original SQLite work keeps every writer/CAS lock and the
            // complete native prefix until that same connection/IO ends.
            return;
        }
        if let Some(frames) = self.generation_frames.take() {
            close.append_result(frames.close_retaining());
        }
        for (_, file) in std::mem::take(&mut self.files) {
            close.append_result(file.close_retaining());
        }
        for file in std::mem::take(&mut self.pending) {
            close.append_result(file.close_retaining());
        }
        for mut failure in std::mem::take(&mut self.seal_failures) {
            close.note_error(share_native_error(&mut failure.error));
            if let Some(file) = failure.original.take() {
                close.append_result(file.close_retaining());
            }
        }
        for mut failure in std::mem::take(&mut self.file_failures) {
            close.note_error(share_native_error(&mut failure.error));
            if let Some(file) = failure.original.take() {
                close.append_result(file.close_retaining());
            }
            if let Some(file) = failure.failed_create.take() {
                close.append_result(file.close_retaining());
            }
        }
        if let Some(file) = self.intent.take() {
            close.append_result(file.close_retaining());
        }
        for lock in std::mem::take(&mut self.locks) {
            close.append_result(lock.close_retaining());
        }
        if let Some(cas) = self.cas.take() {
            close.append_result(cas.close_retaining());
        }
        for mut failure in std::mem::take(&mut self.directory_failures) {
            close.note_error(share_native_error(&mut failure.error));
            if let Some(directory) = failure.acquired.take() {
                close.append_result(directory.close_retaining());
            }
            if let Some(failure) = failure.original_close.take() {
                close.append_result(Err(failure));
            }
        }
        for (_, directory) in std::mem::take(&mut self.directories).into_iter().rev() {
            close.append_result(directory.close_retaining());
        }
        if let Some(root) = self.worktree.take() {
            close.append_result(root.close_retaining());
        }
        if let Some(root) = self.data.take() {
            close.append_result(root.close_retaining());
        }
    }
    pub fn close_retaining(
        mut self,
    ) -> std::result::Result<
        ClosedOriginalUnixRestore,
        OriginalUnixRestoreFailure<'archive, 'namespace>,
    > {
        let mut first = if self.completed {
            self.verify().err()
        } else {
            Some(ReconcileError::Invariant(
                "original Unix restore incomplete",
            ))
        };
        let mut close = UnixOriginalCloseAttempt::new();
        self.close_resources(&mut close);
        if let Err(error) = self.plan.check_execution() {
            first = Some(match first {
                Some(first) => append_terminal(first, error),
                None => error,
            });
        }
        match close.finish() {
            Ok(resources) => match first {
                None => Ok(ClosedOriginalUnixRestore {
                    resources,
                    archive_digest: self.plan.archive.digest().clone(),
                    generation: None,
                }),
                Some(mut error) => {
                    keep_closed_prefix(&mut error, resources);
                    Err(OriginalUnixRestoreFailure { error, original: Some(self), original_close: None })
                }
            },
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                let terminal = ReconcileError::Io(error);
                let error = match first { Some(first) => append_terminal(first, terminal), None => terminal };
                Err(OriginalUnixRestoreFailure { error, original: Some(self), original_close: Some(failure) })
            }
        }
    }
}

impl Drop for OriginalUnixRestoredNode<'_, '_> {
    fn drop(&mut self) {
        // Unconsumed actual objects survive cancellation; destructors issue no
        // success receipt or pathname deletion, and no source is re-adopted.
        macro_rules! keep {
            ($field:ident) => {
                if let Some(value) = self.$field.take() {
                    let _ = Box::leak(Box::new(value));
                }
            };
        }
        keep!(journal);
        keep!(data);
        keep!(worktree);
        keep!(cas);
        keep!(intent);
        keep!(generation_frames);
        macro_rules! keep_all {
            ($field:ident) => {
                if !self.$field.is_empty() {
                    let _ = Box::leak(Box::new(std::mem::take(&mut self.$field)));
                }
            };
        }
        keep_all!(directories);
        keep_all!(files);
        keep_all!(pending);
        keep_all!(locks);
        keep_all!(journal_failures);
        keep_all!(io_failures);
        keep_all!(file_failures);
        keep_all!(directory_failures);
        keep_all!(seal_failures);
    }
}
