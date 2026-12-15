//! Existing-only stopped LocalSpace identity for a single configuration edit.
//! No migration, SQLite CREATE, CAS access, or native mutation authority.
use crate::{verified_existing_local_identity, Journal, ReconcileError, Result, SpaceId};
use std::{io, path::{Path, PathBuf}};
use sync_extend_platform_fs::{WindowsExistingDirectory, WriterOwner, WindowsOriginalCloseAttempt};

pub struct WindowsStoppedSpace {
    pub space_id: SpaceId,
    data: PathBuf,
    worktree: PathBuf,
    journal: Option<Journal>,
    data_writer: Option<WriterOwner>,
    worktree_writer: Option<WriterOwner>,
    metadata: Option<WindowsExistingDirectory>,
    root: Option<WindowsExistingDirectory>,
}

fn writer(path: &Path) -> Result<WriterOwner> {
    WriterOwner::acquire_existing_stopped_capture(path).map_err(|failure| {
        if let Some(original) = failure.original_resources { original.retain_until_process_exit(); }
        failure.error.into()
    })
}

impl WindowsStoppedSpace {
    pub fn open(data: &Path, expected: &SpaceId) -> Result<Self> {
        Self::open_selected(data, Some(expected))
    }
    /// Discover the identity only from the same existing stopped Journal while
    /// retaining its real data writer. This never initializes a replacement.
    pub fn open_existing(data: &Path) -> Result<Self> {
        Self::open_selected(data, None)
    }
    fn open_selected(data: &Path, expected: Option<&SpaceId>) -> Result<Self> {
        // Not observable before verified_existing_local_identity replaces this
        // placeholder. It creates no Journal row, space, marker or writer file.
        let mut result = Self { space_id: "00000000000000000000000000000000".parse()?, data: data.into(), worktree: PathBuf::new(),
            journal: None, data_writer: None, worktree_writer: None, metadata: None, root: None };
        let opened = (|| -> Result<()> {
        result.metadata = Some(WindowsExistingDirectory::open(data, None)?);
        result.data_writer = Some(writer(data)?);
        result.journal = Some(Journal::open_stopped_capture_existing(&data.join("journal.sqlite"), crate::LocalLimits::default().max_storage_entries)
            .map_err(|failure| {
                let error = ReconcileError::Invariant("existing stopped Journal could not be opened");
                let original = failure.close_remaining();
                if original.has_retained_originals() { let _ = Box::leak(Box::new(original)); }
                error
            })?);
            let (space_id, _, worktree) = verified_existing_local_identity(data, result.journal.as_ref().expect("retained Journal"))?;
            if expected.is_some_and(|expected| &space_id != expected) { return Err(ReconcileError::Invariant("configured export space identity differs")); }
            result.space_id = space_id.clone();
            result.worktree = worktree;
            result.root = Some(WindowsExistingDirectory::open(&result.worktree, None)?);
            result.worktree_writer = Some(writer(&result.worktree.join(".sync-extend"))?);
            if crate::read_marker(&result.worktree.join(".sync-extend/space-id"))? != space_id {
                return Err(ReconcileError::Invariant("actual worktree marker differs from stopped Journal"));
            }
            result.verify()
        })();
        if let Err(error) = opened { let _ = result.close(); return Err(error); }
        Ok(result)
    }

    pub fn worktree_path(&self) -> &Path { &self.worktree }
    pub fn metadata_identities(&self) -> Vec<sync_extend_platform_fs::FileKey> {
        self.metadata.as_ref().expect("retained metadata").identities()
    }
    pub fn verify(&self) -> Result<()> {
        self.metadata.as_ref().ok_or(ReconcileError::Invariant("stopped metadata ended"))?.verify()?;
        self.root.as_ref().ok_or(ReconcileError::Invariant("stopped worktree ended"))?.verify()?;
        self.data_writer.as_ref().ok_or(ReconcileError::Invariant("stopped metadata writer ended"))?.verify(&self.data)?;
        self.worktree_writer.as_ref().ok_or(ReconcileError::Invariant("stopped worktree writer ended"))?.verify(&self.worktree.join(".sync-extend"))?;
        self.journal.as_ref().ok_or(ReconcileError::Invariant("stopped Journal ended"))?.verify_stopped_capture_originals()?;
        if crate::read_marker(&self.worktree.join(".sync-extend/space-id"))? != self.space_id {
            return Err(ReconcileError::Invariant("actual stopped worktree marker changed"));
        }
        Ok(())
    }

    /// A failed Journal close retains both writers until process exit. Never
    /// present Drop, a replacement writer, or a later retry as a clean terminal.
    pub fn close(mut self) -> Result<()> {
        let verified = if self.journal.is_some() && self.root.is_some() && self.worktree_writer.is_some() {
            self.verify()
        } else { Err(ReconcileError::Invariant("incomplete stopped space refused")) };
        if let Some(journal) = self.journal.take() {
            if let Err(original) = journal.close_stopped_capture_resources_retaining() {
                original.retain_until_process_exit();
                let _ = Box::leak(Box::new(self));
                return Err(ReconcileError::Invariant("original stopped Journal close uncertain"));
            }
        }
        let mut close = WindowsOriginalCloseAttempt::new();
        if let Some(writer) = self.worktree_writer.take() { writer.close_into_attempt(&mut close); }
        if let Some(writer) = self.data_writer.take() { writer.close_into_attempt(&mut close); }
        if let Some(root) = self.root.take() { close.append_result(root.close_retaining()); }
        if let Some(metadata) = self.metadata.take() { close.append_result(metadata.close_retaining()); }
        if let Err(original) = close.finish() {
            let _ = original.retain_and_report();
            return Err(io::Error::other("original stopped writer close uncertain").into());
        }
        verified
    }
}
