use crate::{LocalSpace, Result};
use sync_extend_core_model::EntryId;
use sync_extend_journal::GcDisposalAudit;

impl LocalSpace {
    pub fn gc_disposals(&self) -> Result<Vec<GcDisposalAudit>> {
        self.verify_root()?;
        Ok(self
            .journal
            .gc_disposals(&self.space_id, self.limits.max_storage_entries)?)
    }

    pub fn prepare_gc_disposal(&mut self, id: &EntryId) -> Result<GcDisposalAudit> {
        self.verify_root()?;
        if let Some(old) = self
            .gc_disposals()?
            .into_iter()
            .find(|d| d.intent.execution_id == *id)
        {
            return Ok(old);
        }
        self.prepare_gc_disposal_platform(id)
    }

    pub fn execute_gc_disposal(&mut self, id: &EntryId) -> Result<GcDisposalAudit> {
        self.execute_gc_disposal_bounded(id, 4 * 1024 * 1024)
    }

    /// Limit the bytes this invocation may dispose of under the single execution fence.
    pub fn execute_gc_disposal_bounded(
        &mut self,
        id: &EntryId,
        max_object_bytes: u32,
    ) -> Result<GcDisposalAudit> {
        if !(1..=4 * 1024 * 1024).contains(&max_object_bytes) {
            return Err(crate::ReconcileError::ResourceLimit("GC disposal byte budget"));
        }
        self.verify_root()?;
        if let Some(old) = self
            .gc_disposals()?
            .into_iter()
            .find(|d| d.intent.execution_id == *id)
        {
            if matches!(
                old.state,
                sync_extend_journal::GcDisposalState::Restored
                    | sync_extend_journal::GcDisposalState::Deleted
            ) {
                return Ok(old);
            }
        }
        self.execute_gc_disposal_platform(id, max_object_bytes)
    }

    #[cfg(not(windows))]
    fn prepare_gc_disposal_platform(&self, _id: &EntryId) -> Result<GcDisposalAudit> {
        Err(crate::ReconcileError::Invariant(
            "GC disposal preparation requires Windows fixed local NTFS",
        ))
    }
    #[cfg(not(windows))]
    fn execute_gc_disposal_platform(&self, _id: &EntryId, _max_object_bytes: u32) -> Result<GcDisposalAudit> {
        Err(crate::ReconcileError::Invariant(
            "GC disposition requires Windows fixed local NTFS",
        ))
    }
}
