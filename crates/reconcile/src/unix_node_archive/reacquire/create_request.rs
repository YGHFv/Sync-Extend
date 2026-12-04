//! Immutable admission for one existing Unix CREATE consumer, before writer locks.
use super::*;
use sync_extend_core_model::{PortablePath, SnapshotId};

/// A borrowed single-file request, bound to one archive and actual closed record.
/// Preparation grants no creator, Materialize, Dispose, retention or GC authority.
/// The live consumer repeats all existing native, Journal and future-close audits.
pub struct OriginalUnixRootFileRequest<'request> {
    archive: &'request VerifiedNodeStateArchive,
    generation: u32,
    record: ContentId,
    name: &'request str,
    bytes: &'request [u8],
    inspection: NodeInspectionBounds,
    bounds: UnixNodeRestoreBounds,
    execution_deadline: Option<std::time::Instant>,
}

/// Returned only after the real CREATE and the same owner's next-generation close.
/// This local snapshot is not a forwarded-page Applied or remote backup receipt.
pub struct OriginalUnixRootFileOutcome {
    pub snapshot: SnapshotId,
    pub closed: ClosedReacquiredUnixGeneration,
}

impl<'request> OriginalUnixRootFileRequest<'request> {
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        archive: &'request VerifiedNodeStateArchive,
        generation: u32,
        record: &ContentId,
        name: &'request str,
        bytes: &'request [u8],
        inspection: NodeInspectionBounds,
        bounds: UnixNodeRestoreBounds,
    ) -> Result<Self> {
        Self::prepare_inner(archive, generation, record, name, bytes, inspection, bounds, None)
    }

    /// Preserve one caller end through actual record acquisition, CREATE and close.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_until(
        archive: &'request VerifiedNodeStateArchive,
        generation: u32,
        record: &ContentId,
        name: &'request str,
        bytes: &'request [u8],
        inspection: NodeInspectionBounds,
        bounds: UnixNodeRestoreBounds,
        deadline: std::time::Instant,
    ) -> Result<Self> {
        Self::prepare_inner(archive, generation, record, name, bytes, inspection, bounds, Some(deadline))
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_inner(
        archive: &'request VerifiedNodeStateArchive,
        generation: u32,
        record: &ContentId,
        name: &'request str,
        bytes: &'request [u8],
        inspection: NodeInspectionBounds,
        bounds: UnixNodeRestoreBounds,
        execution_deadline: Option<std::time::Instant>,
    ) -> Result<Self> {
        super::super::plan::check_execution(execution_deadline)?;
        inspection.validate()?;
        bounds.validate()?;
        let path = PortablePath::new(name)?;
        if path.as_str().contains('/')
            || [".sync-extend", ".git", ".sync-tmp"]
                .iter()
                .any(|reserved| name.eq_ignore_ascii_case(reserved))
        {
            return Err(ReconcileError::Invariant(
                "prepared original Unix root file name",
            ));
        }
        if generation
            .checked_add(1)
            .is_none_or(|next| next >= budget::MAX_GENERATIONS)
            || bytes.len() as u64 > bounds.maximum_file_bytes
            || bytes.len() > 32 * 1024 * 1024
        {
            return Err(ReconcileError::ResourceLimit(
                "prepared original Unix root file bounds",
            ));
        }
        super::super::plan::check_execution(execution_deadline)?;
        Ok(Self {
            archive,
            generation,
            record: record.clone(),
            name,
            bytes,
            inspection,
            bounds,
            execution_deadline,
        })
    }

    // Invoked only on the retained, digest-checked original record. Failure
    // takes the existing early typed-close path, before worktree/writer locks.
    pub(super) fn verify_closed_record(
        &self,
        archive: &VerifiedNodeStateArchive,
        record: &budget::Record,
        digest: &ContentId,
        prior: budget::Object,
    ) -> Result<()> {
        super::super::plan::check_execution(self.execution_deadline)?;
        if !std::ptr::eq(self.archive, archive)
            || self.record != *digest
            || self.generation != record.generation
            || record.archive != *archive.digest()
        {
            return Err(ReconcileError::Invariant(
                "prepared original Unix root file record scope",
            ));
        }
        for object in &record.objects {
            super::super::plan::check_execution(self.execution_deadline)?;
            if object.role.starts_with("work_") && object.path == self.name {
                return Err(ReconcileError::Invariant(
                    "prepared original Unix root file destination collision",
                ));
            }
        }
        // Complete record membership supplies directory presence, not live
        // creators. Missing ancestry is refused by the shared pure planner.
        let mut directories = std::collections::BTreeSet::new();
        for object in &record.objects {
            super::super::plan::check_execution(self.execution_deadline)?;
            if object.role == "data_directory" { directories.insert(slot(object)?); }
        }
        create_admission::plan_root_file(
            record,
            self.name,
            self.bytes,
            self.bounds,
            &directories,
            prior,
            digest,
            self.execution_deadline,
        )?;
        Ok(())
    }

    /// Consume once through the existing CREATE and typed close endpoints.
    /// A late error can have native effects. It returns the same retained owner,
    /// including its poison state, and never synthesizes a clean close witness.
    /// Callers must handle the failure's `close_remaining`/retention contract.
    pub fn apply<'namespace>(
        self,
        namespace: &'namespace OriginalUnixNamespace,
        data: &Path,
        worktree: &Path,
    ) -> std::result::Result<
        OriginalUnixRootFileOutcome,
        UnixGenerationReacquireFailure<'request, 'namespace>,
    > {
        let mut node = self.archive.reacquire_unix_generation_for_create(
            namespace,
            data,
            worktree,
            self.generation,
            &self.record,
            self.inspection,
            self.bounds,
            None,
            Some(&self),
            self.execution_deadline,
            None,
            None,
        )?;
        let snapshot = match node.create_root_file(self.name, self.bytes) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                return Err(UnixGenerationReacquireFailure {
                    error,
                    original: Some(node),
                    original_close: None,
                })
            }
        };
        node.close_next_generation()
            .map(|closed| OriginalUnixRootFileOutcome { snapshot, closed })
    }
}
