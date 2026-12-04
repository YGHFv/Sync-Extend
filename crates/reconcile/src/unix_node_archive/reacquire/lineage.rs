use super::*;
impl ReacquiredOriginalUnixNode<'_, '_> {
    pub(super) fn verify_predecessors(
        &self,
        archive_root: &sync_extend_core_model::SnapshotId,
    ) -> Result<()> {
        self.check_execution()?;
        let read = |slot: &Slot, maximum: usize| self.held_metadata_bytes(slot, maximum);
        super::forwarded_subtree::verify_lineage(&self.record, &read)?;
        let mut current = self.record.clone();
        while current.generation > 0 {
            self.check_execution()?;
            if let Some(pending) = &current.pending_forwarded { pending.verify_record(&current, &read)?; }
            let index = current.generation - 1;
            let name = format!("unix-generation-{index:04}.frames");
            let slot = Slot::new(true, &[&name]);
            let object = find_object(&current.objects, self.execution_deadline,
                |o| o.role == "generation_record" && o.path == name)?
                .ok_or(ReconcileError::Invariant(
                    "Unix immediate predecessor member absent",
                ))?;
            let file = self.observed.get(&slot).ok_or(ReconcileError::Invariant(
                "Unix predecessor lacks actual original observation",
            ))?;
            let bytes = read_observed(file, self.execution_deadline)?;
            let digest = super::super::plan::hash_until(&bytes, self.execution_deadline)?;
            if current.predecessor.as_ref() != Some(&digest)
                || object.digest.as_ref() != Some(&digest)
            {
                return Err(ReconcileError::Invariant(
                    "Unix predecessor digest binding differs",
                ));
            }
            let previous = budget::decode(&bytes)?;
            if previous.generation != index
                || previous.archive != current.archive
                || previous.space != current.space
                || previous.source != current.source
                || previous.adoption_image != current.adoption_image
                || previous.namespace != current.namespace
                || previous.data != current.data
                || previous.worktree != current.worktree
                || previous.database != current.database
                || previous.turns > current.turns
                || previous.retention_revision > current.retention_revision
                || previous.maintenance_revision>current.maintenance_revision
            {
                return Err(ReconcileError::Invariant(
                    "Unix predecessor original generation binding differs",
                ));
            }
            // Protected data/receipt/intent ancestry is append-only. Worktree
            // captures may change only through later fixed local commits.
            for old in &previous.objects {
                self.check_execution()?;
                let protected_work = matches!(old.role.as_str(), "work_file" | "work_directory")
                    && old.path.starts_with(".sync-extend/unix-retained-");
                if old.role.starts_with("work_") && !protected_work {
                    continue;
                }
                let next = find_object(&current.objects, self.execution_deadline,
                    |o| o.path == old.path && o.role == old.role)?;
                let Some(next) = next else {
                    if previous.maintenance_revision < current.maintenance_revision && old.role == "data_file"
                        && old.digest.as_ref().is_some_and(|id| old.path == format!("cas/objects/{}/{}", &id.as_str()[..2], id)) { continue; }
                    return Err(ReconcileError::Invariant("Unix generation lost protected predecessor member"));
                };
                if serde_json::to_vec(old)? != serde_json::to_vec(next)? {
                    return Err(ReconcileError::Invariant(
                        "Unix protected predecessor member changed",
                    ));
                }
            }
            // A pin control cannot change the manifest. Complete control-family
            // differences are checked after the same original Journal is open,
            // before returning any writable generation owner to the caller.
            if previous.turns == current.turns
                && (previous.root != current.root
                    || previous.retention_revision == current.retention_revision && previous.maintenance_revision==current.maintenance_revision && previous.rows != current.rows)
            {
                return Err(ReconcileError::Invariant(
                    "Unix generation changed without committed local turn",
                ));
            }
            if let Some(pending) = &previous.pending_forwarded { pending.verify_successor(&previous, &current, &read)?; }
            current = previous;
        }
        if current.predecessor.is_some()
            || current.turns != 0
            // This root was freshly audited from the same immutable byte-owned
            // archive by the enclosing reacquire call, before this node existed.
            || &current.root != archive_root
        {
            return Err(ReconcileError::Invariant(
                "original Unix generation zero lineage differs",
            ));
        }
        self.check_execution()?;
        Ok(())
    }
}
