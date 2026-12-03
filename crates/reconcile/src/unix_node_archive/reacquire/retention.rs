//! Transfer the generation's actual CAS custody, never an independently opened
//! duplicate, to the same-Journal retention issuer and terminal close path.
use super::*;
use sync_extend_journal::{OriginalUnixRetainedMember, OriginalUnixRetentionBoundary};

impl ReacquiredOriginalUnixNode<'_, '_> {
    pub(super) fn require_uncontrolled_local_turn(&self) -> Result<()> {
        if self.pending_forwarded.is_some() || self.history.is_some() || !self.history_pending.is_empty() {
            return Err(ReconcileError::Invariant("complete the current forwarded page or close the retention owner before another turn"));
        }
        Ok(())
    }
    pub(super) fn verify_history_members(&self) -> Result<()> {
        for member in self.history_pending.values() { member.verify()?; }
        if let Some(history) = &self.history { history.verify_members()?; }
        Ok(())
    }
    pub fn retained_history(&self) -> Option<&sync_extend_journal::OriginalUnixHistoryRetention<'_>> {
        self.history.as_ref()
    }
    /// Explicit native-owner entry. Restored descriptive pins are not adopted:
    /// this issues a fresh independent ID over this generation's actual members.
    pub fn retain_history_members(&mut self) -> Result<(sync_extend_core_model::EntryId, ContentId)> {
        self.change_history_members(None)
    }
    pub fn release_history_members(&mut self, id: &sync_extend_core_model::EntryId, mapping: &ContentId) -> Result<(sync_extend_core_model::EntryId, ContentId)> {
        self.change_history_members(Some((id, mapping)))
    }
    fn change_history_members(&mut self, release: Option<(&sync_extend_core_model::EntryId, &ContentId)>) -> Result<(sync_extend_core_model::EntryId, ContentId)> {
        let budget = self.journal.as_ref().ok_or(ReconcileError::Invariant("original retention Journal absent"))?
            .original_retention_control_budget()?;
        let result = budget.with_scope(|| -> Result<_> {
            self.verify()?;
            self.require_uncontrolled_local_turn()?;
            // Check the expanded terminal spelling before SQL or custody moves.
            let mut future = self.record.clone();
            let widest = ContentId::hash(&[]);
            future.set_retention_boundary(OriginalUnixRetentionBoundary { revision: 256,
                head: Some(widest.clone()), basis: Some(widest.clone()), gc: Some(widest) });
            self.require_next_close_budget(&future, &[], 0)?;
            for object in &self.record.objects {
                budget.check()?;
                if object.role != "data_file" || !object.path.starts_with("cas/objects/") { continue; }
                let id: ContentId = object.path.rsplit('/').next().ok_or(ReconcileError::Invariant("CAS member name absent"))?.parse()?;
                let path = format!("cas/objects/{}/{}", &id.as_str()[..2], id);
                if path != object.path || object.digest.as_ref() != Some(&id)
                    || self.history_pending.contains_key(&id)
                { return Err(ReconcileError::Invariant("exact unique original CAS retention member")); }
                let slot = slot(object)?;
                let member = if let Some(original) = self.observed.remove(&slot) {
                    OriginalUnixRetainedMember::Observed(original)
                } else if let Some(original) = self.created.remove(&slot) {
                    OriginalUnixRetainedMember::Created(original)
                } else { return Err(ReconcileError::Invariant("original CAS custody is absent")); };
                self.history_pending.insert(id, member);
            }
            let token = self.journal.as_mut().ok_or(ReconcileError::Invariant("original retention Journal absent"))?
                .prepare_original_history_retention(
                    self.data.as_ref().ok_or(ReconcileError::Invariant("original retention data root absent"))?,
                    self.worktree.as_ref().ok_or(ReconcileError::Invariant("original retention worktree root absent"))?,
                    self.record_file.as_ref().ok_or(ReconcileError::Invariant("original retention generation file absent"))?,
                    &mut self.history_pending)?;
            self.history = Some(token);
            let journal = self.journal.as_mut().expect("same Journal");
            let token = self.history.as_mut().expect("same original member token");
            if let Some((id, digest)) = release {
                journal.bind_original_history_release(token, id, digest, &mut self.history_pending)?;
                journal.release_original_history(token)?;
            } else {
                journal.retain_original_history(token)?;
            }
            let result = (token.retention_id().clone(), token.mapping_digest()?);
            self.refresh_retention_record()?;
            budget.check()?;
            Ok(result)
        });
        if result.is_err() { self.poisoned = true; }
        result
    }

    pub(super) fn refresh_retention_record(&mut self) -> Result<()> {
        let journal = self.journal.as_mut().ok_or(ReconcileError::Invariant("original retention Journal absent"))?;
        let observed = journal.observe_original_session()?;
        // Journal local_turns starts at zero on each real reacquisition;
        // Record.turns is cumulative. Control writers never advance either.
        if observed.root != self.record.root || observed.local_turns > self.record.turns {
            return Err(ReconcileError::Invariant("retention control cannot change root or local-commit turns"));
        }
        self.record.rows = observed.rows;
        self.record.set_retention_boundary(journal.original_retention_boundary()?);
        Ok(())
    }

    pub(super) fn close_history_members(&mut self) -> Result<()> {
        if let Some(history) = self.history.as_mut() {
            let budget = self.journal.as_ref().ok_or(ReconcileError::Invariant("original retention Journal absent"))?.original_retention_control_budget()?;
            history.close_members(&budget)?;
        }
        Ok(())
    }

    pub(super) fn verify_retention_generations(&mut self) -> Result<()> {
        let actual = self.journal.as_mut().ok_or(ReconcileError::Invariant("original retention audit Journal absent"))?
            .original_retention_boundary()?;
        if actual != self.record.retention_boundary() {
            return Err(ReconcileError::Invariant("actual retention chain differs from original generation endpoint"));
        }
        let mut current = self.record.clone();
        while current.generation > 0 {
            self.check_execution()?;
            let name = format!("unix-generation-{:04}.frames", current.generation - 1);
            let file = self.observed.get(&Slot::new(true, &[&name]))
                .ok_or(ReconcileError::Invariant("actual predecessor retention observation missing"))?;
            let bytes = read_observed(file, self.execution_deadline)?;
            let digest = super::super::plan::hash_until(&bytes, self.execution_deadline)?;
            let previous = budget::decode(&bytes)?;
            if previous.retention_revision > current.retention_revision {
                return Err(ReconcileError::Invariant("retention revision moved backwards"));
            }
            if previous.retention_revision != current.retention_revision {
                self.journal.as_mut().expect("same actual Journal").verify_original_retention_lineage(
                    &previous.retention_boundary(), &current.retention_boundary(), &previous.rows,
                    previous.generation, &digest, previous.turns == current.turns)?;
            } else if previous.turns == current.turns && (previous.rows != current.rows
                || previous.retention_boundary() != current.retention_boundary()) {
                return Err(ReconcileError::Invariant("same-turn generation changed without an exact control chain"));
            }
            current = previous;
        }
        Ok(())
    }
}
