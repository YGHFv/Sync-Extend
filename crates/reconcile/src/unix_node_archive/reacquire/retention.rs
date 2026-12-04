//! Transfer the generation's actual CAS custody, never an independently opened
//! duplicate, to the same-Journal retention issuer and terminal close path.
use super::*;
use sync_extend_journal::{OriginalUnixRetainedMember, OriginalUnixRetentionBoundary};

pub struct UnixNodeHistoryTransferFailure<'a, 'n> {
    pub error: ReconcileError,
    pub later_errors: Vec<ReconcileError>,
    node: Option<ReacquiredOriginalUnixNode<'a, 'n>>,
    close: Option<UnixOriginalResourceCloseFailure>,
}
impl std::fmt::Debug for UnixNodeHistoryTransferFailure<'_, '_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("UnixNodeHistoryTransferFailure").field("error", &self.error)
            .field("later_errors", &self.later_errors)
            .field("has_retained_originals", &self.has_retained_originals()).finish()
    }
}
impl<'a, 'n> UnixNodeHistoryTransferFailure<'a, 'n> {
    pub fn take_close_failure(&mut self) -> Option<UnixOriginalResourceCloseFailure> {
        for later in std::mem::take(&mut self.later_errors) {
            let first = std::mem::replace(&mut self.error, ReconcileError::Invariant("drained original transfer diagnostic"));
            self.error = append_terminal(first, later);
        }
        self.close.take()
    }
    pub fn has_retained_originals(&self) -> bool {
        self.node.as_ref().is_some_and(ReacquiredOriginalUnixNode::has_retained_originals)
            || self.close.as_ref().is_some_and(|close| close.retained_parent_scopes() != 0)
    }
    pub fn actual_closed_descriptors(&self) -> usize {
        closed_error_prefix(&self.error)
            + self.node.as_ref().map_or(0, ReacquiredOriginalUnixNode::nested_closed_descriptors)
            + self.close.as_ref().map_or(0, |close| close.actual_closed_descriptors)
    }
    pub fn transfer_was_committed(&self) -> bool {
        self.node.as_ref().and_then(|node| node.history.as_ref())
            .is_some_and(|history| history.is_released() && history.has_transferred_disposal_custody())
    }
    pub fn retry_transfer(mut self) -> Self {
        if let Some(node) = self.node.as_mut() {
            if node.history.as_ref().is_some_and(|history| history.transfer_cleanup_started()) {
                self.later_errors.push(ReconcileError::Invariant("failed transfer cleanup already started"));
            } else if let Err(error) = node.continue_history_transfer() { self.later_errors.push(error); }
        }
        self
    }
    pub fn close_remaining(mut self) -> Self {
        if let Some(mut node) = self.node.take() {
            if let Some(history) = node.history.as_mut() {
                if let Err(error) = history.close_failed_transfer_members() {
                    self.later_errors.push(error.into());
                }
                if history.has_retained_originals() { self.node = Some(node); return self; }
            }
            let mut close = UnixOriginalCloseAttempt::new();
            node.close_resources(&mut close);
            match close.finish() {
                Ok(closed) => keep_closed_prefix(&mut self.error, closed),
                Err(failure) => {
                    let failure = keep_close_error(&mut self.error, failure);
                    let mut combined = UnixOriginalCloseAttempt::new();
                    if let Some(prior) = self.close.take() { combined.append_result(Err(prior)); }
                    combined.append_result(Err(failure)); self.close = combined.finish().err();
                },
            }
            self.node = Some(node);
        }
        if let Some(close) = self.close.take() { self.close = Some(close.close_remaining()); }
        self
    }
}
impl Drop for UnixNodeHistoryTransferFailure<'_, '_> {
    fn drop(&mut self) {
        if let Some(node) = self.node.take() { let _ = Box::leak(Box::new(node)); }
        if let Some(close) = self.close.take() { close.retain_until_process_exit(); }
    }
}

impl<'a, 'n> ReacquiredOriginalUnixNode<'a, 'n> {
    pub(super) fn require_uncontrolled_local_turn(&self) -> Result<()> {
        if self.journal.as_ref().is_some_and(OriginalUnixRestoredJournal::has_interrupted_retirement) || self.pending_forwarded.is_some() || self.history.is_some() || !self.history_pending.is_empty() {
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
    pub fn release_history_members_for_retirement(mut self) -> std::result::Result<
        Self, UnixNodeHistoryTransferFailure<'a, 'n>,
    > {
        let result = (|| -> Result<()> {
            if self.poisoned { return Err(ReconcileError::Invariant("unrelated failed node cannot begin original transfer")); }
            self.journal.as_mut().ok_or(ReconcileError::Invariant("original transfer Journal absent"))?
                .begin_original_history_transfer(self.history.as_mut().ok_or(ReconcileError::Invariant("original transfer token absent"))?)?;
            self.continue_history_transfer()
        })();
        match result {
            Ok(()) => Ok(self),
            Err(error) => {
                self.poisoned = true;
                Err(UnixNodeHistoryTransferFailure { error, later_errors: Vec::new(), node: Some(self), close: None })
            },
        }
    }
    fn continue_history_transfer(&mut self) -> Result<()> {
        self.verify_original_graph()?;
        let journal = self.journal.as_mut().ok_or(ReconcileError::Invariant("original transfer Journal absent"))?;
        let token = self.history.as_mut().ok_or(ReconcileError::Invariant("original transfer token absent"))?;
        let data = self.data.as_ref().ok_or(ReconcileError::Invariant("original transfer data parent absent"))?;
        journal.release_original_history_for_retirement(token, data)?;
        // A retry failure owns its terminal forever and cannot use a poisoned
        // observation to publish a normal node or a fabricated success.
        if !self.poisoned { self.refresh_retention_record()?; }
        Ok(())
    }

    /// Explicit native-owner entry. Restored descriptive pins are not adopted:
    /// this issues a fresh independent ID over this generation's actual members.
    pub fn retain_history_members(&mut self) -> Result<(sync_extend_core_model::EntryId, ContentId)> {
        self.change_history_members(None, None)
    }
    pub fn retain_retirement_members(&mut self, request: sync_extend_journal::UnixRetirementRequest) -> Result<(sync_extend_core_model::EntryId, ContentId)> {
        self.change_history_members(None, Some(request))
    }
    pub fn release_history_members(&mut self, id: &sync_extend_core_model::EntryId, mapping: &ContentId) -> Result<(sync_extend_core_model::EntryId, ContentId)> {
        self.change_history_members(Some((id, mapping)), None)
    }
    fn change_history_members(&mut self, release: Option<(&sync_extend_core_model::EntryId, &ContentId)>, retirement: Option<sync_extend_journal::UnixRetirementRequest>) -> Result<(sync_extend_core_model::EntryId, ContentId)> {
        if self.record.adoption_image.is_some() {
            return Err(ReconcileError::Invariant("ordinary adoption grants no historical retention/release authority"));
        }
        let budget = self.journal.as_ref().ok_or(ReconcileError::Invariant("original retention Journal absent"))?
            .original_retention_control_budget()?;
        let result = budget.with_scope(|| -> Result<_> {
            self.verify()?;
            if retirement.is_none() { self.require_uncontrolled_local_turn()?; }
            else if self.pending_forwarded.is_some() || self.history.is_some() || !self.history_pending.is_empty() {
                return Err(ReconcileError::Invariant("an existing generation owner blocks retirement"));
            }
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
                } else {
                    let key = object.original.described();
                    let parent = object.parent.described();
                    if self.journal.as_ref().expect("same actual Journal").recovered_completed_cas(&id, object.bytes, (key.device,key.inode,key.uid), (parent.device,parent.inode,parent.uid))? { continue; }
                    return Err(ReconcileError::Invariant("original CAS custody is absent"));
                };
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
            } else if let Some(request) = retirement {
                journal.retain_original_history_for_retirement(token, request)?;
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
        self.record.set_maintenance_boundary(journal.original_maintenance_boundary()?);
        Ok(())
    }

    pub(super) fn close_history_members(&mut self) -> Result<()> {
        if let Some(history) = self.history.as_mut() {
            if history.transfer_cleanup_started() { return history.close_failed_transfer_members().map_err(Into::into); }
            if history.has_transferred_disposal_custody() { return history.close_transferred_members().map_err(Into::into); }
            let budget = self.journal.as_ref().ok_or(ReconcileError::Invariant("original retention Journal absent"))?.original_retention_control_budget()?;
            history.close_members(&budget)?;
        }
        Ok(())
    }

    pub(super) fn verify_retention_generations(&mut self) -> Result<()> {
        let actual = self.journal.as_mut().ok_or(ReconcileError::Invariant("original retention audit Journal absent"))?
            .original_retention_boundary()?;
        let interrupted = self.journal.as_ref().is_some_and(OriginalUnixRestoredJournal::has_interrupted_retirement);
        if !interrupted && actual != self.record.retention_boundary() {
            return Err(ReconcileError::Invariant("actual retention chain differs from original generation endpoint"));
        }
        if !interrupted && self.journal.as_mut().expect("same actual Journal").original_maintenance_boundary()?!=self.record.maintenance_boundary(){return Err(ReconcileError::Invariant("actual maintenance chain differs from generation endpoint"));}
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
            let maintenance_start=if previous.maintenance_revision!=current.maintenance_revision{
                Some(self.journal.as_mut().expect("same actual Journal").original_maintenance_first_rows(previous.maintenance_revision,current.maintenance_revision)?)}else{None};
            if previous.retention_revision != current.retention_revision {
                self.journal.as_mut().expect("same actual Journal").verify_original_retention_lineage(
                    &previous.retention_boundary(), &current.retention_boundary(), &previous.rows, maintenance_start.as_ref().unwrap_or(&current.rows),
                    previous.generation, &digest, previous.turns == current.turns)?;
            } else if previous.turns == current.turns && maintenance_start.is_none() && (previous.rows != current.rows
                || previous.retention_boundary() != current.retention_boundary()) {
                return Err(ReconcileError::Invariant("same-turn generation changed without an exact control chain"));
            }
            if let Some(start)=maintenance_start{
                if previous.retention_revision==current.retention_revision&&start!=previous.rows{return Err(ReconcileError::Invariant("maintenance prefix differs from actual original predecessor rows"));}
                self.journal.as_mut().expect("same actual Journal").verify_original_maintenance_lineage(&previous.maintenance_boundary(),&current.maintenance_boundary(),&start,&current.rows,previous.generation,&digest)?;
                for old in &previous.objects{if !old.role.starts_with("work_")&&!current.objects.iter().any(|o|o.path==old.path&&!o.role.starts_with("work_")){
                    let id=old.digest.as_ref().ok_or(ReconcileError::Invariant("removed predecessor CAS digest absent"))?;
                    if old.role!="data_file"||old.path!=format!("cas/objects/{}/{}",&id.as_str()[..2],id){return Err(ReconcileError::Invariant("maintenance removed unrelated predecessor member"));}
                    let key=old.original.described();let parent=old.parent.described();
                    self.journal.as_mut().expect("same actual Journal").verify_original_completed_disposal(id,old.bytes,(key.device,key.inode,key.uid),(parent.device,parent.inode,parent.uid),previous.generation,&digest,previous.maintenance_revision,current.maintenance_revision)?;
                }}
            }
            current = previous;
        }
        Ok(())
    }
}
