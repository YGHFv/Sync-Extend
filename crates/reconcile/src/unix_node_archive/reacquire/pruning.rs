//! Keep the whole original generation around its consuming pruning terminal.
//! Consuming retirement and disposal keep the same original generation until
//! explicit children-first closure or a verified real next-generation frame.
use super::*;
use sync_extend_core_model::SnapshotId;
use sync_extend_journal::{OriginalUnixSnapshotPruningFailure, PrunedOriginalUnixSnapshot, SnapshotPruning};
use sync_extend_journal::{OriginalUnixSourceRetirementFailure, PreparedOriginalUnixSourceRetirement};

pub struct PrunedOriginalUnixNode<'a, 'n> {
    node: Option<ReacquiredOriginalUnixNode<'a, 'n>>,
    pruning: Option<PrunedOriginalUnixSnapshot<'n>>,
}
/// The same complete generation remains beside the actual consuming Journal
/// preflight. No descriptive source/hold value can construct this owner.
pub struct PreparedOriginalUnixSourceRetirementNode<'a, 'n> {
    node: Option<ReacquiredOriginalUnixNode<'a, 'n>>,
    prepared: Option<PreparedOriginalUnixSourceRetirement<'n>>,
}
pub struct UnixNodeSourceRetirementFailure<'a, 'n> {
    pub error: ReconcileError,
    node: Option<ReacquiredOriginalUnixNode<'a, 'n>>,
    pruning: Option<PrunedOriginalUnixSnapshot<'n>>,
    source: Option<OriginalUnixSourceRetirementFailure<'n>>,
    pruning_close: Option<OriginalUnixSnapshotPruningFailure<'n>>,
    close: Option<UnixOriginalResourceCloseFailure>,
}
impl std::fmt::Debug for UnixNodeSourceRetirementFailure<'_, '_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("UnixNodeSourceRetirementFailure").field("error", &self.error)
            .field("has_retained_originals", &self.has_retained_originals()).finish()
    }
}
impl UnixNodeSourceRetirementFailure<'_, '_> {
    pub fn take_close_failure(&mut self) -> Option<UnixOriginalResourceCloseFailure> { self.close.take() }
    pub fn source_failure(&self) -> Option<&OriginalUnixSourceRetirementFailure<'_>> { self.source.as_ref() }
    pub fn has_retained_originals(&self) -> bool {
        self.pruning.is_some()
            || self.source.as_ref().is_some_and(OriginalUnixSourceRetirementFailure::has_retained_originals)
            || self.pruning_close.as_ref().is_some_and(OriginalUnixSnapshotPruningFailure::has_retained_originals)
            || self.node.as_ref().is_some_and(ReacquiredOriginalUnixNode::has_retained_originals)
            || self.close.as_ref().is_some_and(|close| close.retained_parent_scopes() != 0)
    }
    pub fn actual_closed_descriptors(&self) -> usize {
        closed_error_prefix(&self.error)
            + self.source.as_ref().map_or(0, OriginalUnixSourceRetirementFailure::actual_closed_descriptors)
            + self.pruning_close.as_ref().map_or(0, OriginalUnixSnapshotPruningFailure::actual_closed_descriptors)
            + self.node.as_ref().map_or(0, ReacquiredOriginalUnixNode::nested_closed_descriptors)
            + self.close.as_ref().map_or(0, |close| close.actual_closed_descriptors)
    }
    pub fn retry_preparation(mut self) -> Self {
        let verified = self.node.as_ref().ok_or(ReconcileError::Invariant("source retirement original node absent"))
            .and_then(ReacquiredOriginalUnixNode::verify_original_graph);
        match verified {
            Ok(()) => { if let Some(source) = self.source.take() { self.source = Some(source.retry_preparation()); } },
            Err(error) => {
                let prior = std::mem::replace(&mut self.error, ReconcileError::Invariant("retained source preparation diagnostic"));
                self.error = append_terminal(prior, error);
            },
        }
        self
    }
    pub fn close_remaining(mut self) -> Self {
        if let Some(source) = self.source.take() { self.source = Some(source.close_remaining()); }
        if self.source.as_ref().is_some_and(OriginalUnixSourceRetirementFailure::has_retained_originals) { return self; }
        if let Some(pruning) = self.pruning.take() {
            match pruning.close_retaining() {
                Ok(closed) => keep_closed_prefix(&mut self.error, closed.into_resources()),
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    let prior = std::mem::replace(&mut self.error, ReconcileError::Invariant("retained source close diagnostic"));
                    self.error = append_terminal(prior, error.into()); self.pruning_close = Some(failure);
                },
            }
        } else if let Some(close) = self.pruning_close.take() { self.pruning_close = Some(close.close_remaining()); }
        if self.pruning_close.as_ref().is_some_and(OriginalUnixSnapshotPruningFailure::has_retained_originals) { return self; }
        if let Some(mut node) = self.node.take() {
            let mut close = UnixOriginalCloseAttempt::new(); node.close_resources(&mut close);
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
impl Drop for UnixNodeSourceRetirementFailure<'_, '_> {
    fn drop(&mut self) {
        if let Some(node) = self.node.take() { let _ = Box::leak(Box::new(node)); }
        if let Some(pruning) = self.pruning.take() { let _ = Box::leak(Box::new(pruning)); }
        if let Some(source) = self.source.take() { let _ = Box::leak(Box::new(source)); }
        if let Some(close) = self.pruning_close.take() { let _ = Box::leak(Box::new(close)); }
        if let Some(close) = self.close.take() { close.retain_until_process_exit(); }
    }
}
impl<'a, 'n> PreparedOriginalUnixSourceRetirementNode<'a, 'n> {
    pub fn prepared(&self) -> &PreparedOriginalUnixSourceRetirement<'n> {
        self.prepared.as_ref().expect("same actual source retirement preparation retained")
    }
    pub fn close_retaining(mut self) -> std::result::Result<
        ClosedOriginalUnixNodeSnapshotPruning, UnixNodeSnapshotPruningFailure<'a, 'n>,
    > {
        let closed = match self.prepared.take().expect("same actual source preparation").close_retaining() {
            Ok(closed) => closed,
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                return Err(UnixNodeSnapshotPruningFailure { error: error.into(), node: self.node.take(), pruning: Some(failure), close: None });
            },
        };
        let pruning = closed.pruning().clone();
        let before = closed.before_rows_digest().clone(); let after = closed.after_rows_digest().clone();
        let mut close = UnixOriginalCloseAttempt::new(); close.append_result(Ok(closed.into_resources()));
        let mut node = self.node.take().expect("same source generation parents retained"); node.close_resources(&mut close);
        match close.finish() {
            Ok(resources) => Ok(ClosedOriginalUnixNodeSnapshotPruning { resources, pruning, before, after }),
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                Err(UnixNodeSnapshotPruningFailure { error: error.into(), node: Some(node), pruning: None, close: Some(failure) })
            },
        }
    }
}
impl Drop for PreparedOriginalUnixSourceRetirementNode<'_, '_> {
    fn drop(&mut self) {
        if let Some(node) = self.node.take() { let _ = Box::leak(Box::new(node)); }
        if let Some(prepared) = self.prepared.take() { let _ = Box::leak(Box::new(prepared)); }
    }
}
pub struct ClosedOriginalUnixNodeSnapshotPruning {
    resources: ClosedUnixOriginalResources,
    pruning: SnapshotPruning,
    before: ContentId,
    after: ContentId,
}
impl ClosedOriginalUnixNodeSnapshotPruning {
    pub fn pruning(&self) -> &SnapshotPruning { &self.pruning }
    pub fn before_rows_digest(&self) -> &ContentId { &self.before }
    pub fn after_rows_digest(&self) -> &ContentId { &self.after }
    pub fn actual_closed_descriptors(&self) -> usize { self.resources.actual_closed_descriptors() }
}
pub struct UnixNodeSnapshotPruningFailure<'a, 'n> {
    pub error: ReconcileError,
    node: Option<ReacquiredOriginalUnixNode<'a, 'n>>,
    pruning: Option<OriginalUnixSnapshotPruningFailure<'n>>,
    close: Option<UnixOriginalResourceCloseFailure>,
}
impl std::fmt::Debug for UnixNodeSnapshotPruningFailure<'_, '_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("UnixNodeSnapshotPruningFailure").field("error", &self.error)
            .field("actual_closed_descriptors", &self.actual_closed_descriptors())
            .field("has_retained_originals", &self.has_retained_originals()).finish()
    }
}
impl<'a, 'n> UnixNodeSnapshotPruningFailure<'a, 'n> {
    pub fn take_close_failure(&mut self) -> Option<UnixOriginalResourceCloseFailure> { self.close.take() }
    pub fn pruning_failure(&self) -> Option<&OriginalUnixSnapshotPruningFailure<'n>> { self.pruning.as_ref() }
    pub fn actual_closed_descriptors(&self) -> usize {
        closed_error_prefix(&self.error)
            + self.node.as_ref().map_or(0, ReacquiredOriginalUnixNode::nested_closed_descriptors)
            + self.pruning.as_ref().map_or(0, OriginalUnixSnapshotPruningFailure::actual_closed_descriptors)
            + self.close.as_ref().map_or(0, |failure| failure.actual_closed_descriptors)
    }
    pub fn has_retained_originals(&self) -> bool {
        self.node.as_ref().is_some_and(ReacquiredOriginalUnixNode::has_retained_originals)
            || self.pruning.as_ref().is_some_and(OriginalUnixSnapshotPruningFailure::has_retained_originals)
            || self.close.as_ref().is_some_and(|failure| failure.retained_parent_scopes() != 0)
    }
    pub fn close_remaining(mut self) -> Self {
        if let Some(pruning) = self.pruning.take() { self.pruning = Some(pruning.close_remaining()); }
        if self.pruning.as_ref().is_some_and(OriginalUnixSnapshotPruningFailure::has_retained_originals) {
            return self; // The original Journal/member children still own the parent loan.
        }
        if let Some(mut node) = self.node.take() {
            let mut close = UnixOriginalCloseAttempt::new();
            node.close_resources(&mut close);
            match close.finish() {
                Ok(closed) => keep_closed_prefix(&mut self.error, closed),
                Err(failure) => {
                    let failure = keep_close_error(&mut self.error, failure);
                    let mut combined = UnixOriginalCloseAttempt::new();
                    if let Some(previous) = self.close.take() { combined.append_result(Err(previous)); }
                    combined.append_result(Err(failure)); self.close = combined.finish().err();
                },
            }
            self.node = Some(node);
        }
        if let Some(failure) = self.close.take() { self.close = Some(failure.close_remaining()); }
        self
    }
}
impl Drop for UnixNodeSnapshotPruningFailure<'_, '_> {
    fn drop(&mut self) {
        if let Some(node) = self.node.take() { let _ = Box::leak(Box::new(node)); }
        if let Some(pruning) = self.pruning.take() { let _ = Box::leak(Box::new(pruning)); }
        if let Some(close) = self.close.take() { close.retain_until_process_exit(); }
    }
}
impl<'a, 'n> PrunedOriginalUnixNode<'a, 'n> {
    pub fn prepare_exact_source_hold_retirement(mut self) -> std::result::Result<
        PreparedOriginalUnixSourceRetirementNode<'a, 'n>, UnixNodeSourceRetirementFailure<'a, 'n>,
    > {
        if let Err(error) = self.node.as_ref().ok_or(ReconcileError::Invariant("source retirement same original node absent"))
            .and_then(ReacquiredOriginalUnixNode::verify_original_graph) {
            return Err(UnixNodeSourceRetirementFailure { error, node: self.node.take(), pruning: self.pruning.take(), source: None, pruning_close: None, close: None });
        }
        match self.pruning.take().expect("same live original pruning terminal").prepare_exact_source_hold_retirement() {
            Ok(prepared) => Ok(PreparedOriginalUnixSourceRetirementNode { node: self.node.take(), prepared: Some(prepared) }),
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                Err(UnixNodeSourceRetirementFailure { error: error.into(), node: self.node.take(), pruning: None, source: Some(failure), pruning_close: None, close: None })
            },
        }
    }
    pub fn pruning(&self) -> &PrunedOriginalUnixSnapshot<'n> {
        self.pruning.as_ref().expect("actual original pruning terminal retained")
    }
    pub fn close_retaining(mut self) -> std::result::Result<
        ClosedOriginalUnixNodeSnapshotPruning, UnixNodeSnapshotPruningFailure<'a, 'n>,
    > {
        let pruning = self.pruning.take().expect("same original pruning terminal");
        let closed = match pruning.close_retaining() {
            Ok(closed) => closed,
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                return Err(UnixNodeSnapshotPruningFailure { error: error.into(), node: self.node.take(),
                    pruning: Some(failure), close: None });
            },
        };
        let record = closed.pruning().clone();
        let before = closed.before_rows_digest().clone(); let after = closed.after_rows_digest().clone();
        let mut close = UnixOriginalCloseAttempt::new();
        close.append_result(Ok(closed.into_resources()));
        let mut node = self.node.take().expect("same original generation parents retained");
        node.close_resources(&mut close);
        match close.finish() {
            Ok(resources) => Ok(ClosedOriginalUnixNodeSnapshotPruning { resources, pruning: record, before, after }),
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                Err(UnixNodeSnapshotPruningFailure { error: ReconcileError::Io(error), node: Some(node),
                    pruning: None, close: Some(failure) })
            },
        }
    }
}
impl<'a, 'n> ReacquiredOriginalUnixNode<'a, 'n> {
    pub fn verify_retirement_target(&mut self, snapshot: &SnapshotId, minimum_days: u32) -> Result<()> {
        if self.record.adoption_image.is_some() {
            return Err(ReconcileError::Invariant("ordinary adoption grants no historical retirement authority"));
        }
        self.check_execution()?;
        let intent = SnapshotPruning { format_version: 1, space_id: self.manifest.space_id.clone(),
            snapshot_id: snapshot.clone(), baseline_root: self.record.root.clone(), pruned_at_ms: 0 };
        self.journal.as_mut().ok_or(ReconcileError::Invariant("retirement preflight Journal absent"))?
            .verify_retirement_target(&intent, minimum_days)?;
        self.check_execution()
    }
    /// The caller explicitly retains and releases this generation's original
    /// members first. This consuming API never advances local-intent turns or
    /// writes a close frame unsupported by the existing lineage contract.
    pub fn prune_snapshot(
        mut self, snapshot: &SnapshotId, minimum_days: u32,
    ) -> std::result::Result<PrunedOriginalUnixNode<'a, 'n>, UnixNodeSnapshotPruningFailure<'a, 'n>> {
        let prepared = (|| -> Result<_> {
            self.verify()?;
            if self.history.is_none() {
                return Err(ReconcileError::Invariant("native pruning needs its same-generation history owner"));
            }
            // The consuming core checks active/released custody before SQL.
            // An active token must enter its typed pending-release failure so
            // explicit cleanup can drain the actual member descriptors while
            // keeping the durable SQL pin active.
            let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| ReconcileError::Invariant("native pruning system clock unknown"))?;
            let pruned_at_ms = u64::try_from(time.as_millis())
                .map_err(|_| ReconcileError::Invariant("native pruning audit time overflow"))?;
            Ok(SnapshotPruning { format_version: 1, space_id: self.manifest.space_id.clone(),
                snapshot_id: snapshot.clone(), baseline_root: self.record.root.clone(), pruned_at_ms })
        })();
        let intent = match prepared {
            Ok(intent) => intent,
            Err(error) => return Err(UnixNodeSnapshotPruningFailure { error, node: Some(self), pruning: None, close: None }),
        };
        self.poisoned = true;
        let original = self.journal.take().expect("verified actual pruning Journal");
        let history = self.history.take().expect("verified actual released member custody");
        match original.prune_original_snapshot(history, intent, minimum_days) {
            Ok(pruning) => Ok(PrunedOriginalUnixNode { node: Some(self), pruning: Some(pruning) }),
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                Err(UnixNodeSnapshotPruningFailure { error: error.into(), node: Some(self), pruning: Some(failure), close: None })
            },
        }
    }
}


pub struct RetiredOriginalUnixNode<'a,'n>{node:Option<ReacquiredOriginalUnixNode<'a,'n>>,retired:Option<sync_extend_journal::RetiredOriginalUnixSnapshot<'n>>}
pub struct CollectedOriginalUnixNode<'a,'n>{node:Option<ReacquiredOriginalUnixNode<'a,'n>>,collected:Option<sync_extend_journal::CollectedOriginalUnixSnapshot<'n>>}
pub struct UnixNodeCasCollectionFailure<'a,'n>{
    pub error:ReconcileError,node:Option<ReacquiredOriginalUnixNode<'a,'n>>,source:Option<sync_extend_journal::OriginalUnixCasCollectionFailure<'n>>,
    close:Option<UnixOriginalResourceCloseFailure>,
}
impl std::fmt::Debug for UnixNodeCasCollectionFailure<'_,'_>{fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result{out.debug_struct("UnixNodeCasCollectionFailure").field("error",&self.error).field("retained",&self.has_retained_originals()).finish()}}
impl UnixNodeCasCollectionFailure<'_,'_>{
    pub fn take_close_failure(&mut self) -> Option<UnixOriginalResourceCloseFailure> { self.close.take() }
    pub fn actual_closed_descriptors(&self)->usize{closed_error_prefix(&self.error)+self.source.as_ref().map_or(0,sync_extend_journal::OriginalUnixCasCollectionFailure::actual_closed_descriptors)+self.node.as_ref().map_or(0,ReacquiredOriginalUnixNode::nested_closed_descriptors)+self.close.as_ref().map_or(0,|c|c.actual_closed_descriptors)}
    pub fn source_failure(&self)->Option<&sync_extend_journal::OriginalUnixCasCollectionFailure<'_>>{self.source.as_ref()}
    pub fn has_retained_originals(&self)->bool{self.source.as_ref().is_some_and(sync_extend_journal::OriginalUnixCasCollectionFailure::has_retained_originals)||self.node.as_ref().is_some_and(ReacquiredOriginalUnixNode::has_retained_originals)||self.close.as_ref().is_some_and(|c|c.retained_parent_scopes()!=0)}
    pub fn retry_remaining(mut self)->Self{if let Some(source)=self.source.take(){self.source=Some(source.retry_remaining());}self}
    pub fn close_remaining(mut self)->Self{
        if let Some(source)=self.source.take(){self.source=Some(source.close_remaining());}
        if self.source.as_ref().is_some_and(sync_extend_journal::OriginalUnixCasCollectionFailure::has_retained_originals){return self;}
        if let Some(mut node)=self.node.take(){let mut close=UnixOriginalCloseAttempt::new();node.close_resources(&mut close);
            match close.finish(){Ok(closed)=>keep_closed_prefix(&mut self.error,closed),Err(failure)=>self.close=Some(keep_close_error(&mut self.error,failure))}self.node=Some(node);}
        if let Some(close)=self.close.take(){self.close=Some(close.close_remaining());}self
    }
}
impl Drop for UnixNodeCasCollectionFailure<'_,'_>{fn drop(&mut self){if let Some(node)=self.node.take(){let _=Box::leak(Box::new(node));}if let Some(source)=self.source.take(){let _=Box::leak(Box::new(source));}if let Some(close)=self.close.take(){close.retain_until_process_exit();}}}
impl<'a,'n> PreparedOriginalUnixSourceRetirementNode<'a,'n>{
    pub fn retire_exact_source_hold(mut self)->std::result::Result<RetiredOriginalUnixNode<'a,'n>,UnixNodeSourceRetirementFailure<'a,'n>>{
        let admitted=(||->Result<()>{let node=self.node.as_ref().ok_or(ReconcileError::Invariant("same actual retirement node absent"))?;
            node.verify_original_graph()?;let mut future=node.record.clone();future.maintenance_revision=512;future.maintenance_head=Some(ContentId::hash(&[]));
            node.require_next_close_budget(&future,&[],0)
        })();
        if let Err(error)=admitted{
            // This occurs before consuming or writing the source producer.
            // Keep its actual Journal/token in a typed failure cleanup graph.
            let prepared=self.prepared.take().expect("same preparation retained");
            let failure=prepared.retire_precondition_failure(sync_extend_journal::JournalError::Invariant("whole native close-frame admission failed before retirement"));
            return Err(UnixNodeSourceRetirementFailure{error,node:self.node.take(),pruning:None,source:Some(failure),pruning_close:None,close:None});
        }
        match self.prepared.take().expect("same actual prepared original").retire_exact_source_hold(){
            Ok(retired)=>Ok(RetiredOriginalUnixNode{node:self.node.take(),retired:Some(retired)}),
            Err(failure)=>{let(error,failure)=failure.into_error_pair();Err(UnixNodeSourceRetirementFailure{error:error.into(),node:self.node.take(),pruning:None,source:Some(failure),pruning_close:None,close:None})}
        }
    }
}
impl<'a,'n> RetiredOriginalUnixNode<'a,'n>{
    pub fn collect_unprotected_original_cas(mut self)->std::result::Result<CollectedOriginalUnixNode<'a,'n>,UnixNodeCasCollectionFailure<'a,'n>>{
        match self.retired.take().expect("same actual retired original").collect_unprotected_original_cas(){
            Ok(collected)=>Ok(CollectedOriginalUnixNode{node:self.node.take(),collected:Some(collected)}),
            Err(failure)=>{let(error,failure)=failure.into_error_pair();Err(UnixNodeCasCollectionFailure{error:error.into(),node:self.node.take(),source:Some(failure),close:None})}
        }
    }
}
impl<'a,'n> CollectedOriginalUnixNode<'a,'n>{
    /// Transfer back only the same still-live native graph. This writes the
    /// real next frame while original Journal/member/parents remain owned.
    pub fn close_next_generation(mut self)->std::result::Result<super::close::ClosedReacquiredUnixGeneration,UnixGenerationReacquireFailure<'a,'n>>{
        let(original,history,completed,budget)=self.collected.take().expect("same actual collected owner").into_same_original();
        let mut node=self.node.take().expect("same generation parents retained");
        node.journal=Some(original);node.history=Some(history);node.poisoned=false;
        node.record.objects.retain(|object|!completed.iter().any(|id|object.role=="data_file"&&object.path==format!("cas/objects/{}/{}",&id.as_str()[..2],id)&&object.digest.as_ref()==Some(id)));
        let mut retained=Some(node);
        let result=budget.with_scope(||{let mut node=retained.take().expect("same retained original node");
            if let Err(error)=node.refresh_retention_record(){retained=Some(node);return Err(error);}
            Ok(node.close_next_generation())});
        match result{Ok(result)=>result,Err(error)=>Err(UnixGenerationReacquireFailure{error,original:retained,original_close:None})}
    }
}
impl Drop for RetiredOriginalUnixNode<'_,'_>{fn drop(&mut self){if let Some(node)=self.node.take(){let _=Box::leak(Box::new(node));}if let Some(retired)=self.retired.take(){let _=Box::leak(Box::new(retired));}}}
impl Drop for CollectedOriginalUnixNode<'_,'_>{fn drop(&mut self){if let Some(node)=self.node.take(){let _=Box::leak(Box::new(node));}if let Some(collected)=self.collected.take(){let _=Box::leak(Box::new(collected));}}}


fn close_retirement_parts<'a,'n>(mut node:ReacquiredOriginalUnixNode<'a,'n>,terminal:std::result::Result<sync_extend_journal::ClosedOriginalUnixSnapshotPruning,sync_extend_journal::OriginalUnixSnapshotPruningFailure<'n>>)
    ->std::result::Result<ClosedOriginalUnixNodeSnapshotPruning,UnixNodeSnapshotPruningFailure<'a,'n>>{
    let closed=match terminal{Ok(closed)=>closed,Err(failure)=>{let(error,failure)=failure.into_error_pair();return Err(UnixNodeSnapshotPruningFailure{error:error.into(),node:Some(node),pruning:Some(failure),close:None});}};
    let pruning=closed.pruning().clone();let before=closed.before_rows_digest().clone();let after=closed.after_rows_digest().clone();
    let mut close=UnixOriginalCloseAttempt::new();close.append_result(Ok(closed.into_resources()));node.close_resources(&mut close);
    match close.finish(){Ok(resources)=>Ok(ClosedOriginalUnixNodeSnapshotPruning{resources,pruning,before,after}),Err(failure)=>{let(error,failure)=failure.into_error_pair();Err(UnixNodeSnapshotPruningFailure{error:error.into(),node:Some(node),pruning:None,close:Some(failure)})}}
}
impl<'a,'n> RetiredOriginalUnixNode<'a,'n>{
    pub fn retired(&self)->&sync_extend_journal::RetiredOriginalUnixSnapshot<'n>{self.retired.as_ref().expect("same actual retired original")}
    pub fn close_retaining(mut self)->std::result::Result<ClosedOriginalUnixNodeSnapshotPruning,UnixNodeSnapshotPruningFailure<'a,'n>>{
        let terminal=self.retired.take().expect("same actual retired original").close_retaining();close_retirement_parts(self.node.take().expect("same original parents"),terminal)
    }
}
impl<'a,'n> CollectedOriginalUnixNode<'a,'n>{
    pub fn close_retaining(mut self)->std::result::Result<ClosedOriginalUnixNodeSnapshotPruning,UnixNodeSnapshotPruningFailure<'a,'n>>{
        let terminal=self.collected.take().expect("same actual collected original").close_retaining();close_retirement_parts(self.node.take().expect("same original parents"),terminal)
    }
}
