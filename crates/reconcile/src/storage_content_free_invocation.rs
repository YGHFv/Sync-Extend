//! Bounded synchronous content-free Work loop; no listener or SQL escape.
use crate::storage_content_free_service::{ClosedLinuxContentFreeStorageNode,
    LinuxContentFreeStorageNode, LinuxContentFreeStorageNodeFailure};
use crate::{LinuxStorageOwnerConfig, ReconcileError};
use sync_extend_journal::{LinuxServiceMetadataPageOutcome, LinuxServiceTrafficActor};
use sync_extend_platform_fs::{LinuxStorageCloseBudget, LinuxStorageServiceController,
    LinuxStorageServicePhase};
use sync_extend_transport::ForwardedPageEnvelope;

/// Owns the actual node/owner terminal even if the caller's output later fails.
pub struct ClosedLinuxContentFreeReceive {
    _closed: ClosedLinuxContentFreeStorageNode,
    outcomes: Vec<LinuxServiceMetadataPageOutcome>,
}
impl ClosedLinuxContentFreeReceive {
    pub fn outcome(&self) -> &LinuxServiceMetadataPageOutcome {
        self.outcomes.last().expect("nonempty completed content-free invocation")
    }
    pub fn outcomes(&self) -> &[LinuxServiceMetadataPageOutcome] { &self.outcomes }
    pub fn native_phase_enforcement(&self) -> bool { false }
}

/// Retains the original typed graph failure and any already committed page.
pub struct LinuxContentFreeReceiveFailure {
    before_native: Option<ReconcileError>,
    original: Option<LinuxContentFreeStorageNodeFailure>,
    completed_pages: Vec<LinuxServiceMetadataPageOutcome>,
    failed_page_index: Option<usize>,
}
impl LinuxContentFreeReceiveFailure {
    pub fn first_error(&self) -> &ReconcileError {
        self.before_native.as_ref().or_else(|| self.original.as_ref()
            .and_then(LinuxContentFreeStorageNodeFailure::first_error))
            .expect("actual content-free invocation error")
    }
    pub fn later_errors(&self) -> &[ReconcileError] {
        self.original.as_ref().map_or(&[], LinuxContentFreeStorageNodeFailure::later_errors)
    }
    pub fn has_retained_originals(&self) -> bool {
        self.original.as_ref().is_some_and(LinuxContentFreeStorageNodeFailure::has_retained_originals)
    }
    pub fn commit_observation(&self) -> Option<&LinuxServiceMetadataPageOutcome> {
        self.current_page_commit_observation().or_else(|| self.completed_pages.last())
    }
    /// Completed sequence only. A failing page's partial facts stay separate.
    pub fn completed_pages(&self) -> &[LinuxServiceMetadataPageOutcome] { &self.completed_pages }
    pub fn failed_page_index(&self) -> Option<usize> { self.failed_page_index }
    pub fn current_page_commit_observation(&self) -> Option<&LinuxServiceMetadataPageOutcome> {
        self.original.as_ref().and_then(LinuxContentFreeStorageNodeFailure::commit_observation)
    }
    pub fn traffic_commit_facts(&self) -> Option<(bool, bool)> {
        self.original.as_ref().and_then(LinuxContentFreeStorageNodeFailure::traffic_commit_facts)
    }
    /// Borrow only the original owned acquisition failure. This grants no
    /// preparation, retry or native close authority to the reporting caller.
    pub fn owner_preparation_failure(&self) -> Option<&crate::LinuxStorageOwnerPrepareFailure> {
        self.original.as_ref().and_then(LinuxContentFreeStorageNodeFailure::owner_preparation_failure)
    }
    pub fn actual_node_owner_closed(&self) -> bool {
        self.original.as_ref().is_some_and(LinuxContentFreeStorageNodeFailure::actual_node_owner_closed)
    }
    pub fn native_phase_enforcement(&self) -> bool { false }
}
impl std::fmt::Debug for LinuxContentFreeReceiveFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("LinuxContentFreeReceiveFailure")
            .field("first", self.first_error()).field("later", &self.later_errors())
            .field("retained", &self.has_retained_originals()).finish()
    }
}
impl std::fmt::Display for LinuxContentFreeReceiveFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self.first_error(), out)
    }
}
impl std::error::Error for LinuxContentFreeReceiveFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(self.first_error()) }
}

/// Explicit finite plan, not a socket or a persistent admission proof. All
/// envelopes retain their original signed objects and are checked again before
/// the first actual owner acquisition. Unknown/duplicate struct fields refuse.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxContentFreeReceivePlan {
    pub format_version: u32,
    pub pages: Vec<ForwardedPageEnvelope>,
}
impl LinuxContentFreeReceivePlan {
    pub const MAX_PAGES: usize = 8;
    pub const MAX_BYTES: usize = sync_extend_core_model::operation_batch::MAX_OPERATION_BATCH_BYTES;

    fn validate_bounds(&self) -> crate::Result<()> {
        if self.format_version != 1 || self.pages.is_empty() || self.pages.len() > Self::MAX_PAGES {
            return Err(ReconcileError::Invariant("content-free plan version or finite page count"));
        }
        // Charge canonical signed bytes, operation and signature work globally
        // before crypto or native acquisition; input-file bytes are bounded by
        // the daemon independently. Never use saturating arithmetic to admit.
        struct Bounded { bytes: usize }
        impl std::io::Write for Bounded {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.bytes = self.bytes.checked_add(bytes.len())
                    .filter(|total| *total <= LinuxContentFreeReceivePlan::MAX_BYTES)
                    .ok_or_else(|| std::io::Error::other("content-free plan total signed bytes"))?;
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
        }
        let mut output = Bounded { bytes: 0 };
        serde_json::to_writer(&mut output, self)?;
        let mut operations = 0usize;
        let mut signatures = 0usize;
        let max_operations = Self::MAX_PAGES.checked_mul(
            sync_extend_core_model::operation_batch::MAX_OPERATION_BATCH)
            .ok_or(ReconcileError::Invariant("content-free operation work overflow"))?;
        let max_signatures = max_operations.checked_add(Self::MAX_PAGES)
            .ok_or(ReconcileError::Invariant("content-free signature work overflow"))?;
        for envelope in &self.pages {
            let count = envelope.signed_page.page.operations.len();
            if count > sync_extend_core_model::operation_batch::MAX_OPERATION_BATCH {
                return Err(ReconcileError::Invariant("content-free page operation count"));
            }
            operations = operations.checked_add(count).filter(|n| *n <= max_operations)
                .ok_or(ReconcileError::Invariant("content-free total operation work"))?;
            signatures = signatures.checked_add(count).and_then(|n| n.checked_add(1))
                .filter(|n| *n <= max_signatures)
                .ok_or(ReconcileError::Invariant("content-free total signature work"))?;
        }
        Ok(())
    }
}

/// The single-page API and plan use exactly the same acquisition, admission,
/// page receive and consuming close algorithm. A plan never reopens per page.
pub fn receive_linux_content_free_page_owned(
    controller: LinuxStorageServiceController,
    config: LinuxStorageOwnerConfig,
    parent: LinuxStorageCloseBudget,
    envelope: ForwardedPageEnvelope,
) -> Result<ClosedLinuxContentFreeReceive, LinuxContentFreeReceiveFailure> {
    receive_owned(controller, config, parent,
        LinuxContentFreeReceivePlan { format_version: 1, pages: vec![envelope] },
        InputBounds::ExistingSinglePage)
}

/// Complete-plan validation precedes acquisition, including late invalid pages.
/// One original invocation deadline/registered graph covers every Work unit.
/// Completed transactions are not rolled back or relabeled by a later failure.
pub fn receive_linux_content_free_plan_owned(
    controller: LinuxStorageServiceController,
    config: LinuxStorageOwnerConfig,
    parent: LinuxStorageCloseBudget,
    plan: LinuxContentFreeReceivePlan,
) -> Result<ClosedLinuxContentFreeReceive, LinuxContentFreeReceiveFailure> {
    receive_owned(controller, config, parent, plan, InputBounds::FinitePlan)
}

// Private outer input accounting only, never graph/native/admission authority.
// Existing single-page entry has no plan wrapper on its original wire format.
// Its original page.validate/approved_envelope bounds remain authoritative.
enum InputBounds { ExistingSinglePage, FinitePlan }

fn receive_owned(
    controller: LinuxStorageServiceController,
    config: LinuxStorageOwnerConfig,
    parent: LinuxStorageCloseBudget,
    plan: LinuxContentFreeReceivePlan,
    bounds: InputBounds,
) -> Result<ClosedLinuxContentFreeReceive, LinuxContentFreeReceiveFailure> {
    let mut failed_page_index = None;
    let preflight = (|| -> crate::Result<()> {
        let probe = controller.probe();
        probe.tighten_root(parent)?;
        let stamp = probe.begin(LinuxStorageServicePhase::Work)?;
        let result = (|| -> crate::Result<()> {
            config.validate(false)?;
            match bounds {
                InputBounds::FinitePlan => plan.validate_bounds()?,
                InputBounds::ExistingSinglePage => {
                    // Only the private one-page constructor selects this case.
                    // Do not charge an invented plan wrapper against an old
                    // valid single envelope or change signed-page byte bounds.
                    if plan.format_version != 1 || plan.pages.len() != 1 {
                        return Err(ReconcileError::Invariant("single content-free page constructor mismatch"));
                    }
                }
            }
            let device = config.expected_device.as_ref()
                .ok_or(ReconcileError::Invariant("exact content-free receiver required"))?;
            for (index, envelope) in plan.pages.iter().enumerate() {
                failed_page_index = Some(index);
                // The shared validator verifies actual original/forwarder
                // signatures plus current approval, space and receiver.
                LinuxServiceTrafficActor::validate_content_free_page(&config.storage, device, envelope)?;
                probe.check(LinuxStorageServicePhase::Work)?;
            }
            failed_page_index = None;
            Ok(())
        })();
        let post = stamp.finish().map_err(ReconcileError::from);
        match (result, post) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(first), Err(later)) => Err(ReconcileError::Terminal {
                first: Box::new(first), later: vec![later],
            }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        }
    })();
    if let Err(error) = preflight {
        return Err(LinuxContentFreeReceiveFailure {
            before_native: Some(error), original: None, completed_pages: Vec::new(), failed_page_index,
        });
    }
    let mut node = LinuxContentFreeStorageNode::acquire_registered(controller, config, parent)
        .map_err(|failure| LinuxContentFreeReceiveFailure {
            before_native: None, original: Some(failure.close_same_graph(parent)),
            completed_pages: Vec::new(), failed_page_index: None,
        })?;
    let mut outcomes = Vec::with_capacity(plan.pages.len());
    for (index, envelope) in plan.pages.into_iter().enumerate() {
        match node.receive_content_free_page(envelope) {
            Ok((same_node, outcome)) => {
                node = same_node;
                // A duplicate page retains the real transaction counts from
                // the original receive/provenance bodies; never synthesize 0.
                outcomes.push(outcome);
            }
            Err(failure) => return Err(LinuxContentFreeReceiveFailure {
                before_native: None, original: Some(failure.close_same_graph(parent)),
                completed_pages: outcomes, failed_page_index: Some(index),
            }),
        }
    }
    match node.close_retaining(parent) {
        Ok(closed) => Ok(ClosedLinuxContentFreeReceive { _closed: closed, outcomes }),
        Err(failure) => Err(LinuxContentFreeReceiveFailure {
            before_native: None, original: Some(failure), completed_pages: outcomes,
            failed_page_index: None,
        }),
    }
}
