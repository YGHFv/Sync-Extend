//! Before-threads finite content-free receive, using the real registered factory.
use std::{path::Path, time::{Duration, Instant}};
use sync_extend_journal::LinuxServiceMetadataPageOutcome;
use sync_extend_platform_fs::{LinuxStorageCloseBudget, LinuxStorageServiceController};
use sync_extend_reconcile::{ClosedLinuxContentFreeReceive, LinuxContentFreeReceiveFailure,
    LinuxStorageOwnerConfig, receive_linux_content_free_page_owned,
    LinuxContentFreeReceivePlan, receive_linux_content_free_plan_owned};
use super::storage::owner_output::{BoundedStorageOutput, OutputFailure};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn commits(outcome: Option<&LinuxServiceMetadataPageOutcome>) -> serde_json::Value {
    outcome.map_or(serde_json::Value::Null, |value| serde_json::json!({
        "traffic_committed":value.traffic_committed,
        "metadata_commit_attempts":value.metadata_commit_attempts,
        "metadata_committed_transactions":value.metadata_committed_transactions,
        "metadata_may_have_committed":value.metadata_may_have_committed,
        "provenance_commit_attempts":value.provenance_commit_attempts,
        "provenance_committed_transactions":value.provenance_committed_transactions,
        "provenance_may_have_committed":value.provenance_may_have_committed,
        "received_operations":value.received_operations,"duplicate_operations":value.duplicate_operations,
        "durable_cursor":value.durable_cursor,
    }))
}
fn report(success: bool, retained: bool, actual_closed: bool,
    outcome: Option<&LinuxServiceMetadataPageOutcome>, error: &str) -> serde_json::Value {
    serde_json::json!({"content_free_receive":true,"successful_terminal":success,
        "same_original_graph_retained":retained,"actual_node_owner_closed":actual_closed,
        "page_commits":commits(outcome),"first_error":error.chars().take(256).collect::<String>(),
        "listener_created":false,"whole_storage_node_service":false,
        "native_phase_enforcement":false,"content_bearing_supported":false,
        "physical_device_acceptance":false})
}

fn plan_report(mut value: serde_json::Value, plan_mode: bool,
    completed: &[LinuxServiceMetadataPageOutcome], failed_page_index: Option<usize>,
    current: Option<&LinuxServiceMetadataPageOutcome>) -> serde_json::Value {
    if plan_mode {
        value["content_free_receive_plan"] = serde_json::json!(true);
        value["completed_pages"] = serde_json::Value::Array(
            completed.iter().map(|page| commits(Some(page))).collect());
        value["failed_page_index"] = serde_json::json!(failed_page_index);
        value["current_page_commits"] = commits(current);
        value["all_pages_atomic"] = serde_json::json!(false);
    }
    value
}

// Reporting only: the actual typed first/later errors and original resources
// remain in the owned failure. Never infer a gate from elapsed time or text.
const PREPARATION_LATER_LIMIT: usize = 8;
fn preparation_diagnostic(failure: Option<&sync_extend_reconcile::LinuxStorageOwnerPrepareFailure>)
    -> serde_json::Value {
    failure.map_or(serde_json::Value::Null, |failure| {
        let later = failure.later_errors();
        serde_json::json!({
            "stage":format!("{:?}", failure.stage()),
            "retained_originals":failure.has_retained_originals(),
            "first_error":failure.first_error().to_string().chars().take(256).collect::<String>(),
            "later_errors":later.iter().take(PREPARATION_LATER_LIMIT)
                .map(|error| error.to_string().chars().take(256).collect::<String>()).collect::<Vec<_>>(),
            "later_errors_total":later.len(),
            "later_errors_omitted":later.len().saturating_sub(PREPARATION_LATER_LIMIT),
        })
    })
}

/// An output/config/pipe failure keeps the actual closed terminals and commit
/// observations; reporting failure never rewrites a successful SQL transaction.
struct ClosedOutputFailure { first: Box<dyn std::error::Error>, _closed: ClosedLinuxContentFreeReceive }
impl std::fmt::Debug for ClosedOutputFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("ClosedContentFreeOutputFailure").field("first", &self.first).finish()
    }
}
impl std::fmt::Display for ClosedOutputFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { std::fmt::Display::fmt(&self.first, out) }
}
impl std::error::Error for ClosedOutputFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(self.first.as_ref()) }
}

pub(super) fn run(config_path: &Path, page_path: &Path, entered: Instant,
    owner_timeout_ms: u64, max_output_bytes: u32, terminal_output_reserve_bytes: u32) -> Result<()> {
    run_input(config_path, page_path, false, entered, owner_timeout_ms,
        max_output_bytes, terminal_output_reserve_bytes)
}

pub(super) fn run_plan(config_path: &Path, plan_path: &Path, entered: Instant,
    owner_timeout_ms: u64, max_output_bytes: u32, terminal_output_reserve_bytes: u32) -> Result<()> {
    run_input(config_path, plan_path, true, entered, owner_timeout_ms,
        max_output_bytes, terminal_output_reserve_bytes)
}

fn run_input(config_path: &Path, page_path: &Path, plan_mode: bool, entered: Instant,
    owner_timeout_ms: u64, max_output_bytes: u32, terminal_output_reserve_bytes: u32) -> Result<()> {
    // All original deadlines start before config/page reading and ownership.
    // The fixed checked schedule includes W/Q/N/O and the existing 100ms output
    // reserve; this synchronous path never creates a listener or executor.
    let lifetime = Duration::from_millis(owner_timeout_ms);
    let reserve = Duration::from_millis(100);
    let controller = LinuxStorageServiceController::checked(entered, lifetime, reserve)?;
    let parent = LinuxStorageCloseBudget::from_deadline(
        entered.checked_add(lifetime).ok_or("content-free invocation deadline overflow")?, reserve);
    // Bound the compact error before any native acquisition. Actual output
    // still uses the caller's single cumulative cap and quarter-reserve.
    let worst_outcome = LinuxServiceMetadataPageOutcome {
        traffic_committed: false, metadata_commit_attempts: u64::MAX,
        metadata_committed_transactions: u64::MAX, metadata_may_have_committed: false,
        provenance_commit_attempts: u64::MAX, provenance_committed_transactions: u64::MAX,
        provenance_may_have_committed: false, received_operations: usize::MAX,
        duplicate_operations: usize::MAX, durable_cursor: Some(u64::MAX),
    };
    let mut worst = report(false, true, false, Some(&worst_outcome), &"\0".repeat(256));
    worst["traffic_failure_commit_facts"] = serde_json::json!({"committed":false,"may_have_committed":false});
    // Fixed preparation-stage variants are shorter than64bytes. NUL uses the
    // largest JSON escape per scalar; the pretty serializer below measures
    // the actual framing/indentation and all count fields at maximum width.
    worst["owner_preparation"] = serde_json::json!({
        "stage":"\0".repeat(64),"retained_originals":false,
        "first_error":"\0".repeat(256),
        "later_errors":(0..PREPARATION_LATER_LIMIT).map(|_| "\0".repeat(256)).collect::<Vec<_>>(),
        "later_errors_total":usize::MAX,"later_errors_omitted":usize::MAX,
    });
    if plan_mode {
        worst["content_free_receive_plan"] = serde_json::json!(true);
        // Eight complete observations plus one failing-page prefix is an
        // intentionally conservative bound, even though at most eight pages
        // run. No effect occurs before terminal byte admission succeeds.
        worst["completed_pages"] = serde_json::Value::Array(
            (0..LinuxContentFreeReceivePlan::MAX_PAGES).map(|_| commits(Some(&worst_outcome))).collect());
        worst["failed_page_index"] = serde_json::json!(usize::MAX);
        worst["current_page_commits"] = commits(Some(&worst_outcome));
        worst["all_pages_atomic"] = serde_json::json!(false);
    }
    let worst_bytes = serde_json::to_vec_pretty(&worst)?.len().checked_add(1)
        .ok_or("content-free terminal bytes overflow")?;
    // Include original preflight, worst success and worst later diagnostic.
    let required_output = worst_bytes.checked_mul(2).and_then(|n| n.checked_add(4096))
        .ok_or("content-free cumulative terminal output overflow")?;
    if plan_mode && (max_output_bytes as usize) < required_output {
        return Err("content-free plan output cannot hold all page commit observations".into());
    }
    if ((terminal_output_reserve_bytes / 4) as usize) < worst_bytes {
        return Err("content-free terminal reserve cannot hold compact failure/commit facts".into());
    }
    let mut output = BoundedStorageOutput::acquire(parent, max_output_bytes, terminal_output_reserve_bytes)?;
    let mut config_bytes = Vec::new();
    let result = (|| -> Result<ClosedLinuxContentFreeReceive> {
        output.preflight()?;
        let (bytes, _) = super::storage_migration_cli::read_input_closed(config_path, 65_536, parent)?;
        config_bytes = bytes;
        let config: LinuxStorageOwnerConfig = serde_json::from_slice(&config_bytes)?;
        config.validate(false)?;
        if config.format_version != 2 { return Err("content-free receive requires existing v2 owner".into()); }
        let (bytes, _) = super::storage_migration_cli::read_input_closed(
            page_path, sync_extend_core_model::operation_batch::MAX_OPERATION_BATCH_BYTES, parent)?;
        enum Input {
            Page(sync_extend_transport::ForwardedPageEnvelope),
            Plan(LinuxContentFreeReceivePlan),
        }
        let input = if plan_mode {
            Input::Plan(serde_json::from_slice(&bytes)?)
        } else {
            let envelope: sync_extend_transport::ForwardedPageEnvelope = serde_json::from_slice(&bytes)?;
            envelope.validate()?;
            Input::Page(envelope)
        };
        // Full independent approval and whole-page no-content checks also run
        // inside the wrapper before its first native acquisition.
        sync_extend_transport::ApplicationBudget::require_unselected_ledger_absent(&config.storage.data_dir)?;
        output.verify()?;
        Ok(match input {
            Input::Page(envelope) => receive_linux_content_free_page_owned(controller, config, parent, envelope)?,
            Input::Plan(plan) => receive_linux_content_free_plan_owned(controller, config, parent, plan)?,
        })
    })();
    match result {
        Err(first) => {
            let typed = first.downcast_ref::<LinuxContentFreeReceiveFailure>();
            let mut value = report(false, typed.is_some_and(|value| value.has_retained_originals()),
                typed.is_some_and(LinuxContentFreeReceiveFailure::actual_node_owner_closed),
                typed.and_then(LinuxContentFreeReceiveFailure::commit_observation), &first.to_string());
            value["owner_preparation"] = preparation_diagnostic(
                typed.and_then(LinuxContentFreeReceiveFailure::owner_preparation_failure));
            let completed = typed.map_or(&[][..], LinuxContentFreeReceiveFailure::completed_pages);
            value = plan_report(value, plan_mode, completed,
                typed.and_then(LinuxContentFreeReceiveFailure::failed_page_index),
                typed.and_then(LinuxContentFreeReceiveFailure::current_page_commit_observation));
            value["traffic_failure_commit_facts"] = typed
                .and_then(LinuxContentFreeReceiveFailure::traffic_commit_facts)
                .map_or(serde_json::Value::Null, |(committed, may_have_committed)|
                    serde_json::json!({"committed":committed,"may_have_committed":may_have_committed}));
            let first = OutputFailure::append(first, output.diagnostic_sync(&value));
            Err(OutputFailure::append(first, output.finish()))
        }
        Ok(closed) => {
            let written = (|| -> Result<()> {
                let (after, _) = super::storage_migration_cli::read_input_closed(config_path, 65_536, parent)?;
                if after != config_bytes { return Err("original content-free config changed during invocation".into()); }
                output.write_sync(&plan_report(
                    report(true, false, true, Some(closed.outcome()), ""), plan_mode,
                    closed.outcomes(), None, None), true)
            })();
            match written {
                Ok(()) => match output.finish() {
                    Ok(()) => Ok(()),
                    Err(first) => Err(Box::new(ClosedOutputFailure { first, _closed: closed })),
                },
                Err(first) => {
                    let value = plan_report(
                        report(false, false, true, Some(closed.outcome()), &first.to_string()),
                        plan_mode, closed.outcomes(), None, None);
                    let first = OutputFailure::append(first, output.diagnostic_sync(&value));
                    let first = OutputFailure::append(first, output.finish());
                    Err(Box::new(ClosedOutputFailure { first, _closed: closed }))
                }
            }
        }
    }
}
