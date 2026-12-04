//! Explicit local observation. No network or durable freshness authority.
use std::{path::Path, time::Instant};
use sync_extend_reconcile::{StorageCoverageRequest, StorageNode};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(super) fn run(config: &Path, plan: &Path, record: bool) -> Result<()> {
    let started = Instant::now();
    let request: StorageCoverageRequest =
        serde_json::from_slice(&super::config_file::read(plan, 1024 * 1024)?)?;
    request.validate()?;
    let config_bytes = super::config_file::read(config, 65_536)?;
    let mut node = StorageNode::open(serde_json::from_slice(&config_bytes)?)?;
    let reference = if record {
        Some(node.record_snapshot_coverage_reference(&request, started)?)
    } else {
        None
    };
    let prior_error;
    let mut output = if reference.as_ref().is_some_and(|value| !value.admitted) {
        prior_error = reference.as_ref().and_then(|value| value.error.clone());
        serde_json::json!({"format_version":1,"completed":false,"content_coverage":false,
            "operational_error":prior_error,"error_kind":reference.as_ref().map(|value|value.status),
            "reference_time_ms":request.reference_time_ms,"reference_source":"caller_supplied_monotonic_reference",
            "freshness_verified":false,"time_requirement_met":null,"persistent_reference_clock_enforced":false,
            "cas_work_admitted":false,"work":{"actual_chunk_reads":0},"candidates":[],
            "backup_complete":false,"native_applied":false,"restorable_backup_certified":false,"deletion_authority":false})
    } else {
        let report = node.snapshot_coverage_observation(&request, started);
        let value = serde_json::to_value(&report)?;
        prior_error = report.operational_error;
        value
    };
    if let Some(reference) = reference {
        output["persistent_reference_clock_enforced"] = reference.admitted.into();
        output["reference_source"] = "caller_supplied_monotonic_reference".into();
        output["reference_record"] = serde_json::to_value(reference)?;
        output["reference_record_scope"]="same owned traffic ledger local high-water mark; whole-root or older-archive replacement cannot be detected without external anchor".into();
    }
    let recheck = super::config_file::read(config, 65_536);
    let unchanged = recheck.as_ref().is_ok_and(|bytes| bytes == &config_bytes);
    output["configuration_observation"] = serde_json::json!({
        "scope": "same private configuration bytes observed at invocation boundaries; intermediate rewrites are not excluded",
        "initial_bytes_digest": sync_extend_core_model::ContentId::hash(&config_bytes),
        "boundary_bytes_unchanged": unchanged,
    });
    let deadline_expired = started.elapsed().as_millis() >= u128::from(request.deadline_ms);
    let error = if !unchanged || deadline_expired {
        output["completed"] = false.into();
        output["content_coverage"] = false.into();
        let kind = if !unchanged {
            "configuration_boundary_changed"
        } else {
            "deadline_expired"
        };
        let detail = if !unchanged {
            "private storage configuration could not be revalidated as the same initial bytes"
        } else {
            "storage coverage absolute deadline expired during configuration revalidation"
        };
        output["error_kind"] = kind.into();
        output["operational_error"] = detail.into();
        if let Some(items) = output["candidates"].as_array_mut() {
            for item in items {
                if item["content_verified"] == true {
                    item["content_verified"] = false.into();
                    item["status"] = kind.into();
                }
            }
        }
        Some(detail.to_owned())
    } else {
        prior_error
    };
    output["elapsed_ms"] = serde_json::json!(started.elapsed().as_millis());
    println!("{}", serde_json::to_string(&output)?);
    if let Some(error) = error {
        return Err(error.into());
    }
    Ok(())
}
