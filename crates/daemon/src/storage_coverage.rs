//! Explicit local observation. No network or durable freshness authority.
use std::{path::Path, time::Instant};
use sync_extend_reconcile::{StorageCoverageRequest, StorageNode};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(super) fn run(config: &Path, plan: &Path) -> Result<()> {
    let started = Instant::now();
    let request: StorageCoverageRequest =
        serde_json::from_slice(&super::config_file::read(plan, 1024 * 1024)?)?;
    request.validate()?;
    let config_bytes = super::config_file::read(config, 65_536)?;
    let node = StorageNode::open(serde_json::from_slice(&config_bytes)?)?;
    let report = node.snapshot_coverage_observation(&request, started);
    let mut output = serde_json::to_value(&report)?;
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
        report.operational_error
    };
    output["elapsed_ms"] = serde_json::json!(started.elapsed().as_millis());
    println!("{}", serde_json::to_string(&output)?);
    if let Some(error) = error {
        return Err(error.into());
    }
    Ok(())
}
