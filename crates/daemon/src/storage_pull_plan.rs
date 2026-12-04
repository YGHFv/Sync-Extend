//! Opt-in sequential connection selection; no retry after application exchange.
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::SocketAddr,
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use sync_extend_core_model::limits::LocalLimits;
use sync_extend_reconcile::LocalSpace;
use sync_extend_transport::{
    ApplicationBudget, Connection, PeerIdentity, SignedTransportAttemptPolicy, TransportError,
    TransportIdentity,
};
use tokio::time::Instant;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    format_version: u32,
    origin: PeerIdentity,
    after_sequence: u64,
    max_attempts: usize,
    connect_timeout_ms: u64,
    total_timeout_ms: u64,
    max_total_reserved_frame_bytes: u64,
    candidates: Vec<Candidate>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
    source: PeerIdentity,
    address: SocketAddr,
    signed_policy: PathBuf,
    control_root: PathBuf,
}

struct Prepared {
    candidate: Candidate,
    policy: SignedTransportAttemptPolicy,
}

#[derive(Serialize)]
struct Attempt {
    source: PeerIdentity,
    address: SocketAddr,
    outcome: &'static str,
    elapsed_ms: u128,
}

#[derive(Serialize)]
struct Report {
    format_version: u32,
    status: &'static str,
    preflight_complete: bool,
    attempts: Vec<Attempt>,
    selected_source: Option<PeerIdentity>,
    received: Option<serde_json::Value>,
    error: Option<String>,
    may_have_persisted_content: bool,
    elapsed_ms: u128,
    reserved_frame_liability_ceiling: Option<u64>,
    meter_unit: &'static str,
    actual_wire_bytes: Option<u64>,
    deadline_scope: &'static str,
    native_applied: bool,
    remote_backup_complete: bool,
}

fn exact(path: &Path) -> bool {
    path.is_absolute()
        && path.parent().is_some()
        && path
            .to_str()
            .is_some_and(|s| s.len() <= 4096 && !s.contains('\0'))
        && !path
            .components()
            .any(|p| matches!(p, Component::CurDir | Component::ParentDir))
}

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| "storage pull plan total deadline expired".into())
}

fn now_ms() -> Result<u64> {
    Ok(u64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
    )?)
}

fn policy_current(policy: &SignedTransportAttemptPolicy) -> Result<()> {
    let at = now_ms()?;
    if at < policy.policy.period_start_ms || at >= policy.policy.period_end_ms {
        return Err("candidate application budget is outside its signed period".into());
    }
    Ok(())
}

fn ready_budget(budget: &Arc<ApplicationBudget>) -> Result<()> {
    let status = budget.status()?;
    if now_ms()? < status.clock_high_water_ms
        || status.remaining_frame_bytes == 0
        || status.remaining_attempt_entries == 0
    {
        return Err(
            "candidate application ledger has no available liability or its clock regressed".into(),
        );
    }
    // Signed Hello always needs both directions. Content-dependent charges
    // remain authoritative at the existing issuer and cannot trigger fallback.
    let auth = status
        .producers
        .iter()
        .find(|p| p.producer == sync_extend_transport::ProducerKind::AuthenticationControl)
        .ok_or("candidate application ledger lacks authentication producer")?;
    if auth.remaining_attempt_entries < 2
        || auth.remaining_bytes < auth.max_frame_bytes.saturating_mul(2)
        || status.remaining_attempt_entries < 2
        || status.remaining_frame_bytes < auth.max_frame_bytes.saturating_mul(2)
    {
        return Err("candidate application ledger cannot reserve its signed Hello".into());
    }
    Ok(())
}

fn inspect_budget(
    policy: &SignedTransportAttemptPolicy,
    data: &Path,
    control: &Path,
) -> Result<()> {
    let budget = ApplicationBudget::open(policy.clone(), data, control)?;
    let inspected = ready_budget(&budget);
    // Even inspection may maintain sidecars. It neither initializes a missing
    // ledger nor promises an atomic filesystem rollback of preflight.
    let closed = ApplicationBudget::close(budget);
    closed?;
    inspected
}

fn preflight(
    plan: Plan,
    data: &Path,
    local: &LocalSpace,
    identity: &TransportIdentity,
    deadline: Instant,
) -> Result<(PeerIdentity, u64, usize, u64, u64, Vec<Prepared>)> {
    if plan.format_version != 1
        || plan.candidates.is_empty()
        || plan.candidates.len() > 8
        || plan.max_attempts == 0
        || plan.max_attempts > plan.candidates.len()
        || !(1..=30_000).contains(&plan.connect_timeout_ms)
        || !(1..=300_000).contains(&plan.total_timeout_ms)
        || plan.max_total_reserved_frame_bytes == 0
        || plan.max_total_reserved_frame_bytes > i64::MAX as u64
        || !exact(data)
    {
        return Err(
            "storage pull plan requires finite explicit version1 limits and1..8 candidates".into(),
        );
    }
    plan.origin.validate()?;
    if local.read_transport_peer(&plan.origin.device_id)? != plan.origin {
        return Err("plan original is not its independently paired exact identity".into());
    }
    let mut peers = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    let mut roots = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let mut total = 0u64;
    let mut prepared = Vec::new();
    for candidate in plan.candidates {
        remaining(deadline)?;
        candidate.source.validate()?;
        if candidate.address.port() == 0
            || candidate.address.ip().is_unspecified()
            || candidate.address.ip().is_multicast()
            || !exact(&candidate.control_root)
            || !exact(&candidate.signed_policy)
            || !peers.insert(candidate.source.device_id.clone())
            || !addresses.insert(candidate.address)
            || !roots.insert(candidate.control_root.clone())
        {
            return Err(
                "plan candidate address/path or unique peer/address/control root required".into(),
            );
        }
        if local.read_transport_peer(&candidate.source.device_id)? != candidate.source {
            return Err("plan source is not its independently paired exact identity".into());
        }
        let policy: SignedTransportAttemptPolicy =
            serde_json::from_slice(&super::config_file::read(&candidate.signed_policy, 69_632)?)?;
        policy.verify(data, &candidate.control_root)?;
        if &policy.policy.owner != identity.peer_identity()
            || policy.policy.approved_peer != candidate.source
            || !ids.insert(policy.policy.budget_id.clone())
        {
            return Err(
                "plan candidate requires its own owner/peer/root-bound signed budget".into(),
            );
        }
        policy_current(&policy)?;
        ApplicationBudget::validate_roots(&policy, data, &candidate.control_root)?;
        total = total
            .checked_add(policy.policy.max_reserved_frame_bytes)
            .filter(|v| *v <= plan.max_total_reserved_frame_bytes)
            .ok_or("plan aggregate application-frame liability ceiling exceeded")?;
        prepared.push(Prepared { candidate, policy });
    }
    // Do not borrow another ledger's authority merely because all candidates
    // chose independent directories; the legacy data-root ledger must be absent.
    if !roots.contains(data) {
        ApplicationBudget::require_unselected_ledger_absent(data)?;
    }
    for p in &prepared {
        remaining(deadline)?;
        inspect_budget(&p.policy, data, &p.candidate.control_root)?;
    }
    remaining(deadline)?;
    Ok((
        plan.origin,
        plan.after_sequence,
        plan.max_attempts,
        plan.connect_timeout_ms,
        total,
        prepared,
    ))
}

pub(super) async fn run(data: PathBuf, path: PathBuf, limits: &LocalLimits) -> Result<()> {
    let started = Instant::now();
    let mut report = Report {
        format_version: 1, status: "failed", preflight_complete: false, attempts: Vec::new(),
        selected_source: None, received: None, error: None, may_have_persisted_content: false,
        elapsed_ms: 0, reserved_frame_liability_ceiling: None,
        meter_unit: "reserved_sync_quic_application_frame_bytes_not_wire_bytes", actual_wire_bytes: None,
        deadline_scope: "monotonic absolute async deadline; synchronous filesystem/SQLite/issuer calls cannot be physically preempted",
        native_applied: false, remote_backup_complete: false,
    };
    let result = run_inner(&data, &path, limits, started, &mut report).await;
    report.elapsed_ms = started.elapsed().as_millis();
    if let Err(error) = &result {
        report.error = Some(error.to_string());
    }
    println!("{}", serde_json::to_string(&report)?);
    result
}

async fn run_inner(
    data: &Path,
    path: &Path,
    limits: &LocalLimits,
    started: Instant,
    report: &mut Report,
) -> Result<()> {
    let plan: Plan = serde_json::from_slice(&super::config_file::read(path, 1024 * 1024)?)?;
    if !(1..=300_000).contains(&plan.total_timeout_ms) {
        return Err("storage pull plan total_timeout_ms must be1..300000".into());
    }
    let deadline = started + Duration::from_millis(plan.total_timeout_ms);
    remaining(deadline)?;
    if !exact(data) {
        return Err("plan data-dir must be an exact absolute existing root".into());
    }
    let mut local = LocalSpace::open_with_limits(data, limits.clone())?;
    let identity = local.transport_identity()?;
    let (origin, after, max_attempts, connect_ms, total, prepared) =
        preflight(plan, data, &local, &identity, deadline)?;
    report.preflight_complete = true;
    report.reserved_frame_liability_ceiling = Some(total);
    for p in prepared.into_iter().take(max_attempts) {
        remaining(deadline)?;
        policy_current(&p.policy)?;
        let budget = ApplicationBudget::open(p.policy, data, &p.candidate.control_root)?;
        let ready = ready_budget(&budget);
        if let Err(error) = ready {
            ApplicationBudget::close(budget)?;
            return Err(error);
        }
        let left = match remaining(deadline) {
            Ok(left) => left,
            Err(error) => {
                ApplicationBudget::close(budget)?;
                return Err(error);
            }
        };
        let attempt_start = Instant::now();
        let connected = tokio::time::timeout_at(
            deadline,
            Connection::connect_with_budget_timeout(
                p.candidate.address,
                &identity,
                &p.candidate.source,
                Some(budget.clone()),
                left.min(Duration::from_millis(connect_ms)),
            ),
        )
        .await;
        let outcome = match &connected {
            Ok(Ok(_)) => "authenticated_connection",
            Ok(Err(TransportError::ConnectNetwork(
                sync_extend_transport::ConnectNetworkFailure::Reset,
            ))) => "network_reset_before_hello",
            Ok(Err(TransportError::ConnectNetwork(
                sync_extend_transport::ConnectNetworkFailure::Timeout,
            ))) => "network_timeout_before_hello",
            Ok(Err(_)) => "fatal_connection_failure",
            Err(_) => "total_deadline_connection_cancelled",
        };
        report.attempts.push(Attempt {
            source: p.candidate.source.clone(),
            address: p.candidate.address,
            outcome,
            elapsed_ms: attempt_start.elapsed().as_millis(),
        });
        match connected {
            Ok(Err(TransportError::ConnectNetwork(_))) => {
                ApplicationBudget::close(budget)?;
                remaining(deadline)?;
            }
            Ok(Err(error)) => {
                report.may_have_persisted_content = true; // conservative; not a claim that content was received
                ApplicationBudget::close(budget)?;
                return Err(error.into());
            }
            Err(error) => {
                report.may_have_persisted_content = true;
                ApplicationBudget::close(budget)?;
                return Err(error.into());
            }
            Ok(Ok(mut connection)) => {
                report.selected_source = Some(p.candidate.source.clone());
                report.may_have_persisted_content = true;
                let received = tokio::time::timeout_at(
                    deadline,
                    super::storage::client_pull_connected(
                        &mut local,
                        &mut connection,
                        &p.candidate.source,
                        &origin,
                        after,
                        limits,
                    ),
                )
                .await;
                let closed = connection.close_outgoing_endpoint();
                drop(connection);
                ApplicationBudget::close(budget)?;
                closed?;
                let value = received??;
                remaining(deadline)?;
                report.received = Some(value);
                report.status = "received";
                return Ok(());
            }
        }
    }
    Err("all allowed connection attempts exhausted before signed application Hello".into())
}
