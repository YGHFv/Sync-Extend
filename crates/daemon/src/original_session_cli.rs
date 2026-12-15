//! One explicit invocation. No scan, retry loop, resolver or implicit peer trust.
use std::{net::SocketAddr, path::Path};
use sync_extend_reconcile::LocalSpace;
use sync_extend_transport::SupportedOriginalSessionPlan;

pub(crate) async fn run(
    mut local: LocalSpace,
    data: &Path,
    plan_path: &Path,
    address: SocketAddr,
    responder: bool,
    budget: &crate::transport_budget::Selection,
) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = crate::config_file::read(plan_path, 64 * 1024)?;
    let plan: SupportedOriginalSessionPlan = serde_json::from_slice(&bytes)?;
    plan.validate()?;
    let identity = local.transport_identity()?;
    let own = plan.index(identity.peer_identity())?;
    let peer = local.read_transport_peer(&plan.origins[1 - own].peer.device_id)?;
    if peer != plan.origins[1 - own].peer {
        return Err("supported session plan differs from current explicit pairing".into());
    }
    let mut connection = if responder {
        let listener = budget.listener(data, address, &identity, &peer)?;
        crate::print(
            &serde_json::json!({"listening":listener.local_address()?,"supported_session_plan":plan.id()?,
            "bounded_attempts":1,"whole_space_converged":false}),
        )?;
        // Keep listener endpoint ownership in Connection's existing endpoint clone.
        listener.accept(&identity, &peer).await?
    } else {
        budget.connect(data, address, &identity, &peer).await?
    };
    let result = if responder {
        local
            .serve_supported_original_session(&mut connection, &plan)
            .await?
    } else {
        local
            .exchange_supported_original_session(&mut connection, &plan)
            .await?
    };
    // Application result and later transport EOF are independent facts. A
    // partial's expired stream must not be reported as a successful finish.
    crate::print(&result)?;
    match connection.finish().await {
        Ok(()) => crate::print(
            &serde_json::json!({"supported_session_plan":plan.id()?,"transport_finish":true}),
        )?,
        Err(error) => {
            crate::print(
                &serde_json::json!({"supported_session_plan":plan.id()?,"transport_finish":false,"error":error.to_string()}),
            )?;
            if result.scoped_completion.is_some() {
                return Err(error.into());
            }
        }
    }
    Ok(())
}
