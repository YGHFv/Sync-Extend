//! Explicit original provenance/content transport. Native application remains separate.
use std::{net::SocketAddr, path::Path, time::Duration};
use sync_extend_reconcile::{LocalSpace, OriginalContentPull};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(super) async fn serve(
    local: LocalSpace,
    data_dir: &Path,
    peer_device: &str,
    listen: SocketAddr,
    max_sessions: u32,
    timeout_seconds: u32,
    budget: &super::transport_budget::Selection,
) -> Result<()> {
    let peer = local.read_transport_peer(&peer_device.parse()?)?;
    let identity = local.transport_identity()?;
    let listener = budget.listener(data_dir, listen, &identity, &peer)?;
    super::print(&serde_json::json!({
        "listening": listener.local_address()?,
        "paired_device": peer.device_id,
        "max_sessions": max_sessions,
        "timeout_seconds": timeout_seconds,
        "original_provenance_and_content_only": true,
        "worktree_materialized": false,
        "remote_backup_complete": false,
    }))?;
    let action = async {
        for session in 1..=max_sessions {
            // LocalSpace retains the original writer/worktree locks and CAS
            // admission graph throughout the exchange. Recheck pairing per page.
            if local.read_transport_peer(&peer.device_id)? != peer {
                return Err("original content current paired peer differs".into());
            }
            let mut connection = listener.accept(&identity, &peer).await?;
            local.serve_original_content_page(&mut connection).await?;
            connection.finish().await?;
            super::print(&serde_json::json!({
                "completed_original_content_session": session,
                "remote_backup_complete": false,
            }))?;
        }
        Ok(())
    };
    tokio::select! {
        result = super::shutdown::requested() => { result?; Ok(()) }
        result = tokio::time::timeout(Duration::from_secs(u64::from(timeout_seconds)), action) => {
            result.map_err(|_| "original content invocation deadline")?
        }
    }
}

pub(super) async fn pull(
    mut local: LocalSpace,
    data_dir: &Path,
    peer_device: &str,
    address: SocketAddr,
    after_sequence: u64,
    timeout_seconds: u32,
    budget: &super::transport_budget::Selection,
) -> Result<OriginalContentPull> {
    let peer = local.read_transport_peer(&peer_device.parse()?)?;
    let identity = local.transport_identity()?;
    let action = async {
        let mut connection = budget.connect(data_dir, address, &identity, &peer).await?;
        // Complete incoming frame admission precedes provenance, download
        // reservations and payload requests inside this shared implementation.
        let outcome = local
            .pull_original_content_page(&mut connection, after_sequence)
            .await?;
        connection.finish().await?;
        Ok(outcome)
    };
    tokio::select! {
        result = super::shutdown::requested() => {
            result?;
            Err("original content pull interrupted; retained inbox may be resumed".into())
        }
        result = tokio::time::timeout(Duration::from_secs(u64::from(timeout_seconds)), action) => {
            result.map_err(|_| "original content invocation deadline; retained inbox may be resumed")?
        }
    }
}
