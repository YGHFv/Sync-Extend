mod application_budget;
mod conflict_resolution;
pub use application_budget::{
    ApplicationBudget, FramePermit, ProducerKind, ProducerLimit, ProducerUsage,
    SignedTransportAttemptPolicy, TransportAttemptPolicy, TransportAttemptStatus,
};
mod connection;
#[cfg(target_os = "linux")]
mod original_listener;
#[cfg(target_os = "linux")]
pub use original_listener::{ClosedOriginalListener, OriginalListener, OriginalListenerCloseFailure};
mod observation;
pub use observation::{
    latest_connection_observation, register_connection_observations, AuthenticatedConnectionSample,
    ConnectionObservation, ConnectionObservationRegistration,
};
mod forwarded_page;
mod storage_delivery;
mod storage_snapshot;
mod storage_snapshot_handoff;
mod storage_snapshot_receipt;
pub use storage_delivery::{
    assess_storage_retention, ForwardedAppliedEvidence, StoragePageDeliveryRecord,
    VerifiedStoragePageDelivery,
};
pub use storage_snapshot::{
    ForwardedSnapshotEnvelope, SignedStorageSnapshotReport, StorageSnapshotReport,
};
pub use storage_snapshot_handoff::{
    SnapshotStorageHandoffEvidence, SnapshotStorageHandoffPolicy, SnapshotStorageHandoffRecord,
    VerifiedSnapshotStorageHandoff,
};
pub use storage_snapshot_receipt::{SignedStorageSnapshotReceipt, StorageSnapshotReceipt};
mod identity;
pub use forwarded_page::{
    ForwardStoreReceipt, ForwardStoreState, ForwardedOperationPage, ForwardedPageEnvelope,
    SignedForwardStoreReceipt, SignedForwardedOperationPage, VerifiedForwardedPage,
};
mod metadata_cycle;
mod operation_batch;
mod original_applied;
mod original_content;
mod original_page;
mod original_session;
pub use original_session::{SignedSupportedOriginalObservation, SupportedOriginalObservation,
    SupportedOriginalSessionPlan, SupportedOriginalOrigin, SupportedOriginalBudget,
    SupportedOriginalCapability, SupportedOriginalConflictPolicy, MAX_SESSION_ORIGIN_OPERATIONS};
mod resolution_wire;
pub use resolution_wire::{
    OriginalConflictOffer, OriginalConflictTargetReceipt, SignedOriginalConflictOffer,
    SignedOriginalConflictTargetReceipt, MAX_RESOLUTION_WIRE_BYTES,
};
mod signed;
mod tls;
pub use tls::{deployment_server_config, verify_deployment_tls_pair};
mod wire;

pub use conflict_resolution::{
    verify_equivalent_file_resolutions, verify_received_resolution_prefix,
    EquivalentFileResolutions, FileResolutionPayload, ReceivedResolutionPrefix,
    SignedFileResolution, MAX_EQUIVALENT_RESOLVERS,
};
pub use connection::{Connection, Listener, MAX_BLOCK_BYTES, MAX_CONTROL_BYTES};
pub use identity::{PeerIdentity, TransportIdentity};
pub use metadata_cycle::{MetadataCycleHello, MAX_METADATA_CYCLE_ROUNDS};
pub use operation_batch::{
    OperationBatchRequest, OperationReceiveReceipt, SignedOperationBatch,
    SignedOperationReceiveReceipt,
};
pub use original_applied::{OriginalPageAppliedReceipt, SignedOriginalPageAppliedReceipt};
pub use original_content::{
    OriginalContentRequest, SignedOriginalContentRequest, VerifiedOriginalContentOffer,
    MAX_ORIGINAL_CONTENT_BYTES, MAX_ORIGINAL_CONTENT_CHUNKS,
};
pub use original_page::{
    OriginalOperationPage, OriginalPageReceiveReceipt, SignedOriginalOperationPage,
    SignedOriginalPageReceiveReceipt, MAX_ORIGINAL_PAGE_BYTES,
};
pub use signed::{Hello, Receipt, ReceiptState, SignedHello, SignedOperation, SignedReceipt};
pub use wire::{FileOffer, FileRequest, FileResponse, SignedFileOffer, MAX_OFFER_BYTES};

/// Outgoing QUIC establishment only, before any signed application Hello.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectNetworkFailure {
    Reset,
    Timeout,
}

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("transport I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS failed: {0}")]
    Tls(#[from] rustls::Error),
    #[error("certificate creation failed: {0}")]
    Certificate(#[from] rcgen::Error),
    #[error("invalid transport model: {0}")]
    Model(#[from] sync_extend_core_model::ModelError),
    #[error("transport serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("transport authorization failed: {0}")]
    Authorization(&'static str),
    #[error("transport resource limit exceeded: {0}")]
    Limit(&'static str),
    #[error("explicit application-frame budget refused: {0}")]
    Budget(String),
    #[error("transport protocol violation: {0}")]
    Protocol(&'static str),
    #[error("QUIC connection failed: {0}")]
    Connection(String),
    #[error("outgoing QUIC connection network failure before application Hello: {0:?}")]
    ConnectNetwork(ConnectNetworkFailure),
    #[cfg(target_os = "linux")]
    #[error("original QUIC driver failed to join: {0}")]
    OriginalDriverJoin(#[source] tokio::task::JoinError),
}

pub type Result<T> = std::result::Result<T, TransportError>;
