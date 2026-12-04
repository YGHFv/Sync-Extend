//! Shared bounded image semantics; Unix original-resource restoration is separate.
//! Reusing validation grants none of the Windows acquisition/creator authority.
#[path = "node_archive/layout.rs"]
pub(crate) mod layout;
pub(crate) mod storage_capture;
pub(crate) mod storage_verify;
pub use storage_verify::VerifiedStorageArchive;
mod storage_target;
pub use storage_target::{PreparedStorageTarget, VerifiedStorageJournalProjection};
#[cfg(target_os="linux")]
pub use storage_target::{SealedStorageInstallation, StorageInstallFailure, StorageTargetInstallFailure, SealedStorageCloseFailure};
#[path = "node_archive/file_content.rs"]
mod file_content;
#[path = "node_archive/verifier.rs"]
mod verifier;
#[path = "node_archive/current_manifest.rs"]
mod current_manifest;
#[path = "node_archive/completion_codec.rs"]
mod completion_codec;
#[path = "node_archive/completion_frames.rs"]
mod completion_frames;
mod generation_budget;
mod reacquire;
pub use reacquire::{ClosedPendingUnixPage, ReacquiredOriginalUnixNode, UnixGenerationReacquireFailure, ClosedReacquiredUnixGeneration};
pub use reacquire::{AdmittedOrdinaryUnixNode, PendingOrdinaryUnixAdoption, PendingOriginalRecovery};
pub use reacquire::{OriginalUnixForwardedOutcome, OriginalUnixForwardedRequest};
pub use reacquire::{OriginalUnixRootFileOutcome, OriginalUnixRootFileRequest};
pub use reacquire::{ClosedOriginalUnixNodeSnapshotPruning, PrunedOriginalUnixNode, UnixNodeSnapshotPruningFailure};
pub use reacquire::UnixNodeHistoryTransferFailure;
pub use reacquire::{PreparedOriginalUnixSourceRetirementNode, UnixNodeSourceRetirementFailure,RetiredOriginalUnixNode,CollectedOriginalUnixNode,UnixNodeCasCollectionFailure};
pub use layout::{ArchiveBounds, ArchiveRole, FramedNodeArchive};
pub use verifier::VerifiedNodeStateArchive;
#[path = "node_archive/config_mapping.rs"]
mod config_mapping;
pub use config_mapping::ExplicitOriginalConfigMapping;
mod plan;
pub use plan::{PreparedUnixNodeRestore, UnixNodeRestoreBounds, VerifiedUnixInstalledConfig};
mod restore;
pub use restore::{ClosedOriginalUnixRestore, OriginalUnixRestoredNode, OriginalUnixRestoreFailure};

mod capture;
pub use capture::{
    capture_clean_stopped_unix_node, capture_clean_stopped_unix_node_with_config, CapturedCleanStoppedUnixNode, CleanStoppedUnixCaptureFailure,
};

pub use reacquire::ClosedOriginalUnixPage;
pub use reacquire::{PreparedOriginalPrefixNative, PreparedOriginalSubtreeNative};
