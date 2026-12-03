//! Shared bounded image semantics; Unix original-resource restoration is separate.
//! Reusing validation grants none of the Windows acquisition/creator authority.
#[path = "node_archive/layout.rs"]
mod layout;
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
pub use reacquire::{ReacquiredOriginalUnixNode, UnixGenerationReacquireFailure, ClosedReacquiredUnixGeneration};
pub use reacquire::{OriginalUnixRootFileOutcome, OriginalUnixRootFileRequest};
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
