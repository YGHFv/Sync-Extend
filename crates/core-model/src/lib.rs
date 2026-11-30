mod archived_path;
pub mod causal;
pub mod config;
pub mod conflict_native_layout;
pub mod conflict_resolution;
pub mod deletion_retention;
pub mod deployment;
pub mod easytier;
pub mod gc_recovery;
pub mod ids;
pub mod limits;
pub mod management;
pub mod operation;
pub mod operation_batch;
pub mod original_retention;
pub mod path;
pub mod persisted_rename;
pub mod portable_entry_metadata;
pub mod reference_owner;
pub mod remote_file;
pub mod restore_selection;
pub mod storage_node;
pub mod storage_retention;
pub mod storage_retirement;
pub mod storage_retirement_unix;
pub mod tree_coordinator_lifecycle;
pub mod tree_execution_records;
pub mod tree_final_description;
pub mod tree_final_layout_source;
pub mod tree_final_rows;
pub mod tree_final_terminal_layout;
mod tree_final_terminal_rows;
pub mod tree_final_transaction;
pub mod tree_native_action_layout;
mod tree_native_attempt_layout;
pub mod tree_native_final_layout;
pub mod tree_native_future_obligations;
pub mod tree_native_protocol;
pub mod tree_original_disposition;
pub mod tree_original_reference;
pub mod tree_original_terminal_layout;
pub mod tree_owner_cleanup_layout;
pub mod tree_owner_cleanup_values;
pub mod tree_owner_marker;
pub mod tree_restore;
pub mod tree_restore_execution_intent;
pub mod tree_restore_history;
pub mod tree_restore_identity;
pub mod tree_storage_capacity;
pub mod tree_storage_footprint;
pub mod webdav;
pub mod webdav_mutation;
pub mod webdav_native;
pub mod webdav_native_execution;
pub mod webdav_partial_response;

pub use archived_path::ArchivedAbsolutePath;
pub use ids::*;
pub use operation::*;
pub use path::PortablePath;
pub use portable_entry_metadata::*;
pub use restore_selection::{
    RestoreCurrentExtraPolicy, RestoreOccupiedTargetPolicy, RestoreSelection,
};

pub const FORMAT_VERSION: u32 = 1;
pub const PROTOCOL_VERSION: u32 = 1;
pub const EASYTIER_VERSION: &str = "2.6.4";

#[derive(Debug, thiserror::Error)]
pub enum ModelError {
    #[error("invalid identifier")]
    InvalidId,
    #[error("invalid portable path: {0}")]
    InvalidPath(&'static str),
    #[error("invalid data: {0}")]
    InvalidData(&'static str),
    #[error("invalid configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("operating system random generator failed")]
    Random,
}

pub type Result<T> = std::result::Result<T, ModelError>;
