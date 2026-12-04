//! Current-namespace Unix originals, separate from private ext4 storage authority.
//! Directory acquisition and actual O_EXCL file creation have distinct types.
mod namespace;
mod end_only;
pub use end_only::EndOnlyUnixOriginal;
mod originals;
mod reacquired;
pub use reacquired::{ReacquiredUnixSqliteFile, ReacquiredUnixSqliteFileFailure, ReacquiredUnixSqliteLock};
mod sqlite_resources;
mod sqlite_observation;
mod observed;
mod cas_disposal;
pub use cas_disposal::OriginalUnixCasDisposalMember;
mod file_relocation;
mod directory_relocation;
mod subtree_relocation;
pub use subtree_relocation::{AdmittedOriginalUnixSubtree, OriginalUnixSubtree, OriginalUnixSubtreeFailure,
    OriginalUnixSubtreeBinding, OriginalUnixSubtreeAncestorBinding, OriginalUnixSubtreeDirectoryBinding, OriginalUnixSubtreeFileBinding};
pub use observed::{ObservedUnixNativeFile, ReadOnlyUnixNativeFile};
mod sealed;
mod streaming;
pub use streaming::StreamedUnixNativeContent;
mod frames;
pub use frames::{OriginalUnixCloseFrames, OriginalUnixCloseFramesFailure};
pub use sealed::{SealedUnixNativeFile, UnixNativeFileSealFailure};
mod sqlite;
pub use namespace::{OriginalUnixNamespace, OriginalUnixNamespaceCloseFailure};
pub use originals::{
    AcquiredUnixChildDirectory, AcquiredUnixChildDirectoryFailure, FailedUnixNativeFileCreation,
    FreshUnixNativeFile, FreshUnixNativeFileFailure, OriginalUnixCasSentinel,
    OriginalUnixNativeRoot, OriginalUnixWriterLock,
};
pub use sqlite::{
    OrdinaryUnixSqliteSidecar,
    FreshUnixNativeSqliteIo, FreshUnixNativeSqliteIoFailure, FreshUnixSqliteOpenScope,
    OriginalUnixSqliteSessionBinding, OriginalUnixSqliteSessionLoan, OriginalUnixSqliteReadStability,
};
