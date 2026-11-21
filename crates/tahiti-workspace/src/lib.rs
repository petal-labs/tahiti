//! Encrypted workspace volume ownership and attachment boundary.

mod audit;
mod backend;
mod error;
mod key_provider;
mod manager;
mod model;
mod snapshot;

pub use audit::{
    FileVolumeAuditSink, MemoryVolumeAuditSink, VolumeAuditDecision, VolumeAuditError,
    VolumeAuditEvent, VolumeAuditSink,
};
pub use backend::{
    MemoryWorkspaceVolumeBackend, VolumeBackendError, VolumeBackendErrorCode,
    WorkspaceVolumeBackend, WorkspaceVolumeRecord,
};
pub use error::{VolumeErrorCode, VolumeRetrySafety, WorkspaceVolumeError};
pub use key_provider::{KeyProviderError, MemoryWorkspaceKeyProvider, WorkspaceKeyProvider};
pub use manager::WorkspaceVolumeManager;
pub use model::{KeyReference, WorkspaceVolumeAttachment, WorkspaceVolumeTarget};
pub use snapshot::{
    SnapshotIntegrityKey, SnapshotManifest, SnapshotManifestManager, SnapshotManifestRequest,
};
