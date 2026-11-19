//! Quarantined, scanned, immutable workspace artifact publication.

mod audit;
mod error;
mod model;
mod publisher;
mod quarantine;
mod scanner;
mod source;
mod store;
mod telemetry;

pub use audit::{
    ArtifactAuditDecision, ArtifactAuditError, ArtifactAuditEvent, ArtifactAuditSink,
    MemoryArtifactAuditSink,
};
pub use error::{ArtifactError, ArtifactErrorCode, ArtifactRetrySafety};
pub use model::{ArtifactPublishRequest, ArtifactScope, MAX_ARTIFACT_BYTES, PublishedArtifact};
pub use publisher::ArtifactPublisher;
pub use quarantine::{
    ArtifactQuarantine, ArtifactQuarantineError, MemoryQuarantineStore, QuarantinedArtifact,
};
pub use scanner::{ArtifactScanner, ArtifactScannerError, MemoryArtifactScanner, ScanReport};
pub use store::{ArtifactPublication, ArtifactStore, ArtifactStoreError, MemoryArtifactStore};
