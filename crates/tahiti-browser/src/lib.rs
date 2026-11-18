//! Isolated Chromium broker with an authenticated typed API and an
//! independently encrypted browser profile boundary.

mod api;
mod audit;
mod broker;
mod chromium;
mod error;
mod launch;
mod lease;
mod model;
mod profile;
mod snapshot;

pub use api::{BrowserRequest, BrowserResponse, MAX_REQUEST_BYTES};
pub use audit::{
    BrowserAuditDecision, BrowserAuditError, BrowserAuditEvent, BrowserAuditSink,
    MemoryBrowserAuditSink,
};
pub use broker::{BrowserBroker, BrowserLimits, ResolvedElement};
pub use chromium::ChromiumLauncher;
pub use error::{BrowserError, BrowserErrorCode, BrowserRetrySafety};
pub use launch::{
    BrowserLauncher, BrowserProcess, BrowserProcessError, FakeBrowserLauncher, LaunchSpec,
};
pub use lease::BrowserLeaseVerifier;
pub use model::{BrowserElementId, BrowserProfileKeyReference, BrowserSessionId, PageMetadata};
pub use profile::{
    BrowserProfileKeyProvider, BrowserProfileRecord, BrowserProfileStore, LocalBrowserProfileStore,
    MemoryBrowserProfileKeyProvider, ProfileKeyError, ProfileMount, ProfileStoreError,
    ProfileStoreErrorCode,
};
pub use snapshot::{
    AccessibilitySnapshot, MAX_SNAPSHOT_DEPTH, MAX_SNAPSHOT_INPUT_NODES, MAX_SNAPSHOT_NAME_BYTES,
    MAX_SNAPSHOT_NODES, RawAccessibilityTree, SnapshotNode,
};
