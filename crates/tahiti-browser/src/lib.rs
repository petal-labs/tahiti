//! Isolated Chromium broker with an authenticated typed API and an
//! independently encrypted browser profile boundary.

mod api;
mod audit;
mod autofill;
mod broker;
mod chromium;
mod downloads;
mod egress;
mod egress_bridge;
mod error;
mod launch;
mod lease;
mod model;
mod navigation;
mod profile;
mod snapshot;
mod takeover;
mod telemetry;

pub use api::{
    BrowserRequest, BrowserResponse, MAX_OPTION_LABEL_BYTES, MAX_REQUEST_BYTES,
    MAX_TYPED_TEXT_CHARS,
};
pub use audit::{
    BrowserAuditDecision, BrowserAuditError, BrowserAuditEvent, BrowserAuditSink,
    MemoryBrowserAuditSink,
};
pub use autofill::{
    AUTOFILL_ACTION, AUTOFILL_CONNECTOR, AutofillAuthority, AutofillAuthorityError,
    AutofillAuthorityRef, AutofillField, BrokerAutofillAuthority, BrowserAutofillConnector,
    MAX_LOGIN_PART_CHARS, login_secret,
};
pub use broker::{ActionResult, BrowserBroker, BrowserLimits, ResolvedElement};
pub use chromium::ChromiumLauncher;
pub use downloads::{
    ArtifactDownloadPublisher, BrowserDownloadPublisher, BrowserDownloads, DownloadArtifact,
    DownloadBlock, DownloadEvent, DownloadGate, DownloadPolicy, DownloadState, DownloadSummary,
    MAX_SESSION_DOWNLOADS,
};
pub use egress::{BrowserEgressProvider, BrowserEgressRoute, EgressRouteError};
pub use error::{BrowserError, BrowserErrorCode, BrowserRetrySafety};
pub use launch::{
    ActionReport, BrowserActionError, BrowserLauncher, BrowserProcess, BrowserProcessError,
    FakeAction, FakeBrowserLauncher, FakeClickEffect, LaunchSpec,
};
pub use lease::BrowserLeaseVerifier;
pub use model::{BrowserElementId, BrowserProfileKeyReference, BrowserSessionId, PageMetadata};
pub use navigation::{MAX_NAVIGATION_URL_BYTES, NavigationUrl};
pub use profile::{
    BrowserProfileKeyProvider, BrowserProfileRecord, BrowserProfileStore, LocalBrowserProfileStore,
    MemoryBrowserProfileKeyProvider, ProfileKeyBinding, ProfileKeyDestruction, ProfileKeyError,
    ProfileMount, ProfileRemoval, ProfileStoreError, ProfileStoreErrorCode, browser_profile_id,
};
pub use snapshot::{
    AccessibilitySnapshot, MAX_SNAPSHOT_DEPTH, MAX_SNAPSHOT_INPUT_NODES, MAX_SNAPSHOT_NAME_BYTES,
    MAX_SNAPSHOT_NODES, RawAccessibilityTree, SnapshotNode,
};
pub use takeover::{BrowserControlId, TakeoverPolicy, UserAction};
