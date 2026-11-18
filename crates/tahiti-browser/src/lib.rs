//! Isolated Chromium broker with an authenticated typed API and an
//! independently encrypted browser profile boundary.

mod api;
mod audit;
mod broker;
mod chromium;
mod error;
mod launch;
mod model;
mod profile;

pub use api::{BrowserRequest, BrowserResponse, MAX_REQUEST_BYTES};
pub use audit::{
    BrowserAuditDecision, BrowserAuditError, BrowserAuditEvent, BrowserAuditSink,
    MemoryBrowserAuditSink,
};
pub use broker::{BrowserBroker, BrowserLimits};
pub use chromium::ChromiumLauncher;
pub use error::{BrowserError, BrowserErrorCode, BrowserRetrySafety};
pub use launch::{
    BrowserLauncher, BrowserProcess, BrowserProcessError, FakeBrowserLauncher, LaunchSpec,
};
pub use model::{BrowserProfileKeyReference, BrowserSessionId, PageMetadata};
pub use profile::{
    BrowserProfileKeyProvider, BrowserProfileRecord, BrowserProfileStore, LocalBrowserProfileStore,
    MemoryBrowserProfileKeyProvider, ProfileKeyError, ProfileMount, ProfileStoreError,
    ProfileStoreErrorCode,
};
