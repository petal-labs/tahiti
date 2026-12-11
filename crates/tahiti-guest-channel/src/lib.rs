//! Authenticated, lease-bound manager-to-guest channel and unprivileged guest helper.

use std::sync::Arc;

mod audit;
mod binding;
mod bundle;
mod client;
mod clock;
mod egress;
mod error;
mod exec;
mod files;
mod forwarder;
mod issuer;
mod server;
mod shim;
mod startup;
mod wire;

#[cfg(test)]
mod tests;

pub use audit::{
    CancelReason, ExecAuditError, ExecAuditEvent, ExecAuditOutcome, ExecAuditSink, FileAudit,
    FileAuditError, FileAuditEvent, FileAuditOperation, FileAuditOutcome, FileAuditSink,
    FileExecAuditSink, JsonlFileAuditSink, MIN_REFERENCE_KEY_BYTES, MemoryExecAuditSink,
    MemoryFileAuditSink, Pseudonymizer, ReferenceKeyError, ReferenceKind,
};
pub use binding::GuestBinding;
pub use bundle::{GuestBundle, MAX_BUNDLE_BYTES};
pub use client::{ExecSession, FileSession, GuestChannelClient};
pub use clock::ClockTimeProvider;
pub use egress::{
    EGRESS_NAME_SUFFIX, EGRESS_SCOPE, EgressGrant, EgressIdentity, IssueOptions, PROXY_SERVER_NAME,
    ProxyIdentity, proxy_server_name,
};
pub use error::{GuestChannelError, GuestChannelErrorCode};
pub use exec::{
    EXEC_SCOPE, ExecConfig, ExecLimits, ExecTermination, MAX_OUTPUT_BYTES, OutputStream,
};
pub use files::{FS_READ_SCOPE, FS_WRITE_SCOPE};
pub use forwarder::{
    EgressForwarder, FORWARD_TIMEOUT, FORWARDER_PORT, MAX_FORWARDED_CONNECTIONS,
    MAX_FORWARDED_HEAD_BYTES,
};
pub use issuer::{
    GuestCredentialIssuer, IssuedCredentials, MAX_AUTHORITY_LIFETIME_MS,
    MAX_CREDENTIAL_LIFETIME_MS, ManagerCredential,
};
pub use server::{CONNECTION_TIMEOUT, GuestServer, MAX_CONCURRENT_CONNECTIONS, WRITE_TIMEOUT};
pub use shim::{SHIM_FLAG, exec_shim_main};
pub use startup::StartupEnvironment;
pub use wire::{GuestHealth, MAX_FRAME_BYTES, MAX_REQUEST_FRAME_BYTES};

fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
