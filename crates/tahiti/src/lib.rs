//! The Tahiti sandbox control-plane service.
//!
//! It serves sandbox protocol 1.7 over TLS 1.3 with mutual TLS. Identity
//! comes only from the client certificate and the trusted bindings in the
//! configuration (ADR-002, ADR-003). The service wires the existing
//! components together:
//! - the lease manager and its continuous reconciliation;
//! - the Kubernetes driver;
//! - the guest credential issuer and the guest channel.

mod audit;
mod config;
mod error;
mod guest;
mod http;
mod identity;
mod server;
mod service;
mod startup;
mod volumes;

pub use audit::{
    CONTROL_AUDIT_VERSION, ControlAuditError, ControlAuditEvent, ControlAuditSink,
    ControlOperation, FileControlAuditSink, FileRuntimeAuditSink, MemoryControlAuditSink,
};
pub use config::{
    AuditPaths, CONFIG_VERSION, ConfigError, MAX_CONFIG_BYTES, MAX_IDENTITIES,
    MAX_RECONCILE_INTERVAL_MS, MIN_LEASE_DURATION_MS, MIN_RECONCILE_INTERVAL_MS, ServiceConfig,
    TlsPaths, WorkspaceVolumePaths,
};
pub use error::{ServiceError, ServiceErrorKind};
pub use guest::{DeliveryError, DeliveryFuture, GuestDelivery, NoGuestHelper};
pub use identity::IdentityPolicy;
pub use server::{
    HANDSHAKE_TIMEOUT, HEADER_TIMEOUT, MAX_CONNECTIONS, REQUEST_TIMEOUT, TlsError,
    reconcile_continuously, serve, tls_config,
};
pub use service::{
    MAX_ACTIVE_EXECS, MAX_REAPS_PER_PASS, PreflightFuture, SandboxBackend, Service, ServiceParts,
};
pub use startup::{Prepared, StartupError, prepare};
pub use volumes::{ManagedVolumes, VolumeFuture, VolumeMountError, WorkspaceVolumes};
