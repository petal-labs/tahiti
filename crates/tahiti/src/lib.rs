//! The Tahiti sandbox control-plane service.
//!
//! It serves sandbox protocol 1.8 over TLS 1.3 with mutual TLS. Identity
//! comes only from the client certificate and the trusted bindings in the
//! configuration (ADR-002, ADR-003). The service wires the core components
//! together:
//! - the lease manager and its continuous reconciliation;
//! - the Kubernetes Kata driver;
//! - the guest credential issuer and the guest channel;
//! - the lease-authenticated egress proxy;
//! - digest-pinned image allowlisting.

mod audit;
mod config;
mod doctor;
mod egress;
mod error;
mod guest;
mod http;
mod identity;
mod operator;
mod server;
mod service;
mod startup;
mod volumes;

pub use audit::{
    CONTROL_AUDIT_VERSION, ControlAuditError, ControlAuditEvent, ControlAuditSink,
    ControlOperation, FileControlAuditSink, FileOperatorAuditSink, FileRuntimeAuditSink,
    MemoryControlAuditSink, MemoryOperatorAuditSink, OPERATOR_AUDIT_VERSION, OperatorAuditEvent,
    OperatorAuditSink, OperatorOperation,
};
pub use config::{
    AuditPaths, CONFIG_VERSION, ConfigError, EgressSettings, MAX_ALLOWED_IMAGES, MAX_CONFIG_BYTES,
    MAX_EGRESS_RULES_PER_IDENTITY, MAX_IDENTITIES, MAX_RECONCILE_INTERVAL_MS,
    MIN_LEASE_DURATION_MS, MIN_RECONCILE_INTERVAL_MS, OperatorSettings, ServiceConfig, TlsPaths,
};
pub use doctor::{DoctorCheck, DoctorReport, DoctorStatus, diagnose};
pub use egress::{EgressGrants, EgressRegistrationError};
pub use error::{ServiceError, ServiceErrorKind};
pub use guest::{DeliveryError, DeliveryFuture, GuestDelivery, NoGuestHelper};
pub use identity::IdentityPolicy;
pub use operator::{
    ClearOutcome, ExhaustedSandboxClear, ExhaustedSandboxCleared, KeyState, MAX_OPERATOR_TENANTS,
    MAX_OPERATORS, OperatorBinding, OperatorContext, OperatorPolicy, RecoverOutcome, RetireOutcome,
    VolumeDestruction, VolumeLifecycleRequest, VolumeRecovered, VolumeRetired,
};
pub use server::{
    HANDSHAKE_TIMEOUT, HEADER_TIMEOUT, MAX_CONNECTIONS, REQUEST_TIMEOUT, TlsError,
    reconcile_continuously, serve, tls_config,
};
pub use service::{
    MAX_ACTIVE_EXECS, MAX_REAPS_PER_PASS, PreflightFuture, SandboxBackend, Service, ServiceParts,
};
pub use startup::{
    MAX_TRUST_BUNDLE_AGE_DAYS, PROXY_ROTATION_INTERVAL, PolicyReloader, Prepared, PreparedEgress,
    StartupError, TrustBundleMetadata, prepare,
};
pub use volumes::{
    LifecycleFuture, ManagedVolumes, VolumeFuture, VolumeLifecycleError, VolumeMountError,
    WorkspaceVolumes,
};
