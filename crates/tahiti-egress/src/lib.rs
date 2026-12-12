//! Authenticated, lease-bound egress proxy (ADR-019).
//!
//! Guests reach the proxy only with a manager-issued egress certificate over
//! mutual TLS 1.3. Each request is bound to the manager's grant for that
//! certificate and to a live lease before its `CONNECT` destination reaches
//! the policy, and the decision is recorded before any upstream connection.

mod address;
mod audit;
mod client;
mod destination;
mod error;
mod policy;
pub mod probe;
mod proxy;
mod quota;
mod redirect;
mod relay;
mod request;
mod resolver;
mod upstream_tls;

pub use address::is_public;
pub use audit::{
    EgressAuditError, EgressAuditEvent, EgressAuditSink, EgressDecision, EgressSubject,
    FileEgressAuditSink, MemoryEgressAuditSink, ProtocolDenial, RedirectDenial, RequestSummary,
    UpstreamFailureReason, UpstreamTlsTelemetry,
};
pub use client::{EgressClient, EgressTunnel};
pub use destination::{Destination, DestinationHost, InvalidDestination};
pub use error::{EgressClientError, EgressClientErrorCode, EgressError, EgressErrorCode};
pub use policy::{
    AllowRule, DEFAULT_RESOLVE_TIMEOUT, DenyAll, DenyReason, DestinationPolicy, InvalidRule,
    MAX_RESOLVED_ADDRESSES, MAX_RULE_PORTS, MAX_RULES, PolicyDecision, PolicyFuture, PolicyVerdict,
    ResolvingPolicy,
};
pub use proxy::{
    ConnectFuture, DirectConnector, EgressProxy, LeaseAuthority, MAX_PROXY_CONNECTIONS,
    ProxyOptions, REQUEST_TIMEOUT, UpstreamConnector,
};
pub use quota::{
    EgressLimits, EgressQuotas, InvalidQuota, MAX_QUOTA_WINDOW, MAX_TUNNEL_DURATION,
    MAX_WORKSPACE_OVERRIDES, QuotaKind,
};
pub use redirect::MAX_LOCATION_BYTES;
pub use relay::{MAX_AUDIT_PATH_BYTES, MAX_REDIRECTS};
pub use request::{MAX_HEAD_BYTES, MAX_HEADERS};
pub use resolver::{ResolveError, ResolveFuture, Resolver, SystemResolver};
pub use upstream_tls::{
    MAX_UPSTREAM_TLS_OVERRIDES, ResolvedUpstreamTls, UpstreamTlsOverride, UpstreamTlsPolicy,
};
