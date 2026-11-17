//! Authenticated, lease-bound egress proxy (ADR-019).
//!
//! Guests reach the proxy only with a manager-issued egress certificate over
//! mutual TLS 1.3. Each request is bound to the manager's grant for that
//! certificate and to a live lease before its `CONNECT` destination reaches
//! the policy, and the decision is recorded before any upstream connection.

mod audit;
mod client;
mod destination;
mod error;
mod policy;
mod proxy;
mod request;

pub use audit::{
    EgressAuditError, EgressAuditEvent, EgressAuditSink, EgressDecision, EgressSubject,
    MemoryEgressAuditSink,
};
pub use client::{EgressClient, EgressTunnel};
pub use destination::{Destination, DestinationHost, InvalidDestination};
pub use error::{EgressClientError, EgressClientErrorCode, EgressError, EgressErrorCode};
pub use policy::{DenyAll, DestinationPolicy, PolicyDecision};
pub use proxy::{EgressProxy, LeaseAuthority, MAX_PROXY_CONNECTIONS, REQUEST_TIMEOUT};
pub use request::{MAX_HEAD_BYTES, MAX_HEADERS};
