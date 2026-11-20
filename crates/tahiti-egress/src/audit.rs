use std::{
    error::Error,
    fmt,
    net::{IpAddr, SocketAddr},
    sync::{Mutex, PoisonError},
};

use tahiti_guest_channel::EgressGrant;

use crate::QuotaKind;

/// The authenticated owner of an egress request, taken from the manager's
/// grant for the verified certificate. Nothing in it comes from the guest.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct EgressSubject {
    tenant: String,
    workspace: String,
    run: String,
    sandbox_id: String,
    lease_id: String,
}

impl EgressSubject {
    /// Builds a subject directly, for policies evaluated outside the proxy.
    #[must_use]
    pub fn new(tenant: &str, workspace: &str, run: &str, sandbox_id: &str, lease_id: &str) -> Self {
        Self {
            tenant: tenant.to_owned(),
            workspace: workspace.to_owned(),
            run: run.to_owned(),
            sandbox_id: sandbox_id.to_owned(),
            lease_id: lease_id.to_owned(),
        }
    }

    pub(crate) fn from_grant(grant: &EgressGrant) -> Self {
        Self {
            tenant: grant.authorization().tenant().to_owned(),
            workspace: grant.authorization().workspace().to_owned(),
            run: grant.authorization().run().to_owned(),
            sandbox_id: grant.target().sandbox_id().to_owned(),
            lease_id: grant.target().lease_id().to_owned(),
        }
    }

    #[must_use]
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    #[must_use]
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    #[must_use]
    pub fn run(&self) -> &str {
        &self.run
    }

    #[must_use]
    pub fn sandbox_id(&self) -> &str {
        &self.sandbox_id
    }

    #[must_use]
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressDecision {
    /// Policy allowed the destination; the proxy then connects to the
    /// pinned address.
    Allowed,
    /// No allow rule matched the subject, name, and port.
    DeniedByPolicy,
    /// The guest asked for an IP address instead of an allowlisted name.
    DeniedIpLiteral,
    /// The answer contained a private, link-local, metadata, or other
    /// non-public address.
    DeniedUnsafeAddress,
    /// The name did not resolve in time, or the answer was empty or too large.
    ResolutionFailed,
    /// A certificate from the authority whose name has no registered grant.
    UnknownIdentity,
    ExpiredIdentity,
    /// The grant's lease was released, expired, or replaced.
    InactiveLease,
    MalformedRequest,
    /// The allowlisted destination's certificate did not verify, or it could
    /// not be reached.
    UpstreamFailed,
    /// A redirect inside the tunnel passed the full destination policy.
    RedirectAllowed,
    /// A redirect was replaced by a 403 before reaching the guest.
    RedirectDenied,
    /// Traffic inside the tunnel was not plain HTTP/1.1 to the destination.
    ProtocolDenied,
    /// A request or tunnel exhausted a workspace budget.
    QuotaExceeded,
    /// A request inside a tunnel is about to be forwarded. Recorded first; a
    /// request that cannot be recorded is not forwarded.
    RequestStarted,
    /// A forwarded request finished, with its status and byte counts.
    RequestCompleted,
}

/// One request inside a tunnel, redacted: the path carries no query or
/// fragment and is capped at [`crate::MAX_AUDIT_PATH_BYTES`]. Headers, query
/// values, and bodies are never recorded.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct RequestSummary {
    pub(crate) sequence: u64,
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) status: Option<u16>,
    pub(crate) bytes_up: u64,
    pub(crate) bytes_down: u64,
    pub(crate) duration_ms: u64,
}

impl RequestSummary {
    /// The request's position in its tunnel, from 1.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The upstream status, once a response arrived.
    #[must_use]
    pub const fn status(&self) -> Option<u16> {
        self.status
    }

    /// Request body bytes sent upstream.
    #[must_use]
    pub const fn bytes_up(&self) -> u64 {
        self.bytes_up
    }

    /// Response body bytes delivered to the guest.
    #[must_use]
    pub const fn bytes_down(&self) -> u64 {
        self.bytes_down
    }

    #[must_use]
    pub const fn duration_ms(&self) -> u64 {
        self.duration_ms
    }
}

/// Why a redirect was withheld from the guest.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RedirectDenial {
    /// `https` to `http`.
    Downgrade,
    /// Userinfo in the target URL.
    Credentials,
    /// Any scheme other than `https` and `http`.
    UnsupportedScheme,
    IpLiteral,
    /// Not a valid reference, a numeric host, a backslash, or over 2 KiB.
    Malformed,
    NotAllowed,
    UnsafeAddress,
    ResolutionFailed,
    /// More than [`crate::MAX_REDIRECTS`] redirects in one tunnel.
    LimitExceeded,
}

/// Why traffic inside a tunnel was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolDenial {
    /// The guest did not complete TLS 1.2+ with ALPN `http/1.1` (or none).
    TlsHandshake,
    /// Bytes that do not parse as HTTP/1.x.
    NotHttp,
    /// `CONNECT` inside the tunnel.
    NestedConnect,
    /// WebSocket, `h2c`, or any other protocol upgrade.
    Upgrade,
    /// The request named a host, port, or scheme other than the tunnel's.
    HostMismatch,
    MissingHost,
}

/// One authorization decision. It is recorded before any upstream
/// connection is made.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct EgressAuditEvent {
    pub(crate) decision: EgressDecision,
    pub(crate) subject: Option<EgressSubject>,
    pub(crate) destination: Option<String>,
    pub(crate) resolved: Vec<IpAddr>,
    pub(crate) pinned: Option<SocketAddr>,
    pub(crate) redirect_denial: Option<RedirectDenial>,
    pub(crate) protocol_denial: Option<ProtocolDenial>,
    pub(crate) tunnel: Option<u64>,
    pub(crate) request: Option<RequestSummary>,
    pub(crate) quota: Option<QuotaKind>,
    pub(crate) at_unix_ms: u64,
}

impl EgressAuditEvent {
    #[must_use]
    pub const fn decision(&self) -> EgressDecision {
        self.decision
    }

    /// Absent only when no grant matched the certificate.
    #[must_use]
    pub const fn subject(&self) -> Option<&EgressSubject> {
        self.subject.as_ref()
    }

    /// The requested `host:port`, when the request was well formed.
    #[must_use]
    pub fn destination(&self) -> Option<&str> {
        self.destination.as_deref()
    }

    /// Every address the proxy resolved for the request, in resolver order.
    #[must_use]
    pub fn resolved(&self) -> &[IpAddr] {
        &self.resolved
    }

    /// The address the proxy connected to, for an allowed request.
    #[must_use]
    pub const fn pinned(&self) -> Option<SocketAddr> {
        self.pinned
    }

    /// Why a redirect was withheld, for [`EgressDecision::RedirectDenied`].
    #[must_use]
    pub const fn redirect_denial(&self) -> Option<RedirectDenial> {
        self.redirect_denial
    }

    /// Why tunnel traffic was refused, for [`EgressDecision::ProtocolDenied`].
    #[must_use]
    pub const fn protocol_denial(&self) -> Option<ProtocolDenial> {
        self.protocol_denial
    }

    /// The tunnel this record belongs to, shared by its `allowed` decision
    /// and every request inside it.
    #[must_use]
    pub const fn tunnel(&self) -> Option<u64> {
        self.tunnel
    }

    /// The request, for request records.
    #[must_use]
    pub const fn request(&self) -> Option<&RequestSummary> {
        self.request.as_ref()
    }

    /// Which budget was exhausted, for [`EgressDecision::QuotaExceeded`].
    #[must_use]
    pub const fn quota(&self) -> Option<QuotaKind> {
        self.quota
    }

    #[must_use]
    pub const fn at_unix_ms(&self) -> u64 {
        self.at_unix_ms
    }
}

/// The audit record could not be stored; the request is refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EgressAuditError;

impl fmt::Display for EgressAuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("egress audit storage failed")
    }
}

impl Error for EgressAuditError {}

/// Durable storage for egress decisions. A failure fails the request closed.
pub trait EgressAuditSink: Send + Sync {
    /// Records one decision.
    ///
    /// # Errors
    ///
    /// Returns [`EgressAuditError`] when the record could not be stored.
    fn record(&self, event: &EgressAuditEvent) -> Result<(), EgressAuditError>;
}

/// In-memory sink for tests and embedding.
#[derive(Debug, Default)]
pub struct MemoryEgressAuditSink {
    events: Mutex<Vec<EgressAuditEvent>>,
}

impl MemoryEgressAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn events(&self) -> Vec<EgressAuditEvent> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl EgressAuditSink for MemoryEgressAuditSink {
    fn record(&self, event: &EgressAuditEvent) -> Result<(), EgressAuditError> {
        self.events
            .lock()
            .map_err(|_error| EgressAuditError)?
            .push(event.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The external audit record schema (ADR-049). A request carries its
    /// redacted path only: no query, header, or body.
    #[test]
    fn the_audit_record_schema_is_stable() {
        let event = EgressAuditEvent {
            decision: EgressDecision::RequestCompleted,
            subject: Some(EgressSubject::new(
                "tenant-a",
                "workspace-a",
                "run-a",
                "sandbox-a",
                "lease-a",
            )),
            destination: Some("api.example.test:443".to_owned()),
            resolved: vec!["203.0.113.7".parse().expect("ip")],
            pinned: Some("203.0.113.7:443".parse().expect("socket")),
            redirect_denial: None,
            protocol_denial: Some(ProtocolDenial::NestedConnect),
            tunnel: Some(4),
            request: Some(RequestSummary {
                sequence: 1,
                method: "GET".to_owned(),
                path: "/v1/items".to_owned(),
                status: Some(200),
                bytes_up: 0,
                bytes_down: 512,
                duration_ms: 9,
            }),
            quota: Some(QuotaKind::Bytes),
            at_unix_ms: 7,
        };
        assert_eq!(
            serde_json::to_value(&event).expect("json"),
            serde_json::json!({
                "decision": "request_completed",
                "subject": {
                    "tenant": "tenant-a",
                    "workspace": "workspace-a",
                    "run": "run-a",
                    "sandbox_id": "sandbox-a",
                    "lease_id": "lease-a"
                },
                "destination": "api.example.test:443",
                "resolved": ["203.0.113.7"],
                "pinned": "203.0.113.7:443",
                "redirect_denial": null,
                "protocol_denial": "nested_connect",
                "tunnel": 4,
                "request": {
                    "sequence": 1,
                    "method": "GET",
                    "path": "/v1/items",
                    "status": 200,
                    "bytes_up": 0,
                    "bytes_down": 512,
                    "duration_ms": 9
                },
                "quota": "bytes",
                "at_unix_ms": 7
            })
        );
    }
}
