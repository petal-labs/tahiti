use std::{
    error::Error,
    fmt,
    fs::OpenOptions,
    io::Write as _,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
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
    /// Upstream TLS 1.3 handshake to the pinned address succeeded, carrying
    /// negotiated key-exchange group and policy override telemetry.
    UpstreamConnected,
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
    /// The guest did not complete TLS 1.3 with ALPN `http/1.1` (or none).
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

/// Why connecting or completing TLS to an allowlisted upstream failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamFailureReason {
    /// TCP connection to the pinned upstream address failed or timed out.
    ConnectFailed,
    /// TLS handshake timed out or was reset/aborted while hybrid key exchange
    /// (`X25519MLKEM768`) was enabled — candidate for a per-destination
    /// `classical` override.
    HybridHandshakeFailed,
    /// TLS handshake failed (certificate verification, protocol mismatch, or
    /// classical handshake error).
    TlsHandshakeFailed,
}

/// Upstream TLS key-exchange telemetry recorded on [`EgressDecision::UpstreamConnected`]
/// and [`EgressDecision::UpstreamFailed`] audit events.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct UpstreamTlsTelemetry {
    pub(crate) kx_policy: &'static str,
    pub(crate) override_applied: bool,
    pub(crate) negotiated_kx_group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) failure_reason: Option<UpstreamFailureReason>,
}

impl UpstreamTlsTelemetry {
    /// Effective key-exchange policy (`"hybrid"` or `"classical"`).
    #[must_use]
    pub const fn kx_policy(&self) -> &'static str {
        self.kx_policy
    }

    /// Whether a per-destination override selected [`Self::kx_policy`].
    #[must_use]
    pub const fn override_applied(&self) -> bool {
        self.override_applied
    }

    /// Negotiated TLS key-exchange group name (for example `"X25519MLKEM768"`
    /// or `"X25519"`), or `None` when the handshake did not complete.
    #[must_use]
    pub fn negotiated_kx_group(&self) -> Option<&str> {
        self.negotiated_kx_group.as_deref()
    }

    /// Failure classification on [`EgressDecision::UpstreamFailed`], if any.
    #[must_use]
    pub const fn failure_reason(&self) -> Option<UpstreamFailureReason> {
        self.failure_reason
    }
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) upstream_tls: Option<UpstreamTlsTelemetry>,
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

    /// Upstream TLS key-exchange telemetry for [`EgressDecision::UpstreamConnected`]
    /// and [`EgressDecision::UpstreamFailed`] records.
    #[must_use]
    pub const fn upstream_tls(&self) -> Option<&UpstreamTlsTelemetry> {
        self.upstream_tls.as_ref()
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

/// Largest encoded egress record a file sink writes.
const MAX_FILE_EVENT_BYTES: usize = 16_384;

/// Append-only JSON Lines sink that flushes each decision to an owner-only
/// file, as the service's other audit streams do.
pub struct FileEgressAuditSink {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl FileEgressAuditSink {
    #[must_use]
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_owned(),
            write_lock: Mutex::new(()),
        }
    }
}

impl EgressAuditSink for FileEgressAuditSink {
    fn record(&self, event: &EgressAuditEvent) -> Result<(), EgressAuditError> {
        let mut encoded = serde_json::to_vec(event).map_err(|_error| EgressAuditError)?;
        if encoded.len() > MAX_FILE_EVENT_BYTES {
            return Err(EgressAuditError);
        }
        encoded.push(b'\n');
        let _guard = self.write_lock.lock().map_err(|_error| EgressAuditError)?;
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options
            .open(&self.path)
            .map_err(|_error| EgressAuditError)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|_error| EgressAuditError)?;
        }
        file.write_all(&encoded)
            .map_err(|_error| EgressAuditError)?;
        file.sync_all().map_err(|_error| EgressAuditError)
    }
}

impl fmt::Debug for FileEgressAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FileEgressAuditSink { path: redacted }")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn denied_at(at_unix_ms: u64) -> EgressAuditEvent {
        EgressAuditEvent {
            decision: EgressDecision::DeniedByPolicy,
            subject: None,
            destination: Some("blocked.example.test:443".to_owned()),
            resolved: Vec::new(),
            pinned: None,
            redirect_denial: None,
            protocol_denial: None,
            tunnel: None,
            request: None,
            quota: None,
            upstream_tls: None,
            at_unix_ms,
        }
    }

    #[test]
    fn the_file_sink_appends_one_owner_only_line_per_decision() {
        let directory = std::env::temp_dir().join(format!(
            "tahiti-egress-audit-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&directory).expect("directory");
        let path = directory.join("egress.jsonl");
        let sink = FileEgressAuditSink::new(&path);
        sink.record(&denied_at(1)).expect("first");
        sink.record(&denied_at(2)).expect("second");
        let text = std::fs::read_to_string(&path).expect("read");
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).expect("json line"))
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["at_unix_ms"], 1);
        assert_eq!(lines[1]["decision"], "denied_by_policy");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(
            format!("{sink:?}"),
            "FileEgressAuditSink { path: redacted }"
        );

        // A stream that cannot be written refuses, so the request fails closed.
        let unwritable = FileEgressAuditSink::new(directory.join("missing").join("egress.jsonl"));
        assert_eq!(unwritable.record(&denied_at(3)), Err(EgressAuditError));
        std::fs::remove_dir_all(&directory).expect("clean up");
    }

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
            upstream_tls: None,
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
