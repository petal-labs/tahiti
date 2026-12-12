use std::{
    collections::HashMap,
    fmt,
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::{ClientConfig, RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use rustls_pki_types::{CertificateDer, ServerName};
use tahiti_auth::AuthorizationContext;
use tahiti_guest_channel::{ClockTimeProvider, EgressGrant, GuestBinding, ProxyIdentity};
use tahiti_manager::{Clock, LeaseManager, LeaseTarget, StateStore};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, server::TlsStream};

use crate::{
    DenyReason, DestinationHost, DestinationPolicy, EgressAuditEvent, EgressAuditSink,
    EgressDecision, EgressError, EgressSubject, PolicyDecision, PolicyVerdict, ProtocolDenial,
    QuotaKind, RedirectDenial, RequestSummary, ResolvedUpstreamTls, UpstreamFailureReason,
    UpstreamTlsPolicy, UpstreamTlsTelemetry,
    quota::{EgressQuotas, QuotaLedger, TunnelPermit},
    relay::Relay,
    request::{HeadError, read_head},
    upstream_tls::kx_policy_name,
};

/// Maximum simultaneously served guest connections.
pub const MAX_PROXY_CONNECTIONS: usize = 256;
/// Deadline for the TLS handshake and the request head, and for connecting
/// upstream.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// How often an open tunnel re-checks its grant and lease.
const LEASE_WATCH_INTERVAL: Duration = Duration::from_millis(100);
/// Bytes discarded after a refusal so closing does not reset the reply.
const MAX_DRAIN_BYTES: u64 = 65_536;

const FORBIDDEN: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const NOT_ALLOWED: &[u8] =
    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const UNAVAILABLE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const HTTP_1_1: &[u8] = b"http/1.1";
const TOO_MANY: &[u8] =
    b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

type GuestStream = BufReader<TlsStream<TcpStream>>;

/// Answers whether a grant's lease is still the live lease of its owner.
pub trait LeaseAuthority: Send + Sync {
    fn is_active(&self, authorization: &AuthorizationContext, target: &LeaseTarget) -> bool;
}

impl<S: StateStore, C: Clock> LeaseAuthority for LeaseManager<S, C> {
    fn is_active(&self, authorization: &AuthorizationContext, target: &LeaseTarget) -> bool {
        self.active_lease(authorization, target).is_ok()
    }
}

/// Authenticated egress proxy. Every request is bound to a manager-issued
/// grant and a live lease before the destination policy sees it (ADR-019).
#[derive(Clone)]
pub struct EgressProxy {
    inner: Arc<Inner>,
}

struct UpstreamTlsConfigs {
    hybrid: Arc<ClientConfig>,
    classical: Arc<ClientConfig>,
}

pub(crate) struct Inner {
    config: RwLock<Arc<ServerConfig>>,
    authority: CertificateDer<'static>,
    grants: RwLock<HashMap<String, EgressGrant>>,
    leases: Arc<dyn LeaseAuthority>,
    pub(crate) policy: Arc<dyn DestinationPolicy>,
    audit: Arc<dyn EgressAuditSink>,
    upstream: Arc<dyn UpstreamConnector>,
    upstream_tls_configs: RwLock<Arc<UpstreamTlsConfigs>>,
    upstream_tls_policy: RwLock<Arc<UpstreamTlsPolicy>>,
    pub(crate) ledger: Arc<QuotaLedger>,
    next_tunnel: AtomicU64,
    pub(crate) clock: Arc<dyn Clock>,
}

/// How the proxy reaches allowlisted destinations.
#[derive(Clone)]
pub struct ProxyOptions {
    upstream: Arc<dyn UpstreamConnector>,
    upstream_roots: Arc<RootCertStore>,
    quotas: EgressQuotas,
    upstream_tls: UpstreamTlsPolicy,
}

impl ProxyOptions {
    /// Connects directly to pinned addresses and verifies destinations
    /// against the proxy host's trust store.
    ///
    /// # Errors
    ///
    /// Returns `InvalidConfiguration` when the host trust store has no usable
    /// root. There is no fallback to unverified connections.
    pub fn system() -> Result<Self, EgressError> {
        let mut roots = RootCertStore::empty();
        let (added, _ignored) =
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        if added == 0 {
            return Err(EgressError::invalid_configuration());
        }
        Ok(Self::new(Arc::new(DirectConnector), roots))
    }

    /// A custom connector and explicit destination roots, with the default
    /// [`EgressLimits`](crate::EgressLimits) for every workspace.
    #[must_use]
    pub fn new(upstream: Arc<dyn UpstreamConnector>, upstream_roots: RootCertStore) -> Self {
        Self {
            upstream,
            upstream_roots: Arc::new(upstream_roots),
            quotas: EgressQuotas::default(),
            upstream_tls: UpstreamTlsPolicy::default(),
        }
    }

    /// Replaces the per-workspace egress budgets.
    #[must_use]
    pub fn with_quotas(mut self, quotas: EgressQuotas) -> Self {
        self.quotas = quotas;
        self
    }

    /// Replaces the upstream TLS key-exchange policy and per-destination
    /// overrides (#214).
    #[must_use]
    pub fn with_upstream_tls(mut self, upstream_tls: UpstreamTlsPolicy) -> Self {
        self.upstream_tls = upstream_tls;
        self
    }
}

impl fmt::Debug for ProxyOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProxyOptions")
    }
}

pub type ConnectFuture<'a> = Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send + 'a>>;

/// Opens the upstream connection to the address the policy pinned.
pub trait UpstreamConnector: Send + Sync {
    fn connect(&self, address: SocketAddr) -> ConnectFuture<'_>;
}

/// Connects directly to the pinned address.
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectConnector;

impl UpstreamConnector for DirectConnector {
    fn connect(&self, address: SocketAddr) -> ConnectFuture<'_> {
        Box::pin(TcpStream::connect(address))
    }
}

impl EgressProxy {
    /// Creates a proxy serving `identity`, trusting only its authority for
    /// guest certificates, and verifying destinations against the host trust
    /// store ([`ProxyOptions::system`]).
    ///
    /// # Errors
    ///
    /// Returns `InvalidIdentity` for unusable or expired proxy material and
    /// `InvalidConfiguration` without host roots.
    pub fn new(
        identity: &ProxyIdentity,
        leases: Arc<dyn LeaseAuthority>,
        policy: Arc<dyn DestinationPolicy>,
        audit: Arc<dyn EgressAuditSink>,
        clock: impl Clock + 'static,
    ) -> Result<Self, EgressError> {
        Self::with_options(
            identity,
            leases,
            policy,
            audit,
            ProxyOptions::system()?,
            clock,
        )
    }

    /// Like [`EgressProxy::new`], with explicit [`ProxyOptions`]. The
    /// connector receives only addresses the policy pinned.
    ///
    /// # Errors
    ///
    /// Returns `InvalidIdentity` for unusable or expired proxy material.
    pub fn with_options(
        identity: &ProxyIdentity,
        leases: Arc<dyn LeaseAuthority>,
        policy: Arc<dyn DestinationPolicy>,
        audit: Arc<dyn EgressAuditSink>,
        options: ProxyOptions,
        clock: impl Clock + 'static,
    ) -> Result<Self, EgressError> {
        let clock: Arc<dyn Clock> = Arc::new(clock);
        let config = server_config(identity, &clock)?;
        let upstream_tls_configs = build_upstream_tls_configs(&options.upstream_roots, &clock)?;
        let upstream = options.upstream;
        let ledger = Arc::new(QuotaLedger::new(options.quotas));
        Ok(Self {
            inner: Arc::new(Inner {
                config: RwLock::new(config),
                authority: identity.authority().clone(),
                grants: RwLock::new(HashMap::new()),
                leases,
                policy,
                audit,
                upstream,
                upstream_tls_configs: RwLock::new(Arc::new(upstream_tls_configs)),
                upstream_tls_policy: RwLock::new(Arc::new(options.upstream_tls)),
                ledger,
                next_tunnel: AtomicU64::new(1),
                clock,
            }),
        })
    }

    /// Atomically replaces the upstream CA trust store used to verify public
    /// destination certificates (#216). Active tunnels continue uninterrupted;
    /// subsequent upstream handshakes verify against `roots`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidConfiguration` when `roots` is empty, leaving the
    /// previous trust store intact.
    pub fn replace_upstream_roots(&self, roots: RootCertStore) -> Result<(), EgressError> {
        if roots.is_empty() {
            return Err(EgressError::invalid_configuration());
        }
        let next = build_upstream_tls_configs(&Arc::new(roots), &self.inner.clock)?;
        let mut guard = self
            .inner
            .upstream_tls_configs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Arc::new(next);
        Ok(())
    }

    /// Atomically replaces the upstream TLS key-exchange policy and
    /// per-destination overrides (#214). Affects subsequent upstream handshakes
    /// without interrupting active tunnels.
    pub fn replace_upstream_tls(&self, policy: UpstreamTlsPolicy) {
        let mut guard = self
            .inner
            .upstream_tls_policy
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Arc::new(policy);
    }

    /// Returns a snapshot of the active upstream TLS key-exchange policy.
    #[must_use]
    pub fn upstream_tls_policy(&self) -> Arc<UpstreamTlsPolicy> {
        Arc::clone(
            &self
                .inner
                .upstream_tls_policy
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Replaces the proxy's server certificate with one from the same
    /// authority.
    ///
    /// # Errors
    ///
    /// Rejects material from another authority or already expired, keeping
    /// the current identity.
    pub fn rotate(&self, identity: &ProxyIdentity) -> Result<(), EgressError> {
        if identity.authority() != &self.inner.authority {
            return Err(EgressError::invalid_identity());
        }
        let config = server_config(identity, &self.inner.clock)?;
        *self
            .inner
            .config
            .write()
            .map_err(|_error| EgressError::internal())? = config;
        Ok(())
    }

    /// Admits a manager-issued grant. A later grant for the same name (after
    /// renewal) replaces the earlier one.
    ///
    /// # Errors
    ///
    /// Returns `InvalidGrant` for an expired grant, one whose name does not
    /// match its lease binding, or one whose lease is not live.
    pub fn register(&self, grant: EgressGrant) -> Result<(), EgressError> {
        let now = self.inner.now_seconds()?;
        let expected = GuestBinding::new(grant.authorization(), grant.target()).egress_name();
        if grant.name() != expected
            || now >= grant.not_after_unix_seconds()
            || !self
                .inner
                .leases
                .is_active(grant.authorization(), grant.target())
        {
            return Err(EgressError::invalid_grant());
        }
        self.inner
            .grants
            .write()
            .map_err(|_error| EgressError::internal())?
            .insert(grant.name().to_owned(), grant);
        Ok(())
    }

    /// Withdraws a grant. Open tunnels for it close within a moment.
    pub fn revoke(&self, name: &str) {
        if let Ok(mut grants) = self.inner.grants.write() {
            grants.remove(name);
        }
    }

    /// Serves guests until the listener fails. Connections beyond
    /// [`MAX_PROXY_CONNECTIONS`] are dropped.
    ///
    /// # Errors
    ///
    /// Returns `Unavailable` when accepting connections fails.
    pub async fn serve(&self, listener: TcpListener) -> Result<(), EgressError> {
        let permits = Arc::new(Semaphore::new(MAX_PROXY_CONNECTIONS));
        loop {
            let (stream, _peer): (TcpStream, SocketAddr) = listener
                .accept()
                .await
                .map_err(|_error| EgressError::unavailable())?;
            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                continue;
            };
            let inner = Arc::clone(&self.inner);
            tokio::spawn(async move {
                let _permit = permit;
                let _outcome = handle(&inner, stream).await;
            });
        }
    }
}

impl fmt::Debug for EgressProxy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EgressProxy { redacted: true }")
    }
}

impl Inner {
    fn now_seconds(&self) -> Result<u64, EgressError> {
        self.clock
            .now_unix_ms()
            .map(|now| now / 1_000)
            .map_err(|_error| EgressError::internal())
    }

    pub(crate) fn now_ms(&self) -> Option<u64> {
        self.clock.now_unix_ms().ok()
    }

    /// The registered grant whose name the peer certificate is valid for.
    fn grant_for(&self, peer: &CertificateDer<'_>) -> Option<EgressGrant> {
        let certificate = webpki::EndEntityCert::try_from(peer).ok()?;
        let grants = self.grants.read().ok()?;
        grants
            .iter()
            .find(|(name, _grant)| {
                ServerName::try_from(name.as_str()).is_ok_and(|server_name| {
                    certificate
                        .verify_is_valid_for_subject_name(&server_name)
                        .is_ok()
                })
            })
            .map(|(_name, grant)| grant.clone())
    }

    /// The grant is still registered, unexpired, and its lease is live.
    fn still_authorized(&self, grant: &EgressGrant) -> bool {
        let registered = self.grants.read().ok().and_then(|grants| {
            grants
                .get(grant.name())
                .map(EgressGrant::not_after_unix_seconds)
        }) == Some(grant.not_after_unix_seconds());
        registered
            && self
                .now_seconds()
                .is_ok_and(|now| now < grant.not_after_unix_seconds())
            && self.leases.is_active(grant.authorization(), grant.target())
    }

    fn upstream_tls_for(&self, host: &str, port: u16) -> ResolvedUpstreamTls {
        self.upstream_tls_policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .resolve(host, port)
    }

    pub(crate) fn record(&self, record: Record) -> bool {
        let Some(at_unix_ms) = self.now_ms() else {
            return false;
        };
        self.audit
            .record(&EgressAuditEvent {
                decision: record.decision,
                subject: record.subject,
                destination: record.destination,
                resolved: record.resolved,
                pinned: record.pinned,
                redirect_denial: record.redirect_denial,
                protocol_denial: record.protocol_denial,
                tunnel: record.tunnel,
                request: record.request,
                quota: record.quota,
                upstream_tls: record.upstream_tls,
                at_unix_ms,
            })
            .is_ok()
    }
}

/// One decision to audit, before the timestamp is added.
pub(crate) struct Record {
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
    pub(crate) upstream_tls: Option<UpstreamTlsTelemetry>,
}

impl Record {
    pub(crate) const fn new(decision: EgressDecision, subject: Option<EgressSubject>) -> Self {
        Self {
            decision,
            subject,
            destination: None,
            resolved: Vec::new(),
            pinned: None,
            redirect_denial: None,
            protocol_denial: None,
            tunnel: None,
            request: None,
            quota: None,
            upstream_tls: None,
        }
    }
}

fn server_config(
    identity: &ProxyIdentity,
    clock: &Arc<dyn Clock>,
) -> Result<Arc<ServerConfig>, EgressError> {
    let now = clock
        .now_unix_ms()
        .map_err(|_error| EgressError::internal())?;
    if now / 1_000 >= identity.not_after_unix_seconds() {
        return Err(EgressError::invalid_identity());
    }
    let provider = tahiti_tls::crypto_provider();
    let mut roots = RootCertStore::empty();
    roots
        .add(identity.authority().clone())
        .map_err(|_error| EgressError::invalid_identity())?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|_error| EgressError::invalid_identity())?;
    let config = tahiti_tls::server_config_builder_with_details(
        provider,
        Arc::new(ClockTimeProvider::new(Arc::clone(clock))),
    )
    .map_err(|_error| EgressError::internal())?
    .with_client_cert_verifier(verifier)
    .with_single_cert(
        vec![identity.certificate().clone()],
        identity.private_key().clone_key(),
    )
    .map_err(|_error| EgressError::invalid_identity())?;
    Ok(Arc::new(config))
}

async fn handle(inner: &Arc<Inner>, stream: TcpStream) -> Option<()> {
    let (mut guest, grant, head) = tokio::time::timeout(REQUEST_TIMEOUT, async {
        let config = Arc::clone(&*inner.config.read().ok()?);
        let tls = TlsAcceptor::from(config).accept(stream).await.ok()?;
        let grant = {
            let (_stream, connection) = tls.get_ref();
            inner.grant_for(connection.peer_certificates()?.first()?)
        };
        // The head is read before any reply so a refusal is delivered rather
        // than reset, but nothing in it is used until identity is bound.
        let mut guest = BufReader::new(tls);
        let head = read_head(&mut guest).await.ok()?;
        Some((guest, grant, head))
    })
    .await
    .ok()??;

    // 1. Identity: a registered grant, unexpired, with a live lease.
    let Some(grant) = grant else {
        return refuse(
            inner,
            &mut guest,
            Record::new(EgressDecision::UnknownIdentity, None),
        )
        .await;
    };
    let subject = EgressSubject::from_grant(&grant);
    if inner
        .now_seconds()
        .map_or(true, |now| now >= grant.not_after_unix_seconds())
    {
        return refuse(
            inner,
            &mut guest,
            Record::new(EgressDecision::ExpiredIdentity, Some(subject)),
        )
        .await;
    }
    if !inner
        .leases
        .is_active(grant.authorization(), grant.target())
    {
        return refuse(
            inner,
            &mut guest,
            Record::new(EgressDecision::InactiveLease, Some(subject)),
        )
        .await;
    }

    // 2. Request, then 3. destination policy, for the bound subject only.
    let destination = match head {
        Ok(destination) => destination,
        Err(error) => {
            let reply = if error == HeadError::NotConnect {
                NOT_ALLOWED
            } else {
                BAD_REQUEST
            };
            let recorded =
                inner.record(Record::new(EgressDecision::MalformedRequest, Some(subject)));
            return reply_and_close(&mut guest, if recorded { reply } else { UNAVAILABLE }).await;
        }
    };
    // The policy bounds its own resolution; this also bounds any policy.
    let verdict =
        tokio::time::timeout(REQUEST_TIMEOUT, inner.policy.decide(&subject, &destination))
            .await
            .unwrap_or_else(|_elapsed| {
                PolicyVerdict::deny(DenyReason::ResolutionFailed, Vec::new())
            });
    let decision = verdict.decision();
    let mut record = Record::new(EgressDecision::Allowed, Some(subject.clone()));
    record.destination = Some(destination.to_string());
    record.resolved = verdict.into_resolved();
    let address = match (decision, destination.host()) {
        (PolicyDecision::Allow(address), DestinationHost::Name(_)) => address,
        // Interception needs a name to present to the guest.
        (PolicyDecision::Allow(_), DestinationHost::Ip(_)) => {
            record.decision = EgressDecision::DeniedIpLiteral;
            return refuse(inner, &mut guest, record).await;
        }
        (PolicyDecision::Deny(reason), _) => {
            record.decision = denial_decision(reason);
            return refuse(inner, &mut guest, record).await;
        }
    };
    // 4. Budgets, before anything is dialed.
    let (permit, mut record) = admit(inner, &mut guest, &subject, record).await?;
    let tunnel = inner.next_tunnel.fetch_add(1, Ordering::SeqCst);
    record.pinned = Some(address);
    record.tunnel = Some(tunnel);
    if !inner.record(record) {
        return reply_and_close(&mut guest, UNAVAILABLE).await;
    }

    let DestinationHost::Name(name) = destination.host() else {
        return None;
    };
    let target = Target {
        subject,
        name: name.clone(),
        port: destination.port(),
        address,
        tunnel,
        _permit: permit,
    };
    intercept(inner, &mut guest, &grant, target).await
}

const fn denial_decision(reason: DenyReason) -> EgressDecision {
    match reason {
        DenyReason::NotAllowed => EgressDecision::DeniedByPolicy,
        DenyReason::IpLiteral => EgressDecision::DeniedIpLiteral,
        DenyReason::UnsafeAddress => EgressDecision::DeniedUnsafeAddress,
        DenyReason::ResolutionFailed => EgressDecision::ResolutionFailed,
    }
}

/// Refuses the tunnel with 429 when the workspace's request or byte budget
/// is spent or it already has its maximum of concurrent tunnels. Otherwise
/// returns the concurrency permit and the pending `allowed` record.
async fn admit(
    inner: &Inner,
    guest: &mut GuestStream,
    subject: &EgressSubject,
    mut record: Record,
) -> Option<(TunnelPermit, Record)> {
    let now_ms = inner.now_ms()?;
    match inner.ledger.open_tunnel(subject, now_ms) {
        Ok(permit) => Some((permit, record)),
        Err(kind) => {
            record.decision = EgressDecision::QuotaExceeded;
            record.quota = Some(kind);
            let recorded = inner.record(record);
            reply_and_close(guest, if recorded { TOO_MANY } else { UNAVAILABLE }).await;
            None
        }
    }
}

/// An approved destination for one tunnel.
struct Target {
    subject: EgressSubject,
    name: String,
    port: u16,
    address: SocketAddr,
    tunnel: u64,
    /// Holds the workspace's concurrency slot for the tunnel's lifetime.
    _permit: TunnelPermit,
}

/// Opens verified TLS to the pinned address, terminates the guest's TLS with
/// a leaf minted for the destination, and relays HTTP/1.1 between them while
/// the grant and lease stay valid. No opaque byte tunnel ever exists.
async fn intercept(
    inner: &Arc<Inner>,
    guest: &mut GuestStream,
    grant: &EgressGrant,
    target: Target,
) -> Option<()> {
    let destination = format!("{}:{}", target.name, target.port);
    let (upstream, upstream_tls) = match connect_upstream(inner, &target).await {
        Ok(connected) => connected,
        Err(telemetry) => {
            let mut record =
                Record::new(EgressDecision::UpstreamFailed, Some(target.subject.clone()));
            record.destination = Some(destination);
            record.pinned = Some(target.address);
            record.tunnel = Some(target.tunnel);
            record.upstream_tls = Some(telemetry);
            let _recorded = inner.record(record);
            return reply_and_close(guest, BAD_GATEWAY).await;
        }
    };
    let mut connected_record = Record::new(
        EgressDecision::UpstreamConnected,
        Some(target.subject.clone()),
    );
    connected_record.destination = Some(destination.clone());
    connected_record.pinned = Some(target.address);
    connected_record.tunnel = Some(target.tunnel);
    connected_record.upstream_tls = Some(upstream_tls);
    if !inner.record(connected_record) {
        return reply_and_close(guest, UNAVAILABLE).await;
    }
    guest.write_all(ESTABLISHED).await.ok()?;
    guest.flush().await.ok()?;

    let protocol_denied = |denial: ProtocolDenial, subject: EgressSubject| {
        let mut record = Record::new(EgressDecision::ProtocolDenied, Some(subject));
        record.destination = Some(destination.clone());
        record.protocol_denial = Some(denial);
        record.tunnel = Some(target.tunnel);
        let _recorded = inner.record(record);
    };
    let leaf = inner
        .now_seconds()
        .ok()
        .and_then(|now| grant.mint_interception_leaf(&target.name, now).ok())?;
    let config = interception_config(leaf, &inner.clock)?;
    let Ok(Ok(guest_tls)) = tokio::time::timeout(
        REQUEST_TIMEOUT,
        TlsAcceptor::from(config).accept(&mut *guest),
    )
    .await
    else {
        protocol_denied(ProtocolDenial::TlsHandshake, target.subject.clone());
        return None;
    };

    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(upstream))
        .await
        .ok()?;
    let upstream_connection = tokio::spawn(connection);
    let relay = Arc::new(Relay {
        inner: Arc::clone(inner),
        subject: target.subject.clone(),
        name: target.name,
        port: target.port,
        upstream: tokio::sync::Mutex::new(sender),
        redirects: AtomicUsize::new(0),
        tunnel: target.tunnel,
        requests: AtomicU64::new(0),
    });
    let service = hyper::service::service_fn(move |request| {
        crate::relay::handle_request(Arc::clone(&relay), request)
    });
    let serving = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(REQUEST_TIMEOUT)
        .serve_connection(TokioIo::new(guest_tls), service);
    let deadline = tokio::time::Instant::now() + inner.ledger.tunnel_duration(&target.subject);
    let watch = async {
        let mut interval = tokio::time::interval(LEASE_WATCH_INTERVAL);
        loop {
            interval.tick().await;
            if !inner.still_authorized(grant) {
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                let mut record =
                    Record::new(EgressDecision::QuotaExceeded, Some(target.subject.clone()));
                record.destination = Some(destination.clone());
                record.tunnel = Some(target.tunnel);
                record.quota = Some(QuotaKind::Duration);
                let _recorded = inner.record(record);
                return;
            }
        }
    };
    tokio::select! {
        served = serving => {
            if served.is_err_and(|error| error.is_parse() || error.is_parse_status()) {
                protocol_denied(ProtocolDenial::NotHttp, target.subject.clone());
            }
        }
        () = watch => {}
    }
    upstream_connection.abort();
    Some(())
}

/// TCP to the pinned address through the connector, then TLS verified for
/// the destination name against the configured roots using the resolved
/// key-exchange policy (`hybrid` or per-destination `classical` override).
async fn connect_upstream(
    inner: &Inner,
    target: &Target,
) -> Result<
    (
        tokio_rustls::client::TlsStream<TcpStream>,
        UpstreamTlsTelemetry,
    ),
    UpstreamTlsTelemetry,
> {
    let resolved = inner.upstream_tls_for(&target.name, target.port);
    let kx_policy = kx_policy_name(resolved.key_exchange);
    let failure = |reason: UpstreamFailureReason| UpstreamTlsTelemetry {
        kx_policy,
        override_applied: resolved.override_applied,
        negotiated_kx_group: None,
        failure_reason: Some(reason),
    };
    let Ok(server_name) = ServerName::try_from(target.name.clone()) else {
        return Err(failure(UpstreamFailureReason::TlsHandshakeFailed));
    };
    let configs = Arc::clone(
        &inner
            .upstream_tls_configs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    let config = match resolved.key_exchange {
        tahiti_tls::KeyExchangePolicy::Hybrid => Arc::clone(&configs.hybrid),
        tahiti_tls::KeyExchangePolicy::Classical => Arc::clone(&configs.classical),
    };
    let deadline = tokio::time::Instant::now() + REQUEST_TIMEOUT;
    let Ok(Ok(stream)) =
        tokio::time::timeout_at(deadline, inner.upstream.connect(target.address)).await
    else {
        return Err(failure(UpstreamFailureReason::ConnectFailed));
    };
    let handshake = tokio::time::timeout_at(
        deadline,
        TlsConnector::from(config).connect(server_name, stream),
    )
    .await;
    let tls = match handshake {
        Ok(Ok(tls)) => tls,
        Err(_elapsed) => {
            let reason = if resolved.key_exchange == tahiti_tls::KeyExchangePolicy::Hybrid {
                UpstreamFailureReason::HybridHandshakeFailed
            } else {
                UpstreamFailureReason::TlsHandshakeFailed
            };
            return Err(failure(reason));
        }
        Ok(Err(error)) => {
            return Err(failure(classify_tls_failure(resolved.key_exchange, &error)));
        }
    };
    let negotiated_kx_group = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|group| format!("{:?}", group.name()));
    Ok((
        tls,
        UpstreamTlsTelemetry {
            kx_policy,
            override_applied: resolved.override_applied,
            negotiated_kx_group,
            failure_reason: None,
        },
    ))
}

fn classify_tls_failure(
    key_exchange: tahiti_tls::KeyExchangePolicy,
    error: &std::io::Error,
) -> UpstreamFailureReason {
    if key_exchange != tahiti_tls::KeyExchangePolicy::Hybrid {
        return UpstreamFailureReason::TlsHandshakeFailed;
    }
    if let Some(tls_err) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        return match tls_err {
            rustls::Error::AlertReceived(_) => UpstreamFailureReason::HybridHandshakeFailed,
            _ => UpstreamFailureReason::TlsHandshakeFailed,
        };
    }
    match error.kind() {
        std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::UnexpectedEof
        | std::io::ErrorKind::BrokenPipe
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::TimedOut => UpstreamFailureReason::HybridHandshakeFailed,
        _ => UpstreamFailureReason::TlsHandshakeFailed,
    }
}

fn build_upstream_tls_configs(
    roots: &Arc<RootCertStore>,
    clock: &Arc<dyn Clock>,
) -> Result<UpstreamTlsConfigs, EgressError> {
    let hybrid = upstream_config(roots, clock, tahiti_tls::KeyExchangePolicy::Hybrid)?;
    let classical = upstream_config(roots, clock, tahiti_tls::KeyExchangePolicy::Classical)?;
    Ok(UpstreamTlsConfigs { hybrid, classical })
}

fn upstream_config(
    roots: &Arc<RootCertStore>,
    clock: &Arc<dyn Clock>,
    key_exchange: tahiti_tls::KeyExchangePolicy,
) -> Result<Arc<ClientConfig>, EgressError> {
    let provider = tahiti_tls::crypto_provider_with(tahiti_tls::TlsPolicy::upstream(key_exchange));
    let mut config = tahiti_tls::client_config_builder_with_details(
        provider,
        Arc::new(ClockTimeProvider::new(Arc::clone(clock))),
    )
    .map_err(|_error| EgressError::internal())?
    .with_root_certificates(Arc::clone(roots))
    .with_no_client_auth();
    config.alpn_protocols = vec![HTTP_1_1.to_vec()];
    Ok(Arc::new(config))
}

/// The guest-facing TLS server for one tunnel: the minted leaf, and ALPN
/// `http/1.1` only, so HTTP/2 and other protocols fail the handshake.
fn interception_config(
    (certificate, key): (
        CertificateDer<'static>,
        rustls_pki_types::PrivateKeyDer<'static>,
    ),
    clock: &Arc<dyn Clock>,
) -> Option<Arc<ServerConfig>> {
    let mut config = tahiti_tls::server_config_builder_with_details(
        tahiti_tls::crypto_provider(),
        Arc::new(ClockTimeProvider::new(Arc::clone(clock))),
    )
    .ok()?
    .with_no_client_auth()
    .with_single_cert(vec![certificate], key)
    .ok()?;
    config.alpn_protocols = vec![HTTP_1_1.to_vec()];
    Some(Arc::new(config))
}

/// Records a refusal and answers 403, or 503 when the record failed.
async fn refuse(inner: &Inner, guest: &mut GuestStream, record: Record) -> Option<()> {
    let recorded = inner.record(record);
    reply_and_close(guest, if recorded { FORBIDDEN } else { UNAVAILABLE }).await
}

async fn reply_and_close(guest: &mut GuestStream, reply: &[u8]) -> Option<()> {
    guest.write_all(reply).await.ok()?;
    guest.flush().await.ok()?;
    // Drain briefly so unread request bytes do not turn the close into a
    // reset that could destroy the reply.
    let mut sink = tokio::io::sink();
    let _drained = tokio::time::timeout(
        Duration::from_millis(200),
        tokio::io::copy(&mut (&mut *guest).take(MAX_DRAIN_BYTES), &mut sink),
    )
    .await;
    let _closed = guest.shutdown().await;
    Some(())
}
