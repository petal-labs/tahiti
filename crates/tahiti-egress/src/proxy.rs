use std::{
    collections::HashMap,
    fmt,
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, RwLock},
    time::Duration,
};

use rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use rustls_pki_types::{CertificateDer, ServerName};
use tahiti_auth::AuthorizationContext;
use tahiti_guest_channel::{ClockTimeProvider, EgressGrant, GuestBinding, ProxyIdentity};
use tahiti_manager::{Clock, LeaseManager, LeaseTarget, StateStore};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use crate::{
    DenyReason, DestinationPolicy, EgressAuditEvent, EgressAuditSink, EgressDecision, EgressError,
    EgressSubject, PolicyDecision, PolicyVerdict,
    request::{HeadError, read_head},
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

struct Inner {
    config: RwLock<Arc<ServerConfig>>,
    authority: CertificateDer<'static>,
    grants: RwLock<HashMap<String, EgressGrant>>,
    leases: Arc<dyn LeaseAuthority>,
    policy: Arc<dyn DestinationPolicy>,
    audit: Arc<dyn EgressAuditSink>,
    upstream: Arc<dyn UpstreamConnector>,
    clock: Arc<dyn Clock>,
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
    /// Creates a proxy serving `identity` and trusting only its authority for
    /// guest certificates.
    ///
    /// # Errors
    ///
    /// Returns `InvalidIdentity` for unusable or expired proxy material.
    pub fn new(
        identity: &ProxyIdentity,
        leases: Arc<dyn LeaseAuthority>,
        policy: Arc<dyn DestinationPolicy>,
        audit: Arc<dyn EgressAuditSink>,
        clock: impl Clock + 'static,
    ) -> Result<Self, EgressError> {
        Self::with_upstream(
            identity,
            leases,
            policy,
            audit,
            Arc::new(DirectConnector),
            clock,
        )
    }

    /// Like [`EgressProxy::new`], with a custom upstream connector. The
    /// connector receives only addresses the policy pinned.
    ///
    /// # Errors
    ///
    /// The errors of [`EgressProxy::new`].
    pub fn with_upstream(
        identity: &ProxyIdentity,
        leases: Arc<dyn LeaseAuthority>,
        policy: Arc<dyn DestinationPolicy>,
        audit: Arc<dyn EgressAuditSink>,
        upstream: Arc<dyn UpstreamConnector>,
        clock: impl Clock + 'static,
    ) -> Result<Self, EgressError> {
        let clock: Arc<dyn Clock> = Arc::new(clock);
        let config = server_config(identity, &clock)?;
        Ok(Self {
            inner: Arc::new(Inner {
                config: RwLock::new(config),
                authority: identity.authority().clone(),
                grants: RwLock::new(HashMap::new()),
                leases,
                policy,
                audit,
                upstream,
                clock,
            }),
        })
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

    fn now_ms(&self) -> Option<u64> {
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

    fn record(&self, record: Record) -> bool {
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
                at_unix_ms,
            })
            .is_ok()
    }
}

/// One decision to audit, before the timestamp is added.
struct Record {
    decision: EgressDecision,
    subject: Option<EgressSubject>,
    destination: Option<String>,
    resolved: Vec<IpAddr>,
    pinned: Option<SocketAddr>,
}

impl Record {
    const fn new(decision: EgressDecision, subject: Option<EgressSubject>) -> Self {
        Self {
            decision,
            subject,
            destination: None,
            resolved: Vec::new(),
            pinned: None,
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
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(identity.authority().clone())
        .map_err(|_error| EgressError::invalid_identity())?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|_error| EgressError::invalid_identity())?;
    let config = ServerConfig::builder_with_details(
        provider,
        Arc::new(ClockTimeProvider::new(Arc::clone(clock))),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_error| EgressError::internal())?
    .with_client_cert_verifier(verifier)
    .with_single_cert(
        vec![identity.certificate().clone()],
        identity.private_key().clone_key(),
    )
    .map_err(|_error| EgressError::invalid_identity())?;
    Ok(Arc::new(config))
}

async fn handle(inner: &Inner, stream: TcpStream) -> Option<()> {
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
    let mut record = Record::new(EgressDecision::Allowed, Some(subject));
    record.destination = Some(destination.to_string());
    record.resolved = verdict.into_resolved();
    let address = match decision {
        PolicyDecision::Allow(address) => address,
        PolicyDecision::Deny(reason) => {
            record.decision = match reason {
                DenyReason::NotAllowed => EgressDecision::DeniedByPolicy,
                DenyReason::IpLiteral => EgressDecision::DeniedIpLiteral,
                DenyReason::UnsafeAddress => EgressDecision::DeniedUnsafeAddress,
                DenyReason::ResolutionFailed => EgressDecision::ResolutionFailed,
            };
            return refuse(inner, &mut guest, record).await;
        }
    };
    record.pinned = Some(address);
    if !inner.record(record) {
        return reply_and_close(&mut guest, UNAVAILABLE).await;
    }

    tunnel(inner, &mut guest, &grant, address).await
}

/// Connects upstream and relays bytes while the grant and lease stay valid.
async fn tunnel(
    inner: &Inner,
    guest: &mut GuestStream,
    grant: &EgressGrant,
    address: SocketAddr,
) -> Option<()> {
    let Ok(Ok(mut upstream)) =
        tokio::time::timeout(REQUEST_TIMEOUT, inner.upstream.connect(address)).await
    else {
        return reply_and_close(guest, BAD_GATEWAY).await;
    };
    guest.write_all(ESTABLISHED).await.ok()?;
    guest.flush().await.ok()?;
    let watch = async {
        let mut interval = tokio::time::interval(LEASE_WATCH_INTERVAL);
        loop {
            interval.tick().await;
            if !inner.still_authorized(grant) {
                return;
            }
        }
    };
    tokio::select! {
        _copied = tokio::io::copy_bidirectional(guest, &mut upstream) => {}
        () = watch => {}
    }
    let _closed = guest.shutdown().await;
    Some(())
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
