//! Per-session loopback bridge between Chromium and the egress proxy.
//!
//! Chromium is configured with this bridge as its only proxy. The bridge
//! accepts only `CONNECT host:443` carrying the session's proxy credential,
//! opens a lease-bound mutual-TLS tunnel through the egress proxy, and joins
//! two TLS sessions: Chromium's, terminated with a per-session authority that
//! Chromium alone pins, and the proxy's intercepted session, verified against
//! the grant's interception authority. Destination, redirect, and protocol
//! policy stay with the egress proxy (ADR-019 to ADR-022).

use std::{
    collections::HashMap,
    fmt::{self, Write as _},
    net::{SocketAddr, TcpListener as StdTcpListener},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PublicKeyData,
};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use sha2::{Digest, Sha256};
use tahiti_egress::{Destination, DestinationHost, EgressClient, EgressClientErrorCode};
use tahiti_manager::{Clock, SystemClock};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::BrowserEgressRoute;

const MAX_HEAD_BYTES: usize = 8 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_TIMEOUT: Duration = Duration::from_secs(10);
/// Matches the egress proxy's maximum tunnel duration (ADR-022).
const MAX_TUNNEL_DURATION: Duration = Duration::from_secs(600);
const MAX_CONNECTIONS: usize = 64;
const MAX_CACHED_LEAVES: usize = 256;
const HTTP_1_1: &[u8] = b"http/1.1";
const PROXY_USERNAME: &str = "tahiti";

const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const AUTH_REQUIRED: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"tahiti-browser\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const FORBIDDEN: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const NOT_ALLOWED: &[u8] =
    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Why the most recent tunnel attempt failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    /// The bridge or the egress proxy refused the destination.
    Denied,
    /// The proxy or destination could not be reached or verified.
    Failed,
}

struct Route {
    lease_id: String,
    proxy: SocketAddr,
    client: EgressClient,
    inner: Arc<ClientConfig>,
    expires_at_unix_ms: u64,
}

/// Per-session TLS authority whose public key Chromium pins.
struct SessionAuthority {
    issuer: Issuer<'static, KeyPair>,
    certificate: CertificateDer<'static>,
    leaves: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl SessionAuthority {
    fn generate() -> Option<(Self, String)> {
        let key = KeyPair::generate().ok()?;
        let pin = STANDARD.encode(Sha256::digest(key.subject_public_key_info()));
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let certificate = params.self_signed(&key).ok()?.der().clone();
        Some((
            Self {
                issuer: Issuer::new(params, key),
                certificate,
                leaves: Mutex::new(HashMap::new()),
            },
            pin,
        ))
    }

    /// Server configuration for `host`, presenting the leaf and this
    /// authority so Chromium's public-key pin matches the chain.
    fn server_config(&self, host: &str) -> Option<Arc<ServerConfig>> {
        let mut leaves = self.leaves.lock().ok()?;
        if let Some(config) = leaves.get(host) {
            return Some(config.clone());
        }
        let key = KeyPair::generate().ok()?;
        let mut params = CertificateParams::new(vec![host.to_owned()]).ok()?;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = params.signed_by(&key, &self.issuer).ok()?;
        let mut config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .ok()?
                .with_no_client_auth()
                .with_single_cert(
                    vec![leaf.der().clone(), self.certificate.clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                )
                .ok()?;
        config.alpn_protocols = vec![HTTP_1_1.to_vec()];
        let config = Arc::new(config);
        if leaves.len() >= MAX_CACHED_LEAVES {
            leaves.clear();
        }
        leaves.insert(host.to_owned(), config.clone());
        Some(config)
    }
}

struct Shared {
    route: Mutex<Option<Arc<Route>>>,
    refusal: Mutex<Option<Refusal>>,
    authority: SessionAuthority,
    expected_authorization: String,
    connections: AtomicUsize,
}

impl Shared {
    fn refuse(&self, refusal: Refusal) {
        if let Ok(mut current) = self.refusal.lock() {
            // A denial is the more specific answer; never downgrade it.
            if *current != Some(Refusal::Denied) {
                *current = Some(refusal);
            }
        }
    }
}

/// A running bridge; dropping it stops the listener and closes every tunnel.
pub(crate) struct EgressBridge {
    address: SocketAddr,
    authority_pin: String,
    password: String,
    shared: Arc<Shared>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl EgressBridge {
    pub(crate) fn start() -> Option<Self> {
        let (authority, authority_pin) = SessionAuthority::generate()?;
        let mut secret = [0_u8; 16];
        getrandom::getrandom(&mut secret).ok()?;
        let password = secret
            .iter()
            .fold(String::with_capacity(32), |mut hex, byte| {
                let _infallible = write!(hex, "{byte:02x}");
                hex
            });
        let expected_authorization = format!(
            "Basic {}",
            STANDARD.encode(format!("{PROXY_USERNAME}:{password}"))
        );
        let listener = StdTcpListener::bind("127.0.0.1:0").ok()?;
        listener.set_nonblocking(true).ok()?;
        let address = listener.local_addr().ok()?;
        let shared = Arc::new(Shared {
            route: Mutex::new(None),
            refusal: Mutex::new(None),
            authority,
            expected_authorization,
            connections: AtomicUsize::new(0),
        });
        let (stop, stopped) = oneshot::channel();
        let serving = shared.clone();
        let thread = thread::Builder::new()
            .name("tahiti-egress-bridge".to_owned())
            .spawn(move || serve(listener, serving, stopped))
            .ok()?;
        Some(Self {
            address,
            authority_pin,
            password,
            shared,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    pub(crate) const fn address(&self) -> SocketAddr {
        self.address
    }

    /// Base64 SHA-256 of the session authority's `SubjectPublicKeyInfo`.
    pub(crate) fn authority_pin(&self) -> &str {
        &self.authority_pin
    }

    pub(crate) fn credentials(&self) -> (&str, &str) {
        (PROXY_USERNAME, &self.password)
    }

    /// The lease and expiry of the installed route, if any.
    pub(crate) fn route_lease(&self) -> Option<(String, u64)> {
        let route = self.shared.route.lock().ok()?;
        route
            .as_ref()
            .map(|route| (route.lease_id.clone(), route.expires_at_unix_ms))
    }

    /// Installs the lease's egress route for every later tunnel.
    pub(crate) fn install(&self, lease_id: &str, route: &BrowserEgressRoute) -> Option<()> {
        let client = EgressClient::new(&route.identity, SystemClock).ok()?;
        let mut roots = RootCertStore::empty();
        roots
            .add(route.identity.interception_authority().clone())
            .ok()?;
        let mut inner =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .ok()?
                .with_root_certificates(roots)
                .with_no_client_auth();
        inner.alpn_protocols = vec![HTTP_1_1.to_vec()];
        *self.shared.route.lock().ok()? = Some(Arc::new(Route {
            lease_id: lease_id.to_owned(),
            proxy: route.proxy,
            client,
            inner: Arc::new(inner),
            expires_at_unix_ms: route.expires_at_unix_ms,
        }));
        Some(())
    }

    /// Returns and clears the latest tunnel refusal.
    pub(crate) fn take_refusal(&self) -> Option<Refusal> {
        self.shared.refusal.lock().ok()?.take()
    }
}

impl Drop for EgressBridge {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ignored = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ignored = thread.join();
        }
    }
}

impl fmt::Debug for EgressBridge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EgressBridge { redacted: true }")
    }
}

fn serve(listener: StdTcpListener, shared: Arc<Shared>, stopped: oneshot::Receiver<()>) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    runtime.block_on(async move {
        let Ok(listener) = TcpListener::from_std(listener) else {
            return;
        };
        tokio::select! {
            _stop = stopped => {}
            () = accept(listener, shared) => {}
        }
    });
}

async fn accept(listener: TcpListener, shared: Arc<Shared>) {
    while let Ok((stream, peer)) = listener.accept().await {
        if !peer.ip().is_loopback() || shared.connections.load(Ordering::Acquire) >= MAX_CONNECTIONS
        {
            continue;
        }
        shared.connections.fetch_add(1, Ordering::AcqRel);
        let shared = shared.clone();
        tokio::spawn(async move {
            handle(stream, &shared).await;
            shared.connections.fetch_sub(1, Ordering::AcqRel);
        });
    }
}

async fn handle(mut stream: TcpStream, shared: &Shared) {
    let Ok(Some(head)) = timeout(HEAD_TIMEOUT, read_head(&mut stream)).await else {
        return;
    };
    let Some((authority, authorization)) = parse_head(&head) else {
        let _closed = stream.write_all(NOT_ALLOWED).await;
        return;
    };
    if !constant_time_eq(
        authorization.unwrap_or_default().as_bytes(),
        shared.expected_authorization.as_bytes(),
    ) {
        let _closed = stream.write_all(AUTH_REQUIRED).await;
        return;
    }
    let host = match Destination::parse(&authority) {
        Ok(destination) if destination.port() == 443 => match destination.host() {
            DestinationHost::Name(name) => name.clone(),
            DestinationHost::Ip(_) => String::new(),
        },
        _ => String::new(),
    };
    let route = shared.route.lock().ok().and_then(|route| route.clone());
    let now = SystemClock.now_unix_ms().unwrap_or(u64::MAX);
    let Some(route) = route.filter(|route| !host.is_empty() && now < route.expires_at_unix_ms)
    else {
        shared.refuse(Refusal::Denied);
        let _closed = stream.write_all(FORBIDDEN).await;
        return;
    };
    let tunnel = match route.client.connect(route.proxy, &authority).await {
        Ok(tunnel) => tunnel,
        Err(error) => {
            let (refusal, reply) = match error.code() {
                EgressClientErrorCode::Denied | EgressClientErrorCode::Rejected => {
                    (Refusal::Denied, FORBIDDEN)
                }
                _ => (Refusal::Failed, BAD_GATEWAY),
            };
            shared.refuse(refusal);
            let _closed = stream.write_all(reply).await;
            return;
        }
    };
    if stream.write_all(ESTABLISHED).await.is_err() {
        return;
    }
    let (Some(server), Ok(name)) = (
        shared.authority.server_config(&host),
        ServerName::try_from(host.clone()),
    ) else {
        shared.refuse(Refusal::Failed);
        return;
    };
    let Ok(Ok(mut browser)) = timeout(TLS_TIMEOUT, TlsAcceptor::from(server).accept(stream)).await
    else {
        return;
    };
    let Ok(Ok(mut upstream)) = timeout(
        TLS_TIMEOUT,
        TlsConnector::from(route.inner.clone()).connect(name, tunnel),
    )
    .await
    else {
        shared.refuse(Refusal::Failed);
        return;
    };
    let _relayed = timeout(
        MAX_TUNNEL_DURATION,
        tokio::io::copy_bidirectional(&mut browser, &mut upstream),
    )
    .await;
}

async fn read_head(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut head = Vec::with_capacity(512);
    let mut chunk = [0_u8; 512];
    while !head.ends_with(b"\r\n\r\n") {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 || head.len() + read > MAX_HEAD_BYTES {
            return None;
        }
        head.extend_from_slice(&chunk[..read]);
    }
    Some(head)
}

/// Returns the `CONNECT` authority and the `Proxy-Authorization` value.
fn parse_head(head: &[u8]) -> Option<(String, Option<String>)> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let mut request = lines.next()?.split(' ');
    let (method, authority, version) = (request.next()?, request.next()?, request.next()?);
    if method != "CONNECT" || version != "HTTP/1.1" || request.next().is_some() {
        return None;
    }
    let authorization = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _value)| name.trim().eq_ignore_ascii_case("proxy-authorization"))
        .map(|(_name, value)| value.trim().to_owned());
    Some((authority.to_owned(), authorization))
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0_u8, |difference, (left, right)| {
                difference | (left ^ right)
            })
            == 0
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpStream,
        time::Duration,
    };

    use super::{EgressBridge, Refusal};

    fn exchange(bridge: &EgressBridge, head: &str) -> String {
        let mut stream = TcpStream::connect(bridge.address()).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        // The bridge may reset an oversized head mid-write.
        let _written = stream.write_all(head.as_bytes());
        let mut reply = String::new();
        let _read = stream.read_to_string(&mut reply);
        reply
    }

    #[test]
    fn bridge_requires_its_credential_and_a_route_before_tunneling() {
        let bridge = EgressBridge::start().expect("bridge");
        assert!(bridge.address().ip().is_loopback());
        assert_eq!(bridge.authority_pin().len(), 44);

        let reply = exchange(
            &bridge,
            "GET http://forms.example.com/ HTTP/1.1\r\nHost: forms.example.com\r\n\r\n",
        );
        assert!(reply.starts_with("HTTP/1.1 405"), "{reply}");

        let reply = exchange(&bridge, "CONNECT forms.example.com:443 HTTP/1.1\r\n\r\n");
        assert!(reply.starts_with("HTTP/1.1 407"), "{reply}");
        let reply = exchange(
            &bridge,
            "CONNECT forms.example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic d3Jvbmc6d3Jvbmc=\r\n\r\n",
        );
        assert!(reply.starts_with("HTTP/1.1 407"), "{reply}");

        let (user, password) = bridge.credentials();
        let authorization = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            format!("{user}:{password}"),
        );
        for target in [
            "forms.example.com:443",
            "10.0.0.1:443",
            "forms.example.com:80",
        ] {
            let reply = exchange(
                &bridge,
                &format!(
                    "CONNECT {target} HTTP/1.1\r\nProxy-Authorization: Basic {authorization}\r\n\r\n"
                ),
            );
            assert!(reply.starts_with("HTTP/1.1 403"), "{target}: {reply}");
            assert_eq!(bridge.take_refusal(), Some(Refusal::Denied));
        }
        assert_eq!(bridge.take_refusal(), None);
    }

    #[test]
    fn oversized_heads_are_dropped() {
        let bridge = EgressBridge::start().expect("bridge");
        let head = format!(
            "CONNECT forms.example.com:443 HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
            "a".repeat(9_000)
        );
        let reply = exchange(&bridge, &head);
        assert!(reply.is_empty(), "oversized head gets no reply");
    }
}
