//! The guest's loopback egress forwarder (ADR-059).
//!
//! Ordinary tools reach approved destinations by sending `CONNECT host:port`
//! to this forwarder, which `HTTPS_PROXY` names. It opens mutual TLS to the
//! egress proxy with the bundle's egress identity and relays the tunnel; the
//! proxy alone decides, so the forwarder adds no policy and holds no secret
//! the bundle does not. Only the destination crosses: the tool's other
//! request headers, its proxy credentials included, never leave the guest.

use std::{
    fmt,
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::Duration,
};

use rustls::{ClientConfig, RootCertStore, client::WebPkiServerVerifier};
use tahiti_manager::Clock;
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
use tokio_rustls::TlsConnector;

use crate::{GuestBundle, GuestChannelError, clock::ClockTimeProvider, crypto_provider};

/// The loopback port the forwarder listens on in every guest.
pub const FORWARDER_PORT: u16 = 3128;
/// Most tunnels one guest forwards at once; a further connection is closed.
pub const MAX_FORWARDED_CONNECTIONS: usize = 64;
/// Largest `CONNECT` request head a tool may send.
pub const MAX_FORWARDED_HEAD_BYTES: usize = 8_192;
/// Most header lines in one request head.
const MAX_HEAD_LINES: usize = 64;
/// Deadline for a tool's request head, and for reaching the proxy.
pub const FORWARD_TIMEOUT: Duration = Duration::from_secs(5);
/// The longest destination: a 253-byte name, brackets, and a port.
const MAX_AUTHORITY_BYTES: usize = 262;

const BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const NOT_ALLOWED: &[u8] =
    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const UNAVAILABLE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Forwards tools' `CONNECT` tunnels to the egress proxy under the current
/// bundle's egress identity. Without egress, or once the identity expires,
/// it refuses every request with 503.
#[derive(Clone)]
pub struct EgressForwarder {
    inner: Arc<Inner>,
}

struct Inner {
    binding: String,
    active: RwLock<Option<Arc<Active>>>,
    clock: Arc<dyn Clock>,
}

struct Active {
    proxy: SocketAddr,
    not_after_unix_seconds: u64,
    config: Arc<ClientConfig>,
}

impl EgressForwarder {
    /// A forwarder for `bundle`'s guest. A bundle without egress through a
    /// proxy gives a forwarder that refuses until a rotated bundle grants it.
    #[must_use]
    pub fn new(bundle: &GuestBundle, clock: impl Clock + 'static) -> Self {
        let clock: Arc<dyn Clock> = Arc::new(clock);
        let active = activate(bundle, &clock).map(Arc::new);
        Self {
            inner: Arc::new(Inner {
                binding: bundle.binding_name().to_owned(),
                active: RwLock::new(active),
                clock,
            }),
        }
    }

    /// Takes the egress identity of a rotated bundle for the same guest. A
    /// bundle without egress withdraws it.
    ///
    /// # Errors
    ///
    /// `InvalidBundle` for another guest's bundle, which changes nothing.
    pub fn rotate(&self, bundle: &GuestBundle) -> Result<(), GuestChannelError> {
        if bundle.binding_name() != self.inner.binding {
            return Err(GuestChannelError::invalid_bundle());
        }
        let next = activate(bundle, &self.inner.clock).map(Arc::new);
        *self
            .inner
            .active
            .write()
            .map_err(|_error| GuestChannelError::internal())? = next;
        Ok(())
    }

    /// Whether the forwarder holds an unexpired egress identity.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.inner.current().is_some()
    }

    /// Serves tools on `listener` until it fails.
    ///
    /// # Errors
    ///
    /// `InvalidRequest` for a listener that is not on loopback, so no peer
    /// outside the guest can use its identity, and `Unavailable` when
    /// accepting fails.
    pub async fn serve(&self, listener: TcpListener) -> Result<(), GuestChannelError> {
        let local = listener
            .local_addr()
            .map_err(|_error| GuestChannelError::unavailable())?;
        if !local.ip().is_loopback() {
            return Err(GuestChannelError::invalid_request());
        }
        let permits = Arc::new(Semaphore::new(MAX_FORWARDED_CONNECTIONS));
        loop {
            let (stream, _peer) = listener
                .accept()
                .await
                .map_err(|_error| GuestChannelError::unavailable())?;
            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                continue;
            };
            let inner = Arc::clone(&self.inner);
            tokio::spawn(async move {
                let _permit = permit;
                let _forwarded = forward(&inner, stream).await;
            });
        }
    }
}

impl fmt::Debug for EgressForwarder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EgressForwarder { redacted: true }")
    }
}

impl Inner {
    fn current(&self) -> Option<Arc<Active>> {
        let active = self.active.read().ok()?.clone()?;
        let now = self.clock.now_unix_ms().ok()? / 1_000;
        (now < active.not_after_unix_seconds).then_some(active)
    }
}

/// The client configuration for `bundle`'s egress identity, or `None`
/// without egress through a proxy.
fn activate(bundle: &GuestBundle, clock: &Arc<dyn Clock>) -> Option<Active> {
    let identity = bundle.egress_identity()?;
    let proxy = identity.proxy()?;
    let provider = crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.add(identity.authority().clone()).ok()?;
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .ok()?;
    let config = ClientConfig::builder_with_details(
        provider,
        Arc::new(ClockTimeProvider::new(Arc::clone(clock))),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])
    .ok()?
    .with_webpki_verifier(verifier)
    .with_client_auth_cert(
        vec![identity.certificate().clone()],
        identity.private_key().clone_key(),
    )
    .ok()?;
    Some(Active {
        proxy,
        not_after_unix_seconds: bundle.not_after_unix_seconds(),
        config: Arc::new(config),
    })
}

/// Why a request head was refused.
enum Refusal {
    Malformed,
    NotConnect,
}

async fn forward(inner: &Inner, stream: TcpStream) -> Option<()> {
    let mut tool = BufReader::new(stream);
    let destination = match tokio::time::timeout(FORWARD_TIMEOUT, read_head(&mut tool)).await {
        Ok(Ok(destination)) => destination,
        Ok(Err(Refusal::NotConnect)) => return reply(tool, NOT_ALLOWED).await,
        Ok(Err(Refusal::Malformed)) | Err(_) => return reply(tool, BAD_REQUEST).await,
    };
    let Some(active) = inner.current() else {
        return reply(tool, UNAVAILABLE).await;
    };
    let Some(mut proxy) = tokio::time::timeout(FORWARD_TIMEOUT, async {
        let stream = TcpStream::connect(active.proxy).await.ok()?;
        let name = crate::proxy_server_name().ok()?;
        let mut tls = TlsConnector::from(Arc::clone(&active.config))
            .connect(name, stream)
            .await
            .ok()?;
        let head = format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\n");
        tls.write_all(head.as_bytes()).await.ok()?;
        Some(tls)
    })
    .await
    .ok()
    .flatten() else {
        return reply(tool, BAD_GATEWAY).await;
    };
    // Bytes the tool sent after its head belong to the tunnel.
    let early = tool.buffer().to_vec();
    proxy.write_all(&early).await.ok()?;
    let mut tool = tool.into_inner();
    tokio::io::copy_bidirectional(&mut tool, &mut proxy)
        .await
        .ok()?;
    Some(())
}

async fn reply(mut tool: BufReader<TcpStream>, response: &[u8]) -> Option<()> {
    tool.get_mut().write_all(response).await.ok()?;
    tool.get_mut().shutdown().await.ok()
}

/// Reads a CRLF-framed request head of at most
/// [`MAX_FORWARDED_HEAD_BYTES`] and returns its `CONNECT` destination.
/// Header lines are read and discarded.
async fn read_head(tool: &mut BufReader<TcpStream>) -> Result<String, Refusal> {
    let mut budget = MAX_FORWARDED_HEAD_BYTES as u64;
    let mut destination = None;
    for _line in 0..=MAX_HEAD_LINES {
        let mut line = Vec::new();
        let read = (&mut *tool)
            .take(budget)
            .read_until(b'\n', &mut line)
            .await
            .map_err(|_error| Refusal::Malformed)?;
        budget = budget.saturating_sub(read as u64);
        let line = line.strip_suffix(b"\r\n").ok_or(Refusal::Malformed)?;
        match &destination {
            None => destination = Some(request_line(line)?),
            Some(_) if line.is_empty() => return destination.ok_or(Refusal::Malformed),
            Some(_) => {}
        }
    }
    Err(Refusal::Malformed)
}

/// `CONNECT <authority> HTTP/1.1`, and nothing else.
fn request_line(line: &[u8]) -> Result<String, Refusal> {
    let line = std::str::from_utf8(line).map_err(|_error| Refusal::Malformed)?;
    let mut parts = line.split(' ');
    let (Some(method), Some(authority), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Refusal::Malformed);
    };
    if version != "HTTP/1.1" {
        return Err(Refusal::Malformed);
    }
    if method != "CONNECT" {
        return if !method.is_empty() && method.bytes().all(|byte| byte.is_ascii_uppercase()) {
            Err(Refusal::NotConnect)
        } else {
            Err(Refusal::Malformed)
        };
    }
    valid_authority(authority)
        .then(|| authority.to_owned())
        .ok_or(Refusal::Malformed)
}

/// A `host:port` destination: a DNS name or bracketed IPv6 literal and a
/// port from 1 to 65535. The proxy validates it again, strictly.
fn valid_authority(authority: &str) -> bool {
    if authority.len() > MAX_AUTHORITY_BYTES {
        return false;
    }
    let Some((host, port)) = authority.rsplit_once(':') else {
        return false;
    };
    let host_valid = match host.strip_prefix('[').and_then(|v6| v6.strip_suffix(']')) {
        Some(v6) => {
            !v6.is_empty()
                && v6
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() || byte == b':')
        }
        None => {
            !host.is_empty()
                && host.len() <= 253
                && host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
        }
    };
    host_valid
        && !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|port| port != 0)
}
