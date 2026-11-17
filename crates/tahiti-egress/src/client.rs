use std::{fmt, net::SocketAddr, sync::Arc};

use rustls::{ClientConfig, RootCertStore, client::WebPkiServerVerifier};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tahiti_guest_channel::{ClockTimeProvider, EgressIdentity, proxy_server_name};
use tahiti_manager::Clock;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use crate::{Destination, EgressClientError, REQUEST_TIMEOUT, request::MAX_HEAD_BYTES};

/// An established tunnel to the destination, through the proxy.
pub type EgressTunnel = BufReader<TlsStream<TcpStream>>;

/// Guest-side client: authenticates with the guest's egress certificate and
/// opens `CONNECT` tunnels through the proxy.
#[derive(Clone)]
pub struct EgressClient {
    config: Arc<ClientConfig>,
}

impl EgressClient {
    /// Creates a client for a guest's egress identity.
    ///
    /// # Errors
    ///
    /// Returns `Internal` for unusable certificate material.
    pub fn new(
        identity: &EgressIdentity,
        clock: impl Clock + 'static,
    ) -> Result<Self, EgressClientError> {
        Self::from_parts(
            Some((
                identity.certificate().clone(),
                identity.private_key().clone_key(),
            )),
            identity.authority(),
            clock,
        )
    }

    /// Creates a client from raw parts. With no identity the client presents
    /// no certificate.
    ///
    /// # Errors
    ///
    /// Returns `Internal` for unusable certificate material.
    pub fn from_parts(
        identity: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
        authority: &CertificateDer<'static>,
        clock: impl Clock + 'static,
    ) -> Result<Self, EgressClientError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots
            .add(authority.clone())
            .map_err(|_error| EgressClientError::internal())?;
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .map_err(|_error| EgressClientError::internal())?;
        let builder = ClientConfig::builder_with_details(
            provider,
            Arc::new(ClockTimeProvider::new(Arc::new(clock))),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_error| EgressClientError::internal())?
        .with_webpki_verifier(verifier);
        let config = match identity {
            Some((certificate, key)) => builder
                .with_client_auth_cert(vec![certificate], key)
                .map_err(|_error| EgressClientError::internal())?,
            None => builder.with_no_client_auth(),
        };
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// Opens a tunnel to `destination` (`host:port`).
    ///
    /// # Errors
    ///
    /// `Rejected` for an invalid destination, and the errors of
    /// [`EgressClient::send_request`].
    pub async fn connect(
        &self,
        proxy: SocketAddr,
        destination: &str,
    ) -> Result<EgressTunnel, EgressClientError> {
        let destination =
            Destination::parse(destination).map_err(|_error| EgressClientError::rejected())?;
        let head = format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\n");
        self.send_request(proxy, head.as_bytes()).await
    }

    /// Sends a caller-built request head and returns the tunnel on success.
    ///
    /// # Errors
    ///
    /// `Unavailable` when the proxy cannot be reached or answers 5xx,
    /// `Unauthenticated` when mutual TLS fails, `Denied` for 403, `Rejected`
    /// for 400 or 405, and `InvalidResponse` for anything else.
    pub async fn send_request(
        &self,
        proxy: SocketAddr,
        head: &[u8],
    ) -> Result<EgressTunnel, EgressClientError> {
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            let stream = TcpStream::connect(proxy)
                .await
                .map_err(|_error| EgressClientError::unavailable())?;
            let mut tls = TlsConnector::from(Arc::clone(&self.config))
                .connect(
                    proxy_server_name().map_err(|_error| EgressClientError::internal())?,
                    stream,
                )
                .await
                .map_err(|_error| EgressClientError::unauthenticated())?;
            tls.write_all(head)
                .await
                .map_err(|_error| EgressClientError::unauthenticated())?;
            let mut tunnel = BufReader::new(tls);
            let status = read_status(&mut tunnel).await?;
            match status {
                200 => Ok(tunnel),
                403 => Err(EgressClientError::denied()),
                429 => Err(EgressClientError::quota_exceeded()),
                400 | 405 => Err(EgressClientError::rejected()),
                500..=599 => Err(EgressClientError::unavailable()),
                _ => Err(EgressClientError::invalid_response()),
            }
        })
        .await
        .map_err(|_elapsed| EgressClientError::unavailable())?
    }
}

impl fmt::Debug for EgressClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EgressClient { redacted: true }")
    }
}

/// Reads the response head and returns its status code. A stream that fails
/// or closes before any status line means the proxy refused the handshake.
async fn read_status(tunnel: &mut EgressTunnel) -> Result<u16, EgressClientError> {
    let mut budget = MAX_HEAD_BYTES as u64;
    let mut status = None;
    loop {
        let mut line = Vec::new();
        let read = (&mut *tunnel)
            .take(budget)
            .read_until(b'\n', &mut line)
            .await
            .map_err(|_error| match status {
                None => EgressClientError::unauthenticated(),
                Some(_) => EgressClientError::invalid_response(),
            })?;
        if read == 0 {
            return Err(match status {
                None => EgressClientError::unauthenticated(),
                Some(_) => EgressClientError::invalid_response(),
            });
        }
        budget -= read as u64;
        let line = line
            .strip_suffix(b"\r\n")
            .ok_or_else(EgressClientError::invalid_response)?;
        if status.is_none() {
            status = Some(parse_status(line)?);
        } else if line.is_empty() {
            return status.ok_or_else(EgressClientError::invalid_response);
        }
    }
}

fn parse_status(line: &[u8]) -> Result<u16, EgressClientError> {
    let line = std::str::from_utf8(line).map_err(|_error| EgressClientError::invalid_response())?;
    let mut parts = line.splitn(3, ' ');
    match (parts.next(), parts.next()) {
        (Some("HTTP/1.1"), Some(code)) if code.len() == 3 => code
            .parse()
            .map_err(|_error| EgressClientError::invalid_response()),
        _ => Err(EgressClientError::invalid_response()),
    }
}
