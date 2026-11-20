use std::{
    future::Future,
    net::SocketAddr,
    pin::{Pin, pin},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use http::{Request, response::Parts};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Body;
use hyper_util::rt::TokioIo;
use rustls::{RootCertStore, client::WebPkiServerVerifier};
use rustls_pki_types::CertificateDer;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::{AzureError, AzureErrorKind, endpoint::Origin};

/// A TLS 1.3 client configuration trusting only `roots`.
pub(crate) fn tls_config(
    roots: &[CertificateDer<'static>],
) -> Result<Arc<rustls::ClientConfig>, AzureError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut store = RootCertStore::empty();
    for root in roots {
        store
            .add(root.clone())
            .map_err(|_error| AzureError::configuration())?;
    }
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(store), Arc::clone(&provider))
            .build()
            .map_err(|_error| AzureError::configuration())?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_error| AzureError::configuration())?
        .with_webpki_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Sends one request on its own connection and returns the response head
/// and a body of at most `limit` bytes. The connection is driven inside the
/// returned future, so dropping the future closes it.
pub(crate) async fn exchange(
    origin: &Origin,
    tls: &Arc<rustls::ClientConfig>,
    request: Request<Full<Bytes>>,
    limit: usize,
    timeout: Duration,
) -> Result<(Parts, Bytes), AzureError> {
    exchange_at(origin, None, tls, request, limit, timeout).await
}

async fn exchange_at(
    origin: &Origin,
    address: Option<SocketAddr>,
    tls: &Arc<rustls::ClientConfig>,
    request: Request<Full<Bytes>>,
    limit: usize,
    timeout: Duration,
) -> Result<(Parts, Bytes), AzureError> {
    tokio::time::timeout(timeout, send(origin, address, tls, request, limit))
        .await
        .map_err(|_elapsed| AzureError::of(AzureErrorKind::Timeout))?
}

async fn send(
    origin: &Origin,
    address: Option<SocketAddr>,
    tls: &Arc<rustls::ClientConfig>,
    request: Request<Full<Bytes>>,
    limit: usize,
) -> Result<(Parts, Bytes), AzureError> {
    let stream = match address {
        Some(address) => TcpStream::connect(address).await,
        None => TcpStream::connect((origin.host.as_str(), origin.port)).await,
    }
    .map_err(|_error| AzureError::unavailable())?;
    let stream = TlsConnector::from(Arc::clone(tls))
        .connect(origin.server_name.clone(), stream)
        .await
        .map_err(|_error| AzureError::unavailable())?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_error| AzureError::unavailable())?;
    // From here the request may reach the service, so a failure leaves its
    // outcome unknown.
    let mut response = pin!(async move {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_error| AzureError::of(AzureErrorKind::Interrupted))?;
        let (parts, body) = response.into_parts();
        let body = read_bounded(body, limit).await?;
        Ok::<_, AzureError>((parts, body))
    });
    let mut connection = pin!(connection);
    // A finished connection has delivered the response or failed it, and the
    // response future then resolves either way.
    tokio::select! {
        biased;
        response = &mut response => response,
        _closed = &mut connection => response.await,
    }
}

async fn read_bounded(body: hyper::body::Incoming, limit: usize) -> Result<Bytes, AzureError> {
    if body.size_hint().lower() > limit as u64 {
        return Err(AzureError::of(AzureErrorKind::TooLarge));
    }
    match Limited::new(body, limit).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(error) if error.is::<http_body_util::LengthLimitError>() => {
            Err(AzureError::of(AzureErrorKind::TooLarge))
        }
        Err(_error) => Err(AzureError::of(AzureErrorKind::Interrupted)),
    }
}

type Connection = Pin<Box<dyn Future<Output = hyper::Result<()>> + Send>>;

/// A response body read as it arrives, such as an event stream. It owns its
/// connection, so dropping it closes the connection.
pub struct ResponseStream {
    body: hyper::body::Incoming,
    connection: Option<Connection>,
}

impl ResponseStream {
    /// Returns the next data chunk, or `None` at the end of the body. It
    /// waits as long as the server does, so the caller sets a deadline.
    ///
    /// # Errors
    ///
    /// Returns `Interrupted` when the connection fails mid-body.
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, AzureError> {
        loop {
            let frame = match self.connection.as_mut() {
                Some(connection) => tokio::select! {
                    biased;
                    frame = self.body.frame() => frame,
                    _closed = connection => {
                        // A finished connection has delivered or failed the
                        // rest of the body.
                        self.connection = None;
                        continue;
                    }
                },
                None => self.body.frame().await,
            };
            match frame {
                None => return Ok(None),
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        return Ok(Some(data));
                    }
                }
                Some(Err(_error)) => return Err(AzureError::of(AzureErrorKind::Interrupted)),
            }
        }
    }
}

impl std::fmt::Debug for ResponseStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ResponseStream { redacted: true }")
    }
}

/// Sends one request and returns its head and the body as a stream.
async fn open_stream(
    origin: &Origin,
    address: Option<SocketAddr>,
    tls: &Arc<rustls::ClientConfig>,
    request: Request<Full<Bytes>>,
) -> Result<(Parts, ResponseStream), AzureError> {
    let stream = match address {
        Some(address) => TcpStream::connect(address).await,
        None => TcpStream::connect((origin.host.as_str(), origin.port)).await,
    }
    .map_err(|_error| AzureError::unavailable())?;
    let stream = TlsConnector::from(Arc::clone(tls))
        .connect(origin.server_name.clone(), stream)
        .await
        .map_err(|_error| AzureError::unavailable())?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_error| AzureError::unavailable())?;
    let mut connection: Connection = Box::pin(connection);
    let response = {
        let mut response = pin!(sender.send_request(request));
        tokio::select! {
            biased;
            response = &mut response => response,
            _closed = &mut connection => response.await,
        }
    }
    .map_err(|_error| AzureError::of(AzureErrorKind::Interrupted))?;
    let (parts, body) = response.into_parts();
    Ok((
        parts,
        ResponseStream {
            body,
            connection: Some(connection),
        },
    ))
}

/// A TLS 1.3 HTTPS client for one origin, trusting only the given roots.
/// Each call uses its own connection, with a bounded response and a
/// deadline.
#[derive(Clone)]
pub struct HttpsClient {
    origin: Origin,
    address: Option<SocketAddr>,
    tls: Arc<rustls::ClientConfig>,
}

impl HttpsClient {
    /// # Errors
    ///
    /// Returns a configuration error for a non-HTTPS origin, one with a
    /// path, query, or credentials, or no usable root.
    pub fn new(url: &str, roots: &[CertificateDer<'static>]) -> Result<Self, AzureError> {
        Ok(Self {
            origin: Origin::parse(url)?,
            address: None,
            tls: tls_config(roots)?,
        })
    }

    /// Connects to `address` instead of resolving the origin's host. The
    /// server certificate is still verified for the host, so this pins
    /// where a connection goes and never weakens whom it trusts.
    #[must_use]
    pub const fn with_address(mut self, address: SocketAddr) -> Self {
        self.address = Some(address);
        self
    }

    /// The `Host` header value.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.origin.authority
    }

    /// Sends one request and returns its head and a body of at most
    /// `limit` bytes.
    ///
    /// # Errors
    ///
    /// Returns `Unavailable` when nothing was sent (no connection or TLS),
    /// `Interrupted` or `Timeout` when the request may have been sent, and
    /// `TooLarge` for a larger body.
    pub async fn send(
        &self,
        request: Request<Full<Bytes>>,
        limit: usize,
        timeout: Duration,
    ) -> Result<(Parts, Bytes), AzureError> {
        exchange_at(
            &self.origin,
            self.address,
            &self.tls,
            request,
            limit,
            timeout,
        )
        .await
    }
}

impl HttpsClient {
    /// Sends one request and returns its head once it arrives, with the
    /// body as a [`ResponseStream`]. `timeout` bounds only the head.
    ///
    /// # Errors
    ///
    /// Returns `Unavailable` when nothing was sent, and `Interrupted` or
    /// `Timeout` when the request may have been sent.
    pub async fn open(
        &self,
        request: Request<Full<Bytes>>,
        timeout: Duration,
    ) -> Result<(Parts, ResponseStream), AzureError> {
        tokio::time::timeout(
            timeout,
            open_stream(&self.origin, self.address, &self.tls, request),
        )
        .await
        .map_err(|_elapsed| AzureError::of(AzureErrorKind::Timeout))?
    }
}

impl std::fmt::Debug for HttpsClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HttpsClient")
            .field("authority", &self.origin.authority)
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}
