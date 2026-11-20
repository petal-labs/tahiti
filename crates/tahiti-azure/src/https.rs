use std::{pin::pin, sync::Arc, time::Duration};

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
    tokio::time::timeout(timeout, send(origin, tls, request, limit))
        .await
        .map_err(|_elapsed| AzureError::of(AzureErrorKind::Timeout))?
}

async fn send(
    origin: &Origin,
    tls: &Arc<rustls::ClientConfig>,
    request: Request<Full<Bytes>>,
    limit: usize,
) -> Result<(Parts, Bytes), AzureError> {
    let stream = TcpStream::connect((origin.host.as_str(), origin.port))
        .await
        .map_err(|_error| AzureError::unavailable())?;
    let stream = TlsConnector::from(Arc::clone(tls))
        .connect(origin.server_name.clone(), stream)
        .await
        .map_err(|_error| AzureError::unavailable())?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_error| AzureError::unavailable())?;
    let mut response = pin!(async move {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_error| AzureError::unavailable())?;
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
        Err(_error) => Err(AzureError::unavailable()),
    }
}
