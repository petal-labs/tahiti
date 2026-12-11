//! The TLS 1.3 listener and the continuous reconciliation loop.

use std::{convert::Infallible, path::Path, sync::Arc, time::Duration};

use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use tahiti_manager::{Clock, StateStore};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
};
use tokio_rustls::TlsAcceptor;

use crate::{Service, ServiceError, config::TlsPaths, http};

/// The most connections served at once; a further connection is closed.
pub const MAX_CONNECTIONS: usize = 256;
/// How long a client has to finish the TLS handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a client has to send the request head.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one request may take, from its head to the last response byte.
/// Exceeds the 300 s maximum `ExecRequest::timeout_ms` so synchronous 1.9
/// `execSandbox` calls complete cleanly.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(330);
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// The TLS material could not be loaded or does not form a usable config.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsError;

impl std::fmt::Display for TlsError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("TLS material is invalid")
    }
}

impl std::error::Error for TlsError {}

/// Builds a TLS 1.3 server configuration that requires every client to
/// present a certificate issued under `client_ca`.
///
/// # Errors
///
/// Returns [`TlsError`] for unreadable or empty PEM files, a key that does
/// not match, or an unusable client CA.
pub fn tls_config(paths: &TlsPaths) -> Result<Arc<ServerConfig>, TlsError> {
    let chain = certificates(&paths.certificate_chain)?;
    let key = PrivateKeyDer::from_pem_file(&paths.private_key).map_err(|_error| TlsError)?;
    let mut roots = RootCertStore::empty();
    for root in certificates(&paths.client_ca)? {
        roots.add(root).map_err(|_error| TlsError)?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|_error| TlsError)?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_error| TlsError)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|_error| TlsError)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let certificates = CertificateDer::pem_file_iter(path)
        .map_err(|_error| TlsError)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_error| TlsError)?;
    if certificates.is_empty() {
        return Err(TlsError);
    }
    Ok(certificates)
}

/// Serves protocol 1.7 on `listener` until `shutdown` turns true. Each
/// connection carries one request; its identity is the client certificate
/// the handshake verified.
pub async fn serve<S, C>(
    service: Arc<Service<S, C>>,
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    mut shutdown: watch::Receiver<bool>,
) where
    S: StateStore + 'static,
    C: Clock + Clone + 'static,
{
    let acceptor = TlsAcceptor::from(tls);
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _stopped = shutdown.wait_for(|stopped| *stopped) => return,
        };
        let Ok((stream, _peer)) = accepted else {
            tokio::time::sleep(ACCEPT_BACKOFF).await;
            continue;
        };
        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            continue;
        };
        let acceptor = acceptor.clone();
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(stream)) =
                tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
            else {
                return;
            };
            let peer = stream.get_ref().1.peer_certificates().map(|chain| {
                Arc::new(
                    chain
                        .iter()
                        .map(|certificate| certificate.clone().into_owned())
                        .collect::<Vec<_>>(),
                )
            });
            let handler = service_fn(move |request| {
                let service = Arc::clone(&service);
                let peer = peer.clone();
                async move {
                    let answer = tokio::time::timeout(
                        REQUEST_TIMEOUT,
                        http::handle(&service, peer, request),
                    )
                    .await
                    .unwrap_or_else(|_elapsed| {
                        http::refusal(ServiceError::internal(), tahiti_protocol::PROTOCOL_MINOR)
                    });
                    Ok::<_, Infallible>(answer)
                }
            });
            let _served = http1::Builder::new()
                .keep_alive(false)
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .serve_connection(TokioIo::new(stream), handler)
                .await;
        });
    }
}

/// Reconciles every `interval` until `shutdown` turns true. A failed pass
/// is retried on the next tick; nothing is skipped or continued.
pub async fn reconcile_continuously<S, C>(
    service: Arc<Service<S, C>>,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) where
    S: StateStore + 'static,
    C: Clock + Clone + 'static,
{
    loop {
        tokio::select! {
            () = tokio::time::sleep(interval) => {}
            _stopped = shutdown.wait_for(|stopped| *stopped) => return,
        }
        let _pass = service.reconcile().await;
    }
}
