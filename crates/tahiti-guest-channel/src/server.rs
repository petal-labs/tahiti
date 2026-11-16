use std::{
    fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};

use rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use tahiti_manager::Clock;
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use crate::{
    GuestBinding, GuestBundle, GuestChannelError, GuestHealth,
    clock::ClockTimeProvider,
    crypto_provider, exec,
    wire::{
        GuestOperation, GuestRequest, MAX_FRAME_BYTES, MAX_REQUEST_FRAME_BYTES, decode_request,
        encode_frame, read_frame,
    },
};

/// Maximum simultaneously served manager connections per guest.
pub const MAX_CONCURRENT_CONNECTIONS: usize = 16;
/// Deadline for the TLS handshake and request, and for each health response.
/// An execution is additionally bounded by its own request deadline.
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

/// Unprivileged guest endpoint that answers only its bound manager credential.
#[derive(Clone)]
pub struct GuestServer {
    inner: Arc<Inner>,
}

struct Inner {
    active: RwLock<Arc<Active>>,
    clock: Arc<dyn Clock>,
    workspace: Option<PathBuf>,
}

struct Active {
    binding: GuestBinding,
    not_after_unix_seconds: u64,
    config: Arc<ServerConfig>,
}

impl GuestServer {
    /// Creates a health-only guest endpoint from a validated, unexpired bundle.
    /// It rejects every exec request.
    ///
    /// # Errors
    ///
    /// Returns `InvalidBundle` for unusable material and `Expired` for a stale bundle.
    pub fn new(
        bundle: &GuestBundle,
        clock: impl Clock + 'static,
    ) -> Result<Self, GuestChannelError> {
        Self::build(bundle, None, Arc::new(clock))
    }

    /// Creates a guest endpoint that executes requests confined to `workspace`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidWorkspace` unless `workspace` canonicalizes to a
    /// directory, plus the errors of [`GuestServer::new`].
    pub fn with_workspace(
        bundle: &GuestBundle,
        workspace: &Path,
        clock: impl Clock + 'static,
    ) -> Result<Self, GuestChannelError> {
        let workspace = std::fs::canonicalize(workspace)
            .ok()
            .filter(|path| path.is_dir())
            .ok_or_else(GuestChannelError::invalid_workspace)?;
        Self::build(bundle, Some(workspace), Arc::new(clock))
    }

    fn build(
        bundle: &GuestBundle,
        workspace: Option<PathBuf>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, GuestChannelError> {
        let active = activate(bundle, &clock)?;
        Ok(Self {
            inner: Arc::new(Inner {
                active: RwLock::new(Arc::new(active)),
                clock,
                workspace,
            }),
        })
    }

    /// Replaces credentials with a newer bundle for the same binding.
    ///
    /// # Errors
    ///
    /// Rejects bundles for another binding or already expired material and
    /// keeps the current credentials unchanged.
    pub fn rotate(&self, bundle: &GuestBundle) -> Result<(), GuestChannelError> {
        let next = activate(bundle, &self.inner.clock)?;
        let mut active = self
            .inner
            .active
            .write()
            .map_err(|_error| GuestChannelError::internal())?;
        if active.binding != next.binding {
            return Err(GuestChannelError::invalid_bundle());
        }
        *active = Arc::new(next);
        Ok(())
    }

    /// Serves health checks and executions until the listener fails.
    ///
    /// Connections beyond [`MAX_CONCURRENT_CONNECTIONS`] are dropped
    /// immediately. Every authentication, framing, or expiry failure closes the
    /// connection without a response.
    ///
    /// # Errors
    ///
    /// Returns `Unavailable` when accepting connections fails.
    pub async fn serve(&self, listener: TcpListener) -> Result<(), GuestChannelError> {
        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
        loop {
            let (stream, _peer): (TcpStream, SocketAddr) = listener
                .accept()
                .await
                .map_err(|_error| GuestChannelError::unavailable())?;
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

impl fmt::Debug for GuestServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("GuestServer { redacted: true }")
    }
}

fn activate(bundle: &GuestBundle, clock: &Arc<dyn Clock>) -> Result<Active, GuestChannelError> {
    let parsed = bundle.parse()?;
    let now = clock
        .now_unix_ms()
        .map_err(|_error| GuestChannelError::internal())?;
    if now / 1_000 >= parsed.not_after_unix_seconds {
        return Err(GuestChannelError::expired());
    }
    let provider = crypto_provider();
    let mut roots = RootCertStore::empty();
    roots
        .add(parsed.ca_certificate)
        .map_err(|_error| GuestChannelError::invalid_bundle())?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|_error| GuestChannelError::invalid_bundle())?;
    let config = ServerConfig::builder_with_details(
        provider,
        Arc::new(ClockTimeProvider::new(Arc::clone(clock))),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_error| GuestChannelError::internal())?
    .with_client_cert_verifier(verifier)
    .with_single_cert(vec![parsed.certificate], parsed.private_key)
    .map_err(|_error| GuestChannelError::invalid_bundle())?;
    Ok(Active {
        binding: parsed.binding,
        not_after_unix_seconds: parsed.not_after_unix_seconds,
        config: Arc::new(config),
    })
}

async fn handle(inner: &Inner, stream: TcpStream) -> Option<()> {
    let (mut tls, request, version) =
        tokio::time::timeout(CONNECTION_TIMEOUT, authenticate(inner, stream))
            .await
            .ok()??;
    match (request.operation, request.exec) {
        (GuestOperation::Health, None) => {
            let response = encode_frame(&GuestHealth::ok(version), MAX_FRAME_BYTES).ok()?;
            tokio::time::timeout(CONNECTION_TIMEOUT, async {
                tls.write_all(&response).await.ok()?;
                tls.shutdown().await.ok()
            })
            .await
            .ok()?
        }
        (GuestOperation::Exec, Some(exec)) => {
            // The child's own deadline is enforced inside `exec::run`; this
            // outer bound also covers a manager that stops reading output.
            let budget = Duration::from_millis(u64::from(exec.timeout_ms))
                .saturating_add(CONNECTION_TIMEOUT);
            tokio::time::timeout(
                budget,
                exec::run(&mut tls, inner.workspace.as_deref(), &exec, version),
            )
            .await
            .ok()?
        }
        _ => None,
    }
}

async fn authenticate(
    inner: &Inner,
    stream: TcpStream,
) -> Option<(
    BufReader<TlsStream<TcpStream>>,
    GuestRequest,
    tahiti_protocol::ProtocolVersion,
)> {
    let active = Arc::clone(&*inner.active.read().ok()?);
    if inner.clock.now_unix_ms().ok()? / 1_000 >= active.not_after_unix_seconds {
        return None;
    }
    let tls = TlsAcceptor::from(Arc::clone(&active.config))
        .accept(stream)
        .await
        .ok()?;
    {
        let (_stream, connection) = tls.get_ref();
        let peer = connection.peer_certificates()?.first()?;
        let server_name = active.binding.server_name().ok()?;
        webpki::EndEntityCert::try_from(peer)
            .ok()?
            .verify_is_valid_for_subject_name(&server_name)
            .ok()?;
    }
    let mut tls = BufReader::new(tls);
    let frame = read_frame(&mut tls, MAX_REQUEST_FRAME_BYTES).await.ok()?;
    let (request, version) = decode_request(&frame)?;
    Some((tls, request, version))
}
