use std::{
    fmt,
    net::SocketAddr,
    os::fd::OwnedFd,
    sync::{Arc, RwLock},
    time::Duration,
};

use rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use tahiti_manager::Clock;
use tahiti_protocol::{FileWriteRequest, ProtocolVersion};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use crate::{
    ExecConfig, GuestBinding, GuestBundle, GuestChannelError, GuestHealth,
    clock::ClockTimeProvider,
    crypto_provider, exec,
    files::{self, FileError},
    wire::{
        FileFrame, GuestOperation, GuestRequest, MAX_FRAME_BYTES, MAX_REQUEST_FRAME_BYTES,
        MAX_WRITE_CHUNK_BYTES, decode_request, decode_write_chunk, encode_frame, read_frame,
    },
};

/// Raw bytes per file data frame; base64 keeps each frame under the frame limit.
const FILE_CHUNK_BYTES: usize = 2_048;

/// Maximum simultaneously served manager connections per guest.
pub const MAX_CONCURRENT_CONNECTIONS: usize = 16;
/// Deadline for the TLS handshake and request, and for each health response.
/// An execution is additionally bounded by its own request deadline.
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
/// Deadline for streaming and committing one file write.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// Unprivileged guest endpoint that answers only its bound manager credential.
#[derive(Clone)]
pub struct GuestServer {
    inner: Arc<Inner>,
}

struct Inner {
    active: RwLock<Arc<Active>>,
    clock: Arc<dyn Clock>,
    exec: Option<ExecConfig>,
}

struct Active {
    binding: GuestBinding,
    not_after_unix_seconds: u64,
    config: Arc<ServerConfig>,
    /// Whether the bundle grants egress through a proxy (ADR-059).
    egress: bool,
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

    /// Creates a guest endpoint that executes requests under `config`.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`GuestServer::new`].
    pub fn with_exec(
        bundle: &GuestBundle,
        config: ExecConfig,
        clock: impl Clock + 'static,
    ) -> Result<Self, GuestChannelError> {
        Self::build(bundle, Some(config), Arc::new(clock))
    }

    fn build(
        bundle: &GuestBundle,
        exec: Option<ExecConfig>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, GuestChannelError> {
        let active = activate(bundle, &clock)?;
        Ok(Self {
            inner: Arc::new(Inner {
                active: RwLock::new(Arc::new(active)),
                clock,
                exec,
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

impl Inner {
    fn remaining_validity(&self) -> Option<Duration> {
        let not_after_ms = self
            .active
            .read()
            .ok()?
            .not_after_unix_seconds
            .checked_mul(1_000)?;
        let now = self.clock.now_unix_ms().ok()?;
        not_after_ms
            .checked_sub(now)
            .filter(|remaining| *remaining > 0)
            .map(Duration::from_millis)
    }

    /// Whether the current bundle grants egress.
    fn egress(&self) -> bool {
        self.active.read().is_ok_and(|active| active.egress)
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
        egress: parsed
            .egress
            .is_some_and(|identity| identity.proxy().is_some()),
    })
}

async fn handle(inner: &Inner, stream: TcpStream) -> Option<()> {
    let (mut tls, request, version) =
        tokio::time::timeout(CONNECTION_TIMEOUT, authenticate(inner, stream))
            .await
            .ok()??;
    match request.operation {
        GuestOperation::Health => {
            let response = encode_frame(&GuestHealth::ok(version), MAX_FRAME_BYTES).ok()?;
            tokio::time::timeout(CONNECTION_TIMEOUT, async {
                tls.write_all(&response).await.ok()?;
                tls.shutdown().await.ok()
            })
            .await
            .ok()?
        }
        GuestOperation::Exec => {
            let exec = request.exec?;
            // A command never outlives the guest's credential: the deadline is
            // the earlier of the request timeout and the bundle expiry.
            let deadline =
                Duration::from_millis(u64::from(exec.timeout_ms)).min(inner.remaining_validity()?);
            // The outer bound also covers a manager that stops reading output;
            // dropping the session stops the shim and its process tree.
            let (reader, writer) = tokio::io::split(tls);
            let reader = BufReader::new(reader);
            tokio::time::timeout(
                deadline.saturating_add(CONNECTION_TIMEOUT),
                exec::run(
                    reader,
                    writer,
                    inner.exec.as_ref(),
                    &exec,
                    version,
                    deadline,
                    inner.egress(),
                ),
            )
            .await
            .ok()?
        }
        GuestOperation::Read => {
            let read = request.read?;
            let root = inner.exec.as_ref().map(ExecConfig::shared_root);
            reply_blocking(&mut tls, move || match files::read(root, &read) {
                Ok(content) => content
                    .data
                    .chunks(FILE_CHUNK_BYTES)
                    .map(|chunk| FileFrame::data(version, chunk))
                    .chain(std::iter::once(FileFrame::read_end(
                        version,
                        content.size,
                        content.modified_unix_ms,
                    )))
                    .collect(),
                Err(error) => vec![FileFrame::error(version, error)],
            })
            .await
        }
        GuestOperation::List => {
            let list = request.list?;
            let root = inner.exec.as_ref().map(ExecConfig::shared_root);
            reply_blocking(&mut tls, move || match files::list(root, &list) {
                Ok(content) => content
                    .entries
                    .into_iter()
                    .map(|entry| FileFrame::entry(version, entry))
                    .chain(std::iter::once(FileFrame::list_end(
                        version,
                        content.omitted,
                    )))
                    .collect(),
                Err(error) => vec![FileFrame::error(version, error)],
            })
            .await
        }
        GuestOperation::Write => {
            let write = request.write?;
            let root = inner.exec.as_ref().map(ExecConfig::shared_root);
            let deadline = WRITE_TIMEOUT.min(inner.remaining_validity()?);
            // Expiry drops the pending write, which removes its temporary file.
            tokio::time::timeout(deadline, receive_write(&mut tls, root, write, version))
                .await
                .ok()?
        }
        GuestOperation::Mkdir => {
            let mkdir = request.mkdir?;
            let root = inner.exec.as_ref().map(ExecConfig::shared_root);
            reply_blocking(&mut tls, move || {
                vec![match files::create_directory(root, &mkdir) {
                    Ok(created) => FileFrame::created(version, created),
                    Err(error) => FileFrame::error(version, error),
                }]
            })
            .await
        }
        GuestOperation::Cancel => None,
    }
}

/// Runs one blocking file operation and sends its reply frames.
async fn reply_blocking<F>(stream: &mut BufReader<TlsStream<TcpStream>>, operation: F) -> Option<()>
where
    F: FnOnce() -> Vec<FileFrame> + Send + 'static,
{
    tokio::time::timeout(CONNECTION_TIMEOUT, async {
        let frames = tokio::task::spawn_blocking(operation).await.ok()?;
        send_frames(stream, &frames).await
    })
    .await
    .ok()?
}

/// Accepts a write, streams its content into a temporary file, and commits it
/// only after the whole declared content arrived and matched its checksum. A
/// closed or malformed stream ends the connection without committing.
async fn receive_write(
    stream: &mut BufReader<TlsStream<TcpStream>>,
    root: Option<Arc<OwnedFd>>,
    request: FileWriteRequest,
    version: ProtocolVersion,
) -> Option<()> {
    let begun = tokio::task::spawn_blocking(move || files::begin_write(root, &request))
        .await
        .ok()?;
    let mut pending = match begun {
        Ok(pending) => pending,
        Err(error) => return send_frames(stream, &[FileFrame::error(version, error)]).await,
    };
    let ready = encode_frame(&FileFrame::ready(version), MAX_FRAME_BYTES).ok()?;
    stream.write_all(&ready).await.ok()?;
    stream.flush().await.ok()?;

    while pending.remaining() > 0 {
        let frame = read_frame(stream, MAX_REQUEST_FRAME_BYTES).await.ok()?;
        let chunk = decode_write_chunk(&frame)?;
        if chunk.len() > MAX_WRITE_CHUNK_BYTES {
            return send_frames(
                stream,
                &[FileFrame::error(version, FileError::InvalidRequest)],
            )
            .await;
        }
        let (returned, appended) = tokio::task::spawn_blocking(move || {
            let appended = pending.append(&chunk);
            (pending, appended)
        })
        .await
        .ok()?;
        pending = returned;
        if let Err(error) = appended {
            return send_frames(stream, &[FileFrame::error(version, error)]).await;
        }
    }
    let finished = tokio::task::spawn_blocking(move || pending.finish())
        .await
        .ok()?;
    let frame = match finished {
        Ok(written) => FileFrame::written(
            version,
            written.size,
            written.sha256,
            written.modified_unix_ms,
        ),
        Err(error) => FileFrame::error(version, error),
    };
    send_frames(stream, &[frame]).await
}

async fn send_frames<W: AsyncWrite + Unpin>(writer: &mut W, frames: &[FileFrame]) -> Option<()> {
    for frame in frames {
        let encoded = encode_frame(frame, MAX_FRAME_BYTES).ok()?;
        writer.write_all(&encoded).await.ok()?;
    }
    writer.shutdown().await.ok()
}

async fn authenticate(
    inner: &Inner,
    stream: TcpStream,
) -> Option<(
    BufReader<TlsStream<TcpStream>>,
    GuestRequest,
    ProtocolVersion,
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
