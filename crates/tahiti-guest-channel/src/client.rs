use std::{fmt, net::SocketAddr, sync::Arc, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::{ClientConfig, RootCertStore, client::WebPkiServerVerifier};
use rustls_pki_types::PrivateKeyDer;
use rustls_pki_types::ServerName;
use tahiti_auth::AuthorizationContext;
use tahiti_manager::{Clock, LeaseManager, LeaseTarget, ManagerErrorCode, StateStore};
use tahiti_protocol::{
    DirectoryCreateRequest, DirectoryCreateResult, ExecRequest, FileListRequest, FileListing,
    FileReadRequest, FileReadResult, FileWriteRequest, FileWriteResult, MAX_LIST_ENTRIES,
    ProtocolVersion, Validate,
};
use tokio::{
    io::{AsyncBufRead, AsyncWriteExt, BufReader},
    net::TcpStream,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use crate::{
    CONNECTION_TIMEOUT, CancelReason, ExecAuditEvent, ExecAuditOutcome, ExecAuditSink,
    ExecTermination, FileAudit, FileAuditEvent, FileAuditOutcome, GuestBinding, GuestChannelError,
    GuestChannelErrorCode, GuestHealth, MAX_OUTPUT_BYTES, ManagerCredential, OutputStream,
    WRITE_TIMEOUT,
    clock::ClockTimeProvider,
    crypto_provider,
    exec::{has_exec_scope, validate_exec_request},
    files::{has_read_scope, has_write_scope, sha256_hex},
    wire::{
        ExecEvent, FileEvent, GuestRequest, MAX_FRAME_BYTES, MAX_REQUEST_FRAME_BYTES,
        MAX_WRITE_CHUNK_BYTES, WriteChunk, decode_exec_event, decode_file_event, decode_health,
        encode_frame, read_frame,
    },
};

type GuestStream = BufReader<TlsStream<TcpStream>>;

/// How often a running exec re-checks the lease and credential.
const LEASE_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Everything needed to reach one guest for file operations.
pub struct FileSession<'a, S, M> {
    pub manager: &'a LeaseManager<S, M>,
    pub authorization: &'a AuthorizationContext,
    pub target: &'a LeaseTarget,
    pub credential: &'a ManagerCredential,
    pub address: SocketAddr,
}

impl<S, M> fmt::Debug for FileSession<'_, S, M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FileSession { redacted: true }")
    }
}

/// Everything needed to reach one guest for one exec, with its audit sink.
pub struct ExecSession<'a, S, M> {
    pub manager: &'a LeaseManager<S, M>,
    pub authorization: &'a AuthorizationContext,
    pub target: &'a LeaseTarget,
    pub credential: &'a ManagerCredential,
    pub address: SocketAddr,
    pub audit: &'a dyn ExecAuditSink,
}

impl<S, M> fmt::Debug for ExecSession<'_, S, M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ExecSession { redacted: true }")
    }
}

struct ExecStart {
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    frame: Vec<u8>,
    budget: Duration,
}
/// Manager-side client for the authenticated guest channel.
pub struct GuestChannelClient<C> {
    clock: Arc<C>,
}

impl<C: Clock + 'static> GuestChannelClient<C> {
    #[must_use]
    pub fn new(clock: C) -> Self {
        Self {
            clock: Arc::new(clock),
        }
    }

    /// Health-checks the one guest bound to an active owner lease.
    ///
    /// The lease, owner, and credential binding are revalidated before dialing;
    /// mutual TLS then proves the peer holds that binding's guest certificate.
    ///
    /// # Errors
    ///
    /// Returns `Forbidden` for foreign, stale, or mismatched leases, `Expired`
    /// for expired credentials, `Unauthenticated` when mutual TLS fails,
    /// `Unavailable` for connection failures or timeouts, and
    /// `InvalidResponse` for malformed replies.
    pub async fn health_check<S: StateStore, M: Clock>(
        &self,
        manager: &LeaseManager<S, M>,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
        credential: &ManagerCredential,
        address: SocketAddr,
    ) -> Result<GuestHealth, GuestChannelError> {
        self.authorize(manager, authorization, target, credential)?;
        let request = encode_frame(&GuestRequest::health(), MAX_REQUEST_FRAME_BYTES)?;
        let config = self.config(credential)?;
        let server_name = credential.binding.server_name()?;
        tokio::time::timeout(CONNECTION_TIMEOUT, async move {
            let mut stream = BufReader::new(open(config, server_name, address, &request).await?);
            let frame = read_frame(&mut stream, MAX_FRAME_BYTES)
                .await
                .map_err(|_error| GuestChannelError::unauthenticated())?;
            if frame.is_empty() {
                return Err(GuestChannelError::unauthenticated());
            }
            decode_health(&frame)
        })
        .await
        .map_err(|_elapsed| GuestChannelError::unavailable())?
    }

    /// Executes `request` in the one guest bound to an active owner lease and
    /// streams its output to `on_output` as chunks arrive.
    ///
    /// The program runs from explicit argv without a shell. The request must
    /// target the lease's sandbox and declare [`crate::EXEC_SCOPE`]. Output
    /// beyond [`MAX_OUTPUT_BYTES`] ends the execution with
    /// [`ExecTermination::OutputLimitExceeded`].
    ///
    /// When `cancel` completes, or the lease or credential stops being valid,
    /// the guest is told to stop and kills the whole process tree. The result
    /// is then the guest's confirmed terminal status: `Cancelled`, or the
    /// natural exit if the command finished first. It is never a silent success
    /// and never an unconfirmed stop.
    ///
    /// A `started` audit event is recorded before the guest is contacted and a
    /// terminal event afterwards. Neither contains argv or output.
    ///
    /// # Errors
    ///
    /// Returns the [`GuestChannelClient::health_check`] errors, plus
    /// `InvalidRequest` for malformed argv, cwd, or limits, `Forbidden` for a
    /// missing exec scope or another sandbox, `Rejected` when the guest refuses
    /// the request, and `Audit` when either audit event cannot be recorded.
    pub async fn exec<S: StateStore, M: Clock>(
        &self,
        session: &ExecSession<'_, S, M>,
        request: &ExecRequest,
        cancel: impl Future<Output = ()>,
        mut on_output: impl FnMut(OutputStream, &[u8]),
    ) -> Result<ExecTermination, GuestChannelError> {
        validate_exec_request(request)?;
        self.authorize(
            session.manager,
            session.authorization,
            session.target,
            session.credential,
        )?;
        if request.sandbox_id != session.target.sandbox_id() || !has_exec_scope(request) {
            return Err(GuestChannelError::forbidden());
        }
        let frame = encode_frame(
            &GuestRequest::exec(request.clone()),
            MAX_REQUEST_FRAME_BYTES,
        )
        .map_err(|_error| GuestChannelError::invalid_request())?;
        let config = self.config(session.credential)?;
        let server_name = session.credential.binding.server_name()?;

        let started = ExecAuditEvent::started(
            session.target.sandbox_id(),
            session.target.lease_id(),
            self.now()?,
        );
        session
            .audit
            .record(&started)
            .map_err(|_error| GuestChannelError::audit())?;

        let mut output_bytes = 0_u64;
        let mut cancel_reason = None;
        let budget =
            Duration::from_millis(u64::from(request.timeout_ms)).saturating_add(CONNECTION_TIMEOUT);
        let outcome = self
            .run_exec(
                session,
                ExecStart {
                    config,
                    server_name,
                    frame,
                    budget,
                },
                cancel,
                &mut on_output,
                &mut output_bytes,
                &mut cancel_reason,
            )
            .await;

        let now = self.now()?;
        let finished = match &outcome {
            Ok(termination) => started.finished(*termination, cancel_reason, output_bytes, now),
            Err(error) if error.code() == GuestChannelErrorCode::Rejected => {
                started.failed(ExecAuditOutcome::Rejected, output_bytes, now)
            }
            Err(_error) => started.failed(ExecAuditOutcome::Failed, output_bytes, now),
        };
        session
            .audit
            .record(&finished)
            .map_err(|_error| GuestChannelError::audit())?;
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_exec<S: StateStore, M: Clock>(
        &self,
        session: &ExecSession<'_, S, M>,
        start: ExecStart,
        cancel: impl Future<Output = ()>,
        on_output: &mut impl FnMut(OutputStream, &[u8]),
        output_bytes: &mut u64,
        cancel_reason: &mut Option<CancelReason>,
    ) -> Result<ExecTermination, GuestChannelError> {
        let stream = tokio::time::timeout(
            CONNECTION_TIMEOUT,
            open(
                start.config,
                start.server_name,
                session.address,
                &start.frame,
            ),
        )
        .await
        .map_err(|_elapsed| GuestChannelError::unavailable())??;
        let (reader, mut writer) = tokio::io::split(stream);
        let mut reader = BufReader::new(reader);
        // The reader is one long-lived future polled by reference, so racing
        // it against cancellation never drops a partially read frame.
        let receiving = receive_exec(&mut reader, on_output, output_bytes);
        tokio::pin!(receiving);
        let stopping = self.stop_requested(session, cancel);

        let reason = tokio::time::timeout(start.budget, async {
            tokio::select! {
                result = &mut receiving => Err(result),
                reason = stopping => Ok(reason),
            }
        })
        .await
        .map_err(|_elapsed| GuestChannelError::unavailable())?;
        let reason = match reason {
            Ok(reason) => reason,
            Err(result) => return result,
        };

        *cancel_reason = Some(reason);
        let cancel = encode_frame(&GuestRequest::cancel(), MAX_REQUEST_FRAME_BYTES)?;
        // A failed write still leaves the guest to stop on end of stream; the
        // result then depends on what the guest confirms below.
        let _sent = writer.write_all(&cancel).await;
        tokio::time::timeout(CONNECTION_TIMEOUT, &mut receiving)
            .await
            .map_err(|_elapsed| GuestChannelError::unavailable())?
    }

    /// Completes when the caller cancels or the lease or credential ends.
    async fn stop_requested<S: StateStore, M: Clock>(
        &self,
        session: &ExecSession<'_, S, M>,
        cancel: impl Future<Output = ()>,
    ) -> CancelReason {
        tokio::pin!(cancel);
        let mut watch = tokio::time::interval(LEASE_POLL_INTERVAL);
        watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = &mut cancel => return CancelReason::Requested,
                _tick = watch.tick() => {
                    if self
                        .authorize(
                            session.manager,
                            session.authorization,
                            session.target,
                            session.credential,
                        )
                        .is_err()
                    {
                        return CancelReason::LeaseEnded;
                    }
                }
            }
        }
    }

    fn now(&self) -> Result<u64, GuestChannelError> {
        self.clock
            .now_unix_ms()
            .map_err(|_error| GuestChannelError::internal())
    }

    /// Reads one bounded byte range of a workspace file from the guest bound to
    /// an active owner lease.
    ///
    /// # Errors
    ///
    /// Returns the [`GuestChannelClient::health_check`] errors, plus
    /// `InvalidRequest` for an unsafe path or out-of-range limits, `Forbidden`
    /// for a missing `fs.read` scope or another sandbox, and `NotFound`,
    /// `NotADirectory`, `IsADirectory`, `UnsupportedFileType`, or `Rejected`
    /// when the guest refuses the path. Errors never include paths.
    pub async fn read_file<S: StateStore, M: Clock>(
        &self,
        session: &FileSession<'_, S, M>,
        request: &FileReadRequest,
    ) -> Result<FileReadResult, GuestChannelError> {
        request
            .validate()
            .map_err(|_error| GuestChannelError::invalid_request())?;
        self.authorize_files(
            session,
            &request.sandbox_id,
            has_read_scope(&request.scopes),
        )?;
        let frame = encode_frame(
            &GuestRequest::read(request.clone()),
            MAX_REQUEST_FRAME_BYTES,
        )?;
        let mut stream = self.open_files(session, &frame).await?;
        tokio::time::timeout(CONNECTION_TIMEOUT, async {
            let mut data = Vec::new();
            let mut first = true;
            loop {
                match next_file_event(&mut stream, first).await? {
                    FileEvent::Data(chunk) => {
                        data.extend_from_slice(&chunk);
                        if chunk.is_empty() || data.len() > request.max_bytes as usize {
                            return Err(GuestChannelError::invalid_response());
                        }
                    }
                    FileEvent::ReadEnd {
                        size,
                        modified_unix_ms,
                    } => {
                        expect_end_of_stream(&mut stream).await?;
                        let end = request.offset.saturating_add(data.len() as u64);
                        let result = FileReadResult {
                            version: ProtocolVersion::current(),
                            offset: request.offset,
                            size,
                            modified_unix_ms,
                            eof: end >= size,
                            data: STANDARD.encode(&data),
                        };
                        result
                            .validate()
                            .map_err(|_error| GuestChannelError::invalid_response())?;
                        return Ok(result);
                    }
                    FileEvent::Error(error) if first => return Err(error.into_channel_error()),
                    _ => return Err(GuestChannelError::invalid_response()),
                }
                first = false;
            }
        })
        .await
        .map_err(|_elapsed| GuestChannelError::unavailable())?
    }

    /// Lists one workspace directory from the guest bound to an active owner
    /// lease, sorted by name and bounded to [`tahiti_protocol::MAX_LIST_ENTRIES`].
    ///
    /// # Errors
    ///
    /// The same errors as [`GuestChannelClient::read_file`].
    pub async fn list_files<S: StateStore, M: Clock>(
        &self,
        session: &FileSession<'_, S, M>,
        request: &FileListRequest,
    ) -> Result<FileListing, GuestChannelError> {
        request
            .validate()
            .map_err(|_error| GuestChannelError::invalid_request())?;
        self.authorize_files(
            session,
            &request.sandbox_id,
            has_read_scope(&request.scopes),
        )?;
        let frame = encode_frame(
            &GuestRequest::list(request.clone()),
            MAX_REQUEST_FRAME_BYTES,
        )?;
        let mut stream = self.open_files(session, &frame).await?;
        tokio::time::timeout(CONNECTION_TIMEOUT, async {
            let mut entries = Vec::new();
            let mut first = true;
            loop {
                match next_file_event(&mut stream, first).await? {
                    FileEvent::Entry(entry) => {
                        entries.push(entry);
                        if entries.len() > MAX_LIST_ENTRIES {
                            return Err(GuestChannelError::invalid_response());
                        }
                    }
                    FileEvent::ListEnd { omitted } => {
                        expect_end_of_stream(&mut stream).await?;
                        let listing = FileListing {
                            version: ProtocolVersion::current(),
                            entries,
                            omitted,
                        };
                        // Also rejects an unsorted or duplicated listing.
                        listing
                            .validate()
                            .map_err(|_error| GuestChannelError::invalid_response())?;
                        return Ok(listing);
                    }
                    FileEvent::Error(error) if first => return Err(error.into_channel_error()),
                    _ => return Err(GuestChannelError::invalid_response()),
                }
                first = false;
            }
        })
        .await
        .map_err(|_elapsed| GuestChannelError::unavailable())?
    }

    /// Atomically creates, or with `overwrite` replaces, one workspace file on
    /// the guest bound to an active owner lease. `content` must match the
    /// request's declared size and SHA-256. Success means the content is
    /// durable under the path. `Unconfirmed` means it may be visible but is
    /// not confirmed durable; any other error leaves the target as it was.
    ///
    /// The write is audited before the guest is contacted, then once more
    /// with its outcome. The records carry a keyed reference to the path,
    /// never the path or the content.
    ///
    /// # Errors
    ///
    /// `InvalidRequest` for an invalid request or mismatched content,
    /// `Forbidden` without the `fs.write` scope or for another sandbox,
    /// `Audit` when the audit sink fails, `AlreadyExists`, `QuotaExceeded`,
    /// `ChecksumMismatch`, `Unconfirmed`, the path errors of
    /// [`GuestChannelClient::read_file`], and the channel errors of
    /// [`GuestChannelClient::health_check`].
    pub async fn write_file<S: StateStore, M: Clock>(
        &self,
        session: &FileSession<'_, S, M>,
        audit: &FileAudit<'_>,
        request: &FileWriteRequest,
        content: &[u8],
    ) -> Result<FileWriteResult, GuestChannelError> {
        request
            .validate()
            .map_err(|_error| GuestChannelError::invalid_request())?;
        if content.len() as u64 != request.size || sha256_hex(content) != request.sha256 {
            return Err(GuestChannelError::invalid_request());
        }
        self.authorize_files(
            session,
            &request.sandbox_id,
            has_write_scope(&request.scopes),
        )?;
        let frame = encode_frame(
            &GuestRequest::write(request.clone()),
            MAX_REQUEST_FRAME_BYTES,
        )?;
        let started = FileAuditEvent::write_started(
            (session.target.sandbox_id(), session.target.lease_id()),
            audit.path_ref(&request.path),
            request,
            self.now()?,
        );
        audit
            .sink
            .record(&started)
            .map_err(|_error| GuestChannelError::audit())?;
        let result = self.run_write(session, &frame, request, content).await;
        let outcome = match &result {
            Ok(_written) => FileAuditOutcome::Written,
            Err(error) => failure_outcome(error),
        };
        self.finish_file_audit(audit, &started, outcome, result)
    }

    /// Streams one write. Once the whole content is sent, the guest may have
    /// published it, so any failure other than one the guest reports is
    /// `Unconfirmed`, never a code that implies the target is unchanged.
    async fn run_write<S: StateStore, M: Clock>(
        &self,
        session: &FileSession<'_, S, M>,
        frame: &[u8],
        request: &FileWriteRequest,
        content: &[u8],
    ) -> Result<FileWriteResult, GuestChannelError> {
        let deadline = tokio::time::Instant::now() + WRITE_TIMEOUT;
        let mut stream = self.open_files(session, frame).await?;
        let version = ProtocolVersion::current();
        let mut final_handed = false;
        let uploaded = tokio::time::timeout_at(deadline, async {
            match next_file_event(&mut stream, true).await? {
                FileEvent::Ready => {}
                FileEvent::Error(error) => return Err(error.into_channel_error()),
                _ => return Err(GuestChannelError::invalid_response()),
            }
            // An empty write is complete once the guest is ready.
            final_handed = content.is_empty();
            let chunks = content.chunks(MAX_WRITE_CHUNK_BYTES);
            let last = chunks.len().saturating_sub(1);
            for (index, chunk) in chunks.enumerate() {
                let frame =
                    encode_frame(&WriteChunk::new(version, chunk), MAX_REQUEST_FRAME_BYTES)?;
                // From the final chunk on, bytes may reach the guest even if
                // this call then fails.
                final_handed = index == last;
                stream
                    .write_all(&frame)
                    .await
                    .map_err(|_error| GuestChannelError::unavailable())?;
            }
            stream
                .flush()
                .await
                .map_err(|_error| GuestChannelError::unavailable())
        })
        .await
        .unwrap_or_else(|_elapsed| Err(GuestChannelError::unavailable()));
        uploaded.map_err(|error| upload_failure(final_handed, error))?;

        let reply = tokio::time::timeout_at(deadline, async {
            match next_file_event(&mut stream, false).await {
                Ok(FileEvent::Written {
                    size,
                    sha256,
                    modified_unix_ms,
                }) => {
                    expect_end_of_stream(&mut stream).await.ok()?;
                    let result = FileWriteResult {
                        version,
                        size,
                        sha256,
                        modified_unix_ms,
                    };
                    (size == request.size
                        && result.sha256 == request.sha256
                        && result.validate().is_ok())
                    .then_some(Ok(result))
                }
                Ok(FileEvent::Error(error)) => Some(Err(error.into_channel_error())),
                Ok(_) | Err(_) => None,
            }
        })
        .await;
        match reply {
            Ok(Some(answer)) => answer,
            Ok(None) | Err(_) => Err(GuestChannelError::unconfirmed()),
        }
    }

    /// Creates one workspace directory, and with `parents` its missing
    /// parents, on the guest bound to an active owner lease.
    ///
    /// The directory creation is audited before the guest is contacted, then
    /// once more with its outcome.
    ///
    /// # Errors
    ///
    /// `AlreadyExists` when the path exists and `parents` is false, `Audit`
    /// when the audit sink fails, and the scope and path errors of
    /// [`GuestChannelClient::write_file`].
    pub async fn create_directory<S: StateStore, M: Clock>(
        &self,
        session: &FileSession<'_, S, M>,
        audit: &FileAudit<'_>,
        request: &DirectoryCreateRequest,
    ) -> Result<DirectoryCreateResult, GuestChannelError> {
        request
            .validate()
            .map_err(|_error| GuestChannelError::invalid_request())?;
        self.authorize_files(
            session,
            &request.sandbox_id,
            has_write_scope(&request.scopes),
        )?;
        let frame = encode_frame(
            &GuestRequest::mkdir(request.clone()),
            MAX_REQUEST_FRAME_BYTES,
        )?;
        let started = FileAuditEvent::mkdir_started(
            (session.target.sandbox_id(), session.target.lease_id()),
            audit.path_ref(&request.path),
            request,
            self.now()?,
        );
        audit
            .sink
            .record(&started)
            .map_err(|_error| GuestChannelError::audit())?;
        let result = self.run_mkdir(session, &frame).await;
        let outcome = match &result {
            Ok(created) if created.created => FileAuditOutcome::Created,
            Ok(_present) => FileAuditOutcome::AlreadyPresent,
            Err(error) => failure_outcome(error),
        };
        self.finish_file_audit(audit, &started, outcome, result)
    }

    async fn run_mkdir<S: StateStore, M: Clock>(
        &self,
        session: &FileSession<'_, S, M>,
        frame: &[u8],
    ) -> Result<DirectoryCreateResult, GuestChannelError> {
        let mut stream = self.open_files(session, frame).await?;
        tokio::time::timeout(CONNECTION_TIMEOUT, async {
            match next_file_event(&mut stream, true).await? {
                FileEvent::Created { created } => {
                    expect_end_of_stream(&mut stream).await?;
                    Ok(DirectoryCreateResult {
                        version: ProtocolVersion::current(),
                        created,
                    })
                }
                FileEvent::Error(error) => Err(error.into_channel_error()),
                _ => Err(GuestChannelError::invalid_response()),
            }
        })
        .await
        .map_err(|_elapsed| GuestChannelError::unavailable())?
    }

    /// Records the one terminal outcome after `started`, then returns
    /// `result`. A terminal record that cannot be stored fails a successful
    /// operation with `audit`, as for exec. A failed operation keeps its own
    /// error, so `unconfirmed` and the refusal codes always reach the caller.
    fn finish_file_audit<T>(
        &self,
        audit: &FileAudit<'_>,
        started: &FileAuditEvent,
        outcome: FileAuditOutcome,
        result: Result<T, GuestChannelError>,
    ) -> Result<T, GuestChannelError> {
        let code = result.as_ref().err().map(GuestChannelError::code);
        let recorded = self.now().and_then(|now| {
            audit
                .sink
                .record(&started.finished(outcome, code, now))
                .map_err(|_error| GuestChannelError::audit())
        });
        match (result, recorded) {
            (Ok(_value), Err(error)) => Err(error),
            (result, _recorded) => result,
        }
    }

    fn authorize_files<S: StateStore, M: Clock>(
        &self,
        session: &FileSession<'_, S, M>,
        sandbox_id: &str,
        scoped: bool,
    ) -> Result<(), GuestChannelError> {
        self.authorize(
            session.manager,
            session.authorization,
            session.target,
            session.credential,
        )?;
        if sandbox_id != session.target.sandbox_id() || !scoped {
            return Err(GuestChannelError::forbidden());
        }
        Ok(())
    }

    async fn open_files<S: StateStore, M: Clock>(
        &self,
        session: &FileSession<'_, S, M>,
        frame: &[u8],
    ) -> Result<GuestStream, GuestChannelError> {
        let config = self.config(session.credential)?;
        let server_name = session.credential.binding.server_name()?;
        tokio::time::timeout(
            CONNECTION_TIMEOUT,
            open(config, server_name, session.address, frame),
        )
        .await
        .map_err(|_elapsed| GuestChannelError::unavailable())?
        .map(BufReader::new)
    }

    fn authorize<S: StateStore, M: Clock>(
        &self,
        manager: &LeaseManager<S, M>,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
        credential: &ManagerCredential,
    ) -> Result<(), GuestChannelError> {
        let now = self
            .clock
            .now_unix_ms()
            .map_err(|_error| GuestChannelError::internal())?;
        let authorization_live = authorization
            .credential_expires_at_unix_ms()
            .is_some_and(|expires_at| expires_at > now);
        if !authorization_live || now / 1_000 >= credential.not_after_unix_seconds {
            return Err(GuestChannelError::expired());
        }
        manager
            .active_lease(authorization, target)
            .map_err(|error| match error.code() {
                ManagerErrorCode::NotFound | ManagerErrorCode::StaleLease => {
                    GuestChannelError::forbidden()
                }
                ManagerErrorCode::ExpiredAuthorization => GuestChannelError::expired(),
                _ => GuestChannelError::unavailable(),
            })?;
        if GuestBinding::new(authorization, target) != credential.binding {
            return Err(GuestChannelError::forbidden());
        }
        Ok(())
    }

    fn config(
        &self,
        credential: &ManagerCredential,
    ) -> Result<Arc<ClientConfig>, GuestChannelError> {
        let provider = crypto_provider();
        let mut roots = RootCertStore::empty();
        roots
            .add(credential.authority_certificate.clone())
            .map_err(|_error| GuestChannelError::internal())?;
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .map_err(|_error| GuestChannelError::internal())?;
        let clock: Arc<C> = Arc::clone(&self.clock);
        let config =
            ClientConfig::builder_with_details(provider, Arc::new(ClockTimeProvider::new(clock)))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|_error| GuestChannelError::internal())?
                .with_webpki_verifier(verifier)
                .with_client_auth_cert(
                    vec![credential.certificate.clone()],
                    PrivateKeyDer::Pkcs8(credential.private_key.clone_key()),
                )
                .map_err(|_error| GuestChannelError::internal())?;
        Ok(Arc::new(config))
    }
}

impl<C> fmt::Debug for GuestChannelClient<C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("GuestChannelClient")
    }
}

async fn open(
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    address: SocketAddr,
    request: &[u8],
) -> Result<TlsStream<TcpStream>, GuestChannelError> {
    let stream = TcpStream::connect(address)
        .await
        .map_err(|_error| GuestChannelError::unavailable())?;
    let mut tls = TlsConnector::from(config)
        .connect(server_name, stream)
        .await
        .map_err(|_error| GuestChannelError::unauthenticated())?;
    tls.write_all(request)
        .await
        .map_err(|_error| GuestChannelError::unauthenticated())?;
    Ok(tls)
}

/// Consumes output frames until exactly one terminal frame followed by EOF.
async fn receive_exec<R: AsyncBufRead + Unpin>(
    stream: &mut R,
    on_output: &mut impl FnMut(OutputStream, &[u8]),
    output_bytes: &mut u64,
) -> Result<ExecTermination, GuestChannelError> {
    let mut received = 0_usize;
    let mut first = true;
    loop {
        // Before the first frame, a closed or failed stream means the guest
        // refused the client certificate; afterwards it is a broken stream.
        let failure = if first {
            GuestChannelError::unauthenticated
        } else {
            GuestChannelError::invalid_response
        };
        let frame = read_frame(stream, MAX_FRAME_BYTES)
            .await
            .map_err(|_error| failure())?;
        if frame.is_empty() {
            return Err(failure());
        }
        match decode_exec_event(&frame)? {
            ExecEvent::Output(output, data) => {
                received = received.saturating_add(data.len());
                if data.is_empty() || received > MAX_OUTPUT_BYTES {
                    return Err(GuestChannelError::invalid_response());
                }
                *output_bytes = received as u64;
                on_output(output, &data);
            }
            ExecEvent::Exit(termination) => {
                let trailing = read_frame(stream, MAX_FRAME_BYTES)
                    .await
                    .map_err(|_error| GuestChannelError::invalid_response())?;
                if !trailing.is_empty() {
                    return Err(GuestChannelError::invalid_response());
                }
                return Ok(termination);
            }
            ExecEvent::Rejected if first => return Err(GuestChannelError::rejected()),
            ExecEvent::Rejected => return Err(GuestChannelError::invalid_response()),
        }
        first = false;
    }
}

/// Reads the next file frame. Before the first frame, a closed or failed
/// stream means the guest refused the client certificate.
async fn next_file_event(
    stream: &mut GuestStream,
    first: bool,
) -> Result<FileEvent, GuestChannelError> {
    let failure = if first {
        GuestChannelError::unauthenticated
    } else {
        GuestChannelError::invalid_response
    };
    let frame = read_frame(stream, MAX_FRAME_BYTES)
        .await
        .map_err(|_error| failure())?;
    if frame.is_empty() {
        return Err(failure());
    }
    decode_file_event(&frame)
}

async fn expect_end_of_stream(stream: &mut GuestStream) -> Result<(), GuestChannelError> {
    let trailing = read_frame(stream, MAX_FRAME_BYTES)
        .await
        .map_err(|_error| GuestChannelError::invalid_response())?;
    if trailing.is_empty() {
        Ok(())
    } else {
        Err(GuestChannelError::invalid_response())
    }
}

/// The terminal outcome of a failed file operation.
fn failure_outcome(error: &GuestChannelError) -> FileAuditOutcome {
    match error.code() {
        GuestChannelErrorCode::Rejected
        | GuestChannelErrorCode::NotFound
        | GuestChannelErrorCode::NotADirectory
        | GuestChannelErrorCode::IsADirectory
        | GuestChannelErrorCode::UnsupportedFileType
        | GuestChannelErrorCode::AlreadyExists
        | GuestChannelErrorCode::QuotaExceeded
        | GuestChannelErrorCode::ChecksumMismatch => FileAuditOutcome::Rejected,
        GuestChannelErrorCode::Unconfirmed => FileAuditOutcome::Unconfirmed,
        _ => FileAuditOutcome::Failed,
    }
}

/// The error for a failed upload. Once the final chunk has been handed to
/// the stream, the guest may still receive the whole content and publish it,
/// whatever the flush, the deadline, or the connection then does, so the
/// failure is `Unconfirmed`. Before that, the guest cannot complete.
pub(crate) fn upload_failure(final_handed: bool, error: GuestChannelError) -> GuestChannelError {
    if final_handed {
        GuestChannelError::unconfirmed()
    } else {
        error
    }
}
