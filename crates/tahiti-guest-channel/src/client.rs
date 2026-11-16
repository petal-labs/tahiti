use std::{fmt, net::SocketAddr, sync::Arc, time::Duration};

use rustls::{ClientConfig, RootCertStore, client::WebPkiServerVerifier};
use rustls_pki_types::PrivateKeyDer;
use rustls_pki_types::ServerName;
use tahiti_auth::AuthorizationContext;
use tahiti_manager::{Clock, LeaseManager, LeaseTarget, ManagerErrorCode, StateStore};
use tahiti_protocol::ExecRequest;
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::TcpStream,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use crate::{
    CONNECTION_TIMEOUT, ExecTermination, GuestBinding, GuestChannelError, GuestHealth,
    MAX_OUTPUT_BYTES, ManagerCredential, OutputStream,
    clock::ClockTimeProvider,
    crypto_provider,
    exec::{has_exec_scope, validate_exec_request},
    wire::{
        ExecEvent, GuestRequest, MAX_FRAME_BYTES, MAX_REQUEST_FRAME_BYTES, decode_exec_event,
        decode_health, encode_frame, read_frame,
    },
};

type GuestStream = BufReader<TlsStream<TcpStream>>;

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
            let mut stream = open(config, server_name, address, &request).await?;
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
    /// # Errors
    ///
    /// Returns the [`GuestChannelClient::health_check`] errors, plus
    /// `InvalidRequest` for malformed argv, cwd, or limits, `Forbidden` for a
    /// missing exec scope or another sandbox, and `Rejected` when the guest
    /// refuses the request.
    #[allow(clippy::too_many_arguments)]
    pub async fn exec<S: StateStore, M: Clock>(
        &self,
        manager: &LeaseManager<S, M>,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
        credential: &ManagerCredential,
        address: SocketAddr,
        request: &ExecRequest,
        mut on_output: impl FnMut(OutputStream, &[u8]),
    ) -> Result<ExecTermination, GuestChannelError> {
        validate_exec_request(request)?;
        self.authorize(manager, authorization, target, credential)?;
        if request.sandbox_id != target.sandbox_id() || !has_exec_scope(request) {
            return Err(GuestChannelError::forbidden());
        }
        let frame = encode_frame(
            &GuestRequest::exec(request.clone()),
            MAX_REQUEST_FRAME_BYTES,
        )
        .map_err(|_error| GuestChannelError::invalid_request())?;
        let config = self.config(credential)?;
        let server_name = credential.binding.server_name()?;
        let budget =
            Duration::from_millis(u64::from(request.timeout_ms)).saturating_add(CONNECTION_TIMEOUT);
        tokio::time::timeout(budget, async move {
            let mut stream = open(config, server_name, address, &frame).await?;
            receive_exec(&mut stream, &mut on_output).await
        })
        .await
        .map_err(|_elapsed| GuestChannelError::unavailable())?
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
) -> Result<GuestStream, GuestChannelError> {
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
    Ok(BufReader::new(tls))
}

/// Consumes output frames until exactly one terminal frame followed by EOF.
async fn receive_exec(
    stream: &mut GuestStream,
    on_output: &mut impl FnMut(OutputStream, &[u8]),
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
