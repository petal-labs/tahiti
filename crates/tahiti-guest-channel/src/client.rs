use std::{fmt, net::SocketAddr, sync::Arc};

use rustls::{ClientConfig, RootCertStore, client::WebPkiServerVerifier};
use rustls_pki_types::PrivateKeyDer;
use tahiti_auth::AuthorizationContext;
use tahiti_manager::{Clock, LeaseManager, LeaseTarget, ManagerErrorCode, StateStore};
use tokio::{io::AsyncWriteExt, net::TcpStream};
use tokio_rustls::TlsConnector;

use crate::{
    CONNECTION_TIMEOUT, GuestBinding, GuestChannelError, GuestHealth, ManagerCredential,
    clock::ClockTimeProvider,
    crypto_provider,
    wire::{GuestRequest, decode_health, encode_frame, read_frame},
};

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
        let config = self.config(credential)?;
        let server_name = credential.binding.server_name()?;
        tokio::time::timeout(CONNECTION_TIMEOUT, async move {
            let stream = TcpStream::connect(address)
                .await
                .map_err(|_error| GuestChannelError::unavailable())?;
            let mut tls = TlsConnector::from(config)
                .connect(server_name, stream)
                .await
                .map_err(|_error| GuestChannelError::unauthenticated())?;
            tls.write_all(&encode_frame(&GuestRequest::health())?)
                .await
                .map_err(|_error| GuestChannelError::unauthenticated())?;
            let frame = read_frame(&mut tls)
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
