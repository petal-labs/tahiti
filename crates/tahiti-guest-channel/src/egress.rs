//! Lease-bound credentials for the authenticated egress proxy (ADR-019).
//!
//! An egress certificate names `g-<binding>.egress.guest.tahiti.internal`,
//! never the guest-channel binding name, so it can neither authenticate to a
//! guest helper as the manager nor be mistaken for a channel certificate. It
//! exists only when the manager grants [`EGRESS_SCOPE`] at issue time.

use std::{fmt, net::SocketAddr, sync::Arc};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tahiti_auth::AuthorizationContext;
use tahiti_manager::LeaseTarget;
use time::OffsetDateTime;

use crate::GuestChannelError;

/// Scope the manager grants by issuing an egress credential.
pub const EGRESS_SCOPE: &str = "network.egress";
/// Name the egress proxy's server certificate carries.
pub const PROXY_SERVER_NAME: &str = "proxy.egress.guest.tahiti.internal";
/// Suffix of every guest egress certificate name.
pub const EGRESS_NAME_SUFFIX: &str = ".egress.guest.tahiti.internal";
/// Longest lifetime of a leaf the proxy mints to intercept a destination.
pub const MAX_INTERCEPTION_LEAF_SECONDS: u64 = 900;

/// What an issuance grants beyond the guest channel.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IssueOptions {
    /// Also issue a guest egress certificate and its proxy grant.
    pub egress: bool,
}

/// The trusted record the proxy authorizes an egress certificate against.
///
/// It comes from the manager, never from the guest: the proxy maps a
/// verified certificate name to this grant and re-checks the lease on every
/// request.
#[derive(Clone)]
pub struct EgressGrant {
    pub(crate) name: String,
    pub(crate) authorization: AuthorizationContext,
    pub(crate) target: LeaseTarget,
    pub(crate) not_after_unix_seconds: u64,
    pub(crate) interception: Arc<InterceptionAuthority>,
}

/// A per-lease certificate authority the proxy uses to terminate the guest's
/// TLS to an allowlisted destination (ADR-021). Every grant of one lease
/// shares it, so rotating a bundle never changes what the guest trusts
/// (ADR-059). Its key exists only in the manager and proxy; the guest trusts
/// only its certificate.
pub(crate) struct InterceptionAuthority {
    issuer: Issuer<'static, KeyPair>,
    pub(crate) certificate_pem: String,
}

impl InterceptionAuthority {
    pub(crate) fn generate(
        not_before_seconds: u64,
        not_after_seconds: u64,
    ) -> Result<Self, GuestChannelError> {
        let key =
            tahiti_tls::generate_key_pair().map_err(|_error| GuestChannelError::internal())?;
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "Tahiti egress interception authority");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.not_before = timestamp(not_before_seconds)?;
        params.not_after = timestamp(not_after_seconds)?;
        let certificate = params
            .self_signed(&key)
            .map_err(|_error| GuestChannelError::internal())?;
        Ok(Self {
            certificate_pem: certificate.pem(),
            issuer: Issuer::new(params, key),
        })
    }
}

impl EgressGrant {
    /// The certificate name this grant authorizes.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub const fn scope(&self) -> &'static str {
        EGRESS_SCOPE
    }

    /// The lease owner's authorization: tenant, workspace, and run.
    #[must_use]
    pub const fn authorization(&self) -> &AuthorizationContext {
        &self.authorization
    }

    #[must_use]
    pub const fn target(&self) -> &LeaseTarget {
        &self.target
    }

    #[must_use]
    pub const fn not_after_unix_seconds(&self) -> u64 {
        self.not_after_unix_seconds
    }

    /// Mints a short-lived server certificate for `name` from this grant's
    /// interception authority, valid until the earlier of 15 minutes from
    /// `now_unix_seconds` and the grant's expiry.
    ///
    /// # Errors
    ///
    /// Returns `InvalidRequest` when `name` is not a DNS name, `Expired` once
    /// the grant has expired, and sanitized internal errors.
    pub fn mint_interception_leaf(
        &self,
        name: &str,
        now_unix_seconds: u64,
    ) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), GuestChannelError> {
        match ServerName::try_from(name) {
            Ok(ServerName::DnsName(_)) => {}
            _ => return Err(GuestChannelError::invalid_request()),
        }
        if now_unix_seconds >= self.not_after_unix_seconds {
            return Err(GuestChannelError::expired());
        }
        let not_after = now_unix_seconds
            .saturating_add(MAX_INTERCEPTION_LEAF_SECONDS)
            .min(self.not_after_unix_seconds);
        let key =
            tahiti_tls::generate_key_pair().map_err(|_error| GuestChannelError::internal())?;
        let mut params = CertificateParams::new(vec![name.to_owned()])
            .map_err(|_error| GuestChannelError::invalid_request())?;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.not_before = timestamp(now_unix_seconds.saturating_sub(60))?;
        params.not_after = timestamp(not_after)?;
        let certificate = params
            .signed_by(&key, &self.interception.issuer)
            .map_err(|_error| GuestChannelError::internal())?;
        Ok((
            certificate.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        ))
    }
}

fn timestamp(unix_seconds: u64) -> Result<OffsetDateTime, GuestChannelError> {
    let seconds = i64::try_from(unix_seconds).map_err(|_error| GuestChannelError::internal())?;
    OffsetDateTime::from_unix_timestamp(seconds).map_err(|_error| GuestChannelError::internal())
}

impl fmt::Debug for EgressGrant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EgressGrant { redacted: true }")
    }
}

/// A guest's egress client certificate and key, plus the authority that
/// also signs the proxy's server certificate.
pub struct EgressIdentity {
    pub(crate) name: String,
    pub(crate) certificate: CertificateDer<'static>,
    pub(crate) private_key: PrivateKeyDer<'static>,
    pub(crate) authority: CertificateDer<'static>,
    pub(crate) interception_authority: CertificateDer<'static>,
    pub(crate) proxy: Option<SocketAddr>,
}

impl EgressIdentity {
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub const fn certificate(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    #[must_use]
    pub const fn private_key(&self) -> &PrivateKeyDer<'static> {
        &self.private_key
    }

    #[must_use]
    pub const fn authority(&self) -> &CertificateDer<'static> {
        &self.authority
    }

    /// The root the guest trusts for destination certificates the proxy
    /// presents inside an egress tunnel.
    #[must_use]
    pub const fn interception_authority(&self) -> &CertificateDer<'static> {
        &self.interception_authority
    }

    /// Where the guest's forwarder reaches the proxy, when the manager named
    /// one (ADR-059).
    #[must_use]
    pub const fn proxy(&self) -> Option<SocketAddr> {
        self.proxy
    }
}

impl fmt::Debug for EgressIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EgressIdentity { redacted: true }")
    }
}

/// The egress proxy's short-lived server certificate and key.
pub struct ProxyIdentity {
    pub(crate) certificate: CertificateDer<'static>,
    pub(crate) private_key: PrivateKeyDer<'static>,
    pub(crate) authority: CertificateDer<'static>,
    pub(crate) not_after_unix_seconds: u64,
}

impl ProxyIdentity {
    #[must_use]
    pub const fn certificate(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    #[must_use]
    pub const fn private_key(&self) -> &PrivateKeyDer<'static> {
        &self.private_key
    }

    /// The authority that signs both the proxy and guest egress certificates.
    #[must_use]
    pub const fn authority(&self) -> &CertificateDer<'static> {
        &self.authority
    }

    #[must_use]
    pub const fn not_after_unix_seconds(&self) -> u64 {
        self.not_after_unix_seconds
    }
}

impl fmt::Debug for ProxyIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProxyIdentity { redacted: true }")
    }
}

/// The proxy's server name for TLS verification by guests.
///
/// # Errors
///
/// Never fails for the constant name; returns a sanitized internal error
/// otherwise.
pub fn proxy_server_name() -> Result<ServerName<'static>, GuestChannelError> {
    ServerName::try_from(PROXY_SERVER_NAME).map_err(|_error| GuestChannelError::internal())
}
