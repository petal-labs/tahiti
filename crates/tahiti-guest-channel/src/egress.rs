//! Lease-bound credentials for the authenticated egress proxy (ADR-019).
//!
//! An egress certificate names `g-<binding>.egress.guest.tahiti.internal`,
//! never the guest-channel binding name, so it can neither authenticate to a
//! guest helper as the manager nor be mistaken for a channel certificate. It
//! exists only when the manager grants [`EGRESS_SCOPE`] at issue time.

use std::fmt;

use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tahiti_auth::AuthorizationContext;
use tahiti_manager::LeaseTarget;

use crate::GuestChannelError;

/// Scope the manager grants by issuing an egress credential.
pub const EGRESS_SCOPE: &str = "network.egress";
/// Name the egress proxy's server certificate carries.
pub const PROXY_SERVER_NAME: &str = "proxy.egress.guest.tahiti.internal";
/// Suffix of every guest egress certificate name.
pub const EGRESS_NAME_SUFFIX: &str = ".egress.guest.tahiti.internal";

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
