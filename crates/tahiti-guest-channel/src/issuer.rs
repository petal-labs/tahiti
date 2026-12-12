use std::{fmt, net::SocketAddr, sync::Arc};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, NameConstraints,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tahiti_auth::AuthorizationContext;
use tahiti_manager::{Clock, LeaseManager, LeaseTarget, ManagerErrorCode, StateStore};
use time::OffsetDateTime;

use crate::{
    EgressGrant, GuestBinding, GuestBundle, GuestChannelError, IssueOptions, PROXY_SERVER_NAME,
    ProxyIdentity,
};

/// Upper bound for any guest or manager channel certificate lifetime.
pub const MAX_CREDENTIAL_LIFETIME_MS: u64 = 900_000;
/// Lifetime of the in-memory issuing authority.
pub const MAX_AUTHORITY_LIFETIME_MS: u64 = 2_592_000_000;

const PERMITTED_SUBTREE: &str = "guest.tahiti.internal";

/// Ephemeral, in-memory authority for per-lease guest channel certificates.
///
/// The CA private key is never serialized. Dropping the issuer (for example on
/// manager restart) invalidates every outstanding guest credential.
pub struct GuestCredentialIssuer<C> {
    authority: Issuer<'static, KeyPair>,
    authority_certificate_pem: String,
    authority_certificate: CertificateDer<'static>,
    authority_not_after_unix_seconds: u64,
    clock: C,
}

impl<C: Clock> GuestCredentialIssuer<C> {
    /// Creates a fresh authority valid for [`MAX_AUTHORITY_LIFETIME_MS`].
    ///
    /// # Errors
    ///
    /// Returns a sanitized internal error when key generation or signing fails.
    pub fn new(clock: C) -> Result<Self, GuestChannelError> {
        let now_seconds = clock
            .now_unix_ms()
            .map_err(|_error| GuestChannelError::internal())?
            / 1_000;
        let not_after = now_seconds
            .checked_add(MAX_AUTHORITY_LIFETIME_MS / 1_000)
            .ok_or_else(GuestChannelError::internal)?;
        let key =
            tahiti_tls::generate_key_pair().map_err(|_error| GuestChannelError::internal())?;
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "Tahiti guest channel authority");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.name_constraints = Some(NameConstraints {
            permitted_subtrees: vec![GeneralSubtree::DnsName(PERMITTED_SUBTREE.to_owned())],
            excluded_subtrees: Vec::new(),
        });
        params.not_before = timestamp(now_seconds)?;
        params.not_after = timestamp(not_after)?;
        let certificate = params
            .self_signed(&key)
            .map_err(|_error| GuestChannelError::internal())?;
        Ok(Self {
            authority_certificate_pem: certificate.pem(),
            authority_certificate: certificate.der().clone(),
            authority: Issuer::new(params, key),
            authority_not_after_unix_seconds: not_after,
            clock,
        })
    }

    /// Issues a matched guest bundle and manager credential for one active lease.
    ///
    /// Validity ends at the earliest of lease expiry, verified authorization
    /// expiry, and [`MAX_CREDENTIAL_LIFETIME_MS`]. Call again after renewal to
    /// rotate; earlier credentials remain valid only until their own expiry.
    ///
    /// # Errors
    ///
    /// Returns `Forbidden` for stale, released, or foreign leases, `Expired`
    /// for expired authorization or authority, and sanitized internal errors.
    pub fn issue<S: StateStore, M: Clock>(
        &self,
        manager: &LeaseManager<S, M>,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
    ) -> Result<IssuedCredentials, GuestChannelError> {
        self.issue_with(manager, authorization, target, IssueOptions::default())
    }

    /// Like [`GuestCredentialIssuer::issue`], and with `options.egress` also
    /// issues a guest egress certificate (into the bundle) and the matching
    /// [`EgressGrant`] for the proxy. Without it the guest has no proxy
    /// credential at all.
    ///
    /// # Errors
    ///
    /// The errors of [`GuestCredentialIssuer::issue`].
    pub fn issue_with<S: StateStore, M: Clock>(
        &self,
        manager: &LeaseManager<S, M>,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
        options: IssueOptions,
    ) -> Result<IssuedCredentials, GuestChannelError> {
        let egress = options.egress.then_some(Egress {
            proxy: None,
            previous: None,
        });
        self.issue_inner(manager, authorization, target, egress)
    }

    /// Issues credentials with egress through the proxy at `proxy`, which
    /// the bundle names for the guest's forwarder (ADR-059).
    ///
    /// A lease keeps one interception authority across its renewals: pass
    /// the grant this lease was last issued as `previous`, and the new grant
    /// and bundle keep its authority, so a guest still holding the earlier
    /// bundle trusts the new grant's leaves. The authority lives until the
    /// issuing authority expires, and only this lease's grants hold its key.
    ///
    /// # Errors
    ///
    /// `Forbidden` when `previous` is another lease's grant, and the errors
    /// of [`GuestCredentialIssuer::issue`].
    pub fn issue_egress<S: StateStore, M: Clock>(
        &self,
        manager: &LeaseManager<S, M>,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
        proxy: SocketAddr,
        previous: Option<&EgressGrant>,
    ) -> Result<IssuedCredentials, GuestChannelError> {
        let egress = Egress {
            proxy: Some(proxy),
            previous,
        };
        self.issue_inner(manager, authorization, target, Some(egress))
    }

    fn issue_inner<S: StateStore, M: Clock>(
        &self,
        manager: &LeaseManager<S, M>,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
        egress: Option<Egress<'_>>,
    ) -> Result<IssuedCredentials, GuestChannelError> {
        let now = self
            .clock
            .now_unix_ms()
            .map_err(|_error| GuestChannelError::internal())?;
        let authorization_expiry = match authorization.credential_expires_at_unix_ms() {
            Some(expires_at) if expires_at > now => expires_at,
            Some(_) | None => return Err(GuestChannelError::expired()),
        };
        let lease = manager
            .active_lease(authorization, target)
            .map_err(|error| match error.code() {
                ManagerErrorCode::ExpiredAuthorization => GuestChannelError::expired(),
                ManagerErrorCode::NotFound | ManagerErrorCode::StaleLease => {
                    GuestChannelError::forbidden()
                }
                _ => GuestChannelError::unavailable(),
            })?;
        let not_after_ms = lease
            .expires_at_unix_ms
            .min(authorization_expiry)
            .min(now.saturating_add(MAX_CREDENTIAL_LIFETIME_MS));
        let now_seconds = now / 1_000;
        let not_after_seconds = not_after_ms / 1_000;
        if not_after_seconds <= now_seconds
            || not_after_seconds > self.authority_not_after_unix_seconds
        {
            return Err(GuestChannelError::expired());
        }

        let binding = GuestBinding::new(authorization, target);
        let (guest_certificate, guest_key) = self.leaf(
            binding.name(),
            ExtendedKeyUsagePurpose::ServerAuth,
            now_seconds,
            not_after_seconds,
        )?;
        let (manager_certificate, manager_key) = self.leaf(
            binding.name(),
            ExtendedKeyUsagePurpose::ClientAuth,
            now_seconds,
            not_after_seconds,
        )?;
        let mut guest = GuestBundle::new(
            &binding,
            not_after_seconds,
            guest_certificate.pem(),
            guest_key.serialize_pem(),
            self.authority_certificate_pem.clone(),
        );
        let egress = match egress {
            Some(egress) => {
                let name = binding.egress_name();
                let interception = match egress.previous {
                    // The name is derived from the owner and the lease, so
                    // only this lease's own grant carries it.
                    Some(previous) if previous.name == name => Arc::clone(&previous.interception),
                    Some(_) => return Err(GuestChannelError::forbidden()),
                    None => Arc::new(crate::egress::InterceptionAuthority::generate(
                        now_seconds,
                        self.authority_not_after_unix_seconds,
                    )?),
                };
                let (certificate, key) = self.leaf(
                    &name,
                    ExtendedKeyUsagePurpose::ClientAuth,
                    now_seconds,
                    not_after_seconds,
                )?;
                guest.set_egress(
                    certificate.pem(),
                    key.serialize_pem(),
                    interception.certificate_pem.clone(),
                    egress.proxy,
                );
                Some(EgressGrant {
                    name,
                    authorization: authorization.clone(),
                    target: target.clone(),
                    not_after_unix_seconds: not_after_seconds,
                    interception,
                })
            }
            None => None,
        };
        Ok(IssuedCredentials {
            guest,
            egress,
            manager: ManagerCredential {
                binding,
                not_after_unix_seconds: not_after_seconds,
                certificate: manager_certificate.der().clone(),
                private_key: PrivatePkcs8KeyDer::from(manager_key.serialize_der()),
                authority_certificate: self.authority_certificate.clone(),
            },
        })
    }

    /// Issues the egress proxy's server certificate, valid for at most
    /// [`MAX_CREDENTIAL_LIFETIME_MS`]. Reissue to rotate.
    ///
    /// # Errors
    ///
    /// Returns `Expired` when the authority has expired, and sanitized
    /// internal errors.
    pub fn issue_proxy_identity(&self) -> Result<ProxyIdentity, GuestChannelError> {
        let now_seconds = self
            .clock
            .now_unix_ms()
            .map_err(|_error| GuestChannelError::internal())?
            / 1_000;
        let not_after_seconds = now_seconds
            .saturating_add(MAX_CREDENTIAL_LIFETIME_MS / 1_000)
            .min(self.authority_not_after_unix_seconds);
        if not_after_seconds <= now_seconds {
            return Err(GuestChannelError::expired());
        }
        let (certificate, key) = self.leaf(
            PROXY_SERVER_NAME,
            ExtendedKeyUsagePurpose::ServerAuth,
            now_seconds,
            not_after_seconds,
        )?;
        Ok(ProxyIdentity {
            certificate: certificate.der().clone(),
            private_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            authority: self.authority_certificate.clone(),
            not_after_unix_seconds: not_after_seconds,
        })
    }

    fn leaf(
        &self,
        name: &str,
        usage: ExtendedKeyUsagePurpose,
        not_before_seconds: u64,
        not_after_seconds: u64,
    ) -> Result<(rcgen::Certificate, KeyPair), GuestChannelError> {
        let key =
            tahiti_tls::generate_key_pair().map_err(|_error| GuestChannelError::internal())?;
        let mut params = CertificateParams::new(vec![name.to_owned()])
            .map_err(|_error| GuestChannelError::internal())?;
        params
            .distinguished_name
            .push(DnType::CommonName, "Tahiti guest channel");
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![usage];
        params.use_authority_key_identifier_extension = true;
        params.not_before = timestamp(not_before_seconds)?;
        params.not_after = timestamp(not_after_seconds)?;
        let certificate = params
            .signed_by(&key, &self.authority)
            .map_err(|_error| GuestChannelError::internal())?;
        Ok((certificate, key))
    }
}

impl<C> fmt::Debug for GuestCredentialIssuer<C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("GuestCredentialIssuer { redacted: true }")
    }
}

fn timestamp(unix_seconds: u64) -> Result<OffsetDateTime, GuestChannelError> {
    let seconds = i64::try_from(unix_seconds).map_err(|_error| GuestChannelError::internal())?;
    OffsetDateTime::from_unix_timestamp(seconds).map_err(|_error| GuestChannelError::internal())
}

/// What an issuance with egress adds: the proxy the bundle names, and the
/// lease's earlier grant, whose interception authority it keeps.
#[derive(Clone, Copy)]
struct Egress<'a> {
    proxy: Option<SocketAddr>,
    previous: Option<&'a EgressGrant>,
}

/// Matched credentials produced by one issuance.
pub struct IssuedCredentials {
    guest: GuestBundle,
    egress: Option<EgressGrant>,
    manager: ManagerCredential,
}

impl IssuedCredentials {
    /// The proxy grant, present only when egress was issued. Register it with
    /// the egress proxy.
    #[must_use]
    pub const fn egress_grant(&self) -> Option<&EgressGrant> {
        self.egress.as_ref()
    }

    /// Splits the guest bundle (for delivery) from the manager-held credential.
    #[must_use]
    pub fn into_parts(self) -> (GuestBundle, ManagerCredential) {
        (self.guest, self.manager)
    }
}

impl fmt::Debug for IssuedCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("IssuedCredentials { redacted: true }")
    }
}

/// Manager-held client credential for exactly one guest binding.
pub struct ManagerCredential {
    pub(crate) binding: GuestBinding,
    pub(crate) not_after_unix_seconds: u64,
    pub(crate) certificate: CertificateDer<'static>,
    pub(crate) private_key: PrivatePkcs8KeyDer<'static>,
    pub(crate) authority_certificate: CertificateDer<'static>,
}

impl ManagerCredential {
    #[must_use]
    pub const fn not_after_unix_seconds(&self) -> u64 {
        self.not_after_unix_seconds
    }

    /// The manager's client certificate and key, for its own TLS stacks.
    #[must_use]
    pub fn client_identity(&self) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        (
            self.certificate.clone(),
            PrivateKeyDer::Pkcs8(self.private_key.clone_key()),
        )
    }
}

impl fmt::Debug for ManagerCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ManagerCredential { redacted: true }")
    }
}
