//! Workload identity from the verified mutual-TLS client certificate.
//!
//! The TLS handshake has already proven the chain to the configured client
//! CA. The principal is the certificate's single SPIFFE URI SAN, and the
//! trusted binding for that principal supplies tenant, workspace, and run
//! (ADR-003). Nothing in the request can name or change them.

use std::collections::{HashMap, HashSet};

use rustls_pki_types::CertificateDer;
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use x509_parser::{extensions::GeneralName, prelude::FromDer, x509::X509Version};

use crate::{
    ServiceError, ServiceErrorKind,
    config::{ConfigError, MAX_IDENTITIES},
};

/// The trusted principal-to-workspace bindings.
pub struct IdentityPolicy {
    bindings: HashMap<String, IdentityBinding>,
    /// Principals whose bindings carry egress rules (ADR-059).
    egress: HashSet<String>,
}

impl std::fmt::Debug for IdentityPolicy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("IdentityPolicy { redacted: true }")
    }
}

impl IdentityPolicy {
    /// # Errors
    ///
    /// Returns [`ConfigError`] for an empty, oversized, or duplicate policy.
    pub fn new(bindings: Vec<IdentityBinding>) -> Result<Self, ConfigError> {
        if bindings.is_empty() || bindings.len() > MAX_IDENTITIES {
            return Err(ConfigError);
        }
        let mut map = HashMap::with_capacity(bindings.len());
        for binding in bindings {
            let principal = binding.context().principal().to_owned();
            if map.insert(principal, binding).is_some() {
                return Err(ConfigError);
            }
        }
        Ok(Self {
            bindings: map,
            egress: HashSet::new(),
        })
    }

    /// Marks the principals whose bindings carry egress rules. Only their
    /// sandboxes may ask for `network.egress`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] for a principal no binding names.
    pub fn with_egress<'a>(
        mut self,
        principals: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, ConfigError> {
        for principal in principals {
            if !self.bindings.contains_key(principal) {
                return Err(ConfigError);
            }
            self.egress.insert(principal.to_owned());
        }
        Ok(self)
    }

    /// Whether a workload binding names `principal`.
    pub(crate) fn binds(&self, principal: &str) -> bool {
        self.bindings.contains_key(principal)
    }

    /// Whether the caller's binding carries egress rules.
    #[must_use]
    pub fn allows_egress(&self, authorization: &AuthorizationContext) -> bool {
        self.egress.contains(authorization.principal())
    }

    /// Derives the caller's authorization from its verified certificate
    /// chain, bounded by the certificate's expiry.
    ///
    /// # Errors
    ///
    /// `MissingCredential` without a certificate, `InvalidIdentity` for a
    /// certificate without exactly one SPIFFE URI or for an unbound
    /// principal, and `ExpiredIdentity` once the certificate has expired.
    pub fn authorize(
        &self,
        chain: Option<&[CertificateDer<'_>]>,
        now_unix_ms: u64,
    ) -> Result<AuthorizationContext, ServiceError> {
        let leaf = chain
            .and_then(<[CertificateDer<'_>]>::first)
            .ok_or(ServiceError::new(ServiceErrorKind::MissingCredential))?;
        let (principal, not_after_unix_ms) = principal(leaf)?;
        if not_after_unix_ms <= now_unix_ms {
            return Err(ServiceError::new(ServiceErrorKind::ExpiredIdentity));
        }
        let binding = self.bindings.get(&principal).ok_or(invalid_identity())?;
        binding
            .bind_verified_credential(not_after_unix_ms)
            .map_err(|_error| invalid_identity())
    }
}

const fn invalid_identity() -> ServiceError {
    ServiceError::new(ServiceErrorKind::InvalidIdentity)
}

/// The leaf's only SPIFFE URI SAN and its expiry in Unix milliseconds.
pub(crate) fn principal(leaf: &CertificateDer<'_>) -> Result<(String, u64), ServiceError> {
    let (rest, certificate) = x509_parser::certificate::X509Certificate::from_der(leaf.as_ref())
        .map_err(|_error| invalid_identity())?;
    if !rest.is_empty() || certificate.version() != X509Version::V3 {
        return Err(invalid_identity());
    }
    let names = certificate
        .subject_alternative_name()
        .map_err(|_error| invalid_identity())?
        .ok_or(invalid_identity())?;
    let mut uris = names
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => Some(*uri),
            _ => None,
        });
    let uri = uris.next().ok_or(invalid_identity())?;
    if uris.next().is_some() || !uri.starts_with("spiffe://") {
        // Two workload names in one certificate is ambiguous identity.
        return Err(invalid_identity());
    }
    let not_after = u64::try_from(certificate.validity().not_after.timestamp())
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000))
        .ok_or(invalid_identity())?;
    Ok((uri.to_owned(), not_after))
}
