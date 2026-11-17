use std::fmt::{self, Write as _};

use rustls_pki_types::ServerName;
use sha2::{Digest, Sha256};
use tahiti_auth::AuthorizationContext;
use tahiti_manager::LeaseTarget;

use crate::GuestChannelError;

const DOMAIN_SEPARATOR: &[u8] = b"tahiti-guest-binding-v1";
const NAME_PREFIX: &str = "g-";
const NAME_SUFFIX: &str = ".guest.tahiti.internal";
const DIGEST_HEX_CHARS: usize = 32;

/// Sandbox-specific channel identity derived from trusted ownership.
///
/// The DNS name commits to tenant, workspace, run, sandbox, and lease without
/// disclosing them to the guest or to anyone observing the TLS handshake.
#[derive(Clone, Eq, PartialEq)]
pub struct GuestBinding {
    name: String,
}

impl GuestBinding {
    #[must_use]
    pub fn new(authorization: &AuthorizationContext, target: &LeaseTarget) -> Self {
        let mut digest = Sha256::new();
        digest.update(DOMAIN_SEPARATOR);
        for field in [
            authorization.tenant(),
            authorization.workspace(),
            authorization.run(),
            target.sandbox_id(),
            target.lease_id(),
        ] {
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field.as_bytes());
        }
        let mut name =
            String::with_capacity(NAME_PREFIX.len() + DIGEST_HEX_CHARS + NAME_SUFFIX.len());
        name.push_str(NAME_PREFIX);
        for byte in &digest.finalize()[..DIGEST_HEX_CHARS / 2] {
            let _infallible = write!(name, "{byte:02x}");
        }
        name.push_str(NAME_SUFFIX);
        Self { name }
    }

    pub(crate) fn parse(name: &str) -> Result<Self, GuestChannelError> {
        let digest = name
            .strip_prefix(NAME_PREFIX)
            .and_then(|rest| rest.strip_suffix(NAME_SUFFIX))
            .ok_or_else(GuestChannelError::invalid_bundle)?;
        let valid = digest.len() == DIGEST_HEX_CHARS
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if !valid {
            return Err(GuestChannelError::invalid_bundle());
        }
        Ok(Self {
            name: name.to_owned(),
        })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The distinct name of this binding's egress certificate. It never
    /// verifies as the channel binding name, and vice versa.
    #[must_use]
    pub fn egress_name(&self) -> String {
        let digest = &self.name[NAME_PREFIX.len()..self.name.len() - NAME_SUFFIX.len()];
        format!("{NAME_PREFIX}{digest}{}", crate::egress::EGRESS_NAME_SUFFIX)
    }

    pub(crate) fn server_name(&self) -> Result<ServerName<'static>, GuestChannelError> {
        ServerName::try_from(self.name.clone()).map_err(|_error| GuestChannelError::internal())
    }
}

impl fmt::Debug for GuestBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("GuestBinding { redacted: true }")
    }
}
