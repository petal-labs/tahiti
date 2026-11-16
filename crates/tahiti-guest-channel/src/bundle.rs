use std::{fmt, fs::File, io::Read, path::Path};

use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use tahiti_protocol::{ProtocolVersion, Validate};

use crate::{GuestBinding, GuestChannelError};

/// Maximum encoded guest credential bundle size.
pub const MAX_BUNDLE_BYTES: usize = 16_384;

/// Credential material delivered to exactly one guest.
///
/// The closed schema can represent only the guest's own leaf certificate and
/// key plus the public issuing CA certificate. It has no field for the CA key,
/// workload tokens, manager credentials, or control-plane endpoints.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GuestBundle {
    version: ProtocolVersion,
    binding: String,
    not_after_unix_seconds: u64,
    certificate_pem: String,
    private_key_pem: String,
    ca_certificate_pem: String,
}

pub(crate) struct ParsedBundle {
    pub binding: GuestBinding,
    pub not_after_unix_seconds: u64,
    pub certificate: CertificateDer<'static>,
    pub private_key: PrivateKeyDer<'static>,
    pub ca_certificate: CertificateDer<'static>,
}

impl GuestBundle {
    pub(crate) fn new(
        binding: &GuestBinding,
        not_after_unix_seconds: u64,
        certificate_pem: String,
        private_key_pem: String,
        ca_certificate_pem: String,
    ) -> Self {
        Self {
            version: ProtocolVersion::current(),
            binding: binding.name().to_owned(),
            not_after_unix_seconds,
            certificate_pem,
            private_key_pem,
            ca_certificate_pem,
        }
    }

    /// Decodes and validates a bundle from bounded JSON.
    ///
    /// # Errors
    ///
    /// Rejects oversized input, unknown fields, unsupported versions, malformed
    /// bindings, and certificate material that is not bound to the binding.
    pub fn from_json(bytes: &[u8]) -> Result<Self, GuestChannelError> {
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err(GuestChannelError::invalid_bundle());
        }
        let bundle: Self =
            serde_json::from_slice(bytes).map_err(|_error| GuestChannelError::invalid_bundle())?;
        bundle.parse()?;
        Ok(bundle)
    }

    /// Encodes the bundle for delivery to its guest.
    ///
    /// # Errors
    ///
    /// Returns a sanitized internal error when encoding fails.
    pub fn to_json(&self) -> Result<Vec<u8>, GuestChannelError> {
        serde_json::to_vec(self).map_err(|_error| GuestChannelError::internal())
    }

    /// Loads an owner-only bundle file.
    ///
    /// # Errors
    ///
    /// Rejects missing, non-regular, oversized, group- or world-accessible, and
    /// invalid bundle files without revealing the path.
    pub fn load(path: &Path) -> Result<Self, GuestChannelError> {
        let file = File::open(path).map_err(|_error| GuestChannelError::invalid_bundle())?;
        let metadata = file
            .metadata()
            .map_err(|_error| GuestChannelError::invalid_bundle())?;
        if !metadata.is_file() || metadata.len() > MAX_BUNDLE_BYTES as u64 {
            return Err(GuestChannelError::invalid_bundle());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(GuestChannelError::invalid_bundle());
            }
        }
        let mut bytes = Vec::new();
        file.take(MAX_BUNDLE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_error| GuestChannelError::invalid_bundle())?;
        Self::from_json(&bytes)
    }

    #[must_use]
    pub fn binding_name(&self) -> &str {
        &self.binding
    }

    #[must_use]
    pub const fn not_after_unix_seconds(&self) -> u64 {
        self.not_after_unix_seconds
    }

    pub(crate) fn parse(&self) -> Result<ParsedBundle, GuestChannelError> {
        self.version
            .validate()
            .map_err(|_error| GuestChannelError::invalid_bundle())?;
        let binding = GuestBinding::parse(&self.binding)?;
        if self.not_after_unix_seconds == 0 {
            return Err(GuestChannelError::invalid_bundle());
        }
        let certificate = single_certificate(&self.certificate_pem)?;
        let ca_certificate = single_certificate(&self.ca_certificate_pem)?;
        let private_key = PrivateKeyDer::from_pem_slice(self.private_key_pem.as_bytes())
            .map_err(|_error| GuestChannelError::invalid_bundle())?;
        let leaf = webpki::EndEntityCert::try_from(&certificate)
            .map_err(|_error| GuestChannelError::invalid_bundle())?;
        leaf.verify_is_valid_for_subject_name(
            &binding
                .server_name()
                .map_err(|_error| GuestChannelError::invalid_bundle())?,
        )
        .map_err(|_error| GuestChannelError::invalid_bundle())?;
        Ok(ParsedBundle {
            binding,
            not_after_unix_seconds: self.not_after_unix_seconds,
            certificate,
            private_key,
            ca_certificate,
        })
    }
}

fn single_certificate(pem: &str) -> Result<CertificateDer<'static>, GuestChannelError> {
    let mut certificates = CertificateDer::pem_slice_iter(pem.as_bytes());
    let certificate = certificates
        .next()
        .ok_or_else(GuestChannelError::invalid_bundle)?
        .map_err(|_error| GuestChannelError::invalid_bundle())?;
    if certificates.next().is_some() {
        return Err(GuestChannelError::invalid_bundle());
    }
    Ok(certificate)
}

impl fmt::Debug for GuestBundle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("GuestBundle { redacted: true }")
    }
}
