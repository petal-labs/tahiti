use std::{fmt, fs::File, io::Read, net::SocketAddr, path::Path};

use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use serde::{Deserialize, Serialize};
use tahiti_protocol::{ProtocolVersion, Validate};

use crate::{EgressIdentity, GuestBinding, GuestChannelError};

/// Maximum encoded guest credential bundle size, shared with `tahiti-driver-k8s` (#220).
pub const MAX_BUNDLE_BYTES: usize = tahiti_tls::MAX_GUEST_BUNDLE_BYTES;

/// Credential material delivered to exactly one guest.
///
/// The closed schema can represent only the guest's own leaf certificate and
/// key plus the public issuing CA certificate, and, when egress was granted,
/// the guest's egress certificate and key, its interception authority's
/// certificate, and the egress proxy's address. It has no field for a CA
/// key, workload tokens, manager credentials, or control-plane endpoints.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GuestBundle {
    version: ProtocolVersion,
    binding: String,
    not_after_unix_seconds: u64,
    certificate_pem: String,
    private_key_pem: String,
    ca_certificate_pem: String,
    /// Present only when the manager granted egress (ADR-019).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    egress_certificate_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    egress_private_key_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    egress_interception_ca_pem: Option<String>,
    /// Where the guest's forwarder reaches the egress proxy (ADR-059).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    egress_proxy: Option<String>,
}

pub(crate) struct ParsedBundle {
    pub binding: GuestBinding,
    pub not_after_unix_seconds: u64,
    pub certificate: CertificateDer<'static>,
    pub private_key: PrivateKeyDer<'static>,
    pub ca_certificate: CertificateDer<'static>,
    pub egress: Option<EgressIdentity>,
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
            egress_certificate_pem: None,
            egress_private_key_pem: None,
            egress_interception_ca_pem: None,
            egress_proxy: None,
        }
    }

    pub(crate) fn set_egress(
        &mut self,
        certificate_pem: String,
        private_key_pem: String,
        interception_ca_pem: String,
        proxy: Option<SocketAddr>,
    ) {
        self.egress_certificate_pem = Some(certificate_pem);
        self.egress_private_key_pem = Some(private_key_pem);
        self.egress_interception_ca_pem = Some(interception_ca_pem);
        self.egress_proxy = proxy.map(|address| address.to_string());
    }

    /// The guest's egress proxy client identity, when egress was granted.
    #[must_use]
    pub fn egress_identity(&self) -> Option<EgressIdentity> {
        self.parse().ok()?.egress
    }

    /// The egress proxy's address, when egress was granted through one.
    #[must_use]
    pub fn egress_proxy(&self) -> Option<SocketAddr> {
        self.egress_identity()?.proxy()
    }

    /// The PEM certificate of the guest's interception authority, which its
    /// tools trust for destinations reached through the proxy (ADR-021).
    #[must_use]
    pub fn egress_interception_authority_pem(&self) -> Option<&str> {
        self.egress_interception_ca_pem.as_deref()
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
            use std::os::unix::fs::MetadataExt;
            if !readable_only_by_guest(
                metadata.mode(),
                metadata.uid(),
                metadata.gid(),
                rustix::process::geteuid().as_raw(),
                rustix::process::getegid().as_raw(),
            ) {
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
        let proxy = self
            .egress_proxy
            .as_deref()
            .map(|address| {
                address
                    .parse::<SocketAddr>()
                    .map_err(|_error| GuestChannelError::invalid_bundle())
            })
            .transpose()?;
        let egress = match (
            &self.egress_certificate_pem,
            &self.egress_private_key_pem,
            &self.egress_interception_ca_pem,
        ) {
            (None, None, None) if proxy.is_none() => None,
            (Some(certificate_pem), Some(private_key_pem), Some(interception_pem)) => {
                let name = binding.egress_name();
                let certificate = single_certificate(certificate_pem)?;
                let server_name = ServerName::try_from(name.clone())
                    .map_err(|_error| GuestChannelError::invalid_bundle())?;
                webpki::EndEntityCert::try_from(&certificate)
                    .and_then(|leaf| leaf.verify_is_valid_for_subject_name(&server_name))
                    .map_err(|_error| GuestChannelError::invalid_bundle())?;
                Some(EgressIdentity {
                    name,
                    certificate,
                    private_key: PrivateKeyDer::from_pem_slice(private_key_pem.as_bytes())
                        .map_err(|_error| GuestChannelError::invalid_bundle())?,
                    authority: ca_certificate.clone(),
                    interception_authority: single_certificate(interception_pem)?,
                    proxy,
                })
            }
            _ => return Err(GuestChannelError::invalid_bundle()),
        };
        Ok(ParsedBundle {
            binding,
            not_after_unix_seconds: self.not_after_unix_seconds,
            certificate,
            private_key,
            ca_certificate,
            egress,
        })
    }
}

/// True only for a bundle file no one but the guest can read and no one but
/// its owner can write: either the guest's own owner-only file, or a
/// read-only file owned by root and group-owned by the guest's own group, as
/// the kubelet writes a secret volume for a pod whose `fsGroup` is the
/// guest's group (ADR-058). Set-ID, sticky, and execute bits are refused.
pub(crate) const fn readable_only_by_guest(
    mode: u32,
    owner: u32,
    group: u32,
    guest_user: u32,
    guest_group: u32,
) -> bool {
    let permissions = mode & 0o7777;
    if owner == guest_user {
        permissions & 0o7177 == 0
    } else {
        owner == 0 && group == guest_group && permissions & !0o440 == 0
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
