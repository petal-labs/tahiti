use std::{fmt, net::SocketAddr, sync::Arc, time::Duration};

use http::Uri;
use tahiti_azure::{AzureError, AzureErrorKind, TokenSource};

/// The Entra scope of a token that Azure Container Registry exchanges for
/// a registry token.
pub const ACR_SCOPE: &str = "https://containerregistry.azure.net/.default";
/// The artifact type of a referrer holding one attestation, and the media
/// type of its single layer: a DSSE envelope.
pub const DSSE_ARTIFACT_TYPE: &str = "application/vnd.dsse.envelope.v1+json";
/// The deadline of one registry or blob request.
pub const OCI_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest one request may be given.
pub const MAX_OCI_TIMEOUT: Duration = Duration::from_secs(60);
/// The deadline of one whole fetch, token exchange included.
pub const DEFAULT_OCI_DEADLINE: Duration = Duration::from_secs(30);
/// The longest one whole fetch may be given.
pub const MAX_OCI_DEADLINE: Duration = Duration::from_secs(120);
/// The most hosts a blob download may be redirected to.
pub const MAX_BLOB_HOSTS: usize = 16;

fn configuration() -> AzureError {
    AzureError::of(AzureErrorKind::Configuration)
}

/// Which registry an [`OciAttestationSource`](crate::OciAttestationSource)
/// reads, and how.
#[derive(Clone)]
pub struct OciConfig {
    pub(crate) registry: String,
    pub(crate) host: String,
    pub(crate) entra: Arc<dyn TokenSource>,
    pub(crate) blob_hosts: Vec<String>,
    pub(crate) resolutions: Vec<(String, SocketAddr)>,
    pub(crate) timeout: Duration,
    pub(crate) deadline: Duration,
}

impl OciConfig {
    /// Reads attestations from the Azure Container Registry at `registry`,
    /// an HTTPS origin such as `https://tahiti.azurecr.io`, exchanging
    /// Entra tokens from `entra` (for [`ACR_SCOPE`]) for pull tokens.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for a registry that is not a lowercase
    /// HTTPS origin without credentials, path, or query.
    pub fn new(registry: &str, entra: Arc<dyn TokenSource>) -> Result<Self, AzureError> {
        let uri: Uri = registry.parse().map_err(|_error| configuration())?;
        let origin_only = uri.path_and_query().is_none_or(|path| path.as_str() == "/");
        let authority = uri.authority().ok_or_else(configuration)?;
        if uri.scheme_str() != Some("https")
            || authority.as_str().contains('@')
            || !valid_host(authority.host())
            || !origin_only
        {
            return Err(configuration());
        }
        Ok(Self {
            registry: authority.as_str().to_owned(),
            host: authority.host().to_owned(),
            entra,
            blob_hosts: Vec::new(),
            resolutions: Vec::new(),
            timeout: OCI_TIMEOUT,
            deadline: DEFAULT_OCI_DEADLINE,
        })
    }

    /// Follows a blob download's redirect only to these hosts: an exact
    /// host, or a suffix starting with `.` such as `.blob.core.windows.net`.
    /// The registry's credential is never sent there. Without any, a
    /// redirected download fails.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for more than [`MAX_BLOB_HOSTS`]
    /// entries, a duplicate, or an entry that is not a lowercase DNS name
    /// (a suffix needs at least two labels).
    pub fn with_blob_hosts(mut self, hosts: &[&str]) -> Result<Self, AzureError> {
        if hosts.len() > MAX_BLOB_HOSTS {
            return Err(configuration());
        }
        let mut accepted = Vec::with_capacity(hosts.len());
        for host in hosts {
            let valid = match host.strip_prefix('.') {
                Some(suffix) => suffix.contains('.') && valid_host(suffix),
                None => valid_host(host),
            };
            if !valid || accepted.iter().any(|seen| seen == host) {
                return Err(configuration());
            }
            accepted.push((*host).to_owned());
        }
        self.blob_hosts = accepted;
        Ok(self)
    }

    /// Connects to `address` whenever `host` is reached, the registry or a
    /// blob host, instead of resolving it. Certificates are still verified
    /// for `host`, so this pins where a connection goes and never weakens
    /// whom it trusts.
    #[must_use]
    pub fn with_resolution(mut self, host: &str, address: SocketAddr) -> Self {
        self.resolutions.retain(|(known, _address)| known != host);
        self.resolutions.push((host.to_owned(), address));
        self
    }

    /// Bounds each request by `timeout` instead of [`OCI_TIMEOUT`].
    ///
    /// # Errors
    ///
    /// Returns a configuration error for zero or more than
    /// [`MAX_OCI_TIMEOUT`].
    pub fn with_timeout(mut self, timeout: Duration) -> Result<Self, AzureError> {
        if timeout.is_zero() || timeout > MAX_OCI_TIMEOUT {
            return Err(configuration());
        }
        self.timeout = timeout;
        Ok(self)
    }

    /// Bounds each whole fetch by `deadline` instead of
    /// [`DEFAULT_OCI_DEADLINE`].
    ///
    /// # Errors
    ///
    /// Returns a configuration error for zero or more than
    /// [`MAX_OCI_DEADLINE`].
    pub fn with_deadline(mut self, deadline: Duration) -> Result<Self, AzureError> {
        if deadline.is_zero() || deadline > MAX_OCI_DEADLINE {
            return Err(configuration());
        }
        self.deadline = deadline;
        Ok(self)
    }

    pub(crate) fn resolution(&self, host: &str) -> Option<SocketAddr> {
        self.resolutions
            .iter()
            .find(|(known, _address)| known == host)
            .map(|(_host, address)| *address)
    }

    pub(crate) fn blob_host_allowed(&self, host: &str) -> bool {
        self.blob_hosts
            .iter()
            .any(|allowed| match allowed.strip_prefix('.') {
                Some(_suffix) => host.len() > allowed.len() && host.ends_with(allowed.as_str()),
                None => host == allowed,
            })
    }
}

impl fmt::Debug for OciConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OciConfig")
            .field("registry", &self.registry)
            .field("blob_hosts", &self.blob_hosts)
            .field("timeout", &self.timeout)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

/// A lowercase DNS name: labels of letters, digits, and inner hyphens.
pub(crate) fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}
