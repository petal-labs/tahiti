use std::fmt;

use http::Uri;
use rustls_pki_types::ServerName;

use crate::AzureError;

const MAX_BLOB_NAME_BYTES: usize = 256;

/// An HTTPS origin: no credentials, path, or query.
#[derive(Clone, Debug)]
pub(crate) struct Origin {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) server_name: ServerName<'static>,
    /// The `Host` header value.
    pub(crate) authority: String,
}

impl Origin {
    pub(crate) fn parse(url: &str) -> Result<Self, AzureError> {
        let uri: Uri = url.parse().map_err(|_error| AzureError::configuration())?;
        let authority = uri.authority().ok_or_else(AzureError::configuration)?;
        let origin_only = uri.path_and_query().is_none_or(|path| path.as_str() == "/");
        if uri.scheme_str() != Some("https")
            || authority.as_str().contains('@')
            || authority.host().is_empty()
            || !origin_only
        {
            return Err(AzureError::configuration());
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let server_name =
            ServerName::try_from(host.clone()).map_err(|_error| AzureError::configuration())?;
        Ok(Self {
            port: authority.port_u16().unwrap_or(443),
            authority: authority.as_str().to_owned(),
            host,
            server_name,
        })
    }
}

/// A container name as Azure Storage defines it: 3 to 63 lowercase letters,
/// digits, and single hyphens, starting and ending with a letter or digit.
pub(crate) fn validate_container(name: &str) -> Result<(), AzureError> {
    let bytes = name.as_bytes();
    let valid = (3..=63).contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && !name.contains("--");
    valid.then_some(()).ok_or_else(AzureError::configuration)
}

/// A blob name: 1 to 256 bytes of lowercase letters, digits, `-`, `_`, `.`,
/// and `/` between non-empty segments other than `.` and `..`. The bound
/// alphabet needs no URL encoding.
#[derive(Clone, Eq, PartialEq)]
pub struct BlobName(String);

impl BlobName {
    /// # Errors
    ///
    /// Returns a configuration error for a name outside the bound alphabet
    /// or length, or with an empty, `.`, or `..` segment.
    pub fn new(name: &str) -> Result<Self, AzureError> {
        let alphabet = name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_./".contains(&byte)
        });
        let segments = name
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..");
        if name.is_empty() || name.len() > MAX_BLOB_NAME_BYTES || !alphabet || !segments {
            return Err(AzureError::configuration());
        }
        Ok(Self(name.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for BlobName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("BlobName").field(&self.0).finish()
    }
}
