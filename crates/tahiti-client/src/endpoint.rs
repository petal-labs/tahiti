use http::Uri;
use rustls_pki_types::ServerName;

use crate::ClientError;

/// The server's HTTPS origin: no credentials, path, or query.
#[derive(Clone, Debug)]
pub(crate) struct Endpoint {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) server_name: ServerName<'static>,
    /// The `Host` header value.
    pub(crate) authority: String,
}

impl Endpoint {
    pub(crate) fn parse(base_url: &str) -> Result<Self, ClientError> {
        let uri: Uri = base_url
            .parse()
            .map_err(|_error| ClientError::invalid_request())?;
        let authority = uri.authority().ok_or_else(ClientError::invalid_request)?;
        let origin_only = uri.path_and_query().is_none_or(|path| path.as_str() == "/");
        if uri.scheme_str() != Some("https")
            || authority.as_str().contains('@')
            || authority.host().is_empty()
            || !origin_only
        {
            return Err(ClientError::invalid_request());
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let server_name =
            ServerName::try_from(host.clone()).map_err(|_error| ClientError::invalid_request())?;
        Ok(Self {
            port: authority.port_u16().unwrap_or(443),
            authority: authority.as_str().to_owned(),
            host,
            server_name,
        })
    }
}
