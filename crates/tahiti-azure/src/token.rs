use std::{
    fmt,
    future::Future,
    io::Read,
    path::{Component, Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{
    HeaderValue, Method, Request, StatusCode,
    header::{CONTENT_TYPE, HOST},
};
use http_body_util::Full;
use rustls_pki_types::CertificateDer;
use serde::Deserialize;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::{AzureError, AzureErrorKind, endpoint::Origin, https};

/// The scope of a token for Azure Blob Storage.
pub const STORAGE_SCOPE: &str = "https://storage.azure.com/.default";
/// The Entra authority when `AZURE_AUTHORITY_HOST` is not set.
pub const DEFAULT_AUTHORITY: &str = "https://login.microsoftonline.com";
/// The largest access token, or federated token file, accepted.
pub const MAX_TOKEN_BYTES: usize = 16_384;
const MAX_TOKEN_RESPONSE_BYTES: usize = 65_536;
const MIN_TOKEN_LIFETIME: Duration = Duration::from_secs(60);
const MAX_TOKEN_LIFETIME: Duration = Duration::from_hours(24);
const REFRESH_MARGIN: Duration = Duration::from_secs(300);
const TOKEN_TIMEOUT: Duration = Duration::from_secs(30);

/// A bearer token. It is never displayed, and its memory is cleared when
/// dropped.
#[derive(Clone)]
pub struct AccessToken(Zeroizing<String>);

impl AccessToken {
    /// # Errors
    ///
    /// Returns a malformed error for an empty token, one over
    /// [`MAX_TOKEN_BYTES`], or one with a byte outside visible ASCII.
    pub fn new(token: &str) -> Result<Self, AzureError> {
        if visible_ascii(token) {
            Ok(Self(Zeroizing::new(token.to_owned())))
        } else {
            Err(AzureError::malformed())
        }
    }

    /// The `Authorization` header value, marked sensitive.
    ///
    /// # Errors
    ///
    /// Returns a malformed error when the token is not a header value.
    pub fn authorization(&self) -> Result<HeaderValue, AzureError> {
        let mut value = HeaderValue::from_str(&format!("Bearer {}", self.0.as_str()))
            .map_err(|_error| AzureError::malformed())?;
        value.set_sensitive(true);
        Ok(value)
    }

    /// The token itself, for a request that carries it outside the
    /// `Authorization` header, such as a token exchange. Never log it.
    #[must_use]
    pub fn secret(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccessToken { redacted: true }")
    }
}

pub type TokenFuture<'a> =
    Pin<Box<dyn Future<Output = Result<AccessToken, AzureError>> + Send + 'a>>;

/// Supplies bearer tokens for one scope.
pub trait TokenSource: Send + Sync {
    /// Returns a token valid for at least the next request.
    ///
    /// # Errors
    ///
    /// Returns `Unauthenticated` when the identity is refused, and any other
    /// kind when no token could be obtained. Never a token in the error.
    fn token(&self) -> TokenFuture<'_>;
}

/// The workload identity a federated token file proves to Entra ID: the
/// projected service-account token that AKS workload identity mounts.
#[derive(Clone)]
pub struct WorkloadIdentityConfig {
    /// The Entra tenant, a GUID.
    pub tenant_id: String,
    /// The application (client) ID of the federated identity, a GUID.
    pub client_id: String,
    /// The absolute path of the federated token file. It is read again on
    /// every refresh, so a rotated token is picked up.
    pub token_file: PathBuf,
    /// The Entra authority, an HTTPS origin.
    pub authority: String,
}

impl WorkloadIdentityConfig {
    /// Reads `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`,
    /// `AZURE_FEDERATED_TOKEN_FILE`, and the optional `AZURE_AUTHORITY_HOST`,
    /// the variables the AKS workload identity webhook sets.
    ///
    /// # Errors
    ///
    /// Returns a configuration error when a required variable is missing.
    pub fn from_env() -> Result<Self, AzureError> {
        let required =
            |name: &str| std::env::var(name).map_err(|_missing| AzureError::configuration());
        Ok(Self {
            tenant_id: required("AZURE_TENANT_ID")?,
            client_id: required("AZURE_CLIENT_ID")?,
            token_file: PathBuf::from(required("AZURE_FEDERATED_TOKEN_FILE")?),
            authority: std::env::var("AZURE_AUTHORITY_HOST")
                .unwrap_or_else(|_missing| DEFAULT_AUTHORITY.to_owned()),
        })
    }
}

impl fmt::Debug for WorkloadIdentityConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WorkloadIdentityConfig")
            .field("tenant_id", &self.tenant_id)
            .field("client_id", &self.client_id)
            .field("authority", &self.authority)
            .finish_non_exhaustive()
    }
}

/// Exchanges the federated token for an Entra access token, and caches it
/// until [`REFRESH_MARGIN`] before it expires. One refresh runs at a time.
pub struct WorkloadIdentity {
    origin: Origin,
    path: String,
    form_prefix: String,
    token_file: PathBuf,
    tls: Arc<rustls::ClientConfig>,
    cached: Mutex<Option<(AccessToken, Instant)>>,
}

impl WorkloadIdentity {
    /// A credential for `scope`, trusting only `roots` for the authority.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for a tenant or client ID that is not a
    /// GUID, a relative or non-normal token file path, a non-HTTPS
    /// authority, an invalid scope, or no usable root.
    pub fn new(
        config: &WorkloadIdentityConfig,
        scope: &str,
        roots: &[CertificateDer<'static>],
    ) -> Result<Self, AzureError> {
        let absolute = config.token_file.is_absolute()
            && config
                .token_file
                .components()
                .all(|component| matches!(component, Component::RootDir | Component::Normal(_)));
        if !guid(&config.tenant_id)
            || !guid(&config.client_id)
            || !absolute
            || !scope.starts_with("https://")
            || !visible_ascii(scope)
        {
            return Err(AzureError::configuration());
        }
        Ok(Self {
            origin: Origin::parse(&config.authority)?,
            path: format!("/{}/oauth2/v2.0/token", config.tenant_id),
            form_prefix: format!(
                "client_id={}&scope={}&grant_type=client_credentials\
                 &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
                 &client_assertion=",
                form_encode(&config.client_id),
                form_encode(scope)
            ),
            token_file: config.token_file.clone(),
            tls: https::tls_config(roots)?,
            cached: Mutex::new(None),
        })
    }

    async fn refresh(&self) -> Result<(AccessToken, Instant), AzureError> {
        let assertion = read_federated_token(&self.token_file)?;
        let mut body = Zeroizing::new(self.form_prefix.clone());
        body.push_str(&Zeroizing::new(form_encode(&assertion)));
        let request = Request::builder()
            .method(Method::POST)
            .uri(self.path.as_str())
            .header(HOST, self.origin.authority.as_str())
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from(body.as_bytes().to_vec())))
            .map_err(|_error| AzureError::configuration())?;
        let started = Instant::now();
        let (parts, body) = https::exchange(
            &self.origin,
            &self.tls,
            request,
            MAX_TOKEN_RESPONSE_BYTES,
            TOKEN_TIMEOUT,
        )
        .await?;
        match parts.status {
            StatusCode::OK => {}
            StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Err(AzureError::of(AzureErrorKind::Unauthenticated));
            }
            _other => return Err(AzureError::unavailable()),
        }
        let response: TokenResponse =
            serde_json::from_slice(&body).map_err(|_error| AzureError::malformed())?;
        let lifetime = Duration::from_secs(response.expires_in);
        if !response.token_type.eq_ignore_ascii_case("bearer")
            || !(MIN_TOKEN_LIFETIME..=MAX_TOKEN_LIFETIME).contains(&lifetime)
        {
            return Err(AzureError::malformed());
        }
        let token = AccessToken::new(&response.access_token)?;
        let usable = lifetime.saturating_sub(REFRESH_MARGIN.min(lifetime / 2));
        Ok((token, started + usable))
    }
}

impl TokenSource for WorkloadIdentity {
    fn token(&self) -> TokenFuture<'_> {
        Box::pin(async move {
            let mut cached = self.cached.lock().await;
            if let Some((token, refresh_at)) = cached.as_ref()
                && Instant::now() < *refresh_at
            {
                return Ok(token.clone());
            }
            *cached = None;
            let (token, refresh_at) = self.refresh().await?;
            *cached = Some((token.clone(), refresh_at));
            Ok(token)
        })
    }
}

impl fmt::Debug for WorkloadIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WorkloadIdentity")
            .field("authority", &self.origin.authority)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    token_type: String,
    expires_in: u64,
    access_token: Zeroizing<String>,
}

fn read_federated_token(path: &Path) -> Result<Zeroizing<String>, AzureError> {
    let unauthenticated = |_error| AzureError::of(AzureErrorKind::Unauthenticated);
    let file = std::fs::File::open(path).map_err(unauthenticated)?;
    let mut token = Zeroizing::new(String::new());
    file.take(MAX_TOKEN_BYTES as u64 + 1)
        .read_to_string(&mut token)
        .map_err(unauthenticated)?;
    let trimmed = Zeroizing::new(token.trim().to_owned());
    if visible_ascii(&trimmed) {
        Ok(trimmed)
    } else {
        Err(AzureError::of(AzureErrorKind::Unauthenticated))
    }
}

fn visible_ascii(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TOKEN_BYTES
        && value.bytes().all(|byte| byte.is_ascii_graphic())
}

/// A GUID in its 8-4-4-4-12 hexadecimal form.
fn guid(value: &str) -> bool {
    let groups: Vec<&str> = value.split('-').collect();
    groups.len() == 5
        && groups.iter().zip([8, 4, 4, 4, 12]).all(|(group, length)| {
            group.len() == length && group.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

/// `application/x-www-form-urlencoded` for one value: every byte but the
/// unreserved set is percent-encoded.
fn form_encode(value: &str) -> String {
    use std::fmt::Write as _;
    value.bytes().fold(String::new(), |mut encoded, byte| {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            let _written = write!(encoded, "%{byte:02X}");
        }
        encoded
    })
}
