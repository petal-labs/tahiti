use std::{
    collections::BTreeMap,
    fmt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{
    HeaderValue, Method, Request, StatusCode,
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HOST, USER_AGENT},
};
use http_body_util::Full;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tahiti_azure::{AzureErrorKind, BlockingRuntime, HttpsClient, KeyVaultClient};
use tahiti_broker::{
    BrokerCancellationToken, MAX_OAUTH_TOKEN_LIFETIME_MS, OAuthAccessToken, OAuthTokenError,
    OAuthTokenLifecycle, OAuthTokenResolver,
};
use tahiti_credentials::CredentialReference;
use zeroize::Zeroizing;

use crate::{AppCredential, GitHubCatalog, GitHubError, time::parse_rfc3339_utc};

/// The connector name every GitHub credential serves.
pub const GITHUB_CONNECTOR: &str = "github";
/// The REST API version every request names.
pub const GITHUB_API_VERSION: &str = "2022-11-28";
/// The deadline of one GitHub call.
pub const GITHUB_TIMEOUT: Duration = Duration::from_secs(30);
/// How long an App JWT is valid; GitHub allows at most ten minutes.
const JWT_LIFETIME_S: u64 = 540;
/// How far an App JWT's issue time is set back, for clock skew.
const JWT_SKEW_S: u64 = 60;
const MAX_TOKEN_RESPONSE_BYTES: usize = 65_536;
const MAX_TOKEN_BYTES: usize = 4_096;
/// A token is reported expiring this long before GitHub would expire it.
const EXPIRY_MARGIN_MS: u64 = 30_000;

pub(crate) fn github_request(
    api: &HttpsClient,
    method: Method,
    path: &str,
    bearer: &str,
    body: Vec<u8>,
) -> Result<Request<Full<Bytes>>, GitHubError> {
    let mut authorization = HeaderValue::from_str(&format!("Bearer {bearer}"))
        .map_err(|_error| GitHubError::configuration())?;
    authorization.set_sensitive(true);
    Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, api.authority())
        .header(AUTHORIZATION, authorization)
        .header(ACCEPT, "application/vnd.github+json")
        .header("x-github-api-version", GITHUB_API_VERSION)
        .header(USER_AGENT, "tahiti-broker")
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .map_err(|_error| GitHubError::configuration())
}

/// Resolves a broker credential to a GitHub App installation token. The
/// App's private key is a Key Vault key: each call signs a short App JWT
/// through Key Vault, and exchanges it for an installation token narrowed
/// to the credential's repositories and permissions. Nothing secret is
/// stored, cached, or written back.
pub struct GitHubAppTokenResolver {
    catalog: GitHubCatalog,
    vault: KeyVaultClient,
    api: HttpsClient,
    runtime: BlockingRuntime,
}

impl GitHubAppTokenResolver {
    /// # Errors
    ///
    /// Returns a configuration error when `vault` or `api` is not the
    /// catalog's, or when the runtime cannot start.
    pub fn new(
        catalog: GitHubCatalog,
        vault: KeyVaultClient,
        api: HttpsClient,
    ) -> Result<Self, GitHubError> {
        if vault.vault() != catalog.vault()
            || format!("https://{}", api.authority()) != catalog.api()
        {
            return Err(GitHubError::configuration());
        }
        Ok(Self {
            catalog,
            vault,
            api,
            runtime: BlockingRuntime::new("tahiti-github-tokens")
                .map_err(|_error| GitHubError::configuration())?,
        })
    }
}

impl OAuthTokenResolver for GitHubAppTokenResolver {
    fn resolve(
        &self,
        credential: &CredentialReference,
        connector: &str,
        cancellation: &BrokerCancellationToken,
    ) -> Result<OAuthAccessToken, OAuthTokenError> {
        if connector != GITHUB_CONNECTOR || cancellation.is_cancelled() {
            return Err(OAuthTokenError::unavailable());
        }
        let app = self
            .catalog
            .credential(credential.as_str())
            .ok_or_else(OAuthTokenError::unavailable)?
            .clone();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_error| OAuthTokenError::unavailable())?
            .as_millis();
        let now_ms = u64::try_from(now_ms).map_err(|_error| OAuthTokenError::unavailable())?;
        let (vault, api) = (self.vault.clone(), self.api.clone());
        let (token, expires_at_ms) = self
            .runtime
            .run(async move {
                installation_token(&vault, &api, &app, now_ms)
                    .await
                    .map_err(GitHubError::into_azure)
            })
            .map_err(|error| match error.kind() {
                AzureErrorKind::Unauthenticated | AzureErrorKind::Configuration => {
                    OAuthTokenError::unavailable()
                }
                _other => OAuthTokenError::refresh_failed(),
            })?;
        // The broker caps a token's life on its own clock, so stay a margin
        // inside the cap rather than exactly at it.
        let expires = expires_at_ms
            .min(now_ms + MAX_OAUTH_TOKEN_LIFETIME_MS)
            .saturating_sub(EXPIRY_MARGIN_MS);
        OAuthAccessToken::new(token.to_string(), expires, OAuthTokenLifecycle::Issued)
    }
}

impl fmt::Debug for GitHubAppTokenResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GitHubAppTokenResolver")
            .field("catalog", &self.catalog)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct TokenAnswer {
    token: Zeroizing<String>,
    expires_at: String,
    #[serde(default)]
    permissions: BTreeMap<String, String>,
}

/// The App JWT's signing input, `base64url(header).base64url(claims)`.
fn jwt_signing_input(app_id: u64, now_s: u64) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "iat": now_s - JWT_SKEW_S,
            "exp": now_s + JWT_LIFETIME_S,
            "iss": app_id,
        })
        .to_string(),
    );
    format!("{header}.{claims}")
}

async fn installation_token(
    vault: &KeyVaultClient,
    api: &HttpsClient,
    app: &AppCredential,
    now_ms: u64,
) -> Result<(Zeroizing<String>, u64), GitHubError> {
    let input = jwt_signing_input(app.app_id, now_ms / 1_000);
    let digest: [u8; 32] = Sha256::digest(input.as_bytes()).into();
    let signature = vault
        .sign_rs256(&app.key, &digest)
        .await
        .map_err(GitHubError::from_azure)?;
    let jwt = Zeroizing::new(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)));
    let body = serde_json::to_vec(&serde_json::json!({
        "repositories": app.repositories,
        "permissions": app.permissions,
    }))
    .map_err(|_error| GitHubError::configuration())?;
    let request = github_request(
        api,
        Method::POST,
        &format!("/app/installations/{}/access_tokens", app.installation_id),
        &jwt,
        body,
    )?;
    let (parts, answer) = api
        .send(request, MAX_TOKEN_RESPONSE_BYTES, GITHUB_TIMEOUT)
        .await
        .map_err(GitHubError::from_azure)?;
    match parts.status {
        StatusCode::CREATED => {}
        StatusCode::UNAUTHORIZED
        | StatusCode::FORBIDDEN
        | StatusCode::NOT_FOUND
        | StatusCode::UNPROCESSABLE_ENTITY => return Err(GitHubError::unauthenticated()),
        _other => return Err(GitHubError::unavailable()),
    }
    let answer: TokenAnswer =
        serde_json::from_slice(&answer).map_err(|_error| GitHubError::malformed())?;
    let expires_at = parse_rfc3339_utc(&answer.expires_at).ok_or_else(GitHubError::malformed)?;
    let token_valid = answer.token.len() >= 16
        && answer.token.len() <= MAX_TOKEN_BYTES
        && answer.token.bytes().all(|byte| byte.is_ascii_graphic());
    let narrowed = narrowed(&answer.permissions, &app.permissions);
    if !token_valid || !narrowed || expires_at <= now_ms {
        return Err(GitHubError::malformed());
    }
    Ok((answer.token, expires_at))
}

/// Whether GitHub granted exactly the requested permissions. GitHub grants
/// every App `metadata: read`, so that alone may be added; anything broader
/// is refused.
fn narrowed(granted: &BTreeMap<String, String>, requested: &BTreeMap<String, String>) -> bool {
    requested
        .iter()
        .all(|(permission, level)| granted.get(permission) == Some(level))
        && granted.iter().all(|(permission, level)| {
            requested.get(permission) == Some(level)
                || (permission == "metadata" && level == "read")
        })
}
