//! An in-process GitHub API over real TLS, for tests and the recovery
//! suite. It verifies each App JWT against the fake Key Vault's signature,
//! issues installation tokens narrowed to what was asked, and creates
//! issues only for a token that covers the repository.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header::AUTHORIZATION};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use rustls_pki_types::CertificateDer;
use sha2::{Digest as _, Sha256};
use tahiti_azure::testing::{Server, fake_signature};

/// One App installation the fake knows.
#[derive(Clone, Debug)]
pub struct FakeInstallation {
    pub app_id: u64,
    pub key: String,
    pub key_version: String,
}

/// A fault the fake injects until cleared.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum GitHubFault {
    #[default]
    None,
    /// The token endpoint answers `503`.
    TokenUnavailable,
    /// The token endpoint answers `401`.
    TokenRefused,
    /// The token grants more than was asked.
    TokenBroader,
    /// The token answer is not JSON.
    TokenMalformed,
    /// Issue creation answers `422`; nothing is created.
    IssueRejected,
    /// The issue is created, then the answer is `502`.
    IssueServerErrorAfterCreate,
    /// Issue creation never answers.
    IssueStall,
}

/// An issue the fake created.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreatedIssue {
    pub owner: String,
    pub repository: String,
    pub title: String,
    pub body: String,
    pub labels: Vec<String>,
}

struct Token {
    repositories: Vec<String>,
    expires_at_s: u64,
}

#[derive(Default)]
struct State {
    installations: BTreeMap<u64, FakeInstallation>,
    owner: String,
    tokens: BTreeMap<String, Token>,
    issues: Vec<CreatedIssue>,
    fault: GitHubFault,
    token_requests: usize,
    issue_requests: usize,
    next: u64,
}

/// A GitHub API over TLS on a loopback port.
pub struct FakeGitHub {
    server: Server,
    state: Arc<Mutex<State>>,
}

impl FakeGitHub {
    /// A GitHub whose installations all belong to `owner`.
    #[must_use]
    pub fn start(owner: &str) -> Self {
        let state = Arc::new(Mutex::new(State {
            owner: owner.to_owned(),
            ..State::default()
        }));
        let handler = Arc::clone(&state);
        let server = Server::start_as("api.github.test", move |request| {
            let state = Arc::clone(&handler);
            Box::pin(async move { serve(&state, request).await })
        });
        Self { server, state }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub fn url(&self) -> String {
        self.server.url()
    }

    #[must_use]
    pub fn root(&self) -> CertificateDer<'static> {
        self.server.root()
    }

    /// The loopback address that serves [`FakeGitHub::url`].
    #[must_use]
    pub const fn address(&self) -> std::net::SocketAddr {
        self.server.address()
    }

    pub fn add_installation(&self, id: u64, installation: FakeInstallation) {
        self.lock().installations.insert(id, installation);
    }

    pub fn set_fault(&self, fault: GitHubFault) {
        self.lock().fault = fault;
    }

    #[must_use]
    pub fn issues(&self) -> Vec<CreatedIssue> {
        self.lock().issues.clone()
    }

    /// Token requests, and issue requests, received.
    #[must_use]
    pub fn requests(&self) -> (usize, usize) {
        let state = self.lock();
        (state.token_requests, state.issue_requests)
    }

    /// Every token issued so far, for checking none leaked.
    #[must_use]
    pub fn issued_tokens(&self) -> Vec<String> {
        self.lock().tokens.keys().cloned().collect()
    }
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn answer(status: StatusCode, body: &serde_json::Value) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body.to_string())));
    *response.status_mut() = status;
    response
}

fn refuse(status: StatusCode) -> Response<Full<Bytes>> {
    answer(status, &serde_json::json!({ "message": "refused" }))
}

fn bearer(request: &Request<Incoming>) -> Option<String> {
    request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value: &HeaderValue| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::to_owned)
}

async fn serve(state: &Mutex<State>, request: Request<Incoming>) -> Response<Full<Bytes>> {
    let required = |name: &str, value: &str| {
        request.headers().get(name).map(HeaderValue::as_bytes) == Some(value.as_bytes())
    };
    if !required("x-github-api-version", "2022-11-28")
        || !required("accept", "application/vnd.github+json")
        || request.headers().get("user-agent").is_none()
        || request.method() != Method::POST
    {
        return refuse(StatusCode::BAD_REQUEST);
    }
    let path = request.uri().path().to_owned();
    let token = bearer(&request);
    let Ok(body) = Limited::new(request.into_body(), 1 << 20).collect().await else {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE);
    };
    let body: serde_json::Value = serde_json::from_slice(&body.to_bytes()).unwrap_or_default();
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match segments.as_slice() {
        ["app", "installations", id, "access_tokens"] => {
            installation_token(state, id, token.as_deref(), &body)
        }
        ["repos", owner, repository, "issues"] => {
            let fault = state.lock().unwrap_or_else(PoisonError::into_inner).fault;
            if fault == GitHubFault::IssueStall {
                tokio::time::sleep(Duration::from_secs(3_600)).await;
            }
            create_issue(state, owner, repository, token.as_deref(), &body)
        }
        _ => refuse(StatusCode::NOT_FOUND),
    }
}

/// Verifies an App JWT: `RS256`, issued by `app_id`, valid now for at most
/// ten minutes, and signed by the installation's Key Vault key.
fn verify_jwt(jwt: &str, installation: &FakeInstallation) -> bool {
    let parts: Vec<&str> = jwt.split('.').collect();
    let [header, claims, signature] = parts.as_slice() else {
        return false;
    };
    let decode = |part: &str| {
        URL_SAFE_NO_PAD
            .decode(part)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
    };
    let (Some(header), Some(claims)) = (decode(header), decode(claims)) else {
        return false;
    };
    let digest = Sha256::digest(format!("{}.{}", parts[0], parts[1]).as_bytes());
    let expected = fake_signature(&installation.key, &installation.key_version, &digest);
    let now = now_s();
    let (iat, exp) = (claims["iat"].as_u64(), claims["exp"].as_u64());
    header["alg"] == "RS256"
        && claims["iss"].as_u64() == Some(installation.app_id)
        && iat.is_some_and(|iat| iat <= now)
        && exp.is_some_and(|exp| exp > now)
        && iat.zip(exp).is_some_and(|(iat, exp)| exp - iat <= 600)
        && URL_SAFE_NO_PAD.decode(signature).ok() == Some(expected)
}

fn installation_token(
    state: &Mutex<State>,
    id: &str,
    jwt: Option<&str>,
    body: &serde_json::Value,
) -> Response<Full<Bytes>> {
    let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
    state.token_requests += 1;
    match state.fault {
        GitHubFault::TokenUnavailable => return refuse(StatusCode::SERVICE_UNAVAILABLE),
        GitHubFault::TokenRefused => return refuse(StatusCode::UNAUTHORIZED),
        GitHubFault::TokenMalformed => {
            return answer(StatusCode::CREATED, &serde_json::json!("not a token"));
        }
        _other => {}
    }
    let installation = id
        .parse::<u64>()
        .ok()
        .and_then(|id| state.installations.get(&id))
        .cloned();
    let (Some(installation), Some(jwt)) = (installation, jwt) else {
        return refuse(StatusCode::NOT_FOUND);
    };
    if !verify_jwt(jwt, &installation) {
        return refuse(StatusCode::UNAUTHORIZED);
    }
    let repositories: Vec<String> =
        body["repositories"]
            .as_array()
            .map_or_else(Vec::new, |names| {
                names
                    .iter()
                    .filter_map(|name| name.as_str().map(str::to_owned))
                    .collect()
            });
    let mut permissions = body["permissions"].clone();
    permissions["metadata"] = "read".into();
    if state.fault == GitHubFault::TokenBroader {
        permissions["administration"] = "write".into();
    }
    state.next += 1;
    let token = format!("ghs_fake{:032}", state.next);
    let expires_at_s = now_s() + 3_600;
    state.tokens.insert(
        token.clone(),
        Token {
            repositories,
            expires_at_s,
        },
    );
    answer(
        StatusCode::CREATED,
        &serde_json::json!({
            "token": token,
            "expires_at": rfc3339(expires_at_s),
            "permissions": permissions,
            "repository_selection": "selected",
        }),
    )
}

fn create_issue(
    state: &Mutex<State>,
    owner: &str,
    repository: &str,
    token: Option<&str>,
    body: &serde_json::Value,
) -> Response<Full<Bytes>> {
    let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
    state.issue_requests += 1;
    let covered = token
        .and_then(|token| state.tokens.get(token))
        .is_some_and(|token| {
            token.expires_at_s > now_s() && token.repositories.iter().any(|name| name == repository)
        });
    if !covered || owner != state.owner {
        return refuse(StatusCode::NOT_FOUND);
    }
    if state.fault == GitHubFault::IssueRejected {
        return refuse(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let Some(title) = body["title"].as_str() else {
        return refuse(StatusCode::UNPROCESSABLE_ENTITY);
    };
    state.issues.push(CreatedIssue {
        owner: owner.to_owned(),
        repository: repository.to_owned(),
        title: title.to_owned(),
        body: body["body"].as_str().unwrap_or_default().to_owned(),
        labels: body["labels"].as_array().map_or_else(Vec::new, |labels| {
            labels
                .iter()
                .filter_map(|label| label.as_str().map(str::to_owned))
                .collect()
        }),
    });
    let number = state.issues.len();
    if state.fault == GitHubFault::IssueServerErrorAfterCreate {
        return refuse(StatusCode::BAD_GATEWAY);
    }
    answer(
        StatusCode::CREATED,
        &serde_json::json!({
            "number": number,
            "html_url": format!("https://github.test/{owner}/{repository}/issues/{number}"),
        }),
    )
}

fn rfc3339(unix_s: u64) -> String {
    // Days to a civil date (Howard Hinnant's algorithm).
    let days = unix_s / 86_400;
    let seconds = unix_s % 86_400;
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3_600,
        seconds / 60 % 60,
        seconds % 60
    )
}
