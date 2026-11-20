use std::{fmt, time::Duration};

use http::{Method, StatusCode};
use serde::Deserialize;
use tahiti_azure::{AzureErrorKind, BlockingRuntime, HttpsClient};
use tahiti_broker::{
    BrokerCancellationToken, BrokerConnector, ConnectorError, ConnectorInvocation, ConnectorOutput,
    OAuthAccessToken,
};
use zeroize::Zeroizing;

use crate::{
    GitHubError,
    catalog::name,
    resolver::{GITHUB_CONNECTOR, GITHUB_TIMEOUT, github_request},
};

/// The one action this connector performs.
pub const ISSUES_CREATE: &str = "issues.create";
/// Bounds on an issue's approved input.
pub const MAX_TITLE_BYTES: usize = 256;
pub const MAX_LABELS: usize = 10;
pub const MAX_LABEL_BYTES: usize = 50;
const MAX_ISSUE_RESPONSE_BYTES: usize = 1 << 20;

/// Creates GitHub issues with the approved input, exactly once or not at
/// all. A failure before the request is sent is retry-safe; once it may
/// have reached GitHub, the outcome is unknown and nothing retries it.
pub struct GitHubConnector {
    api: HttpsClient,
    origin: String,
    timeout: Duration,
    runtime: BlockingRuntime,
}

impl GitHubConnector {
    /// # Errors
    ///
    /// Returns a configuration error when the runtime cannot start.
    pub fn new(api: HttpsClient) -> Result<Self, GitHubError> {
        Ok(Self {
            origin: format!("https://{}", api.authority()),
            api,
            timeout: GITHUB_TIMEOUT,
            runtime: BlockingRuntime::new("tahiti-github-connector")
                .map_err(|_error| GitHubError::configuration())?,
        })
    }

    /// Replaces the deadline of each issue request.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

/// An issue's approved input: a title, optional comma-separated labels,
/// and the body. Any other argument is refused, so nothing approved is
/// silently dropped.
struct Issue {
    owner: String,
    repository: String,
    title: Zeroizing<String>,
    labels: Vec<String>,
    body: Zeroizing<String>,
}

fn issue(invocation: &ConnectorInvocation) -> Result<Issue, ConnectorError> {
    let (owner, repository) = invocation
        .resource()
        .strip_prefix("repository:")
        .and_then(|path| path.split_once('/'))
        .ok_or_else(ConnectorError::rejected)?;
    if invocation
        .argument_names()
        .any(|argument| argument != "title" && argument != "labels")
    {
        return Err(ConnectorError::rejected());
    }
    let title = invocation
        .argument("title")
        .filter(|title| !title.trim().is_empty() && title.len() <= MAX_TITLE_BYTES)
        .ok_or_else(ConnectorError::rejected)?;
    let labels: Vec<String> = invocation
        .argument("labels")
        .map_or_else(Vec::new, |labels| {
            labels
                .split(',')
                .map(|label| label.trim().to_owned())
                .collect()
        });
    if labels.len() > MAX_LABELS
        || labels
            .iter()
            .any(|label| label.is_empty() || label.len() > MAX_LABEL_BYTES)
    {
        return Err(ConnectorError::rejected());
    }
    let body = std::str::from_utf8(invocation.body()).map_err(rejected)?;
    Ok(Issue {
        owner: name(owner).map_err(rejected)?,
        repository: name(repository).map_err(rejected)?,
        title: Zeroizing::new(title.to_owned()),
        labels,
        body: Zeroizing::new(body.to_owned()),
    })
}

fn rejected<E>(_error: E) -> ConnectorError {
    ConnectorError::rejected()
}

#[derive(Deserialize)]
struct Created {
    number: u64,
    html_url: String,
}

/// Where an issue creation ended.
enum Outcome {
    Created(Created),
    /// Nothing was sent.
    Unavailable,
    /// GitHub refused the request: nothing was created.
    Rejected,
    /// It may have been created.
    Unknown,
    /// It was created, but the answer is unusable.
    Malformed,
}

async fn create(
    api: HttpsClient,
    issue: Issue,
    token: Zeroizing<String>,
    timeout: Duration,
) -> Outcome {
    let Ok(body) = serde_json::to_vec(&serde_json::json!({
        "title": issue.title.as_str(),
        "body": issue.body.as_str(),
        "labels": issue.labels,
    })) else {
        return Outcome::Rejected;
    };
    let body = Zeroizing::new(body);
    let Ok(request) = github_request(
        &api,
        Method::POST,
        &format!("/repos/{}/{}/issues", issue.owner, issue.repository),
        &token,
        body.to_vec(),
    ) else {
        return Outcome::Rejected;
    };
    let (parts, answer) = match api.send(request, MAX_ISSUE_RESPONSE_BYTES, timeout).await {
        Ok(response) => response,
        Err(error) if error.kind() == AzureErrorKind::Unavailable => return Outcome::Unavailable,
        Err(_sent) => return Outcome::Unknown,
    };
    match parts.status {
        StatusCode::CREATED => {
            serde_json::from_slice(&answer).map_or(Outcome::Malformed, Outcome::Created)
        }
        // GitHub validated and refused the request.
        StatusCode::BAD_REQUEST
        | StatusCode::UNAUTHORIZED
        | StatusCode::FORBIDDEN
        | StatusCode::NOT_FOUND
        | StatusCode::GONE
        | StatusCode::UNPROCESSABLE_ENTITY => Outcome::Rejected,
        // A server error or rate limit after the request arrived: it may
        // have been created.
        _other => Outcome::Unknown,
    }
}

impl BrokerConnector for GitHubConnector {
    fn name(&self) -> &'static str {
        GITHUB_CONNECTOR
    }

    fn execute(
        &self,
        invocation: &ConnectorInvocation,
        token: &OAuthAccessToken,
        cancellation: &BrokerCancellationToken,
    ) -> Result<ConnectorOutput, ConnectorError> {
        if invocation.action() != ISSUES_CREATE || invocation.destination() != self.origin {
            return Err(ConnectorError::rejected());
        }
        let issue = issue(invocation)?;
        if cancellation.is_cancelled() {
            return Err(ConnectorError::unavailable());
        }
        let (api, timeout) = (self.api.clone(), self.timeout);
        let bearer = Zeroizing::new(token.expose_to_connector().to_owned());
        let outcome = self
            .runtime
            .run(async move { Ok(create(api, issue, bearer, timeout).await) })
            .unwrap_or(Outcome::Unknown);
        match outcome {
            Outcome::Created(created) => ConnectorOutput::try_new([
                ("status", "created".to_owned()),
                ("number", created.number.to_string()),
                ("url", created.html_url),
            ]),
            Outcome::Unavailable => Err(ConnectorError::unavailable()),
            Outcome::Rejected => Err(ConnectorError::rejected()),
            Outcome::Unknown => Err(ConnectorError::outcome_unknown()),
            Outcome::Malformed => Err(ConnectorError::invalid_response()),
        }
    }
}

impl fmt::Debug for GitHubConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GitHubConnector")
            .field("api", &self.origin)
            .finish_non_exhaustive()
    }
}
