use std::{fmt, future::Future, net::SocketAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{
    HeaderValue, Request, StatusCode,
    header::{ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST},
};
use http_body_util::Full;
use rustls_pki_types::CertificateDer;
use serde_json::{Value, json};
use tahiti_azure::{
    AccessToken, AzureError, AzureErrorKind, BlockingRuntime, HttpsClient, TokenSource,
};
use tahiti_broker::BrokerCancellationToken;
use tahiti_memory::{CortexCall, CortexError, CortexTransport, MAX_CORTEX_REPLY_BYTES};
use tokio::time::Instant;

use crate::sse::{Event, EventReader};

/// The MCP protocol revision the transport speaks: the one Cortex's
/// SSE transport serves.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
/// How long one call may take, from opening the stream to its reply.
pub const CORTEX_TIMEOUT: Duration = Duration::from_secs(30);
/// The largest single event the transport holds. A tool reply carries its
/// result twice, as text and as structured content, and JSON escaping can
/// double the text.
pub const MAX_CORTEX_EVENT_BYTES: usize = 4 * MAX_CORTEX_REPLY_BYTES + 65_536;
/// The most the transport reads from one event stream.
pub const MAX_CORTEX_STREAM_BYTES: usize = 2 * MAX_CORTEX_EVENT_BYTES;

/// The protocol revisions whose `tools/call` the transport understands.
const SUPPORTED_PROTOCOLS: [&str; 3] = [MCP_PROTOCOL_VERSION, "2025-03-26", "2025-06-18"];
/// Cortex's message for a conditional write that found another version.
const VERSION_CONFLICT: &str = "version conflict";
const MAX_ENDPOINT_BYTES: usize = 2_048;
const MAX_POST_RESPONSE_BYTES: usize = 65_536;
const INITIALIZE_ID: u64 = 1;
const CALL_ID: u64 = 2;
const CANCELLATION_POLL: Duration = Duration::from_millis(20);

/// Reaches Cortex's MCP server over its SSE transport, through an
/// authenticating TLS 1.3 proxy (ADR-053).
///
/// Every call is its own MCP session: it opens the event stream, initializes,
/// sends exactly one `tools/call` with the broker's arguments, reads its
/// reply, and closes the stream. Each request carries a bearer credential
/// from the token source; Cortex itself authenticates nothing, so the proxy
/// in front of it must.
pub struct CortexSseTransport {
    client: HttpsClient,
    origin: String,
    sse_path: String,
    tokens: Arc<dyn TokenSource>,
    timeout: Duration,
    runtime: BlockingRuntime,
}

impl CortexSseTransport {
    /// Reaches the SSE endpoint `endpoint`, such as
    /// `https://cortex.internal:9443/sse`, trusting only `roots`.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for an endpoint that is not HTTPS, has
    /// credentials, a query, a fragment, or an unsafe path, and when no root
    /// is usable.
    pub fn new(
        endpoint: &str,
        roots: &[CertificateDer<'static>],
        tokens: Arc<dyn TokenSource>,
    ) -> Result<Self, AzureError> {
        let rest = endpoint
            .strip_prefix("https://")
            .ok_or(AzureError::of(AzureErrorKind::Configuration))?;
        let split = rest
            .find('/')
            .ok_or(AzureError::of(AzureErrorKind::Configuration))?;
        let (authority, sse_path) = rest.split_at(split);
        if !safe_path(sse_path) || sse_path == "/" || sse_path.contains('?') {
            return Err(AzureError::of(AzureErrorKind::Configuration));
        }
        let origin = format!("https://{authority}");
        if roots.is_empty() {
            return Err(AzureError::of(AzureErrorKind::Configuration));
        }
        Ok(Self {
            client: HttpsClient::new(&origin, roots)?,
            origin,
            sse_path: sse_path.to_owned(),
            tokens,
            timeout: CORTEX_TIMEOUT,
            runtime: BlockingRuntime::new("tahiti-cortex")?,
        })
    }

    /// Connects to `address` instead of resolving the endpoint's host, while
    /// still verifying the certificate for the host.
    #[must_use]
    pub fn with_address(mut self, address: SocketAddr) -> Self {
        self.client = self.client.with_address(address);
        self
    }

    /// Bounds each call by `timeout` instead of [`CORTEX_TIMEOUT`].
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

/// A path of visible ASCII starting with one `/`, without a fragment or a
/// `.` or `..` segment.
fn safe_path(path: &str) -> bool {
    path.len() <= MAX_ENDPOINT_BYTES
        && path.starts_with('/')
        && !path.starts_with("//")
        && path.bytes().all(|byte| byte.is_ascii_graphic())
        && !path.contains('#')
        && path.split('?').next().is_some_and(|segments| {
            segments
                .split('/')
                .all(|segment| segment != "." && segment != "..")
        })
}

/// Whether the tool call has been sent, which decides how a failure is
/// classified.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Stage {
    Before,
    After,
}

impl Stage {
    const fn failed(self) -> CortexError {
        match self {
            Self::Before => CortexError::unavailable(),
            Self::After => CortexError::outcome_unknown(),
        }
    }
}

struct Session {
    client: HttpsClient,
    origin: String,
    sse_path: String,
    tokens: Arc<dyn TokenSource>,
    deadline: Instant,
    cancellation: BrokerCancellationToken,
}

impl Session {
    /// Awaits `work` until the deadline or a cancellation, either of which
    /// fails as `stage` decides; a cancellation after the call is reported
    /// as one.
    async fn bounded<T>(
        &self,
        stage: Stage,
        work: impl Future<Output = Result<T, CortexError>>,
    ) -> Result<T, CortexError> {
        let cancelled = async {
            while !self.cancellation.is_cancelled() {
                tokio::time::sleep(CANCELLATION_POLL).await;
            }
        };
        tokio::select! {
            biased;
            result = tokio::time::timeout_at(self.deadline, work) => {
                result.unwrap_or_else(|_elapsed| Err(stage.failed()))
            }
            () = cancelled => Err(match stage {
                Stage::Before => CortexError::unavailable(),
                Stage::After => CortexError::cancelled(),
            }),
        }
    }

    async fn run(self, tool: &'static str, arguments: Value) -> Result<Vec<u8>, CortexError> {
        let token = self
            .bounded(Stage::Before, async {
                self.tokens
                    .token()
                    .await
                    .map_err(|_error| CortexError::unavailable())
            })
            .await?;
        let mut events = self.bounded(Stage::Before, self.open(&token)).await?;
        let endpoint = self
            .bounded(Stage::Before, async {
                let event = events
                    .next()
                    .await
                    .map_err(|_error| CortexError::unavailable())?;
                self.endpoint(&event).ok_or_else(CortexError::unavailable)
            })
            .await?;

        let initialize = json!({
            "jsonrpc": "2.0",
            "id": INITIALIZE_ID,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "tahiti-memory", "version": env!("CARGO_PKG_VERSION")},
            },
        });
        self.bounded(
            Stage::Before,
            self.post(&endpoint, &token, &initialize, Stage::Before),
        )
        .await?;
        let initialized = self
            .bounded(
                Stage::Before,
                reply(&mut events, INITIALIZE_ID, Stage::Before),
            )
            .await?;
        let negotiated = initialized
            .get("result")
            .and_then(|result| result.get("protocolVersion"))
            .and_then(Value::as_str);
        if !negotiated.is_some_and(|version| SUPPORTED_PROTOCOLS.contains(&version)) {
            return Err(CortexError::unavailable());
        }
        let notification = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        self.bounded(
            Stage::Before,
            self.post(&endpoint, &token, &notification, Stage::Before),
        )
        .await?;

        if self.cancellation.is_cancelled() {
            return Err(CortexError::unavailable());
        }
        let call = json!({
            "jsonrpc": "2.0",
            "id": CALL_ID,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        });
        self.bounded(
            Stage::After,
            self.post(&endpoint, &token, &call, Stage::After),
        )
        .await?;
        let answer = self
            .bounded(Stage::After, reply(&mut events, CALL_ID, Stage::After))
            .await?;
        drop(events);
        result(&answer)
    }

    /// Opens the event stream.
    async fn open(&self, token: &AccessToken) -> Result<EventReader, CortexError> {
        let request = Request::get(self.sse_path.as_str())
            .header(HOST, self.client.authority())
            .header(AUTHORIZATION, authorization(token)?)
            .header(ACCEPT, "text/event-stream")
            .body(Full::new(Bytes::new()))
            .map_err(|_error| CortexError::unavailable())?;
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        // Opening a stream changes nothing in Cortex, so any failure here is
        // safe to retry.
        let (parts, stream) = self
            .client
            .open(request, remaining)
            .await
            .map_err(|_error| CortexError::unavailable())?;
        refused(parts.status, Stage::Before)?;
        let event_stream = parts
            .headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/event-stream"));
        if parts.status != StatusCode::OK || !event_stream {
            return Err(CortexError::unavailable());
        }
        Ok(EventReader::new(
            stream,
            MAX_CORTEX_EVENT_BYTES,
            MAX_CORTEX_STREAM_BYTES,
        ))
    }

    /// The message path the `endpoint` event names, on this origin only, so
    /// the credential is never sent elsewhere.
    fn endpoint(&self, event: &Event) -> Option<String> {
        if event.name != "endpoint" {
            return None;
        }
        let data = event.data.trim();
        let path = match data.strip_prefix(self.origin.as_str()) {
            Some(path) => path,
            None if data.starts_with('/') => data,
            None => return None,
        };
        safe_path(path).then(|| path.to_owned())
    }

    /// Posts one JSON-RPC message, which the server accepts and answers on
    /// the stream.
    async fn post(
        &self,
        endpoint: &str,
        token: &AccessToken,
        message: &Value,
        stage: Stage,
    ) -> Result<(), CortexError> {
        let body = serde_json::to_vec(message).map_err(|_error| CortexError::unavailable())?;
        let request = Request::post(endpoint)
            .header(HOST, self.client.authority())
            .header(AUTHORIZATION, authorization(token)?)
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_LENGTH, body.len())
            .body(Full::new(Bytes::from(body)))
            .map_err(|_error| CortexError::unavailable())?;
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        let (parts, _body) = match self
            .client
            .send(request, MAX_POST_RESPONSE_BYTES, remaining)
            .await
        {
            Ok(response) => response,
            Err(error) if error.kind() == AzureErrorKind::Unavailable => {
                return Err(CortexError::unavailable());
            }
            Err(_sent) => return Err(stage.failed()),
        };
        refused(parts.status, stage)?;
        match parts.status {
            StatusCode::ACCEPTED | StatusCode::OK => Ok(()),
            _other => Err(stage.failed()),
        }
    }
}

/// Classifies a status that refuses the request outright.
fn refused(status: StatusCode, stage: Stage) -> Result<(), CortexError> {
    match status {
        // The proxy refused the credential: retrying changes nothing.
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(CortexError::rejected()),
        // The server refused the message before handling it.
        StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND | StatusCode::PAYLOAD_TOO_LARGE
            if stage == Stage::After =>
        {
            Err(CortexError::rejected())
        }
        _other => Ok(()),
    }
}

fn authorization(token: &AccessToken) -> Result<HeaderValue, CortexError> {
    token
        .authorization()
        .map_err(|_error| CortexError::unavailable())
}

/// Reads events until the JSON-RPC response with `id`, ignoring the
/// server's pings, notifications, and anything else.
async fn reply(events: &mut EventReader, id: u64, stage: Stage) -> Result<Value, CortexError> {
    loop {
        let event = events.next().await.map_err(|_error| stage.failed())?;
        if event.name != "message" {
            continue;
        }
        let message: Value = serde_json::from_str(&event.data).map_err(|_error| stage.failed())?;
        let answers = message.get("id").and_then(Value::as_u64) == Some(id)
            && message.get("method").is_none();
        if answers {
            return Ok(message);
        }
    }
}

/// The tool's structured content, or how Cortex refused the call. Cortex's
/// messages are never passed on.
fn result(answer: &Value) -> Result<Vec<u8>, CortexError> {
    if answer.get("error").is_some() {
        return Err(CortexError::rejected());
    }
    let result = answer
        .get("result")
        .ok_or_else(CortexError::outcome_unknown)?;
    if result.get("isError").and_then(Value::as_bool) == Some(true) {
        let conflict = result
            .get("content")
            .and_then(Value::as_array)
            .and_then(|content| content.first())
            .and_then(|content| content.get("text"))
            .and_then(Value::as_str)
            == Some(VERSION_CONFLICT);
        return Err(if conflict {
            CortexError::conflict()
        } else {
            CortexError::rejected()
        });
    }
    match result.get("structuredContent") {
        Some(content @ Value::Object(_)) => {
            serde_json::to_vec(content).map_err(|_error| CortexError::outcome_unknown())
        }
        _other => Err(CortexError::outcome_unknown()),
    }
}

impl CortexTransport for CortexSseTransport {
    fn call(
        &self,
        call: &CortexCall,
        cancellation: &BrokerCancellationToken,
    ) -> Result<Vec<u8>, CortexError> {
        if cancellation.is_cancelled() {
            return Err(CortexError::unavailable());
        }
        let session = Session {
            client: self.client.clone(),
            origin: self.origin.clone(),
            sse_path: self.sse_path.clone(),
            tokens: Arc::clone(&self.tokens),
            deadline: Instant::now() + self.timeout,
            cancellation: cancellation.clone(),
        };
        let tool = call.tool();
        let arguments = Value::Object(call.arguments().clone());
        self.runtime
            .run(async move { Ok(session.run(tool, arguments).await) })
            .unwrap_or_else(|_stopped| Err(CortexError::outcome_unknown()))
    }
}

impl fmt::Debug for CortexSseTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CortexSseTransport")
            .field("origin", &self.origin)
            .field("sse_path", &self.sse_path)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}
