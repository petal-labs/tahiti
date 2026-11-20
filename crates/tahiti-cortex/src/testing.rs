//! An in-process Cortex MCP server, served over real TLS, for tests and the
//! recovery suite.
//!
//! It speaks MCP's SSE transport the way Cortex's does: a `GET` opens an
//! event stream whose first event names the message endpoint, each `POST`
//! is accepted with `202` and answered on the stream, and tool results carry
//! structured content. Like the proxy in front of Cortex, it refuses any
//! request without the bearer credential. Like Cortex, it isolates context
//! by the `namespace` argument it is given and authorizes nothing else.

use std::{
    collections::BTreeMap,
    convert::Infallible,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header::AUTHORIZATION};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::{Body, Frame, Incoming};
use rustls_pki_types::CertificateDer;
use serde_json::{Map, Value, json};
pub use tahiti_azure::testing::FixedToken;
use tahiti_azure::testing::{Server, StreamingBody};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

const HOST: &str = "cortex.test";
const KEEPALIVE: Duration = Duration::from_millis(50);
const FLOOD_CHUNK: usize = 65_536;
const FLOOD_CHUNKS: usize = 80;

/// A way for the fake to misbehave. It applies to every later call.
#[derive(Clone, Debug)]
pub enum CortexFault {
    /// The event stream is refused with `503`.
    RefuseStream,
    /// The stream is answered with `200` but is not an event stream.
    NotEventStream,
    /// The endpoint event names another origin.
    ForeignEndpoint,
    /// The first event names the message path, but is not an endpoint
    /// event.
    NoEndpoint,
    /// The stream sends a line longer than an event allows instead of an
    /// endpoint event.
    FloodBeforeEndpoint,
    /// `initialize` is refused with `500`.
    RefuseInitialize,
    /// `initialize` negotiates a protocol revision the transport lacks.
    UnsupportedProtocol,
    /// The tool call is refused with `400` before it is handled.
    RejectCall,
    /// The tool call fails with `500` before it runs.
    FailCall,
    /// The tool call runs, then fails with `500`.
    FailAfterApply,
    /// The tool call runs, then the stream closes before its reply.
    DropAfterCall,
    /// The tool call runs and is never answered.
    StallAfterCall,
    /// The tool call runs and an endless event of short `data` lines
    /// follows instead of its reply.
    Flood,
    /// The tool call runs and endless short comments follow instead of its
    /// reply.
    CommentFlood,
    /// The tool call runs and is answered with this event data.
    Reply(Vec<u8>),
    /// The tool call is answered with a tool error carrying this text.
    ToolError(String),
    /// Every reply is preceded by a comment, a server ping that reuses the
    /// call's ID, a notification, and an unrelated event.
    Chatter,
}

/// One JSON-RPC message the fake accepted.
#[derive(Clone, Debug)]
pub struct SeenMessage {
    pub method: String,
    pub tool: Option<String>,
    pub arguments: Option<Map<String, Value>>,
}

/// A namespace, an optional run, and a key: one context slot.
type Slot = (String, Option<String>, String);

struct State {
    credential: String,
    data: Mutex<BTreeMap<Slot, (Value, u64)>>,
    sessions: Mutex<BTreeMap<String, UnboundedSender<Bytes>>>,
    messages: Mutex<Vec<SeenMessage>>,
    fault: Mutex<Option<CortexFault>>,
    unauthorized: AtomicUsize,
    next_session: AtomicU64,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The fake Cortex server. Clones share one server, stopped when the last
/// is dropped.
#[derive(Clone)]
pub struct FakeCortex {
    server: Arc<Server>,
    state: Arc<State>,
}

impl FakeCortex {
    /// Serves Cortex at `https://cortex.test:<port>`, accepting only
    /// `Bearer <credential>`.
    ///
    /// # Panics
    ///
    /// Panics when the server cannot start.
    #[must_use]
    pub fn start(credential: &str) -> Self {
        let state = Arc::new(State {
            credential: format!("Bearer {credential}"),
            data: Mutex::default(),
            sessions: Mutex::default(),
            messages: Mutex::default(),
            fault: Mutex::default(),
            unauthorized: AtomicUsize::new(0),
            next_session: AtomicU64::new(1),
        });
        let shared = Arc::clone(&state);
        let server = Server::start_streaming_as(HOST, move |request| {
            let state = Arc::clone(&shared);
            Box::pin(async move { handle(&state, request).await })
        });
        Self {
            server: Arc::new(server),
            state,
        }
    }

    /// The SSE endpoint, `https://cortex.test:<port>/sse`.
    #[must_use]
    pub fn sse_url(&self) -> String {
        format!("{}/sse", self.server.url())
    }

    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.server.address()
    }

    #[must_use]
    pub fn root(&self) -> CertificateDer<'static> {
        self.server.root()
    }

    pub fn fail(&self, fault: CortexFault) {
        *lock(&self.state.fault) = Some(fault);
    }

    pub fn recover(&self) {
        *lock(&self.state.fault) = None;
    }

    /// Every message accepted, in order.
    #[must_use]
    pub fn messages(&self) -> Vec<SeenMessage> {
        lock(&self.state.messages).clone()
    }

    /// The tool name and arguments of every `tools/call` accepted.
    #[must_use]
    pub fn tool_calls(&self) -> Vec<(String, Map<String, Value>)> {
        self.messages()
            .into_iter()
            .filter_map(|seen| Some((seen.tool?, seen.arguments?)))
            .collect()
    }

    /// How many requests lacked the credential.
    #[must_use]
    pub fn unauthorized(&self) -> usize {
        self.state.unauthorized.load(Ordering::SeqCst)
    }

    /// How many event streams are still open, after giving closed ones up
    /// to two seconds to be noticed.
    #[must_use]
    pub fn open_sessions(&self) -> usize {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let open = lock(&self.state.sessions)
                .values()
                .filter(|sender| !sender.is_closed())
                .count();
            if open == 0 || Instant::now() > deadline {
                return open;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// An event stream body fed by a channel.
struct Channel(UnboundedReceiver<Bytes>);

impl Body for Channel {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0
            .poll_recv(context)
            .map(|chunk| chunk.map(|chunk| Ok(Frame::data(chunk))))
    }
}

fn status(code: StatusCode) -> Response<StreamingBody> {
    let mut response = Response::new(Full::new(Bytes::new()).boxed());
    *response.status_mut() = code;
    response
}

fn event(name: Option<&str>, data: &str) -> Bytes {
    match name {
        Some(name) => Bytes::from(format!("event: {name}\ndata: {data}\n\n")),
        None => Bytes::from(format!("data: {data}\n\n")),
    }
}

/// Sends `chunks` chunks of `FLOOD_CHUNK` bytes, each `prefix`, then
/// filler, then `suffix`.
fn flood(sender: &UnboundedSender<Bytes>, chunks: usize, prefix: &[u8], suffix: &[u8]) {
    for _chunk in 0..chunks {
        let mut chunk = prefix.to_vec();
        chunk.resize(FLOOD_CHUNK - suffix.len(), b'x');
        chunk.extend_from_slice(suffix);
        if sender.send(Bytes::from(chunk)).is_err() {
            return;
        }
    }
}

async fn handle(state: &Arc<State>, request: Request<Incoming>) -> Response<StreamingBody> {
    let authorized = request
        .headers()
        .get(AUTHORIZATION)
        .is_some_and(|value| value.as_bytes() == state.credential.as_bytes());
    if !authorized {
        state.unauthorized.fetch_add(1, Ordering::SeqCst);
        return status(StatusCode::UNAUTHORIZED);
    }
    let fault = lock(&state.fault).clone();
    match (request.method(), request.uri().path()) {
        (&Method::GET, "/sse") => open(state, fault.as_ref()),
        (&Method::POST, "/message") => {
            let session = request
                .uri()
                .query()
                .and_then(|query| query.strip_prefix("sessionId="))
                .map(str::to_owned);
            let Some(sender) = session.and_then(|id| lock(&state.sessions).get(&id).cloned())
            else {
                return status(StatusCode::BAD_REQUEST);
            };
            let Ok(body) = Limited::new(request.into_body(), 1 << 20).collect().await else {
                return status(StatusCode::PAYLOAD_TOO_LARGE);
            };
            let Ok(message) = serde_json::from_slice::<Value>(&body.to_bytes()) else {
                return status(StatusCode::BAD_REQUEST);
            };
            message_received(state, &sender, &message, fault.as_ref())
        }
        _other => status(StatusCode::NOT_FOUND),
    }
}

fn open(state: &Arc<State>, fault: Option<&CortexFault>) -> Response<StreamingBody> {
    if matches!(fault, Some(CortexFault::RefuseStream)) {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    }
    let id = format!(
        "session-{}",
        state.next_session.fetch_add(1, Ordering::SeqCst)
    );
    let (sender, receiver) = unbounded_channel();
    match fault {
        Some(CortexFault::ForeignEndpoint) => {
            let _sent = sender.send(Bytes::from(format!(
                "event: endpoint\r\ndata: https://elsewhere.test/message?sessionId={id}\r\n\r\n"
            )));
        }
        Some(CortexFault::NoEndpoint) => {
            let _sent = sender.send(event(Some("message"), &format!("/message?sessionId={id}")));
        }
        // One line longer than an event, but shorter than a stream.
        Some(CortexFault::FloodBeforeEndpoint) => flood(&sender, 24, b"", b""),
        _other => {
            // Cortex's SSE transport ends this one event with CRLF.
            let _sent = sender.send(Bytes::from(format!(
                "event: endpoint\r\ndata: /message?sessionId={id}\r\n\r\n"
            )));
        }
    }
    // Only the session table holds the stream open, so removing a session
    // ends its stream. Writing to a closed stream is how its end is noticed.
    // A bare comment line never ends an event in progress.
    let keepalive = sender.downgrade();
    tokio::spawn(async move {
        while keepalive
            .upgrade()
            .is_some_and(|sender| sender.send(Bytes::from_static(b": ping\n")).is_ok())
        {
            tokio::time::sleep(KEEPALIVE).await;
        }
    });
    lock(&state.sessions).insert(id, sender);
    let mut response = Response::new(Channel(receiver).boxed());
    let content_type = if matches!(fault, Some(CortexFault::NotEventStream)) {
        "application/json"
    } else {
        "text/event-stream"
    };
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static(content_type),
    );
    response
}

fn message_received(
    state: &Arc<State>,
    sender: &UnboundedSender<Bytes>,
    message: &Value,
    fault: Option<&CortexFault>,
) -> Response<StreamingBody> {
    let method = message
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let id = message.get("id").cloned().unwrap_or(Value::Null);
    let params = message.get("params").cloned().unwrap_or(Value::Null);
    let call = (method == "tools/call").then(|| {
        (
            params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            params
                .get("arguments")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default(),
        )
    });
    lock(&state.messages).push(SeenMessage {
        method: method.clone(),
        tool: call.as_ref().map(|(tool, _arguments)| tool.clone()),
        arguments: call.as_ref().map(|(_tool, arguments)| arguments.clone()),
    });
    match (method.as_str(), call) {
        ("initialize", _call) => {
            if matches!(fault, Some(CortexFault::RefuseInitialize)) {
                return status(StatusCode::INTERNAL_SERVER_ERROR);
            }
            let version = if matches!(fault, Some(CortexFault::UnsupportedProtocol)) {
                "1999-01-01"
            } else {
                "2024-11-05"
            };
            chatter(sender, &id, fault);
            let _sent = sender.send(event(
                Some("message"),
                &json!({"jsonrpc": "2.0", "id": id, "result": {
                    "protocolVersion": version,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "cortex", "version": "1.0.0"},
                }})
                .to_string(),
            ));
            status(StatusCode::ACCEPTED)
        }
        ("notifications/initialized", _call) => status(StatusCode::ACCEPTED),
        (_method, Some((tool, arguments))) => {
            tool_call(state, sender, &id, &tool, &arguments, fault)
        }
        _other => status(StatusCode::BAD_REQUEST),
    }
}

/// Precedes a reply with messages the client must ignore, under
/// [`CortexFault::Chatter`].
fn chatter(sender: &UnboundedSender<Bytes>, id: &Value, fault: Option<&CortexFault>) {
    if !matches!(fault, Some(CortexFault::Chatter)) {
        return;
    }
    for chunk in [
        Bytes::from_static(b": keepalive\n\n"),
        event(
            Some("message"),
            &json!({"jsonrpc": "2.0", "id": id, "method": "ping"}).to_string(),
        ),
        event(
            None,
            &json!({"jsonrpc": "2.0", "method": "notifications/message"}).to_string(),
        ),
        event(
            Some("other"),
            &json!({"jsonrpc": "2.0", "id": id, "result": {}}).to_string(),
        ),
    ] {
        let _sent = sender.send(chunk);
    }
}

fn tool_call(
    state: &Arc<State>,
    sender: &UnboundedSender<Bytes>,
    id: &Value,
    tool: &str,
    arguments: &Map<String, Value>,
    fault: Option<&CortexFault>,
) -> Response<StreamingBody> {
    match fault {
        Some(CortexFault::RejectCall) => return status(StatusCode::BAD_REQUEST),
        Some(CortexFault::FailCall) => return status(StatusCode::INTERNAL_SERVER_ERROR),
        _other => {}
    }
    let answer = answer(state, tool, arguments);
    let reply = match fault {
        Some(CortexFault::FailAfterApply) => {
            return status(StatusCode::INTERNAL_SERVER_ERROR);
        }
        Some(CortexFault::StallAfterCall) => None,
        Some(CortexFault::DropAfterCall) => {
            lock(&state.sessions).retain(|_id, open| !open.same_channel(sender));
            None
        }
        Some(CortexFault::Flood) => {
            // Longer than an event, but shorter than a stream.
            flood(sender, 24, b"data: ", b"\n");
            None
        }
        Some(CortexFault::CommentFlood) => {
            flood(sender, FLOOD_CHUNKS, b": ", b"\n");
            None
        }
        Some(CortexFault::Reply(data)) => Some(String::from_utf8_lossy(data).into_owned()),
        Some(CortexFault::ToolError(text)) => Some(tool_error(id, text)),
        _other => Some(match answer {
            Some(answer) => json!({"jsonrpc": "2.0", "id": id, "result": {
                "content": [{"type": "text", "text": answer.to_string()}],
                "structuredContent": answer,
            }})
            .to_string(),
            None => tool_error(id, "version conflict"),
        }),
    };
    if let Some(reply) = reply {
        chatter(sender, id, fault);
        let _sent = sender.send(event(Some("message"), &reply));
    }
    status(StatusCode::ACCEPTED)
}

fn tool_error(id: &Value, text: &str) -> String {
    json!({"jsonrpc": "2.0", "id": id, "result": {
        "content": [{"type": "text", "text": text}],
        "isError": true,
    }})
    .to_string()
}

/// Runs one context tool, or returns `None` for a version conflict.
fn answer(state: &State, tool: &str, arguments: &Map<String, Value>) -> Option<Value> {
    let text = |name: &str| {
        arguments
            .get(name)
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let namespace = text("namespace").unwrap_or_default();
    let run = text("run_id");
    let key = text("key").unwrap_or_default();
    let mut data = lock(&state.data);
    Some(match tool {
        "context_get" => match data.get(&(namespace, run, key.clone())) {
            Some((value, version)) => json!({
                "schema_version": 1, "key": key, "value": value,
                "version": version, "exists": true,
                "updated_at": "2026-11-20T00:00:00Z",
            }),
            None => json!({
                "schema_version": 1, "key": key, "value": null,
                "version": 0, "exists": false,
            }),
        },
        "context_set" => {
            let slot = (namespace, run, key.clone());
            let previous = data.get(&slot).map_or(0, |(_value, version)| *version);
            // Like Cortex, an expected version of 0 or less is no condition.
            if let Some(expected) = arguments.get("expected_version")
                && expected.as_i64().is_none_or(|expected| expected > 0)
                && expected.as_u64() != Some(previous)
            {
                return None;
            }
            let value = arguments.get("value").cloned().unwrap_or(Value::Null);
            data.insert(slot, (value, previous + 1));
            json!({
                "schema_version": 1, "key": key,
                "version": previous + 1, "previous_version": previous,
            })
        }
        "context_list" => {
            let prefix = text("prefix").unwrap_or_default();
            let keys: Vec<_> = data
                .keys()
                .filter(|(slot_namespace, scope, slot_key)| {
                    *slot_namespace == namespace && *scope == run && slot_key.starts_with(&prefix)
                })
                .map(|(_namespace, _scope, slot_key)| slot_key.clone())
                .collect();
            json!({"schema_version": 1, "keys": keys, "count": keys.len()})
        }
        _other => json!({"schema_version": 1}),
    })
}
