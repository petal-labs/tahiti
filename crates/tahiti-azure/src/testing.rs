//! In-process stand-ins for Azure Blob Storage and the Entra token
//! endpoint, served over real TLS, for tests and the recovery suite.
//!
//! The Blob service keeps the semantics the adapters rely on: an entity tag
//! that changes on every write, `If-None-Match: *` and `If-Match`
//! preconditions, `BlobNotFound` versus `ContainerNotFound`, and bearer
//! authentication. It refuses an unconditional write, so a test also proves
//! the adapters never send one.

use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{
    HeaderValue, Method, Request, Response, StatusCode,
    header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, ETAG, IF_MATCH, IF_NONE_MATCH},
};
use http_body_util::{BodyExt as _, Full, Limited, combinators::BoxBody};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{net::TcpListener, sync::oneshot};
use tokio_rustls::TlsAcceptor;

use crate::{AccessToken, AzureError, TokenFuture, TokenSource};

/// The bearer token the fake Blob service accepts, unless replaced.
pub const FAKE_TOKEN: &str = "fake-blob-token-0123456789abcdef";
const MAX_FAKE_BODY_BYTES: usize = 4 << 20;

/// A token source that always returns one token.
pub struct FixedToken(AccessToken);

impl FixedToken {
    /// # Panics
    ///
    /// Panics when `token` is not a valid [`AccessToken`].
    #[must_use]
    pub fn new(token: &str) -> Self {
        Self(AccessToken::new(token).expect("a valid fixed token"))
    }
}

impl TokenSource for FixedToken {
    fn token(&self) -> TokenFuture<'_> {
        let token = self.0.clone();
        Box::pin(async move { Ok(token) })
    }
}

/// A token source whose every call fails.
pub struct FailingToken(pub AzureError);

impl TokenSource for FailingToken {
    fn token(&self) -> TokenFuture<'_> {
        let error = self.0;
        Box::pin(async move { Err(error) })
    }
}

/// A fault the fake Blob service injects into every following request
/// until it is cleared.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum BlobFault {
    #[default]
    None,
    /// Every request is answered `503 ServerBusy`.
    Unavailable,
    /// Every request is answered `403 AuthenticationFailed`.
    Unauthenticated,
    /// Every request is answered as if the container did not exist.
    ContainerMissing,
    /// A read returns this many bytes.
    Oversized(usize),
    /// A read returns its blob without an entity tag.
    MissingEtag,
    /// No request is answered.
    Stall,
    /// Once: before the next write is applied, another writer replaces the
    /// blob with these bytes, so the write's precondition no longer holds.
    RaceNextWrite(Vec<u8>),
    /// Once: the next append lands, but its reply is lost (`503`).
    LoseAppendReply,
    /// Once: another writer appends these bytes before the next append.
    RaceNextAppend(Vec<u8>),
}

#[derive(Default)]
struct BlobState {
    containers: BTreeSet<String>,
    blobs: BTreeMap<String, (Bytes, u64)>,
    /// Committed blocks of each append blob.
    appends: BTreeMap<String, u64>,
    /// A time-based immutability policy with protected appends: blobs can
    /// be created and appended to, never overwritten or deleted.
    immutable: bool,
    /// Index tags of each blob, with when each becomes visible.
    tags: BTreeMap<String, Vec<(String, String, std::time::Instant)>>,
    defender: Option<Defender>,
    fault: BlobFault,
}

struct Shared {
    token: Mutex<String>,
    state: Mutex<BlobState>,
    next_etag: AtomicU64,
    requests: AtomicUsize,
    writes: AtomicUsize,
}

impl Shared {
    fn state(&self) -> std::sync::MutexGuard<'_, BlobState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// How the fake's Defender for Storage answers each uploaded blob.
#[derive(Clone, Debug)]
pub struct Defender {
    /// Bytes whose presence makes a blob malicious.
    pub signatures: Vec<Vec<u8>>,
    /// How long after the upload the verdict tag appears.
    pub delay: Duration,
    /// A verdict to write instead of scanning, such as `Scan aborted`.
    pub verdict: Option<String>,
}

/// An Azure Blob service over TLS on a loopback port.
pub struct FakeBlobService {
    server: Server,
    shared: Arc<Shared>,
}

impl FakeBlobService {
    /// Starts a service holding the empty `containers`, accepting
    /// [`FAKE_TOKEN`].
    ///
    /// # Panics
    ///
    /// Panics when the service cannot bind or start.
    #[must_use]
    pub fn start(containers: &[&str]) -> Self {
        let shared = Arc::new(Shared {
            token: Mutex::new(FAKE_TOKEN.to_owned()),
            state: Mutex::new(BlobState {
                containers: containers.iter().map(|name| (*name).to_owned()).collect(),
                ..BlobState::default()
            }),
            next_etag: AtomicU64::new(1),
            requests: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
        });
        let handler = Arc::clone(&shared);
        let server = Server::start(move |request| {
            let shared = Arc::clone(&handler);
            Box::pin(async move { blob(&shared, request).await })
        });
        Self { server, shared }
    }

    /// The account origin, `https://localhost:<port>`.
    #[must_use]
    pub fn url(&self) -> String {
        self.server.url()
    }

    /// The only root that issues the service's certificate.
    #[must_use]
    pub fn root(&self) -> CertificateDer<'static> {
        self.server.root.clone()
    }

    pub fn set_fault(&self, fault: BlobFault) {
        self.shared.state().fault = fault;
    }

    /// Replaces the accepted bearer token.
    pub fn set_token(&self, token: &str) {
        token.clone_into(
            &mut self
                .shared
                .token
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
    }

    /// Writes a blob directly, as another party with access would.
    pub fn put_raw(&self, container: &str, name: &str, bytes: &[u8]) {
        let etag = self.shared.next_etag.fetch_add(1, Ordering::SeqCst);
        self.shared.state().blobs.insert(
            format!("{container}/{name}"),
            (Bytes::copy_from_slice(bytes), etag),
        );
    }

    /// Scans every later upload as Defender for Storage would, or stops.
    pub fn set_defender(&self, defender: Option<Defender>) {
        self.shared.state().defender = defender;
    }

    /// Sets an index tag directly, as a party with tag write access would.
    pub fn set_tag(&self, container: &str, name: &str, key: &str, value: &str) {
        let mut state = self.shared.state();
        let tags = state.tags.entry(format!("{container}/{name}")).or_default();
        tags.retain(|(existing, _value, _visible)| existing != key);
        tags.push((key.to_owned(), value.to_owned(), std::time::Instant::now()));
    }

    /// Applies a time-based immutability policy that allows appends.
    pub fn set_immutable(&self, immutable: bool) {
        self.shared.state().immutable = immutable;
    }

    /// The names of the blobs in `container` under `prefix`, in order.
    #[must_use]
    pub fn names(&self, container: &str, prefix: &str) -> Vec<String> {
        let start = format!("{container}/{prefix}");
        let strip = format!("{container}/");
        self.shared
            .state()
            .blobs
            .keys()
            .filter(|key| key.starts_with(&start))
            .filter_map(|key| key.strip_prefix(&strip).map(str::to_owned))
            .collect()
    }

    /// Reads a blob directly.
    #[must_use]
    pub fn get_raw(&self, container: &str, name: &str) -> Option<Vec<u8>> {
        self.shared
            .state()
            .blobs
            .get(&format!("{container}/{name}"))
            .map(|(bytes, _etag)| bytes.to_vec())
    }

    /// The number of requests received, answered or not.
    #[must_use]
    pub fn requests(&self) -> usize {
        self.shared.requests.load(Ordering::SeqCst)
    }

    /// The number of writes that changed a blob.
    #[must_use]
    pub fn writes(&self) -> usize {
        self.shared.writes.load(Ordering::SeqCst)
    }
}

async fn blob(shared: &Shared, request: Request<Incoming>) -> Response<Full<Bytes>> {
    shared.requests.fetch_add(1, Ordering::SeqCst);
    let fault = shared.state().fault.clone();
    match &fault {
        BlobFault::Stall => {
            tokio::time::sleep(Duration::from_secs(3_600)).await;
            return refuse(StatusCode::SERVICE_UNAVAILABLE, "ServerBusy");
        }
        BlobFault::Unavailable => return refuse(StatusCode::SERVICE_UNAVAILABLE, "ServerBusy"),
        BlobFault::Unauthenticated => {
            return refuse(StatusCode::FORBIDDEN, "AuthenticationFailed");
        }
        _other => {}
    }
    let expected = format!(
        "Bearer {}",
        shared.token.lock().unwrap_or_else(PoisonError::into_inner)
    );
    if request
        .headers()
        .get(AUTHORIZATION)
        .map(HeaderValue::as_bytes)
        != Some(expected.as_bytes())
    {
        return refuse(StatusCode::FORBIDDEN, "AuthenticationFailed");
    }
    if request.headers().get("x-ms-version").is_none()
        || request.headers().get("x-ms-date").is_none()
    {
        return refuse(StatusCode::BAD_REQUEST, "MissingRequiredHeader");
    }
    let path = request.uri().path().trim_start_matches('/').to_owned();
    let Some((container, _name)) = path.split_once('/') else {
        return refuse(StatusCode::BAD_REQUEST, "InvalidUri");
    };
    // Azure refuses a write that does not state its length, even an empty
    // one.
    if request.method() == Method::PUT && request.headers().get(CONTENT_LENGTH).is_none() {
        return refuse(StatusCode::LENGTH_REQUIRED, "MissingContentLengthHeader");
    }
    let known = shared.state().containers.contains(container);
    if !known || fault == BlobFault::ContainerMissing {
        return refuse(StatusCode::NOT_FOUND, "ContainerNotFound");
    }
    match *request.method() {
        Method::GET if request.uri().query() == Some("comp=tags") => tags(shared, &path),
        Method::GET => read(shared, &path, &fault),
        Method::PUT if request.uri().query() == Some("comp=appendblock") => {
            append(shared, &path, request).await
        }
        Method::PUT => write(shared, &path, request).await,
        Method::DELETE => delete(shared, &path),
        _ => refuse(StatusCode::METHOD_NOT_ALLOWED, "UnsupportedHttpVerb"),
    }
}

fn read(shared: &Shared, path: &str, fault: &BlobFault) -> Response<Full<Bytes>> {
    let Some((bytes, etag)) = shared.state().blobs.get(path).cloned() else {
        return refuse(StatusCode::NOT_FOUND, "BlobNotFound");
    };
    let bytes = match fault {
        BlobFault::Oversized(size) => Bytes::from(vec![b'x'; *size]),
        _other => bytes,
    };
    let mut response = Response::new(Full::new(bytes));
    if *fault != BlobFault::MissingEtag {
        response.headers_mut().insert(ETAG, etag_value(etag));
    }
    response
}

fn tags(shared: &Shared, path: &str) -> Response<Full<Bytes>> {
    let state = shared.state();
    if !state.blobs.contains_key(path) {
        return refuse(StatusCode::NOT_FOUND, "BlobNotFound");
    }
    let now = std::time::Instant::now();
    let escape = |text: &str| {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let set = state
        .tags
        .get(path)
        .into_iter()
        .flatten()
        .filter(|(_key, _value, visible)| *visible <= now)
        .fold(String::new(), |mut set, (key, value, _visible)| {
            use std::fmt::Write as _;
            let _written = write!(
                set,
                "<Tag><Key>{}</Key><Value>{}</Value></Tag>",
                escape(key),
                escape(value)
            );
            set
        });
    let mut response = Response::new(Full::new(Bytes::from(format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><Tags><TagSet>{set}</TagSet></Tags>"
    ))));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/xml"));
    response
}

fn delete(shared: &Shared, path: &str) -> Response<Full<Bytes>> {
    let mut state = shared.state();
    if state.immutable {
        return refuse(StatusCode::CONFLICT, "BlobImmutableDueToPolicy");
    }
    state.appends.remove(path);
    if state.blobs.remove(path).is_none() {
        return refuse(StatusCode::NOT_FOUND, "BlobNotFound");
    }
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = StatusCode::ACCEPTED;
    response
}

async fn append(shared: &Shared, path: &str, request: Request<Incoming>) -> Response<Full<Bytes>> {
    let Some(position) = request
        .headers()
        .get("x-ms-blob-condition-appendpos")
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.parse::<u64>().ok())
    else {
        return refuse(StatusCode::BAD_REQUEST, "UnconditionalAppendRefusedByFake");
    };
    let Ok(body) = Limited::new(request.into_body(), MAX_FAKE_BODY_BYTES)
        .collect()
        .await
    else {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE, "RequestBodyTooLarge");
    };
    let body = body.to_bytes();
    let mut state = shared.state();
    if !state.appends.contains_key(path) {
        return refuse(StatusCode::NOT_FOUND, "BlobNotFound");
    }
    let lose_reply = match std::mem::take(&mut state.fault) {
        BlobFault::RaceNextAppend(other) => {
            push_block(shared, &mut state, path, &other);
            false
        }
        BlobFault::LoseAppendReply => true,
        other => {
            state.fault = other;
            false
        }
    };
    let end = state
        .blobs
        .get(path)
        .map_or(0, |(bytes, _etag)| bytes.len() as u64);
    if end != position {
        return refuse(
            StatusCode::PRECONDITION_FAILED,
            "AppendPositionConditionNotMet",
        );
    }
    let blocks = push_block(shared, &mut state, path, &body);
    if lose_reply {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "ServerBusy");
    }
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = StatusCode::CREATED;
    let headers = response.headers_mut();
    headers.insert("x-ms-blob-append-offset", HeaderValue::from(position));
    headers.insert("x-ms-blob-committed-block-count", HeaderValue::from(blocks));
    response
}

/// Appends one block and returns the committed block count.
fn push_block(shared: &Shared, state: &mut BlobState, path: &str, block: &[u8]) -> u64 {
    let etag = shared.next_etag.fetch_add(1, Ordering::SeqCst);
    let mut content = state
        .blobs
        .get(path)
        .map_or_else(Vec::new, |(bytes, _etag)| bytes.to_vec());
    content.extend_from_slice(block);
    state
        .blobs
        .insert(path.to_owned(), (Bytes::from(content), etag));
    let blocks = state.appends.get(path).copied().unwrap_or(0) + 1;
    state.appends.insert(path.to_owned(), blocks);
    shared.writes.fetch_add(1, Ordering::SeqCst);
    blocks
}

async fn write(shared: &Shared, path: &str, request: Request<Incoming>) -> Response<Full<Bytes>> {
    let blob_type = request
        .headers()
        .get("x-ms-blob-type")
        .map(HeaderValue::as_bytes);
    let append_blob = blob_type == Some(b"AppendBlob");
    if blob_type != Some(b"BlockBlob") && !append_blob {
        return refuse(StatusCode::BAD_REQUEST, "MissingRequiredHeader");
    }
    let absent = request
        .headers()
        .get(IF_NONE_MATCH)
        .map(HeaderValue::as_bytes)
        == Some(b"*");
    let matches = request.headers().get(IF_MATCH).cloned();
    if !absent && matches.is_none() {
        return refuse(StatusCode::BAD_REQUEST, "UnconditionalWriteRefusedByFake");
    }
    let Ok(body) = Limited::new(request.into_body(), MAX_FAKE_BODY_BYTES)
        .collect()
        .await
    else {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE, "RequestBodyTooLarge");
    };
    let body = body.to_bytes();
    let mut state = shared.state();
    if let BlobFault::RaceNextWrite(other) = std::mem::take(&mut state.fault) {
        let etag = shared.next_etag.fetch_add(1, Ordering::SeqCst);
        state
            .blobs
            .insert(path.to_owned(), (Bytes::from(other), etag));
    }
    let current = state.blobs.get(path).map(|(_bytes, etag)| *etag);
    if current.is_some() && state.immutable {
        return refuse(StatusCode::CONFLICT, "BlobImmutableDueToPolicy");
    }
    match (current, absent, matches) {
        (Some(_current), true, _) => return refuse(StatusCode::CONFLICT, "BlobAlreadyExists"),
        (Some(current), false, Some(matches)) if etag_value(current) == matches => {}
        (None, true, _) => {}
        _otherwise => return refuse(StatusCode::PRECONDITION_FAILED, "ConditionNotMet"),
    }
    let etag = shared.next_etag.fetch_add(1, Ordering::SeqCst);
    if let Some(defender) = state.defender.clone() {
        let verdict = defender.verdict.clone().unwrap_or_else(|| {
            let malicious = defender.signatures.iter().any(|signature| {
                body.windows(signature.len())
                    .any(|window| window == signature.as_slice())
            });
            if malicious {
                "Malicious"
            } else {
                "No threats found"
            }
            .to_owned()
        });
        state.tags.insert(
            path.to_owned(),
            vec![(
                "Malware Scanning scan result".to_owned(),
                verdict,
                std::time::Instant::now() + defender.delay,
            )],
        );
    }
    state.blobs.insert(path.to_owned(), (body, etag));
    if append_blob {
        state.appends.insert(path.to_owned(), 0);
    } else {
        state.appends.remove(path);
    }
    shared.writes.fetch_add(1, Ordering::SeqCst);
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = StatusCode::CREATED;
    response.headers_mut().insert(ETAG, etag_value(etag));
    response
}

fn etag_value(etag: u64) -> HeaderValue {
    HeaderValue::from_str(&format!("\"0x8DC{etag:012X}\"")).expect("etag")
}

fn refuse(status: StatusCode, code: &'static str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from_static(
        b"<?xml version=\"1.0\" encoding=\"utf-8\"?><Error><Code>refused</Code></Error>",
    )));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert("x-ms-error-code", HeaderValue::from_static(code));
    response
}

/// How the fake Entra authority answers token requests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthorityBehavior {
    /// Issues `token` for `expires_in` seconds to a request carrying the
    /// expected assertion.
    Issue { token: String, expires_in: u64 },
    /// Answers `400 invalid_client`.
    Refuse,
    /// Answers `503`.
    Unavailable,
    /// Answers `200` with this body.
    Raw(String),
}

/// What a fake authority saw in one token request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenRequest {
    pub path: String,
    pub form: BTreeMap<String, String>,
}

struct AuthorityState {
    behavior: AuthorityBehavior,
    requests: Vec<TokenRequest>,
}

/// An Entra ID token endpoint over TLS on a loopback port.
pub struct FakeAuthority {
    server: Server,
    state: Arc<Mutex<AuthorityState>>,
}

impl FakeAuthority {
    /// # Panics
    ///
    /// Panics when the authority cannot bind or start.
    #[must_use]
    pub fn start(behavior: AuthorityBehavior) -> Self {
        let state = Arc::new(Mutex::new(AuthorityState {
            behavior,
            requests: Vec::new(),
        }));
        let handler = Arc::clone(&state);
        let server = Server::start(move |request| {
            let state = Arc::clone(&handler);
            Box::pin(async move { authority(&state, request).await })
        });
        Self { server, state }
    }

    #[must_use]
    pub fn url(&self) -> String {
        self.server.url()
    }

    #[must_use]
    pub fn root(&self) -> CertificateDer<'static> {
        self.server.root.clone()
    }

    pub fn set_behavior(&self, behavior: AuthorityBehavior) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .behavior = behavior;
    }

    /// Every token request received, in order.
    #[must_use]
    pub fn requests(&self) -> Vec<TokenRequest> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .requests
            .clone()
    }
}

async fn authority(
    state: &Mutex<AuthorityState>,
    request: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let path = request.uri().path().to_owned();
    let form_encoded = request
        .headers()
        .get(CONTENT_TYPE)
        .map(HeaderValue::as_bytes)
        == Some(b"application/x-www-form-urlencoded");
    let Ok(body) = Limited::new(request.into_body(), MAX_FAKE_BODY_BYTES)
        .collect()
        .await
    else {
        return json(
            StatusCode::BAD_REQUEST,
            "{\"error\":\"invalid_request\"}".to_owned(),
        );
    };
    let form = parse_form(&body.to_bytes());
    let behavior = {
        let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
        state.requests.push(TokenRequest { path, form });
        state.behavior.clone()
    };
    if !form_encoded {
        return json(
            StatusCode::BAD_REQUEST,
            "{\"error\":\"invalid_request\"}".to_owned(),
        );
    }
    match behavior {
        AuthorityBehavior::Issue { token, expires_in } => json(
            StatusCode::OK,
            format!(
                "{{\"token_type\":\"Bearer\",\"expires_in\":{expires_in},\"ext_expires_in\":{expires_in},\"access_token\":\"{token}\"}}"
            ),
        ),
        AuthorityBehavior::Refuse => json(
            StatusCode::BAD_REQUEST,
            "{\"error\":\"invalid_client\"}".to_owned(),
        ),
        AuthorityBehavior::Unavailable => json(StatusCode::SERVICE_UNAVAILABLE, "{}".to_owned()),
        AuthorityBehavior::Raw(body) => json(StatusCode::OK, body),
    }
}

fn json(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

fn parse_form(body: &[u8]) -> BTreeMap<String, String> {
    String::from_utf8_lossy(body)
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (decode(name), decode(value)))
        .collect()
}

fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && let Some(byte) = value
                .get(index + 1..index + 3)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        {
            decoded.push(byte);
            index += 3;
        } else {
            decoded.push(if bytes[index] == b'+' {
                b' '
            } else {
                bytes[index]
            });
            index += 1;
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

/// A response body the server sends as it is produced.
pub type StreamingBody = BoxBody<Bytes, Infallible>;

type Handler = Arc<
    dyn Fn(Request<Incoming>) -> Pin<Box<dyn Future<Output = Response<StreamingBody>> + Send>>
        + Send
        + Sync,
>;

/// A TLS 1.3 server for `localhost` on its own thread and runtime, stopped
/// when dropped. Other crates build their own fakes on it.
pub struct Server {
    host: String,
    address: SocketAddr,
    root: CertificateDer<'static>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    /// Serves every request with `handler`.
    ///
    /// # Panics
    ///
    /// Panics when the server cannot bind or start.
    pub fn start(
        handler: impl Fn(
            Request<Incoming>,
        ) -> Pin<Box<dyn Future<Output = Response<Full<Bytes>>> + Send>>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self::start_as("localhost", handler)
    }

    /// Serves every request with `handler`, with a certificate for `host`.
    /// A client reaches it at [`Server::address`] while verifying `host`.
    ///
    /// # Panics
    ///
    /// Panics when the server cannot bind or start.
    pub fn start_as(
        host: &str,
        handler: impl Fn(
            Request<Incoming>,
        ) -> Pin<Box<dyn Future<Output = Response<Full<Bytes>>> + Send>>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        let handler = Arc::new(handler);
        Self::start_streaming_as(host, move |request| {
            let response = handler(request);
            Box::pin(async move { response.await.map(http_body_util::BodyExt::boxed) })
        })
    }

    /// Serves every request with `handler`, whose responses may stream, with
    /// a certificate for `host`.
    ///
    /// # Panics
    ///
    /// Panics when the server cannot bind or start.
    pub fn start_streaming_as(
        host: &str,
        handler: impl Fn(
            Request<Incoming>,
        ) -> Pin<Box<dyn Future<Output = Response<StreamingBody>> + Send>>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        let handler: Handler = Arc::new(handler);
        let (root, chain, key) = certificate(host);
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("server certificate");
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        std_listener.set_nonblocking(true).expect("nonblocking");
        let address = std_listener.local_addr().expect("address");
        let (stop, stopped) = oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async move {
                let listener = TcpListener::from_std(std_listener).expect("listener");
                let accept = async {
                    loop {
                        let Ok((stream, _peer)) = listener.accept().await else {
                            continue;
                        };
                        let acceptor = acceptor.clone();
                        let handler = Arc::clone(&handler);
                        tokio::spawn(async move {
                            let Ok(stream) = acceptor.accept(stream).await else {
                                return;
                            };
                            let service = service_fn(move |request| {
                                let response = handler(request);
                                async move { Ok::<_, Infallible>(response.await) }
                            });
                            let _closed = hyper::server::conn::http1::Builder::new()
                                .serve_connection(TokioIo::new(stream), service)
                                .await;
                        });
                    }
                };
                tokio::select! {
                    () = accept => {}
                    _stop = stopped => {}
                }
            });
            runtime.shutdown_background();
        });
        Self {
            host: host.to_owned(),
            address,
            root,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    /// The origin, `https://<host>:<port>`.
    #[must_use]
    pub fn url(&self) -> String {
        format!("https://{}:{}", self.host, self.address.port())
    }

    /// The loopback address the server listens on.
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// The only root that issues the server's certificate.
    #[must_use]
    pub fn root(&self) -> CertificateDer<'static> {
        self.root.clone()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _already_stopped = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _joined = thread.join();
        }
    }
}

fn certificate(
    host: &str,
) -> (
    CertificateDer<'static>,
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
) {
    let authority_key = rcgen::KeyPair::generate().expect("key");
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let authority = params.self_signed(&authority_key).expect("authority");
    let issuer = rcgen::Issuer::new(params, authority_key);
    let key = rcgen::KeyPair::generate().expect("key");
    let leaf = rcgen::CertificateParams::new(vec![host.to_owned()])
        .expect("params")
        .signed_by(&key, &issuer)
        .expect("leaf");
    (
        authority.der().clone(),
        vec![leaf.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

/// One key version the fake Key Vault holds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FakeKey {
    pub kty: &'static str,
    pub key_ops: Vec<&'static str>,
    pub enabled: bool,
    pub nbf: Option<u64>,
    pub exp: Option<u64>,
}

impl FakeKey {
    /// An enabled RSA-HSM key that can wrap and unwrap, with no validity
    /// window.
    #[must_use]
    pub fn usable() -> Self {
        Self {
            kty: "RSA-HSM",
            key_ops: vec!["wrapKey", "unwrapKey"],
            enabled: true,
            nbf: None,
            exp: None,
        }
    }
}

/// A fault the fake Key Vault injects into every request until cleared.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum KeyVaultFault {
    #[default]
    None,
    /// `503`.
    Unavailable,
    /// `403 Forbidden`.
    Unauthenticated,
    /// A `200` whose body is not a key bundle.
    Malformed,
    /// A `200` with a body over the client's bound.
    Oversized,
    /// A key bundle whose `kid` names another key.
    WrongKey,
    /// No request is answered.
    Stall,
    /// Keys are readable, but deleted keys answer `403`: an identity that
    /// may not list deleted keys.
    DeletedKeysForbidden,
}

#[derive(Default)]
struct VaultState {
    keys: BTreeMap<(String, String), FakeKey>,
    deleted: BTreeSet<String>,
    fault: KeyVaultFault,
}

/// An Azure Key Vault over TLS on a loopback port: key attributes, soft
/// delete, and purge, behind bearer authentication.
pub struct FakeKeyVault {
    server: Server,
    state: Arc<Mutex<VaultState>>,
    requests: Arc<AtomicUsize>,
}

impl FakeKeyVault {
    /// # Panics
    ///
    /// Panics when the vault cannot bind or start.
    #[must_use]
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(VaultState::default()));
        let requests = Arc::new(AtomicUsize::new(0));
        let (handler, counter) = (Arc::clone(&state), Arc::clone(&requests));
        let server = Server::start(move |request| {
            let (state, counter) = (Arc::clone(&handler), Arc::clone(&counter));
            let url = request
                .headers()
                .get(http::header::HOST)
                .and_then(|host| host.to_str().ok())
                .map_or_else(String::new, |host| format!("https://{host}"));
            Box::pin(async move { vault(&state, &counter, &url, request).await })
        });
        Self {
            server,
            state,
            requests,
        }
    }

    #[must_use]
    pub fn url(&self) -> String {
        self.server.url()
    }

    #[must_use]
    pub fn root(&self) -> CertificateDer<'static> {
        self.server.root.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, VaultState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds or replaces a key version.
    pub fn put_key(&self, name: &str, version: &str, key: FakeKey) {
        let mut state = self.lock();
        state.deleted.remove(name);
        state
            .keys
            .insert((name.to_owned(), version.to_owned()), key);
    }

    /// Soft-deletes every version of `name`.
    pub fn delete_key(&self, name: &str) {
        let mut state = self.lock();
        let before = state.keys.len();
        state.keys.retain(|(key, _version), _key| key != name);
        if state.keys.len() != before {
            state.deleted.insert(name.to_owned());
        }
    }

    /// Purges a soft-deleted key.
    pub fn purge_key(&self, name: &str) {
        self.lock().deleted.remove(name);
    }

    pub fn set_fault(&self, fault: KeyVaultFault) {
        self.lock().fault = fault;
    }

    #[must_use]
    pub fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

async fn vault(
    state: &Mutex<VaultState>,
    requests: &AtomicUsize,
    url: &str,
    request: Request<Incoming>,
) -> Response<Full<Bytes>> {
    requests.fetch_add(1, Ordering::SeqCst);
    let fault = state.lock().unwrap_or_else(PoisonError::into_inner).fault;
    match fault {
        KeyVaultFault::Stall => {
            tokio::time::sleep(Duration::from_secs(3_600)).await;
            return json(StatusCode::SERVICE_UNAVAILABLE, "{}".to_owned());
        }
        KeyVaultFault::Unavailable => {
            return json(StatusCode::SERVICE_UNAVAILABLE, "{}".to_owned());
        }
        KeyVaultFault::Unauthenticated => {
            return json(
                StatusCode::FORBIDDEN,
                "{\"error\":{\"code\":\"Forbidden\"}}".to_owned(),
            );
        }
        _other => {}
    }
    let expected = format!("Bearer {FAKE_TOKEN}");
    if request
        .headers()
        .get(AUTHORIZATION)
        .map(HeaderValue::as_bytes)
        != Some(expected.as_bytes())
    {
        return json(
            StatusCode::UNAUTHORIZED,
            "{\"error\":{\"code\":\"Unauthorized\"}}".to_owned(),
        );
    }
    let path = request.uri().path().to_owned();
    if request.method() == Method::POST && request.uri().query() == Some("api-version=7.4") {
        let Ok(body) = Limited::new(request.into_body(), MAX_FAKE_BODY_BYTES)
            .collect()
            .await
        else {
            return json(StatusCode::BAD_REQUEST, "{}".to_owned());
        };
        return sign(state, url, &path, &body.to_bytes(), fault);
    }
    if request.method() != Method::GET || request.uri().query() != Some("api-version=7.4") {
        return json(
            StatusCode::BAD_REQUEST,
            "{\"error\":{\"code\":\"BadParameter\"}}".to_owned(),
        );
    }
    let not_found = || {
        json(
            StatusCode::NOT_FOUND,
            "{\"error\":{\"code\":\"KeyNotFound\"}}".to_owned(),
        )
    };
    let segments: Vec<&str> = request
        .uri()
        .path()
        .trim_start_matches('/')
        .split('/')
        .collect();
    let state = state.lock().unwrap_or_else(PoisonError::into_inner);
    match segments.as_slice() {
        ["keys", name] => {
            if state.keys.keys().any(|(key, _version)| key == name) {
                json(StatusCode::OK, "{}".to_owned())
            } else {
                not_found()
            }
        }
        ["deletedkeys", _name] if fault == KeyVaultFault::DeletedKeysForbidden => json(
            StatusCode::FORBIDDEN,
            "{\"error\":{\"code\":\"Forbidden\"}}".to_owned(),
        ),
        ["deletedkeys", name] => {
            if state.deleted.contains(*name) {
                json(StatusCode::OK, "{}".to_owned())
            } else {
                not_found()
            }
        }
        ["keys", name, version] => state
            .keys
            .get(&((*name).to_owned(), (*version).to_owned()))
            .map_or_else(not_found, |key| key_bundle(url, name, version, key, fault)),
        _ => not_found(),
    }
}

/// The signature the fake vault returns for `digest` under a key version.
/// It is not RSA: a fake GitHub recomputes it to check that the JWT's
/// signing input was what the vault signed.
#[must_use]
pub fn fake_signature(name: &str, version: &str, digest: &[u8]) -> Vec<u8> {
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"tahiti-fake-key-vault-signature\0");
    hasher.update(name.as_bytes());
    hasher.update([0]);
    hasher.update(version.as_bytes());
    hasher.update([0]);
    hasher.update(digest);
    hasher.finalize().repeat(8)
}

fn sign(
    state: &Mutex<VaultState>,
    url: &str,
    path: &str,
    body: &[u8],
    fault: KeyVaultFault,
) -> Response<Full<Bytes>> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let ["keys", name, version, "sign"] = segments.as_slice() else {
        return json(
            StatusCode::NOT_FOUND,
            "{\"error\":{\"code\":\"NotFound\"}}".to_owned(),
        );
    };
    let state = state.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(key) = state.keys.get(&((*name).to_owned(), (*version).to_owned())) else {
        return json(
            StatusCode::NOT_FOUND,
            "{\"error\":{\"code\":\"KeyNotFound\"}}".to_owned(),
        );
    };
    if !key.enabled || !key.key_ops.contains(&"sign") {
        return json(
            StatusCode::FORBIDDEN,
            "{\"error\":{\"code\":\"Forbidden\"}}".to_owned(),
        );
    }
    let request: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    let digest = request["value"]
        .as_str()
        .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok());
    let (Some(digest), Some("RS256")) = (digest, request["alg"].as_str()) else {
        return json(
            StatusCode::BAD_REQUEST,
            "{\"error\":{\"code\":\"BadParameter\"}}".to_owned(),
        );
    };
    let kid = if fault == KeyVaultFault::WrongKey {
        format!("{url}/keys/{name}/ffffffffffffffffffffffffffffffff")
    } else {
        format!("{url}/keys/{name}/{version}")
    };
    let value = match fault {
        KeyVaultFault::Malformed => "not base64!".to_owned(),
        _other => URL_SAFE_NO_PAD.encode(fake_signature(name, version, &digest)),
    };
    json(
        StatusCode::OK,
        serde_json::json!({ "kid": kid, "value": value }).to_string(),
    )
}

fn key_bundle(
    url: &str,
    name: &str,
    version: &str,
    key: &FakeKey,
    fault: KeyVaultFault,
) -> Response<Full<Bytes>> {
    let kid = if fault == KeyVaultFault::WrongKey {
        format!("{url}/keys/{name}/ffffffffffffffffffffffffffffffff")
    } else {
        format!("{url}/keys/{name}/{version}")
    };
    let body = match fault {
        KeyVaultFault::Malformed => "{\"key\":".to_owned(),
        KeyVaultFault::Oversized => format!("{{\"pad\":\"{}\"}}", "x".repeat(70_000)),
        _other => serde_json::json!({
            "key": {
                "kid": kid,
                "kty": key.kty,
                "key_ops": key.key_ops,
                "n": "AQAB-public-modulus",
                "e": "AQAB"
            },
            "attributes": {
                "enabled": key.enabled,
                "nbf": key.nbf,
                "exp": key.exp,
                "created": 1,
                "updated": 1,
                "recoveryLevel": "Recoverable+Purgeable"
            }
        })
        .to_string(),
    };
    json(StatusCode::OK, body)
}
