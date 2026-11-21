//! An in-process OTLP/HTTP collector, served over real TLS, for tests and
//! the recovery suite.
//!
//! It accepts `POST /v1/logs` with a JSON body and answers as an
//! OpenTelemetry Collector does, or with an injected fault. Like a collector
//! with bearer authentication, it refuses any request without the
//! credential.

use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{
    HeaderValue, Response, StatusCode,
    header::{AUTHORIZATION, CONTENT_TYPE, LOCATION, RETRY_AFTER},
};
use http_body_util::{BodyExt as _, Full, Limited};
use rustls_pki_types::CertificateDer;
use serde_json::{Value, json};
use tahiti_azure::testing::Server;

const HOST: &str = "collector.test";
const MAX_REQUEST_BYTES: usize = 8 << 20;

/// A way for the fake to answer. It applies to every later request.
#[derive(Clone, Debug)]
pub enum CollectorFault {
    /// Every request is answered with this status.
    Status(u16),
    /// The first `n` requests are answered with this status, then the rest
    /// succeed.
    FailTimes(u16, usize),
    /// The first request is answered `429` with `Retry-After` in seconds,
    /// then the rest succeed.
    Throttle(u64),
    /// A partial success rejecting this many records.
    PartialSuccess(u64),
    /// `200` with this body.
    Body(Vec<u8>),
    /// No answer.
    Stall,
}

/// One request the collector accepted.
#[derive(Clone, Debug)]
pub struct ReceivedLogs {
    pub path: String,
    pub content_type: Option<String>,
    pub body: Value,
}

struct State {
    credential: String,
    requests: Mutex<Vec<ReceivedLogs>>,
    fault: Mutex<Option<CollectorFault>>,
    unauthorized: AtomicUsize,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The fake collector, stopped when dropped.
pub struct FakeCollector {
    server: Server,
    state: Arc<State>,
}

impl FakeCollector {
    /// Serves at `https://collector.test:<port>`, accepting only
    /// `Bearer <credential>`.
    ///
    /// # Panics
    ///
    /// Panics when the server cannot start.
    #[must_use]
    pub fn start(credential: &str) -> Self {
        let state = Arc::new(State {
            credential: format!("Bearer {credential}"),
            requests: Mutex::default(),
            fault: Mutex::default(),
            unauthorized: AtomicUsize::new(0),
        });
        let shared = Arc::clone(&state);
        let server = Server::start_as(HOST, move |request| {
            let state = Arc::clone(&shared);
            Box::pin(async move {
                let authorized = request
                    .headers()
                    .get(AUTHORIZATION)
                    .is_some_and(|value| value.as_bytes() == state.credential.as_bytes());
                if !authorized {
                    state.unauthorized.fetch_add(1, Ordering::SeqCst);
                    return status(StatusCode::UNAUTHORIZED);
                }
                let path = request.uri().path().to_owned();
                let content_type = request
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);
                let Ok(body) = Limited::new(request.into_body(), MAX_REQUEST_BYTES)
                    .collect()
                    .await
                else {
                    return status(StatusCode::PAYLOAD_TOO_LARGE);
                };
                let Ok(body) = serde_json::from_slice::<Value>(&body.to_bytes()) else {
                    return status(StatusCode::BAD_REQUEST);
                };
                let seen = {
                    let mut requests = lock(&state.requests);
                    requests.push(ReceivedLogs {
                        path,
                        content_type,
                        body,
                    });
                    requests.len()
                };
                let fault = lock(&state.fault).clone();
                answer(fault, seen).await
            })
        });
        Self { server, state }
    }

    /// The collector's origin, `https://collector.test:<port>`.
    #[must_use]
    pub fn url(&self) -> String {
        self.server.url()
    }

    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.server.address()
    }

    #[must_use]
    pub fn root(&self) -> CertificateDer<'static> {
        self.server.root()
    }

    pub fn fail(&self, fault: CollectorFault) {
        *lock(&self.state.fault) = Some(fault);
    }

    pub fn recover(&self) {
        *lock(&self.state.fault) = None;
    }

    /// Every authenticated request, in order.
    #[must_use]
    pub fn requests(&self) -> Vec<ReceivedLogs> {
        lock(&self.state.requests).clone()
    }

    /// Every log record received, in order.
    #[must_use]
    pub fn records(&self) -> Vec<Value> {
        self.requests()
            .iter()
            .flat_map(|request| {
                request.body["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
            })
            .collect()
    }

    /// How many requests lacked the credential.
    #[must_use]
    pub fn unauthorized(&self) -> usize {
        self.state.unauthorized.load(Ordering::SeqCst)
    }
}

fn status(code: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = code;
    response
}

fn json_body(code: StatusCode, body: &Value) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body.to_string())));
    *response.status_mut() = code;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

/// Answers the `seen`th request.
async fn answer(fault: Option<CollectorFault>, seen: usize) -> Response<Full<Bytes>> {
    let success = || json_body(StatusCode::OK, &json!({"partialSuccess": {}}));
    match fault {
        Some(CollectorFault::Status(code)) => {
            let mut response =
                status(StatusCode::from_u16(code).unwrap_or(StatusCode::IM_A_TEAPOT));
            response.headers_mut().insert(
                LOCATION,
                HeaderValue::from_static("https://elsewhere.test/v1/logs"),
            );
            response
        }
        Some(CollectorFault::FailTimes(code, times)) if seen <= times => {
            status(StatusCode::from_u16(code).unwrap_or(StatusCode::IM_A_TEAPOT))
        }
        Some(CollectorFault::Throttle(seconds)) if seen == 1 => {
            let mut response = status(StatusCode::TOO_MANY_REQUESTS);
            if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
                response.headers_mut().insert(RETRY_AFTER, value);
            }
            response
        }
        None | Some(CollectorFault::FailTimes(..) | CollectorFault::Throttle(_)) => success(),
        Some(CollectorFault::PartialSuccess(rejected)) => json_body(
            StatusCode::OK,
            &json!({"partialSuccess": {
                "rejectedLogRecords": rejected.to_string(),
                "errorMessage": "records rejected",
            }}),
        ),
        Some(CollectorFault::Body(body)) => {
            let mut response = Response::new(Full::new(Bytes::from(body)));
            response
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            response
        }
        Some(CollectorFault::Stall) => {
            tokio::time::sleep(Duration::from_secs(3_600)).await;
            success()
        }
    }
}
