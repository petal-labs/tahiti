//! HTTP/1.1 relay inside an intercepted tunnel (ADR-021).

use std::{
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Instant,
};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, Method, Request, Response, StatusCode, Uri, Version, header};
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper::{body::Incoming, client::conn::http1::SendRequest};
use tokio::sync::Mutex;

use crate::{
    DenyReason, EgressDecision, EgressSubject, PolicyDecision, ProtocolDenial, QuotaKind,
    RedirectDenial, RequestSummary,
    proxy::{Inner, REQUEST_TIMEOUT, Record},
    quota::{BoxError, Direction, Meter, Metered},
    redirect::{LocationTarget, classify_location},
};

/// Most redirects one tunnel passes to the guest.
pub const MAX_REDIRECTS: usize = 10;

/// Longest request path kept in an audit record.
pub const MAX_AUDIT_PATH_BYTES: usize = 256;

pub(crate) type RelayBody = BoxBody<Bytes, BoxError>;
pub(crate) type UpstreamBody = Metered<Incoming>;

/// Headers that describe one hop and never cross the proxy, in either
/// direction. Names listed in `Connection` are removed as well.
const HOP_BY_HOP: &[HeaderName] = &[
    header::CONNECTION,
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::UPGRADE,
];
const LEGACY_HOP_BY_HOP: &[&str] = &["keep-alive", "proxy-connection"];

/// One tunnel's relay state: the bound subject, the approved destination,
/// and the single upstream connection.
pub(crate) struct Relay {
    pub inner: Arc<Inner>,
    pub subject: EgressSubject,
    pub name: String,
    pub port: u16,
    pub upstream: Mutex<SendRequest<UpstreamBody>>,
    pub redirects: AtomicUsize,
    pub tunnel: u64,
    pub requests: AtomicU64,
}

impl Relay {
    fn destination(&self) -> String {
        format!("{}:{}", self.name, self.port)
    }

    /// Records a decision about this tunnel. A failed record is reported so
    /// the caller can fail closed.
    fn record(&self, record: Record) -> bool {
        self.inner.record(record)
    }

    /// A record about this tunnel, carrying its subject, destination, and id.
    fn record_for(&self, decision: EgressDecision) -> Record {
        let mut record = Record::new(decision, Some(self.subject.clone()));
        record.destination = Some(self.destination());
        record.tunnel = Some(self.tunnel);
        record
    }

    fn protocol_denied(&self, denial: ProtocolDenial, status: StatusCode) -> Response<RelayBody> {
        let mut record = self.record_for(EgressDecision::ProtocolDenied);
        record.protocol_denial = Some(denial);
        let _recorded = self.record(record);
        empty_response(status)
    }

    fn quota_exceeded(&self, kind: QuotaKind) -> Response<RelayBody> {
        let mut record = self.record_for(EgressDecision::QuotaExceeded);
        record.quota = Some(kind);
        let _recorded = self.record(record);
        empty_response(StatusCode::TOO_MANY_REQUESTS)
    }

    /// True when a request names exactly this tunnel's host and port.
    fn names_destination(&self, host: &str, port: Option<u16>) -> bool {
        host.eq_ignore_ascii_case(&self.name) && port.unwrap_or(self.port) == self.port
    }
}

/// Handles one request from the guest inside the tunnel.
pub(crate) async fn handle_request(
    relay: Arc<Relay>,
    request: Request<Incoming>,
) -> Result<Response<RelayBody>, Infallible> {
    Ok(relay_request(&relay, request).await)
}

/// A forwarded request's audit state. Its completion record is written when
/// the last body holding it finishes or is dropped.
struct Exchange {
    relay: Arc<Relay>,
    sequence: u64,
    method: String,
    path: String,
    started: Instant,
    status: std::sync::Mutex<Option<u16>>,
    meter: Arc<Meter>,
}

impl Exchange {
    fn summary(&self) -> RequestSummary {
        RequestSummary {
            sequence: self.sequence,
            method: self.method.clone(),
            path: self.path.clone(),
            status: self.status.lock().ok().and_then(|status| *status),
            bytes_up: self.meter.bytes_up(),
            bytes_down: self.meter.bytes_down(),
            duration_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        let mut record = self.relay.record_for(EgressDecision::RequestCompleted);
        record.request = Some(self.summary());
        let _recorded = self.relay.record(record);
        if self.meter.exceeded() {
            let mut record = self.relay.record_for(EgressDecision::QuotaExceeded);
            record.quota = Some(QuotaKind::Bytes);
            record.request = Some(self.summary());
            let _recorded = self.relay.record(record);
        }
    }
}

/// The path without query or fragment, capped for the audit record.
fn redact_path(uri: &Uri) -> String {
    let path = uri.path();
    let mut end = path.len().min(MAX_AUDIT_PATH_BYTES);
    while !path.is_char_boundary(end) {
        end -= 1;
    }
    path[..end].to_owned()
}

#[allow(clippy::too_many_lines)]
async fn relay_request(relay: &Arc<Relay>, request: Request<Incoming>) -> Response<RelayBody> {
    if request.method() == Method::CONNECT {
        return relay.protocol_denied(
            ProtocolDenial::NestedConnect,
            StatusCode::METHOD_NOT_ALLOWED,
        );
    }
    if is_upgrade(request.headers()) {
        return relay.protocol_denied(ProtocolDenial::Upgrade, StatusCode::FORBIDDEN);
    }
    if let Some(authority) = request.uri().authority() {
        let https = request.uri().scheme_str() == Some("https");
        if !https
            || authority.as_str().contains('@')
            || !relay.names_destination(authority.host(), authority.port_u16())
        {
            return relay.protocol_denied(ProtocolDenial::HostMismatch, StatusCode::FORBIDDEN);
        }
    }
    let Some(host) = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return relay.protocol_denied(ProtocolDenial::MissingHost, StatusCode::BAD_REQUEST);
    };
    let (host_name, host_port) = match host.rsplit_once(':') {
        Some((name, port)) => (name, port.parse::<u16>().ok().or(Some(0))),
        None => (host, None),
    };
    if !relay.names_destination(host_name, host_port) {
        return relay.protocol_denied(ProtocolDenial::HostMismatch, StatusCode::FORBIDDEN);
    }

    // Budgets and the start record come before anything is forwarded:
    // retries count like any request, and an unrecorded request never leaves.
    let Some(now_ms) = relay.inner.now_ms() else {
        return empty_response(StatusCode::SERVICE_UNAVAILABLE);
    };
    if let Err(kind) = relay.inner.ledger.begin_request(&relay.subject, now_ms) {
        return relay.quota_exceeded(kind);
    }
    let (parts, body) = request.into_parts();
    let exchange = Arc::new(Exchange {
        relay: Arc::clone(relay),
        sequence: relay.requests.fetch_add(1, Ordering::SeqCst) + 1,
        method: parts.method.as_str().to_owned(),
        path: redact_path(&parts.uri),
        started: Instant::now(),
        status: std::sync::Mutex::new(None),
        meter: Arc::new(Meter::new(
            Arc::clone(&relay.inner.ledger),
            relay.subject.clone(),
            Arc::clone(&relay.inner.clock),
        )),
    });
    let mut started = relay.record_for(EgressDecision::RequestStarted);
    started.request = Some(exchange.summary());
    if !relay.record(started) {
        return empty_response(StatusCode::SERVICE_UNAVAILABLE);
    }

    let path = parts
        .uri
        .path_and_query()
        .map_or("/", |path| path.as_str())
        .to_owned();
    let guard: Arc<dyn Send + Sync> = exchange.clone();
    let body = Metered::new(
        body,
        Arc::clone(&exchange.meter),
        Direction::Up,
        Some(guard),
    );
    let mut upstream_request = Request::new(body);
    *upstream_request.method_mut() = parts.method;
    *upstream_request.version_mut() = Version::HTTP_11;
    let Ok(uri) = path.parse() else {
        return relay.protocol_denied(ProtocolDenial::NotHttp, StatusCode::BAD_REQUEST);
    };
    *upstream_request.uri_mut() = uri;
    *upstream_request.headers_mut() = strip_hop_by_hop(parts.headers);

    let response = {
        let mut upstream = relay.upstream.lock().await;
        upstream.send_request(upstream_request).await
    };
    // An upload cut at the byte budget never completes, whatever the
    // upstream made of it.
    if exchange.meter.upload_exceeded() {
        return empty_response(StatusCode::TOO_MANY_REQUESTS);
    }
    let Ok(response) = response else {
        return empty_response(StatusCode::BAD_GATEWAY);
    };
    if let Ok(mut status) = exchange.status.lock() {
        *status = Some(response.status().as_u16());
    }
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        return relay.protocol_denied(ProtocolDenial::Upgrade, StatusCode::BAD_GATEWAY);
    }
    let (mut parts, body) = response.into_parts();
    parts.headers = strip_hop_by_hop(parts.headers);
    if is_redirect(parts.status)
        && let Some(location) = parts.headers.get(header::LOCATION)
        && !vet_redirect(relay, location.as_bytes()).await
    {
        return empty_response(StatusCode::FORBIDDEN);
    }
    let meter = Arc::clone(&exchange.meter);
    let guard: Arc<dyn Send + Sync> = exchange;
    Response::from_parts(
        parts,
        Metered::new(body, meter, Direction::Down, Some(guard)).boxed(),
    )
}

/// Evaluates a redirect target with the full destination policy and records
/// the outcome. Returns whether the redirect may reach the guest.
async fn vet_redirect(relay: &Relay, location: &[u8]) -> bool {
    let mut record = relay.record_for(EgressDecision::RedirectAllowed);
    let hops = relay.redirects.fetch_add(1, Ordering::SeqCst) + 1;
    let denial = if hops > MAX_REDIRECTS {
        Some(RedirectDenial::LimitExceeded)
    } else {
        match classify_location(location) {
            Err(denial) => Some(denial),
            Ok(LocationTarget::SameOrigin) => {
                record.destination = Some(relay.destination());
                None
            }
            Ok(LocationTarget::Remote(target)) => {
                record.destination = Some(target.to_string());
                let verdict = tokio::time::timeout(
                    REQUEST_TIMEOUT,
                    relay.inner.policy.decide(&relay.subject, &target),
                )
                .await;
                match verdict {
                    Err(_elapsed) => Some(RedirectDenial::ResolutionFailed),
                    Ok(verdict) => {
                        let decision = verdict.decision();
                        record.resolved = verdict.into_resolved();
                        match decision {
                            PolicyDecision::Allow(_address) => None,
                            PolicyDecision::Deny(reason) => Some(match reason {
                                DenyReason::NotAllowed => RedirectDenial::NotAllowed,
                                DenyReason::IpLiteral => RedirectDenial::IpLiteral,
                                DenyReason::UnsafeAddress => RedirectDenial::UnsafeAddress,
                                DenyReason::ResolutionFailed => RedirectDenial::ResolutionFailed,
                            }),
                        }
                    }
                }
            }
        }
    };
    if let Some(denial) = denial {
        record.decision = EgressDecision::RedirectDenied;
        record.redirect_denial = Some(denial);
    }
    // An unrecorded redirect is withheld.
    relay.record(record) && denial.is_none()
}

fn is_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(header::UPGRADE)
        || headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}

const fn is_redirect(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

fn strip_hop_by_hop(mut headers: HeaderMap) -> HeaderMap {
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|token| HeaderName::from_bytes(token.trim().as_bytes()).ok())
        .collect();
    for name in HOP_BY_HOP.iter().chain(listed.iter()) {
        headers.remove(name);
    }
    for name in LEGACY_HOP_BY_HOP {
        headers.remove(*name);
    }
    headers
}

fn empty_response(status: StatusCode) -> Response<RelayBody> {
    let mut response = Response::new(
        Empty::new()
            .map_err(|never: Infallible| -> BoxError { match never {} })
            .boxed(),
    );
    *response.status_mut() = status;
    response
}
