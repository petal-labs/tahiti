//! HTTP/1.1 relay inside an intercepted tunnel (ADR-021).

use std::{
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, Method, Request, Response, StatusCode, Version, header};
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper::{body::Incoming, client::conn::http1::SendRequest};
use tokio::sync::Mutex;

use crate::{
    DenyReason, EgressDecision, EgressSubject, PolicyDecision, ProtocolDenial, RedirectDenial,
    proxy::{Inner, REQUEST_TIMEOUT, Record},
    redirect::{LocationTarget, classify_location},
};

/// Most redirects one tunnel passes to the guest.
pub const MAX_REDIRECTS: usize = 10;

pub(crate) type RelayBody = BoxBody<Bytes, hyper::Error>;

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
    pub upstream: Mutex<SendRequest<Incoming>>,
    pub redirects: AtomicUsize,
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

    fn protocol_denied(&self, denial: ProtocolDenial, status: StatusCode) -> Response<RelayBody> {
        let mut record = Record::new(EgressDecision::ProtocolDenied, Some(self.subject.clone()));
        record.destination = Some(self.destination());
        record.protocol_denial = Some(denial);
        let _recorded = self.record(record);
        empty_response(status)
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

async fn relay_request(relay: &Relay, request: Request<Incoming>) -> Response<RelayBody> {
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

    let (parts, body) = request.into_parts();
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", |path| path.as_str())
        .to_owned();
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
        match upstream.send_request(upstream_request).await {
            Ok(response) => response,
            Err(_error) => return empty_response(StatusCode::BAD_GATEWAY),
        }
    };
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
    Response::from_parts(parts, body.boxed())
}

/// Evaluates a redirect target with the full destination policy and records
/// the outcome. Returns whether the redirect may reach the guest.
async fn vet_redirect(relay: &Relay, location: &[u8]) -> bool {
    let mut record = Record::new(EgressDecision::RedirectAllowed, Some(relay.subject.clone()));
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
    let mut response = Response::new(Empty::new().map_err(|never| match never {}).boxed());
    *response.status_mut() = status;
    response
}
