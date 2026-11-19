use std::{pin::pin, sync::Arc};

use bytes::Bytes;
use http::{HeaderMap, Request, StatusCode, header::CONTENT_TYPE, response::Parts};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Body;
use hyper_util::rt::TokioIo;
use tahiti_protocol::{ErrorEnvelope, MAX_MESSAGE_BYTES, PROTOCOL_MAJOR, PROTOCOL_MINOR, decode};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::{ClientError, ClientErrorKind, endpoint::Endpoint};

pub(crate) const VERSION_HEADER: &str = "tahiti-protocol-version";

/// What a successful response must look like: its status, a JSON body or
/// none, and the lowest negotiated minor the operation accepts.
#[derive(Clone, Copy)]
pub(crate) enum Expect {
    /// The status and a JSON body.
    Json(StatusCode, u16),
    /// The status and no body.
    Empty(StatusCode, u16),
}

/// Sends one request on its own connection and returns the checked success
/// body. The connection is driven inside the returned future, so dropping
/// the future closes it.
pub(crate) async fn exchange(
    endpoint: &Endpoint,
    tls: &Arc<rustls::ClientConfig>,
    request: Request<Full<Bytes>>,
    expect: Expect,
) -> Result<Bytes, ClientError> {
    let transport = |_error| ClientError::of(ClientErrorKind::Transport);
    let stream = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
        .await
        .map_err(transport)?;
    let stream = TlsConnector::from(Arc::clone(tls))
        .connect(endpoint.server_name.clone(), stream)
        .await
        .map_err(transport)?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_error| ClientError::of(ClientErrorKind::Transport))?;
    let mut response = pin!(async move {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_error| ClientError::of(ClientErrorKind::Transport))?;
        let (parts, body) = response.into_parts();
        let body = read_bounded(body).await?;
        Ok::<_, ClientError>((parts, body))
    });
    let mut connection = pin!(connection);
    // A finished connection has delivered the response or failed it, and the
    // response future then resolves either way.
    let (parts, body) = tokio::select! {
        biased;
        response = &mut response => response?,
        _closed = &mut connection => response.await?,
    };
    accept(&parts, body, expect)
}

async fn read_bounded(body: hyper::body::Incoming) -> Result<Bytes, ClientError> {
    let limit = MAX_MESSAGE_BYTES as u64;
    if body.size_hint().lower() > limit {
        return Err(ClientError::of(ClientErrorKind::ResponseTooLarge));
    }
    match Limited::new(body, MAX_MESSAGE_BYTES).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(error) if error.is::<http_body_util::LengthLimitError>() => {
            Err(ClientError::of(ClientErrorKind::ResponseTooLarge))
        }
        Err(_error) => Err(ClientError::of(ClientErrorKind::Transport)),
    }
}

/// Checks status, negotiated version, and media type, and maps refusals to
/// their stable error.
fn accept(parts: &Parts, body: Bytes, expect: Expect) -> Result<Bytes, ClientError> {
    let malformed = || ClientError::of(ClientErrorKind::MalformedResponse);
    let (status, json, min_minor) = match expect {
        Expect::Json(status, min_minor) => (status, true, min_minor),
        Expect::Empty(status, min_minor) => (status, false, min_minor),
    };
    if parts.status == StatusCode::UPGRADE_REQUIRED {
        return Err(ClientError::of(ClientErrorKind::IncompatibleVersion));
    }
    if parts.status.is_client_error() || parts.status.is_server_error() {
        if !is_json(&parts.headers) {
            return Err(malformed());
        }
        let envelope: ErrorEnvelope = decode(&body).map_err(|_error| malformed())?;
        return Err(ClientError::server(parts.status.as_u16(), envelope.code));
    }
    if parts.status != status {
        return Err(malformed());
    }
    negotiated(&parts.headers, min_minor)?;
    let shaped = if json {
        is_json(&parts.headers)
    } else {
        body.is_empty()
    };
    if !shaped {
        return Err(malformed());
    }
    Ok(body)
}

/// The negotiated version must be this major and at most this minor: the
/// server selects the lower of the two minors. Below `min_minor` the server
/// lacks a guarantee the operation depends on, which is an incompatible
/// version.
fn negotiated(headers: &HeaderMap, min_minor: u16) -> Result<(), ClientError> {
    let malformed = || ClientError::of(ClientErrorKind::MalformedResponse);
    let value = headers
        .get(VERSION_HEADER)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(malformed)?;
    let (major, minor) = value.split_once('.').ok_or_else(malformed)?;
    let number = |text: &str| {
        if text.is_empty() || text.len() > 5 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(malformed());
        }
        text.parse::<u16>().map_err(|_error| malformed())
    };
    let (major, minor) = (number(major)?, number(minor)?);
    if major != PROTOCOL_MAJOR {
        return Err(ClientError::of(ClientErrorKind::IncompatibleVersion));
    }
    if minor > PROTOCOL_MINOR {
        return Err(malformed());
    }
    if minor < min_minor {
        return Err(ClientError::of(ClientErrorKind::IncompatibleVersion));
    }
    Ok(())
}

fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|essence| essence.trim().eq_ignore_ascii_case("application/json"))
}
