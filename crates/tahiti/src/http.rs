//! Protocol 1.8 over HTTP/1.1: routing, bounded input, version negotiation,
//! and redacted error envelopes.
//!
//! Checks run in a fixed order, and each refuses before anything later runs:
//! identity-bearing headers, the route, the negotiated version, the caller's
//! certificate identity, and then the closed request schema.

use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header::CONTENT_TYPE};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::{Body as _, Incoming};
use rustls_pki_types::CertificateDer;
use serde::{Serialize, de::DeserializeOwned};
use tahiti_auth::AuthorizationContext;
use tahiti_manager::{Clock, StateStore};
use tahiti_protocol::{
    DirectoryCreateRequest, ErrorCode, ExecRequest, FileListRequest, FileReadRequest,
    FileWriteRequest, LeaseRenewRequest, MAX_MESSAGE_BYTES, MAX_WRITE_BYTES, PROTOCOL_MAJOR,
    PROTOCOL_MINOR, ProtocolVersion, SandboxSpec, Validate, decode, encode, negotiate,
    validate_identifier,
};

use crate::{
    Service, ServiceError, ServiceErrorKind,
    operator::{BrowserProfileRequest, ExhaustedSandboxClear, VolumeLifecycleRequest},
};

const VERSION_HEADER: &str = "tahiti-protocol-version";
const IDEMPOTENCY_HEADER: &str = "idempotency-key";
const LEASE_HEADER: &str = "tahiti-lease-id";
const FILE_WRITE_HEADER: &str = "tahiti-file-write";
/// The first minor that fences the data plane by lease (ADR-041).
const LEASE_FENCED_MINOR: u16 = 6;
/// The first minor that serves `renewLease`.
const RENEWAL_MINOR: u16 = 7;

/// The verified client certificate chain of one connection.
pub(crate) type PeerChain = Option<Arc<Vec<CertificateDer<'static>>>>;

enum Operation {
    CreateSandbox,
    ReleaseSandbox(String),
    Exec,
    ReadFile,
    ListFiles,
    WriteFile,
    CreateDirectory,
    GetLease(String),
    RenewLease(String),
    /// Operator commands (#145, #189, #190), authorized by the operator
    /// bindings.
    ClearExhaustedSandbox,
    RetireVolume,
    RecoverVolume,
    ConfirmVolumeDestroyed,
    DeleteBrowserProfile,
    ConfirmBrowserProfileDestroyed,
}

impl Operation {
    /// The lowest negotiated minor whose guarantees the operation needs.
    const fn min_minor(&self) -> u16 {
        match self {
            Self::CreateSandbox
            | Self::ReleaseSandbox(_)
            | Self::GetLease(_)
            | Self::ClearExhaustedSandbox
            | Self::RetireVolume
            | Self::RecoverVolume
            | Self::ConfirmVolumeDestroyed
            | Self::DeleteBrowserProfile
            | Self::ConfirmBrowserProfileDestroyed => 0,
            Self::Exec
            | Self::ReadFile
            | Self::ListFiles
            | Self::WriteFile
            | Self::CreateDirectory => LEASE_FENCED_MINOR,
            Self::RenewLease(_) => RENEWAL_MINOR,
        }
    }
}

impl Operation {
    /// Whether the operator bindings authorize it, not the workload ones.
    const fn is_operator(&self) -> bool {
        matches!(
            self,
            Self::ClearExhaustedSandbox
                | Self::RetireVolume
                | Self::RecoverVolume
                | Self::ConfirmVolumeDestroyed
                | Self::DeleteBrowserProfile
                | Self::ConfirmBrowserProfileDestroyed
        )
    }
}

enum Reply {
    Json(Vec<u8>),
    Accepted,
}

/// Serves one request. Every answer, refusals included, is a protocol
/// response: a success body or a redacted error envelope.
pub(crate) async fn handle<S, C>(
    service: &Arc<Service<S, C>>,
    peer: PeerChain,
    request: Request<Incoming>,
) -> Response<Full<Bytes>>
where
    S: StateStore + 'static,
    C: Clock + Clone + 'static,
{
    let mut negotiated = PROTOCOL_MINOR;
    match serve(service, peer.as_deref(), request, &mut negotiated).await {
        Ok(Reply::Json(body)) => response(StatusCode::OK, negotiated, Some(body)),
        Ok(Reply::Accepted) => response(StatusCode::ACCEPTED, negotiated, None),
        Err(error) => refusal(error, negotiated),
    }
}

/// The redacted envelope for `error`.
pub(crate) fn refusal(error: ServiceError, negotiated: u16) -> Response<Full<Bytes>> {
    let body = encode(&error.envelope_for(negotiated)).unwrap_or_default();
    response(error.status(), negotiated, Some(body))
}

async fn serve<S, C>(
    service: &Arc<Service<S, C>>,
    peer: Option<&Vec<CertificateDer<'static>>>,
    request: Request<Incoming>,
    negotiated: &mut u16,
) -> Result<Reply, ServiceError>
where
    S: StateStore + 'static,
    C: Clock + Clone + 'static,
{
    let (parts, body) = request.into_parts();
    if parts
        .headers
        .keys()
        .any(|name| asserts_identity(name.as_str()))
    {
        return Err(ServiceError::new(ServiceErrorKind::UntrustedIdentity));
    }
    let operation = route(&parts.method, parts.uri.path(), parts.uri.query())?;
    *negotiated = negotiate_header(&parts.headers)?;
    if *negotiated < operation.min_minor() {
        return Err(ServiceError::new(ServiceErrorKind::IncompatibleVersion));
    }
    let now = service.now_unix_ms()?;
    if operation.is_operator() {
        return serve_operator(service, peer, now, operation, &parts.headers, body).await;
    }
    let authorization = service
        .identities()
        .authorize(peer.map(Vec::as_slice), now)?;
    let headers = &parts.headers;
    match operation {
        Operation::CreateSandbox => {
            let key = header(headers, IDEMPOTENCY_HEADER)?;
            let spec: SandboxSpec = json_body(headers, body).await?;
            let claim = service.create_sandbox(&authorization, key, spec).await?;
            reply(&claim)
        }
        Operation::ReleaseSandbox(sandbox_id) => {
            let key = header(headers, IDEMPOTENCY_HEADER)?;
            empty_body(body).await?;
            reply(&service.release_sandbox(&authorization, key, &sandbox_id)?)
        }
        Operation::GetLease(lease_id) => {
            empty_body(body).await?;
            reply(&service.get_lease(&authorization, &lease_id)?)
        }
        Operation::RenewLease(lease_id) => {
            let request: LeaseRenewRequest = json_body(headers, body).await?;
            reply(
                &service
                    .renew_lease(&authorization, &lease_id, &request)
                    .await?,
            )
        }
        Operation::Exec => {
            let lease_id = lease(headers)?;
            let request: ExecRequest = json_body(headers, body).await?;
            service.exec(&authorization, lease_id, request)?;
            Ok(Reply::Accepted)
        }
        Operation::ReadFile => {
            let lease_id = lease(headers)?;
            let request: FileReadRequest = json_body(headers, body).await?;
            reply(
                &service
                    .read_file(&authorization, lease_id, &request)
                    .await?,
            )
        }
        Operation::ListFiles => {
            let lease_id = lease(headers)?;
            let request: FileListRequest = json_body(headers, body).await?;
            reply(
                &service
                    .list_files(&authorization, lease_id, &request)
                    .await?,
            )
        }
        Operation::CreateDirectory => {
            let lease_id = lease(headers)?;
            let request: DirectoryCreateRequest = json_body(headers, body).await?;
            reply(
                &service
                    .create_directory(&authorization, lease_id, &request)
                    .await?,
            )
        }
        Operation::WriteFile => write(service, &authorization, headers, body).await,
        // Served above, under operator authorization.
        Operation::ClearExhaustedSandbox
        | Operation::RetireVolume
        | Operation::RecoverVolume
        | Operation::ConfirmVolumeDestroyed
        | Operation::DeleteBrowserProfile
        | Operation::ConfirmBrowserProfileDestroyed => {
            Err(ServiceError::new(ServiceErrorKind::UnknownOperation))
        }
    }
}

/// Serves one operator command, authorized by the operator bindings.
async fn serve_operator<S, C>(
    service: &Arc<Service<S, C>>,
    peer: Option<&Vec<CertificateDer<'static>>>,
    now: u64,
    operation: Operation,
    headers: &HeaderMap,
    body: Incoming,
) -> Result<Reply, ServiceError>
where
    S: StateStore + 'static,
    C: Clock + Clone + 'static,
{
    let operator = service
        .operators()
        .authorize(peer.map(Vec::as_slice), now)?;
    match operation {
        Operation::ClearExhaustedSandbox => {
            let request: ExhaustedSandboxClear = json_body(headers, body).await?;
            reply(&service.clear_exhausted_sandbox(&operator, &request).await?)
        }
        Operation::RetireVolume => {
            let request: VolumeLifecycleRequest = json_body(headers, body).await?;
            reply(&service.retire_volume(&operator, &request).await?)
        }
        Operation::RecoverVolume => {
            let request: VolumeLifecycleRequest = json_body(headers, body).await?;
            reply(&service.recover_volume(&operator, &request).await?)
        }
        Operation::ConfirmVolumeDestroyed => {
            let request: VolumeLifecycleRequest = json_body(headers, body).await?;
            reply(
                &service
                    .confirm_volume_destroyed(&operator, &request)
                    .await?,
            )
        }
        Operation::DeleteBrowserProfile => {
            let request: BrowserProfileRequest = json_body(headers, body).await?;
            reply(&service.delete_browser_profile(&operator, &request).await?)
        }
        Operation::ConfirmBrowserProfileDestroyed => {
            let request: BrowserProfileRequest = json_body(headers, body).await?;
            reply(
                &service
                    .confirm_browser_profile_destroyed(&operator, &request)
                    .await?,
            )
        }
        _workload => Err(ServiceError::new(ServiceErrorKind::UnknownOperation)),
    }
}

async fn write<S, C>(
    service: &Arc<Service<S, C>>,
    authorization: &AuthorizationContext,
    headers: &HeaderMap,
    body: Incoming,
) -> Result<Reply, ServiceError>
where
    S: StateStore + 'static,
    C: Clock + Clone + 'static,
{
    let lease_id = lease(headers)?;
    let request: FileWriteRequest = decode_versioned(
        headers
            .get(FILE_WRITE_HEADER)
            .ok_or(ServiceError::invalid_request())?
            .as_bytes(),
    )?;
    if media_type(headers) != Some("application/octet-stream") {
        return Err(ServiceError::invalid_request());
    }
    let limit = usize::try_from(MAX_WRITE_BYTES).map_err(|_error| ServiceError::internal())?;
    let content = bounded(headers, body, limit).await?;
    reply(
        &service
            .write_file(authorization, lease_id, &request, &content)
            .await?,
    )
}

fn route(method: &Method, path: &str, query: Option<&str>) -> Result<Operation, ServiceError> {
    if query.is_some() {
        return Err(ServiceError::invalid_request());
    }
    let segments: Vec<&str> = path
        .strip_prefix("/v1/")
        .ok_or(ServiceError::new(ServiceErrorKind::UnknownOperation))?
        .split('/')
        .collect();
    let (expected, operation) = match segments.as_slice() {
        ["sandboxes"] => (Method::POST, Operation::CreateSandbox),
        ["sandboxes", id, "release"] => (Method::POST, Operation::ReleaseSandbox(identifier(id)?)),
        ["exec"] => (Method::POST, Operation::Exec),
        ["files", "read"] => (Method::POST, Operation::ReadFile),
        ["files", "list"] => (Method::POST, Operation::ListFiles),
        ["files", "write"] => (Method::POST, Operation::WriteFile),
        ["files", "mkdir"] => (Method::POST, Operation::CreateDirectory),
        ["leases", id] => (Method::GET, Operation::GetLease(identifier(id)?)),
        ["leases", id, "renew"] => (Method::POST, Operation::RenewLease(identifier(id)?)),
        ["operator", "sandboxes", "clear-exhausted"] => {
            (Method::POST, Operation::ClearExhaustedSandbox)
        }
        ["operator", "volumes", "retire"] => (Method::POST, Operation::RetireVolume),
        ["operator", "volumes", "recover"] => (Method::POST, Operation::RecoverVolume),
        ["operator", "volumes", "confirm-destroyed"] => {
            (Method::POST, Operation::ConfirmVolumeDestroyed)
        }
        ["operator", "browser-profiles", "delete"] => {
            (Method::POST, Operation::DeleteBrowserProfile)
        }
        ["operator", "browser-profiles", "confirm-destroyed"] => {
            (Method::POST, Operation::ConfirmBrowserProfileDestroyed)
        }
        _ => return Err(ServiceError::new(ServiceErrorKind::UnknownOperation)),
    };
    if method != expected {
        return Err(ServiceError::new(ServiceErrorKind::MethodNotAllowed));
    }
    Ok(operation)
}

fn identifier(segment: &str) -> Result<String, ServiceError> {
    validate_identifier(segment).map_err(|_error| ServiceError::invalid_request())?;
    Ok(segment.to_owned())
}

/// Tenant, workspace, run, and principal come from the certificate alone
/// (ADR-003): a header that asserts any of them, or carries a bearer or
/// forwarded credential, is refused even when it matches.
fn asserts_identity(name: &str) -> bool {
    const SEGMENTS: [&str; 7] = [
        "tenant",
        "workspace",
        "run",
        "principal",
        "identity",
        "spiffe",
        "subject",
    ];
    matches!(
        name,
        "authorization" | "proxy-authorization" | "cookie" | "forwarded"
    ) || name.contains("client-cert")
        || name.split('-').any(|segment| SEGMENTS.contains(&segment))
}

/// The negotiated minor: this major, and the lower of the two minors.
fn negotiate_header(headers: &HeaderMap) -> Result<u16, ServiceError> {
    let invalid = ServiceError::invalid_request;
    let value = headers
        .get(VERSION_HEADER)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(invalid)?;
    let (major, minor) = value.split_once('.').ok_or_else(invalid)?;
    let number = |text: &str| {
        if text.is_empty() || text.len() > 5 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid());
        }
        text.parse::<u16>().map_err(|_error| invalid())
    };
    let (major, minor) = (number(major)?, number(minor)?);
    if major != PROTOCOL_MAJOR {
        return Err(ServiceError::new(ServiceErrorKind::IncompatibleVersion));
    }
    Ok(minor.min(PROTOCOL_MINOR))
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, ServiceError> {
    let mut values = headers.get_all(name).iter();
    let value = values.next().ok_or(ServiceError::invalid_request())?;
    if values.next().is_some() {
        return Err(ServiceError::invalid_request());
    }
    value
        .to_str()
        .map_err(|_error| ServiceError::invalid_request())
}

fn lease(headers: &HeaderMap) -> Result<&str, ServiceError> {
    let lease_id = header(headers, LEASE_HEADER)?;
    validate_identifier(lease_id).map_err(|_error| ServiceError::invalid_request())?;
    Ok(lease_id)
}

fn media_type(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
}

async fn json_body<T>(headers: &HeaderMap, body: Incoming) -> Result<T, ServiceError>
where
    T: DeserializeOwned + Validate + Versioned,
{
    if !media_type(headers).is_some_and(|essence| essence.eq_ignore_ascii_case("application/json"))
    {
        return Err(ServiceError::invalid_request());
    }
    let bytes = bounded(headers, body, MAX_MESSAGE_BYTES).await?;
    decode_versioned(&bytes)
}

/// Decodes a closed, validated model whose own version is this major.
fn decode_versioned<T>(bytes: &[u8]) -> Result<T, ServiceError>
where
    T: DeserializeOwned + Validate + Versioned,
{
    let value: T = decode(bytes).map_err(|error| match error.envelope().code {
        ErrorCode::MessageTooLarge => ServiceError::new(ServiceErrorKind::MessageTooLarge),
        ErrorCode::IncompatibleVersion => ServiceError::new(ServiceErrorKind::IncompatibleVersion),
        _ => ServiceError::invalid_request(),
    })?;
    // Decoding already validated the model, which includes its version's
    // major; negotiating again keeps that explicit at this boundary.
    negotiate(value.version())
        .map_err(|_error| ServiceError::new(ServiceErrorKind::IncompatibleVersion))?;
    Ok(value)
}

async fn empty_body(body: Incoming) -> Result<(), ServiceError> {
    let bytes = bounded(&HeaderMap::new(), body, MAX_MESSAGE_BYTES).await?;
    if bytes.is_empty() {
        Ok(())
    } else {
        Err(ServiceError::invalid_request())
    }
}

/// Reads at most `limit` bytes; a larger body is refused before it is read
/// when its length is declared.
async fn bounded(headers: &HeaderMap, body: Incoming, limit: usize) -> Result<Bytes, ServiceError> {
    let too_large = ServiceError::new(ServiceErrorKind::MessageTooLarge);
    let declared = headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if declared.is_some_and(|length| length > limit as u64)
        || body.size_hint().lower() > limit as u64
    {
        return Err(too_large);
    }
    match Limited::new(body, limit).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(error) if error.is::<http_body_util::LengthLimitError>() => Err(too_large),
        Err(_error) => Err(ServiceError::invalid_request()),
    }
}

fn reply<T: Serialize>(value: &T) -> Result<Reply, ServiceError> {
    serde_json::to_vec(value)
        .map(Reply::Json)
        .map_err(|_error| ServiceError::internal())
}

fn response(status: StatusCode, negotiated: u16, body: Option<Vec<u8>>) -> Response<Full<Bytes>> {
    let json = body.is_some();
    let mut response = Response::new(Full::new(Bytes::from(body.unwrap_or_default())));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    if let Ok(version) = HeaderValue::from_str(&format!("{PROTOCOL_MAJOR}.{negotiated}")) {
        headers.insert(VERSION_HEADER, version);
    }
    if json {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }
    response
}

/// A request model's own protocol version.
trait Versioned {
    fn version(&self) -> ProtocolVersion;
}

macro_rules! versioned {
    ($($model:ty),*) => {
        $(impl Versioned for $model {
            fn version(&self) -> ProtocolVersion {
                self.version
            }
        })*
    };
}

versioned!(
    SandboxSpec,
    LeaseRenewRequest,
    ExecRequest,
    FileReadRequest,
    FileListRequest,
    FileWriteRequest,
    DirectoryCreateRequest,
    ExhaustedSandboxClear,
    VolumeLifecycleRequest,
    BrowserProfileRequest
);
