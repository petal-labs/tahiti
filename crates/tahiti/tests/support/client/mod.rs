#![allow(dead_code, clippy::all, clippy::pedantic)]
//! Versioned HTTPS client for the public Tahiti protocol (ADR-009, ADR-038).
//!
//! Every call validates its request before sending, speaks HTTP/1.1 over
//! TLS 1.3 with an optional mutual-TLS identity, and accepts only a response
//! that matches the published contract. Tenant identity comes from that
//! transport identity alone: no call takes a tenant, workspace, or principal.
//! Calls are unary; dropping a call's future cancels it on the wire.

mod endpoint;
mod error;
mod exchange;

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode, header::CONTENT_TYPE};
use http_body_util::Full;
use rustls::{RootCertStore, client::WebPkiServerVerifier};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use tahiti_protocol::{
    DirectoryCreateRequest, DirectoryCreateResult, ExecRequest, ExecResult, FileListRequest,
    FileListing, FileReadRequest, FileReadResult, FileWriteRequest, FileWriteResult, Lease,
    LeaseRenewRequest, PROTOCOL_MAJOR, PROTOCOL_MINOR, SandboxClaim, SandboxSpec, SandboxStatus,
    Validate, decode, encode, validate_identifier,
};

pub use error::{ClientError, ClientErrorKind};

use self::{
    endpoint::Endpoint,
    exchange::{Expect, VERSION_HEADER, exchange},
};

/// Published `operationId`s and the client method that implements each.
pub const OPERATIONS: [(&str, &str); 9] = [
    ("createSandbox", "create_sandbox"),
    ("releaseSandbox", "release_sandbox"),
    ("execSandbox", "exec"),
    ("readFile", "read_file"),
    ("listFiles", "list_files"),
    ("writeFile", "write_file"),
    ("createDirectory", "create_directory"),
    ("getLease", "get_lease"),
    ("renewLease", "renew_lease"),
];

/// Default deadline for one call, from connect to the last response byte.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// The first minor whose servers fence data-plane operations by lease. A
/// data-plane answer negotiated below it is `IncompatibleVersion`: that
/// server did not check the lease.
pub const LEASE_FENCED_MINOR: u16 = 6;

/// The first minor that serves `renewLease`. A renewal answer negotiated
/// below it is `IncompatibleVersion`.
pub const RENEWAL_MINOR: u16 = 7;

const IDEMPOTENCY_HEADER: &str = "idempotency-key";
const FILE_WRITE_HEADER: &str = "tahiti-file-write";
const LEASE_HEADER: &str = "tahiti-lease-id";

/// A client certificate chain and its private key for mutual TLS.
pub struct ClientIdentity {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl ClientIdentity {
    #[must_use]
    pub fn new(chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Self {
        Self { chain, key }
    }
}

/// A workspace-scoped key that deduplicates sandbox acquisition: 1 to 128
/// ASCII letters, digits, `.`, `_`, or `-`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    /// # Errors
    ///
    /// Returns `InvalidRequest` for an empty, oversized, or unsafe key.
    pub fn new(key: &str) -> Result<Self, ClientError> {
        let valid = (1..=128).contains(&key.len())
            && key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte));
        if !valid {
            return Err(ClientError::invalid_request());
        }
        Ok(Self(key.to_owned()))
    }
}

/// A client for one Tahiti endpoint.
#[derive(Clone)]
pub struct Client {
    endpoint: Endpoint,
    tls: Arc<rustls::ClientConfig>,
    timeout: Duration,
}

impl std::fmt::Debug for Client {
    /// Shows the origin and deadline only, never TLS key material.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Client")
            .field("authority", &self.endpoint.authority)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Creates a client for `base_url`, an `https://host[:port]` origin,
    /// trusting only `roots` and presenting `identity` when given.
    ///
    /// # Errors
    ///
    /// Returns `InvalidRequest` for a non-HTTPS origin, an origin with
    /// credentials, a path, or a query, no usable root, or unusable key
    /// material.
    pub fn new(
        base_url: &str,
        roots: &[CertificateDer<'static>],
        identity: Option<ClientIdentity>,
    ) -> Result<Self, ClientError> {
        let invalid = |_error| ClientError::invalid_request();
        let endpoint = Endpoint::parse(base_url)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut store = RootCertStore::empty();
        for root in roots {
            store.add(root.clone()).map_err(invalid)?;
        }
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(store), Arc::clone(&provider))
                .build()
                .map_err(|_error| ClientError::invalid_request())?;
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(invalid)?
            .with_webpki_verifier(verifier);
        let mut config = match identity {
            Some(identity) => builder
                .with_client_auth_cert(identity.chain, identity.key)
                .map_err(invalid)?,
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            endpoint,
            tls: Arc::new(config),
            timeout: DEFAULT_TIMEOUT,
        })
    }

    /// Replaces the per-call deadline.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// `createSandbox`: acquires a sandbox, deduplicated by `key`. The claim
    /// names the lease that the data-plane operations must present; a
    /// replay of the same key returns the same lease, even after it was
    /// released or expired.
    ///
    /// # Errors
    ///
    /// Any [`ClientErrorKind`]; `InvalidRequest` means nothing was sent.
    pub async fn create_sandbox(
        &self,
        key: &IdempotencyKey,
        spec: &SandboxSpec,
    ) -> Result<SandboxClaim, ClientError> {
        let mut request = self.json_request("/v1/sandboxes", spec)?;
        let key = HeaderValue::from_str(&key.0).map_err(|_error| ClientError::invalid_request())?;
        request.headers_mut().insert(IDEMPOTENCY_HEADER, key);
        self.call(request, 0).await
    }

    /// `releaseSandbox`: releases the claim made by
    /// [`Client::create_sandbox`] with the same `key`. Release is idempotent:
    /// a claim that is already released, has expired, or never existed
    /// reports `stopped`.
    ///
    /// # Errors
    ///
    /// Any [`ClientErrorKind`]; `InvalidRequest` means nothing was sent.
    pub async fn release_sandbox(
        &self,
        key: &IdempotencyKey,
        sandbox_id: &str,
    ) -> Result<SandboxStatus, ClientError> {
        validate_identifier(sandbox_id).map_err(|_error| ClientError::invalid_request())?;
        let path = format!("/v1/sandboxes/{sandbox_id}/release");
        let mut request = self.request(Method::POST, &path, Bytes::new())?;
        let key = HeaderValue::from_str(&key.0).map_err(|_error| ClientError::invalid_request())?;
        request.headers_mut().insert(IDEMPOTENCY_HEADER, key);
        self.call(request, 0).await
    }

    /// `execSandbox` (protocol 1.9): executes a command under `lease_id` and
    /// returns its bounded [`ExecResult`].
    ///
    /// # Errors
    ///
    /// Any [`ClientErrorKind`]; `InvalidRequest` means nothing was sent.
    pub async fn exec(
        &self,
        lease_id: &str,
        request: &ExecRequest,
    ) -> Result<ExecResult, ClientError> {
        let request = leased(lease_id, self.json_request("/v1/exec", request)?)?;
        self.call(request, 9).await
    }

    /// `execSandbox` negotiated at protocol 1.8: expects HTTP 202 Accepted with
    /// an empty body.
    ///
    /// # Errors
    ///
    /// Any [`ClientErrorKind`]; `InvalidRequest` means nothing was sent.
    pub async fn exec_v1_8(
        &self,
        lease_id: &str,
        request: &ExecRequest,
    ) -> Result<(), ClientError> {
        let mut request = leased(lease_id, self.json_request("/v1/exec", request)?)?;
        request
            .headers_mut()
            .insert(VERSION_HEADER, HeaderValue::from_static("1.8"));
        self.send(
            request,
            Expect::Empty(StatusCode::ACCEPTED, LEASE_FENCED_MINOR),
        )
        .await
        .map(|_body| ())
    }

    /// `readFile`: reads one bounded byte range under `lease_id`.
    ///
    /// # Errors
    ///
    /// Any [`ClientErrorKind`]; `InvalidRequest` means nothing was sent.
    pub async fn read_file(
        &self,
        lease_id: &str,
        request: &FileReadRequest,
    ) -> Result<FileReadResult, ClientError> {
        let request = leased(lease_id, self.json_request("/v1/files/read", request)?)?;
        self.call(request, LEASE_FENCED_MINOR).await
    }

    /// `listFiles`: lists one directory under `lease_id`.
    ///
    /// # Errors
    ///
    /// Any [`ClientErrorKind`]; `InvalidRequest` means nothing was sent.
    pub async fn list_files(
        &self,
        lease_id: &str,
        request: &FileListRequest,
    ) -> Result<FileListing, ClientError> {
        let request = leased(lease_id, self.json_request("/v1/files/list", request)?)?;
        self.call(request, LEASE_FENCED_MINOR).await
    }

    /// `writeFile`: atomically writes `content` under `lease_id`. The
    /// content must match the request's declared size and SHA-256.
    ///
    /// # Errors
    ///
    /// Any [`ClientErrorKind`]; `InvalidRequest` means nothing was sent.
    pub async fn write_file(
        &self,
        lease_id: &str,
        request: &FileWriteRequest,
        content: &[u8],
    ) -> Result<FileWriteResult, ClientError> {
        let header = encode(request).map_err(|_error| ClientError::invalid_request())?;
        let digest = Sha256::digest(content);
        let matches = u64::try_from(content.len()).is_ok_and(|size| size == request.size)
            && hex(&digest) == request.sha256;
        if !matches {
            return Err(ClientError::invalid_request());
        }
        let mut http = self.request(
            Method::POST,
            "/v1/files/write",
            Bytes::copy_from_slice(content),
        )?;
        let headers = http.headers_mut();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        headers.insert(
            FILE_WRITE_HEADER,
            HeaderValue::from_bytes(&header).map_err(|_error| ClientError::invalid_request())?,
        );
        self.call(leased(lease_id, http)?, LEASE_FENCED_MINOR).await
    }

    /// `createDirectory`: creates one directory under `lease_id`.
    ///
    /// # Errors
    ///
    /// Any [`ClientErrorKind`]; `InvalidRequest` means nothing was sent.
    pub async fn create_directory(
        &self,
        lease_id: &str,
        request: &DirectoryCreateRequest,
    ) -> Result<DirectoryCreateResult, ClientError> {
        let request = leased(lease_id, self.json_request("/v1/files/mkdir", request)?)?;
        self.call(request, LEASE_FENCED_MINOR).await
    }

    /// `getLease`: reads one lease.
    ///
    /// # Errors
    ///
    /// Any [`ClientErrorKind`]; `InvalidRequest` means nothing was sent.
    pub async fn get_lease(&self, lease_id: &str) -> Result<Lease, ClientError> {
        validate_identifier(lease_id).map_err(|_error| ClientError::invalid_request())?;
        let request = self.request(Method::GET, &format!("/v1/leases/{lease_id}"), Bytes::new())?;
        self.call(request, 0).await
    }

    /// `renewLease`: extends `lease_id` by the server's configured lease
    /// duration. The request names the lease's sandbox and no duration; a
    /// lease that is released, expired, superseded, or another workload's
    /// fails as `stale_lease`.
    ///
    /// # Errors
    ///
    /// Any [`ClientErrorKind`]; `InvalidRequest` means nothing was sent.
    pub async fn renew_lease(
        &self,
        lease_id: &str,
        request: &LeaseRenewRequest,
    ) -> Result<Lease, ClientError> {
        validate_identifier(lease_id).map_err(|_error| ClientError::invalid_request())?;
        let path = format!("/v1/leases/{lease_id}/renew");
        let request = self.json_request(&path, request)?;
        self.call(request, RENEWAL_MINOR).await
    }

    fn json_request<T: Serialize + Validate>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<Request<Full<Bytes>>, ClientError> {
        let body = encode(body).map_err(|_error| ClientError::invalid_request())?;
        let mut request = self.request(Method::POST, path, Bytes::from(body))?;
        request
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Ok(request)
    }

    fn request(
        &self,
        method: Method,
        path: &str,
        body: Bytes,
    ) -> Result<Request<Full<Bytes>>, ClientError> {
        Request::builder()
            .method(method)
            .uri(path)
            .header(http::header::HOST, &self.endpoint.authority)
            .header(VERSION_HEADER, format!("{PROTOCOL_MAJOR}.{PROTOCOL_MINOR}"))
            .body(Full::new(body))
            .map_err(|_error| ClientError::invalid_request())
    }

    async fn call<T: DeserializeOwned + Validate>(
        &self,
        request: Request<Full<Bytes>>,
        min_minor: u16,
    ) -> Result<T, ClientError> {
        let body = self
            .send(request, Expect::Json(StatusCode::OK, min_minor))
            .await?;
        decode(&body).map_err(|_error| ClientError::of(ClientErrorKind::MalformedResponse))
    }

    async fn send(
        &self,
        request: Request<Full<Bytes>>,
        expect: Expect,
    ) -> Result<Bytes, ClientError> {
        tokio::time::timeout(
            self.timeout,
            exchange(&self.endpoint, &self.tls, request, expect),
        )
        .await
        .map_err(|_elapsed| ClientError::of(ClientErrorKind::Timeout))?
    }
}

/// Names the lease a data-plane request acts under; an invalid lease ID
/// fails before anything is sent.
fn leased(
    lease_id: &str,
    mut request: Request<Full<Bytes>>,
) -> Result<Request<Full<Bytes>>, ClientError> {
    validate_identifier(lease_id).map_err(|_error| ClientError::invalid_request())?;
    let lease = HeaderValue::from_str(lease_id).map_err(|_error| ClientError::invalid_request())?;
    request.headers_mut().insert(LEASE_HEADER, lease);
    Ok(request)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            let _written = write!(text, "{byte:02x}");
            text
        })
}
