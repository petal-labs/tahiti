use std::{
    collections::HashMap,
    fmt,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{
    Method, Request, StatusCode, Uri,
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HOST, LINK, LOCATION},
    response::Parts,
};
use http_body_util::Full;
use rustls_pki_types::CertificateDer;
use serde::Deserialize;
use tahiti_azure::{AccessToken, AzureError, AzureErrorKind, HttpsClient};
use tahiti_driver::CancellationToken;
use tahiti_supply_chain::{
    AttestationFuture, AttestationSource, ImageReference, MAX_ATTESTATION_BYTES, MAX_ATTESTATIONS,
};
use zeroize::Zeroizing;

use crate::{
    config::{DSSE_ARTIFACT_TYPE, OciConfig, valid_host},
    document::{
        self, Content, MAX_MANIFEST_BYTES, MAX_REFERRERS_BYTES, OCI_INDEX, OCI_MANIFEST, malformed,
    },
};

/// How long a pull token is reused. Azure Container Registry issues them
/// for longer; a short reuse bounds how long a revoked identity can pull.
pub const ACR_TOKEN_REUSE: Duration = Duration::from_secs(300);
/// The most repositories whose pull tokens are kept at once.
pub const MAX_CACHED_TOKENS: usize = 64;
const MAX_TOKEN_RESPONSE_BYTES: usize = 65_536;

fn unavailable() -> AzureError {
    AzureError::of(AzureErrorKind::Unavailable)
}

fn unauthenticated() -> AzureError {
    AzureError::of(AzureErrorKind::Unauthenticated)
}

#[derive(Deserialize)]
struct RefreshAnswer {
    refresh_token: Zeroizing<String>,
}

#[derive(Deserialize)]
struct AccessAnswer {
    access_token: Zeroizing<String>,
}

/// Reads an image's attestations from its OCI referrers in Azure Container
/// Registry (ADR-055).
///
/// For a digest it lists the referrers of type [`DSSE_ARTIFACT_TYPE`],
/// reads each one's manifest and its single envelope layer, and checks
/// every manifest and blob against its digest and size. It decides no
/// trust: admission verifies what it returns. Any failure, including an
/// answer it cannot read, fails the whole fetch, so admission fails closed.
pub struct OciAttestationSource {
    config: OciConfig,
    roots: Vec<CertificateDer<'static>>,
    registry: HttpsClient,
    tokens: Mutex<HashMap<String, (AccessToken, Instant)>>,
}

impl OciAttestationSource {
    /// A source trusting only `roots`, for the registry and every blob
    /// host.
    ///
    /// # Errors
    ///
    /// Returns a configuration error when no root is usable.
    pub fn new(config: OciConfig, roots: &[CertificateDer<'static>]) -> Result<Self, AzureError> {
        if roots.is_empty() {
            return Err(AzureError::of(AzureErrorKind::Configuration));
        }
        let mut registry = HttpsClient::new(&format!("https://{}", config.registry), roots)?;
        if let Some(address) = config.resolution(&config.host) {
            registry = registry.with_address(address);
        }
        Ok(Self {
            config,
            roots: roots.to_vec(),
            registry,
            tokens: Mutex::new(HashMap::new()),
        })
    }

    /// Fetches the attestation envelopes stored for `reference`.
    ///
    /// # Errors
    ///
    /// - `Configuration` for an image in another registry;
    /// - `Unauthenticated` when Entra or the registry refuses the identity;
    /// - `Malformed` for an answer that breaks the OCI or token protocol,
    ///   or content that does not match its digest or size;
    /// - `TooLarge` for more than [`MAX_ATTESTATIONS`] attestations, a
    ///   paged referrers answer, or content over its bound;
    /// - `Timeout` past the request or fetch deadline;
    /// - `Interrupted` when `cancellation` fires;
    /// - `Unavailable` for anything else.
    pub async fn fetch(
        &self,
        reference: &ImageReference,
        cancellation: &CancellationToken,
    ) -> Result<Vec<Vec<u8>>, AzureError> {
        let repository = reference
            .repository()
            .strip_prefix(self.config.registry.as_str())
            .and_then(|rest| rest.strip_prefix('/'))
            .ok_or_else(|| AzureError::of(AzureErrorKind::Configuration))?;
        tokio::time::timeout(
            self.config.deadline,
            self.fetch_from(repository, reference.digest(), cancellation),
        )
        .await
        .map_err(|_elapsed| AzureError::of(AzureErrorKind::Timeout))?
    }

    async fn fetch_from(
        &self,
        repository: &str,
        digest: &str,
        cancellation: &CancellationToken,
    ) -> Result<Vec<Vec<u8>>, AzureError> {
        let checkpoint = || {
            if cancellation.is_cancelled() {
                Err(AzureError::of(AzureErrorKind::Interrupted))
            } else {
                Ok(())
            }
        };
        checkpoint()?;
        let token = self.pull_token(repository).await?;
        checkpoint()?;
        let (parts, answer) = self
            .registry_get(
                repository,
                &token,
                &format!(
                    "/v2/{repository}/referrers/{digest}?artifactType={}",
                    form_encode(DSSE_ARTIFACT_TYPE)
                ),
                OCI_INDEX,
                MAX_REFERRERS_BYTES,
            )
            .await?;
        // One page is read; a registry paging the answer holds more
        // referrers than admission accepts.
        if parts.headers.contains_key(LINK) {
            return Err(AzureError::of(AzureErrorKind::TooLarge));
        }
        let manifests = document::attestation_manifests(&answer, MAX_ATTESTATIONS)?;
        let mut envelopes = Vec::with_capacity(manifests.len());
        for manifest in manifests {
            checkpoint()?;
            let (_parts, bytes) = self
                .registry_get(
                    repository,
                    &token,
                    &format!("/v2/{repository}/manifests/{}", manifest.digest),
                    OCI_MANIFEST,
                    MAX_MANIFEST_BYTES,
                )
                .await?;
            let layer = document::envelope_layer(&manifest, &bytes, digest, MAX_ATTESTATION_BYTES)?;
            checkpoint()?;
            envelopes.push(self.blob(repository, &token, &layer).await?);
        }
        Ok(envelopes)
    }

    /// A pull token for `repository`, reused for [`ACR_TOKEN_REUSE`].
    async fn pull_token(&self, repository: &str) -> Result<AccessToken, AzureError> {
        if let Some((token, until)) = self.cached().get(repository)
            && Instant::now() < *until
        {
            return Ok(token.clone());
        }
        let started = Instant::now();
        let entra = self.config.entra.token().await?;
        let entra = Zeroizing::new(form_encode(entra.secret()));
        let exchange = Zeroizing::new(format!(
            "grant_type=access_token&service={}&access_token={}",
            form_encode(&self.config.host),
            entra.as_str(),
        ));
        let refresh: RefreshAnswer = self.token_post("/oauth2/exchange", &exchange).await?;
        let refresh = Zeroizing::new(form_encode(&refresh.refresh_token));
        let request = Zeroizing::new(format!(
            "grant_type=refresh_token&service={}&scope={}&refresh_token={}",
            form_encode(&self.config.host),
            form_encode(&format!("repository:{repository}:pull")),
            refresh.as_str(),
        ));
        let access: AccessAnswer = self.token_post("/oauth2/token", &request).await?;
        let token = AccessToken::new(&access.access_token)?;
        let mut cached = self.cached();
        if cached.len() >= MAX_CACHED_TOKENS {
            cached.clear();
        }
        cached.insert(
            repository.to_owned(),
            (token.clone(), started + ACR_TOKEN_REUSE),
        );
        Ok(token)
    }

    fn cached(&self) -> std::sync::MutexGuard<'_, HashMap<String, (AccessToken, Instant)>> {
        self.tokens.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn token_post<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        form: &str,
    ) -> Result<T, AzureError> {
        let request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(HOST, self.registry.authority())
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from(form.as_bytes().to_vec())))
            .map_err(|_error| malformed())?;
        let (parts, answer) = self
            .registry
            .send(request, MAX_TOKEN_RESPONSE_BYTES, self.config.timeout)
            .await?;
        let answer = Zeroizing::new(answer.to_vec());
        match parts.status {
            StatusCode::OK => serde_json::from_slice(&answer).map_err(|_error| malformed()),
            StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                Err(unauthenticated())
            }
            _other => Err(unavailable()),
        }
    }

    async fn registry_get(
        &self,
        repository: &str,
        token: &AccessToken,
        path: &str,
        accept: &str,
        limit: usize,
    ) -> Result<(Parts, Bytes), AzureError> {
        let request = Request::get(path)
            .header(HOST, self.registry.authority())
            .header(ACCEPT, accept)
            .header(AUTHORIZATION, token.authorization()?)
            .body(Full::new(Bytes::new()))
            .map_err(|_error| malformed())?;
        let (parts, answer) = self
            .registry
            .send(request, limit, self.config.timeout)
            .await?;
        match parts.status {
            StatusCode::OK => Ok((parts, answer)),
            status => Err(self.refused(repository, status)),
        }
    }

    /// The error for a registry answer other than success. A refused token
    /// is forgotten, so the next fetch exchanges a new one.
    fn refused(&self, repository: &str, status: StatusCode) -> AzureError {
        if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
            self.cached().remove(repository);
            unauthenticated()
        } else {
            unavailable()
        }
    }

    /// Downloads `layer`, following one redirect to an allowed blob host
    /// without the registry's credential.
    async fn blob(
        &self,
        repository: &str,
        token: &AccessToken,
        layer: &Content,
    ) -> Result<Vec<u8>, AzureError> {
        let request = Request::get(format!("/v2/{repository}/blobs/{}", layer.digest))
            .header(HOST, self.registry.authority())
            .header(AUTHORIZATION, token.authorization()?)
            .body(Full::new(Bytes::new()))
            .map_err(|_error| malformed())?;
        let (parts, body) = self
            .registry
            .send(request, layer.size, self.config.timeout)
            .await?;
        let body = match parts.status {
            StatusCode::OK => body,
            StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT => self.redirected(&parts, layer.size).await?,
            status => return Err(self.refused(repository, status)),
        };
        layer.verify(&body)?;
        Ok(body.to_vec())
    }

    async fn redirected(&self, parts: &Parts, limit: usize) -> Result<Bytes, AzureError> {
        let location: Uri = parts
            .headers
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse().ok())
            .ok_or_else(malformed)?;
        let authority = location.authority().ok_or_else(unavailable)?;
        let host = authority.host();
        if location.scheme_str() != Some("https")
            || authority.as_str().contains('@')
            || !valid_host(host)
            || !self.config.blob_host_allowed(host)
        {
            return Err(unavailable());
        }
        let mut client = HttpsClient::new(&format!("https://{authority}"), &self.roots)?;
        if let Some(address) = self.config.resolution(host) {
            client = client.with_address(address);
        }
        let path = location
            .path_and_query()
            .map_or("/", |path| path.as_str())
            .to_owned();
        let request = Request::get(path)
            .header(HOST, authority.as_str())
            .body(Full::new(Bytes::new()))
            .map_err(|_error| malformed())?;
        let (parts, body) = client.send(request, limit, self.config.timeout).await?;
        if parts.status == StatusCode::OK {
            Ok(body)
        } else {
            Err(unavailable())
        }
    }
}

impl AttestationSource for OciAttestationSource {
    fn attestations<'a>(
        &'a self,
        reference: &'a ImageReference,
        cancellation: &'a CancellationToken,
    ) -> AttestationFuture<'a> {
        Box::pin(async move {
            self.fetch(reference, cancellation)
                .await
                .map_err(|_error| ())
        })
    }
}

impl fmt::Debug for OciAttestationSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OciAttestationSource")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Percent-encodes everything but unreserved characters.
fn form_encode(value: &str) -> String {
    value.bytes().fold(String::new(), |mut encoded, byte| {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _infallible = write!(encoded, "%{byte:02X}");
        }
        encoded
    })
}
