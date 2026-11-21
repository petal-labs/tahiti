//! An in-process OCI registry with Azure Container Registry's token
//! endpoints, and a separate blob store its downloads may redirect to, both
//! served over real TLS, for tests and the recovery suite.
//!
//! The registry serves under any host name, so an image reference can name
//! it without a port; a client pins the host to [`FakeRegistry::address`].
//! Like ACR, the registry exchanges one Entra token for a refresh token at
//! `/oauth2/exchange`, issues pull tokens for one repository at
//! `/oauth2/token`, and refuses any `/v2` request without a pull token for
//! that repository.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use http::{
    HeaderValue, Method, Request, Response, StatusCode,
    header::{AUTHORIZATION, CONTENT_TYPE, LINK, LOCATION},
};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use rustls_pki_types::CertificateDer;
use serde_json::{Value, json};
use tahiti_azure::testing::Server;

use crate::{
    DSSE_ARTIFACT_TYPE,
    document::{OCI_INDEX, OCI_MANIFEST, sha256},
};

/// The blob store's host.
pub const STORAGE_HOST: &str = "storage.test";
const MAX_FORM_BYTES: usize = 65_536;
const EMPTY_CONFIG: &str = "{}";
/// The key ID [`signed_attestations`] signs with and [`trust_policy`]
/// trusts.
pub const SIGNING_KEY_ID: &str = "fixture-release";
const SIGNING_SEED: [u8; 32] = [7; 32];

/// A request the fake answers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    Exchange,
    Token,
    Referrers,
    Manifest,
    Blob,
    Storage,
}

/// A way for the fake to answer. It applies to every later request on its
/// route until [`FakeRegistry::recover`].
#[derive(Clone, Debug)]
pub enum RegistryFault {
    /// Requests on the route are answered with this status.
    Status(Route, u16),
    /// Requests on the route get `200` with this body.
    Body(Route, Vec<u8>),
    /// Requests on the route are never answered.
    Stall(Route),
    /// Blobs are served with one byte changed.
    TamperedBlob,
    /// Manifests are served with one byte changed.
    TamperedManifest,
    /// The referrers answer says another page follows.
    Paged,
    /// Blob downloads redirect to this URL, with `{digest}` replaced by the
    /// blob's digest.
    Redirect(String),
}

/// One request either server received.
#[derive(Clone, Debug)]
pub struct SeenRequest {
    pub route: Option<Route>,
    pub method: Method,
    /// The path and query.
    pub target: String,
    pub authorization: Option<String>,
    /// The request body, for token requests.
    pub form: String,
}

struct Referrer {
    repository: String,
    listed_under: String,
    digest: String,
    artifact_type: String,
    manifest: Vec<u8>,
}

#[derive(Default)]
struct Store {
    referrers: Vec<Referrer>,
    blobs: HashMap<String, Vec<u8>>,
    refresh_tokens: Vec<String>,
    pull_tokens: HashMap<String, String>,
}

struct State {
    host: String,
    entra_token: String,
    store: Mutex<Store>,
    fault: Mutex<Option<RegistryFault>>,
    redirect: Mutex<bool>,
    storage_url: Mutex<String>,
    seen: Mutex<Vec<SeenRequest>>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The fake registry and blob store, stopped when dropped.
pub struct FakeRegistry {
    registry: Server,
    storage: Server,
    state: Arc<State>,
}

impl FakeRegistry {
    /// Serves as `host`, exchanging only `entra_token`.
    ///
    /// # Panics
    ///
    /// Panics when a server cannot start.
    #[must_use]
    pub fn start(host: &str, entra_token: &str) -> Self {
        let state = Arc::new(State {
            host: host.to_owned(),
            entra_token: entra_token.to_owned(),
            store: Mutex::default(),
            fault: Mutex::default(),
            redirect: Mutex::new(false),
            storage_url: Mutex::default(),
            seen: Mutex::default(),
        });
        let shared = Arc::clone(&state);
        let registry = Server::start_as(host, move |request| {
            let state = Arc::clone(&shared);
            Box::pin(async move { registry(&state, request).await })
        });
        let shared = Arc::clone(&state);
        let storage = Server::start_as(STORAGE_HOST, move |request| {
            let state = Arc::clone(&shared);
            Box::pin(async move { storage(&state, request).await })
        });
        *lock(&state.storage_url) = storage.url();
        Self {
            registry,
            storage,
            state,
        }
    }

    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.registry.address()
    }

    #[must_use]
    pub fn storage_address(&self) -> SocketAddr {
        self.storage.address()
    }

    /// The roots of the registry's and the blob store's certificates.
    #[must_use]
    pub fn roots(&self) -> Vec<CertificateDer<'static>> {
        vec![self.registry.root(), self.storage.root()]
    }

    /// Attaches `envelope` to `subject` in `repository` as a DSSE referrer.
    pub fn attach(&self, repository: &str, subject: &str, envelope: &[u8]) {
        let _digest = self.attach_artifact(
            repository,
            subject,
            subject,
            DSSE_ARTIFACT_TYPE,
            DSSE_ARTIFACT_TYPE,
            envelope,
        );
    }

    /// Attaches a referrer of any type, listed under `listed_under` while
    /// its manifest names `subject`, and returns the referrer manifest's
    /// digest.
    ///
    /// # Panics
    ///
    /// Panics when the manifest cannot be encoded.
    #[must_use]
    pub fn attach_artifact(
        &self,
        repository: &str,
        listed_under: &str,
        subject: &str,
        artifact_type: &str,
        layer_type: &str,
        bytes: &[u8],
    ) -> String {
        let layer = sha256(bytes);
        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "artifactType": artifact_type,
            "config": {
                "mediaType": "application/vnd.oci.empty.v1+json",
                "digest": sha256(EMPTY_CONFIG.as_bytes()),
                "size": EMPTY_CONFIG.len(),
            },
            "layers": [{"mediaType": layer_type, "digest": layer, "size": bytes.len()}],
            "subject": {"mediaType": OCI_MANIFEST, "digest": subject, "size": 1_024},
            "annotations": {"org.opencontainers.image.created": "2026-11-21T00:00:00Z"},
        }))
        .expect("manifest");
        let digest = sha256(&manifest);
        let mut store = lock(&self.state.store);
        store.blobs.insert(layer, bytes.to_vec());
        store.referrers.push(Referrer {
            repository: repository.to_owned(),
            listed_under: listed_under.to_owned(),
            digest: digest.clone(),
            artifact_type: artifact_type.to_owned(),
            manifest,
        });
        digest
    }

    /// Serves blob downloads as redirects to the blob store.
    pub fn redirect_blobs(&self, redirect: bool) {
        *lock(&self.state.redirect) = redirect;
    }

    pub fn fail(&self, fault: RegistryFault) {
        *lock(&self.state.fault) = Some(fault);
    }

    pub fn recover(&self) {
        *lock(&self.state.fault) = None;
    }

    /// Every request both servers received, in order.
    #[must_use]
    pub fn requests(&self) -> Vec<SeenRequest> {
        lock(&self.state.seen).clone()
    }

    /// How many requests reached `route`.
    #[must_use]
    pub fn count(&self, route: Route) -> usize {
        self.requests()
            .iter()
            .filter(|request| request.route == Some(route))
            .count()
    }
}

fn respond(
    code: StatusCode,
    content_type: Option<&'static str>,
    body: Vec<u8>,
) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = code;
    if let Some(content_type) = content_type {
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    }
    response
}

fn status(code: StatusCode) -> Response<Full<Bytes>> {
    respond(code, None, Vec::new())
}

fn route_of(method: &Method, path: &str) -> Option<(Route, String, String)> {
    match (method, path) {
        (&Method::POST, "/oauth2/exchange") => {
            Some((Route::Exchange, String::new(), String::new()))
        }
        (&Method::POST, "/oauth2/token") => Some((Route::Token, String::new(), String::new())),
        (&Method::GET, _) => {
            let rest = path.strip_prefix("/v2/")?;
            [
                ("/referrers/", Route::Referrers),
                ("/manifests/", Route::Manifest),
                ("/blobs/", Route::Blob),
            ]
            .into_iter()
            .find_map(|(marker, route)| {
                rest.rsplit_once(marker)
                    .map(|(repository, digest)| (route, repository.to_owned(), digest.to_owned()))
            })
        }
        _other => None,
    }
}

/// Applies a fault that ends the request on its own.
async fn faulted(state: &State, route: Route) -> Option<Response<Full<Bytes>>> {
    let fault = lock(&state.fault).clone();
    match fault {
        Some(RegistryFault::Status(on, code)) if on == route => Some(status(
            StatusCode::from_u16(code).unwrap_or(StatusCode::IM_A_TEAPOT),
        )),
        Some(RegistryFault::Body(on, body)) if on == route => {
            Some(respond(StatusCode::OK, Some("application/json"), body))
        }
        Some(RegistryFault::Stall(on)) if on == route => {
            tokio::time::sleep(Duration::from_secs(3_600)).await;
            Some(status(StatusCode::OK))
        }
        _other => None,
    }
}

async fn record(state: &State, route: Option<Route>, request: Request<Incoming>) -> SeenRequest {
    let method = request.method().clone();
    let target = request
        .uri()
        .path_and_query()
        .map_or_else(String::new, |target| target.as_str().to_owned());
    let authorization = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let form = Limited::new(request.into_body(), MAX_FORM_BYTES)
        .collect()
        .await
        .map_or_else(
            |_error| String::new(),
            |body| String::from_utf8_lossy(&body.to_bytes()).into_owned(),
        );
    let seen = SeenRequest {
        route,
        method,
        target,
        authorization,
        form,
    };
    lock(&state.seen).push(seen.clone());
    seen
}

async fn registry(state: &State, request: Request<Incoming>) -> Response<Full<Bytes>> {
    let routed = route_of(request.method(), request.uri().path());
    let seen = record(state, routed.as_ref().map(|(route, ..)| *route), request).await;
    let Some((route, repository, digest)) = routed else {
        return status(StatusCode::NOT_FOUND);
    };
    if let Some(response) = faulted(state, route).await {
        return response;
    }
    match route {
        Route::Exchange => exchange(state, &seen.form),
        Route::Token => token(state, &seen.form),
        Route::Referrers | Route::Manifest | Route::Blob => {
            let expected = lock(&state.store).pull_tokens.get(&repository).cloned();
            let authorized = expected.is_some_and(|token| {
                seen.authorization.as_deref() == Some(format!("Bearer {token}").as_str())
            });
            if !authorized {
                return status(StatusCode::UNAUTHORIZED);
            }
            match route {
                Route::Referrers => referrers(state, &repository, &digest),
                Route::Manifest => manifest(state, &repository, &digest),
                _blob => blob(state, &digest),
            }
        }
        Route::Storage => status(StatusCode::NOT_FOUND),
    }
}

fn form(body: &str) -> HashMap<String, String> {
    body.split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(key, value)| (decode(key), decode(value)))
        .collect()
}

fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let hex = bytes
            .get(index + 1..index + 3)
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match (bytes[index], hex) {
            (b'%', Some(byte)) => {
                decoded.push(byte);
                index += 3;
            }
            (b'+', _) => {
                decoded.push(b' ');
                index += 1;
            }
            (byte, _) => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn exchange(state: &State, body: &str) -> Response<Full<Bytes>> {
    let fields = form(body);
    let valid = fields.get("grant_type").map(String::as_str) == Some("access_token")
        && fields.get("service") == Some(&state.host)
        && fields.get("access_token") == Some(&state.entra_token);
    if !valid {
        return status(StatusCode::UNAUTHORIZED);
    }
    let mut store = lock(&state.store);
    let refresh = format!("refresh-{}", store.refresh_tokens.len() + 1);
    store.refresh_tokens.push(refresh.clone());
    respond(
        StatusCode::OK,
        Some("application/json"),
        json!({"refresh_token": refresh}).to_string().into_bytes(),
    )
}

fn token(state: &State, body: &str) -> Response<Full<Bytes>> {
    let fields = form(body);
    let mut store = lock(&state.store);
    let repository = fields
        .get("scope")
        .and_then(|scope| scope.strip_prefix("repository:"))
        .and_then(|scope| scope.strip_suffix(":pull"));
    let valid = fields.get("grant_type").map(String::as_str) == Some("refresh_token")
        && fields.get("service") == Some(&state.host)
        && fields
            .get("refresh_token")
            .is_some_and(|token| store.refresh_tokens.contains(token));
    let (true, Some(repository)) = (valid, repository) else {
        return status(StatusCode::UNAUTHORIZED);
    };
    let access = format!(
        "pull-{}-{}",
        repository.replace('/', "."),
        store.pull_tokens.len() + 1
    );
    store
        .pull_tokens
        .insert(repository.to_owned(), access.clone());
    respond(
        StatusCode::OK,
        Some("application/json"),
        json!({"access_token": access}).to_string().into_bytes(),
    )
}

fn referrers(state: &State, repository: &str, digest: &str) -> Response<Full<Bytes>> {
    let manifests: Vec<_> = lock(&state.store)
        .referrers
        .iter()
        .filter(|referrer| referrer.repository == repository && referrer.listed_under == digest)
        .map(|referrer| {
            json!({
                "mediaType": OCI_MANIFEST,
                "digest": referrer.digest,
                "size": referrer.manifest.len(),
                "artifactType": referrer.artifact_type,
            })
        })
        .collect();
    let body = json!({"schemaVersion": 2, "mediaType": OCI_INDEX, "manifests": manifests});
    let mut response = respond(
        StatusCode::OK,
        Some(OCI_INDEX),
        body.to_string().into_bytes(),
    );
    if matches!(*lock(&state.fault), Some(RegistryFault::Paged)) {
        response.headers_mut().insert(
            LINK,
            HeaderValue::from_static("</v2/next?last=1>; rel=\"next\""),
        );
    }
    response
}

fn manifest(state: &State, repository: &str, digest: &str) -> Response<Full<Bytes>> {
    let found = lock(&state.store)
        .referrers
        .iter()
        .find(|referrer| referrer.repository == repository && referrer.digest == digest)
        .map(|referrer| referrer.manifest.clone());
    let Some(mut manifest) = found else {
        return status(StatusCode::NOT_FOUND);
    };
    if matches!(*lock(&state.fault), Some(RegistryFault::TamperedManifest)) {
        manifest.push(b' ');
    }
    respond(StatusCode::OK, Some(OCI_MANIFEST), manifest)
}

fn stored_blob(state: &State, digest: &str) -> Option<Vec<u8>> {
    let mut bytes = lock(&state.store).blobs.get(digest).cloned()?;
    if matches!(*lock(&state.fault), Some(RegistryFault::TamperedBlob))
        && let Some(first) = bytes.first_mut()
    {
        *first ^= 1;
    }
    Some(bytes)
}

fn blob(state: &State, digest: &str) -> Response<Full<Bytes>> {
    let redirect = match lock(&state.fault).clone() {
        Some(RegistryFault::Redirect(location)) => Some(location.replace("{digest}", digest)),
        _other => lock(&state.redirect).then(|| {
            format!(
                "{}/blobs/{digest}?se=2026-11-21T01%3A00%3A00Z&sig=signed",
                lock(&state.storage_url)
            )
        }),
    };
    if let Some(location) = redirect {
        let mut response = status(StatusCode::TEMPORARY_REDIRECT);
        if let Ok(location) = HeaderValue::from_str(&location) {
            response.headers_mut().insert(LOCATION, location);
        }
        return response;
    }
    stored_blob(state, digest).map_or_else(
        || status(StatusCode::NOT_FOUND),
        |bytes| respond(StatusCode::OK, Some("application/octet-stream"), bytes),
    )
}

async fn storage(state: &State, request: Request<Incoming>) -> Response<Full<Bytes>> {
    let path = request.uri().path().to_owned();
    let _seen = record(state, Some(Route::Storage), request).await;
    if let Some(response) = faulted(state, Route::Storage).await {
        return response;
    }
    path.strip_prefix("/blobs/")
        .and_then(|digest| stored_blob(state, digest))
        .map_or_else(
            || status(StatusCode::NOT_FOUND),
            |bytes| respond(StatusCode::OK, Some("application/octet-stream"), bytes),
        )
}

/// Signs `statement` as an in-toto DSSE envelope with the fixture key.
fn signed(statement: &Value) -> Vec<u8> {
    const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
    let payload = serde_json::to_vec(statement).expect("statement");
    let mut pae = format!(
        "DSSEv1 {} {PAYLOAD_TYPE} {} ",
        PAYLOAD_TYPE.len(),
        payload.len()
    )
    .into_bytes();
    pae.extend_from_slice(&payload);
    let signature = SigningKey::from_bytes(&SIGNING_SEED).sign(&pae);
    serde_json::to_vec(&json!({
        "payloadType": PAYLOAD_TYPE,
        "payload": STANDARD.encode(&payload),
        "signatures": [{"keyid": SIGNING_KEY_ID, "sig": STANDARD.encode(signature.to_bytes())}],
    }))
    .expect("envelope")
}

fn statement(repository: &str, digest: &str, predicate_type: &str, predicate: &Value) -> Value {
    json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": repository,
            "digest": {"sha256": digest.trim_start_matches("sha256:")},
        }],
        "predicateType": predicate_type,
        "predicate": predicate,
    })
}

/// A complete set of attestations for `repository@digest`, signed by
/// [`SIGNING_KEY_ID`]: SLSA provenance from `builder`, a `CycloneDX` SBOM,
/// and a vulnerability scan finished at `scanned` (RFC 3339) with no
/// critical finding.
///
/// # Panics
///
/// Panics when a statement cannot be encoded.
#[must_use]
pub fn signed_attestations(
    repository: &str,
    digest: &str,
    builder: &str,
    scanned: &str,
) -> Vec<Vec<u8>> {
    [
        statement(
            repository,
            digest,
            "https://slsa.dev/provenance/v1",
            &json!({
                "buildDefinition": {"buildType": "https://actions.github.io/buildtypes/workflow/v1"},
                "runDetails": {"builder": {"id": builder}},
            }),
        ),
        statement(
            repository,
            digest,
            "https://cyclonedx.org/bom",
            &json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}),
        ),
        statement(
            repository,
            digest,
            "https://in-toto.io/attestation/vulns/v0.1",
            &json!({
                "scanner": {
                    "uri": "pkg:github/aquasecurity/trivy@v0.76.2",
                    "version": "0.76.2",
                    "result": [{"id": "CVE-2026-0001", "severity": [{"method": "nvd", "score": "HIGH"}]}],
                },
                "metadata": {"scanStartedOn": scanned, "scanFinishedOn": scanned},
            }),
        ),
    ]
    .iter()
    .map(signed)
    .collect()
}

/// A trust policy at `revision` admitting [`signed_attestations`] for
/// `repository` from `builder`, with a one-day scan age.
///
/// # Panics
///
/// Panics when the policy cannot be encoded.
#[must_use]
pub fn trust_policy(repository: &str, builder: &str, revision: u64) -> Vec<u8> {
    let public_key = SigningKey::from_bytes(&SIGNING_SEED)
        .verifying_key()
        .to_bytes()
        .iter()
        .fold(String::new(), |mut hex, byte| {
            use std::fmt::Write as _;
            let _infallible = write!(hex, "{byte:02x}");
            hex
        });
    serde_json::to_vec(&json!({
        "version": 1,
        "revision": revision,
        "trusted_keys": [{"key_id": SIGNING_KEY_ID, "public_key": public_key}],
        "allowed_repositories": [repository],
        "allowed_builders": [builder],
        "revoked_digests": [],
        "revoked_key_ids": [],
        "max_scan_age_seconds": 86_400,
        "vulnerability_waivers": [],
    }))
    .expect("policy")
}
