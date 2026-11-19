#![allow(dead_code)]

use std::{
    convert::Infallible,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use rustls::{
    RootCertStore, ServerConfig,
    server::{WebPkiClientVerifier, danger::ClientCertVerifier},
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::Value;
use tahiti_client::ClientIdentity;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Every header a client may send. Anything else, and in particular any
/// identity-bearing header, fails the exchange.
pub const ALLOWED_REQUEST_HEADERS: [&str; 8] = [
    "host",
    "connection",
    "content-type",
    "content-length",
    "tahiti-protocol-version",
    "idempotency-key",
    "tahiti-file-write",
    "tahiti-lease-id",
];

/// Body keys that would assert identity the server must derive from mutual
/// TLS instead.
pub const IDENTITY_KEYS: [&str; 6] = [
    "tenant",
    "tenant_id",
    "workspace_id",
    "principal",
    "identity",
    "run_id",
];

pub const SECRET: &str = "secret-token-value";

pub fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../protocol/fixtures/http")
}

/// The shared golden exchanges, sorted by name.
pub fn fixtures() -> Vec<(String, Value)> {
    let mut fixtures: Vec<(String, Value)> = std::fs::read_dir(fixture_dir())
        .expect("fixture directory")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .map(|path| {
            let name = path
                .file_stem()
                .expect("stem")
                .to_string_lossy()
                .into_owned();
            let text = std::fs::read_to_string(&path).expect("fixture");
            (name, serde_json::from_str(&text).expect("fixture JSON"))
        })
        .collect();
    fixtures.sort_by(|left, right| left.0.cmp(&right.0));
    fixtures
}

/// One request as the fake server received it.
#[derive(Clone, Debug)]
pub struct Received {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

impl Received {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _value)| key == name)
            .map(|(_key, value)| value.as_str())
    }
}

/// A TLS endpoint for `localhost` under a fresh authority that also issues
/// client certificates.
pub struct Tls {
    pub root: CertificateDer<'static>,
    authority: rcgen::Issuer<'static, rcgen::KeyPair>,
    acceptor: TlsAcceptor,
    listener: TcpListener,
    pub address: SocketAddr,
}

impl Tls {
    /// With `require_client_auth`, the handshake fails unless the client
    /// presents a certificate issued by this authority.
    pub async fn bind(require_client_auth: bool) -> Self {
        let (root, authority) = authority();
        let leaf_key = rcgen::KeyPair::generate().expect("key");
        let leaf = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .expect("params")
            .signed_by(&leaf_key, &authority)
            .expect("leaf");
        let builder = ServerConfig::builder();
        let builder = if require_client_auth {
            builder.with_client_cert_verifier(client_verifier(&root))
        } else {
            builder.with_no_client_auth()
        };
        let mut config = builder
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .expect("server config");
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        Self {
            root,
            authority,
            acceptor: TlsAcceptor::from(Arc::new(config)),
            listener,
            address,
        }
    }

    pub fn url(&self) -> String {
        format!("https://localhost:{}", self.address.port())
    }

    /// A client certificate issued by this endpoint's authority.
    pub fn client_identity(&self) -> ClientIdentity {
        let key = rcgen::KeyPair::generate().expect("key");
        let certificate = rcgen::CertificateParams::new(vec!["petalflow.test".to_owned()])
            .expect("params")
            .signed_by(&key, &self.authority)
            .expect("client certificate");
        ClientIdentity::new(
            vec![certificate.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }
}

/// A local HTTPS server that records each request and answers it with the
/// response of the current fixture.
pub struct FakeServer {
    pub url: String,
    pub root: CertificateDer<'static>,
    fixture: Arc<Mutex<Value>>,
    received: Arc<Mutex<Vec<Received>>>,
}

impl FakeServer {
    pub fn start(tls: Tls) -> Self {
        let server = Self {
            url: tls.url(),
            root: tls.root.clone(),
            fixture: Arc::new(Mutex::new(Value::Null)),
            received: Arc::new(Mutex::new(Vec::new())),
        };
        let fixture = Arc::clone(&server.fixture);
        let received = Arc::clone(&server.received);
        tokio::spawn(async move {
            while let Ok((stream, _peer)) = tls.listener.accept().await {
                let acceptor = tls.acceptor.clone();
                let fixture = Arc::clone(&fixture);
                let received = Arc::clone(&received);
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let service = service_fn(move |request: Request<Incoming>| {
                        let fixture = Arc::clone(&fixture);
                        let received = Arc::clone(&received);
                        async move { Ok::<_, Infallible>(answer(request, &fixture, &received).await) }
                    });
                    let _served = hyper::server::conn::http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        server
    }

    pub fn set_fixture(&self, fixture: &Value) {
        *self.fixture.lock().expect("fixture") = fixture.clone();
    }

    pub fn take_received(&self) -> Vec<Received> {
        std::mem::take(&mut *self.received.lock().expect("received"))
    }
}

/// Accepts one TLS connection, reads the request head, never answers, and
/// reports when the client closes the connection.
pub async fn hang_once(
    tls: Tls,
) -> (
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Receiver<()>,
) {
    use tokio::io::AsyncReadExt;
    let (seen_sender, seen) = tokio::sync::oneshot::channel();
    let (closed_sender, closed) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (stream, _peer) = tls.listener.accept().await.expect("accept");
        let mut stream = tls.acceptor.accept(stream).await.expect("handshake");
        let mut head = Vec::new();
        let mut buffer = [0_u8; 4096];
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buffer).await.expect("read");
            assert!(read > 0, "client closed before sending a request");
            head.extend_from_slice(&buffer[..read]);
        }
        let _seen = seen_sender.send(());
        // Reads return 0 at end of stream, or fail when the client resets.
        while stream.read(&mut buffer).await.is_ok_and(|read| read > 0) {}
        let _closed = closed_sender.send(());
    });
    (seen, closed)
}

fn authority() -> (
    CertificateDer<'static>,
    rcgen::Issuer<'static, rcgen::KeyPair>,
) {
    let key = rcgen::KeyPair::generate().expect("key");
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let certificate = params.self_signed(&key).expect("authority");
    (certificate.der().clone(), rcgen::Issuer::new(params, key))
}

fn client_verifier(root: &CertificateDer<'static>) -> Arc<dyn ClientCertVerifier> {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).expect("root");
    WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .expect("client verifier")
}

async fn answer(
    request: Request<Incoming>,
    fixture: &Mutex<Value>,
    received: &Mutex<Vec<Received>>,
) -> Response<Full<Bytes>> {
    let (parts, body) = request.into_parts();
    let body = Limited::new(body, 17 * 1024 * 1024)
        .collect()
        .await
        .map_or_else(|_error| Bytes::new(), http_body_util::Collected::to_bytes);
    received.lock().expect("received").push(Received {
        method: parts.method.to_string(),
        path: parts.uri.path().to_owned(),
        headers: parts
            .headers
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect(),
        body,
    });
    let fixture = fixture.lock().expect("fixture").clone();
    scripted(&fixture["response"])
}

/// The fixture's response: its status and headers, and a body of its `json`
/// or `text` followed by `padding` spaces.
fn scripted(response: &Value) -> Response<Full<Bytes>> {
    let mut body = match (&response["json"], &response["text"]) {
        (Value::Null, Value::String(text)) => text.clone().into_bytes(),
        (Value::Null, _) => Vec::new(),
        (json, _) => serde_json::to_vec(json).expect("json"),
    };
    let padding = usize::try_from(response["padding"].as_u64().unwrap_or(0)).expect("padding");
    body.extend(std::iter::repeat_n(b' ', padding));
    let status = u16::try_from(response["status"].as_u64().expect("status")).expect("status");
    let mut builder = Response::builder().status(StatusCode::from_u16(status).expect("status"));
    for (name, value) in response["headers"].as_object().into_iter().flatten() {
        builder = builder.header(name, value.as_str().expect("header value"));
    }
    builder
        .body(Full::new(Bytes::from(body)))
        .expect("response")
}
