//! Guest-side enforcement tests that bypass the manager client's own checks.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, LeaseTarget, MemoryStateStore};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsConnector;

use crate::{
    ExecConfig, GuestBundle, GuestChannelErrorCode, GuestCredentialIssuer, GuestServer,
    IssuedCredentials, MAX_REQUEST_FRAME_BYTES, ManagerCredential, clock::ClockTimeProvider,
};

const NOW_MS: u64 = 1_800_000_000_000;
const LEASE_MS: u64 = 600_000;
const HEALTH: &[u8] = b"{\"version\":{\"major\":1,\"minor\":1},\"operation\":\"health\"}\n";

struct Fixture {
    clock: FakeClock,
    manager: LeaseManager<MemoryStateStore, FakeClock>,
    issuer: GuestCredentialIssuer<FakeClock>,
    owner: AuthorizationContext,
}

impl Fixture {
    fn new() -> Self {
        let clock = FakeClock::new(NOW_MS);
        Self {
            manager: LeaseManager::open(MemoryStateStore::new(), clock.clone())
                .expect("open manager"),
            issuer: GuestCredentialIssuer::new(clock.clone()).expect("issuer"),
            owner: IdentityBinding::new(
                "spiffe://tahiti.test/workload/manager",
                "tenant-a",
                "workspace-a",
                "run-a",
            )
            .expect("binding")
            .bind_verified_credential(u64::MAX)
            .expect("authorization"),
            clock,
        }
    }

    fn lease(&self, lease: &str, sandbox: &str) -> LeaseTarget {
        self.manager
            .acquire(
                &self.owner,
                &LeaseRequest::new(lease, sandbox, LEASE_MS).expect("request"),
            )
            .expect("acquire");
        LeaseTarget::new(lease, sandbox).expect("target")
    }

    fn issue(&self, target: &LeaseTarget) -> IssuedCredentials {
        self.issuer
            .issue(&self.manager, &self.owner, target)
            .expect("issue")
    }

    async fn guest(&self, bundle: GuestBundle) -> SocketAddr {
        let server = GuestServer::new(&bundle, self.clock.clone()).expect("guest server");
        serve(server).await
    }

    async fn guest_with_workspace(&self, bundle: &GuestBundle, workspace: &Path) -> SocketAddr {
        let config = ExecConfig::new(workspace, &shim_path()).expect("exec config");
        let server =
            GuestServer::with_exec(bundle, config, self.clock.clone()).expect("guest server");
        serve(server).await
    }
}

/// The `tahiti-guest` binary doubles as the exec shim. Unit tests cannot use
/// `CARGO_BIN_EXE_*`, so search the test executable's ancestors for it; this
/// works for both Cargo build-directory layouts. Building with `--all-targets`
/// (as CI does) produces the binary.
fn shim_path() -> PathBuf {
    let executable = std::env::current_exe().expect("test executable");
    executable
        .ancestors()
        .skip(1)
        .map(|directory| directory.join("tahiti-guest"))
        .find(|candidate| candidate.is_file())
        .expect("build the tahiti-guest binary (cargo test --all-targets) before unit tests")
}

async fn serve(server: GuestServer) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move { server.serve(listener).await });
    address
}

/// Test-only verifier: skips server authentication so the guest's own
/// client-certificate enforcement is what the test observes.
#[derive(Debug)]
struct AcceptAnyServer(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyServer {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn manager_identity(
    credential: &ManagerCredential,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    (
        credential.certificate.clone(),
        PrivateKeyDer::Pkcs8(credential.private_key.clone_key()),
    )
}

fn guest_identity(bundle: &GuestBundle) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let parsed = bundle.parse().expect("parse bundle");
    (parsed.certificate, parsed.private_key)
}

async fn raw_exchange(
    address: SocketAddr,
    binding: &str,
    identity: (CertificateDer<'static>, PrivateKeyDer<'static>),
    clock: &FakeClock,
    payload: &[u8],
) -> Vec<u8> {
    let provider = tahiti_tls::crypto_provider();
    let config = tahiti_tls::client_config_builder_with_details(
        Arc::clone(&provider),
        Arc::new(ClockTimeProvider::new(Arc::new(clock.clone()))),
    )
    .expect("versions")
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAnyServer(provider)))
    .with_client_auth_cert(vec![identity.0], identity.1)
    .expect("client identity");
    let stream = TcpStream::connect(address).await.expect("connect");
    let server_name = ServerName::try_from(binding.to_owned()).expect("server name");
    let Ok(mut tls) = TlsConnector::from(Arc::new(config))
        .connect(server_name, stream)
        .await
    else {
        return Vec::new();
    };
    if tls.write_all(payload).await.is_err() {
        return Vec::new();
    }
    let mut response = Vec::new();
    let _outcome = tls.read_to_end(&mut response).await;
    response
}

fn is_health(response: &[u8]) -> bool {
    response.starts_with(b"{\"version\":") && response.ends_with(b"\"status\":\"ok\"}\n")
}

#[tokio::test]
async fn raw_client_with_matching_credential_is_answered() {
    let fixture = Fixture::new();
    let target = fixture.lease("lease-1", "sandbox-1");
    let (bundle, credential) = fixture.issue(&target).into_parts();
    let binding = bundle.binding_name().to_owned();
    let address = fixture.guest(bundle).await;

    let response = raw_exchange(
        address,
        &binding,
        manager_identity(&credential),
        &fixture.clock,
        HEALTH,
    )
    .await;
    assert!(is_health(&response), "control exchange must succeed");
}

#[tokio::test]
async fn guest_rejects_client_certificate_for_another_binding() {
    let fixture = Fixture::new();
    let target_a = fixture.lease("lease-a", "sandbox-a");
    let target_b = fixture.lease("lease-b", "sandbox-b");
    let (bundle_a, _credential_a) = fixture.issue(&target_a).into_parts();
    let (_bundle_b, credential_b) = fixture.issue(&target_b).into_parts();
    let binding = bundle_a.binding_name().to_owned();
    let address = fixture.guest(bundle_a).await;

    let response = raw_exchange(
        address,
        &binding,
        manager_identity(&credential_b),
        &fixture.clock,
        HEALTH,
    )
    .await;
    assert!(response.is_empty(), "guest must not answer another binding");
}

#[tokio::test]
async fn guest_rejects_client_certificate_from_foreign_authority() {
    let fixture = Fixture::new();
    let target = fixture.lease("lease-1", "sandbox-1");
    let (bundle, _credential) = fixture.issue(&target).into_parts();
    let binding = bundle.binding_name().to_owned();
    let address = fixture.guest(bundle).await;
    let foreign = GuestCredentialIssuer::new(fixture.clock.clone()).expect("foreign issuer");
    let (_foreign_bundle, foreign_credential) = foreign
        .issue(&fixture.manager, &fixture.owner, &target)
        .expect("foreign credential")
        .into_parts();

    let response = raw_exchange(
        address,
        &binding,
        manager_identity(&foreign_credential),
        &fixture.clock,
        HEALTH,
    )
    .await;
    assert!(
        response.is_empty(),
        "guest must not trust another authority"
    );
}

#[tokio::test]
async fn guest_server_certificate_cannot_impersonate_manager() {
    let fixture = Fixture::new();
    let target = fixture.lease("lease-1", "sandbox-1");
    let (bundle, _credential) = fixture.issue(&target).into_parts();
    let binding = bundle.binding_name().to_owned();
    let guest_cert = guest_identity(&bundle);
    let address = fixture.guest(bundle).await;

    let response = raw_exchange(address, &binding, guest_cert, &fixture.clock, HEALTH).await;
    assert!(
        response.is_empty(),
        "a server-auth guest certificate must not authenticate as the manager"
    );
}

#[tokio::test]
async fn guest_rejects_expired_client_certificate() {
    let fixture = Fixture::new();
    let target = fixture.lease("lease-1", "sandbox-1");
    let (_old_bundle, old_credential) = fixture.issue(&target).into_parts();
    fixture.clock.set(NOW_MS + LEASE_MS / 2);
    fixture
        .manager
        .renew(&fixture.owner, &target, LEASE_MS)
        .expect("renew");
    let (new_bundle, new_credential) = fixture.issue(&target).into_parts();
    let binding = new_bundle.binding_name().to_owned();
    let address = fixture.guest(new_bundle).await;

    fixture.clock.set(NOW_MS + LEASE_MS + 1_000);
    let stale = raw_exchange(
        address,
        &binding,
        manager_identity(&old_credential),
        &fixture.clock,
        HEALTH,
    )
    .await;
    assert!(
        stale.is_empty(),
        "guest must reject an expired client certificate"
    );
    let fresh = raw_exchange(
        address,
        &binding,
        manager_identity(&new_credential),
        &fixture.clock,
        HEALTH,
    )
    .await;
    assert!(
        is_health(&fresh),
        "rotated credential must still be answered"
    );
}

#[tokio::test]
async fn guest_stops_answering_after_bundle_expiry() {
    let fixture = Fixture::new();
    let target = fixture.lease("lease-1", "sandbox-1");
    let (bundle, credential) = fixture.issue(&target).into_parts();
    let binding = bundle.binding_name().to_owned();
    let stale_bundle = bundle.clone();
    let address = fixture.guest(bundle).await;

    fixture.clock.set(NOW_MS + LEASE_MS);
    let response = raw_exchange(
        address,
        &binding,
        manager_identity(&credential),
        &fixture.clock,
        HEALTH,
    )
    .await;
    assert!(response.is_empty(), "expired guest must fail closed");
    let error = GuestServer::new(&stale_bundle, fixture.clock.clone())
        .expect_err("expired bundle must not start");
    assert_eq!(error.code(), GuestChannelErrorCode::Expired);
}

#[tokio::test]
async fn guest_rejects_malformed_unknown_and_oversized_frames() {
    let fixture = Fixture::new();
    let target = fixture.lease("lease-1", "sandbox-1");
    let (bundle, credential) = fixture.issue(&target).into_parts();
    let binding = bundle.binding_name().to_owned();
    let address = fixture.guest(bundle).await;

    let mut oversized = vec![b' '; MAX_REQUEST_FRAME_BYTES];
    oversized.extend_from_slice(HEALTH);
    let frames: [&[u8]; 7] = [
        b"{\"version\":{\"major\":1,\"minor\":1},\"operation\":\"health\",\"exec\":{}}\n",
        b"{\"version\":{\"major\":1,\"minor\":1},\"operation\":\"health\",\"tenant\":\"tenant-a\"}\n",
        b"{\"version\":{\"major\":1,\"minor\":1},\"operation\":\"exec\"}\n",
        b"{\"version\":{\"major\":2,\"minor\":0},\"operation\":\"health\"}\n",
        b"{\"version\":{\"major\":1,\"minor\":1},\"operation\":\"health\"}",
        b"not json\n",
        &oversized,
    ];
    for frame in frames {
        let response = raw_exchange(
            address,
            &binding,
            manager_identity(&credential),
            &fixture.clock,
            frame,
        )
        .await;
        assert!(response.is_empty(), "invalid frame must not be answered");
    }
}

const EXEC_VERSION: &str = r#"{"major":1,"minor":2}"#;

fn exec_frame(exec: &serde_json::Value) -> Vec<u8> {
    let mut frame = serde_json::to_vec(&serde_json::json!({
        "version": serde_json::from_str::<serde_json::Value>(EXEC_VERSION).expect("version"),
        "operation": "exec",
        "exec": exec,
    }))
    .expect("encode exec frame");
    frame.push(b'\n');
    frame
}

fn valid_exec() -> serde_json::Value {
    serde_json::json!({
        "version": serde_json::from_str::<serde_json::Value>(EXEC_VERSION).expect("version"),
        "sandbox_id": "sandbox-1",
        "argv": ["/bin/echo", "raw"],
        "timeout_ms": 5_000,
        "scopes": ["process.exec"],
    })
}

/// Disambiguates temp dirs created in the same microsecond by parallel tests.
static NEXT_TEMP_DIR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-guest-unit-{label}-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos(),
            NEXT_TEMP_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("workspace");
        Self { path }
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ignored = std::fs::remove_dir_all(&self.path);
    }
}

fn frame_kinds(response: &[u8]) -> Vec<String> {
    response
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            let value: serde_json::Value = serde_json::from_slice(line).expect("frame json");
            value["kind"].as_str().expect("frame kind").to_owned()
        })
        .collect()
}

#[tokio::test]
async fn guest_executes_valid_raw_exec_frame() {
    let fixture = Fixture::new();
    let target = fixture.lease("lease-1", "sandbox-1");
    let (bundle, credential) = fixture.issue(&target).into_parts();
    let workspace = TempWorkspace::new("control");
    let address = fixture.guest_with_workspace(&bundle, &workspace.path).await;

    let response = raw_exchange(
        address,
        bundle.binding_name(),
        manager_identity(&credential),
        &fixture.clock,
        &exec_frame(&valid_exec()),
    )
    .await;
    assert_eq!(frame_kinds(&response), ["stdout", "exit"]);
}

#[cfg(unix)]
#[tokio::test]
async fn guest_rejects_unauthorized_exec_independently_of_manager() {
    let fixture = Fixture::new();
    let target = fixture.lease("lease-1", "sandbox-1");
    let (bundle, credential) = fixture.issue(&target).into_parts();
    let workspace = TempWorkspace::new("reject");
    let outside = TempWorkspace::new("outside");
    std::os::unix::fs::symlink(&outside.path, workspace.path.join("escape")).expect("symlink");
    let address = fixture.guest_with_workspace(&bundle, &workspace.path).await;

    let mut variants = Vec::new();
    let mut unscoped = valid_exec();
    unscoped["scopes"] = serde_json::json!(["fs.read"]);
    variants.push(unscoped);
    let mut relative = valid_exec();
    relative["argv"] = serde_json::json!(["echo", "raw"]);
    variants.push(relative);
    let mut traversal = valid_exec();
    traversal["cwd"] = serde_json::json!("../escape");
    variants.push(traversal);
    let mut symlinked = valid_exec();
    symlinked["cwd"] = serde_json::json!("escape");
    variants.push(symlinked);
    let mut missing = valid_exec();
    missing["argv"] = serde_json::json!(["/nonexistent/tahiti-binary"]);
    variants.push(missing);

    for exec in variants {
        let response = raw_exchange(
            address,
            bundle.binding_name(),
            manager_identity(&credential),
            &fixture.clock,
            &exec_frame(&exec),
        )
        .await;
        assert_eq!(frame_kinds(&response), ["rejected"], "{exec}");
    }
}

#[tokio::test]
async fn guest_drops_structurally_invalid_exec_frames() {
    let fixture = Fixture::new();
    let target = fixture.lease("lease-1", "sandbox-1");
    let (bundle, credential) = fixture.issue(&target).into_parts();
    let workspace = TempWorkspace::new("drop");
    let address = fixture.guest_with_workspace(&bundle, &workspace.path).await;

    let mut injected = valid_exec();
    injected["env"] = serde_json::json!({"LD_PRELOAD": "/tmp/evil.so"});
    let mut shell = valid_exec();
    shell["shell"] = serde_json::json!(true);
    let frames = [
        exec_frame(&injected),
        exec_frame(&shell),
        b"{\"version\":{\"major\":1,\"minor\":2},\"operation\":\"exec\"}\n".to_vec(),
    ];
    for frame in frames {
        let response = raw_exchange(
            address,
            bundle.binding_name(),
            manager_identity(&credential),
            &fixture.clock,
            &frame,
        )
        .await;
        assert!(
            response.is_empty(),
            "structurally invalid exec must not run"
        );
    }
}

#[tokio::test]
async fn guest_cancels_on_cancel_frame_or_any_further_input() {
    let fixture = Fixture::new();
    let target = fixture.lease("lease-1", "sandbox-1");
    let (bundle, credential) = fixture.issue(&target).into_parts();
    let workspace = TempWorkspace::new("cancel");
    let address = fixture.guest_with_workspace(&bundle, &workspace.path).await;
    let mut sleeper = valid_exec();
    sleeper["argv"] = serde_json::json!(["/bin/sleep", "30"]);

    let cancel = format!("{{\"version\":{EXEC_VERSION},\"operation\":\"cancel\"}}\n");
    for trailer in [cancel.as_bytes(), b"garbage\n".as_slice()] {
        let mut frames = exec_frame(&sleeper);
        frames.extend_from_slice(trailer);
        let started = std::time::Instant::now();
        let response = raw_exchange(
            address,
            bundle.binding_name(),
            manager_identity(&credential),
            &fixture.clock,
            &frames,
        )
        .await;
        assert_eq!(frame_kinds(&response), ["exit"]);
        assert!(String::from_utf8_lossy(&response).contains("\"status\":\"cancelled\""));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
}

fn file_frame(operation: &str, body: &serde_json::Value) -> Vec<u8> {
    let mut frame = serde_json::to_vec(&serde_json::json!({
        "version": serde_json::from_str::<serde_json::Value>(EXEC_VERSION).expect("version"),
        "operation": operation,
        operation: body,
    }))
    .expect("encode file frame");
    frame.push(b'\n');
    frame
}

fn frame_errors(response: &[u8]) -> Vec<String> {
    response
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .filter_map(|line| {
            let value: serde_json::Value = serde_json::from_slice(line).expect("frame json");
            value["error"].as_str().map(str::to_owned)
        })
        .collect()
}

#[tokio::test]
async fn guest_rejects_unsafe_file_requests_independently_of_manager() {
    let fixture = Fixture::new();
    let target = fixture.lease("lease-1", "sandbox-1");
    let (bundle, credential) = fixture.issue(&target).into_parts();
    let workspace = TempWorkspace::new("files");
    std::fs::write(workspace.path.join("a.txt"), b"hello").expect("file");
    let address = fixture.guest_with_workspace(&bundle, &workspace.path).await;
    let read = |path: &str, scopes: &[&str]| {
        serde_json::json!({
            "version": serde_json::from_str::<serde_json::Value>(EXEC_VERSION).expect("version"),
            "sandbox_id": "sandbox-1",
            "path": path,
            "max_bytes": 32_768,
            "scopes": scopes,
        })
    };

    for (body, expected) in [
        (read("../escape", &["fs.read"]), "invalid_request"),
        (read("/etc/passwd", &["fs.read"]), "invalid_request"),
        (read("a.txt", &["process.exec"]), "rejected"),
    ] {
        let response = raw_exchange(
            address,
            bundle.binding_name(),
            manager_identity(&credential),
            &fixture.clock,
            &file_frame("read", &body),
        )
        .await;
        assert_eq!(frame_errors(&response), [expected], "{body}");
    }

    let mut injected = read("a.txt", &["fs.read"]);
    injected["follow_symlinks"] = serde_json::json!(true);
    let response = raw_exchange(
        address,
        bundle.binding_name(),
        manager_identity(&credential),
        &fixture.clock,
        &file_frame("read", &injected),
    )
    .await;
    assert!(
        response.is_empty(),
        "structurally invalid read must not be answered"
    );
}

/// Like [`raw_exchange`], but closes the sending half after `payload`.
async fn raw_exchange_closing(
    address: SocketAddr,
    binding: &str,
    identity: (CertificateDer<'static>, PrivateKeyDer<'static>),
    clock: &FakeClock,
    payload: &[u8],
) -> Vec<u8> {
    let provider = tahiti_tls::crypto_provider();
    let config = tahiti_tls::client_config_builder_with_details(
        Arc::clone(&provider),
        Arc::new(ClockTimeProvider::new(Arc::new(clock.clone()))),
    )
    .expect("versions")
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAnyServer(provider)))
    .with_client_auth_cert(vec![identity.0], identity.1)
    .expect("client identity");
    let stream = TcpStream::connect(address).await.expect("connect");
    let server_name = ServerName::try_from(binding.to_owned()).expect("server name");
    let mut tls = TlsConnector::from(Arc::new(config))
        .connect(server_name, stream)
        .await
        .expect("handshake");
    tls.write_all(payload).await.expect("send");
    tls.shutdown().await.expect("close sending half");
    let mut response = Vec::new();
    let _outcome = tls.read_to_end(&mut response).await;
    response
}

fn write_body(path: &str, declared: &[u8], overwrite: bool, scopes: &[&str]) -> serde_json::Value {
    let digest = crate::files::sha256_hex(declared);
    serde_json::json!({
        "version": serde_json::from_str::<serde_json::Value>(EXEC_VERSION).expect("version"),
        "sandbox_id": "sandbox-1",
        "path": path,
        "size": declared.len(),
        "sha256": digest,
        "overwrite": overwrite,
        "scopes": scopes,
    })
}

fn chunk_frame(data: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    let mut frame = serde_json::to_vec(&serde_json::json!({
        "version": serde_json::from_str::<serde_json::Value>(EXEC_VERSION).expect("version"),
        "data": base64::engine::general_purpose::STANDARD.encode(data),
    }))
    .expect("encode chunk");
    frame.push(b'\n');
    frame
}

fn entries(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .expect("read dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn guest_commits_only_complete_checksummed_writes() {
    let fixture = Fixture::new();
    let target = fixture.lease("lease-1", "sandbox-1");
    let (bundle, credential) = fixture.issue(&target).into_parts();
    let workspace = TempWorkspace::new("writes");
    std::fs::write(workspace.path.join("keep.txt"), b"original").expect("keep");
    let address = fixture.guest_with_workspace(&bundle, &workspace.path).await;
    let exchange = |payload: Vec<u8>, close: bool| {
        let identity = manager_identity(&credential);
        let binding = bundle.binding_name().to_owned();
        let clock = fixture.clock.clone();
        async move {
            if close {
                raw_exchange_closing(address, &binding, identity, &clock, &payload).await
            } else {
                raw_exchange(address, &binding, identity, &clock, &payload).await
            }
        }
    };
    let with_chunks = |body: &serde_json::Value, chunks: &[&[u8]]| {
        let mut payload = file_frame("write", body);
        for chunk in chunks {
            payload.extend(chunk_frame(chunk));
        }
        payload
    };

    for (body, chunks, error) in [
        (
            write_body("new.txt", b"hello", false, &["fs.write"]),
            vec![&b"hellx"[..]],
            "checksum_mismatch",
        ),
        (
            write_body("keep.txt", b"hello", true, &["fs.write"]),
            vec![&b"he"[..], b"llx"],
            "checksum_mismatch",
        ),
        (
            write_body("new.txt", b"hello", false, &["fs.write"]),
            vec![&b"hello!"[..]],
            "invalid_request",
        ),
        (
            write_body("new.txt", b"hello", false, &["fs.write"]),
            vec![&b""[..]],
            "invalid_request",
        ),
    ] {
        let response = exchange(with_chunks(&body, &chunks), false).await;
        assert_eq!(frame_kinds(&response), ["ready", "error"], "{body}");
        assert_eq!(frame_errors(&response), [error], "{body}");
    }

    let unscoped = write_body("new.txt", b"hello", false, &["fs.read"]);
    let response = exchange(with_chunks(&unscoped, &[b"hello"]), false).await;
    assert_eq!(frame_errors(&response), ["rejected"]);
    assert_eq!(frame_kinds(&response), ["error"], "no ready before refusal");

    // The manager disappears mid-stream: nothing may be committed.
    for path in ["new.txt", "keep.txt"] {
        let truncated = write_body(path, b"0123456789", true, &["fs.write"]);
        let response = exchange(with_chunks(&truncated, &[b"01234"]), true).await;
        assert_eq!(frame_kinds(&response), ["ready"], "{path}");
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while entries(&workspace.path) != ["keep.txt"] && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(
        entries(&workspace.path),
        ["keep.txt"],
        "failed writes leave neither a target nor a temporary file"
    );
    assert_eq!(
        std::fs::read(workspace.path.join("keep.txt")).expect("keep"),
        b"original"
    );

    let valid = write_body("new.txt", b"hello", false, &["fs.write"]);
    let response = exchange(with_chunks(&valid, &[b"hel", b"lo"]), false).await;
    assert_eq!(frame_kinds(&response), ["ready", "written"]);
    assert_eq!(
        std::fs::read(workspace.path.join("new.txt")).expect("new"),
        b"hello"
    );
}

#[tokio::test]
async fn guest_rejects_its_own_egress_certificate_as_a_manager() {
    let fixture = Fixture::new();
    let target = fixture.lease("lease-1", "sandbox-1");
    let issued = fixture
        .issuer
        .issue_with(
            &fixture.manager,
            &fixture.owner,
            &target,
            crate::IssueOptions { egress: true },
        )
        .expect("issue with egress");
    let (bundle, _credential) = issued.into_parts();
    let identity = bundle.egress_identity().expect("egress identity");
    let binding = bundle.binding_name().to_owned();
    let address = fixture.guest(bundle).await;

    let response = raw_exchange(
        address,
        &binding,
        (
            identity.certificate().clone(),
            identity.private_key().clone_key(),
        ),
        &fixture.clock,
        HEALTH,
    )
    .await;
    assert!(
        response.is_empty(),
        "an egress certificate must never authenticate as the manager"
    );
}

#[test]
fn a_bundle_is_readable_only_by_the_guest_and_writable_by_no_one_else() {
    use crate::bundle::readable_only_by_guest;

    const GUEST: u32 = 65_532;
    // The guest's own owner-only file.
    for mode in [0o400, 0o600] {
        assert!(readable_only_by_guest(mode, GUEST, GUEST, GUEST, GUEST));
    }
    // A Kubernetes secret volume: owned by root, group-owned by the pod's
    // fsGroup, which is the guest's group, and read-only.
    for mode in [0o400, 0o440, 0o040] {
        assert!(
            readable_only_by_guest(mode, 0, GUEST, GUEST, GUEST),
            "{mode:o}"
        );
    }
    let refused = [
        // Readable by anyone, or by a group that is not the guest's.
        (0o604, GUEST, GUEST),
        (0o640, GUEST, GUEST),
        (0o444, 0, GUEST),
        (0o440, 0, 1_000),
        // Writable by the group, or executable or set-ID.
        (0o460, 0, GUEST),
        (0o640, 0, GUEST),
        (0o450, 0, GUEST),
        (0o2440, 0, GUEST),
        (0o4400, GUEST, GUEST),
        // Owned by another user, even owner-only.
        (0o400, 1_000, GUEST),
        (0o440, 1_000, GUEST),
    ];
    for (mode, uid, gid) in refused {
        assert!(
            !readable_only_by_guest(mode, uid, gid, GUEST, GUEST),
            "{mode:o} {uid}:{gid}"
        );
    }
}

#[test]
fn a_failure_after_the_final_chunk_is_handed_over_is_unconfirmed() {
    use crate::{GuestChannelError, client::upload_failure};

    // Before the last chunk, the guest cannot complete the write.
    assert_eq!(
        upload_failure(false, GuestChannelError::unavailable()).code(),
        GuestChannelErrorCode::Unavailable
    );
    // After it, buffered data may still reach the guest and be published,
    // whatever the flush, the deadline, or the connection does.
    assert_eq!(
        upload_failure(true, GuestChannelError::unavailable()).code(),
        GuestChannelErrorCode::Unconfirmed
    );
}

#[tokio::test]
async fn guest_channel_mtls_negotiates_x25519_mlkem768() {
    let fixture = Fixture::new();
    let target = fixture.lease("lease-pqc", "sandbox-pqc");
    let (bundle, credential) = fixture.issue(&target).into_parts();
    let server_name = ServerName::try_from(bundle.binding_name().to_owned()).expect("name");
    let address = fixture.guest(bundle).await;

    let provider = tahiti_tls::crypto_provider();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(credential.authority_certificate.clone())
        .expect("root");
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .expect("verifier");
    let config = tahiti_tls::client_config_builder_with_details(
        provider,
        Arc::new(ClockTimeProvider::new(Arc::new(fixture.clock.clone()))),
    )
    .expect("tls13")
    .with_webpki_verifier(verifier)
    .with_client_auth_cert(
        vec![credential.certificate.clone()],
        PrivateKeyDer::Pkcs8(credential.private_key.clone_key()),
    )
    .expect("client auth");

    let tcp = TcpStream::connect(address).await.expect("connect");
    let tls = TlsConnector::from(Arc::new(config))
        .connect(server_name, tcp)
        .await
        .expect("guest mTLS handshake");
    assert_eq!(
        tls.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(rustls::crypto::SupportedKxGroup::name),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "guest channel mTLS must negotiate X25519MLKEM768"
    );
}
