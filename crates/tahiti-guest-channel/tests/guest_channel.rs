use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use rustls_pki_types::{CertificateDer, ServerName, pem::PemObject};
use serde_json::Value;
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_driver::{
    CancellationToken, ReconcileDriver, ReconcileFuture, ReconcileObservation, ReconcileTarget,
};
use tahiti_guest_channel::{
    GuestBundle, GuestChannelClient, GuestChannelErrorCode, GuestCredentialIssuer, GuestServer,
    IssuedCredentials, MAX_CREDENTIAL_LIFETIME_MS, StartupEnvironment,
};
use tahiti_manager::{
    FakeClock, LeaseManager, LeaseRequest, LeaseTarget, MemoryLifecycleAuditSink, MemoryStateStore,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const NOW_MS: u64 = 1_800_000_000_000;
const LEASE_MS: u64 = 600_000;

type Manager = LeaseManager<MemoryStateStore, FakeClock>;

/// A cluster on which the released sandbox is already gone.
struct AbsentSandbox;

impl ReconcileDriver for AbsentSandbox {
    fn observe<'a>(
        &'a self,
        _target: &'a ReconcileTarget,
        _cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, Option<ReconcileObservation>> {
        Box::pin(async { Ok(None) })
    }

    fn reap<'a>(
        &'a self,
        _target: &'a ReconcileTarget,
        _observation: &'a ReconcileObservation,
        _cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

struct Fixture {
    clock: FakeClock,
    manager: Manager,
    issuer: GuestCredentialIssuer<FakeClock>,
    client: GuestChannelClient<FakeClock>,
}

impl Fixture {
    fn new() -> Self {
        let clock = FakeClock::new(NOW_MS);
        Self {
            manager: LeaseManager::open(MemoryStateStore::new(), clock.clone())
                .expect("open manager"),
            issuer: GuestCredentialIssuer::new(clock.clone()).expect("create issuer"),
            client: GuestChannelClient::new(clock.clone()),
            clock,
        }
    }

    fn acquire(&self, owner: &AuthorizationContext, lease: &str, sandbox: &str) -> LeaseTarget {
        self.manager
            .acquire(
                owner,
                &LeaseRequest::new(lease, sandbox, LEASE_MS).expect("lease request"),
            )
            .expect("acquire lease");
        target(lease, sandbox)
    }

    fn issue(&self, owner: &AuthorizationContext, target: &LeaseTarget) -> IssuedCredentials {
        self.issuer
            .issue(&self.manager, owner, target)
            .expect("issue guest credentials")
    }

    async fn guest(&self, bundle: GuestBundle) -> (GuestServer, SocketAddr) {
        let server = GuestServer::new(&bundle, self.clock.clone()).expect("guest server");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind guest");
        let address = listener.local_addr().expect("guest address");
        let serving = server.clone();
        tokio::spawn(async move { serving.serve(listener).await });
        (server, address)
    }
}

fn owner(tenant: &str, workspace: &str, run: &str) -> AuthorizationContext {
    owner_until(tenant, workspace, run, u64::MAX)
}

fn owner_until(
    tenant: &str,
    workspace: &str,
    run: &str,
    expires_at_unix_ms: u64,
) -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/manager",
        tenant,
        workspace,
        run,
    )
    .expect("authorization fixture")
    .bind_verified_credential(expires_at_unix_ms)
    .expect("credential expiry fixture")
}

fn target(lease: &str, sandbox: &str) -> LeaseTarget {
    LeaseTarget::new(lease, sandbox).expect("lease target")
}

#[tokio::test]
async fn authorized_manager_health_checks_matching_guest() {
    let fixture = Fixture::new();
    let alice = owner("tenant-a", "workspace-a", "run-a");
    let lease = fixture.acquire(&alice, "lease-1", "sandbox-1");
    let (bundle, credential) = fixture.issue(&alice, &lease).into_parts();
    let (_server, address) = fixture.guest(bundle).await;

    let health = fixture
        .client
        .health_check(&fixture.manager, &alice, &lease, &credential, address)
        .await
        .expect("authorized health check");
    assert!(health.is_ok());
}

#[tokio::test]
async fn manager_credential_for_other_sandbox_is_denied() {
    let fixture = Fixture::new();
    let alice = owner("tenant-a", "workspace-a", "run-a");
    let bob = owner("tenant-b", "workspace-b", "run-b");
    let lease_a = fixture.acquire(&alice, "lease-a", "sandbox-a");
    let lease_b = fixture.acquire(&bob, "lease-b", "sandbox-b");
    let (bundle_a, credential_a) = fixture.issue(&alice, &lease_a).into_parts();
    let (bundle_b, credential_b) = fixture.issue(&bob, &lease_b).into_parts();
    let (_guest_a, address_a) = fixture.guest(bundle_a).await;
    let (_guest_b, address_b) = fixture.guest(bundle_b).await;

    for (owner, lease, credential, address) in [
        (&alice, &lease_a, &credential_a, address_b),
        (&bob, &lease_b, &credential_b, address_a),
    ] {
        let error = fixture
            .client
            .health_check(&fixture.manager, owner, lease, credential, address)
            .await
            .expect_err("credential must not reach another sandbox");
        assert_eq!(error.code(), GuestChannelErrorCode::Unauthenticated);
    }

    let error = fixture
        .client
        .health_check(&fixture.manager, &alice, &lease_b, &credential_b, address_b)
        .await
        .expect_err("another owner's sandbox must be forbidden");
    assert_eq!(error.code(), GuestChannelErrorCode::Forbidden);
    let error = fixture
        .issuer
        .issue(&fixture.manager, &alice, &lease_b)
        .expect_err("another owner's lease must not be issued");
    assert_eq!(error.code(), GuestChannelErrorCode::Forbidden);
}

#[tokio::test]
async fn mismatched_lease_is_denied() {
    let fixture = Fixture::new();
    let alice = owner("tenant-a", "workspace-a", "run-a");
    let first = fixture.acquire(&alice, "lease-1", "sandbox-1");
    let (first_bundle, first_credential) = fixture.issue(&alice, &first).into_parts();
    let (_guest, address) = fixture.guest(first_bundle).await;

    fixture
        .manager
        .release(&alice, &first)
        .expect("release first lease");
    fixture
        .manager
        .reconcile_once(
            &AbsentSandbox,
            &MemoryLifecycleAuditSink::new(),
            &CancellationToken::new(),
        )
        .await
        .expect("reconcile released sandbox");
    let second = fixture.acquire(&alice, "lease-2", "sandbox-1");
    let (_second_bundle, second_credential) = fixture.issue(&alice, &second).into_parts();

    let error = fixture
        .client
        .health_check(
            &fixture.manager,
            &alice,
            &second,
            &second_credential,
            address,
        )
        .await
        .expect_err("guest bound to the first lease must reject the second lease");
    assert_eq!(error.code(), GuestChannelErrorCode::Unauthenticated);

    let error = fixture
        .client
        .health_check(
            &fixture.manager,
            &alice,
            &second,
            &first_credential,
            address,
        )
        .await
        .expect_err("credential for another lease must not be used");
    assert_eq!(error.code(), GuestChannelErrorCode::Forbidden);

    let error = fixture
        .client
        .health_check(&fixture.manager, &alice, &first, &first_credential, address)
        .await
        .expect_err("released lease must not health-check");
    assert_eq!(error.code(), GuestChannelErrorCode::Forbidden);
    let error = fixture
        .issuer
        .issue(&fixture.manager, &alice, &first)
        .expect_err("released lease must not be issued");
    assert_eq!(error.code(), GuestChannelErrorCode::Forbidden);
}

#[tokio::test]
async fn stale_certificate_is_denied_and_rotation_restores_channel() {
    let fixture = Fixture::new();
    let alice = owner("tenant-a", "workspace-a", "run-a");
    let lease = fixture.acquire(&alice, "lease-1", "sandbox-1");
    let (old_bundle, old_credential) = fixture.issue(&alice, &lease).into_parts();
    assert_eq!(
        old_bundle.not_after_unix_seconds(),
        (NOW_MS + LEASE_MS) / 1_000
    );
    let (server, address) = fixture.guest(old_bundle).await;

    fixture.clock.set(NOW_MS + LEASE_MS / 2);
    fixture
        .manager
        .renew(&alice, &lease, LEASE_MS)
        .expect("renew lease");
    let (new_bundle, new_credential) = fixture.issue(&alice, &lease).into_parts();

    fixture.clock.set(NOW_MS + LEASE_MS + 1_000);
    let error = fixture
        .client
        .health_check(&fixture.manager, &alice, &lease, &new_credential, address)
        .await
        .expect_err("guest presenting an expired certificate must be rejected");
    assert_eq!(error.code(), GuestChannelErrorCode::Unauthenticated);

    let error = fixture
        .client
        .health_check(&fixture.manager, &alice, &lease, &old_credential, address)
        .await
        .expect_err("expired manager credential must not be used");
    assert_eq!(error.code(), GuestChannelErrorCode::Expired);

    server
        .rotate(&new_bundle)
        .expect("rotate guest credentials");
    let health = fixture
        .client
        .health_check(&fixture.manager, &alice, &lease, &new_credential, address)
        .await
        .expect("rotated credential restores the channel");
    assert!(health.is_ok());
}

#[tokio::test]
async fn rotation_rejects_bundle_for_another_binding() {
    let fixture = Fixture::new();
    let alice = owner("tenant-a", "workspace-a", "run-a");
    let first = fixture.acquire(&alice, "lease-1", "sandbox-1");
    let second = fixture.acquire(&alice, "lease-2", "sandbox-2");
    let (first_bundle, _first_credential) = fixture.issue(&alice, &first).into_parts();
    let (second_bundle, _second_credential) = fixture.issue(&alice, &second).into_parts();
    let (server, _address) = fixture.guest(first_bundle).await;

    let error = server
        .rotate(&second_bundle)
        .expect_err("guest must not be re-bound to another sandbox");
    assert_eq!(error.code(), GuestChannelErrorCode::InvalidBundle);
}

#[test]
fn credential_lifetime_is_capped_and_bound_to_authorization() {
    let fixture = Fixture::new();
    let alice = owner("tenant-a", "workspace-a", "run-a");
    fixture
        .manager
        .acquire(
            &alice,
            &LeaseRequest::new("lease-long", "sandbox-long", 3_600_000).expect("lease request"),
        )
        .expect("acquire long lease");
    let lease = target("lease-long", "sandbox-long");
    let (bundle, _credential) = fixture.issue(&alice, &lease).into_parts();
    assert_eq!(
        bundle.not_after_unix_seconds(),
        (NOW_MS + MAX_CREDENTIAL_LIFETIME_MS) / 1_000
    );

    let short = owner_until("tenant-a", "workspace-a", "run-a", NOW_MS + 60_000);
    let (bundle, _credential) = fixture.issue(&short, &lease).into_parts();
    assert_eq!(bundle.not_after_unix_seconds(), (NOW_MS + 60_000) / 1_000);

    let expired = owner_until("tenant-a", "workspace-a", "run-a", NOW_MS);
    let error = fixture
        .issuer
        .issue(&fixture.manager, &expired, &lease)
        .expect_err("expired authorization must not issue credentials");
    assert_eq!(error.code(), GuestChannelErrorCode::Expired);
}

#[tokio::test]
async fn credential_from_foreign_authority_is_denied() {
    let fixture = Fixture::new();
    let alice = owner("tenant-a", "workspace-a", "run-a");
    let lease = fixture.acquire(&alice, "lease-1", "sandbox-1");
    let (bundle, _credential) = fixture.issue(&alice, &lease).into_parts();
    let (_server, address) = fixture.guest(bundle).await;

    let foreign = GuestCredentialIssuer::new(fixture.clock.clone()).expect("foreign issuer");
    let (_foreign_bundle, foreign_credential) = foreign
        .issue(&fixture.manager, &alice, &lease)
        .expect("foreign credentials")
        .into_parts();
    let error = fixture
        .client
        .health_check(
            &fixture.manager,
            &alice,
            &lease,
            &foreign_credential,
            address,
        )
        .await
        .expect_err("credential from another authority must be rejected");
    assert_eq!(error.code(), GuestChannelErrorCode::Unauthenticated);
}

#[tokio::test]
async fn unauthenticated_caller_is_denied() {
    let fixture = Fixture::new();
    let alice = owner("tenant-a", "workspace-a", "run-a");
    let lease = fixture.acquire(&alice, "lease-1", "sandbox-1");
    let (bundle, _credential) = fixture.issue(&alice, &lease).into_parts();
    let bundle_json: Value =
        serde_json::from_slice(&bundle.to_json().expect("encode bundle")).expect("bundle json");
    let binding = bundle.binding_name().to_owned();
    let (_server, address) = fixture.guest(bundle).await;

    let mut plain = TcpStream::connect(address).await.expect("connect");
    plain
        .write_all(b"{\"version\":{\"major\":1,\"minor\":1},\"operation\":\"health\"}\n")
        .await
        .expect("write plaintext");
    assert_no_response(&mut plain).await;

    let ca = CertificateDer::from_pem_slice(
        bundle_json["ca_certificate_pem"]
            .as_str()
            .expect("ca certificate")
            .as_bytes(),
    )
    .expect("parse ca certificate");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca).expect("trust ca");
    let config = tahiti_tls::client_config_builder()
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let stream = TcpStream::connect(address).await.expect("connect");
    let server_name = ServerName::try_from(binding).expect("server name");
    if let Ok(mut tls) = connector.connect(server_name, stream).await {
        let _ignored = tls
            .write_all(b"{\"version\":{\"major\":1,\"minor\":1},\"operation\":\"health\"}\n")
            .await;
        let mut response = Vec::new();
        let read = tls.read_to_end(&mut response).await;
        assert!(
            read.is_err() || response.is_empty(),
            "guest must not answer a caller without a client certificate"
        );
    }
}

async fn assert_no_response(stream: &mut TcpStream) {
    let mut response = Vec::new();
    let read = stream.read_to_end(&mut response).await;
    assert!(
        read.is_err() || !response.starts_with(b"{"),
        "guest must not answer plaintext callers"
    );
}

#[test]
fn guest_bundle_contains_no_control_plane_credential() {
    let fixture = Fixture::new();
    let alice = owner("tenant-a", "workspace-a", "run-a");
    let lease = fixture.acquire(&alice, "lease-1", "sandbox-1");
    let (bundle, credential) = fixture.issue(&alice, &lease).into_parts();

    let encoded = bundle.to_json().expect("encode bundle");
    let value: Value = serde_json::from_slice(&encoded).expect("bundle json");
    let mut keys: Vec<_> = value
        .as_object()
        .expect("bundle object")
        .keys()
        .cloned()
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "binding",
            "ca_certificate_pem",
            "certificate_pem",
            "not_after_unix_seconds",
            "private_key_pem",
            "version"
        ]
    );
    let text = String::from_utf8(encoded.clone()).expect("utf8 bundle");
    for forbidden in [
        "tenant-a",
        "workspace-a",
        "run-a",
        "spiffe://",
        "Bearer",
        "v1.",
    ] {
        assert!(
            !text.contains(forbidden),
            "bundle leaks control-plane data: {forbidden}"
        );
    }
    assert_eq!(text.matches("PRIVATE KEY-----").count(), 2);
    assert_eq!(
        GuestBundle::from_json(&encoded)
            .expect("bundle round-trips")
            .binding_name(),
        bundle.binding_name()
    );

    for injected in ["ca_private_key_pem", "token", "metadata_endpoint"] {
        let mut tampered = value.clone();
        tampered[injected] = Value::String("injected".to_owned());
        let error = GuestBundle::from_json(&serde_json::to_vec(&tampered).expect("encode"))
            .expect_err("unknown bundle fields must be rejected");
        assert_eq!(error.code(), GuestChannelErrorCode::InvalidBundle);
    }
    let oversized = vec![b' '; tahiti_guest_channel::MAX_BUNDLE_BYTES + 1];
    assert_eq!(
        GuestBundle::from_json(&oversized)
            .expect_err("oversized bundle")
            .code(),
        GuestChannelErrorCode::InvalidBundle
    );

    assert!(!format!("{bundle:?}").contains("PRIVATE KEY"));
    assert!(!format!("{credential:?}").contains("PRIVATE KEY"));
}

#[test]
fn ml_dsa_sized_bundle_passes_size_ceiling_and_oversized_fails_closed() {
    const {
        assert!(
            tahiti_guest_channel::MAX_BUNDLE_BYTES >= 65_536,
            "MAX_BUNDLE_BYTES must be >= 65_536 for ML-DSA-65/87 4-cert + 2-key bundles"
        );
    }
    let clock = FakeClock::new(NOW_MS);
    let manager =
        LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("manager opens");
    let owner = owner("tenant-a", "workspace-a", "run-a");
    let target = LeaseTarget::new("lease-ml-dsa", "sandbox-1").expect("target");
    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-ml-dsa", "sandbox-1", LEASE_MS).expect("request"),
        )
        .expect("acquire");
    let issuer = GuestCredentialIssuer::new(clock).expect("issuer");
    let (bundle, _credential) = issuer
        .issue_with(
            &manager,
            &owner,
            &target,
            tahiti_guest_channel::IssueOptions { egress: true },
        )
        .expect("issue")
        .into_parts();

    // Pad a real issued bundle JSON with trailing JSON whitespace to ~42 KiB
    // (simulating an ML-DSA-65/87 4-cert + 2-key payload).
    let mut padded = bundle.to_json().expect("encode");
    assert!(padded.len() < 42_000);
    padded.resize(42_000, b' ');
    let parsed =
        GuestBundle::from_json(&padded).expect("42 KiB ML-DSA-sized bundle must pass validation");
    assert_eq!(parsed.binding_name(), bundle.binding_name());

    // Loading a 42 KiB bundle from disk also succeeds, while MAX_BUNDLE_BYTES + 1 fails closed.
    let dir = TempRoot::new("ml-dsa-bundle");
    let valid_path = dir.path.join("bundle-42k.json");
    std::fs::write(&valid_path, &padded).expect("write 42 KiB bundle");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&valid_path, std::fs::Permissions::from_mode(0o400))
            .expect("chmod 0400");
    }
    let loaded = GuestBundle::load(&valid_path).expect("42 KiB bundle file must load");
    assert_eq!(loaded.binding_name(), bundle.binding_name());

    let mut oversized = bundle.to_json().expect("encode");
    oversized.resize(tahiti_guest_channel::MAX_BUNDLE_BYTES + 1, b' ');
    assert_eq!(
        GuestBundle::from_json(&oversized)
            .expect_err("oversized bundle must fail closed")
            .code(),
        GuestChannelErrorCode::InvalidBundle
    );
    let oversized_path = dir.path.join("bundle-oversized.json");
    std::fs::write(&oversized_path, &oversized).expect("write oversized bundle");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&oversized_path, std::fs::Permissions::from_mode(0o400))
            .expect("chmod 0400");
    }
    assert_eq!(
        GuestBundle::load(&oversized_path)
            .expect_err("oversized bundle file must fail closed")
            .code(),
        GuestChannelErrorCode::InvalidBundle
    );
}

#[test]
fn guest_refuses_to_start_privileged_or_with_ambient_credentials() {
    let root = TempRoot::new("startup");
    let clean = StartupEnvironment::new(65_532, ["PATH".to_owned()], root.path.clone());
    clean
        .verify_unprivileged()
        .expect("clean environment starts");

    let rooted = StartupEnvironment::new(0, ["PATH".to_owned()], root.path.clone());
    assert_eq!(
        rooted.verify_unprivileged().expect_err("root").code(),
        GuestChannelErrorCode::Privileged
    );

    for variable in [
        "AWS_SECRET_ACCESS_KEY",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        "AZURE_FEDERATED_TOKEN_FILE",
        "IDENTITY_ENDPOINT",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GCE_METADATA_HOST",
        "TAHITI_CONTROL_TOKEN",
    ] {
        let environment = StartupEnvironment::new(65_532, [variable.to_owned()], root.path.clone());
        assert_eq!(
            environment
                .verify_unprivileged()
                .expect_err("ambient credential variable")
                .code(),
            GuestChannelErrorCode::Privileged,
            "{variable} must be refused"
        );
    }

    let token_dir = root
        .path
        .join("var/run/secrets/kubernetes.io/serviceaccount");
    std::fs::create_dir_all(&token_dir).expect("token dir");
    std::fs::write(token_dir.join("token"), b"fixture").expect("token fixture");
    assert_eq!(
        clean
            .verify_unprivileged()
            .expect_err("mounted service account token")
            .code(),
        GuestChannelErrorCode::Privileged
    );
}

#[cfg(unix)]
#[test]
fn bundle_file_must_be_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::new();
    let alice = owner("tenant-a", "workspace-a", "run-a");
    let lease = fixture.acquire(&alice, "lease-1", "sandbox-1");
    let (bundle, _credential) = fixture.issue(&alice, &lease).into_parts();
    let root = TempRoot::new("bundle");
    let path = root.path.join("bundle.json");
    std::fs::write(&path, bundle.to_json().expect("encode bundle")).expect("write bundle");

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    assert_eq!(
        GuestBundle::load(&path).expect_err("world-readable").code(),
        GuestChannelErrorCode::InvalidBundle
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    GuestBundle::load(&path).expect("owner-only bundle loads");
}

#[tokio::test]
async fn guest_channel_rejects_tls12_only_client_hello() {
    let fixture = Fixture::new();
    let alice = owner("tenant-a", "workspace-a", "run-a");
    let lease = fixture.acquire(&alice, "lease-tls12", "sandbox-tls12");
    let (bundle, _credential) = fixture.issue(&alice, &lease).into_parts();
    let (_server, address) = fixture.guest(bundle).await;

    let mut stream = TcpStream::connect(address).await.expect("connect");
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x42; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x04, 0xc0, 0x2c, 0xc0, 0x30]);
    body.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
    let mut handshake = vec![0x01];
    let body_len = u32::try_from(body.len()).expect("len");
    handshake.extend_from_slice(&body_len.to_be_bytes()[1..4]);
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x03];
    let rec_len = u16::try_from(handshake.len()).expect("len");
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.extend_from_slice(&handshake);

    stream.write_all(&record).await.expect("write client hello");
    let mut reply = Vec::new();
    let _read = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.read_to_end(&mut reply),
    )
    .await;
    assert!(
        reply.is_empty() || reply[0] == 0x15,
        "guest channel must reject TLS 1.2 ClientHello, got record type {:?}",
        reply.first()
    );
}

/// Disambiguates temp dirs created in the same microsecond by parallel tests.
static NEXT_TEMP_DIR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-guest-{label}-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos(),
            NEXT_TEMP_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("temp root");
        Self { path }
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ignored = std::fs::remove_dir_all(&self.path);
    }
}
