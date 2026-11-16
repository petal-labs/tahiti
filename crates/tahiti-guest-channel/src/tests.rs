//! Guest-side enforcement tests that bypass the manager client's own checks.

use std::{net::SocketAddr, sync::Arc};

use rustls::{
    ClientConfig, DigitallySignedStruct, SignatureScheme,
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
    GuestBundle, GuestChannelErrorCode, GuestCredentialIssuer, GuestServer, IssuedCredentials,
    MAX_FRAME_BYTES, ManagerCredential, clock::ClockTimeProvider, crypto_provider,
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
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move { server.serve(listener).await });
        address
    }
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
    let provider = crypto_provider();
    let config = ClientConfig::builder_with_details(
        Arc::clone(&provider),
        Arc::new(ClockTimeProvider::new(Arc::new(clock.clone()))),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])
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

    let mut oversized = vec![b' '; MAX_FRAME_BYTES];
    oversized.extend_from_slice(HEALTH);
    let frames: [&[u8]; 6] = [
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
