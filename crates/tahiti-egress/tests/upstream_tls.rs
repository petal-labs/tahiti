mod support;

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use support::{Fixture, Https, resolving_policy};
use tahiti_egress::{
    EgressAuditSink as _, EgressClientErrorCode, EgressDecision, EgressProxy, FileEgressAuditSink,
    MAX_UPSTREAM_TLS_OVERRIDES, MemoryEgressAuditSink, ProxyOptions, REQUEST_TIMEOUT,
    UpstreamFailureReason, UpstreamTlsOverride, UpstreamTlsPolicy,
};
use tahiti_tls::KeyExchangePolicy;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

#[test]
fn upstream_tls_policy_defaults_precedence_and_validation() {
    // Default is Hybrid with no overrides.
    let default_policy = UpstreamTlsPolicy::default();
    assert_eq!(default_policy.default_kx(), KeyExchangePolicy::Hybrid);
    let resolved = default_policy.resolve("api.example.com", 443);
    assert_eq!(resolved.key_exchange, KeyExchangePolicy::Hybrid);
    assert!(!resolved.override_applied);

    // Precedence: exact+port > exact any-port > longest suffix+port > suffix any-port > default.
    let policy = UpstreamTlsPolicy::new(
        KeyExchangePolicy::Hybrid,
        vec![
            UpstreamTlsOverride::new("*.example.com", None, KeyExchangePolicy::Classical)
                .expect("broad suffix"),
            UpstreamTlsOverride::new("*.api.example.com", None, KeyExchangePolicy::Hybrid)
                .expect("narrow suffix"),
            UpstreamTlsOverride::new(
                "*.api.example.com",
                Some(&[8443]),
                KeyExchangePolicy::Classical,
            )
            .expect("narrow suffix + port"),
            UpstreamTlsOverride::new("legacy.api.example.com", None, KeyExchangePolicy::Classical)
                .expect("exact any-port"),
            UpstreamTlsOverride::new(
                "legacy.api.example.com",
                Some(&[443]),
                KeyExchangePolicy::Hybrid,
            )
            .expect("exact + port"),
        ],
    )
    .expect("policy");

    let exact_port = policy.resolve("legacy.api.example.com", 443);
    assert_eq!(exact_port.key_exchange, KeyExchangePolicy::Hybrid);
    assert!(exact_port.override_applied);

    let exact_other_port = policy.resolve("legacy.api.example.com", 8443);
    assert_eq!(exact_other_port.key_exchange, KeyExchangePolicy::Classical);
    assert!(exact_other_port.override_applied);

    let narrow_suffix_port = policy.resolve("svc.api.example.com", 8443);
    assert_eq!(
        narrow_suffix_port.key_exchange,
        KeyExchangePolicy::Classical
    );
    assert!(narrow_suffix_port.override_applied);

    let narrow_suffix_443 = policy.resolve("svc.api.example.com", 443);
    assert_eq!(narrow_suffix_443.key_exchange, KeyExchangePolicy::Hybrid);
    assert!(narrow_suffix_443.override_applied);

    let broad_suffix = policy.resolve("other.example.com", 443);
    assert_eq!(broad_suffix.key_exchange, KeyExchangePolicy::Classical);
    assert!(broad_suffix.override_applied);

    // Apex does not match `*.example.com`.
    let apex = policy.resolve("example.com", 443);
    assert_eq!(apex.key_exchange, KeyExchangePolicy::Hybrid);
    assert!(!apex.override_applied);

    // Invalid overrides are rejected.
    assert!(UpstreamTlsOverride::new("10.0.0.1", None, KeyExchangePolicy::Classical).is_err());
    assert!(UpstreamTlsOverride::new("localhost", None, KeyExchangePolicy::Classical).is_err());
    assert!(
        UpstreamTlsOverride::new("*.example.com", Some(&[]), KeyExchangePolicy::Classical).is_err()
    );
    assert!(
        UpstreamTlsOverride::new("*.example.com", Some(&[0]), KeyExchangePolicy::Classical)
            .is_err()
    );
    assert!(
        UpstreamTlsOverride::new(
            "*.example.com",
            Some(&[443; 17]),
            KeyExchangePolicy::Classical
        )
        .is_err()
    );

    // Duplicate match targets are rejected.
    let duplicate = UpstreamTlsPolicy::new(
        KeyExchangePolicy::Hybrid,
        vec![
            UpstreamTlsOverride::new(
                "legacy.example.com",
                Some(&[443]),
                KeyExchangePolicy::Classical,
            )
            .expect("one"),
            UpstreamTlsOverride::new(
                "LEGACY.EXAMPLE.COM",
                Some(&[443]),
                KeyExchangePolicy::Hybrid,
            )
            .expect("two"),
        ],
    );
    assert!(duplicate.is_err(), "duplicate overrides must be rejected");

    // Exceeding MAX_UPSTREAM_TLS_OVERRIDES is rejected.
    let too_many: Vec<UpstreamTlsOverride> = (0..=MAX_UPSTREAM_TLS_OVERRIDES)
        .map(|i| {
            UpstreamTlsOverride::new(
                &format!("host-{i}.example.com"),
                None,
                KeyExchangePolicy::Classical,
            )
            .expect("rule")
        })
        .collect();
    assert!(UpstreamTlsPolicy::new(KeyExchangePolicy::Hybrid, too_many).is_err());
}

/// A test upstream that rejects any TLS `ClientHello` record whose length
/// exceeds `max_client_hello_bytes` (simulating a legacy WAF/middlebox that
/// resets connections carrying ~1.5 KiB hybrid ML-KEM `ClientHellos`).
struct SizeLimitedUpstream {
    address: SocketAddr,
    root: CertificateDer<'static>,
    observed_hello_sizes: Arc<Mutex<Vec<usize>>>,
}

impl SizeLimitedUpstream {
    async fn start(max_client_hello_bytes: usize) -> Self {
        let authority_key = tahiti_tls::generate_key_pair().expect("key");
        let mut authority = rcgen::CertificateParams::default();
        authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        authority.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let authority_cert = authority.self_signed(&authority_key).expect("ca");
        let issuer = rcgen::Issuer::new(authority, authority_key);
        let leaf_key = tahiti_tls::generate_key_pair().expect("key");
        let leaf = rcgen::CertificateParams::new(vec!["mirror.example.com".to_owned()])
            .expect("params")
            .signed_by(&leaf_key, &issuer)
            .expect("leaf");

        let mut config = tahiti_tls::server_config_builder()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .expect("server config");
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("addr");
        let observed_hello_sizes = Arc::new(Mutex::new(Vec::new()));
        let sizes = Arc::clone(&observed_hello_sizes);

        tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let sizes = Arc::clone(&sizes);
                tokio::spawn(async move {
                    // Peek the 5-byte TLS record header to measure ClientHello size.
                    let mut header = [0_u8; 5];
                    if stream.peek(&mut header).await.unwrap_or(0) < 5 {
                        return;
                    }
                    let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
                    sizes.lock().expect("lock").push(record_len);
                    if record_len > max_client_hello_bytes {
                        // Drop/reset the socket immediately, just like a WAF choking on a large ClientHello.
                        drop(stream);
                        return;
                    }
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let service = service_fn(|_req: Request<Incoming>| async {
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                            Bytes::from_static(b"ok"),
                        )))
                    });
                    let _served = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });

        Self {
            address,
            root: authority_cert.der().clone(),
            observed_hello_sizes,
        }
    }
}

struct RedirectToAddress(SocketAddr);

impl tahiti_egress::UpstreamConnector for RedirectToAddress {
    fn connect(&self, _address: SocketAddr) -> tahiti_egress::ConnectFuture<'_> {
        let addr = self.0;
        Box::pin(TcpStream::connect(addr))
    }
}

#[tokio::test]
async fn hybrid_upstream_records_x25519_mlkem768_in_audit_and_jsonl() {
    let fixture = Fixture::new().await;
    let identity = fixture.scoped_guest();

    let mut session = fixture.https(&identity, "mirror.example.com").await;
    assert_eq!(session.get("/ok").await.expect("get").body, "ok");

    let events = fixture.audit.events();
    let connected = events
        .iter()
        .find(|event| event.decision() == EgressDecision::UpstreamConnected)
        .expect("UpstreamConnected audit record must exist");
    let tls = connected
        .upstream_tls()
        .expect("UpstreamConnected must carry upstream_tls telemetry");
    assert_eq!(tls.kx_policy(), "hybrid");
    assert!(!tls.override_applied());
    assert_eq!(tls.negotiated_kx_group(), Some("X25519MLKEM768"));
    assert_eq!(tls.failure_reason(), None);

    // Verify JSONL serialization carries negotiated_kx_group without leaking extra hostnames.
    let encoded = serde_json::to_string(connected).expect("json");
    assert!(encoded.contains("\"negotiated_kx_group\":\"X25519MLKEM768\""));
    assert!(encoded.contains("\"override_applied\":false"));
    assert!(encoded.contains("\"kx_policy\":\"hybrid\""));

    // Verify FileEgressAuditSink writes the record to disk.
    let dir = std::env::temp_dir().join(format!("tahiti-egress-pqc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let log_path = dir.join("egress.jsonl");
    let file_sink = FileEgressAuditSink::new(&log_path);
    file_sink.record(connected).expect("write jsonl");
    let disk = std::fs::read_to_string(&log_path).expect("read jsonl");
    assert!(disk.contains("\"negotiated_kx_group\":\"X25519MLKEM768\""));
    let _cleanup = std::fs::remove_dir_all(&dir);
}

struct SizeLimitedHarness {
    upstream: SizeLimitedUpstream,
    clock: tahiti_manager::FakeClock,
    audit: Arc<MemoryEgressAuditSink>,
    proxy: EgressProxy,
    proxy_addr: SocketAddr,
    identity: tahiti_guest_channel::EgressIdentity,
    client: tahiti_egress::EgressClient,
}

impl SizeLimitedHarness {
    async fn start(max_client_hello_bytes: usize) -> Self {
        let upstream = SizeLimitedUpstream::start(max_client_hello_bytes).await;
        let clock = tahiti_manager::FakeClock::new(support::NOW_MS);
        let manager = Arc::new(
            tahiti_manager::LeaseManager::open(
                tahiti_manager::MemoryStateStore::new(),
                clock.clone(),
            )
            .expect("manager"),
        );
        let issuer =
            tahiti_guest_channel::GuestCredentialIssuer::new(clock.clone()).expect("issuer");
        let audit = Arc::new(MemoryEgressAuditSink::new());
        let mut roots = RootCertStore::empty();
        roots.add(upstream.root.clone()).expect("root");

        let options = ProxyOptions::new(Arc::new(RedirectToAddress(upstream.address)), roots)
            .with_upstream_tls(UpstreamTlsPolicy::default());
        let proxy = EgressProxy::with_options(
            &issuer.issue_proxy_identity().expect("proxy id"),
            Arc::clone(&manager) as Arc<dyn tahiti_egress::LeaseAuthority>,
            Arc::new(resolving_policy()),
            Arc::clone(&audit) as Arc<dyn tahiti_egress::EgressAuditSink>,
            options,
            clock.clone(),
        )
        .expect("proxy");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let proxy_addr = listener.local_addr().expect("addr");
        let serving = proxy.clone();
        tokio::spawn(async move {
            let _res = serving.serve(listener).await;
        });

        let owner = support::owner("workspace-a");
        let target = tahiti_manager::LeaseTarget::new("lease-1", "sandbox-1").expect("target");
        manager
            .acquire(
                &owner,
                &tahiti_manager::LeaseRequest::new("lease-1", "sandbox-1", support::LEASE_MS)
                    .expect("req"),
            )
            .expect("acquire");
        let material = issuer
            .issue_with(
                &manager,
                &owner,
                &target,
                tahiti_guest_channel::IssueOptions { egress: true },
            )
            .expect("issue");
        proxy
            .register(material.egress_grant().expect("grant").clone())
            .expect("register");
        let (bundle, _cred) = material.into_parts();
        let identity = bundle.egress_identity().expect("identity");
        let client = tahiti_egress::EgressClient::new(&identity, clock.clone()).expect("client");

        Self {
            upstream,
            clock,
            audit,
            proxy,
            proxy_addr,
            identity,
            client,
        }
    }
}

#[tokio::test]
async fn size_limited_upstream_fails_attributably_under_hybrid_and_succeeds_with_classical_override()
 {
    let harness = SizeLimitedHarness::start(1_100).await;

    // 1. Default hybrid policy fails within REQUEST_TIMEOUT and is attributable in audit.
    let started = Instant::now();
    let err = harness
        .client
        .connect(harness.proxy_addr, "mirror.example.com:443")
        .await
        .expect_err("hybrid ClientHello exceeds size limit");
    assert!(
        started.elapsed() < REQUEST_TIMEOUT + Duration::from_secs(1),
        "hybrid failure must stay bounded by REQUEST_TIMEOUT"
    );
    assert_eq!(err.code(), EgressClientErrorCode::Unavailable);

    let failed = harness
        .audit
        .events()
        .into_iter()
        .rfind(|e| e.decision() == EgressDecision::UpstreamFailed)
        .expect("UpstreamFailed audit event");
    let failed_tls = failed
        .upstream_tls()
        .expect("UpstreamFailed must include upstream_tls telemetry");
    assert_eq!(failed_tls.kx_policy(), "hybrid");
    assert!(!failed_tls.override_applied());
    assert_eq!(failed_tls.negotiated_kx_group(), None);
    assert_eq!(
        failed_tls.failure_reason(),
        Some(UpstreamFailureReason::HybridHandshakeFailed)
    );

    // 2. Apply per-destination classical override live (without restarting proxy).
    let updated = UpstreamTlsPolicy::new(
        KeyExchangePolicy::Hybrid,
        vec![
            UpstreamTlsOverride::new(
                "mirror.example.com",
                Some(&[443]),
                KeyExchangePolicy::Classical,
            )
            .expect("override"),
        ],
    )
    .expect("policy");
    harness.proxy.replace_upstream_tls(updated);

    let tunnel = harness
        .client
        .connect(harness.proxy_addr, "mirror.example.com:443")
        .await
        .expect("classical override succeeds against size-limited upstream");
    let mut session = Https::open(
        tunnel,
        &harness.identity,
        "mirror.example.com",
        &harness.clock,
    )
    .await;
    assert_eq!(session.get("/ok").await.expect("get").body, "ok");

    let connected = harness
        .audit
        .events()
        .into_iter()
        .rfind(|e| e.decision() == EgressDecision::UpstreamConnected)
        .expect("UpstreamConnected audit event");
    let connected_tls = connected
        .upstream_tls()
        .expect("UpstreamConnected must include upstream_tls telemetry");
    assert_eq!(connected_tls.kx_policy(), "classical");
    assert!(connected_tls.override_applied());
    assert_eq!(connected_tls.failure_reason(), None);
    let negotiated = connected_tls
        .negotiated_kx_group()
        .expect("classical handshake must record negotiated group");
    assert_ne!(
        negotiated, "X25519MLKEM768",
        "classical override must never negotiate X25519MLKEM768"
    );

    // Confirm the first ClientHello was oversized (hybrid) and the second was compact (classical).
    let sizes = harness
        .upstream
        .observed_hello_sizes
        .lock()
        .expect("lock")
        .clone();
    assert_eq!(sizes.len(), 2);
    assert!(
        sizes[0] > 1_100,
        "hybrid ClientHello should exceed 1100 bytes, got {}",
        sizes[0]
    );
    assert!(
        sizes[1] <= 1_100,
        "classical ClientHello should fit within 1100 bytes, got {}",
        sizes[1]
    );
}

#[tokio::test]
async fn upstream_roots_reload_trusts_new_ca_fails_closed_without_it_and_rejects_empty() {
    // Upstream chains to its own fresh CA (`upstream.root`).
    let harness = SizeLimitedHarness::start(65_535).await;

    // 1. Replace trust store with an unrelated CA: connection fails closed.
    let unrelated_key = tahiti_tls::generate_key_pair().expect("key");
    let mut unrelated_params = rcgen::CertificateParams::default();
    unrelated_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    unrelated_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let unrelated_ca = unrelated_params.self_signed(&unrelated_key).expect("ca");
    let mut unrelated_roots = RootCertStore::empty();
    unrelated_roots
        .add(unrelated_ca.der().clone())
        .expect("root");
    harness
        .proxy
        .replace_upstream_roots(unrelated_roots)
        .expect("replace with unrelated CA");

    let err = harness
        .client
        .connect(harness.proxy_addr, "mirror.example.com:443")
        .await
        .expect_err("upstream chaining to untrusted CA must fail closed");
    assert_eq!(err.code(), EgressClientErrorCode::Unavailable);
    let failed = harness
        .audit
        .events()
        .into_iter()
        .rfind(|e| e.decision() == EgressDecision::UpstreamFailed)
        .expect("UpstreamFailed audit event");
    assert_eq!(
        failed
            .upstream_tls()
            .and_then(tahiti_egress::UpstreamTlsTelemetry::failure_reason),
        Some(UpstreamFailureReason::TlsHandshakeFailed)
    );

    // 2. Empty RootCertStore is rejected and keeps the active trust store intact.
    assert!(
        harness
            .proxy
            .replace_upstream_roots(RootCertStore::empty())
            .is_err(),
        "empty root store must be rejected"
    );
    assert!(
        harness
            .client
            .connect(harness.proxy_addr, "mirror.example.com:443")
            .await
            .is_err(),
        "rejected empty reload must leave prior trust store active"
    );

    // 3. Reloading the upstream's custom CA live allows connections without restart.
    let mut updated_roots = RootCertStore::empty();
    updated_roots
        .add(harness.upstream.root.clone())
        .expect("upstream root");
    harness
        .proxy
        .replace_upstream_roots(updated_roots)
        .expect("replace with upstream CA");

    let tunnel = harness
        .client
        .connect(harness.proxy_addr, "mirror.example.com:443")
        .await
        .expect("reloaded custom CA must verify upstream");
    let mut session = Https::open(
        tunnel,
        &harness.identity,
        "mirror.example.com",
        &harness.clock,
    )
    .await;
    assert_eq!(session.get("/ok").await.expect("get").body, "ok");
}
