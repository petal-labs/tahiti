use std::{io::Cursor, sync::Arc};

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyUsagePurpose};
use rustls::{
    CipherSuite, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, ServerConnection,
    crypto::{ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup},
    server::WebPkiClientVerifier,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tahiti_tls::{
    CipherPolicy, KEY_ALGORITHM, KeyExchangePolicy, TlsPolicy, client_config_builder,
    client_config_builder_with_provider, crypto_provider, crypto_provider_with, generate_key_pair,
    select_kx_groups, server_config_builder, server_config_builder_with_provider,
};
use x509_parser::{oid_registry, prelude::FromDer as _};

struct TestPki {
    ca_der: CertificateDer<'static>,
    server_cert: CertificateDer<'static>,
    server_key: PrivateKeyDer<'static>,
    client_cert: CertificateDer<'static>,
    client_key: PrivateKeyDer<'static>,
}

impl TestPki {
    fn generate() -> Self {
        let ca_key = generate_key_pair().expect("ca key");
        let mut ca_params = CertificateParams::default();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Tahiti TLS test CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign ca");
        let issuer = Issuer::new(ca_params, ca_key);

        let server_key = generate_key_pair().expect("server key");
        let server_params =
            CertificateParams::new(vec!["localhost".to_owned()]).expect("server params");
        let server_cert = server_params
            .signed_by(&server_key, &issuer)
            .expect("sign server");

        let client_key = generate_key_pair().expect("client key");
        let client_params =
            CertificateParams::new(vec!["client.tahiti.internal".to_owned()]).expect("client");
        let client_cert = client_params
            .signed_by(&client_key, &issuer)
            .expect("sign client");

        Self {
            ca_der: ca_cert.der().clone(),
            server_cert: server_cert.der().clone(),
            server_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
            client_cert: client_cert.der().clone(),
            client_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key.serialize_der())),
        }
    }

    fn roots(&self) -> Arc<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca_der.clone()).expect("add ca");
        Arc::new(roots)
    }

    fn mtls_server(&self, provider: Arc<CryptoProvider>) -> Arc<rustls::ServerConfig> {
        let verifier = WebPkiClientVerifier::builder_with_provider(self.roots(), provider.clone())
            .build()
            .expect("client verifier");
        let config = server_config_builder_with_provider(provider)
            .expect("tls13 server")
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.server_cert.clone()], self.server_key.clone_key())
            .expect("server cert");
        Arc::new(config)
    }

    fn mtls_client(&self, provider: Arc<CryptoProvider>) -> Arc<rustls::ClientConfig> {
        let config = client_config_builder_with_provider(provider)
            .expect("tls13 client")
            .with_root_certificates(self.roots())
            .with_client_auth_cert(vec![self.client_cert.clone()], self.client_key.clone_key())
            .expect("client cert");
        Arc::new(config)
    }
}

fn provider_with_only_suite(suite: CipherSuite) -> Arc<CryptoProvider> {
    let mut provider =
        (*crypto_provider_with(TlsPolicy::upstream(KeyExchangePolicy::Hybrid))).clone();
    provider
        .cipher_suites
        .retain(|candidate| candidate.suite() == suite);
    assert_eq!(
        provider.cipher_suites.len(),
        1,
        "expected {suite:?} in upstream compat provider"
    );
    Arc::new(provider)
}

fn handshake(
    client_config: Arc<rustls::ClientConfig>,
    server_config: Arc<rustls::ServerConfig>,
) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
    let server_name = ServerName::try_from("localhost").expect("server name");
    let mut client = ClientConnection::new(client_config, server_name)?;
    let mut server = ServerConnection::new(server_config)?;

    let mut client_to_server = Vec::new();
    let mut server_to_client = Vec::new();
    for _ in 0..16 {
        client_to_server.clear();
        client
            .write_tls(&mut client_to_server)
            .expect("client write");
        if !client_to_server.is_empty() {
            let mut cursor = Cursor::new(&client_to_server);
            server.read_tls(&mut cursor).expect("server read");
            server.process_new_packets()?;
        }

        server_to_client.clear();
        server
            .write_tls(&mut server_to_client)
            .expect("server write");
        if !server_to_client.is_empty() {
            let mut cursor = Cursor::new(&server_to_client);
            client.read_tls(&mut cursor).expect("client read");
            client.process_new_packets()?;
        }

        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok((client, server));
        }
    }
    panic!("handshake did not converge within 16 flights");
}

/// Builds a syntactically valid TLS 1.2 `ClientHello` record that does not
/// advertise TLS 1.3.
fn tls12_only_client_hello(include_supported_versions_12: bool) -> Vec<u8> {
    let mut body = Vec::new();
    // client_version = TLS 1.2 (0x0303)
    body.extend_from_slice(&[0x03, 0x03]);
    // 32-byte random
    body.extend_from_slice(&[0x42; 32]);
    // session_id length = 0
    body.push(0x00);
    // cipher_suites: TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 (0xc02c),
    //                TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (0xc030)
    body.extend_from_slice(&[0x00, 0x04, 0xc0, 0x2c, 0xc0, 0x30]);
    // compression_methods: null
    body.extend_from_slice(&[0x01, 0x00]);

    let mut extensions = Vec::new();
    if include_supported_versions_12 {
        // supported_versions (0x002b): length 3, list length 2, TLS 1.2 (0x0303)
        extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x03]);
    }
    let ext_len = u16::try_from(extensions.len()).expect("ext len");
    body.extend_from_slice(&ext_len.to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake_msg = Vec::new();
    // HandshakeType::ClientHello = 1, 24-bit length
    handshake_msg.push(0x01);
    let body_len = u32::try_from(body.len()).expect("body len");
    handshake_msg.extend_from_slice(&body_len.to_be_bytes()[1..4]);
    handshake_msg.extend_from_slice(&body);

    let mut record = Vec::new();
    // ContentType::Handshake = 22, record legacy version = TLS 1.2 (0x0303)
    record.extend_from_slice(&[0x16, 0x03, 0x03]);
    let rec_len = u16::try_from(handshake_msg.len()).expect("rec len");
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.extend_from_slice(&handshake_msg);
    record
}

/// Extracts all version codes from the TLS `supported_versions` (0x002b)
/// extension in a `ClientHello` TLS record.
fn parse_client_hello_supported_versions(record: &[u8]) -> Vec<u16> {
    assert!(record.len() > 9 && record[0] == 0x16 && record[5] == 0x01);
    let hs_len = ((record[6] as usize) << 16) | ((record[7] as usize) << 8) | (record[8] as usize);
    let body = &record[9..9 + hs_len];

    let mut offset = 2 + 32; // legacy_version + random
    let session_id_len = body[offset] as usize;
    offset += 1 + session_id_len;
    let cipher_suites_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
    offset += 2 + cipher_suites_len;
    let compression_len = body[offset] as usize;
    offset += 1 + compression_len;
    let extensions_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
    offset += 2;
    let end = offset + extensions_len;

    while offset + 4 <= end {
        let ext_type = u16::from_be_bytes([body[offset], body[offset + 1]]);
        let ext_len = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
        offset += 4;
        if ext_type == 0x002b {
            let list_len = body[offset] as usize;
            let list = &body[offset + 1..offset + 1 + list_len];
            return list
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair))
                .collect();
        }
        offset += ext_len;
    }
    Vec::new()
}

/// Builds a TLS 1.2 `ServerHello` record (version 0x0303, no TLS 1.3
/// `supported_versions` extension).
fn tls12_server_hello() -> Vec<u8> {
    let mut body = Vec::new();
    // server_version = TLS 1.2 (0x0303)
    body.extend_from_slice(&[0x03, 0x03]);
    // 32-byte random (no TLS 1.3 downgrade sentinel)
    body.extend_from_slice(&[0x11; 32]);
    // session_id length = 0
    body.push(0x00);
    // cipher_suite: TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 (0xc02c)
    body.extend_from_slice(&[0xc0, 0x2c]);
    // compression_method = 0
    body.push(0x00);

    let mut handshake_msg = Vec::new();
    handshake_msg.push(0x02); // ServerHello
    let body_len = u32::try_from(body.len()).expect("body len");
    handshake_msg.extend_from_slice(&body_len.to_be_bytes()[1..4]);
    handshake_msg.extend_from_slice(&body);

    let mut record = Vec::new();
    record.extend_from_slice(&[0x16, 0x03, 0x03]);
    let rec_len = u16::try_from(handshake_msg.len()).expect("rec len");
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.extend_from_slice(&handshake_msg);
    record
}

#[derive(Debug)]
struct DummyHybridKxGroup;

impl SupportedKxGroup for DummyHybridKxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        Err(rustls::Error::General("dummy test group".to_owned()))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn fips(&self) -> bool {
        false
    }
}

struct DummyActiveKx;

impl ActiveKeyExchange for DummyActiveKx {
    fn complete(self: Box<Self>, _peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        Err(rustls::Error::General("dummy".to_owned()))
    }

    fn pub_key(&self) -> &[u8] {
        &[]
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[test]
fn server_rejects_tls12_only_client_hello() {
    let pki = TestPki::generate();
    let server_config = server_config_builder()
        .expect("server builder")
        .with_no_client_auth()
        .with_single_cert(vec![pki.server_cert.clone()], pki.server_key.clone_key())
        .expect("server config");
    let server_config = Arc::new(server_config);

    for include_ext in [false, true] {
        let mut server = ServerConnection::new(Arc::clone(&server_config)).expect("conn");
        let hello = tls12_only_client_hello(include_ext);
        let mut cursor = Cursor::new(&hello);
        server.read_tls(&mut cursor).expect("read tls");
        let result = server.process_new_packets();
        assert!(
            result.is_err(),
            "TLS 1.3 server must reject TLS 1.2-only ClientHello (ext={include_ext})"
        );
    }
}

#[test]
fn client_offers_only_tls13_and_rejects_tls12_server_hello() {
    let pki = TestPki::generate();
    let policies = [
        TlsPolicy::INTERNAL,
        TlsPolicy::upstream(KeyExchangePolicy::Hybrid),
        TlsPolicy::upstream(KeyExchangePolicy::Classical),
    ];

    for policy in policies {
        let config = client_config_builder_with_provider(crypto_provider_with(policy))
            .expect("client builder")
            .with_root_certificates(pki.roots())
            .with_no_client_auth();
        let mut client =
            ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
                .expect("conn");

        let mut hello = Vec::new();
        client.write_tls(&mut hello).expect("write client hello");
        let versions = parse_client_hello_supported_versions(&hello);
        assert_eq!(
            versions,
            vec![0x0304],
            "client for {policy:?} must advertise only TLS 1.3 (0x0304), got {versions:x?}"
        );

        let server_hello = tls12_server_hello();
        let mut cursor = Cursor::new(&server_hello);
        client.read_tls(&mut cursor).expect("read server hello");
        assert!(
            client.process_new_packets().is_err(),
            "client for {policy:?} must reject a TLS 1.2 ServerHello"
        );
    }
}

#[test]
fn internal_mtls_rejects_peer_offering_only_aes_128_gcm() {
    let pki = TestPki::generate();
    let aes128_only = provider_with_only_suite(CipherSuite::TLS13_AES_128_GCM_SHA256);

    // Internal server must reject a TLS 1.3 client offering only AES-128-GCM.
    let server = pki.mtls_server(crypto_provider());
    let client = pki.mtls_client(Arc::clone(&aes128_only));
    assert!(
        handshake(client, server).is_err(),
        "internal mTLS server must reject TLS13_AES_128_GCM_SHA256-only client"
    );

    // Internal client must reject a TLS 1.3 server offering only AES-128-GCM.
    let server = pki.mtls_server(aes128_only);
    let client = pki.mtls_client(crypto_provider());
    assert!(
        handshake(client, server).is_err(),
        "internal mTLS client must reject TLS13_AES_128_GCM_SHA256-only server"
    );
}

#[test]
fn internal_mtls_negotiates_only_256_bit_tls13_cipher_suites() {
    let provider = crypto_provider();
    let suites: Vec<CipherSuite> = provider
        .cipher_suites
        .iter()
        .map(rustls::SupportedCipherSuite::suite)
        .collect();
    assert_eq!(
        suites,
        vec![
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        "internal provider must restrict cipher suites to 256-bit TLS 1.3"
    );

    let pki = TestPki::generate();
    let (client, server) = handshake(
        pki.mtls_client(crypto_provider()),
        pki.mtls_server(crypto_provider()),
    )
    .expect("internal mTLS handshake must succeed");
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(server.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        client.negotiated_cipher_suite().map(|s| s.suite()),
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
    );

    // ChaCha20-Poly1305 is also accepted on internal links.
    let chacha_only = provider_with_only_suite(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    let (client, _) = handshake(
        pki.mtls_client(crypto_provider()),
        pki.mtls_server(chacha_only),
    )
    .expect("internal mTLS handshake with ChaCha20 must succeed");
    assert_eq!(
        client.negotiated_cipher_suite().map(|s| s.suite()),
        Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
    );
}

#[test]
fn upstream_compat_prefers_256_bit_and_allows_aes128_fallback() {
    let pki = TestPki::generate();
    let upstream_provider = crypto_provider_with(TlsPolicy::upstream(KeyExchangePolicy::Hybrid));
    let suites: Vec<CipherSuite> = upstream_provider
        .cipher_suites
        .iter()
        .map(rustls::SupportedCipherSuite::suite)
        .collect();
    assert_eq!(
        suites,
        vec![
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
        ]
    );

    // Against an AES-128-GCM-only TLS 1.3 server, upstream compat succeeds.
    let aes128_server = Arc::new(
        server_config_builder_with_provider(provider_with_only_suite(
            CipherSuite::TLS13_AES_128_GCM_SHA256,
        ))
        .expect("server")
        .with_no_client_auth()
        .with_single_cert(vec![pki.server_cert.clone()], pki.server_key.clone_key())
        .expect("cert"),
    );
    let upstream_client = Arc::new(
        client_config_builder_with_provider(upstream_provider)
            .expect("client")
            .with_root_certificates(pki.roots())
            .with_no_client_auth(),
    );
    let (client, _) = handshake(upstream_client, aes128_server).expect("upstream compat handshake");
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        client.negotiated_cipher_suite().map(|s| s.suite()),
        Some(CipherSuite::TLS13_AES_128_GCM_SHA256)
    );
}

#[test]
fn key_exchange_policy_classical_omits_hybrid_and_hybrid_offers_it_first() {
    let base = crypto_provider();
    assert!(
        !base.kx_groups.is_empty(),
        "provider must expose classical key-exchange groups"
    );

    // Simulate a hybrid-capable provider where X25519MLKEM768 is not first.
    let mut mixed = base.kx_groups.clone();
    mixed.push(&DummyHybridKxGroup);

    let hybrid = select_kx_groups(KeyExchangePolicy::Hybrid, mixed.clone());
    assert_eq!(
        hybrid.first().map(|group| group.name()),
        Some(NamedGroup::X25519MLKEM768),
        "Hybrid policy must offer X25519MLKEM768 first"
    );
    assert!(
        hybrid
            .iter()
            .any(|group| group.name() == NamedGroup::X25519),
        "Hybrid policy must retain classical fallback groups"
    );

    let classical = select_kx_groups(KeyExchangePolicy::Classical, mixed);
    assert!(
        classical
            .iter()
            .all(|group| group.name() != NamedGroup::X25519MLKEM768),
        "Classical policy must never offer X25519MLKEM768"
    );
    assert!(
        !classical.is_empty(),
        "Classical policy must retain classical key-exchange groups"
    );

    // Verify crypto_provider_with applies Classical policy.
    let classical_provider = crypto_provider_with(TlsPolicy {
        cipher: CipherPolicy::UpstreamCompat,
        key_exchange: KeyExchangePolicy::Classical,
    });
    assert!(
        classical_provider
            .kx_groups
            .iter()
            .all(|group| group.name() != NamedGroup::X25519MLKEM768)
    );
    assert!(!classical_provider.kx_groups.is_empty());

    // Keep DummyActiveKx referenced so dead_code lint never triggers.
    let _ = DummyActiveKx.group();
}

#[test]
fn generated_keys_and_certificates_match_key_algorithm_constant() {
    assert_eq!(
        KEY_ALGORITHM,
        &rcgen::PKCS_ECDSA_P384_SHA384,
        "KEY_ALGORITHM must stay explicitly pinned to PKCS_ECDSA_P384_SHA384"
    );

    let key = generate_key_pair().expect("generate key");
    assert_eq!(key.algorithm(), KEY_ALGORITHM);

    let pki = TestPki::generate();
    for cert_der in [&pki.ca_der, &pki.server_cert, &pki.client_cert] {
        let (_, cert) =
            x509_parser::certificate::X509Certificate::from_der(cert_der.as_ref()).expect("x509");
        assert_eq!(
            cert.signature_algorithm.algorithm,
            oid_registry::OID_SIG_ECDSA_WITH_SHA384,
            "certificate signature algorithm must match KEY_ALGORITHM (ECDSA P-384 / SHA-384)"
        );
        let spki = cert.public_key();
        assert_eq!(
            spki.algorithm.algorithm,
            oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY,
            "certificate SPKI must be EC public key"
        );
        let curve_oid = spki
            .algorithm
            .parameters
            .as_ref()
            .expect("EC curve parameters")
            .as_oid()
            .expect("curve OID");
        assert_eq!(
            curve_oid,
            oid_registry::OID_NIST_EC_P384,
            "certificate SPKI curve must match KEY_ALGORITHM (P-384)"
        );
    }

    // Smoke-check default client_config_builder compiles and uses TlsPolicy::INTERNAL.
    let _ = client_config_builder().expect("client builder");
}

#[test]
fn key_algorithm_constant_and_generate_for_do_not_diverge() {
    // Compare tahiti_tls::generate_key_pair() directly against
    // rcgen::KeyPair::generate_for(KEY_ALGORITHM) and inspect the actual
    // encoded certificate SPKI + signature OIDs so an rcgen upgrade cannot
    // silently diverge from KEY_ALGORITHM.
    let via_helper = generate_key_pair().expect("helper key");
    let via_direct = rcgen::KeyPair::generate_for(KEY_ALGORITHM).expect("direct key");
    assert_eq!(via_helper.algorithm(), KEY_ALGORITHM);
    assert_eq!(via_direct.algorithm(), KEY_ALGORITHM);
    assert_eq!(via_helper.algorithm(), via_direct.algorithm());

    let params = CertificateParams::new(vec!["check.tahiti.internal".to_owned()]).expect("params");
    let helper_cert = params.self_signed(&via_helper).expect("self-sign helper");
    let direct_cert = params.self_signed(&via_direct).expect("self-sign direct");

    for cert_der in [helper_cert.der(), direct_cert.der()] {
        let (_, parsed) =
            x509_parser::certificate::X509Certificate::from_der(cert_der.as_ref()).expect("x509");
        assert_eq!(
            parsed.signature_algorithm.algorithm,
            oid_registry::OID_SIG_ECDSA_WITH_SHA384,
            "signature OID must match KEY_ALGORITHM (ecdsa-with-SHA384)"
        );
        let spki = parsed.public_key();
        assert_eq!(
            spki.algorithm.algorithm,
            oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY
        );
        let curve = spki
            .algorithm
            .parameters
            .as_ref()
            .expect("curve parameters")
            .as_oid()
            .expect("curve OID");
        assert_eq!(
            curve,
            oid_registry::OID_NIST_EC_P384,
            "SPKI curve OID must match KEY_ALGORITHM (secp384r1 / P-384)"
        );
    }
}

#[test]
fn migrated_peers_negotiate_x25519_mlkem768() {
    let provider = crypto_provider();
    assert_eq!(
        provider.kx_groups.first().map(|group| group.name()),
        Some(NamedGroup::X25519MLKEM768),
        "aws-lc-rs internal provider must offer X25519MLKEM768 first"
    );

    let pki = TestPki::generate();
    let (client, server) = handshake(
        pki.mtls_client(crypto_provider()),
        pki.mtls_server(crypto_provider()),
    )
    .expect("hybrid internal mTLS handshake");
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(server.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        server
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519MLKEM768)
    );

    // Upstream compat hybrid policy also negotiates X25519MLKEM768.
    let upstream_client = Arc::new(
        client_config_builder_with_provider(crypto_provider_with(TlsPolicy::upstream(
            KeyExchangePolicy::Hybrid,
        )))
        .expect("upstream client")
        .with_root_certificates(pki.roots())
        .with_no_client_auth(),
    );
    let hybrid_server = Arc::new(
        server_config_builder()
            .expect("hybrid server")
            .with_no_client_auth()
            .with_single_cert(vec![pki.server_cert.clone()], pki.server_key.clone_key())
            .expect("cert"),
    );
    let (client, server) = handshake(upstream_client, hybrid_server).expect("upstream hybrid");
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        server
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519MLKEM768)
    );

    // install_default_provider is idempotent and fill_random produces non-zero entropy.
    tahiti_tls::install_default_provider();
    tahiti_tls::install_default_provider();
    let mut random_a = [0_u8; 32];
    let mut random_b = [0_u8; 32];
    tahiti_tls::fill_random(&mut random_a).expect("fill_random a");
    tahiti_tls::fill_random(&mut random_b).expect("fill_random b");
    assert_ne!(random_a, [0_u8; 32]);
    assert_ne!(random_a, random_b);
}

#[test]
fn mixed_classical_x25519_and_hybrid_peers_complete_tls13_with_x25519() {
    let pki = TestPki::generate();

    // Simulate a legacy ring-based peer offering classical X25519 without ML-KEM.
    let mut legacy_x25519 = (*crypto_provider_with(TlsPolicy {
        cipher: CipherPolicy::Internal256,
        key_exchange: KeyExchangePolicy::Classical,
    }))
    .clone();
    legacy_x25519
        .kx_groups
        .retain(|group| group.name() == NamedGroup::X25519);
    assert_eq!(legacy_x25519.kx_groups.len(), 1);
    let legacy_x25519 = Arc::new(legacy_x25519);

    // Legacy X25519 client -> migrated aws-lc-rs hybrid server.
    let (client, server) = handshake(
        pki.mtls_client(Arc::clone(&legacy_x25519)),
        pki.mtls_server(crypto_provider()),
    )
    .expect("legacy client to hybrid server must succeed");
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519)
    );
    assert_eq!(
        server
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519)
    );

    // Migrated aws-lc-rs hybrid client -> legacy X25519 server.
    let (client, server) = handshake(
        pki.mtls_client(crypto_provider()),
        pki.mtls_server(legacy_x25519),
    )
    .expect("hybrid client to legacy server must succeed");
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519)
    );
    assert_eq!(
        server
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519)
    );

    // Full KeyExchangePolicy::Classical peer -> Hybrid peer also completes TLS 1.3 classically.
    let classical = crypto_provider_with(TlsPolicy {
        cipher: CipherPolicy::Internal256,
        key_exchange: KeyExchangePolicy::Classical,
    });
    let (client, _) = handshake(
        pki.mtls_client(classical),
        pki.mtls_server(crypto_provider()),
    )
    .expect("classical policy client to hybrid server must succeed");
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_ne!(
        client
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519MLKEM768)
    );
}
