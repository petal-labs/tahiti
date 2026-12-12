use rustls::client::danger::ServerCertVerifier as _;
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_guest_channel::{
    EGRESS_SCOPE, GuestBundle, GuestCredentialIssuer, IssueOptions, PROXY_SERVER_NAME,
};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, LeaseTarget, MemoryStateStore};

const NOW_MS: u64 = 1_800_000_000_000;

struct Fixture {
    clock: FakeClock,
    manager: LeaseManager<MemoryStateStore, FakeClock>,
    issuer: GuestCredentialIssuer<FakeClock>,
    owner: AuthorizationContext,
    target: LeaseTarget,
}

fn fixture() -> Fixture {
    let clock = FakeClock::new(NOW_MS);
    let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("manager");
    let owner = IdentityBinding::new(
        "spiffe://tahiti.test/workload/manager",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("binding")
    .bind_verified_credential(u64::MAX)
    .expect("authorization");
    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-1", "sandbox-1", 600_000).expect("request"),
        )
        .expect("acquire");
    Fixture {
        manager,
        issuer: GuestCredentialIssuer::new(clock.clone()).expect("issuer"),
        clock,
        owner,
        target: LeaseTarget::new("lease-1", "sandbox-1").expect("target"),
    }
}

#[test]
fn egress_credentials_exist_only_when_granted() {
    let fixture = fixture();
    let plain = fixture
        .issuer
        .issue(&fixture.manager, &fixture.owner, &fixture.target)
        .expect("issue");
    assert!(plain.egress_grant().is_none());
    let (bundle, _credential) = plain.into_parts();
    assert!(
        bundle.egress_identity().is_none(),
        "unscoped guests get no proxy credential"
    );
    let json = String::from_utf8(bundle.to_json().expect("json")).expect("utf8");
    assert!(!json.contains("egress"), "{json}");

    let scoped = fixture
        .issuer
        .issue_with(
            &fixture.manager,
            &fixture.owner,
            &fixture.target,
            IssueOptions { egress: true },
        )
        .expect("issue with egress");
    let grant = scoped.egress_grant().expect("grant").clone();
    assert_eq!(grant.scope(), EGRESS_SCOPE);
    assert_eq!(grant.authorization().tenant(), "tenant-a");
    assert_eq!(grant.authorization().workspace(), "workspace-a");
    assert_eq!(grant.authorization().run(), "run-a");
    assert_eq!(grant.target().lease_id(), "lease-1");
    assert_eq!(grant.target().sandbox_id(), "sandbox-1");
    let (bundle, _credential) = scoped.into_parts();
    let identity = bundle.egress_identity().expect("egress identity");
    assert_eq!(identity.name(), grant.name());
    assert!(grant.name().ends_with(".egress.guest.tahiti.internal"));
    assert_ne!(grant.name(), bundle.binding_name());
    assert_eq!(
        grant.not_after_unix_seconds(),
        bundle.not_after_unix_seconds()
    );
    assert_eq!(format!("{grant:?}"), "EgressGrant { redacted: true }");
    assert_eq!(format!("{identity:?}"), "EgressIdentity { redacted: true }");

    let round_trip = GuestBundle::from_json(&bundle.to_json().expect("json")).expect("parse");
    assert!(round_trip.egress_identity().is_some());
}

#[test]
fn bundle_rejects_partial_or_misbound_egress_material() {
    let fixture = fixture();
    let (bundle, _credential) = fixture
        .issuer
        .issue_with(
            &fixture.manager,
            &fixture.owner,
            &fixture.target,
            IssueOptions { egress: true },
        )
        .expect("issue")
        .into_parts();
    let mut json: serde_json::Value =
        serde_json::from_slice(&bundle.to_json().expect("json")).expect("value");

    let mut partial = json.clone();
    partial
        .as_object_mut()
        .expect("object")
        .remove("egress_private_key_pem");
    assert!(GuestBundle::from_json(&serde_json::to_vec(&partial).expect("encode")).is_err());

    // The guest's server certificate is not valid for the egress name.
    json["egress_certificate_pem"] = json["certificate_pem"].clone();
    json["egress_private_key_pem"] = json["private_key_pem"].clone();
    assert!(GuestBundle::from_json(&serde_json::to_vec(&json).expect("encode")).is_err());
}

#[test]
fn proxy_identity_is_a_short_lived_server_certificate() {
    let fixture = fixture();
    let proxy = fixture
        .issuer
        .issue_proxy_identity()
        .expect("proxy identity");
    assert_eq!(PROXY_SERVER_NAME, "proxy.egress.guest.tahiti.internal");
    assert!(proxy.not_after_unix_seconds() <= NOW_MS / 1_000 + 900);
    assert_eq!(format!("{proxy:?}"), "ProxyIdentity { redacted: true }");
}

#[test]
fn each_egress_grant_has_its_own_interception_authority() {
    let fixture = fixture();
    let issued = fixture
        .issuer
        .issue_with(
            &fixture.manager,
            &fixture.owner,
            &fixture.target,
            IssueOptions { egress: true },
        )
        .expect("issue");
    let grant = issued.egress_grant().expect("grant").clone();
    let (bundle, _credential) = issued.into_parts();
    let identity = bundle.egress_identity().expect("identity");

    // The guest receives only the authority's certificate, never its key.
    let json = String::from_utf8(bundle.to_json().expect("json")).expect("utf8");
    assert_eq!(json.matches("PRIVATE KEY-----\\n").count(), 4, "{json}");
    let authority = identity.interception_authority().clone();
    assert_ne!(
        &authority,
        identity.authority(),
        "distinct from the channel authority"
    );

    let (leaf, _key) = grant
        .mint_interception_leaf("mirror.example.com", NOW_MS / 1_000)
        .expect("mint");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(authority).expect("root");
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        std::sync::Arc::new(roots),
        tahiti_tls::crypto_provider(),
    )
    .build()
    .expect("verifier");
    verifier
        .verify_server_cert(
            &leaf,
            &[],
            &rustls_pki_types::ServerName::try_from("mirror.example.com").expect("name"),
            &[],
            rustls_pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_millis(NOW_MS)),
        )
        .expect("the minted leaf chains to the guest's interception authority");

    // Another lease's authority does not vouch for this grant's leaves.
    let other_target = LeaseTarget::new("lease-2", "sandbox-2").expect("target");
    fixture
        .manager
        .acquire(
            &fixture.owner,
            &LeaseRequest::new("lease-2", "sandbox-2", 600_000).expect("request"),
        )
        .expect("acquire");
    let other = fixture
        .issuer
        .issue_with(
            &fixture.manager,
            &fixture.owner,
            &other_target,
            IssueOptions { egress: true },
        )
        .expect("issue")
        .into_parts()
        .0
        .egress_identity()
        .expect("identity");
    assert_ne!(
        other.interception_authority(),
        identity.interception_authority()
    );

    assert!(
        grant
            .mint_interception_leaf("10.0.0.1", NOW_MS / 1_000)
            .is_err()
    );
    assert!(
        grant
            .mint_interception_leaf("mirror.example.com", grant.not_after_unix_seconds())
            .is_err(),
        "no leaves once the grant has expired"
    );
}

fn leaf_chains_to(
    leaf: &rustls_pki_types::CertificateDer<'static>,
    authority_pem: &str,
    now_ms: u64,
) -> bool {
    use rustls_pki_types::pem::PemObject as _;
    let authority = rustls_pki_types::CertificateDer::from_pem_slice(authority_pem.as_bytes())
        .expect("authority");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(authority).expect("root");
    rustls::client::WebPkiServerVerifier::builder_with_provider(
        std::sync::Arc::new(roots),
        tahiti_tls::crypto_provider(),
    )
    .build()
    .expect("verifier")
    .verify_server_cert(
        leaf,
        &[],
        &rustls_pki_types::ServerName::try_from("mirror.example.com").expect("name"),
        &[],
        rustls_pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_millis(now_ms)),
    )
    .is_ok()
}

#[test]
fn a_leases_interception_authority_and_proxy_survive_its_renewals() {
    let fixture = fixture();
    let proxy: std::net::SocketAddr = "10.244.0.20:8444".parse().expect("proxy");
    let first = fixture
        .issuer
        .issue_egress(
            &fixture.manager,
            &fixture.owner,
            &fixture.target,
            proxy,
            None,
        )
        .expect("issue");
    let first_grant = first.egress_grant().expect("grant").clone();
    let (first_bundle, _credential) = first.into_parts();
    assert_eq!(first_bundle.egress_proxy(), Some(proxy));
    let authority = first_bundle
        .egress_interception_authority_pem()
        .expect("interception authority")
        .to_owned();

    // Halfway through, the lease is renewed and its credentials reissued.
    let later_ms = NOW_MS + 300_000;
    fixture.clock.set(later_ms);
    fixture
        .manager
        .renew(&fixture.owner, &fixture.target, 600_000)
        .expect("renew");
    let second = fixture
        .issuer
        .issue_egress(
            &fixture.manager,
            &fixture.owner,
            &fixture.target,
            proxy,
            Some(&first_grant),
        )
        .expect("reissue");
    let second_grant = second.egress_grant().expect("grant").clone();
    let (second_bundle, _credential) = second.into_parts();
    assert_eq!(second_bundle.egress_proxy(), Some(proxy));
    assert_eq!(
        second_bundle.egress_interception_authority_pem(),
        Some(authority.as_str()),
        "the guest's trusted authority does not change on rotation"
    );
    assert_ne!(
        second_bundle
            .egress_identity()
            .expect("identity")
            .certificate(),
        first_bundle
            .egress_identity()
            .expect("identity")
            .certificate(),
        "the egress certificate itself rotates"
    );
    assert_eq!(second_grant.name(), first_grant.name());
    assert!(second_grant.not_after_unix_seconds() > first_grant.not_after_unix_seconds());

    // A guest still holding the first bundle trusts the new grant's leaves,
    // even after the first grant has expired.
    let after_first_ms = first_grant.not_after_unix_seconds() * 1_000 + 60_000;
    fixture.clock.set(after_first_ms);
    let (leaf, _key) = second_grant
        .mint_interception_leaf("mirror.example.com", after_first_ms / 1_000)
        .expect("mint");
    assert!(leaf_chains_to(&leaf, &authority, after_first_ms));
}

#[test]
fn another_leases_grant_is_never_carried_into_a_reissue() {
    let fixture = fixture();
    let proxy: std::net::SocketAddr = "10.244.0.20:8444".parse().expect("proxy");
    fixture
        .manager
        .acquire(
            &fixture.owner,
            &LeaseRequest::new("lease-2", "sandbox-2", 600_000).expect("request"),
        )
        .expect("acquire");
    let other_target = LeaseTarget::new("lease-2", "sandbox-2").expect("target");
    let other = fixture
        .issuer
        .issue_egress(&fixture.manager, &fixture.owner, &other_target, proxy, None)
        .expect("issue");
    let other_grant = other.egress_grant().expect("grant").clone();
    assert!(
        fixture
            .issuer
            .issue_egress(
                &fixture.manager,
                &fixture.owner,
                &fixture.target,
                proxy,
                Some(&other_grant),
            )
            .is_err(),
        "one lease's interception authority never vouches for another's"
    );
}

#[test]
fn a_bundle_without_egress_names_no_proxy_or_interception_authority() {
    let fixture = fixture();
    let (bundle, _credential) = fixture
        .issuer
        .issue(&fixture.manager, &fixture.owner, &fixture.target)
        .expect("issue")
        .into_parts();
    assert_eq!(bundle.egress_proxy(), None);
    assert_eq!(bundle.egress_interception_authority_pem(), None);

    // A proxy address without egress credentials is malformed.
    let mut json: serde_json::Value =
        serde_json::from_slice(&bundle.to_json().expect("json")).expect("value");
    json["egress_proxy"] = serde_json::Value::String("10.244.0.20:8444".to_owned());
    assert!(GuestBundle::from_json(&serde_json::to_vec(&json).expect("encode")).is_err());
}

fn assert_p384_sha384_cert(label: &str, der: &[u8]) {
    use x509_parser::{oid_registry, prelude::FromDer as _};

    let (_, cert) =
        x509_parser::certificate::X509Certificate::from_der(der).expect("parse X.509 certificate");
    assert_eq!(
        cert.signature_algorithm.algorithm,
        oid_registry::OID_SIG_ECDSA_WITH_SHA384,
        "{label}: signature algorithm must match KEY_ALGORITHM (ECDSA SHA-384)"
    );
    let spki = cert.public_key();
    assert_eq!(
        spki.algorithm.algorithm,
        oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY,
        "{label}: SPKI must be an EC public key"
    );
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .expect("EC curve parameters")
        .as_oid()
        .expect("curve OID");
    assert_eq!(
        curve,
        oid_registry::OID_NIST_EC_P384,
        "{label}: SPKI curve must match KEY_ALGORITHM (P-384)"
    );
}

#[test]
fn issued_authorities_and_leaves_use_pinned_p384_key_algorithm() {
    use rustls_pki_types::{CertificateDer, pem::PemObject as _};

    let fixture = fixture();
    let proxy_identity = fixture
        .issuer
        .issue_proxy_identity()
        .expect("proxy identity");
    let issued = fixture
        .issuer
        .issue_with(
            &fixture.manager,
            &fixture.owner,
            &fixture.target,
            IssueOptions { egress: true },
        )
        .expect("issue with egress");
    let grant = issued.egress_grant().expect("grant").clone();
    let (bundle, manager_credential) = issued.into_parts();
    let egress_identity = bundle.egress_identity().expect("egress identity");
    let (manager_leaf, _manager_key) = manager_credential.client_identity();
    let (interception_leaf, _interception_key) = grant
        .mint_interception_leaf("mirror.example.com", NOW_MS / 1_000)
        .expect("mint interception leaf");

    let bundle_bytes = bundle.to_json().expect("bundle json");
    assert!(
        bundle_bytes.len() <= tahiti_guest_channel::MAX_BUNDLE_BYTES,
        "P-384 bundle ({} bytes) must fit within MAX_BUNDLE_BYTES",
        bundle_bytes.len()
    );
    let bundle_json: serde_json::Value = serde_json::from_slice(&bundle_bytes).expect("json");
    let guest_leaf_pem = bundle_json["certificate_pem"]
        .as_str()
        .expect("guest leaf pem");
    let guest_leaf = CertificateDer::from_pem_slice(guest_leaf_pem.as_bytes()).expect("guest der");

    // Verify all four minting sites:
    // 1. Guest-channel CA (issuer.rs)
    assert_p384_sha384_cert("guest-channel CA", egress_identity.authority().as_ref());
    assert_p384_sha384_cert("proxy-view CA", proxy_identity.authority().as_ref());
    // 2. Guest-channel / manager / egress / proxy leaves (issuer.rs)
    assert_p384_sha384_cert("guest server leaf", guest_leaf.as_ref());
    assert_p384_sha384_cert("manager client leaf", manager_leaf.as_ref());
    assert_p384_sha384_cert("guest egress leaf", egress_identity.certificate().as_ref());
    assert_p384_sha384_cert("proxy server leaf", proxy_identity.certificate().as_ref());
    // 3. Per-lease interception CA (egress.rs)
    assert_p384_sha384_cert(
        "interception CA",
        egress_identity.interception_authority().as_ref(),
    );
    // 4. Minted interception leaf (egress.rs)
    assert_p384_sha384_cert("interception leaf", interception_leaf.as_ref());
}
