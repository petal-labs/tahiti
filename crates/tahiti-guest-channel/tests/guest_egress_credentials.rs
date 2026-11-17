use rustls::client::danger::ServerCertVerifier as _;
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_guest_channel::{
    EGRESS_SCOPE, GuestBundle, GuestCredentialIssuer, IssueOptions, PROXY_SERVER_NAME,
};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, LeaseTarget, MemoryStateStore};

const NOW_MS: u64 = 1_800_000_000_000;

struct Fixture {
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
        issuer: GuestCredentialIssuer::new(clock).expect("issuer"),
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
        std::sync::Arc::new(rustls::crypto::ring::default_provider()),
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
