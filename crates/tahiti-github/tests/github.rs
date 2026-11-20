//! The GitHub App resolver and issue connector through the real broker
//! path: a token is minted per call with a Key Vault signature and narrowed
//! to the credential, the connector creates exactly the approved issue, and
//! every failure is classified by whether the issue may exist.

use std::{sync::Arc, time::Duration};

use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_azure::{
    HttpsClient, KeyVaultClient,
    testing::{FAKE_TOKEN, FakeKey, FakeKeyVault, FixedToken, KeyVaultFault},
};
use tahiti_broker::{
    ApprovalGrant, ApprovalInput, ApprovalLedger, BrokerActionRequest, BrokerActionScope,
    BrokerAuthorizer, BrokerCancellationToken, BrokerExecutionErrorCode, BrokerExecutor,
    BrokerIdentityScope, BrokerPolicy, BrokerRetrySafety, BrokerRule, MemoryApprovalAuditSink,
    MemoryApprovalStateStore, MemoryBrokerAuditSink, MemoryRevocationAuditSink,
    MemoryRevocationStateStore, OAuthTokenResolver, ResponseProjection, RevocationChecker,
    RevocationRegistry,
};
use tahiti_credentials::{ApprovedCredential, CredentialCatalog, CredentialReference};
use tahiti_github::{
    GitHubAppTokenResolver, GitHubCatalog, GitHubConnector,
    testing::{CreatedIssue, FakeGitHub, FakeInstallation, GitHubFault},
};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, MemoryStateStore};

/// A change to a catalog document.
type Mutation = dyn Fn(&mut serde_json::Value);

const CONNECTION: &str = "conn_0123456789abcdef0123456789abcdef";
const OWNER: &str = "petal-labs";
const REPOSITORY: &str = "tahiti";
const APP_ID: u64 = 1_234;
const INSTALLATION: u64 = 5_678;
const KEY: &str = "github-app-key";
const KEY_VERSION: &str = "0123456789abcdef0123456789abcdef";

struct World {
    vault: FakeKeyVault,
    github: FakeGitHub,
}

impl World {
    fn new() -> Self {
        let vault = FakeKeyVault::start();
        vault.put_key(
            KEY,
            KEY_VERSION,
            FakeKey {
                kty: "RSA-HSM",
                key_ops: vec!["sign", "verify"],
                ..FakeKey::usable()
            },
        );
        let github = FakeGitHub::start(OWNER);
        github.add_installation(
            INSTALLATION,
            FakeInstallation {
                app_id: APP_ID,
                key: KEY.to_owned(),
                key_version: KEY_VERSION.to_owned(),
            },
        );
        Self { vault, github }
    }

    fn catalog(&self) -> GitHubCatalog {
        GitHubCatalog::from_json(catalog_json(&self.github.url(), &self.vault.url()).as_bytes())
            .expect("catalog")
    }

    fn resolver(&self) -> GitHubAppTokenResolver {
        GitHubAppTokenResolver::new(
            self.catalog(),
            KeyVaultClient::new(
                &self.vault.url(),
                &[self.vault.root()],
                Arc::new(FixedToken::new(FAKE_TOKEN)),
            )
            .expect("vault")
            .with_timeout(Duration::from_secs(2)),
            HttpsClient::new(&self.github.url(), &[self.github.root()])
                .expect("api")
                .with_address(self.github.address()),
        )
        .expect("resolver")
    }

    fn connector(&self) -> GitHubConnector {
        GitHubConnector::new(
            HttpsClient::new(&self.github.url(), &[self.github.root()])
                .expect("api")
                .with_address(self.github.address()),
        )
        .expect("connector")
        .with_timeout(Duration::from_secs(2))
    }
}

fn catalog_json(api: &str, vault: &str) -> String {
    serde_json::json!({
        "version": 1,
        "api": api,
        "vault": vault,
        "credentials": [{
            "reference": CONNECTION,
            "app_id": APP_ID,
            "installation_id": INSTALLATION,
            "key": KEY,
            "key_version": KEY_VERSION,
            "owner": OWNER,
            "repositories": [REPOSITORY],
            "permissions": { "issues": "write" }
        }]
    })
    .to_string()
}

fn owner() -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/github",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("identity")
    .bind_verified_credential(u64::MAX)
    .expect("credential")
}

fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("ms")
}

/// Grants, approves, and executes one `issues.create` for `input` through
/// the real broker path.
fn create_issue(
    world: &World,
    resource: &str,
    input: &ApprovalInput,
) -> Result<tahiti_broker::BrokerToolResult, tahiti_broker::BrokerExecutionError> {
    create_issue_at(world, &world.github.url(), resource, input)
}

/// As [`create_issue`], for an action the broker authorized at
/// `destination`.
fn create_issue_at(
    world: &World,
    destination: &str,
    resource: &str,
    input: &ApprovalInput,
) -> Result<tahiti_broker::BrokerToolResult, tahiti_broker::BrokerExecutionError> {
    let clock = FakeClock::new(now_ms());
    let leases = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("leases");
    leases
        .acquire(
            &owner(),
            &LeaseRequest::new("lease-a", "sandbox-a", 600_000).expect("lease"),
        )
        .expect("acquire");
    let scope =
        BrokerActionScope::new(CONNECTION, "github", "issues.create", resource, destination)
            .expect("scope");
    let authorizer = BrokerAuthorizer::new(
        leases,
        CredentialCatalog::try_new([ApprovedCredential::new(
            "tenant-a",
            CONNECTION,
            "github",
            "GitHub App",
        )
        .expect("credential")])
        .expect("catalog"),
        BrokerPolicy::try_new([BrokerRule::new(
            BrokerIdentityScope::new("tenant-a", "workspace-a", "run-a").expect("identity"),
            scope.clone(),
        )])
        .expect("policy"),
        Arc::new(MemoryBrokerAuditSink::new()),
    );
    let action = authorizer
        .authorize(
            &owner(),
            &BrokerActionRequest::new(
                "req_0123456789abcdef0123456789abcdef",
                "lease-a",
                "sandbox-a",
                scope,
            )
            .expect("request"),
        )
        .expect("authorized");
    let registry = Arc::new(
        RevocationRegistry::open(
            MemoryRevocationStateStore::new(),
            clock.clone(),
            Arc::new(MemoryRevocationAuditSink::new()),
        )
        .expect("registry"),
    );
    let ledger = ApprovalLedger::open(
        MemoryApprovalStateStore::new(),
        clock.clone(),
        Arc::new(MemoryApprovalAuditSink::new()),
        registry as Arc<dyn RevocationChecker>,
    )
    .expect("ledger");
    let grant = "grant_0123456789abcdef0123456789abcdef";
    ledger
        .issue(
            ApprovalGrant::for_action(grant, &action, input, now_ms() + 60_000, 1).expect("grant"),
        )
        .expect("issue");
    let approved = ledger.consume(action, grant, input).expect("consume");
    BrokerExecutor::new(
        Arc::new(world.resolver()),
        Arc::new(world.connector()),
        ResponseProjection::try_new(["status", "number"]).expect("projection"),
        clock,
    )
    .expect("executor")
    .execute(approved, &BrokerCancellationToken::new())
}

fn input(title: &str, labels: Option<&str>, body: &[u8]) -> ApprovalInput {
    let mut arguments = vec![("title", title)];
    if let Some(labels) = labels {
        arguments.push(("labels", labels));
    }
    ApprovalInput::try_new(arguments, body).expect("input")
}

const RESOURCE: &str = "repository:petal-labs/tahiti";

#[test]
fn an_approved_issue_is_created_exactly_as_approved() {
    let world = World::new();
    let result = create_issue(
        &world,
        RESOURCE,
        &input(
            "Broker drill",
            Some("security, broker"),
            b"Approved body text.",
        ),
    )
    .expect("created");
    assert_eq!(result.field("status"), Some("created"));
    assert_eq!(result.field("number"), Some("1"));
    assert_eq!(
        world.github.issues(),
        [CreatedIssue {
            owner: OWNER.to_owned(),
            repository: REPOSITORY.to_owned(),
            title: "Broker drill".to_owned(),
            body: "Approved body text.".to_owned(),
            labels: vec!["security".to_owned(), "broker".to_owned()],
        }]
    );
    // No token reaches the guest-visible result.
    let shown = format!(
        "{result:?} {:?} {:?}",
        result.field("status"),
        result.field("number")
    );
    for token in world.github.issued_tokens() {
        assert!(!shown.contains(&token));
    }
}

#[test]
fn tokens_are_minted_per_call_signed_by_key_vault_and_capped() {
    let world = World::new();
    let resolver = world.resolver();
    let reference = CredentialReference::new(CONNECTION).expect("reference");
    let cancellation = BrokerCancellationToken::new();
    let first = resolver
        .resolve(&reference, "github", &cancellation)
        .expect("token");
    let second = resolver
        .resolve(&reference, "github", &cancellation)
        .expect("token");
    assert_ne!(first.expose_to_connector(), second.expose_to_connector());
    assert_eq!(world.github.requests().0, 2);
    assert!(first.expires_at_unix_ms() <= now_ms() + tahiti_broker::MAX_OAUTH_TOKEN_LIFETIME_MS);
    assert!(!format!("{first:?}").contains(first.expose_to_connector()));

    // Another connector, or an unknown credential, mints nothing.
    let requests = world.github.requests();
    assert!(
        resolver
            .resolve(&reference, "gitlab", &cancellation)
            .is_err()
    );
    let unknown = CredentialReference::new("conn_fedcba9876543210fedcba9876543210").expect("ref");
    assert!(resolver.resolve(&unknown, "github", &cancellation).is_err());
    let cancelled = BrokerCancellationToken::new();
    cancelled.cancel();
    assert!(resolver.resolve(&reference, "github", &cancelled).is_err());
    assert_eq!(world.github.requests(), requests);
}

#[test]
fn every_token_failure_is_retry_safe_and_creates_nothing() {
    for (label, setup) in [
        (
            "vault unavailable",
            Box::new(|w: &World| w.vault.set_fault(KeyVaultFault::Unavailable))
                as Box<dyn Fn(&World)>,
        ),
        (
            "vault refuses",
            Box::new(|w: &World| w.vault.set_fault(KeyVaultFault::Unauthenticated)),
        ),
        (
            "vault signs with another key",
            Box::new(|w: &World| w.vault.set_fault(KeyVaultFault::WrongKey)),
        ),
        (
            "vault signature malformed",
            Box::new(|w: &World| w.vault.set_fault(KeyVaultFault::Malformed)),
        ),
        (
            "key cannot sign",
            Box::new(|w: &World| w.vault.put_key(KEY, KEY_VERSION, FakeKey::usable())),
        ),
        (
            "github unavailable",
            Box::new(|w: &World| w.github.set_fault(GitHubFault::TokenUnavailable)),
        ),
        (
            "github refuses",
            Box::new(|w: &World| w.github.set_fault(GitHubFault::TokenRefused)),
        ),
        (
            "token broader than asked",
            Box::new(|w: &World| w.github.set_fault(GitHubFault::TokenBroader)),
        ),
        (
            "token answer malformed",
            Box::new(|w: &World| w.github.set_fault(GitHubFault::TokenMalformed)),
        ),
    ] {
        let world = World::new();
        setup(&world);
        let error =
            create_issue(&world, RESOURCE, &input("Drill", None, b"body")).expect_err(label);
        assert_eq!(error.retry_safety(), BrokerRetrySafety::Safe, "{label}");
        assert_eq!(world.github.issues().len(), 0, "{label}");
        assert_eq!(world.github.requests().1, 0, "{label}: no issue request");
    }
}

#[test]
fn an_issue_failure_is_classified_by_whether_the_issue_may_exist() {
    // Refused by GitHub: nothing was created, and retrying will not help.
    let world = World::new();
    world.github.set_fault(GitHubFault::IssueRejected);
    let error =
        create_issue(&world, RESOURCE, &input("Drill", None, b"body")).expect_err("rejected");
    assert_eq!(error.code(), BrokerExecutionErrorCode::ConnectorRejected);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Never);
    assert_eq!(world.github.issues().len(), 0);

    // Created, then the answer was lost: the outcome is unknown, never retried.
    let world = World::new();
    world
        .github
        .set_fault(GitHubFault::IssueServerErrorAfterCreate);
    let error =
        create_issue(&world, RESOURCE, &input("Drill", None, b"body")).expect_err("unknown");
    assert_eq!(
        error.code(),
        BrokerExecutionErrorCode::ConnectorOutcomeUnknown
    );
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Unsafe);
    assert_eq!(world.github.issues().len(), 1);
    assert_eq!(world.github.requests().1, 1, "nothing retried");
}

#[test]
fn input_the_connector_cannot_honour_exactly_is_refused_before_sending() {
    let world = World::new();
    for (label, resource, approved) in [
        (
            "unknown argument",
            RESOURCE,
            ApprovalInput::try_new([("title", "t"), ("assignee", "x")], b"").expect("input"),
        ),
        (
            "no title",
            RESOURCE,
            ApprovalInput::try_new([("labels", "a")], b"").expect("input"),
        ),
        ("blank title", RESOURCE, input("   ", None, b"")),
        ("long title", RESOURCE, input(&"t".repeat(257), None, b"")),
        (
            "too many labels",
            RESOURCE,
            input("t", Some("a,b,c,d,e,f,g,h,i,j,k"), b""),
        ),
        ("empty label", RESOURCE, input("t", Some("a,,b"), b"")),
        ("binary body", RESOURCE, input("t", None, &[0xff, 0xfe])),
        (
            "bad resource",
            "repository:petal-labs",
            input("t", None, b""),
        ),
    ] {
        let error = create_issue(&world, resource, &approved).expect_err(label);
        assert_eq!(error.retry_safety(), BrokerRetrySafety::Never, "{label}");
    }
    assert_eq!(world.github.requests().1, 0, "nothing was sent");
    assert_eq!(world.github.issues().len(), 0);
    // A traversing resource never becomes an authorized scope at all.
    assert!(
        BrokerActionScope::new(
            CONNECTION,
            "github",
            "issues.create",
            "repository:petal-labs/..",
            &world.github.url()
        )
        .is_err()
    );
}

#[test]
fn a_token_never_reaches_a_repository_outside_its_credential() {
    let world = World::new();
    let error = create_issue(
        &world,
        "repository:petal-labs/other",
        &input("t", None, b""),
    )
    .expect_err("outside the credential");
    assert_eq!(error.code(), BrokerExecutionErrorCode::ConnectorRejected);
    assert_eq!(world.github.issues().len(), 0);
}

#[test]
fn a_stalled_issue_request_is_an_unknown_outcome() {
    let world = World::new();
    world.github.set_fault(GitHubFault::IssueStall);
    let started = std::time::Instant::now();
    let error = create_issue(&world, RESOURCE, &input("Drill", None, b"body")).expect_err("stall");
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Unsafe);
    assert!(started.elapsed() < Duration::from_secs(60));
}

#[test]
fn the_catalog_is_closed_and_bounded() {
    let good: serde_json::Value = serde_json::from_str(&catalog_json(
        "https://api.github.com",
        "https://vault.test",
    ))
    .expect("json");
    GitHubCatalog::from_json(good.to_string().as_bytes()).expect("valid");
    let mutations: Vec<(&str, Box<Mutation>)> = vec![
        ("version", Box::new(|d| d["version"] = 2.into())),
        ("unknown", Box::new(|d| d["extra"] = 1.into())),
        (
            "http api",
            Box::new(|d| d["api"] = "http://api.github.com".into()),
        ),
        (
            "api path",
            Box::new(|d| d["api"] = "https://api.github.com/v3".into()),
        ),
        (
            "no credentials",
            Box::new(|d| d["credentials"] = serde_json::json!([])),
        ),
        (
            "bad reference",
            Box::new(|d| d["credentials"][0]["reference"] = "github".into()),
        ),
        (
            "zero app",
            Box::new(|d| d["credentials"][0]["app_id"] = 0.into()),
        ),
        (
            "bad key",
            Box::new(|d| d["credentials"][0]["key_version"] = "v1".into()),
        ),
        (
            "bad owner",
            Box::new(|d| d["credentials"][0]["owner"] = "a/b".into()),
        ),
        (
            "no repositories",
            Box::new(|d| d["credentials"][0]["repositories"] = serde_json::json!([])),
        ),
        (
            "duplicate repository",
            Box::new(|d| d["credentials"][0]["repositories"] = serde_json::json!(["a", "a"])),
        ),
        (
            "unknown permission",
            Box::new(|d| {
                d["credentials"][0]["permissions"] =
                    serde_json::json!({ "administration": "write" });
            }),
        ),
        (
            "bad level",
            Box::new(|d| {
                d["credentials"][0]["permissions"] = serde_json::json!({ "issues": "admin" });
            }),
        ),
        (
            "no permissions",
            Box::new(|d| d["credentials"][0]["permissions"] = serde_json::json!({})),
        ),
        (
            "duplicate reference",
            Box::new(|d| {
                let entry = d["credentials"][0].clone();
                d["credentials"].as_array_mut().expect("array").push(entry);
            }),
        ),
    ];
    for (label, mutate) in &mutations {
        let mut document = good.clone();
        mutate(&mut document);
        assert!(
            GitHubCatalog::from_json(document.to_string().as_bytes()).is_err(),
            "{label}"
        );
    }
    // A resolver refuses clients for another vault or API.
    let world = World::new();
    let catalog = GitHubCatalog::from_json(good.to_string().as_bytes()).expect("valid");
    assert!(
        GitHubAppTokenResolver::new(
            catalog,
            KeyVaultClient::new(
                &world.vault.url(),
                &[world.vault.root()],
                Arc::new(FixedToken::new(FAKE_TOKEN))
            )
            .expect("vault"),
            HttpsClient::new(&world.github.url(), &[world.github.root()])
                .expect("api")
                .with_address(world.github.address()),
        )
        .is_err()
    );
}

#[test]
fn an_action_authorized_for_another_destination_is_never_sent() {
    let world = World::new();
    let error = create_issue_at(
        &world,
        "https://other.github.test",
        RESOURCE,
        &input("Drill", None, b"body"),
    )
    .expect_err("another destination");
    assert_eq!(error.code(), BrokerExecutionErrorCode::ConnectorRejected);
    assert_eq!(world.github.requests().1, 0);
    assert_eq!(world.github.issues().len(), 0);
}
