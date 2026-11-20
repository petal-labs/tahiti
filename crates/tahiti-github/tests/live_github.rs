//! The GitHub App resolver and issue connector against real GitHub and a
//! real Key Vault key.
//!
//! Ignored by default. Run it with `--ignored` and these variables:
//! - `TAHITI_LIVE_GITHUB_CATALOG`: a file holding the `GitHubCatalog`
//!   document, with one credential;
//! - `TAHITI_LIVE_VAULT_TOKEN_FILE`: a token for `https://vault.azure.net`;
//! - `TAHITI_LIVE_BLOB_ROOTS`: a PEM bundle holding GitHub's and the vault's
//!   root CAs;
//! - `TAHITI_LIVE_GITHUB_RESOURCE`: `repository:<owner>/<repo>`, a
//!   repository the credential names;
//! - `TAHITI_LIVE_RUN`: a suffix for the issue title.
//!
//! It creates one issue and prints its URL.

use std::sync::Arc;

use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use tahiti_auth::IdentityBinding;
use tahiti_azure::{AccessToken, HttpsClient, KeyVaultClient, TokenFuture, TokenSource};
use tahiti_broker::{
    ApprovalGrant, ApprovalInput, ApprovalLedger, BrokerActionRequest, BrokerActionScope,
    BrokerAuthorizer, BrokerCancellationToken, BrokerExecutor, BrokerIdentityScope, BrokerPolicy,
    BrokerRule, MemoryApprovalAuditSink, MemoryApprovalStateStore, MemoryBrokerAuditSink,
    MemoryRevocationAuditSink, MemoryRevocationStateStore, ResponseProjection, RevocationChecker,
    RevocationRegistry,
};
use tahiti_credentials::{ApprovedCredential, CredentialCatalog};
use tahiti_github::{GitHubAppTokenResolver, GitHubCatalog, GitHubConnector};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, MemoryStateStore};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_missing| panic!("{name} is required"))
}

struct FileToken(AccessToken);

impl TokenSource for FileToken {
    fn token(&self) -> TokenFuture<'_> {
        let token = self.0.clone();
        Box::pin(async move { Ok(token) })
    }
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

#[test]
#[ignore = "needs a GitHub App and a Key Vault key; see the module documentation"]
fn an_approved_issue_is_created_on_github() {
    let roots: Vec<_> = CertificateDer::pem_file_iter(env("TAHITI_LIVE_BLOB_ROOTS"))
        .expect("roots")
        .filter_map(Result::ok)
        .filter(|root| rustls::RootCertStore::empty().add(root.clone()).is_ok())
        .collect();
    let document = std::fs::read(env("TAHITI_LIVE_GITHUB_CATALOG")).expect("catalog");
    let parsed: serde_json::Value = serde_json::from_slice(&document).expect("json");
    let reference = parsed["credentials"][0]["reference"]
        .as_str()
        .expect("reference")
        .to_owned();
    let catalog = GitHubCatalog::from_json(&document).expect("catalog");
    let token = std::fs::read_to_string(env("TAHITI_LIVE_VAULT_TOKEN_FILE")).expect("token");
    let vault = KeyVaultClient::new(
        catalog.vault(),
        &roots,
        Arc::new(FileToken(AccessToken::new(token.trim()).expect("token"))),
    )
    .expect("vault");
    let api = HttpsClient::new(catalog.api(), &roots).expect("api");
    let destination = catalog.api().to_owned();

    let clock = FakeClock::new(now_ms());
    let approved = approved_issue(&reference, &destination, &clock);
    let result = BrokerExecutor::new(
        Arc::new(GitHubAppTokenResolver::new(catalog, vault, api.clone()).expect("resolver")),
        Arc::new(GitHubConnector::new(api).expect("connector")),
        ResponseProjection::try_new(["status", "number", "url"]).expect("projection"),
        clock,
    )
    .expect("executor")
    .execute(approved, &BrokerCancellationToken::new())
    .expect("the issue is created");
    assert_eq!(result.field("status"), Some("created"));
    println!(
        "created issue {} at {}",
        result.field("number").unwrap_or_default(),
        result.field("url").unwrap_or_default()
    );
}

/// Authorizes, grants, and consumes one `issues.create` for the live
/// repository.
fn approved_issue(
    reference: &str,
    destination: &str,
    clock: &FakeClock,
) -> tahiti_broker::ApprovedBrokerAction {
    let owner = IdentityBinding::new(
        "spiffe://tahiti.test/workload/live",
        "tenant-live",
        "workspace-live",
        "run-live",
    )
    .expect("identity")
    .bind_verified_credential(now_ms() + 3_600_000)
    .expect("credential");
    let leases = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("leases");
    leases
        .acquire(
            &owner,
            &LeaseRequest::new("lease-live", "sandbox-live", 600_000).expect("lease"),
        )
        .expect("acquire");
    let scope = BrokerActionScope::new(
        reference,
        "github",
        "issues.create",
        &env("TAHITI_LIVE_GITHUB_RESOURCE"),
        destination,
    )
    .expect("scope");
    let authorizer = BrokerAuthorizer::new(
        leases,
        CredentialCatalog::try_new([ApprovedCredential::new(
            "tenant-live",
            reference,
            "github",
            "Live",
        )
        .expect("credential")])
        .expect("catalog"),
        BrokerPolicy::try_new([BrokerRule::new(
            BrokerIdentityScope::new("tenant-live", "workspace-live", "run-live")
                .expect("identity"),
            scope.clone(),
        )])
        .expect("policy"),
        Arc::new(MemoryBrokerAuditSink::new()),
    );
    let action = authorizer
        .authorize(
            &owner,
            &BrokerActionRequest::new(
                "req_0123456789abcdef0123456789abcdef",
                "lease-live",
                "sandbox-live",
                scope,
            )
            .expect("request"),
        )
        .expect("authorized");
    let ledger = ApprovalLedger::open(
        MemoryApprovalStateStore::new(),
        clock.clone(),
        Arc::new(MemoryApprovalAuditSink::new()),
        Arc::new(
            RevocationRegistry::open(
                MemoryRevocationStateStore::new(),
                clock.clone(),
                Arc::new(MemoryRevocationAuditSink::new()),
            )
            .expect("registry"),
        ) as Arc<dyn RevocationChecker>,
    )
    .expect("ledger");
    let input = ApprovalInput::try_new(
        [
            ("labels", "tahiti-live"),
            (
                "title",
                &format!("Tahiti broker live run {}", env("TAHITI_LIVE_RUN")),
            ),
        ],
        b"Created by crates/tahiti-github/tests/live_github.rs through the Tahiti broker.",
    )
    .expect("input");
    let grant = "grant_0123456789abcdef0123456789abcdef";
    ledger
        .issue(
            ApprovalGrant::for_action(grant, &action, &input, now_ms() + 60_000, 1).expect("grant"),
        )
        .expect("issue");
    ledger.consume(action, grant, &input).expect("consume")
}
