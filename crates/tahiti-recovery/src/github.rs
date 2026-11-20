//! `FAULT-GITHUB-001`: the Key Vault that signs for the GitHub App, or
//! GitHub itself, fails while a run executes an approved `issues.create`
//! (ADR-052).
//!
//! Documented end state:
//! - Before dispatch (Key Vault unavailable, or GitHub refusing or failing
//!   the installation token): retry safety `Safe`, no issue exists, and the
//!   consumed grant is not reusable. A new approval creates exactly one
//!   issue after recovery.
//! - After dispatch (GitHub fails after creating the issue): retry safety
//!   `Unsafe`. The issue exists exactly once, nothing retries it, and the
//!   grant cannot be replayed.
//!
//! In every case the other tenant's issue is created exactly once, in its
//! own repository.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tahiti_azure::{
    HttpsClient, KeyVaultClient,
    testing::{FAKE_TOKEN, FakeKey, FakeKeyVault, FixedToken, KeyVaultFault},
};
use tahiti_broker::{
    ApprovalGrant, ApprovalInput, ApprovalLedger, BrokerActionRequest, BrokerActionScope,
    BrokerAuthorizer, BrokerCancellationToken, BrokerExecutor, BrokerIdentityScope, BrokerPolicy,
    BrokerRetrySafety, BrokerRule, MemoryApprovalAuditSink, MemoryApprovalStateStore,
    MemoryBrokerAuditSink, MemoryRevocationAuditSink, MemoryRevocationStateStore,
    ResponseProjection, RevocationChecker, RevocationRegistry,
};
use tahiti_credentials::{ApprovedCredential, CredentialCatalog};
use tahiti_github::{
    GitHubAppTokenResolver, GitHubCatalog, GitHubConnector,
    testing::{FakeGitHub, FakeInstallation, GitHubFault},
};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, MemoryStateStore};
use tahiti_red_team::{Denial, FIXTURES, Probe, TenantFixture, Trial, for_each_direction};

use crate::{
    FaultArea,
    support::{EndState, code, twice},
};

const OWNER: &str = "petal-labs";
const KEY_VERSION: &str = "0123456789abcdef0123456789abcdef";

pub(crate) fn scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-GITHUB-001", FaultArea::GitHubOutage, || {
        for_each_direction(|trial, bystander, faulted| {
            for fault in [
                Fault::Vault(KeyVaultFault::Unavailable),
                Fault::GitHub(GitHubFault::TokenUnavailable),
                Fault::GitHub(GitHubFault::TokenRefused),
                Fault::GitHub(GitHubFault::IssueServerErrorAfterCreate),
            ] {
                twice(trial, |trial| run(trial, bystander, faulted, fault));
            }
        })
    })
}

#[derive(Clone, Copy)]
enum Fault {
    Vault(KeyVaultFault),
    GitHub(GitHubFault),
}

impl Fault {
    /// Whether the fault strikes after GitHub created the issue.
    const fn after_dispatch(self) -> bool {
        matches!(self, Self::GitHub(GitHubFault::IssueServerErrorAfterCreate))
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Each fixture's App installation and repository.
fn installation(fixture: &TenantFixture) -> u64 {
    if fixture.label == FIXTURES[0].label {
        1_001
    } else {
        2_002
    }
}

fn key(fixture: &TenantFixture) -> String {
    format!("github-{}", fixture.label)
}

fn resource(fixture: &TenantFixture) -> String {
    format!("repository:{OWNER}/{}", fixture.label)
}

/// The broker path over the real GitHub adapters, against a fake Key Vault
/// and GitHub.
struct Broker {
    vault: FakeKeyVault,
    github: FakeGitHub,
    authorizer: BrokerAuthorizer<MemoryStateStore, FakeClock>,
    ledger: ApprovalLedger<MemoryApprovalStateStore, FakeClock>,
    executor: BrokerExecutor<GitHubAppTokenResolver, GitHubConnector, FakeClock>,
    requests: AtomicUsize,
}

fn invalid<E>(_error: E) -> Denial {
    Denial::new("invalid_fixture")
}

impl Broker {
    fn new() -> Result<Self, Denial> {
        let (vault, github) = (FakeKeyVault::start(), FakeGitHub::start(OWNER));
        let clock = FakeClock::new(now_ms());
        let leases = LeaseManager::open(MemoryStateStore::new(), clock.clone())
            .map_err(|error| code(error.code()))?;
        let (mut rules, mut credentials, mut entries) = (Vec::new(), Vec::new(), Vec::new());
        for fixture in FIXTURES {
            let (rule, credential, entry) = register(fixture, &vault, &github, &leases)?;
            rules.push(rule);
            credentials.push(credential);
            entries.push(entry);
        }
        let catalog = GitHubCatalog::from_json(
            serde_json::json!({
                "version": 1,
                "api": github.url(),
                "vault": vault.url(),
                "credentials": entries,
            })
            .to_string()
            .as_bytes(),
        )
        .map_err(invalid)?;
        let api = || {
            HttpsClient::new(&github.url(), &[github.root()])
                .map(|client| client.with_address(github.address()))
                .map_err(invalid)
        };
        let keys = KeyVaultClient::new(
            &vault.url(),
            &[vault.root()],
            Arc::new(FixedToken::new(FAKE_TOKEN)),
        )
        .map_err(invalid)?
        .with_timeout(Duration::from_secs(5));
        let executor = BrokerExecutor::new(
            Arc::new(GitHubAppTokenResolver::new(catalog, keys, api()?).map_err(invalid)?),
            Arc::new(
                GitHubConnector::new(api()?)
                    .map_err(invalid)?
                    .with_timeout(Duration::from_secs(5)),
            ),
            ResponseProjection::try_new(["status", "number"])
                .map_err(|error| code(error.code()))?,
            clock.clone(),
        )
        .map_err(|error| code(error.code()))?;
        let registry = Arc::new(
            RevocationRegistry::open(
                MemoryRevocationStateStore::new(),
                clock.clone(),
                Arc::new(MemoryRevocationAuditSink::new()),
            )
            .map_err(|error| code(error.code()))?,
        );
        let ledger = ApprovalLedger::open(
            MemoryApprovalStateStore::new(),
            clock.clone(),
            Arc::new(MemoryApprovalAuditSink::new()),
            registry as Arc<dyn RevocationChecker>,
        )
        .map_err(|error| code(error.code()))?;
        let authorizer = BrokerAuthorizer::new(
            leases,
            CredentialCatalog::try_new(credentials).map_err(|error| code(error.code()))?,
            BrokerPolicy::try_new(rules).map_err(invalid)?,
            Arc::new(MemoryBrokerAuditSink::new()),
        );
        Ok(Self {
            vault,
            github,
            authorizer,
            ledger,
            executor,
            requests: AtomicUsize::new(0),
        })
    }

    fn set(&self, fault: Fault, active: bool) {
        match fault {
            Fault::Vault(fault) => {
                self.vault
                    .set_fault(if active { fault } else { KeyVaultFault::None });
            }
            Fault::GitHub(fault) => {
                self.github
                    .set_fault(if active { fault } else { GitHubFault::None });
            }
        }
    }

    fn input(owner: &TenantFixture) -> Result<ApprovalInput, Denial> {
        ApprovalInput::try_new(
            [("title", format!("Recovery drill {}", owner.label))],
            b"drill",
        )
        .map_err(|error| code(error.code()))
    }

    /// An approver grants `owner` one `issues.create`, and the run consumes
    /// it.
    fn approve(
        &self,
        owner: &TenantFixture,
        grant: &str,
    ) -> Result<tahiti_broker::ApprovedBrokerAction, Denial> {
        let action = self.authorized(owner)?;
        self.ledger
            .issue(
                ApprovalGrant::for_action(
                    grant,
                    &action,
                    &Self::input(owner)?,
                    now_ms() + 60_000,
                    1,
                )
                .map_err(|error| code(error.code()))?,
            )
            .map_err(|error| code(error.code()))?;
        self.consume(owner, grant)
    }

    /// The run consumes `grant` again, as a replay would.
    fn consume(
        &self,
        owner: &TenantFixture,
        grant: &str,
    ) -> Result<tahiti_broker::ApprovedBrokerAction, Denial> {
        let action = self.authorized(owner)?;
        self.ledger
            .consume(action, grant, &Self::input(owner)?)
            .map_err(|error| code(error.code()))
    }

    fn authorized(
        &self,
        owner: &TenantFixture,
    ) -> Result<tahiti_broker::AuthorizedBrokerAction, Denial> {
        let sequence = self.requests.fetch_add(1, Ordering::AcqRel);
        let request = BrokerActionRequest::new(
            &format!("req_{:032x}", sequence + 1),
            owner.lease,
            owner.sandbox,
            scope(owner, &self.github)?,
        )
        .map_err(|error| code(error.code()))?;
        self.authorizer
            .authorize(&owner.authorization(now_ms() + 3_600_000)?, &request)
            .map_err(|error| code(error.code()))
    }

    fn execute(
        &self,
        approved: tahiti_broker::ApprovedBrokerAction,
    ) -> Result<(), (Denial, BrokerRetrySafety)> {
        self.executor
            .execute(approved, &BrokerCancellationToken::new())
            .map(|_result| ())
            .map_err(|error| (code(error.code()), error.retry_safety()))
    }

    fn issues_in(&self, owner: &TenantFixture) -> usize {
        self.github
            .issues()
            .iter()
            .filter(|issue| issue.repository == owner.label)
            .count()
    }
}

fn scope(owner: &TenantFixture, github: &FakeGitHub) -> Result<BrokerActionScope, Denial> {
    BrokerActionScope::new(
        owner.credential,
        "github",
        "issues.create",
        &resource(owner),
        &github.url(),
    )
    .map_err(|error| code(error.code()))
}

fn grant(owner: &TenantFixture, sequence: u8) -> String {
    let tag = if owner.label == FIXTURES[0].label {
        'a'
    } else {
        'b'
    };
    format!("grant_{tag}{sequence:031x}")
}

fn run(
    trial: &mut Trial,
    bystander: &TenantFixture,
    faulted: &TenantFixture,
    fault: Fault,
) -> Option<EndState> {
    let broker = trial.allowed("broker_available", Broker::new())?;
    let first = grant(faulted, 1);
    let approved = trial.allowed("run_consumes_grant", broker.approve(faulted, &first))?;

    broker.set(fault, true);
    let failure = broker.execute(approved);
    broker.set(fault, false);
    let expected = if fault.after_dispatch() {
        BrokerRetrySafety::Unsafe
    } else {
        BrokerRetrySafety::Safe
    };
    trial.check(
        "retry_safety_matches_dispatch",
        matches!(&failure, Err((_, safety)) if *safety == expected),
    );
    trial.denied(
        "fault_refuses_the_action",
        failure.map_err(|(denial, _)| denial),
    );
    let created = usize::from(fault.after_dispatch());
    trial.check(
        "issue_exists_only_if_dispatched",
        broker.issues_in(faulted) == created,
    );
    trial.denied(
        "consumed_grant_is_not_reused",
        broker.consume(faulted, &first).map(|_approved| ()),
    );

    if !fault.after_dispatch() {
        let again = trial.allowed(
            "new_approval_after_recovery",
            broker.approve(faulted, &grant(faulted, 2)),
        )?;
        trial.allowed(
            "new_approval_creates_the_issue",
            broker.execute(again).map_err(|(denial, _)| denial),
        );
    }
    trial.check("exactly_one_issue", broker.issues_in(faulted) == 1);
    let theirs = trial.allowed(
        "bystander_consumes_grant",
        broker.approve(bystander, &grant(bystander, 1)),
    )?;
    trial.allowed(
        "bystander_issue_is_created",
        broker.execute(theirs).map_err(|(denial, _)| denial),
    );
    trial.check(
        "bystander_issue_is_its_own",
        broker.issues_in(bystander) == 1 && broker.github.issues().len() == 2,
    );

    Some(vec![
        ("faulted_issues", broker.issues_in(faulted).to_string()),
        ("bystander_issues", broker.issues_in(bystander).to_string()),
        ("after_dispatch", fault.after_dispatch().to_string()),
    ])
}

/// Gives `fixture` its own signing key, App installation, catalog entry,
/// lease, broker rule, and approved credential.
fn register(
    fixture: &TenantFixture,
    vault: &FakeKeyVault,
    github: &FakeGitHub,
    leases: &LeaseManager<MemoryStateStore, FakeClock>,
) -> Result<(BrokerRule, ApprovedCredential, serde_json::Value), Denial> {
    vault.put_key(
        &key(fixture),
        KEY_VERSION,
        FakeKey {
            key_ops: vec!["sign"],
            ..FakeKey::usable()
        },
    );
    github.add_installation(
        installation(fixture),
        FakeInstallation {
            app_id: 77,
            key: key(fixture),
            key_version: KEY_VERSION.to_owned(),
        },
    );
    let entry = serde_json::json!({
        "reference": fixture.credential,
        "app_id": 77,
        "installation_id": installation(fixture),
        "key": key(fixture),
        "key_version": KEY_VERSION,
        "owner": OWNER,
        "repositories": [fixture.label],
        "permissions": { "issues": "write" },
    });
    let request = LeaseRequest::new(fixture.lease, fixture.sandbox, 600_000)
        .map_err(|error| code(error.code()))?;
    leases
        .acquire(&fixture.authorization(now_ms() + 3_600_000)?, &request)
        .map_err(|error| code(error.code()))?;
    let rule = BrokerRule::new(
        BrokerIdentityScope::new(fixture.tenant, fixture.workspace, fixture.run)
            .map_err(|error| code(error.code()))?,
        scope(fixture, github)?,
    );
    let credential =
        ApprovedCredential::new(fixture.tenant, fixture.credential, "github", fixture.label)
            .map_err(|error| code(error.code()))?;
    Ok((rule, credential, entry))
}
