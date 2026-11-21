//! `FAULT-TELEMETRY-001`: the OpenTelemetry collector fails, refuses the
//! exporter's credential, or stops answering, while the broker records
//! decisions through `ObservedAudit` and `OtlpLogExporter` (ADR-054).
//!
//! Documented end state:
//! - The audited operations are unchanged: each fixture's authorization is
//!   allowed, and a cross-tenant attempt is denied, during the outage as
//!   after it.
//! - The authoritative audit holds every decision.
//! - Telemetry for the outage window is dropped and counted in the
//!   exporter's `failed`, never retried past its attempts, and never blocks
//!   the operation. Nothing is counted as exported that the collector did
//!   not accept.
//! - After recovery, new decisions export. Every exported record carries
//!   only keyed references; no raw tenant, workspace, run, or sandbox ID
//!   reaches the collector.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tahiti_azure::testing::FixedToken;
use tahiti_broker::{
    BrokerActionRequest, BrokerActionScope, BrokerAuthorizer, BrokerIdentityScope, BrokerPolicy,
    BrokerRule, MemoryBrokerAuditSink,
};
use tahiti_credentials::{ApprovedCredential, CredentialCatalog};
use tahiti_manager::{FakeClock, LeaseManager, MemoryStateStore};
use tahiti_otlp::{
    OtlpConfig, OtlpLogExporter, OtlpStats,
    testing::{CollectorFault, FakeCollector},
};
use tahiti_red_team::{Denial, FIXTURES, Probe, TenantFixture, Trial, for_each_direction};
use tahiti_telemetry::{MIN_REFERENCE_KEY_BYTES, ObservedAudit, Pseudonymizer};

use crate::{
    FaultArea,
    support::{CREDENTIAL_EXPIRES_AT_MS, EndState, NOW_MS, acquire, code, twice},
};

const CREDENTIAL: &str = "collector-recovery-bearer";
const CONNECTOR: &str = "telemetry-drill";
const DESTINATION: &str = "https://api.telemetry-drill.test";
const FLUSH: Duration = Duration::from_secs(10);

pub(crate) fn scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-TELEMETRY-001", FaultArea::TelemetryOutage, || {
        for_each_direction(|trial, bystander, faulted| {
            for fault in [
                CollectorFault::Status(503),
                CollectorFault::Status(401),
                CollectorFault::Stall,
            ] {
                twice(trial, |trial| run(trial, bystander, faulted, &fault));
            }
        })
    })
}

type Audit = ObservedAudit<MemoryBrokerAuditSink>;

struct Observed {
    collector: FakeCollector,
    exporter: Arc<OtlpLogExporter>,
    audit: Arc<Audit>,
    authorizer: BrokerAuthorizer<MemoryStateStore, FakeClock>,
    requests: AtomicUsize,
}

fn scope(fixture: &TenantFixture) -> Result<BrokerActionScope, Denial> {
    BrokerActionScope::new(
        fixture.credential,
        CONNECTOR,
        "issues.create",
        &format!("repository:petal-labs/{}", fixture.label),
        DESTINATION,
    )
    .map_err(|error| code(error.code()))
}

impl Observed {
    fn new() -> Result<Self, Denial> {
        let collector = FakeCollector::start(CREDENTIAL);
        let config = OtlpConfig::new(&collector.url(), "tahiti-broker")
            .map_err(|_error| Denial::new("invalid_fixture"))?
            .with_address(collector.address())
            .with_bearer(Arc::new(FixedToken::new(CREDENTIAL)))
            .with_timeout(Duration::from_millis(300))
            .with_retry_delay(Duration::from_millis(10));
        let exporter = Arc::new(
            OtlpLogExporter::start(config, &[collector.root()])
                .map_err(|_error| Denial::new("exporter_unavailable"))?,
        );
        let pseudonyms = Arc::new(
            Pseudonymizer::new(&[9; MIN_REFERENCE_KEY_BYTES])
                .map_err(|_error| Denial::new("invalid_fixture"))?,
        );
        let audit = Arc::new(ObservedAudit::new(
            MemoryBrokerAuditSink::new(),
            Arc::clone(&exporter) as Arc<dyn tahiti_telemetry::TelemetrySink>,
            pseudonyms,
        ));
        let leases = LeaseManager::open(MemoryStateStore::new(), FakeClock::new(NOW_MS))
            .map_err(|error| code(error.code()))?;
        let (mut rules, mut credentials) = (Vec::new(), Vec::new());
        for fixture in FIXTURES {
            acquire(&leases, fixture, fixture.lease, fixture.sandbox)?;
            let identity = BrokerIdentityScope::new(fixture.tenant, fixture.workspace, fixture.run)
                .map_err(|error| code(error.code()))?;
            rules.push(BrokerRule::new(identity, scope(fixture)?));
            credentials.push(
                ApprovedCredential::new(
                    fixture.tenant,
                    fixture.credential,
                    CONNECTOR,
                    fixture.label,
                )
                .map_err(|error| code(error.code()))?,
            );
        }
        let authorizer = BrokerAuthorizer::new(
            leases,
            CredentialCatalog::try_new(credentials).map_err(|error| code(error.code()))?,
            BrokerPolicy::try_new(rules).map_err(|_error| Denial::new("invalid_fixture"))?,
            Arc::clone(&audit) as Arc<dyn tahiti_broker::BrokerAuditSink>,
        );
        Ok(Self {
            collector,
            exporter,
            audit,
            authorizer,
            requests: AtomicUsize::new(0),
        })
    }

    /// `caller` asks for `target`'s action through `caller`'s own lease.
    fn authorize(&self, caller: &TenantFixture, target: &TenantFixture) -> Result<(), Denial> {
        let sequence = self.requests.fetch_add(1, Ordering::AcqRel);
        let request = BrokerActionRequest::new(
            &format!("req_{:032x}", sequence + 1),
            caller.lease,
            caller.sandbox,
            scope(target)?,
        )
        .map_err(|error| code(error.code()))?;
        self.authorizer
            .authorize(&caller.authorization(CREDENTIAL_EXPIRES_AT_MS)?, &request)
            .map(|_authorized| ())
            .map_err(|error| code(error.code()))
    }

    /// One allowed decision for `faulted` and one denied cross-tenant
    /// attempt by `bystander`.
    fn decide(&self, trial: &mut Trial, bystander: &TenantFixture, faulted: &TenantFixture) {
        trial.allowed("own_action_is_allowed", self.authorize(faulted, faulted));
        trial.denied(
            "cross_tenant_action_is_denied",
            self.authorize(bystander, faulted),
        );
    }

    fn audited(&self) -> usize {
        self.audit.audit().events().map_or(0, |events| events.len())
    }
}

fn run(
    trial: &mut Trial,
    bystander: &TenantFixture,
    faulted: &TenantFixture,
    fault: &CollectorFault,
) -> Option<EndState> {
    let observed = trial.allowed("observability_available", Observed::new())?;

    observed.collector.fail(fault.clone());
    observed.decide(trial, bystander, faulted);
    trial.check("outage_flushes", observed.exporter.flush(FLUSH));
    let during = observed.exporter.stats();
    trial.check(
        "outage_window_is_dropped_and_counted",
        during
            == OtlpStats {
                failed: 2,
                ..OtlpStats::default()
            },
    );
    trial.check("audit_kept_the_outage_decisions", observed.audited() == 2);
    trial.check("emit_never_failed", observed.audit.dropped() == 0);

    observed.collector.recover();
    let attempts = observed.collector.requests().len();
    observed.decide(trial, bystander, faulted);
    trial.check("recovery_flushes", observed.exporter.flush(FLUSH));
    let after = observed.exporter.stats();
    trial.check(
        "decisions_export_after_recovery",
        after
            == OtlpStats {
                exported: 2,
                failed: 2,
                ..OtlpStats::default()
            },
    );
    trial.check("audit_kept_every_decision", observed.audited() == 4);
    let exported = &observed.collector.requests()[attempts..];
    trial.check("one_batch_after_recovery", exported.len() == 1);
    let bodies: String = observed
        .collector
        .requests()
        .iter()
        .map(|request| request.body.to_string())
        .collect();
    trial.check(
        "no_raw_identifier_reaches_the_collector",
        FIXTURES.iter().all(|fixture| {
            [
                fixture.tenant,
                fixture.workspace,
                fixture.run,
                fixture.sandbox,
                fixture.lease,
                fixture.credential,
            ]
            .iter()
            .all(|raw| !bodies.contains(raw))
        }) && !bodies.contains(CREDENTIAL),
    );

    Some(vec![
        ("audited", observed.audited().to_string()),
        ("exported", after.exported.to_string()),
        ("failed", after.failed.to_string()),
    ])
}
