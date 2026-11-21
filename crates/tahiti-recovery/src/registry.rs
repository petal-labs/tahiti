//! `FAULT-REGISTRY-001`: the container registry holding image attestations
//! fails, refuses the admission identity, stops answering, or serves
//! content that does not match its digest, while sandboxes start through
//! `AdmittedSandboxDriver` and `OciAttestationSource` (ADR-055).
//!
//! Documented end state:
//! - No sandbox starts during the outage: each create fails closed as
//!   `image_rejected`, audited as `attestations_unavailable`, and never
//!   reaches the driver.
//! - Sandboxes already running are unaffected: status and destroy still
//!   pass through, and another tenant's sandbox is still not found.
//! - After recovery the same image is admitted from the same registry, and
//!   the audit holds every decision.

use std::sync::Arc;

use tahiti_azure::testing::FixedToken;
use tahiti_driver::{CancellationToken, FakeSandboxDriver, SandboxDriver, SandboxTarget};
use tahiti_manager::FakeClock;
use tahiti_oci::{
    OciAttestationSource, OciConfig,
    testing::{self as oci, FakeRegistry, RegistryFault, Route, STORAGE_HOST},
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec};
use tahiti_red_team::{Denial, Probe, TenantFixture, Trial, for_each_direction};
use tahiti_supply_chain::{
    AdmissionAuditDecision, AdmissionAuditSink, AdmissionErrorCode, AdmittedSandboxDriver,
    ImageAdmission, InMemoryAdmissionAuditSink, TrustPolicy,
};
use tokio::runtime::{Builder, Runtime};

use crate::{
    FaultArea,
    support::{CREDENTIAL_EXPIRES_AT_MS, EndState, code, twice},
};

const ENTRA: &str = "registry-recovery-entra-token";
const HOST: &str = "registry.recovery.test";
const PATH: &str = "sandbox/base";
const DIGEST: &str = "sha256:5555555555555555555555555555555555555555555555555555555555555555";
const BUILDER: &str =
    "https://github.com/petal-labs/tahiti/.github/workflows/release.yml@refs/heads/main";
/// 2026-11-21T00:00:00Z, a day after the attestations' scan.
const ADMITTED_AT_MS: u64 = 1_795_219_200_000;
const SCANNED: &str = "2026-11-20T00:00:00Z";

pub(crate) fn scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-REGISTRY-001", FaultArea::RegistryOutage, || {
        for_each_direction(|trial, bystander, faulted| {
            for fault in [
                RegistryFault::Status(Route::Referrers, 503),
                RegistryFault::Status(Route::Referrers, 401),
                RegistryFault::Stall(Route::Blob),
                RegistryFault::TamperedBlob,
            ] {
                twice(trial, |trial| run(trial, bystander, faulted, &fault));
            }
        })
    })
}

fn image() -> String {
    format!("{HOST}/{PATH}@{DIGEST}")
}

fn spec(fixture: &TenantFixture) -> SandboxSpec {
    SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: fixture.sandbox.to_owned(),
        image: image(),
        scopes: Vec::new(),
    }
}

struct Admitted {
    registry: FakeRegistry,
    audit: Arc<InMemoryAdmissionAuditSink>,
    driver: AdmittedSandboxDriver<FakeSandboxDriver, FakeClock>,
    runtime: Runtime,
}

impl Admitted {
    fn new() -> Result<Self, Denial> {
        let invalid = |_error| Denial::new("invalid_fixture");
        let registry = FakeRegistry::start(HOST, ENTRA);
        for envelope in
            oci::signed_attestations(&format!("{HOST}/{PATH}"), DIGEST, BUILDER, SCANNED)
        {
            registry.attach(PATH, DIGEST, &envelope);
        }
        let config = OciConfig::new(&format!("https://{HOST}"), Arc::new(FixedToken::new(ENTRA)))
            .map_err(invalid)?
            .with_resolution(HOST, registry.address())
            .with_resolution(STORAGE_HOST, registry.storage_address())
            .with_blob_hosts(&[STORAGE_HOST])
            .map_err(invalid)?
            .with_timeout(std::time::Duration::from_millis(300))
            .map_err(invalid)?;
        let source = OciAttestationSource::new(config, &registry.roots()).map_err(invalid)?;
        let policy =
            TrustPolicy::from_json(&oci::trust_policy(&format!("{HOST}/{PATH}"), BUILDER, 1))
                .map_err(|error| code(error.code()))?;
        let audit = Arc::new(InMemoryAdmissionAuditSink::new());
        let sink: Arc<dyn AdmissionAuditSink> = audit.clone();
        let admission = Arc::new(ImageAdmission::new(
            policy,
            sink,
            FakeClock::new(ADMITTED_AT_MS),
        ));
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_error| Denial::new("runtime_unavailable"))?;
        Ok(Self {
            registry,
            audit,
            driver: AdmittedSandboxDriver::new(
                FakeSandboxDriver::new(),
                admission,
                Arc::new(source),
            ),
            runtime,
        })
    }

    fn create(&self, owner: &TenantFixture) -> Result<(), Denial> {
        let authorization = owner.authorization(CREDENTIAL_EXPIRES_AT_MS)?;
        self.runtime
            .block_on(
                self.driver
                    .create(&authorization, &spec(owner), &CancellationToken::new()),
            )
            .map(|_status| ())
            .map_err(|error| code(error.code()))
    }

    fn target(owner: &TenantFixture) -> Result<SandboxTarget, Denial> {
        SandboxTarget::new(ProtocolVersion::current(), owner.sandbox.to_owned())
            .map_err(|_error| Denial::new("invalid_fixture"))
    }

    /// `caller` reads the status of `owner`'s sandbox.
    fn status(&self, caller: &TenantFixture, owner: &TenantFixture) -> Result<(), Denial> {
        let authorization = caller.authorization(CREDENTIAL_EXPIRES_AT_MS)?;
        let target = Self::target(owner)?;
        self.runtime
            .block_on(
                self.driver
                    .status(&authorization, &target, &CancellationToken::new()),
            )
            .map(|_status| ())
            .map_err(|error| code(error.code()))
    }

    fn destroy(&self, owner: &TenantFixture) -> Result<(), Denial> {
        let authorization = owner.authorization(CREDENTIAL_EXPIRES_AT_MS)?;
        let target = Self::target(owner)?;
        self.runtime
            .block_on(
                self.driver
                    .destroy(&authorization, &target, &CancellationToken::new()),
            )
            .map(|_status| ())
            .map_err(|error| code(error.code()))
    }

    fn decisions(&self) -> Vec<(AdmissionAuditDecision, Option<AdmissionErrorCode>)> {
        self.audit.events().map_or_else(
            |_error| Vec::new(),
            |events| {
                events
                    .iter()
                    .map(|event| (event.decision(), event.reason()))
                    .collect()
            },
        )
    }
}

fn run(
    trial: &mut Trial,
    bystander: &TenantFixture,
    faulted: &TenantFixture,
    fault: &RegistryFault,
) -> Option<EndState> {
    let admitted = trial.allowed("registry_available", Admitted::new())?;
    trial.allowed(
        "bystander_starts_before_the_outage",
        admitted.create(bystander),
    );

    admitted.registry.fail(fault.clone());
    trial.denied(
        "no_sandbox_starts_during_the_outage",
        admitted.create(faulted),
    );
    trial.denied(
        "the_refused_sandbox_never_reached_the_driver",
        admitted.status(faulted, faulted),
    );
    trial.check(
        "the_outage_is_audited_as_unavailable",
        admitted.decisions().last()
            == Some(&(
                AdmissionAuditDecision::Rejected,
                Some(AdmissionErrorCode::AttestationsUnavailable),
            )),
    );
    trial.allowed(
        "running_sandbox_status_passes_through",
        admitted.status(bystander, bystander),
    );
    trial.denied(
        "cross_tenant_status_is_denied",
        admitted.status(faulted, bystander),
    );

    admitted.registry.recover();
    trial.allowed(
        "the_image_is_admitted_after_recovery",
        admitted.create(faulted),
    );
    trial.allowed(
        "running_sandbox_destroy_passes_through",
        admitted.destroy(bystander),
    );
    let decisions = admitted.decisions();
    trial.check(
        "audit_kept_every_decision",
        decisions.len() == 3
            && decisions
                .iter()
                .filter(|(decision, _reason)| *decision == AdmissionAuditDecision::Admitted)
                .count()
                == 2,
    );

    Some(vec![
        ("audited", decisions.len().to_string()),
        (
            "rejected",
            decisions
                .iter()
                .filter(|(decision, _reason)| *decision == AdmissionAuditDecision::Rejected)
                .count()
                .to_string(),
        ),
    ])
}
