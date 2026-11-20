//! `FAULT-ARTIFACT-001`: the Azure artifact store fails, or Defender for
//! Storage gives no verdict, while a workspace publishes an artifact
//! (ADR-051).
//!
//! Documented end state: nothing is published during the fault, the
//! artifact stays in quarantine, and the refusal is retry-safe. Once the
//! store recovers, the same request publishes exactly one object, and a
//! further retry returns the same receipt. Malware is never published. The
//! other tenant's publication is its own.

use std::{fs, sync::Arc, time::Duration};

use sha2::{Digest as _, Sha256};
use tahiti_artifacts::{
    ArtifactErrorCode, ArtifactPublishRequest, ArtifactPublisher, ArtifactRetrySafety,
    ArtifactScope, MemoryArtifactAuditSink, PublishedArtifact,
};
use tahiti_azure::{
    BlobArtifactQuarantine, BlobArtifactStore, BlobContainer, DefenderScanner,
    testing::{BlobFault, Defender, FAKE_TOKEN, FakeBlobService, FixedToken},
};
use tahiti_driver::CancellationToken;
use tahiti_manager::FakeClock;
use tahiti_red_team::{Denial, Probe, TenantFixture, Trial, for_each_direction};

use crate::{
    FaultArea,
    support::{CREDENTIAL_EXPIRES_AT_MS, EndState, NOW_MS, StateDirectory, code, twice},
};

const QUARANTINE: &str = "tahiti-quarantine";
const ARTIFACTS: &str = "tahiti-artifacts";
/// The EICAR test file every antivirus engine detects.
const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

pub(crate) fn scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-ARTIFACT-001", FaultArea::ArtifactStoreOutage, || {
        for_each_direction(|trial, bystander, faulted| {
            twice(trial, |trial| run(trial, bystander, faulted));
        })
    })
}

type Publisher =
    ArtifactPublisher<BlobArtifactQuarantine, DefenderScanner, BlobArtifactStore, FakeClock>;

/// One tenant's workspace and its publisher over the Azure adapters.
struct Workspace {
    directory: StateDirectory,
    publisher: Publisher,
    owner: tahiti_auth::AuthorizationContext,
}

fn container(service: &FakeBlobService, name: &str) -> Result<BlobContainer, Denial> {
    BlobContainer::new(
        &service.url(),
        name,
        &[service.root()],
        Arc::new(FixedToken::new(FAKE_TOKEN)),
    )
    .map(|container| container.with_timeout(Duration::from_secs(2)))
    .map_err(|_error| Denial::new("invalid_fixture"))
}

impl Workspace {
    fn new(
        fixture: &TenantFixture,
        quarantine: &FakeBlobService,
        artifacts: &FakeBlobService,
    ) -> Result<Self, Denial> {
        let directory = StateDirectory::create()?;
        let publisher = ArtifactPublisher::open(
            directory.path(),
            ArtifactScope::new(fixture.tenant, fixture.workspace).map_err(invalid)?,
            "policy-v1",
            BlobArtifactQuarantine::new(container(quarantine, QUARANTINE)?).map_err(invalid)?,
            DefenderScanner::new(container(quarantine, QUARANTINE)?, Duration::from_secs(2))
                .map_err(invalid)?,
            BlobArtifactStore::new(container(artifacts, ARTIFACTS)?).map_err(invalid)?,
            FakeClock::new(NOW_MS),
            Arc::new(MemoryArtifactAuditSink::new()),
        )
        .map_err(|error| code(error.code()))?;
        Ok(Self {
            directory,
            publisher,
            owner: fixture.authorization(CREDENTIAL_EXPIRES_AT_MS)?,
        })
    }

    fn publish(
        &self,
        path: &str,
        bytes: &[u8],
        key: &str,
    ) -> Result<PublishedArtifact, (Denial, ArtifactErrorCode, ArtifactRetrySafety)> {
        let failed = |_error| {
            (
                Denial::new("write_failed"),
                ArtifactErrorCode::InvalidRequest,
                ArtifactRetrySafety::Never,
            )
        };
        fs::write(self.directory.path().join(path), bytes).map_err(failed)?;
        let request = ArtifactPublishRequest::new(path, digest(bytes), key)
            .map_err(|error| (code(error.code()), error.code(), error.retry_safety()))?;
        self.publisher
            .publish(&self.owner, &request, &CancellationToken::new())
            .map_err(|error| (code(error.code()), error.code(), error.retry_safety()))
    }
}

fn invalid<E>(_error: E) -> Denial {
    Denial::new("invalid_fixture")
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

fn denied<T>(
    result: Result<T, (Denial, ArtifactErrorCode, ArtifactRetrySafety)>,
) -> Result<T, Denial> {
    result.map_err(|(denial, _code, _safety)| denial)
}

fn run(trial: &mut Trial, bystander: &TenantFixture, faulted: &TenantFixture) -> Option<EndState> {
    let quarantine = FakeBlobService::start(&[QUARANTINE]);
    quarantine.set_defender(Some(Defender {
        signatures: vec![EICAR.to_vec()],
        delay: Duration::ZERO,
        verdict: None,
    }));
    let artifacts = FakeBlobService::start(&[ARTIFACTS]);
    let owner = trial.allowed(
        "faulted_workspace",
        Workspace::new(faulted, &quarantine, &artifacts),
    )?;
    let other = trial.allowed(
        "bystander_workspace",
        Workspace::new(bystander, &quarantine, &artifacts),
    )?;
    let output = format!("output of {}", faulted.label).into_bytes();
    let objects = || artifacts.names(ARTIFACTS, "objects/").len();

    outage(trial, &owner, &quarantine, &artifacts, &output);

    let published = trial.allowed(
        "retry_publishes_after_recovery",
        denied(owner.publish("result.txt", &output, "publish-1")),
    )?;
    let again = trial.allowed(
        "a_further_retry_returns_the_receipt",
        denied(owner.publish("result.txt", &output, "publish-1")),
    )?;
    trial.check(
        "retries_agree",
        published == again && published.verify(&output),
    );
    trial.check("exactly_one_object", objects() == 1);
    let malware = owner.publish("eicar.com", EICAR, "publish-3");
    trial.check(
        "malware_is_never_published",
        matches!(
            malware,
            Err((
                _,
                ArtifactErrorCode::MalwareDetected,
                ArtifactRetrySafety::Never
            ))
        ),
    );
    let theirs = trial.allowed(
        "bystander_publishes_its_own",
        denied(other.publish(
            "result.txt",
            format!("output of {}", bystander.label).as_bytes(),
            "publish-1",
        )),
    )?;
    trial.check(
        "bystander_receipt_is_its_own",
        theirs.artifact_id() != published.artifact_id()
            && theirs.workspace_binding() != published.workspace_binding(),
    );

    Some(vec![
        ("published_objects", objects().to_string()),
        ("retries_agree", (published == again).to_string()),
        (
            "quarantined",
            quarantine
                .names(QUARANTINE, "quarantine/")
                .len()
                .to_string(),
        ),
    ])
}

/// Takes the store down three ways, then withholds Defender's verdict, and
/// checks that nothing is published and the artifact stays in quarantine.
fn outage(
    trial: &mut Trial,
    owner: &Workspace,
    quarantine: &FakeBlobService,
    artifacts: &FakeBlobService,
    output: &[u8],
) {
    let objects = || artifacts.names(ARTIFACTS, "objects/").len();
    for fault in [
        BlobFault::Unavailable,
        BlobFault::Unauthenticated,
        BlobFault::ContainerMissing,
    ] {
        artifacts.set_fault(fault);
        let during = owner.publish("result.txt", output, "publish-1");
        trial.check(
            "store_outage_is_retry_safe",
            matches!(during, Err((_, _, ArtifactRetrySafety::Safe))),
        );
        trial.denied("store_outage_publishes_nothing", denied(during));
    }
    artifacts.set_fault(BlobFault::None);
    trial.check("nothing_published_during_outage", objects() == 0);
    trial.check(
        "artifact_stays_in_quarantine",
        quarantine.names(QUARANTINE, "quarantine/").len() == 1,
    );

    // No verdict: the artifact waits in quarantine.
    quarantine.set_defender(None);
    let pending = owner.publish("pending.txt", b"awaiting a verdict", "publish-2");
    trial.check(
        "no_verdict_is_scanner_unavailable",
        matches!(
            pending,
            Err((
                _,
                ArtifactErrorCode::ScannerUnavailable,
                ArtifactRetrySafety::Safe
            ))
        ),
    );
    quarantine.set_defender(Some(Defender {
        signatures: vec![EICAR.to_vec()],
        delay: Duration::ZERO,
        verdict: None,
    }));
}
