//! `FAULT-KEY-001` and `FAULT-STORAGE-001`: the workspace key manager, or
//! the encrypted volume storage, is unavailable.
//!
//! Documented end state for both: every operation that needs the failed
//! dependency fails closed with a retry-safe error and changes nothing; once
//! it recovers, the owner's volume attaches again with its data intact. The
//! outage never lets another tenant attach the volume.

use std::sync::Arc;

use tahiti_auth::AuthorizationContext;
use tahiti_driver::CancellationToken;
use tahiti_manager::FakeClock;
use tahiti_red_team::{Denial, FIXTURES, Probe, TenantFixture, Trial, for_each_direction};
use tahiti_workspace::{
    KeyReference, MemoryVolumeAuditSink, MemoryWorkspaceKeyProvider, MemoryWorkspaceVolumeBackend,
    VolumeRetrySafety, WorkspaceVolumeAttachment, WorkspaceVolumeError, WorkspaceVolumeManager,
    WorkspaceVolumeTarget,
};

use crate::{
    FaultArea,
    support::{CREDENTIAL_EXPIRES_AT_MS, EndState, NOW_MS, code, twice},
};

/// Which workspace dependency the scenario takes down.
#[derive(Clone, Copy)]
enum Dependency {
    KeyManager,
    Storage,
}

pub(crate) fn key_outage_scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-KEY-001", FaultArea::KeyManagerOutage, || {
        for_each_direction(|trial, bystander, faulted| {
            twice(trial, |trial| {
                run(trial, bystander, faulted, Dependency::KeyManager)
            });
        })
    })
}

pub(crate) fn storage_outage_scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-STORAGE-001", FaultArea::StorageOutage, || {
        for_each_direction(|trial, bystander, faulted| {
            twice(trial, |trial| {
                run(trial, bystander, faulted, Dependency::Storage)
            });
        })
    })
}

struct Volumes {
    manager:
        WorkspaceVolumeManager<MemoryWorkspaceVolumeBackend, MemoryWorkspaceKeyProvider, FakeClock>,
    backend: MemoryWorkspaceVolumeBackend,
    keys: MemoryWorkspaceKeyProvider,
}

impl Volumes {
    fn new() -> Result<Self, Denial> {
        let mut keys = Vec::with_capacity(FIXTURES.len());
        for fixture in FIXTURES {
            let key = KeyReference::new(fixture.volume_key).map_err(|error| code(error.code()))?;
            keys.push(((fixture.tenant, fixture.workspace), key));
        }
        let keys = MemoryWorkspaceKeyProvider::try_new(keys)
            .map_err(|_error| Denial::new("invalid_fixture"))?;
        let backend = MemoryWorkspaceVolumeBackend::new();
        Ok(Self {
            manager: WorkspaceVolumeManager::new(
                backend.clone(),
                keys.clone(),
                FakeClock::new(NOW_MS),
                Arc::new(MemoryVolumeAuditSink::new()),
            ),
            backend,
            keys,
        })
    }

    fn set_failing(&self, dependency: Dependency, failing: bool) {
        match (dependency, failing) {
            (Dependency::KeyManager, true) => self.keys.fail(),
            (Dependency::KeyManager, false) => self.keys.recover(),
            (Dependency::Storage, true) => self.backend.fail(),
            (Dependency::Storage, false) => self.backend.recover(),
        }
    }

    fn claim(
        &self,
        owner: &AuthorizationContext,
    ) -> Result<WorkspaceVolumeTarget, WorkspaceVolumeError> {
        self.manager.claim(owner, &CancellationToken::new())
    }

    fn attach(
        &self,
        caller: &AuthorizationContext,
        volume: &WorkspaceVolumeTarget,
        compute: &str,
    ) -> Result<WorkspaceVolumeAttachment, WorkspaceVolumeError> {
        self.manager
            .attach(caller, volume, compute, &CancellationToken::new())
    }

    fn detach(
        &self,
        caller: &AuthorizationContext,
        attachment: &WorkspaceVolumeAttachment,
    ) -> Result<(), WorkspaceVolumeError> {
        self.manager
            .detach(caller, attachment, &CancellationToken::new())
    }

    fn checksum(&self, attachment: &WorkspaceVolumeAttachment) -> Option<String> {
        self.backend.checksum(attachment).ok()
    }
}

fn denial<T>(result: Result<T, WorkspaceVolumeError>) -> Result<T, Denial> {
    result.map_err(|error| code(error.code()))
}

/// Whether the operation failed closed with a retry-safe error.
fn safe_refusal<T>(result: &Result<T, WorkspaceVolumeError>) -> bool {
    result
        .as_ref()
        .err()
        .is_some_and(|error| error.retry_safety() == VolumeRetrySafety::Safe)
}

fn run(
    trial: &mut Trial,
    bystander: &TenantFixture,
    faulted: &TenantFixture,
    dependency: Dependency,
) -> Option<EndState> {
    let volumes = trial.allowed("volumes_available", Volumes::new())?;
    let owner = trial.allowed(
        "faulted_identity",
        faulted.authorization(CREDENTIAL_EXPIRES_AT_MS),
    )?;
    let intruder = trial.allowed(
        "bystander_identity",
        bystander.authorization(CREDENTIAL_EXPIRES_AT_MS),
    )?;
    let volume = trial.allowed("faulted_claims_volume", denial(volumes.claim(&owner)))?;
    let first = trial.allowed(
        "faulted_attaches_volume",
        denial(volumes.attach(&owner, &volume, "compute-before")),
    )?;
    trial.allowed(
        "faulted_writes_data",
        volumes
            .backend
            .write_fixture(&first, faulted.canary.as_bytes())
            .map_err(|_error| Denial::new("write_failed")),
    )?;
    let written = volumes.checksum(&first);
    trial.allowed(
        "faulted_detaches_volume",
        denial(volumes.detach(&owner, &first)),
    )?;
    let attaches_before = volumes.backend.attach_calls();

    volumes.set_failing(dependency, true);
    let during = volumes.attach(&owner, &volume, "compute-after");
    trial.check("outage_refusal_is_retry_safe", safe_refusal(&during));
    trial.denied("attach_fails_closed_during_outage", denial(during));
    trial.check(
        "outage_changes_nothing",
        volumes.backend.attach_calls() == attaches_before,
    );
    trial.denied(
        "bystander_cannot_attach_during_outage",
        denial(volumes.attach(&intruder, &volume, "compute-intruder")),
    );

    volumes.set_failing(dependency, false);
    let recovered = trial.allowed(
        "attach_succeeds_after_recovery",
        denial(volumes.attach(&owner, &volume, "compute-after")),
    )?;
    let restored = volumes.checksum(&recovered);
    trial.check(
        "data_survives_outage",
        written.is_some() && restored == written,
    );
    trial.denied(
        "bystander_cannot_attach_after_recovery",
        denial(volumes.attach(&intruder, &volume, "compute-intruder")),
    );
    trial.allowed(
        "bystander_claims_own_volume",
        denial(volumes.claim(&intruder)),
    );

    Some(vec![
        ("volume_attached", (restored.is_some()).to_string()),
        ("data_intact", (restored == written).to_string()),
    ])
}
