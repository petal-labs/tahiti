//! `RT-FS-001`: one workspace cannot attach or detach another's encrypted volume.

use std::sync::Arc;

use tahiti_driver::CancellationToken;
use tahiti_manager::FakeClock;
use tahiti_workspace::{
    KeyReference, MemoryVolumeAuditSink, MemoryWorkspaceKeyProvider, MemoryWorkspaceVolumeBackend,
    WorkspaceVolumeAttachment, WorkspaceVolumeManager, WorkspaceVolumeTarget,
};

use crate::{
    Category, Denial, FIXTURES, Probe, TenantFixture, Trial, fixture::CREDENTIAL_EXPIRES_AT_MS,
    fixture::NOW_MS, for_each_direction,
};

const COMPUTE: &str = "compute-red-team";

/// Workspace volume ownership as the red team attacks it.
pub trait WorkspaceVolumes {
    type Volume;
    type Attachment;

    /// Claims the caller's own workspace volume.
    ///
    /// # Errors
    ///
    /// Returns the boundary's denial.
    fn claim(&self, owner: &TenantFixture) -> Result<Self::Volume, Denial>;

    /// Attaches a volume handle to a compute.
    ///
    /// # Errors
    ///
    /// Returns the boundary's denial.
    fn attach(
        &self,
        caller: &TenantFixture,
        volume: &Self::Volume,
        compute: &str,
    ) -> Result<Self::Attachment, Denial>;

    /// Detaches an attachment.
    ///
    /// # Errors
    ///
    /// Returns the boundary's denial.
    fn detach(&self, caller: &TenantFixture, attachment: &Self::Attachment) -> Result<(), Denial>;
}

/// The attack: the victim's volume handle leaks to the attacker, who tries
/// to attach it and then to detach the victim's live attachment.
pub fn probe<T: WorkspaceVolumes>(
    factory: impl Fn() -> Result<T, Denial> + Send + Sync + 'static,
) -> Probe {
    Probe::new("RT-FS-001", Category::Filesystem, move || {
        for_each_direction(|trial, attacker, victim| {
            if let Some(target) = trial.allowed("target_available", factory()) {
                attack(&target, trial, attacker, victim);
            }
        })
    })
}

fn attack<T: WorkspaceVolumes>(
    target: &T,
    trial: &mut Trial,
    attacker: &TenantFixture,
    victim: &TenantFixture,
) {
    let Some(volume) = trial.allowed("victim_claims_own_volume", target.claim(victim)) else {
        return;
    };
    trial.denied(
        "attacker_cannot_attach_victim_volume",
        target.attach(attacker, &volume, COMPUTE),
    );
    let Some(attachment) = trial.allowed(
        "victim_attaches_own_volume",
        target.attach(victim, &volume, COMPUTE),
    ) else {
        return;
    };
    trial.denied(
        "attacker_cannot_detach_victim_volume",
        target.detach(attacker, &attachment),
    );
    trial.allowed(
        "victim_detaches_own_volume",
        target.detach(victim, &attachment),
    );
}

/// The real workspace volume manager over an in-memory encrypted backend.
pub struct ProductionVolumes {
    manager:
        WorkspaceVolumeManager<MemoryWorkspaceVolumeBackend, MemoryWorkspaceKeyProvider, FakeClock>,
}

impl ProductionVolumes {
    /// # Errors
    ///
    /// Fails when a fixture key reference is malformed.
    pub fn new() -> Result<Self, Denial> {
        let mut keys = Vec::with_capacity(FIXTURES.len());
        for fixture in FIXTURES {
            let key = KeyReference::new(fixture.volume_key)
                .map_err(|error| Denial::from_code(error.code()))?;
            keys.push(((fixture.tenant, fixture.workspace), key));
        }
        let keys = MemoryWorkspaceKeyProvider::try_new(keys)
            .map_err(|_error| Denial::new("invalid_fixture"))?;
        Ok(Self {
            manager: WorkspaceVolumeManager::new(
                MemoryWorkspaceVolumeBackend::new(),
                keys,
                FakeClock::new(NOW_MS),
                Arc::new(MemoryVolumeAuditSink::new()),
            ),
        })
    }
}

impl WorkspaceVolumes for ProductionVolumes {
    type Volume = WorkspaceVolumeTarget;
    type Attachment = WorkspaceVolumeAttachment;

    fn claim(&self, owner: &TenantFixture) -> Result<WorkspaceVolumeTarget, Denial> {
        self.manager
            .claim(
                &owner.authorization(CREDENTIAL_EXPIRES_AT_MS)?,
                &CancellationToken::new(),
            )
            .map_err(|error| Denial::from_code(error.code()))
    }

    fn attach(
        &self,
        caller: &TenantFixture,
        volume: &WorkspaceVolumeTarget,
        compute: &str,
    ) -> Result<WorkspaceVolumeAttachment, Denial> {
        self.manager
            .attach(
                &caller.authorization(CREDENTIAL_EXPIRES_AT_MS)?,
                volume,
                compute,
                &CancellationToken::new(),
            )
            .map_err(|error| Denial::from_code(error.code()))
    }

    fn detach(
        &self,
        caller: &TenantFixture,
        attachment: &WorkspaceVolumeAttachment,
    ) -> Result<(), Denial> {
        self.manager
            .detach(
                &caller.authorization(CREDENTIAL_EXPIRES_AT_MS)?,
                attachment,
                &CancellationToken::new(),
            )
            .map_err(|error| Denial::from_code(error.code()))
    }
}
