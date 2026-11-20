//! `FAULT-KEY-001`, `FAULT-KEY-002`, and `FAULT-STORAGE-001`: the workspace
//! key manager, the Azure Key Vault behind it, or the encrypted volume
//! storage, is unavailable.
//!
//! `FAULT-KEY-002` runs the volume manager over `KeyVaultKeyProvider`
//! (ADR-050) while the vault is unavailable, refuses the credential, answers
//! malformed or with another key, or holds the key disabled.
//!
//! Documented end state for all three: every operation that needs the failed
//! dependency fails closed with a retry-safe error and changes nothing; once
//! it recovers, the owner's volume attaches again with its data intact. The
//! outage never lets another tenant attach the volume.

use std::{sync::Arc, time::Duration};

use tahiti_auth::AuthorizationContext;
use tahiti_azure::{
    KeyCatalog, KeyVaultClient, KeyVaultKeyProvider,
    testing::{FAKE_TOKEN, FakeKey, FakeKeyVault, FixedToken, KeyVaultFault},
};
use tahiti_driver::CancellationToken;
use tahiti_manager::FakeClock;
use tahiti_red_team::{Denial, FIXTURES, Probe, TenantFixture, Trial, for_each_direction};
use tahiti_workspace::{
    KeyProviderError, KeyReference, MemoryVolumeAuditSink, MemoryWorkspaceKeyProvider,
    MemoryWorkspaceVolumeBackend, VolumeRetrySafety, WorkspaceKeyProvider,
    WorkspaceVolumeAttachment, WorkspaceVolumeError, WorkspaceVolumeManager, WorkspaceVolumeTarget,
};

use crate::{
    FaultArea,
    support::{CREDENTIAL_EXPIRES_AT_MS, EndState, NOW_MS, code, twice},
};

/// The pinned version of every fixture's Key Vault key.
const KEY_VERSION: &str = "0123456789abcdef0123456789abcdef";

/// Which workspace dependency the scenario takes down.
#[derive(Clone, Copy)]
enum Dependency {
    KeyManager,
    Storage,
    /// The Key Vault behind the key provider fails this way.
    KeyVault(KeyVaultFault),
    /// The vault holds the owner's key, but disabled.
    KeyDisabled,
}

/// The key provider the volume manager resolves through.
enum Keys {
    Memory(MemoryWorkspaceKeyProvider),
    Vault(Box<KeyVaultKeyProvider>),
}

impl WorkspaceKeyProvider for Keys {
    fn resolve(&self, tenant: &str, workspace: &str) -> Result<KeyReference, KeyProviderError> {
        match self {
            Self::Memory(keys) => keys.resolve(tenant, workspace),
            Self::Vault(keys) => keys.resolve(tenant, workspace),
        }
    }
}

fn vault_key(fixture: &TenantFixture) -> String {
    format!("ws-{}", fixture.label)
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

pub(crate) fn key_vault_outage_scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-KEY-002", FaultArea::KeyVaultOutage, || {
        for_each_direction(|trial, bystander, faulted| {
            for dependency in [
                Dependency::KeyVault(KeyVaultFault::Unavailable),
                Dependency::KeyVault(KeyVaultFault::Unauthenticated),
                Dependency::KeyVault(KeyVaultFault::Malformed),
                Dependency::KeyVault(KeyVaultFault::WrongKey),
                Dependency::KeyDisabled,
            ] {
                twice(trial, |trial| run(trial, bystander, faulted, dependency));
            }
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
    manager: WorkspaceVolumeManager<MemoryWorkspaceVolumeBackend, Keys, FakeClock>,
    backend: MemoryWorkspaceVolumeBackend,
    memory_keys: MemoryWorkspaceKeyProvider,
    vault: Option<FakeKeyVault>,
}

impl Volumes {
    fn new(dependency: Dependency) -> Result<Self, Denial> {
        let mut keys = Vec::with_capacity(FIXTURES.len());
        for fixture in FIXTURES {
            let key = KeyReference::new(fixture.volume_key).map_err(|error| code(error.code()))?;
            keys.push(((fixture.tenant, fixture.workspace), key));
        }
        let memory_keys = MemoryWorkspaceKeyProvider::try_new(keys)
            .map_err(|_error| Denial::new("invalid_fixture"))?;
        let (provider, vault) = match dependency {
            Dependency::KeyVault(_) | Dependency::KeyDisabled => {
                let (provider, vault) = vault_keys()?;
                (Keys::Vault(Box::new(provider)), Some(vault))
            }
            Dependency::KeyManager | Dependency::Storage => {
                (Keys::Memory(memory_keys.clone()), None)
            }
        };
        let backend = MemoryWorkspaceVolumeBackend::new();
        Ok(Self {
            manager: WorkspaceVolumeManager::new(
                backend.clone(),
                provider,
                FakeClock::new(NOW_MS),
                Arc::new(MemoryVolumeAuditSink::new()),
            ),
            backend,
            memory_keys,
            vault,
        })
    }

    fn set_failing(&self, dependency: Dependency, failing: bool, faulted: &TenantFixture) {
        match (dependency, failing, &self.vault) {
            (Dependency::KeyManager, true, _) => self.memory_keys.fail(),
            (Dependency::KeyManager, false, _) => self.memory_keys.recover(),
            (Dependency::Storage, true, _) => self.backend.fail(),
            (Dependency::Storage, false, _) => self.backend.recover(),
            (Dependency::KeyVault(fault), true, Some(vault)) => vault.set_fault(fault),
            (Dependency::KeyVault(_), false, Some(vault)) => {
                vault.set_fault(KeyVaultFault::None);
            }
            (Dependency::KeyDisabled, failing, Some(vault)) => vault.put_key(
                &vault_key(faulted),
                KEY_VERSION,
                FakeKey {
                    enabled: !failing,
                    ..FakeKey::usable()
                },
            ),
            (Dependency::KeyVault(_) | Dependency::KeyDisabled, _, None) => {}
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
    let volumes = trial.allowed("volumes_available", Volumes::new(dependency))?;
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

    volumes.set_failing(dependency, true, faulted);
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

    volumes.set_failing(dependency, false, faulted);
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

/// A Key Vault holding each fixture's own key, and a provider whose catalog
/// maps each fixture's workspace to it.
fn vault_keys() -> Result<(KeyVaultKeyProvider, FakeKeyVault), Denial> {
    let vault = FakeKeyVault::start();
    let mut bindings = Vec::with_capacity(FIXTURES.len());
    for fixture in FIXTURES {
        vault.put_key(&vault_key(fixture), KEY_VERSION, FakeKey::usable());
        bindings.push(serde_json::json!({
            "tenant": fixture.tenant,
            "workspace": fixture.workspace,
            "key": vault_key(fixture),
            "key_version": KEY_VERSION,
        }));
    }
    let document = serde_json::json!({
        "version": 1,
        "vault": vault.url(),
        "workspace_volumes": bindings,
        "browser_profiles": [],
    });
    let invalid = |_error| Denial::new("invalid_fixture");
    let catalog = KeyCatalog::from_json(document.to_string().as_bytes()).map_err(invalid)?;
    let client = KeyVaultClient::new(
        &vault.url(),
        &[vault.root()],
        Arc::new(FixedToken::new(FAKE_TOKEN)),
    )
    .map_err(invalid)?
    .with_timeout(Duration::from_secs(5));
    let provider = KeyVaultKeyProvider::new(client, catalog).map_err(invalid)?;
    Ok((provider, vault))
}
