//! Key Vault key providers: references come only from the operator's
//! catalog, every resolve verifies the key in Key Vault, every uncertain or
//! unusable key fails closed, and destruction is reported only when it is
//! certain.

use std::{sync::Arc, time::Duration};

use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_azure::{
    AzureError, AzureErrorKind, KeyCatalog, KeyDestruction, KeyVaultClient, KeyVaultKeyProvider,
    KeyVersion, MAX_KEY_BINDINGS, key_reference,
    testing::{FAKE_TOKEN, FailingToken, FakeKey, FakeKeyVault, FixedToken, KeyVaultFault},
};
use tahiti_browser::{BrowserProfileKeyProvider, ProfileKeyDestruction};
use tahiti_driver::CancellationToken;
use tahiti_manager::FakeClock;
use tahiti_workspace::{
    MemoryVolumeAuditSink, MemoryWorkspaceVolumeBackend, WorkspaceKeyProvider,
    WorkspaceVolumeManager,
};

/// A change to a catalog document.
type Mutation = dyn Fn(&mut serde_json::Value);

const VOLUME_KEY: &str = "ws-volume-a";
const PROFILE_KEY: &str = "ws-profile-a";
const V1: &str = "0123456789abcdef0123456789abcdef";
const V2: &str = "fedcba9876543210fedcba9876543210";

fn catalog_json(vault: &str, volume_version: &str) -> String {
    serde_json::json!({
        "version": 1,
        "vault": vault,
        "workspace_volumes": [
            { "tenant": "tenant-a", "workspace": "workspace-a", "key": VOLUME_KEY, "key_version": volume_version }
        ],
        "browser_profiles": [
            { "tenant": "tenant-a", "workspace": "workspace-a", "key": PROFILE_KEY, "key_version": V1 }
        ]
    })
    .to_string()
}

fn client(vault: &FakeKeyVault) -> KeyVaultClient {
    KeyVaultClient::new(
        &vault.url(),
        &[vault.root()],
        Arc::new(FixedToken::new(FAKE_TOKEN)),
    )
    .expect("client")
    .with_timeout(Duration::from_secs(2))
}

fn vault() -> FakeKeyVault {
    let vault = FakeKeyVault::start();
    vault.put_key(VOLUME_KEY, V1, FakeKey::usable());
    vault.put_key(PROFILE_KEY, V1, FakeKey::usable());
    vault
}

fn provider(vault: &FakeKeyVault, volume_version: &str) -> KeyVaultKeyProvider {
    let catalog = KeyCatalog::from_json(catalog_json(&vault.url(), volume_version).as_bytes())
        .expect("catalog");
    KeyVaultKeyProvider::new(client(vault), catalog).expect("provider")
}

fn owner() -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/keys",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("identity")
    .bind_verified_credential(u64::MAX)
    .expect("credential")
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

#[test]
fn a_catalog_key_resolves_to_a_stable_reference_verified_each_time() {
    let vault = vault();
    let keys = provider(&vault, V1);
    let first = WorkspaceKeyProvider::resolve(&keys, "tenant-a", "workspace-a").expect("resolve");
    let requests = vault.requests();
    let second = WorkspaceKeyProvider::resolve(&keys, "tenant-a", "workspace-a").expect("resolve");
    assert_eq!(first, second);
    assert!(vault.requests() > requests, "every resolve asks Key Vault");
    assert_eq!(
        first.as_str(),
        key_reference(&vault.url(), &KeyVersion::new(VOLUME_KEY, V1).expect("key"))
    );
    assert!(first.as_str().starts_with("keyref_kv_"));

    // The profile resolves its own, separate key.
    let profile =
        BrowserProfileKeyProvider::resolve(&keys, "tenant-a", "workspace-a").expect("profile");
    assert_ne!(profile.as_str(), first.as_str());

    // An unmapped workspace resolves nothing, and nothing is asked.
    let requests = vault.requests();
    assert!(WorkspaceKeyProvider::resolve(&keys, "tenant-a", "workspace-b").is_err());
    assert!(BrowserProfileKeyProvider::resolve(&keys, "tenant-b", "workspace-a").is_err());
    assert_eq!(vault.requests(), requests);
}

#[test]
fn the_volume_manager_attaches_through_key_vault_and_refuses_a_rotated_key() {
    let vault = vault();
    let backend = MemoryWorkspaceVolumeBackend::new();
    let manager = |version: &str| {
        WorkspaceVolumeManager::new(
            backend.clone(),
            provider(&vault, version),
            FakeClock::new(1_000),
            Arc::new(MemoryVolumeAuditSink::new()),
        )
    };
    let cancel = CancellationToken::new();
    let first = manager(V1);
    let volume = first.claim(&owner(), &cancel).expect("claim");
    let attached = first
        .attach(&owner(), &volume, "compute-1", &cancel)
        .expect("attach");
    first.detach(&owner(), &attached, &cancel).expect("detach");

    // A new key version is a new reference: the existing volume is
    // ineligible until an audited re-encryption (ADR-028).
    vault.put_key(VOLUME_KEY, V2, FakeKey::usable());
    let rotated = manager(V2);
    let attach_count = backend.attach_calls();
    assert!(
        rotated
            .attach(&owner(), &volume, "compute-2", &cancel)
            .is_err()
    );
    assert_eq!(backend.attach_calls(), attach_count);

    // With the key unusable, nothing attaches.
    vault.put_key(
        VOLUME_KEY,
        V1,
        FakeKey {
            enabled: false,
            ..FakeKey::usable()
        },
    );
    assert!(
        first
            .attach(&owner(), &volume, "compute-3", &cancel)
            .is_err()
    );
    assert_eq!(backend.attach_calls(), attach_count);
    vault.put_key(VOLUME_KEY, V1, FakeKey::usable());
    first
        .attach(&owner(), &volume, "compute-3", &cancel)
        .expect("attach after the key is usable again");
}

#[test]
fn an_unusable_key_is_refused() {
    let hour = 3_600;
    let cases = [
        (
            "disabled",
            FakeKey {
                enabled: false,
                ..FakeKey::usable()
            },
        ),
        (
            "expired",
            FakeKey {
                exp: Some(now() - hour),
                ..FakeKey::usable()
            },
        ),
        (
            "not yet valid",
            FakeKey {
                nbf: Some(now() + hour),
                ..FakeKey::usable()
            },
        ),
        (
            "not rsa",
            FakeKey {
                kty: "EC-HSM",
                ..FakeKey::usable()
            },
        ),
        (
            "cannot unwrap",
            FakeKey {
                key_ops: vec!["wrapKey", "encrypt"],
                ..FakeKey::usable()
            },
        ),
    ];
    for (label, key) in cases {
        let vault = vault();
        vault.put_key(VOLUME_KEY, V1, key);
        assert!(
            WorkspaceKeyProvider::resolve(&provider(&vault, V1), "tenant-a", "workspace-a")
                .is_err(),
            "{label}"
        );
    }
    let vault = vault();
    vault.put_key(
        VOLUME_KEY,
        V1,
        FakeKey {
            exp: Some(now() + hour),
            nbf: Some(now() - hour),
            ..FakeKey::usable()
        },
    );
    WorkspaceKeyProvider::resolve(&provider(&vault, V1), "tenant-a", "workspace-a")
        .expect("inside its validity window");

    // A deleted key, or a version the vault does not hold, is refused.
    vault.delete_key(VOLUME_KEY);
    assert!(
        WorkspaceKeyProvider::resolve(&provider(&vault, V1), "tenant-a", "workspace-a").is_err()
    );
    vault.put_key(VOLUME_KEY, V1, FakeKey::usable());
    assert!(
        WorkspaceKeyProvider::resolve(&provider(&vault, V2), "tenant-a", "workspace-a").is_err()
    );
}

#[test]
fn every_vault_fault_fails_closed() {
    let vault = vault();
    let keys = provider(&vault, V1);
    for fault in [
        KeyVaultFault::Unavailable,
        KeyVaultFault::Unauthenticated,
        KeyVaultFault::Malformed,
        KeyVaultFault::Oversized,
        KeyVaultFault::WrongKey,
        KeyVaultFault::Stall,
    ] {
        vault.set_fault(fault);
        assert!(
            WorkspaceKeyProvider::resolve(&keys, "tenant-a", "workspace-a").is_err(),
            "{fault:?}"
        );
        assert!(
            BrowserProfileKeyProvider::resolve(&keys, "tenant-a", "workspace-a").is_err(),
            "{fault:?}"
        );
    }
    vault.set_fault(KeyVaultFault::None);
    WorkspaceKeyProvider::resolve(&keys, "tenant-a", "workspace-a").expect("recovered");

    // No token: nothing is sent.
    let catalog =
        KeyCatalog::from_json(catalog_json(&vault.url(), V1).as_bytes()).expect("catalog");
    let tokenless = KeyVaultKeyProvider::new(
        KeyVaultClient::new(
            &vault.url(),
            &[vault.root()],
            Arc::new(FailingToken(AzureError::of(
                AzureErrorKind::Unauthenticated,
            ))),
        )
        .expect("client"),
        catalog,
    )
    .expect("provider");
    let requests = vault.requests();
    assert!(WorkspaceKeyProvider::resolve(&tokenless, "tenant-a", "workspace-a").is_err());
    assert_eq!(vault.requests(), requests);
}

#[test]
fn destruction_is_reported_only_when_certain() {
    let vault = vault();
    let keys = provider(&vault, V1);
    assert_eq!(
        keys.key_destruction(VOLUME_KEY).expect("state"),
        KeyDestruction::Present
    );
    vault.delete_key(VOLUME_KEY);
    assert_eq!(
        keys.key_destruction(VOLUME_KEY).expect("state"),
        KeyDestruction::SoftDeleted
    );
    vault.purge_key(VOLUME_KEY);
    assert_eq!(
        keys.key_destruction(VOLUME_KEY).expect("state"),
        KeyDestruction::Purged
    );
    for fault in [
        KeyVaultFault::Unavailable,
        KeyVaultFault::Unauthenticated,
        KeyVaultFault::Stall,
    ] {
        vault.set_fault(fault);
        assert!(
            keys.key_destruction(VOLUME_KEY).is_err(),
            "{fault:?} is never purged"
        );
    }
    vault.set_fault(KeyVaultFault::None);
    assert!(keys.key_destruction("bad/name").is_err());

    // An identity that may not read deleted keys never sees "purged": the
    // key it cannot see may still be recoverable.
    vault.put_key(VOLUME_KEY, V1, FakeKey::usable());
    vault.delete_key(VOLUME_KEY);
    vault.set_fault(KeyVaultFault::DeletedKeysForbidden);
    assert_eq!(
        keys.key_destruction(VOLUME_KEY)
            .expect_err("uncertain")
            .kind(),
        AzureErrorKind::Unauthenticated
    );
}

#[test]
fn a_profile_key_is_named_without_key_vault_and_its_destruction_only_when_certain() {
    let vault = vault();
    let keys = provider(&vault, V1);
    let requests = vault.requests();
    let binding =
        BrowserProfileKeyProvider::key_binding(&keys, "tenant-a", "workspace-a").expect("binding");
    assert_eq!(vault.requests(), requests, "naming the key asks nothing");
    assert_eq!(binding.name(), PROFILE_KEY);
    assert!(binding.exclusive());
    assert_eq!(
        binding.reference(),
        &BrowserProfileKeyProvider::resolve(&keys, "tenant-a", "workspace-a").expect("resolve")
    );
    assert!(BrowserProfileKeyProvider::key_binding(&keys, "tenant-b", "workspace-a").is_err());

    let state = || BrowserProfileKeyProvider::key_destruction(&keys, "tenant-a", "workspace-a");
    assert_eq!(state(), Ok(ProfileKeyDestruction::Present));
    vault.delete_key(PROFILE_KEY);
    assert_eq!(state(), Ok(ProfileKeyDestruction::SoftDeleted));
    // Naming the key still works once it is gone from Key Vault.
    assert!(BrowserProfileKeyProvider::key_binding(&keys, "tenant-a", "workspace-a").is_ok());
    vault.purge_key(PROFILE_KEY);
    assert_eq!(state(), Ok(ProfileKeyDestruction::Purged));
    for fault in [
        KeyVaultFault::Unavailable,
        KeyVaultFault::Unauthenticated,
        KeyVaultFault::Stall,
    ] {
        vault.set_fault(fault);
        assert!(state().is_err(), "{fault:?} is never purged");
    }

    // Two profiles bound to one key: neither binding is exclusive.
    let mut shared: serde_json::Value =
        serde_json::from_str(&catalog_json(&vault.url(), V1)).expect("json");
    shared["browser_profiles"]
        .as_array_mut()
        .expect("profiles")
        .push(serde_json::json!({
            "tenant": "tenant-a", "workspace": "workspace-b", "key": PROFILE_KEY, "key_version": V1
        }));
    let shared = KeyVaultKeyProvider::new(
        client(&vault),
        KeyCatalog::from_json(shared.to_string().as_bytes()).expect("catalog"),
    )
    .expect("provider");
    assert!(
        !BrowserProfileKeyProvider::key_binding(&shared, "tenant-a", "workspace-a")
            .expect("binding")
            .exclusive()
    );
}

#[test]
fn the_catalog_is_closed_bounded_and_keeps_profiles_off_volume_keys() {
    let vault = "https://vault.test";
    let good: serde_json::Value = serde_json::from_str(&catalog_json(vault, V1)).expect("json");
    KeyCatalog::from_json(good.to_string().as_bytes()).expect("valid");
    let mutate = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut document = good.clone();
        change(&mut document);
        KeyCatalog::from_json(document.to_string().as_bytes())
    };
    let invalid: Vec<(&str, Box<Mutation>)> = vec![
        ("version", Box::new(|d| d["version"] = 2.into())),
        ("unknown field", Box::new(|d| d["extra"] = true.into())),
        (
            "http vault",
            Box::new(|d| d["vault"] = "http://vault.test".into()),
        ),
        (
            "vault path",
            Box::new(|d| d["vault"] = "https://vault.test/keys".into()),
        ),
        (
            "no volumes",
            Box::new(|d| d["workspace_volumes"] = serde_json::json!([])),
        ),
        (
            "duplicate workspace",
            Box::new(|d| {
                let entry = d["workspace_volumes"][0].clone();
                d["workspace_volumes"]
                    .as_array_mut()
                    .expect("array")
                    .push(entry);
            }),
        ),
        (
            "profile shares the volume key",
            Box::new(|d| d["browser_profiles"][0]["key"] = VOLUME_KEY.into()),
        ),
        (
            "bad key name",
            Box::new(|d| d["workspace_volumes"][0]["key"] = "a/b".into()),
        ),
        (
            "bad version",
            Box::new(|d| d["workspace_volumes"][0]["key_version"] = "ABC".into()),
        ),
        (
            "bad tenant",
            Box::new(|d| d["workspace_volumes"][0]["tenant"] = "a b".into()),
        ),
        (
            "unknown binding field",
            Box::new(|d| d["workspace_volumes"][0]["key_id"] = "x".into()),
        ),
    ];
    for (label, change) in &invalid {
        assert!(mutate(change.as_ref()).is_err(), "{label}");
    }
    let too_many: Vec<serde_json::Value> = (0..=MAX_KEY_BINDINGS)
        .map(|index| serde_json::json!({ "tenant": "t", "workspace": format!("w{index}"), "key": "k", "key_version": V1 }))
        .collect();
    assert!(mutate(&|d| d["workspace_volumes"] = too_many.clone().into()).is_err());
    assert!(KeyCatalog::from_json(&vec![b' '; tahiti_azure::MAX_KEY_CATALOG_BYTES + 1]).is_err());

    // The provider refuses a catalog for another vault.
    let fake = FakeKeyVault::start();
    let catalog = KeyCatalog::from_json(good.to_string().as_bytes()).expect("valid");
    assert!(KeyVaultKeyProvider::new(client(&fake), catalog).is_err());
}

#[test]
fn nothing_shows_a_token() {
    let vault = vault();
    let keys = provider(&vault, V1);
    vault.set_fault(KeyVaultFault::Unauthenticated);
    let error =
        WorkspaceKeyProvider::resolve(&keys, "tenant-a", "workspace-a").expect_err("refused");
    for shown in [format!("{keys:?}"), format!("{error:?}"), error.to_string()] {
        assert!(!shown.contains(FAKE_TOKEN), "{shown}");
    }
}

#[test]
fn a_workspace_key_binding_and_destruction_come_from_the_catalog_and_vault() {
    use tahiti_workspace::KeyDestructionState;

    let vault = vault();
    let keys = provider(&vault, V1);
    let requests = vault.requests();
    let binding =
        WorkspaceKeyProvider::key_binding(&keys, "tenant-a", "workspace-a").expect("binding");
    // The binding is the catalog's: no Key Vault call, so it is known even
    // once the key is gone.
    assert_eq!(vault.requests(), requests);
    assert_eq!(binding.name(), VOLUME_KEY);
    assert!(binding.exclusive());
    assert_eq!(
        binding.reference().as_str(),
        key_reference(&vault.url(), &KeyVersion::new(VOLUME_KEY, V1).expect("key"))
    );
    assert!(WorkspaceKeyProvider::key_binding(&keys, "tenant-a", "workspace-b").is_err());

    let state = |keys: &KeyVaultKeyProvider| {
        WorkspaceKeyProvider::key_destruction(keys, "tenant-a", "workspace-a")
    };
    assert_eq!(state(&keys).expect("present"), KeyDestructionState::Present);
    vault.delete_key(VOLUME_KEY);
    assert_eq!(
        state(&keys).expect("deleted"),
        KeyDestructionState::SoftDeleted
    );
    vault.purge_key(VOLUME_KEY);
    assert_eq!(state(&keys).expect("purged"), KeyDestructionState::Purged);
    for fault in [KeyVaultFault::Unavailable, KeyVaultFault::Unauthenticated] {
        vault.set_fault(fault);
        assert!(state(&keys).is_err(), "{fault:?} is never purged");
    }
    vault.set_fault(KeyVaultFault::None);
    assert!(WorkspaceKeyProvider::key_destruction(&keys, "tenant-b", "workspace-a").is_err());
}

#[test]
fn a_key_bound_to_two_workspaces_is_not_exclusive() {
    let vault = vault();
    let mut document: serde_json::Value =
        serde_json::from_str(&catalog_json(&vault.url(), V1)).expect("catalog");
    document["workspace_volumes"]
        .as_array_mut()
        .expect("volumes")
        .push(serde_json::json!({
            "tenant": "tenant-b", "workspace": "workspace-b", "key": VOLUME_KEY, "key_version": V1
        }));
    let catalog = KeyCatalog::from_json(document.to_string().as_bytes()).expect("catalog");
    let keys = KeyVaultKeyProvider::new(client(&vault), catalog).expect("provider");
    for (tenant, workspace) in [("tenant-a", "workspace-a"), ("tenant-b", "workspace-b")] {
        assert!(
            !WorkspaceKeyProvider::key_binding(&keys, tenant, workspace)
                .expect("binding")
                .exclusive()
        );
    }
}
