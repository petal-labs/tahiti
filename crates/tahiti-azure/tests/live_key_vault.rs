//! The Key Vault key provider against a real vault.
//!
//! Ignored by default. Run it with `--ignored` and these variables:
//! - `TAHITI_LIVE_VAULT_URL`: the vault origin, such as
//!   `https://name.vault.azure.net`;
//! - `TAHITI_LIVE_BLOB_ROOTS`: a PEM bundle holding the vault's root CA;
//! - `TAHITI_LIVE_VAULT_TOKEN_FILE`: a file holding a token for
//!   `https://vault.azure.net`;
//! - `TAHITI_LIVE_KEYS`: a JSON object naming keys the operator prepared:
//!   `usable` and `profile` (enabled RSA keys allowing wrapKey and
//!   unwrapKey), `disabled`, `elliptic` (an EC key), and `expired`, each
//!   `{"name", "version"}`; `deleted` and `purged`, each a key name.

use std::{sync::Arc, time::Duration};

use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use tahiti_azure::{
    AccessToken, KeyCatalog, KeyDestruction, KeyVaultClient, KeyVaultKeyProvider, TokenFuture,
    TokenSource,
};
use tahiti_browser::BrowserProfileKeyProvider;
use tahiti_workspace::WorkspaceKeyProvider;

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

fn client() -> KeyVaultClient {
    let roots: Vec<_> = CertificateDer::pem_file_iter(env("TAHITI_LIVE_BLOB_ROOTS"))
        .expect("roots")
        .filter_map(Result::ok)
        .filter(|root| rustls::RootCertStore::empty().add(root.clone()).is_ok())
        .collect();
    let token = std::fs::read_to_string(env("TAHITI_LIVE_VAULT_TOKEN_FILE")).expect("token");
    KeyVaultClient::new(
        &env("TAHITI_LIVE_VAULT_URL"),
        &roots,
        Arc::new(FileToken(AccessToken::new(token.trim()).expect("token"))),
    )
    .expect("client")
    .with_timeout(Duration::from_secs(30))
}

fn keys() -> serde_json::Value {
    serde_json::from_str(&env("TAHITI_LIVE_KEYS")).expect("TAHITI_LIVE_KEYS")
}

/// A provider whose only workspace volume key is `volume` and only profile
/// key is `profile`.
fn provider(volume: &serde_json::Value) -> KeyVaultKeyProvider {
    let keys = keys();
    let binding = |key: &serde_json::Value| {
        serde_json::json!({
            "tenant": "tenant-a",
            "workspace": "workspace-a",
            "key": key["name"],
            "key_version": key["version"],
        })
    };
    let document = serde_json::json!({
        "version": 1,
        "vault": env("TAHITI_LIVE_VAULT_URL"),
        "workspace_volumes": [binding(volume)],
        "browser_profiles": [binding(&keys["profile"])],
    });
    let catalog = KeyCatalog::from_json(document.to_string().as_bytes()).expect("catalog");
    KeyVaultKeyProvider::new(client(), catalog).expect("provider")
}

#[test]
#[ignore = "needs a Key Vault; see the module documentation"]
fn key_vault_keys_resolve_only_when_usable() {
    let keys = keys();
    let usable = provider(&keys["usable"]);
    let reference =
        WorkspaceKeyProvider::resolve(&usable, "tenant-a", "workspace-a").expect("usable key");
    assert!(reference.as_str().starts_with("keyref_kv_"));
    BrowserProfileKeyProvider::resolve(&usable, "tenant-a", "workspace-a").expect("profile key");

    for label in ["disabled", "elliptic", "expired"] {
        assert!(
            WorkspaceKeyProvider::resolve(&provider(&keys[label]), "tenant-a", "workspace-a")
                .is_err(),
            "{label}"
        );
    }
    let mut unknown = keys["usable"].clone();
    unknown["version"] = "0123456789abcdef0123456789abcdef".into();
    assert!(
        WorkspaceKeyProvider::resolve(&provider(&unknown), "tenant-a", "workspace-a").is_err(),
        "an unknown version"
    );

    let name = |label: &str| keys[label].as_str().expect("name").to_owned();
    let usable_name = keys["usable"]["name"].as_str().expect("name");
    assert_eq!(
        usable.key_destruction(usable_name).expect("state"),
        KeyDestruction::Present
    );
    assert_eq!(
        usable.key_destruction(&name("deleted")).expect("state"),
        KeyDestruction::SoftDeleted
    );
    assert_eq!(
        usable.key_destruction(&name("purged")).expect("state"),
        KeyDestruction::Purged
    );
}
