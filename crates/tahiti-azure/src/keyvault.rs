use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{
    Method, Request, StatusCode,
    header::{AUTHORIZATION, CONTENT_TYPE, HOST},
};
use http_body_util::Full;
use rustls_pki_types::CertificateDer;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tahiti_browser::{
    BrowserProfileKeyProvider, BrowserProfileKeyReference, ProfileKeyBinding,
    ProfileKeyDestruction, ProfileKeyError,
};
use tahiti_workspace::{
    KeyDestructionState, KeyProviderError, KeyReference, WorkspaceKeyBinding, WorkspaceKeyProvider,
};

use crate::{
    AzureError, AzureErrorKind, TokenSource, blocking::BlockingRuntime, endpoint::Origin, https,
};

/// The scope of a token for Azure Key Vault.
pub const KEY_VAULT_SCOPE: &str = "https://vault.azure.net/.default";
/// The Key Vault REST version every request names.
pub const KEY_VAULT_API_VERSION: &str = "7.4";
/// The deadline of one Key Vault call, token included.
pub const KEY_VAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// The largest catalog document accepted.
pub const MAX_KEY_CATALOG_BYTES: usize = 4 << 20;
/// The most bindings in each section of a catalog.
pub const MAX_KEY_BINDINGS: usize = 10_000;
const MAX_KEY_RESPONSE_BYTES: usize = 65_536;
const MAX_KEY_NAME_BYTES: usize = 127;
const MAX_SCOPE_PART_BYTES: usize = 128;
const KEY_CATALOG_VERSION: u16 = 1;

/// One Key Vault key at a pinned version.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct KeyVersion {
    name: String,
    version: String,
}

impl KeyVersion {
    /// # Errors
    ///
    /// Returns a configuration error unless `name` is 1 to 127 letters,
    /// digits, and hyphens, and `version` is 32 lowercase hex characters, as
    /// Key Vault assigns them.
    pub fn new(name: &str, version: &str) -> Result<Self, AzureError> {
        let name_valid = !name.is_empty()
            && name.len() <= MAX_KEY_NAME_BYTES
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
        let version_valid = version.len() == 32
            && version
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if name_valid && version_valid {
            Ok(Self {
                name: name.to_owned(),
                version: version.to_owned(),
            })
        } else {
            Err(AzureError::configuration())
        }
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }
}

impl fmt::Debug for KeyVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyVersion")
            .field("name", &self.name)
            .field("version", &self.version)
            .finish()
    }
}

/// Where a key stands in its lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyDestruction {
    /// The key still exists, enabled or not.
    Present,
    /// The key is deleted but recoverable until it is purged.
    SoftDeleted,
    /// The key is gone: neither the key nor a deleted key of its name exists.
    Purged,
}

/// A Key Vault reached over TLS 1.3 with bearer tokens for
/// [`KEY_VAULT_SCOPE`]. It reads key attributes only, never key material.
#[derive(Clone)]
pub struct KeyVaultClient {
    origin: Origin,
    tls: Arc<rustls::ClientConfig>,
    tokens: Arc<dyn TokenSource>,
    timeout: Duration,
}

impl KeyVaultClient {
    /// A vault at `vault_url`, an `https://` origin such as
    /// `https://name.vault.azure.net`, trusting only `roots`.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for a non-HTTPS origin or no usable
    /// root.
    pub fn new(
        vault_url: &str,
        roots: &[CertificateDer<'static>],
        tokens: Arc<dyn TokenSource>,
    ) -> Result<Self, AzureError> {
        Ok(Self {
            origin: Origin::parse(vault_url)?,
            tls: https::tls_config(roots)?,
            tokens,
            timeout: KEY_VAULT_TIMEOUT,
        })
    }

    /// Replaces the per-call deadline.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The vault's origin, as every key ID it issues begins.
    #[must_use]
    pub fn vault(&self) -> String {
        format!("https://{}", self.origin.authority)
    }

    /// Verifies that `key` exists at its pinned version, is enabled, is
    /// inside its validity window at `now_unix_s`, and is an RSA key that
    /// can wrap and unwrap: what a disk encryption key must be.
    ///
    /// # Errors
    ///
    /// Returns `Unavailable` for a key that fails any of those checks, has
    /// been deleted, or names another key; `Unauthenticated` when the
    /// credential is refused; and `Malformed` or `TooLarge` for an answer
    /// outside the protocol.
    pub async fn verify_key(&self, key: &KeyVersion, now_unix_s: u64) -> Result<(), AzureError> {
        let path = format!("/keys/{}/{}", key.name, key.version);
        let (status, body) = self.get(&path).await?;
        match status {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => return Err(AzureError::unavailable()),
            status => return Err(refusal(status)),
        }
        let bundle: KeyBundle =
            serde_json::from_slice(&body).map_err(|_error| AzureError::malformed())?;
        let expected = format!("{}{path}", self.vault());
        let attributes = &bundle.attributes;
        let usable = bundle.key.kid == expected
            && matches!(bundle.key.kty.as_str(), "RSA" | "RSA-HSM")
            && ["wrapKey", "unwrapKey"]
                .iter()
                .all(|operation| bundle.key.key_ops.iter().any(|held| held == operation))
            && attributes.enabled
            && attributes.nbf.is_none_or(|nbf| nbf <= now_unix_s)
            && attributes.exp.is_none_or(|exp| now_unix_s < exp);
        usable.then_some(()).ok_or_else(AzureError::unavailable)
    }

    /// Reports whether the key named `name` is present, soft-deleted, or
    /// purged. Only `Purged` means its material is unrecoverable.
    ///
    /// # Errors
    ///
    /// Returns `Unauthenticated` when the credential is refused, and
    /// `Unavailable` for any other failure: an uncertain answer is never
    /// reported as destroyed.
    pub async fn key_destruction(&self, name: &str) -> Result<KeyDestruction, AzureError> {
        KeyVersion::new(name, "00000000000000000000000000000000")?;
        match self.get(&format!("/keys/{name}")).await?.0 {
            StatusCode::OK => return Ok(KeyDestruction::Present),
            StatusCode::NOT_FOUND => {}
            status => return Err(refusal(status)),
        }
        match self.get(&format!("/deletedkeys/{name}")).await?.0 {
            StatusCode::OK => Ok(KeyDestruction::SoftDeleted),
            StatusCode::NOT_FOUND => Ok(KeyDestruction::Purged),
            status => Err(refusal(status)),
        }
    }

    /// Signs a SHA-256 `digest` with `key` using `RS256`. The private key
    /// never leaves Key Vault, and the answer must name the pinned version.
    ///
    /// # Errors
    ///
    /// Returns `Unauthenticated` when the credential is refused, `Malformed`
    /// for an answer that names another key or is not a bounded signature,
    /// and `Unavailable` for every other failure.
    pub async fn sign_rs256(
        &self,
        key: &KeyVersion,
        digest: &[u8; 32],
    ) -> Result<Vec<u8>, AzureError> {
        let path = format!("/keys/{}/{}/sign", key.name, key.version);
        let body = serde_json::json!({ "alg": "RS256", "value": URL_SAFE_NO_PAD.encode(digest) });
        let (status, answer) = self
            .call(Method::POST, &path, Bytes::from(body.to_string()))
            .await?;
        match status {
            StatusCode::OK => {}
            status => return Err(refusal(status)),
        }
        let signed: SignResult =
            serde_json::from_slice(&answer).map_err(|_error| AzureError::malformed())?;
        let expected = format!("{}/keys/{}/{}", self.vault(), key.name, key.version);
        let signature = URL_SAFE_NO_PAD
            .decode(signed.value.as_bytes())
            .map_err(|_error| AzureError::malformed())?;
        if signed.kid != expected || !(256..=1_024).contains(&signature.len()) {
            return Err(AzureError::malformed());
        }
        Ok(signature)
    }

    async fn get(&self, path: &str) -> Result<(StatusCode, Bytes), AzureError> {
        self.call(Method::GET, path, Bytes::new()).await
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Bytes,
    ) -> Result<(StatusCode, Bytes), AzureError> {
        let token = tokio::time::timeout(self.timeout, self.tokens.token())
            .await
            .map_err(|_elapsed| AzureError::of(AzureErrorKind::Timeout))??;
        let mut builder = Request::builder()
            .method(method.clone())
            .uri(format!("{path}?api-version={KEY_VAULT_API_VERSION}"))
            .header(HOST, self.origin.authority.as_str())
            .header(AUTHORIZATION, token.authorization()?);
        if method == Method::POST {
            builder = builder.header(CONTENT_TYPE, "application/json");
        }
        let request = builder
            .body(Full::new(body))
            .map_err(|_error| AzureError::configuration())?;
        let (parts, body) = https::exchange(
            &self.origin,
            &self.tls,
            request,
            MAX_KEY_RESPONSE_BYTES,
            self.timeout,
        )
        .await?;
        Ok((parts.status, body))
    }
}

impl fmt::Debug for KeyVaultClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyVaultClient")
            .field("vault", &self.origin.authority)
            .finish_non_exhaustive()
    }
}

fn refusal(status: StatusCode) -> AzureError {
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            AzureError::of(AzureErrorKind::Unauthenticated)
        }
        _other => AzureError::unavailable(),
    }
}

#[derive(Deserialize)]
struct SignResult {
    kid: String,
    value: String,
}

#[derive(Deserialize)]
struct KeyBundle {
    key: JsonWebKey,
    attributes: KeyAttributes,
}

/// Only the fields checked. The public key itself is ignored.
#[derive(Deserialize)]
struct JsonWebKey {
    kid: String,
    kty: String,
    #[serde(default)]
    key_ops: Vec<String>,
}

#[derive(Deserialize)]
struct KeyAttributes {
    enabled: bool,
    nbf: Option<u64>,
    exp: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogDocument {
    version: u16,
    vault: String,
    workspace_volumes: Vec<BindingDocument>,
    browser_profiles: Vec<BindingDocument>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingDocument {
    tenant: String,
    workspace: String,
    key: String,
    key_version: String,
}

/// Which keys back which workspace's volume and browser profile.
#[derive(Clone)]
pub struct KeyCatalog {
    vault: String,
    workspace_volumes: BTreeMap<(String, String), KeyVersion>,
    browser_profiles: BTreeMap<(String, String), KeyVersion>,
}

impl KeyCatalog {
    /// Parses a catalog document: version 1, one vault origin, and up to
    /// [`MAX_KEY_BINDINGS`] bindings in each section. A workspace appears at
    /// most once per section. No key backs both a volume and a profile
    /// (ADR-032).
    ///
    /// # Errors
    ///
    /// Returns a configuration error for an oversized, malformed, unknown,
    /// duplicated, or overlapping entry, or an empty `workspace_volumes`.
    pub fn from_json(document: &[u8]) -> Result<Self, AzureError> {
        if document.len() > MAX_KEY_CATALOG_BYTES {
            return Err(AzureError::configuration());
        }
        let parsed: CatalogDocument =
            serde_json::from_slice(document).map_err(|_error| AzureError::configuration())?;
        let origin = Origin::parse(&parsed.vault)?;
        if parsed.version != KEY_CATALOG_VERSION || parsed.workspace_volumes.is_empty() {
            return Err(AzureError::configuration());
        }
        let workspace_volumes = section(parsed.workspace_volumes)?;
        let browser_profiles = section(parsed.browser_profiles)?;
        let volume_keys: BTreeSet<&KeyVersion> = workspace_volumes.values().collect();
        if browser_profiles
            .values()
            .any(|key| volume_keys.iter().any(|volume| volume.name == key.name))
        {
            return Err(AzureError::configuration());
        }
        Ok(Self {
            vault: format!("https://{}", origin.authority),
            workspace_volumes,
            browser_profiles,
        })
    }

    /// The vault origin every key is in.
    #[must_use]
    pub fn vault(&self) -> &str {
        &self.vault
    }
}

impl fmt::Debug for KeyCatalog {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyCatalog")
            .field("workspace_volumes", &self.workspace_volumes.len())
            .field("browser_profiles", &self.browser_profiles.len())
            .finish_non_exhaustive()
    }
}

fn section(
    bindings: Vec<BindingDocument>,
) -> Result<BTreeMap<(String, String), KeyVersion>, AzureError> {
    if bindings.len() > MAX_KEY_BINDINGS {
        return Err(AzureError::configuration());
    }
    let mut section = BTreeMap::new();
    for binding in bindings {
        if !scope_part(&binding.tenant) || !scope_part(&binding.workspace) {
            return Err(AzureError::configuration());
        }
        let key = KeyVersion::new(&binding.key, &binding.key_version)?;
        if section
            .insert((binding.tenant, binding.workspace), key)
            .is_some()
        {
            return Err(AzureError::configuration());
        }
    }
    Ok(section)
}

fn scope_part(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SCOPE_PART_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// The opaque reference for a key at its pinned version. It is a digest of
/// the full key ID, so a new key version is a new reference: rotation makes
/// an existing volume ineligible until an audited re-encryption (ADR-028).
#[must_use]
pub fn key_reference(vault: &str, key: &KeyVersion) -> String {
    let mut digest = Sha256::new();
    digest.update(b"tahiti-key-reference-v1\0");
    digest.update(format!("{vault}/keys/{}/{}", key.name, key.version).as_bytes());
    let digest = digest.finalize();
    let hex = digest[..16].iter().fold(String::new(), |mut text, byte| {
        use std::fmt::Write as _;
        let _written = write!(text, "{byte:02x}");
        text
    });
    format!("keyref_kv_{hex}")
}

/// Resolves workspace and profile keys from a [`KeyCatalog`], verifying
/// each one in Key Vault on every call. The trait is synchronous, so calls
/// run on a runtime the provider owns.
pub struct KeyVaultKeyProvider {
    client: KeyVaultClient,
    catalog: KeyCatalog,
    runtime: BlockingRuntime,
}

impl KeyVaultKeyProvider {
    /// # Errors
    ///
    /// Returns a configuration error when the catalog names another vault
    /// than `client`, or the provider's runtime cannot start.
    pub fn new(client: KeyVaultClient, catalog: KeyCatalog) -> Result<Self, AzureError> {
        if client.vault() != catalog.vault {
            return Err(AzureError::configuration());
        }
        Ok(Self {
            client,
            catalog,
            runtime: BlockingRuntime::new("tahiti-azure-keys")?,
        })
    }

    fn resolve_in(
        &self,
        section: &BTreeMap<(String, String), KeyVersion>,
        tenant: &str,
        workspace: &str,
    ) -> Result<String, AzureError> {
        let key = section
            .get(&(tenant.to_owned(), workspace.to_owned()))
            .ok_or_else(AzureError::unavailable)?
            .clone();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_error| AzureError::unavailable())?
            .as_secs();
        let client = self.client.clone();
        let verified = key.clone();
        self.runtime
            .run(async move { client.verify_key(&verified, now).await })?;
        Ok(key_reference(&self.catalog.vault, &key))
    }

    /// Reports the destruction state of `key` in this provider's vault.
    ///
    /// # Errors
    ///
    /// See [`KeyVaultClient::key_destruction`].
    pub fn key_destruction(&self, key: &str) -> Result<KeyDestruction, AzureError> {
        let (client, key) = (self.client.clone(), key.to_owned());
        self.runtime
            .run(async move { client.key_destruction(&key).await })
    }
}

impl KeyVaultKeyProvider {
    fn volume_key(&self, tenant: &str, workspace: &str) -> Result<&KeyVersion, KeyProviderError> {
        self.catalog
            .workspace_volumes
            .get(&(tenant.to_owned(), workspace.to_owned()))
            .ok_or(KeyProviderError)
    }
}

impl KeyVaultKeyProvider {
    fn profile_key(&self, tenant: &str, workspace: &str) -> Result<&KeyVersion, ProfileKeyError> {
        self.catalog
            .browser_profiles
            .get(&(tenant.to_owned(), workspace.to_owned()))
            .ok_or(ProfileKeyError)
    }
}

impl WorkspaceKeyProvider for KeyVaultKeyProvider {
    fn resolve(&self, tenant: &str, workspace: &str) -> Result<KeyReference, KeyProviderError> {
        let reference = self
            .resolve_in(&self.catalog.workspace_volumes, tenant, workspace)
            .map_err(|_error| KeyProviderError)?;
        KeyReference::new(reference).map_err(|_error| KeyProviderError)
    }

    /// The catalog's binding, without asking Key Vault. Deleting a key
    /// deletes every version of its name, so it is exclusive only when no
    /// other workspace's volume names it at any version.
    fn key_binding(
        &self,
        tenant: &str,
        workspace: &str,
    ) -> Result<WorkspaceKeyBinding, KeyProviderError> {
        let key = self.volume_key(tenant, workspace)?;
        let reference = KeyReference::new(key_reference(&self.catalog.vault, key))
            .map_err(|_error| KeyProviderError)?;
        let users = self
            .catalog
            .workspace_volumes
            .values()
            .filter(|other| other.name == key.name)
            .count();
        Ok(WorkspaceKeyBinding::new(reference, key.name(), users == 1))
    }

    fn key_destruction(
        &self,
        tenant: &str,
        workspace: &str,
    ) -> Result<KeyDestructionState, KeyProviderError> {
        let name = self.volume_key(tenant, workspace)?.name().to_owned();
        match Self::key_destruction(self, &name) {
            Ok(KeyDestruction::Present) => Ok(KeyDestructionState::Present),
            Ok(KeyDestruction::SoftDeleted) => Ok(KeyDestructionState::SoftDeleted),
            Ok(KeyDestruction::Purged) => Ok(KeyDestructionState::Purged),
            Err(_error) => Err(KeyProviderError),
        }
    }
}

impl BrowserProfileKeyProvider for KeyVaultKeyProvider {
    fn resolve(
        &self,
        tenant: &str,
        workspace: &str,
    ) -> Result<BrowserProfileKeyReference, ProfileKeyError> {
        let reference = self
            .resolve_in(&self.catalog.browser_profiles, tenant, workspace)
            .map_err(|_error| ProfileKeyError)?;
        BrowserProfileKeyReference::new(reference).map_err(|_error| ProfileKeyError)
    }

    /// The catalog's binding, without asking Key Vault. No volume shares a
    /// profile's key (ADR-032), so it is exclusive when no other profile
    /// names it at any version.
    fn key_binding(
        &self,
        tenant: &str,
        workspace: &str,
    ) -> Result<ProfileKeyBinding, ProfileKeyError> {
        let key = self.profile_key(tenant, workspace)?;
        let reference = BrowserProfileKeyReference::new(key_reference(&self.catalog.vault, key))
            .map_err(|_error| ProfileKeyError)?;
        let users = self
            .catalog
            .browser_profiles
            .values()
            .filter(|other| other.name == key.name)
            .count();
        Ok(ProfileKeyBinding::new(reference, key.name(), users == 1))
    }

    fn key_destruction(
        &self,
        tenant: &str,
        workspace: &str,
    ) -> Result<ProfileKeyDestruction, ProfileKeyError> {
        let name = self.profile_key(tenant, workspace)?.name().to_owned();
        match Self::key_destruction(self, &name) {
            Ok(KeyDestruction::Present) => Ok(ProfileKeyDestruction::Present),
            Ok(KeyDestruction::SoftDeleted) => Ok(ProfileKeyDestruction::SoftDeleted),
            Ok(KeyDestruction::Purged) => Ok(ProfileKeyDestruction::Purged),
            Err(_error) => Err(ProfileKeyError),
        }
    }
}

impl fmt::Debug for KeyVaultKeyProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyVaultKeyProvider")
            .field("client", &self.client)
            .field("catalog", &self.catalog)
            .finish_non_exhaustive()
    }
}
