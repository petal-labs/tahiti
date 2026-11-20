use std::{collections::BTreeMap, fmt};

use serde::Deserialize;
use tahiti_azure::{AzureError, KeyVersion};
use tahiti_credentials::CredentialReference;

use crate::GitHubError;

/// The largest catalog document accepted.
pub const MAX_GITHUB_CATALOG_BYTES: usize = 1 << 20;
/// The most credentials in one catalog.
pub const MAX_GITHUB_CREDENTIALS: usize = 1_000;
/// The most repositories one installation token may be narrowed to.
pub const MAX_TOKEN_REPOSITORIES: usize = 100;
const CATALOG_VERSION: u16 = 1;
const MAX_NAME_BYTES: usize = 100;

/// The installation permissions a token may request, and their levels. A
/// connector action needs exactly what it is granted; nothing else can be
/// named.
const PERMISSIONS: [&str; 4] = ["contents", "issues", "metadata", "pull_requests"];
const LEVELS: [&str; 2] = ["read", "write"];

/// One broker credential: the GitHub App installation it resolves to, the
/// Key Vault key that signs for the App, and what its tokens are narrowed
/// to.
#[derive(Clone, Eq, PartialEq)]
pub struct AppCredential {
    pub(crate) app_id: u64,
    pub(crate) installation_id: u64,
    pub(crate) key: KeyVersion,
    pub(crate) owner: String,
    pub(crate) repositories: Vec<String>,
    pub(crate) permissions: BTreeMap<String, String>,
}

impl fmt::Debug for AppCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AppCredential")
            .field("app_id", &self.app_id)
            .field("installation_id", &self.installation_id)
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogDocument {
    version: u16,
    api: String,
    vault: String,
    credentials: Vec<CredentialDocument>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialDocument {
    reference: String,
    app_id: u64,
    installation_id: u64,
    key: String,
    key_version: String,
    owner: String,
    repositories: Vec<String>,
    permissions: BTreeMap<String, String>,
}

/// Which GitHub App installation each broker credential reference
/// resolves to.
#[derive(Clone)]
pub struct GitHubCatalog {
    api: String,
    vault: String,
    credentials: BTreeMap<String, AppCredential>,
}

impl GitHubCatalog {
    /// Parses a catalog: version 1, the GitHub API origin, the Key Vault
    /// origin, and up to [`MAX_GITHUB_CREDENTIALS`] credentials. Each names
    /// its `conn_` reference, App and installation IDs, signing key at a
    /// pinned version, owner, 1 to [`MAX_TOKEN_REPOSITORIES`] repositories,
    /// and 1 or more permissions.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for an oversized, malformed, unknown,
    /// duplicated, or empty entry.
    pub fn from_json(document: &[u8]) -> Result<Self, GitHubError> {
        if document.len() > MAX_GITHUB_CATALOG_BYTES {
            return Err(GitHubError::configuration());
        }
        let parsed: CatalogDocument = serde_json::from_slice(document).map_err(invalid)?;
        let api = https_origin(&parsed.api)?;
        let vault = https_origin(&parsed.vault)?;
        if parsed.version != CATALOG_VERSION
            || parsed.credentials.is_empty()
            || parsed.credentials.len() > MAX_GITHUB_CREDENTIALS
        {
            return Err(GitHubError::configuration());
        }
        let mut credentials = BTreeMap::new();
        for credential in parsed.credentials {
            CredentialReference::new(&credential.reference).map_err(invalid)?;
            let entry = AppCredential {
                app_id: positive(credential.app_id)?,
                installation_id: positive(credential.installation_id)?,
                key: KeyVersion::new(&credential.key, &credential.key_version)
                    .map_err(|_error: AzureError| GitHubError::configuration())?,
                owner: name(&credential.owner)?,
                repositories: repositories(credential.repositories)?,
                permissions: permissions(credential.permissions)?,
            };
            if credentials.insert(credential.reference, entry).is_some() {
                return Err(GitHubError::configuration());
            }
        }
        Ok(Self {
            api,
            vault,
            credentials,
        })
    }

    /// The GitHub API origin.
    #[must_use]
    pub fn api(&self) -> &str {
        &self.api
    }

    /// The Key Vault origin every signing key is in.
    #[must_use]
    pub fn vault(&self) -> &str {
        &self.vault
    }

    pub(crate) fn credential(&self, reference: &str) -> Option<&AppCredential> {
        self.credentials.get(reference)
    }
}

impl fmt::Debug for GitHubCatalog {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GitHubCatalog")
            .field("api", &self.api)
            .field("credentials", &self.credentials.len())
            .finish_non_exhaustive()
    }
}

/// An HTTPS origin, normalized to `https://host[:port]`.
pub(crate) fn https_origin(url: &str) -> Result<String, GitHubError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(GitHubError::configuration)?;
    let host = rest.strip_suffix('/').unwrap_or(rest);
    let valid = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-.:[]".contains(&byte));
    if valid {
        Ok(format!("https://{host}"))
    } else {
        Err(GitHubError::configuration())
    }
}

fn invalid<E>(_error: E) -> GitHubError {
    GitHubError::configuration()
}

fn positive(value: u64) -> Result<u64, GitHubError> {
    if value == 0 {
        Err(GitHubError::configuration())
    } else {
        Ok(value)
    }
}

/// A GitHub owner or repository name: 1 to 100 letters, digits, `-`, `_`,
/// and `.`, not `.` or `..`.
pub(crate) fn name(value: &str) -> Result<String, GitHubError> {
    let valid = !value.is_empty()
        && value.len() <= MAX_NAME_BYTES
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte));
    if valid {
        Ok(value.to_owned())
    } else {
        Err(GitHubError::configuration())
    }
}

fn repositories(values: Vec<String>) -> Result<Vec<String>, GitHubError> {
    if values.is_empty() || values.len() > MAX_TOKEN_REPOSITORIES {
        return Err(GitHubError::configuration());
    }
    let mut repositories = Vec::with_capacity(values.len());
    for value in values {
        let value = name(&value)?;
        if repositories.contains(&value) {
            return Err(GitHubError::configuration());
        }
        repositories.push(value);
    }
    Ok(repositories)
}

fn permissions(values: BTreeMap<String, String>) -> Result<BTreeMap<String, String>, GitHubError> {
    let valid = !values.is_empty()
        && values.iter().all(|(permission, level)| {
            PERMISSIONS.contains(&permission.as_str()) && LEVELS.contains(&level.as_str())
        });
    if valid {
        Ok(values)
    } else {
        Err(GitHubError::configuration())
    }
}
