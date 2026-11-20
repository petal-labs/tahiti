//! The service's trusted configuration: one closed, bounded JSON document.
//!
//! Every security setting is required and has no default. A document that
//! is oversized, malformed, has an unknown field, or leaves a setting out or
//! out of bounds is refused, and the service does not start.

use std::{
    collections::HashSet,
    fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;
use tahiti_auth::IdentityBinding;
use tahiti_manager::MAX_LEASE_DURATION_MS;

pub const CONFIG_VERSION: u16 = 1;
/// The largest configuration document read.
pub const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;
/// The most workload identities one service binds (ADR-003).
pub const MAX_IDENTITIES: usize = 10_000;
/// The shortest lease the service grants.
pub const MIN_LEASE_DURATION_MS: u64 = 1_000;
pub const MIN_RECONCILE_INTERVAL_MS: u64 = 100;
pub const MAX_RECONCILE_INTERVAL_MS: u64 = 60_000;
const MAX_PATH_BYTES: usize = 1_024;

/// A refused configuration. It never names the field or value that failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigError;

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("service configuration is invalid")
    }
}

impl std::error::Error for ConfigError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u16,
    listen: SocketAddr,
    tls: TlsDocument,
    identities: Vec<IdentityDocument>,
    leases: LeasesDocument,
    reconcile: ReconcileDocument,
    state: StateDocument,
    audit: AuditDocument,
    kubernetes: KubernetesDocument,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsDocument {
    certificate_chain: PathBuf,
    private_key: PathBuf,
    client_ca: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityDocument {
    principal: String,
    tenant: String,
    workspace: String,
    run: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeasesDocument {
    duration_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReconcileDocument {
    interval_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StateDocument {
    path: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditDocument {
    control: PathBuf,
    lifecycle: PathBuf,
    exec: PathBuf,
    runtime: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KubernetesDocument {
    namespace: String,
}

/// Where the service's TLS material is. The client CA is mandatory: every
/// caller authenticates with mutual TLS.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsPaths {
    pub certificate_chain: PathBuf,
    pub private_key: PathBuf,
    pub client_ca: PathBuf,
}

/// Where each append-only audit stream is written.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditPaths {
    pub control: PathBuf,
    pub lifecycle: PathBuf,
    pub exec: PathBuf,
    pub runtime: PathBuf,
}

/// A validated configuration.
pub struct ServiceConfig {
    listen: SocketAddr,
    tls: TlsPaths,
    identities: Vec<IdentityBinding>,
    lease_duration_ms: u64,
    reconcile_interval: Duration,
    state_path: PathBuf,
    audit: AuditPaths,
    namespace: String,
}

impl fmt::Debug for ServiceConfig {
    /// Shows no identity binding or path.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ServiceConfig { redacted: true }")
    }
}

impl ServiceConfig {
    /// Reads and validates the document at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when the file is unreadable or invalid.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        use std::io::Read as _;
        let file = std::fs::File::open(path).map_err(|_error| ConfigError)?;
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_error| ConfigError)?;
        Self::from_json(&bytes)
    }

    /// Validates one configuration document.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] for an oversized, malformed, unknown-field,
    /// incomplete, or out-of-bounds document.
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError);
        }
        let document: Document = serde_json::from_slice(bytes).map_err(|_error| ConfigError)?;
        if document.version != CONFIG_VERSION {
            return Err(ConfigError);
        }
        let tls = TlsPaths {
            certificate_chain: absolute(document.tls.certificate_chain)?,
            private_key: absolute(document.tls.private_key)?,
            client_ca: absolute(document.tls.client_ca)?,
        };
        let audit = AuditPaths {
            control: absolute(document.audit.control)?,
            lifecycle: absolute(document.audit.lifecycle)?,
            exec: absolute(document.audit.exec)?,
            runtime: absolute(document.audit.runtime)?,
        };
        let state_path = absolute(document.state.path)?;
        let mut files: Vec<&PathBuf> = vec![
            &state_path,
            &audit.control,
            &audit.lifecycle,
            &audit.exec,
            &audit.runtime,
        ];
        files.sort();
        files.dedup();
        if files.len() != 5 {
            // Two streams sharing one file would interleave or overwrite.
            return Err(ConfigError);
        }
        let duration = document.leases.duration_ms;
        if !(MIN_LEASE_DURATION_MS..=MAX_LEASE_DURATION_MS).contains(&duration) {
            return Err(ConfigError);
        }
        let interval = document.reconcile.interval_ms;
        if !(MIN_RECONCILE_INTERVAL_MS..=MAX_RECONCILE_INTERVAL_MS).contains(&interval) {
            return Err(ConfigError);
        }
        Ok(Self {
            listen: document.listen,
            tls,
            identities: identities(document.identities)?,
            lease_duration_ms: duration,
            reconcile_interval: Duration::from_millis(interval),
            state_path,
            audit,
            namespace: namespace(document.kubernetes.namespace)?,
        })
    }

    #[must_use]
    pub const fn listen(&self) -> SocketAddr {
        self.listen
    }

    #[must_use]
    pub const fn tls(&self) -> &TlsPaths {
        &self.tls
    }

    #[must_use]
    pub fn identities(&self) -> &[IdentityBinding] {
        &self.identities
    }

    /// Moves the identity bindings out, for building the identity policy.
    #[must_use]
    pub fn take_identities(&mut self) -> Vec<IdentityBinding> {
        std::mem::take(&mut self.identities)
    }

    /// How long every granted or renewed lease lasts.
    #[must_use]
    pub const fn lease_duration_ms(&self) -> u64 {
        self.lease_duration_ms
    }

    #[must_use]
    pub const fn reconcile_interval(&self) -> Duration {
        self.reconcile_interval
    }

    #[must_use]
    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    #[must_use]
    pub const fn audit(&self) -> &AuditPaths {
        &self.audit
    }

    /// The namespace sandboxes are created in.
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }
}

fn absolute(path: PathBuf) -> Result<PathBuf, ConfigError> {
    let text = path.to_str().ok_or(ConfigError)?;
    let normal = path
        .components()
        .skip(1)
        .all(|component| matches!(component, std::path::Component::Normal(_)));
    if !path.is_absolute() || text.len() > MAX_PATH_BYTES || !normal || text.ends_with('/') {
        return Err(ConfigError);
    }
    Ok(path)
}

fn identities(documents: Vec<IdentityDocument>) -> Result<Vec<IdentityBinding>, ConfigError> {
    if documents.is_empty() || documents.len() > MAX_IDENTITIES {
        return Err(ConfigError);
    }
    let mut principals = HashSet::new();
    documents
        .into_iter()
        .map(|document| {
            if !principals.insert(document.principal.clone()) {
                return Err(ConfigError);
            }
            IdentityBinding::new(
                &document.principal,
                &document.tenant,
                &document.workspace,
                &document.run,
            )
            .map_err(|_error| ConfigError)
        })
        .collect()
}

fn namespace(value: String) -> Result<String, ConfigError> {
    tahiti_driver_k8s::KubernetesDriverConfig::new(value.clone()).map_err(|_error| ConfigError)?;
    Ok(value)
}
