//! The service's trusted configuration: one closed, bounded JSON document.
//!
//! Every security setting is required and has no default. A document that
//! is oversized, malformed, has an unknown field, or leaves a setting out or
//! out of bounds is refused, and the service does not start.

use std::{
    collections::HashSet,
    fmt,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;
use tahiti_auth::IdentityBinding;
use tahiti_egress::{AllowRule, MAX_RULES};
use tahiti_manager::MAX_LEASE_DURATION_MS;

use crate::operator::{MAX_OPERATORS, OperatorBinding};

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
/// The most egress rules one identity binding carries (ADR-059).
pub const MAX_EGRESS_RULES_PER_IDENTITY: usize = 32;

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
    #[serde(default)]
    workspace_volumes: Option<WorkspaceVolumesDocument>,
    #[serde(default)]
    egress: Option<EgressDocument>,
    #[serde(default)]
    operators: Option<OperatorsDocument>,
    #[serde(default)]
    browser_profiles: Option<BrowserProfilesDocument>,
}

/// The browser profile store (#190): a dedicated, broker-only, encrypted
/// mount. Its keys come from the workspace volumes' key catalog.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowserProfilesDocument {
    root: PathBuf,
}

/// The operators (#145): their own audit stream, and each operator's
/// principal and the tenants it manages.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorsDocument {
    audit: PathBuf,
    identities: Vec<OperatorDocument>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorDocument {
    principal: String,
    tenants: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EgressDocument {
    listen: SocketAddr,
    roots: PathBuf,
    audit: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EgressRuleDocument {
    host: String,
    ports: Vec<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceVolumesDocument {
    disk_catalog: PathBuf,
    key_catalog: PathBuf,
    record_key: PathBuf,
    roots: PathBuf,
    audit: PathBuf,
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
    /// The destinations this identity's sandboxes may reach through the
    /// egress proxy, when they ask for `network.egress`.
    #[serde(default)]
    egress: Vec<EgressRuleDocument>,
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
    #[serde(default)]
    anchor: Option<StateAnchorDocument>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StateAnchorDocument {
    account_url: String,
    container: String,
    blob: String,
    roots: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditDocument {
    control: PathBuf,
    lifecycle: PathBuf,
    exec: PathBuf,
    files: PathBuf,
    runtime: PathBuf,
    reference_key: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KubernetesDocument {
    namespace: String,
}

/// Where the persistent workspace volumes' configuration is (ADR-057): the
/// Azure Disk catalog, the Key Vault key catalog, the record key, the roots
/// trusted for Key Vault and Entra, and the volume audit stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspaceVolumePaths {
    pub disk_catalog: PathBuf,
    pub key_catalog: PathBuf,
    pub record_key: PathBuf,
    pub roots: PathBuf,
    pub audit: PathBuf,
}

/// Where the browser profile store is (#190).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserProfilePaths {
    /// The store's root: a dedicated, broker-only, encrypted mount.
    pub root: PathBuf,
}

/// Where the lease state's rollback anchor is (#146): one blob in an Azure
/// Storage container, outside the state's volume, and the roots trusted for
/// Azure Storage and Entra. The service reaches it with its workload
/// identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateAnchorSettings {
    pub account_url: String,
    pub container: String,
    pub blob: String,
    pub roots: PathBuf,
}

/// The in-process egress proxy (ADR-059): where it listens, the roots it
/// verifies destinations against, its audit stream, and every identity's
/// allow rules, each scoped to that identity's tenant, workspace, and run.
pub struct EgressSettings {
    listen: SocketAddr,
    roots: PathBuf,
    audit: PathBuf,
    rules: Vec<AllowRule>,
    principals: Vec<String>,
    advertised: Option<IpAddr>,
}

impl EgressSettings {
    #[must_use]
    pub const fn listen(&self) -> SocketAddr {
        self.listen
    }

    #[must_use]
    pub fn roots(&self) -> &Path {
        &self.roots
    }

    #[must_use]
    pub fn audit(&self) -> &Path {
        &self.audit
    }

    #[must_use]
    pub fn rules(&self) -> &[AllowRule] {
        &self.rules
    }

    /// The principals whose bindings carry egress rules.
    #[must_use]
    pub fn principals(&self) -> &[String] {
        &self.principals
    }

    /// Where guests reach the proxy: the address set with
    /// [`ServiceConfig::advertise_egress_at`] and the listen port.
    #[must_use]
    pub fn advertised(&self) -> Option<SocketAddr> {
        self.advertised
            .map(|address| SocketAddr::new(address, self.listen.port()))
    }
}

impl fmt::Debug for EgressSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EgressSettings { redacted: true }")
    }
}

/// The operators and their audit stream (#145).
pub struct OperatorSettings {
    audit: PathBuf,
    bindings: Vec<OperatorBinding>,
}

impl OperatorSettings {
    #[must_use]
    pub fn audit(&self) -> &Path {
        &self.audit
    }

    /// Moves the bindings out, for building the operator policy.
    #[must_use]
    pub fn take_bindings(&mut self) -> Vec<OperatorBinding> {
        std::mem::take(&mut self.bindings)
    }
}

impl fmt::Debug for OperatorSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OperatorSettings { redacted: true }")
    }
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
    /// File writes and directory creation (#77).
    pub files: PathBuf,
    pub runtime: PathBuf,
    /// The deployment reference key that keys path references in file
    /// audit (ADR-043): a mounted secret, read once at startup.
    pub reference_key: PathBuf,
}

/// A validated configuration.
pub struct ServiceConfig {
    listen: SocketAddr,
    tls: TlsPaths,
    identities: Vec<IdentityBinding>,
    lease_duration_ms: u64,
    reconcile_interval: Duration,
    state_path: PathBuf,
    state_anchor: Option<StateAnchorSettings>,
    audit: AuditPaths,
    namespace: String,
    workspace_volumes: Option<WorkspaceVolumePaths>,
    egress: Option<EgressSettings>,
    operators: Option<OperatorSettings>,
    browser_profiles: Option<BrowserProfilePaths>,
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
        let mut document: Document = serde_json::from_slice(bytes).map_err(|_error| ConfigError)?;
        if document.version != CONFIG_VERSION {
            return Err(ConfigError);
        }
        let tls = TlsPaths {
            certificate_chain: absolute(document.tls.certificate_chain)?,
            private_key: absolute(document.tls.private_key)?,
            client_ca: absolute(document.tls.client_ca)?,
        };
        let audit = audit_paths(document.audit)?;
        let state_path = absolute(document.state.path)?;
        let state_anchor = document.state.anchor.map(state_anchor).transpose()?;
        let workspace_volumes = document.workspace_volumes.map(volume_paths).transpose()?;
        // Profiles take their keys from the volumes' key catalog, and only
        // operators act on them.
        let browser_profiles = match document.browser_profiles.take() {
            Some(profiles) if workspace_volumes.is_some() && document.operators.is_some() => {
                Some(BrowserProfilePaths {
                    root: absolute(profiles.root)?,
                })
            }
            Some(_unusable) => return Err(ConfigError),
            None => None,
        };
        let mut files: Vec<&PathBuf> = vec![
            &state_path,
            &audit.control,
            &audit.lifecycle,
            &audit.exec,
            &audit.files,
            &audit.runtime,
            &audit.reference_key,
        ];
        if let Some(volumes) = &workspace_volumes {
            files.push(&volumes.audit);
        }
        let egress_paths = document
            .egress
            .as_ref()
            .map(|egress| {
                Ok::<_, ConfigError>((
                    absolute(egress.roots.clone())?,
                    absolute(egress.audit.clone())?,
                ))
            })
            .transpose()?;
        if let Some((_roots, audit)) = &egress_paths {
            files.push(audit);
        }
        let operators = document
            .operators
            .take()
            .map(|operators| operator_settings(operators, &document.identities))
            .transpose()?;
        if let Some(operators) = &operators {
            files.push(&operators.audit);
        }
        distinct(files)?;
        let duration = document.leases.duration_ms;
        if !(MIN_LEASE_DURATION_MS..=MAX_LEASE_DURATION_MS).contains(&duration) {
            return Err(ConfigError);
        }
        let interval = document.reconcile.interval_ms;
        if !(MIN_RECONCILE_INTERVAL_MS..=MAX_RECONCILE_INTERVAL_MS).contains(&interval) {
            return Err(ConfigError);
        }
        let (rules, principals) = egress_rules(&document.identities)?;
        let egress = match (document.egress, egress_paths) {
            (Some(egress), Some((roots, audit))) if egress.listen.port() != 0 => {
                Some(EgressSettings {
                    listen: egress.listen,
                    roots,
                    audit,
                    rules,
                    principals,
                    advertised: None,
                })
            }
            // Rules without a proxy to enforce them are a mistake, not a
            // quiet no-op.
            (None, None) if rules.is_empty() => None,
            _ => return Err(ConfigError),
        };
        Ok(Self {
            listen: document.listen,
            tls,
            identities: identities(document.identities)?,
            lease_duration_ms: duration,
            reconcile_interval: Duration::from_millis(interval),
            state_path,
            state_anchor,
            audit,
            namespace: namespace(document.kubernetes.namespace)?,
            workspace_volumes,
            egress,
            operators,
            browser_profiles,
        })
    }

    /// The browser profile store's configuration, when it is set (#190).
    #[must_use]
    pub const fn browser_profiles(&self) -> Option<&BrowserProfilePaths> {
        self.browser_profiles.as_ref()
    }

    /// The operators, when they are configured, for moving their bindings
    /// out into the operator policy.
    #[must_use]
    pub const fn operators_mut(&mut self) -> Option<&mut OperatorSettings> {
        self.operators.as_mut()
    }

    /// The egress proxy's configuration, when it is set.
    #[must_use]
    pub const fn egress(&self) -> Option<&EgressSettings> {
        self.egress.as_ref()
    }

    /// Sets the address guests reach the egress proxy at: the service pod's
    /// own address, which the binary reads from the downward API.
    pub const fn advertise_egress_at(&mut self, address: IpAddr) {
        if let Some(egress) = &mut self.egress {
            egress.advertised = Some(address);
        }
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

    /// The lease state's rollback anchor, when one is configured (#146).
    #[must_use]
    pub const fn state_anchor(&self) -> Option<&StateAnchorSettings> {
        self.state_anchor.as_ref()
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

    /// The persistent workspace volumes' configuration, when it is set.
    #[must_use]
    pub const fn workspace_volumes(&self) -> Option<&WorkspaceVolumePaths> {
        self.workspace_volumes.as_ref()
    }
}

/// Refuses two streams sharing one file, which would interleave or
/// overwrite.
fn distinct(mut files: Vec<&PathBuf>) -> Result<(), ConfigError> {
    let streams = files.len();
    files.sort();
    files.dedup();
    if files.len() == streams {
        Ok(())
    } else {
        Err(ConfigError)
    }
}

fn volume_paths(volumes: WorkspaceVolumesDocument) -> Result<WorkspaceVolumePaths, ConfigError> {
    Ok(WorkspaceVolumePaths {
        disk_catalog: absolute(volumes.disk_catalog)?,
        key_catalog: absolute(volumes.key_catalog)?,
        record_key: absolute(volumes.record_key)?,
        roots: absolute(volumes.roots)?,
        audit: absolute(volumes.audit)?,
    })
}

/// An anchor names an HTTPS account, a container, and a blob name the
/// Azure client accepts. The client checks the origin and container again.
fn state_anchor(document: StateAnchorDocument) -> Result<StateAnchorSettings, ConfigError> {
    let account = document
        .account_url
        .strip_prefix("https://")
        .is_some_and(|host| !host.is_empty() && !host.contains(['/', '?', '#', '@']));
    let container = !document.container.is_empty()
        && document.container.len() <= 63
        && document
            .container
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    if !account || !container || tahiti_azure::BlobName::new(&document.blob).is_err() {
        return Err(ConfigError);
    }
    Ok(StateAnchorSettings {
        account_url: document.account_url,
        container: document.container,
        blob: document.blob,
        roots: absolute(document.roots)?,
    })
}

fn audit_paths(audit: AuditDocument) -> Result<AuditPaths, ConfigError> {
    Ok(AuditPaths {
        control: absolute(audit.control)?,
        lifecycle: absolute(audit.lifecycle)?,
        exec: absolute(audit.exec)?,
        files: absolute(audit.files)?,
        runtime: absolute(audit.runtime)?,
        reference_key: absolute(audit.reference_key)?,
    })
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

/// Every identity's egress rules, each scoped to that identity's own
/// binding, and the principals that have any.
fn egress_rules(
    documents: &[IdentityDocument],
) -> Result<(Vec<AllowRule>, Vec<String>), ConfigError> {
    let mut rules = Vec::new();
    let mut principals = Vec::new();
    for document in documents {
        if document.egress.is_empty() {
            continue;
        }
        if document.egress.len() > MAX_EGRESS_RULES_PER_IDENTITY {
            return Err(ConfigError);
        }
        for rule in &document.egress {
            rules.push(
                AllowRule::new(&rule.host, &rule.ports)
                    .and_then(|allowed| {
                        allowed.for_run(&document.tenant, &document.workspace, &document.run)
                    })
                    .map_err(|_error| ConfigError)?,
            );
        }
        principals.push(document.principal.clone());
    }
    if rules.len() > MAX_RULES {
        return Err(ConfigError);
    }
    Ok((rules, principals))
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

/// The operators' audit stream and bindings: at least one, at most
/// [`MAX_OPERATORS`], and none sharing a principal with each other or with
/// any workload.
fn operator_settings(
    document: OperatorsDocument,
    workloads: &[IdentityDocument],
) -> Result<OperatorSettings, ConfigError> {
    let audit = absolute(document.audit)?;
    let documents = document.identities;
    if documents.is_empty() || documents.len() > MAX_OPERATORS {
        return Err(ConfigError);
    }
    let workloads: HashSet<&str> = workloads
        .iter()
        .map(|workload| workload.principal.as_str())
        .collect();
    let mut principals = HashSet::new();
    documents
        .into_iter()
        .map(|document| {
            if workloads.contains(document.principal.as_str())
                || !principals.insert(document.principal.clone())
            {
                return Err(ConfigError);
            }
            let tenants: Vec<&str> = document.tenants.iter().map(String::as_str).collect();
            OperatorBinding::new(&document.principal, &tenants)
        })
        .collect::<Result<_, _>>()
        .map(|bindings| OperatorSettings { audit, bindings })
}

fn namespace(value: String) -> Result<String, ConfigError> {
    tahiti_driver_k8s::KubernetesDriverConfig::new(value.clone()).map_err(|_error| ConfigError)?;
    Ok(value)
}
