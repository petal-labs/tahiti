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
use tahiti_egress::{AllowRule, MAX_RULES, UpstreamTlsOverride, UpstreamTlsPolicy};
use tahiti_manager::MAX_LEASE_DURATION_MS;
use tahiti_tls::KeyExchangePolicy;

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
/// The most digest-pinned images one service allowlists (#202).
pub const MAX_ALLOWED_IMAGES: usize = 256;
const MAX_IMAGE_BYTES: usize = 512;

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
    egress: Option<EgressDocument>,
    #[serde(default)]
    operators: Option<OperatorsDocument>,
    /// Optional digest-pinned sandbox image allowlist (`repo@sha256:<64 hex>`).
    /// When present, only listed digests may be launched by `createSandbox`.
    #[serde(default)]
    allowed_images: Option<Vec<String>>,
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

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum UpstreamKx {
    #[default]
    Hybrid,
    Classical,
}

impl From<UpstreamKx> for KeyExchangePolicy {
    fn from(kx: UpstreamKx) -> Self {
        match kx {
            UpstreamKx::Hybrid => Self::Hybrid,
            UpstreamKx::Classical => Self::Classical,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpstreamTlsDocument {
    #[serde(default)]
    kx: UpstreamKx,
    #[serde(default)]
    overrides: Vec<UpstreamTlsOverrideDocument>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpstreamTlsOverrideDocument {
    host: String,
    #[serde(default)]
    ports: Option<Vec<u16>>,
    kx: UpstreamKx,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EgressDocument {
    listen: SocketAddr,
    roots: PathBuf,
    audit: PathBuf,
    #[serde(default)]
    upstream_tls: Option<UpstreamTlsDocument>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EgressRuleDocument {
    host: String,
    ports: Vec<u16>,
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

/// The in-process egress proxy (ADR-059): where it listens, the roots it
/// verifies destinations against, its audit stream, and every identity's
/// allow rules, each scoped to that identity's tenant, workspace, and run.
pub struct EgressSettings {
    listen: SocketAddr,
    roots: PathBuf,
    audit: PathBuf,
    rules: Vec<AllowRule>,
    principals: Vec<String>,
    upstream_tls: UpstreamTlsPolicy,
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

    /// Upstream TLS key-exchange policy and per-destination overrides (#214).
    #[must_use]
    pub const fn upstream_tls(&self) -> &UpstreamTlsPolicy {
        &self.upstream_tls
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
    /// audit: a mounted secret, read once at startup.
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
    audit: AuditPaths,
    namespace: String,
    egress: Option<EgressSettings>,
    operators: Option<OperatorSettings>,
    allowed_images: Option<HashSet<String>>,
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
        let mut files: Vec<&PathBuf> = vec![
            &state_path,
            &audit.control,
            &audit.lifecycle,
            &audit.exec,
            &audit.files,
            &audit.runtime,
            &audit.reference_key,
        ];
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
                let upstream_tls = match egress.upstream_tls {
                    Some(doc) => upstream_tls_policy(doc)?,
                    None => UpstreamTlsPolicy::default(),
                };
                Some(EgressSettings {
                    listen: egress.listen,
                    roots,
                    audit,
                    rules,
                    principals,
                    upstream_tls,
                    advertised: None,
                })
            }
            // Rules without a proxy to enforce them are a mistake, not a
            // quiet no-op.
            (None, None) if rules.is_empty() => None,
            _ => return Err(ConfigError),
        };
        let allowed_images = document
            .allowed_images
            .take()
            .map(validate_allowed_images)
            .transpose()?;
        Ok(Self {
            listen: document.listen,
            tls,
            identities: identities(document.identities)?,
            lease_duration_ms: duration,
            reconcile_interval: Duration::from_millis(interval),
            state_path,
            audit,
            namespace: namespace(document.kubernetes.namespace)?,
            egress,
            operators,
            allowed_images,
        })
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

    /// The optional digest-pinned image allowlist, if configured.
    #[must_use]
    pub const fn allowed_images(&self) -> Option<&HashSet<String>> {
        self.allowed_images.as_ref()
    }

    /// Moves the optional digest-pinned image allowlist out for the service.
    #[must_use]
    pub fn take_allowed_images(&mut self) -> Option<HashSet<String>> {
        self.allowed_images.take()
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

/// Validates a bounded set of digest-pinned image references
/// (`<repository>@sha256:<64 lowercase hex>`). Tag-only references,
/// duplicates, malformed digests, and oversized entries are rejected.
fn validate_allowed_images(images: Vec<String>) -> Result<HashSet<String>, ConfigError> {
    if images.len() > MAX_ALLOWED_IMAGES {
        return Err(ConfigError);
    }
    let mut set = HashSet::with_capacity(images.len());
    for image in images {
        if !is_digest_pinned_image(&image) || !set.insert(image) {
            return Err(ConfigError);
        }
    }
    Ok(set)
}

fn is_digest_pinned_image(image: &str) -> bool {
    if image.is_empty() || image.len() > MAX_IMAGE_BYTES {
        return false;
    }
    let Some((repo, digest)) = image.split_once("@sha256:") else {
        return false;
    };
    if repo.is_empty() || repo.contains('@') || repo.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    // Reject mutable tags even when combined with a digest; require
    // repository@sha256:<hex> (port colons in the registry host are allowed).
    let last_segment = repo.rsplit('/').next().unwrap_or("");
    if last_segment.is_empty() || last_segment.contains(':') {
        return false;
    }
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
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

fn upstream_tls_policy(document: UpstreamTlsDocument) -> Result<UpstreamTlsPolicy, ConfigError> {
    let overrides = document
        .overrides
        .into_iter()
        .map(|entry| {
            UpstreamTlsOverride::new(&entry.host, entry.ports.as_deref(), entry.kx.into())
                .map_err(|_error| ConfigError)
        })
        .collect::<Result<Vec<_>, _>>()?;
    UpstreamTlsPolicy::new(document.kx.into(), overrides).map_err(|_error| ConfigError)
}
