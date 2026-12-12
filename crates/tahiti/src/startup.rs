//! Fail-closed startup: the service serves nothing until every security
//! dependency is proven.

use std::{
    fmt,
    net::SocketAddr,
    path::Path,
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use tahiti_egress::{
    Destination, DestinationPolicy, DirectConnector, EgressProxy, EgressSubject,
    FileEgressAuditSink, PolicyFuture, ProxyOptions, ResolvingPolicy, SystemResolver,
};
use tahiti_guest_channel::{FileExecAuditSink, JsonlFileAuditSink, Pseudonymizer};
use tahiti_manager::{
    FileLifecycleAuditSink, FileStateStore, LeaseManager, ManagerError, ManagerErrorCode,
    StateAnchor, SystemClock,
};
use tokio::{net::TcpListener, sync::watch};

use crate::{
    EgressGrants, GuestDelivery, SandboxBackend, Service, ServiceConfig, ServiceParts,
    WorkspaceVolumes,
    audit::{FileControlAuditSink, FileOperatorAuditSink, probe},
    identity::IdentityPolicy,
    operator::OperatorPolicy,
    server,
};

/// Which dependency stopped the service from starting. It names no path,
/// identity, or cause.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupError {
    /// The trusted configuration or identity policy is invalid.
    Configuration,
    /// The TLS material is unreadable or unusable.
    Tls,
    /// An audit stream cannot be opened for appending.
    Audit,
    /// The sandbox runtime or its isolation is not the one configured.
    Runtime,
    /// Lease state, or its rollback anchor, is unreadable, malformed, or
    /// oversized.
    State,
    /// Another manager holds the lease state (#146).
    StateHeld,
    /// The lease state is older than its rollback anchor: a restored
    /// snapshot, or another manager's state (#146).
    StateRolledBack,
    /// The service could not be built.
    Internal,
}

impl fmt::Display for StartupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Configuration => "service configuration is invalid",
            Self::Tls => "TLS material is invalid",
            Self::Audit => "an audit stream is unavailable",
            Self::Runtime => "the sandbox runtime is unverified",
            Self::State => "lease state is unavailable",
            Self::StateHeld => "lease state is held by another manager",
            Self::StateRolledBack => "lease state is older than its rollback anchor",
            Self::Internal => "the service could not start",
        })
    }
}

impl std::error::Error for StartupError {}

/// How often the egress proxy's server certificate is replaced. It lives
/// 15 minutes, so a failed rotation still leaves time for the next one.
pub const PROXY_ROTATION_INTERVAL: Duration = Duration::from_secs(300);
/// The largest file of destination roots the egress proxy reads.
const MAX_ROOTS_BYTES: u64 = 1_048_576;

/// A service whose dependencies are all proven, ready to listen.
pub struct Prepared {
    pub service: Arc<Service<FileStateStore, SystemClock>>,
    pub tls: Arc<ServerConfig>,
    pub listen: SocketAddr,
    pub reconcile_interval: Duration,
    /// The egress proxy, attached to the service, when it is configured.
    pub egress: Option<PreparedEgress>,
    egress_policy: Option<Arc<ReloadableDestinationPolicy>>,
}

/// The in-process egress proxy (ADR-059), ready to serve.
pub struct PreparedEgress {
    pub proxy: EgressProxy,
    /// Where it listens.
    pub listen: SocketAddr,
    /// Where guests reach it: the service pod's address and the listen port.
    pub advertised: SocketAddr,
}

/// Live-reloadable handle for identity bindings, digest-pinned `allowed_images`,
/// per-identity egress rules, and `egress.upstream_tls` policy (#204, #214).
#[derive(Clone)]
pub struct PolicyReloader {
    service: Arc<Service<FileStateStore, SystemClock>>,
    egress_policy: Option<Arc<ReloadableDestinationPolicy>>,
    egress_proxy: Option<EgressProxy>,
}

impl fmt::Debug for PolicyReloader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PolicyReloader { redacted: true }")
    }
}

impl PolicyReloader {
    /// Reloads identity bindings, `allowed_images`, egress allowlist rules, and
    /// `egress.upstream_tls` from `path`. Any read, parse, or validation error
    /// leaves the previous valid policy intact.
    ///
    /// # Errors
    ///
    /// Returns [`StartupError::Configuration`] when the file cannot be read or
    /// fails closed-schema validation, or [`StartupError::Internal`] when the
    /// candidate identities violate operator/workload separation.
    pub fn reload_from_file(&self, path: &Path) -> Result<(), StartupError> {
        let config = ServiceConfig::load(path).map_err(|_error| StartupError::Configuration)?;
        self.reload_from_config(config)
    }

    /// Atomically applies validated reloadable fields from `config`.
    ///
    /// # Errors
    ///
    /// Returns [`StartupError::Configuration`] on invalid policy rules or
    /// [`StartupError::Internal`] on operator/workload overlap.
    pub fn reload_from_config(&self, mut config: ServiceConfig) -> Result<(), StartupError> {
        let egress_principals: Vec<String> = config
            .egress()
            .map_or_else(Vec::new, |settings| settings.principals().to_vec());
        let identities = IdentityPolicy::new(config.take_identities())
            .map_err(|_error| StartupError::Configuration)?
            .with_egress(egress_principals.iter().map(String::as_str))
            .map_err(|_error| StartupError::Configuration)?;
        let next_egress = match &self.egress_policy {
            Some(_) => {
                let rules = config
                    .egress()
                    .map_or_else(Vec::new, |settings| settings.rules().to_vec());
                Some(
                    ResolvingPolicy::new(rules, Arc::new(SystemResolver))
                        .map_err(|_error| StartupError::Configuration)?,
                )
            }
            None => None,
        };
        let next_upstream_tls = config
            .egress()
            .map_or_default(|settings| settings.upstream_tls().clone());
        // Swap service policy first so operator/workload separation failures
        // leave both the service and egress proxy on their prior policies.
        self.service
            .reload_policy(identities, config.take_allowed_images())
            .map_err(|_error| StartupError::Internal)?;
        if let (Some(target), Some(next)) = (&self.egress_policy, next_egress) {
            target.replace(next);
        }
        if let Some(proxy) = &self.egress_proxy {
            proxy.replace_upstream_tls(next_upstream_tls);
        }
        Ok(())
    }
}

struct ReloadableDestinationPolicy(RwLock<Arc<ResolvingPolicy>>);

impl ReloadableDestinationPolicy {
    fn new(policy: ResolvingPolicy) -> Self {
        Self(RwLock::new(Arc::new(policy)))
    }

    fn replace(&self, policy: ResolvingPolicy) {
        let mut guard = self.0.write().unwrap_or_else(PoisonError::into_inner);
        *guard = Arc::new(policy);
    }
}

impl DestinationPolicy for ReloadableDestinationPolicy {
    fn decide<'a>(
        &'a self,
        subject: &'a EgressSubject,
        destination: &'a Destination,
    ) -> PolicyFuture<'a> {
        let current = Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner));
        Box::pin(async move { current.decide(subject, destination).await })
    }
}

impl fmt::Debug for Prepared {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Prepared { redacted: true }")
    }
}

/// Proves every dependency in `config`, in order, and builds the service:
/// TLS material, identity policy, every audit stream, the runtime and its
/// isolation, then lease state.
///
/// Optional `volumes` and `anchor` plug in persistent workspace volume and
/// rollback-anchor adapters when provided by the host deployment.
///
/// # Errors
///
/// The first [`StartupError`] found. Nothing is served after an error.
pub async fn prepare(
    mut config: ServiceConfig,
    backend: Arc<dyn SandboxBackend>,
    guests: Arc<dyn GuestDelivery>,
    volumes: Option<Arc<dyn WorkspaceVolumes>>,
    anchor: Option<Arc<dyn StateAnchor>>,
) -> Result<Prepared, StartupError> {
    let tls = server::tls_config(config.tls()).map_err(|_error| StartupError::Tls)?;
    let identities = IdentityPolicy::new(config.take_identities())
        .map_err(|_error| StartupError::Configuration)?;
    let operators = operators(&mut config)?;
    let operator_audit = operators.as_ref().map(|(audit, _policy)| audit.clone());
    let audit = config.audit().clone();
    probe_audit(&config, operator_audit.as_ref())?;
    let references = Arc::new(reference_key(&audit.reference_key)?);
    // The proxy's policy, roots, and address are proven before anything
    // starts; without them, no sandbox gets egress.
    let egress = match config.egress() {
        Some(settings) => {
            let advertised = settings.advertised().ok_or(StartupError::Configuration)?;
            let roots = roots(settings.roots()).ok_or(StartupError::Configuration)?;
            let policy = ResolvingPolicy::new(settings.rules().to_vec(), Arc::new(SystemResolver))
                .map_err(|_error| StartupError::Configuration)?;
            Some((settings.listen(), advertised, roots, policy))
        }
        None => None,
    };
    let egress_principals: Vec<String> = config
        .egress()
        .map_or_else(Vec::new, |settings| settings.principals().to_vec());
    backend
        .preflight()
        .await
        .map_err(|_error| StartupError::Runtime)?;
    let manager = open_state(&config, anchor)?;
    let service = Service::new(ServiceParts {
        manager,
        clock: SystemClock,
        backend,
        guests,
        identities: identities
            .with_egress(egress_principals.iter().map(String::as_str))
            .map_err(|_error| StartupError::Configuration)?,
        control_audit: Arc::new(FileControlAuditSink::new(&audit.control)),
        lifecycle_audit: Arc::new(FileLifecycleAuditSink::new(&audit.lifecycle)),
        exec_audit: Arc::new(FileExecAuditSink::new(&audit.exec)),
        file_audit: Arc::new(JsonlFileAuditSink::new(&audit.files)),
        references,
        lease_duration_ms: config.lease_duration_ms(),
        volumes,
    })
    .map_err(|_error| StartupError::Internal)?;
    let service = match config.take_allowed_images() {
        Some(allowed) => service.with_allowed_images(allowed),
        None => service,
    };
    let service = with_operators(service, operators)?;
    let (egress, egress_policy) = match egress {
        Some((listen, advertised, roots, policy)) => {
            let identity = service
                .proxy_identity()
                .map_err(|_error| StartupError::Internal)?;
            let (audit, upstream_tls) = config
                .egress()
                .map(|settings| (settings.audit().to_owned(), settings.upstream_tls().clone()))
                .ok_or(StartupError::Configuration)?;
            let reloadable = Arc::new(ReloadableDestinationPolicy::new(policy));
            let proxy = EgressProxy::with_options(
                &identity,
                service.leases(),
                Arc::clone(&reloadable) as Arc<dyn DestinationPolicy>,
                Arc::new(FileEgressAuditSink::new(audit)),
                ProxyOptions::new(Arc::new(DirectConnector), roots).with_upstream_tls(upstream_tls),
                SystemClock,
            )
            .map_err(|_error| StartupError::Internal)?;
            service
                .attach_egress(Arc::new(proxy.clone()) as Arc<dyn EgressGrants>, advertised)
                .map_err(|_error| StartupError::Internal)?;
            (
                Some(PreparedEgress {
                    proxy,
                    listen,
                    advertised,
                }),
                Some(reloadable),
            )
        }
        None => (None, None),
    };
    Ok(Prepared {
        service: Arc::new(service),
        tls,
        listen: config.listen(),
        reconcile_interval: config.reconcile_interval(),
        egress,
        egress_policy,
    })
}

/// Proves every audit stream can be appended to.
fn probe_audit(
    config: &ServiceConfig,
    operator_audit: Option<&std::path::PathBuf>,
) -> Result<(), StartupError> {
    let audit = config.audit();
    let egress_audit = config.egress().map(|egress| egress.audit().to_owned());
    for path in [
        &audit.control,
        &audit.lifecycle,
        &audit.exec,
        &audit.files,
        &audit.runtime,
    ]
    .into_iter()
    .chain(egress_audit.as_ref())
    .chain(operator_audit)
    {
        probe(path).map_err(|()| StartupError::Audit)?;
    }
    Ok(())
}

/// The largest reference key file read; ADR-043 keys are 32 bytes or more.
const MAX_REFERENCE_KEY_BYTES: u64 = 4_096;

/// Reads the deployment reference key once. A missing, unreadable,
/// oversized, or short key refuses to start: file audit cannot reference
/// paths without it.
fn reference_key(path: &std::path::Path) -> Result<Pseudonymizer, StartupError> {
    use std::io::Read as _;

    let file = std::fs::File::open(path).map_err(|_error| StartupError::Configuration)?;
    let mut key = zeroize::Zeroizing::new(Vec::new());
    file.take(MAX_REFERENCE_KEY_BYTES + 1)
        .read_to_end(&mut key)
        .map_err(|_error| StartupError::Configuration)?;
    if key.len() as u64 > MAX_REFERENCE_KEY_BYTES {
        return Err(StartupError::Configuration);
    }
    Pseudonymizer::new(&key).map_err(|_error| StartupError::Configuration)
}

/// Locks the lease state and opens it, against its rollback anchor when
/// one is configured (ADR-062).
fn open_state(
    config: &ServiceConfig,
    anchor: Option<Arc<dyn StateAnchor>>,
) -> Result<LeaseManager<FileStateStore, SystemClock>, StartupError> {
    let store = FileStateStore::open(config.state_path()).map_err(|error| state_error(&error))?;
    match anchor {
        Some(anchor) => LeaseManager::open_anchored(store, SystemClock, anchor),
        None => LeaseManager::open(store, SystemClock),
    }
    .map_err(|error| state_error(&error))
}

fn state_error(error: &ManagerError) -> StartupError {
    match error.code() {
        ManagerErrorCode::StateHeld => StartupError::StateHeld,
        ManagerErrorCode::StateRolledBack => StartupError::StateRolledBack,
        _other => StartupError::State,
    }
}

/// The operator policy and its audit stream, when operators are configured.
fn operators(
    config: &mut ServiceConfig,
) -> Result<Option<(std::path::PathBuf, OperatorPolicy)>, StartupError> {
    config
        .operators_mut()
        .map(|settings| {
            let policy = OperatorPolicy::new(settings.take_bindings())
                .map_err(|_error| StartupError::Configuration)?;
            Ok((settings.audit().to_owned(), policy))
        })
        .transpose()
}

fn with_operators<S: tahiti_manager::StateStore + 'static>(
    service: Service<S, SystemClock>,
    operators: Option<(std::path::PathBuf, OperatorPolicy)>,
) -> Result<Service<S, SystemClock>, StartupError> {
    match operators {
        Some((audit, policy)) => service
            .with_operators(policy, Arc::new(FileOperatorAuditSink::new(audit)))
            .map_err(|_error| StartupError::Configuration),
        None => Ok(service),
    }
}

/// The destination roots in `path`: at least one certificate, nothing else.
fn roots(path: &std::path::Path) -> Option<RootCertStore> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_ROOTS_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if u64::try_from(bytes.len()).ok()? > MAX_ROOTS_BYTES {
        return None;
    }
    let certificates: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<_, _>>()
        .ok()?;
    let mut store = RootCertStore::empty();
    let (added, _ignored) = store.add_parsable_certificates(certificates);
    (added > 0).then_some(store)
}

impl Prepared {
    /// Returns a cloneable handle that atomically reloads workload identities,
    /// `allowed_images`, egress rules, and `egress.upstream_tls` without
    /// restarting the service.
    #[must_use]
    pub fn reloader(&self) -> PolicyReloader {
        PolicyReloader {
            service: Arc::clone(&self.service),
            egress_policy: self.egress_policy.as_ref().map(Arc::clone),
            egress_proxy: self.egress.as_ref().map(|egress| egress.proxy.clone()),
        }
    }

    /// Serves on `listener`, the egress proxy on `egress` when it is
    /// configured, and reconciles continuously until `shutdown` turns true,
    /// then stops every running exec.
    pub async fn run(
        self,
        listener: TcpListener,
        egress: Option<TcpListener>,
        shutdown: watch::Receiver<bool>,
    ) {
        let reconcile = tokio::spawn(server::reconcile_continuously(
            Arc::clone(&self.service),
            self.reconcile_interval,
            shutdown.clone(),
        ));
        let mut proxy_tasks = Vec::new();
        if let (Some(prepared), Some(egress)) = (self.egress, egress) {
            let serving = prepared.proxy.clone();
            proxy_tasks.push(tokio::spawn(async move {
                let _stopped = serving.serve(egress).await;
            }));
            proxy_tasks.push(tokio::spawn(rotate_proxy_identity(
                Arc::clone(&self.service),
                prepared.proxy,
                shutdown.clone(),
            )));
        }
        server::serve(Arc::clone(&self.service), listener, self.tls, shutdown).await;
        self.service.shut_down();
        for task in proxy_tasks {
            task.abort();
        }
        let _stopped = reconcile.await;
    }
}

/// Replaces the proxy's server certificate every
/// [`PROXY_ROTATION_INTERVAL`]. A failed rotation keeps the current one,
/// which fails closed at its own expiry.
async fn rotate_proxy_identity(
    service: Arc<Service<FileStateStore, SystemClock>>,
    proxy: EgressProxy,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(PROXY_ROTATION_INTERVAL);
    interval.tick().await;
    loop {
        tokio::select! {
            _tick = interval.tick() => {
                if let Ok(identity) = service.proxy_identity() {
                    let _rejected = proxy.rotate(&identity);
                }
            }
            _changed = shutdown.changed() => return,
        }
    }
}
