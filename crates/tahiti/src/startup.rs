//! Fail-closed startup: the service serves nothing until every security
//! dependency is proven.

use std::{fmt, net::SocketAddr, sync::Arc, time::Duration};

use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use tahiti_egress::{
    DirectConnector, EgressProxy, FileEgressAuditSink, ProxyOptions, ResolvingPolicy,
    SystemResolver,
};
use tahiti_guest_channel::{FileExecAuditSink, JsonlFileAuditSink};
use tahiti_manager::{
    FileLifecycleAuditSink, FileStateStore, LeaseManager, ManagerError, ManagerErrorCode,
    StateAnchor, SystemClock,
};
use tahiti_telemetry::Pseudonymizer;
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
}

/// The in-process egress proxy (ADR-059), ready to serve.
pub struct PreparedEgress {
    pub proxy: EgressProxy,
    /// Where it listens.
    pub listen: SocketAddr,
    /// Where guests reach it: the service pod's address and the listen port.
    pub advertised: SocketAddr,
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
/// `volumes` are the workspace volumes the configuration's
/// `workspace_volumes` section describes, and must be given exactly when
/// that section is. Likewise `anchor` is the rollback anchor that
/// `state.anchor` describes (#146).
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
    if config.workspace_volumes().is_some() != volumes.is_some() {
        return Err(StartupError::Configuration);
    }
    if config.state_anchor().is_some() != anchor.is_some() {
        return Err(StartupError::Configuration);
    }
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
    let service = with_operators(service, operators)?;
    let egress = match egress {
        Some((listen, advertised, roots, policy)) => {
            let identity = service
                .proxy_identity()
                .map_err(|_error| StartupError::Internal)?;
            let audit = config
                .egress()
                .map(|settings| settings.audit().to_owned())
                .ok_or(StartupError::Configuration)?;
            let proxy = EgressProxy::with_options(
                &identity,
                service.leases(),
                Arc::new(policy),
                Arc::new(FileEgressAuditSink::new(audit)),
                ProxyOptions::new(Arc::new(DirectConnector), roots),
                SystemClock,
            )
            .map_err(|_error| StartupError::Internal)?;
            service
                .attach_egress(Arc::new(proxy.clone()) as Arc<dyn EgressGrants>, advertised)
                .map_err(|_error| StartupError::Internal)?;
            Some(PreparedEgress {
                proxy,
                listen,
                advertised,
            })
        }
        None => None,
    };
    Ok(Prepared {
        service: Arc::new(service),
        tls,
        listen: config.listen(),
        reconcile_interval: config.reconcile_interval(),
        egress,
    })
}

/// Proves every audit stream can be appended to.
fn probe_audit(
    config: &ServiceConfig,
    operator_audit: Option<&std::path::PathBuf>,
) -> Result<(), StartupError> {
    let audit = config.audit();
    let volume_audit = config.workspace_volumes().map(|volumes| &volumes.audit);
    let egress_audit = config.egress().map(|egress| egress.audit().to_owned());
    for path in [
        &audit.control,
        &audit.lifecycle,
        &audit.exec,
        &audit.files,
        &audit.runtime,
    ]
    .into_iter()
    .chain(volume_audit)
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
