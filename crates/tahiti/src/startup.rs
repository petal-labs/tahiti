//! Fail-closed startup: the service serves nothing until every security
//! dependency is proven.

use std::{fmt, net::SocketAddr, sync::Arc, time::Duration};

use rustls::ServerConfig;
use tahiti_guest_channel::FileExecAuditSink;
use tahiti_manager::{FileLifecycleAuditSink, FileStateStore, LeaseManager, SystemClock};
use tokio::{net::TcpListener, sync::watch};

use crate::{
    GuestDelivery, SandboxBackend, Service, ServiceConfig, ServiceParts, WorkspaceVolumes,
    audit::{FileControlAuditSink, probe},
    identity::IdentityPolicy,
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
    /// Lease state is unreadable, malformed, or oversized.
    State,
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
            Self::Internal => "the service could not start",
        })
    }
}

impl std::error::Error for StartupError {}

/// A service whose dependencies are all proven, ready to listen.
pub struct Prepared {
    pub service: Arc<Service<FileStateStore, SystemClock>>,
    pub tls: Arc<ServerConfig>,
    pub listen: SocketAddr,
    pub reconcile_interval: Duration,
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
/// that section is.
///
/// # Errors
///
/// The first [`StartupError`] found. Nothing is served after an error.
pub async fn prepare(
    mut config: ServiceConfig,
    backend: Arc<dyn SandboxBackend>,
    guests: Arc<dyn GuestDelivery>,
    volumes: Option<Arc<dyn WorkspaceVolumes>>,
) -> Result<Prepared, StartupError> {
    if config.workspace_volumes().is_some() != volumes.is_some() {
        return Err(StartupError::Configuration);
    }
    let tls = server::tls_config(config.tls()).map_err(|_error| StartupError::Tls)?;
    let identities = IdentityPolicy::new(config.take_identities())
        .map_err(|_error| StartupError::Configuration)?;
    let audit = config.audit().clone();
    let volume_audit = config.workspace_volumes().map(|volumes| &volumes.audit);
    for path in [
        &audit.control,
        &audit.lifecycle,
        &audit.exec,
        &audit.runtime,
    ]
    .into_iter()
    .chain(volume_audit)
    {
        probe(path).map_err(|()| StartupError::Audit)?;
    }
    backend
        .preflight()
        .await
        .map_err(|_error| StartupError::Runtime)?;
    let manager = LeaseManager::open(FileStateStore::new(config.state_path()), SystemClock)
        .map_err(|_error| StartupError::State)?;
    let service = Service::new(ServiceParts {
        manager,
        clock: SystemClock,
        backend,
        guests,
        identities,
        control_audit: Arc::new(FileControlAuditSink::new(&audit.control)),
        lifecycle_audit: Arc::new(FileLifecycleAuditSink::new(&audit.lifecycle)),
        exec_audit: Arc::new(FileExecAuditSink::new(&audit.exec)),
        lease_duration_ms: config.lease_duration_ms(),
        volumes,
    })
    .map_err(|_error| StartupError::Internal)?;
    Ok(Prepared {
        service: Arc::new(service),
        tls,
        listen: config.listen(),
        reconcile_interval: config.reconcile_interval(),
    })
}

impl Prepared {
    /// Serves on `listener` and reconciles continuously until `shutdown`
    /// turns true, then stops every running exec.
    pub async fn run(self, listener: TcpListener, shutdown: watch::Receiver<bool>) {
        let reconcile = tokio::spawn(server::reconcile_continuously(
            Arc::clone(&self.service),
            self.reconcile_interval,
            shutdown.clone(),
        ));
        server::serve(Arc::clone(&self.service), listener, self.tls, shutdown).await;
        self.service.shut_down();
        let _stopped = reconcile.await;
    }
}
