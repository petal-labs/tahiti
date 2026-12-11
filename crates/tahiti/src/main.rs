//! `tahiti --config <path>`: the cloud-agnostic sandbox control-plane service.

use std::{ffi::OsString, io::Write as _, path::PathBuf, process::ExitCode, sync::Arc};

use tahiti::{FileRuntimeAuditSink, ServiceConfig, StartupError, prepare};
use tahiti_driver_k8s::{KubernetesDriverConfig, KubernetesSandboxDriver};
use tokio::{net::TcpListener, sync::watch};
use tracing_subscriber::EnvFilter;

/// The service pod's own address, from the downward API.
const POD_ADDRESS_VARIABLE: &str = "TAHITI_POD_IP";

enum Failure {
    Usage,
    Configuration,
    AsyncRuntime,
    Runtime,
    Startup(StartupError),
    Listener,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Usage => formatter.write_str("usage: tahiti --config <path>"),
            Self::Configuration => formatter.write_str("service configuration is invalid"),
            Self::AsyncRuntime => formatter.write_str("the async runtime is unavailable"),
            Self::Runtime => formatter.write_str("the Kubernetes API is unavailable"),
            Self::Startup(error) => std::fmt::Display::fmt(error, formatter),
            Self::Listener => formatter.write_str("the listen address is unavailable"),
        }
    }
}

fn main() -> ExitCode {
    init_logging();
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let result = match config_path(&args) {
        Some(path) => tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|_error| Failure::AsyncRuntime)
            .and_then(|runtime| runtime.block_on(run(path))),
        None => Err(Failure::Usage),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            let _ignored = writeln!(std::io::stderr(), "tahiti: {failure}");
            match failure {
                Failure::Usage | Failure::Configuration => ExitCode::from(2),
                _ => ExitCode::FAILURE,
            }
        }
    }
}

fn init_logging() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ignored = tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

fn config_path(args: &[OsString]) -> Option<PathBuf> {
    match args {
        [flag, path] if flag == "--config" => Some(PathBuf::from(path)),
        _ => None,
    }
}

async fn run(path: PathBuf) -> Result<(), Failure> {
    let mut config = ServiceConfig::load(&path).map_err(|_error| Failure::Configuration)?;
    // Guests reach the egress proxy at the pod's own address, which the
    // downward API gives (ADR-059). Without it, the proxy does not start.
    if let Some(address) = std::env::var(POD_ADDRESS_VARIABLE)
        .ok()
        .and_then(|value| value.parse().ok())
    {
        config.advertise_egress_at(address);
    }
    let mut driver_config =
        KubernetesDriverConfig::new(config.namespace()).map_err(|_error| Failure::Configuration)?;
    // With the egress proxy, sandboxes may reach exactly its port (ADR-059).
    if let Some(egress) = config.egress() {
        driver_config = driver_config.with_guest_egress_port(egress.listen().port());
    }
    let runtime_audit = Arc::new(FileRuntimeAuditSink::new(&config.audit().runtime));
    let driver = KubernetesSandboxDriver::try_default(&driver_config, runtime_audit)
        .await
        .map_err(|_error| Failure::Runtime)?;
    // Each leased sandbox runs its guest helper, which the driver delivers
    // credentials to and finds (ADR-058).
    let driver = Arc::new(driver);
    let prepared = prepare(config, Arc::clone(&driver) as _, driver, None, None)
        .await
        .map_err(Failure::Startup)?;
    let listener = TcpListener::bind(prepared.listen)
        .await
        .map_err(|_error| Failure::Listener)?;
    let egress = match &prepared.egress {
        Some(egress) => Some(
            TcpListener::bind(egress.listen)
                .await
                .map_err(|_error| Failure::Listener)?,
        ),
        None => None,
    };
    tracing::info!(
        listen = %prepared.listen,
        egress_enabled = egress.is_some(),
        "tahiti control-plane service listening"
    );
    let (stop, shutdown) = watch::channel(false);
    tokio::spawn(async move {
        terminated().await;
        stop.send_replace(true);
    });
    prepared.run(listener, egress, shutdown).await;
    Ok(())
}

/// Resolves on SIGTERM or SIGINT.
async fn terminated() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _term = term.recv() => {}
                _interrupt = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _interrupt = tokio::signal::ctrl_c().await;
}
