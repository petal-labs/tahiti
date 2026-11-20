//! `tahiti --config <path>`: the sandbox control-plane service.

use std::{ffi::OsString, io::Write as _, path::PathBuf, process::ExitCode, sync::Arc};

use tahiti::{FileRuntimeAuditSink, NoGuestHelper, ServiceConfig, StartupError, prepare};
use tahiti_driver_k8s::{KubernetesDriverConfig, KubernetesSandboxDriver};
use tokio::{net::TcpListener, sync::watch};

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

fn config_path(args: &[OsString]) -> Option<PathBuf> {
    match args {
        [flag, path] if flag == "--config" => Some(PathBuf::from(path)),
        _ => None,
    }
}

async fn run(path: PathBuf) -> Result<(), Failure> {
    let config = ServiceConfig::load(&path).map_err(|_error| Failure::Configuration)?;
    let driver_config =
        KubernetesDriverConfig::new(config.namespace()).map_err(|_error| Failure::Configuration)?;
    let runtime_audit = Arc::new(FileRuntimeAuditSink::new(&config.audit().runtime));
    let driver = KubernetesSandboxDriver::try_default(&driver_config, runtime_audit)
        .await
        .map_err(|_error| Failure::Runtime)?;
    // No guest helper runs in a Kubernetes sandbox yet (B3, #79), so exec
    // and file operations refuse instead of reaching anything.
    let prepared = prepare(config, Arc::new(driver), Arc::new(NoGuestHelper))
        .await
        .map_err(Failure::Startup)?;
    let listener = TcpListener::bind(prepared.listen)
        .await
        .map_err(|_error| Failure::Listener)?;
    let (stop, shutdown) = watch::channel(false);
    tokio::spawn(async move {
        terminated().await;
        stop.send_replace(true);
    });
    prepared.run(listener, shutdown).await;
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
