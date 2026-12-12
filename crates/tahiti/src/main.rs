//! `tahiti --config <path>` and `tahiti doctor --config <path>`: the
//! cloud-agnostic sandbox control-plane service and preflight CLI.

use std::{ffi::OsString, io::Write as _, path::PathBuf, process::ExitCode, sync::Arc};

use tahiti::{
    FileRuntimeAuditSink, PolicyReloader, ServiceConfig, StartupError, diagnose, prepare,
};
use tahiti_driver_k8s::{KubernetesDriverConfig, KubernetesSandboxDriver};
use tokio::{net::TcpListener, sync::watch};
use tracing_subscriber::EnvFilter;

/// The service pod's own address, from the downward API.
const POD_ADDRESS_VARIABLE: &str = "TAHITI_POD_IP";

enum Command {
    Serve {
        config: PathBuf,
    },
    Doctor {
        config: PathBuf,
        offline: bool,
        json: bool,
    },
}

enum Failure {
    Usage,
    DoctorUsage,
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
            Self::DoctorUsage => {
                formatter.write_str("usage: tahiti doctor --config <path> [--offline] [--json]")
            }
            Self::Configuration => formatter.write_str("service configuration is invalid"),
            Self::AsyncRuntime => formatter.write_str("the async runtime is unavailable"),
            Self::Runtime => formatter.write_str("the Kubernetes API is unavailable"),
            Self::Startup(error) => std::fmt::Display::fmt(error, formatter),
            Self::Listener => formatter.write_str("the listen address is unavailable"),
        }
    }
}

fn main() -> ExitCode {
    tahiti_tls::install_default_provider();
    init_logging();
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match parse_command(&args) {
        Ok(Command::Serve { config }) => run_serve(config),
        Ok(Command::Doctor {
            config,
            offline,
            json,
        }) => run_doctor(&config, offline, json),
        Err(failure) => {
            let _ignored = writeln!(std::io::stderr(), "tahiti: {failure}");
            ExitCode::from(2)
        }
    }
}

fn run_serve(config: PathBuf) -> ExitCode {
    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_error| Failure::AsyncRuntime)
        .and_then(|runtime| runtime.block_on(serve(config)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            let _ignored = writeln!(std::io::stderr(), "tahiti: {failure}");
            match failure {
                Failure::Usage | Failure::DoctorUsage | Failure::Configuration => ExitCode::from(2),
                _ => ExitCode::FAILURE,
            }
        }
    }
}

fn run_doctor(config: &std::path::Path, offline: bool, json: bool) -> ExitCode {
    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        let _ignored = writeln!(std::io::stderr(), "tahiti: {}", Failure::AsyncRuntime);
        return ExitCode::FAILURE;
    };
    let report = runtime.block_on(diagnose(config, offline));
    if json {
        if let Ok(encoded) = serde_json::to_string_pretty(&report) {
            let _ignored = writeln!(std::io::stdout(), "{encoded}");
        }
    } else {
        let _ignored = write!(std::io::stdout(), "{report}");
    }
    if report.passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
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

fn parse_command(args: &[OsString]) -> Result<Command, Failure> {
    if args.first().is_some_and(|arg| arg == "doctor") {
        return parse_doctor(&args[1..]);
    }
    match args {
        [flag, path] if flag == "--config" => Ok(Command::Serve {
            config: PathBuf::from(path),
        }),
        _ => Err(Failure::Usage),
    }
}

fn parse_doctor(args: &[OsString]) -> Result<Command, Failure> {
    let mut config = None;
    let mut offline = false;
    let mut json = false;
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--config" {
            let path = args.get(index + 1).ok_or(Failure::DoctorUsage)?;
            if config.replace(PathBuf::from(path)).is_some() {
                return Err(Failure::DoctorUsage);
            }
            index += 2;
        } else if args[index] == "--offline" {
            offline = true;
            index += 1;
        } else if args[index] == "--json" {
            json = true;
            index += 1;
        } else {
            return Err(Failure::DoctorUsage);
        }
    }
    let config = config.ok_or(Failure::DoctorUsage)?;
    Ok(Command::Doctor {
        config,
        offline,
        json,
    })
}

async fn serve(path: PathBuf) -> Result<(), Failure> {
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
    let reloader = prepared.reloader();
    let reload_task = tokio::spawn(reload_on_sighup(path, reloader, shutdown.clone()));
    tokio::spawn(async move {
        terminated().await;
        stop.send_replace(true);
    });
    prepared.run(listener, egress, shutdown).await;
    reload_task.abort();
    Ok(())
}

/// Reloads identity bindings, `allowed_images`, egress rules,
/// `egress.upstream_tls`, and `egress.roots` on `SIGHUP` without disrupting
/// active leases (#204, #214, #216). Invalid configs or malformed root bundles
/// are rejected and leave the previous policy and trust store intact.
async fn reload_on_sighup(
    path: PathBuf,
    reloader: PolicyReloader,
    mut shutdown: watch::Receiver<bool>,
) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let Ok(mut hangup) = signal(SignalKind::hangup()) else {
            return;
        };
        loop {
            tokio::select! {
                Some(()) = hangup.recv() => {
                    match reloader.reload_from_file(&path) {
                        Ok(()) => tracing::info!("reloaded runtime policy from configuration"),
                        Err(error) => tracing::warn!(
                            error = %error,
                            "rejected runtime policy reload; previous valid policy remains active"
                        ),
                    }
                }
                _stopped = shutdown.wait_for(|stopped| *stopped) => return,
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _unused = (path, reloader);
        let _stopped = shutdown.wait_for(|stopped| *stopped).await;
    }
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
