//! `tahiti --config <path>`: the sandbox control-plane service.

use std::{ffi::OsString, io::Write as _, path::PathBuf, process::ExitCode, sync::Arc};

use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use tahiti::{
    BrowserProfilePaths, BrowserProfiles, FileRuntimeAuditSink, ManagedProfiles, ManagedVolumes,
    ServiceConfig, StartupError, StateAnchorSettings, WorkspaceVolumePaths, WorkspaceVolumes,
    prepare,
};
use tahiti_azure::{
    BlobContainer, BlobName, BlobStateAnchor, KEY_VAULT_SCOPE, KeyCatalog, KeyVaultClient,
    KeyVaultKeyProvider, STORAGE_SCOPE, WorkloadIdentity, WorkloadIdentityConfig,
};
use tahiti_azure_disk::{
    AzureDiskConfig, AzureDiskVolumeBackend, DiskCatalog, MAX_DISK_CATALOG_BYTES, RecordKey,
    workspace_claim,
};
use tahiti_browser::LocalBrowserProfileStore;
use tahiti_driver_k8s::{KubernetesDriverConfig, KubernetesSandboxDriver};
use tahiti_manager::{StateAnchor, SystemClock};
use tahiti_workspace::{FileVolumeAuditSink, WorkspaceVolumeManager};
use tokio::{net::TcpListener, sync::watch};

/// The service pod's own address, from the downward API.
const POD_ADDRESS_VARIABLE: &str = "TAHITI_POD_IP";

enum Failure {
    Usage,
    Configuration,
    AsyncRuntime,
    Runtime,
    /// Production needs persistent workspace volumes, and they could not be
    /// set up.
    Volumes,
    /// Production needs the lease state's rollback anchor (#146), and it
    /// could not be set up.
    StateAnchor,
    /// The browser profile store (#190) could not be set up.
    BrowserProfiles,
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
            Self::Volumes => formatter.write_str("workspace volumes are unavailable"),
            Self::StateAnchor => {
                formatter.write_str("the lease state's rollback anchor is unavailable")
            }
            Self::BrowserProfiles => formatter.write_str("browser profiles are unavailable"),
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
    // A production sandbox always gets its workspace's persistent volume.
    let volumes = match config.workspace_volumes() {
        Some(paths) => Some(workspace_volumes(paths, config.namespace())?),
        None if driver.runtime_profile().is_production() => return Err(Failure::Volumes),
        None => None,
    };
    // Production lease state is anchored outside its volume, so a restored
    // older snapshot is refused (#146).
    let anchor = match config.state_anchor() {
        Some(settings) => Some(state_anchor(settings)?),
        None if driver.runtime_profile().is_production() => return Err(Failure::StateAnchor),
        None => None,
    };
    // The browser profile store the operator commands act on (#190).
    let profiles = match (config.browser_profiles(), config.workspace_volumes()) {
        (Some(store), Some(keys)) => Some(browser_profiles(store, keys)?),
        (Some(_store), None) => return Err(Failure::BrowserProfiles),
        (None, _keys) => None,
    };
    // Each leased sandbox runs its guest helper, which the driver delivers
    // credentials to and finds (ADR-058).
    let driver = Arc::new(driver);
    let prepared = prepare(config, Arc::clone(&driver) as _, driver, volumes, anchor)
        .await
        .map_err(Failure::Startup)?;
    if let Some(profiles) = profiles {
        prepared
            .service
            .attach_browser_profiles(profiles)
            .map_err(|_error| Failure::BrowserProfiles)?;
    }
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
    let (stop, shutdown) = watch::channel(false);
    tokio::spawn(async move {
        terminated().await;
        stop.send_replace(true);
    });
    prepared.run(listener, egress, shutdown).await;
    Ok(())
}

/// Reads at most `limit` bytes from `path`.
fn read(path: &std::path::Path, limit: usize) -> Result<Vec<u8>, Failure> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| {
            file.take(u64::try_from(limit).unwrap_or(u64::MAX) + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(|_error| Failure::Volumes)?;
    if bytes.len() > limit {
        return Err(Failure::Volumes);
    }
    Ok(bytes)
}

/// The rollback anchor of the lease state (#146): one blob in Azure
/// Storage, reached through AKS workload identity.
fn state_anchor(settings: &StateAnchorSettings) -> Result<Arc<dyn StateAnchor>, Failure> {
    const MAX_ROOTS_BYTES: usize = 1_048_576;
    let bytes = read(&settings.roots, MAX_ROOTS_BYTES).map_err(|_failure| Failure::StateAnchor)?;
    let roots: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<_, _>>()
        .map_err(|_error| Failure::StateAnchor)?;
    let identity = WorkloadIdentity::new(
        &WorkloadIdentityConfig::from_env().map_err(|_error| Failure::StateAnchor)?,
        STORAGE_SCOPE,
        &roots,
    )
    .map_err(|_error| Failure::StateAnchor)?;
    let container = BlobContainer::new(
        &settings.account_url,
        &settings.container,
        &roots,
        Arc::new(identity),
    )
    .map_err(|_error| Failure::StateAnchor)?;
    let name = BlobName::new(&settings.blob).map_err(|_error| Failure::StateAnchor)?;
    let anchor = BlobStateAnchor::new(container, name).map_err(|_error| Failure::StateAnchor)?;
    Ok(Arc::new(anchor))
}

/// The key catalog's keys, resolved through AKS workload identity and Key
/// Vault.
fn key_provider(paths: &WorkspaceVolumePaths) -> Result<KeyVaultKeyProvider, Failure> {
    const MAX_ROOTS_BYTES: usize = 1_048_576;
    let roots: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(&read(&paths.roots, MAX_ROOTS_BYTES)?)
            .collect::<Result<_, _>>()
            .map_err(|_error| Failure::Volumes)?;
    let keys = KeyCatalog::from_json(&read(&paths.key_catalog, MAX_DISK_CATALOG_BYTES)?)
        .map_err(|_error| Failure::Volumes)?;
    let identity = WorkloadIdentity::new(
        &WorkloadIdentityConfig::from_env().map_err(|_error| Failure::Volumes)?,
        KEY_VAULT_SCOPE,
        &roots,
    )
    .map_err(|_error| Failure::Volumes)?;
    let vault = KeyVaultClient::new(keys.vault(), &roots, Arc::new(identity))
        .map_err(|_error| Failure::Volumes)?;
    KeyVaultKeyProvider::new(vault, keys).map_err(|_error| Failure::Volumes)
}

/// The browser profile store (ADR-032, #190), on its dedicated mount, with
/// each profile's key from the catalog's `browser_profiles` section.
fn browser_profiles(
    store: &BrowserProfilePaths,
    keys: &WorkspaceVolumePaths,
) -> Result<Arc<dyn BrowserProfiles>, Failure> {
    let keys = key_provider(keys).map_err(|_failure| Failure::BrowserProfiles)?;
    let store =
        LocalBrowserProfileStore::new(&store.root).map_err(|_error| Failure::BrowserProfiles)?;
    Ok(Arc::new(ManagedProfiles::new(Arc::new(store), keys)))
}

/// The Azure Disk workspace volumes (ADR-056, ADR-057): keys resolved
/// through AKS workload identity and Key Vault, and claims in the sandbox
/// namespace, which is the only namespace a sandbox can mount one from.
fn workspace_volumes(
    paths: &WorkspaceVolumePaths,
    namespace: &str,
) -> Result<Arc<dyn WorkspaceVolumes>, Failure> {
    let keys = key_provider(paths)?;
    let disks = DiskCatalog::from_json(&read(&paths.disk_catalog, MAX_DISK_CATALOG_BYTES)?)
        .map_err(|_error| Failure::Volumes)?;
    if disks.namespace() != namespace {
        return Err(Failure::Volumes);
    }
    let record_key = RecordKey::from_file(&paths.record_key).map_err(|_error| Failure::Volumes)?;
    let backend = AzureDiskVolumeBackend::new(
        AzureDiskConfig::new(disks, record_key),
        kube::Client::try_default(),
    )
    .map_err(|_error| Failure::Volumes)?;
    let manager = WorkspaceVolumeManager::new(
        backend,
        keys,
        SystemClock,
        Arc::new(FileVolumeAuditSink::new(&paths.audit)),
    );
    Ok(Arc::new(ManagedVolumes::new(manager, workspace_claim)))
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
