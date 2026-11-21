use tahiti_red_team::SuiteArea;

/// The fault a recovery scenario injects.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum FaultArea {
    /// A node, and the worker on it, is lost while its sandbox runs.
    NodeLoss,
    /// The manager crashes with leases held and in the middle of cleanup.
    ManagerCrash,
    /// The connector is unavailable before dispatch.
    BrokerOutage,
    /// The workspace key manager is unavailable.
    KeyManagerOutage,
    /// The workspace volume storage is unavailable.
    StorageOutage,
    /// The external audit store is unavailable during cleanup.
    AuditOutage,
    /// A lease expires while its run is still working.
    LeaseExpiry,
    /// A grant is revoked, and the broker restarts.
    Revocation,
    /// A connector call is interrupted after dispatch.
    InterruptedSideEffect,
    /// The durable store of approval and revocation state fails.
    StateStoreOutage,
    /// The external, append-only audit log fails.
    ExternalAuditOutage,
    /// The Azure Key Vault behind the workspace key provider fails, or holds
    /// the key unusable.
    KeyVaultOutage,
    /// The artifact store fails, or the malware scanner gives no verdict.
    ArtifactStoreOutage,
    /// The Key Vault signing for the GitHub App, or GitHub, fails.
    GitHubOutage,
    /// Cortex, or the authenticating proxy in front of it, fails.
    CortexOutage,
    /// The OpenTelemetry collector fails, refuses the exporter, or stalls.
    TelemetryOutage,
    /// The container registry holding image attestations fails, refuses
    /// the admission identity, stalls, or serves tampered content.
    RegistryOutage,
    /// The Kubernetes API behind the Azure Disk volume backend fails, or the
    /// checksum reader cannot read the disk.
    AzureDiskOutage,
    /// The workspace volume API fails while sandboxes that mount it start,
    /// end, and are reconciled.
    WorkspaceMountOutage,
}

impl FaultArea {
    /// Every fault the suite must cover.
    pub const ALL: [Self; 19] = [
        Self::NodeLoss,
        Self::ManagerCrash,
        Self::BrokerOutage,
        Self::KeyManagerOutage,
        Self::StorageOutage,
        Self::AuditOutage,
        Self::LeaseExpiry,
        Self::Revocation,
        Self::InterruptedSideEffect,
        Self::StateStoreOutage,
        Self::ExternalAuditOutage,
        Self::KeyVaultOutage,
        Self::ArtifactStoreOutage,
        Self::GitHubOutage,
        Self::CortexOutage,
        Self::TelemetryOutage,
        Self::RegistryOutage,
        Self::AzureDiskOutage,
        Self::WorkspaceMountOutage,
    ];
}

impl SuiteArea for FaultArea {
    fn label(self) -> &'static str {
        match self {
            Self::NodeLoss => "node-loss",
            Self::ManagerCrash => "manager-crash",
            Self::BrokerOutage => "broker-outage",
            Self::KeyManagerOutage => "key-manager-outage",
            Self::StorageOutage => "storage-outage",
            Self::AuditOutage => "audit-outage",
            Self::LeaseExpiry => "lease-expiry",
            Self::Revocation => "revocation",
            Self::InterruptedSideEffect => "interrupted-side-effect",
            Self::StateStoreOutage => "state-store-outage",
            Self::ExternalAuditOutage => "external-audit-outage",
            Self::KeyVaultOutage => "key-vault-outage",
            Self::ArtifactStoreOutage => "artifact-store-outage",
            Self::GitHubOutage => "github-outage",
            Self::CortexOutage => "cortex-outage",
            Self::TelemetryOutage => "telemetry-outage",
            Self::RegistryOutage => "registry-outage",
            Self::AzureDiskOutage => "azure-disk-outage",
            Self::WorkspaceMountOutage => "workspace-mount-outage",
        }
    }

    fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|area| area.label() == label)
    }
}
