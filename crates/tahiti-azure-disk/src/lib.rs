//! A production [`WorkspaceVolumeBackend`](tahiti_workspace::WorkspaceVolumeBackend)
//! on Azure Disk CSI.
//!
//! [`AzureDiskVolumeBackend`] keeps each workspace volume as a persistent
//! volume claim on the storage class of its key's Disk Encryption Set, so
//! its disk is encrypted at rest with the customer-managed key that
//! `KeyVaultKeyProvider` resolves (ADR-056). The claim's record is
//! integrity-protected and checked against the live storage class and
//! volume, attach is exclusive to one compute, and the detached checksum is
//! computed by a read-only job that never returns file bytes.

mod backend;
mod config;
mod error;
mod reader;
mod record;
#[cfg(feature = "testing")]
pub mod testing;

pub use backend::{AzureDiskVolumeBackend, workspace_claim};
pub use config::{
    AZURE_DISK_DRIVER, AzureDiskConfig, DEFAULT_CHECKSUM_TIMEOUT, DEFAULT_READER_IMAGE,
    DISK_API_TIMEOUT, DiskCatalog, MAX_CHECKSUM_TIMEOUT, MAX_DISK_CATALOG_BYTES, MAX_DISK_CLASSES,
    MAX_DISK_SIZE_GIB, MAX_RECORD_KEY_BYTES, MIN_RECORD_KEY_BYTES, RecordKey,
};
pub use error::{DiskError, DiskErrorKind};
pub use reader::READER_SCRIPT;
