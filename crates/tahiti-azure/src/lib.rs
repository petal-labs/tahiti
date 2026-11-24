//! Azure-native production adapters for Tahiti's durable state boundaries.
//!
//! - [`BlobContainer`]: Azure Blob Storage over TLS 1.3 with bearer tokens,
//!   bounded reads, and conditional writes on entity tags.
//! - [`WorkloadIdentity`]: Entra ID tokens for an AKS workload identity.
//! - [`BlobApprovalStateStore`] and [`BlobRevocationStateStore`]: the
//!   broker's compare-and-swap stores (ADR-026, ADR-027) in one blob each,
//!   shared by every broker that names it.
//!
//! - [`BlobAuditLog`] and [`BlobAuditSink`]: append-only, hash-chained
//!   audit in append blobs under an immutability policy (ADR-049).
//!
//! - [`KeyVaultKeyProvider`]: workspace volume and browser profile key
//!   references from an operator catalog, each verified in Key Vault on
//!   every resolve (ADR-050).
//!
//! - [`BlobArtifactQuarantine`], [`DefenderScanner`], and
//!   [`BlobArtifactStore`]: artifact quarantine, Defender for Storage
//!   verdicts, and immutable publication in Azure blobs (ADR-051).
//!
//! Every failure is a sanitized [`AzureError`]; no error, `Debug` output,
//! or log carries a token or stored state.

mod artifacts;
mod audit;
mod blob;
mod blocking;
mod endpoint;
mod error;
mod https;
mod keyvault;
mod snapshot;
#[cfg(feature = "testing")]
pub mod testing;
mod token;

pub use artifacts::{
    BlobArtifactQuarantine, BlobArtifactStore, DEFENDER_CLEAN, DEFENDER_MALICIOUS,
    DEFENDER_RESULT_TAG, DEFENDER_SCANNER, DEFENDER_SCANNER_VERSION, DefenderScanner,
    MAX_SCAN_DEADLINE, MIN_SCAN_DEADLINE,
};
pub use audit::{
    AUDIT_RECORD_VERSION, BlobAuditLog, BlobAuditSink, ChainError, MAX_AUDIT_RECORD_BYTES,
    MAX_SEGMENT_RECORDS, SegmentSummary, verify_segment,
};
pub use blob::{
    AppendOutcome, BLOB_API_VERSION, BLOB_TIMEOUT, BlobContainer, ETag, MAX_APPEND_BLOCK_BYTES,
    Precondition, PutOutcome, StoredBlob,
};
pub use blocking::BlockingRuntime;
pub use endpoint::BlobName;
pub use error::{AzureError, AzureErrorKind};
pub use https::{HttpsClient, ResponseStream};
pub use keyvault::{
    KEY_VAULT_API_VERSION, KEY_VAULT_SCOPE, KEY_VAULT_TIMEOUT, KeyCatalog, KeyDestruction,
    KeyVaultClient, KeyVaultKeyProvider, KeyVersion, MAX_KEY_BINDINGS, MAX_KEY_CATALOG_BYTES,
    key_reference,
};
pub use snapshot::{BlobApprovalStateStore, BlobRevocationStateStore, BlobStateAnchor};
pub use token::{
    AccessToken, DEFAULT_AUTHORITY, MAX_TOKEN_BYTES, STORAGE_SCOPE, TokenFuture, TokenSource,
    WorkloadIdentity, WorkloadIdentityConfig,
};
