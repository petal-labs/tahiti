//! Azure-native production adapters for Tahiti's durable state boundaries.
//!
//! - [`BlobContainer`]: Azure Blob Storage over TLS 1.3 with bearer tokens,
//!   bounded reads, and conditional writes on entity tags.
//! - [`WorkloadIdentity`]: Entra ID tokens for an AKS workload identity.
//! - [`BlobApprovalStateStore`] and [`BlobRevocationStateStore`]: the
//!   broker's compare-and-swap stores (ADR-026, ADR-027) in one blob each,
//!   shared by every broker that names it.
//!
//! Every failure is a sanitized [`AzureError`]; no error, `Debug` output,
//! or log carries a token or stored state.

mod blob;
mod endpoint;
mod error;
mod https;
mod snapshot;
#[cfg(feature = "testing")]
pub mod testing;
mod token;

pub use blob::{
    BLOB_API_VERSION, BLOB_TIMEOUT, BlobContainer, ETag, Precondition, PutOutcome, StoredBlob,
};
pub use endpoint::BlobName;
pub use error::{AzureError, AzureErrorKind};
pub use snapshot::{BlobApprovalStateStore, BlobRevocationStateStore};
pub use token::{
    AccessToken, DEFAULT_AUTHORITY, MAX_TOKEN_BYTES, STORAGE_SCOPE, TokenFuture, TokenSource,
    WorkloadIdentity, WorkloadIdentityConfig,
};
