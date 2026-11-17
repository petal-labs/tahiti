//! Opaque credential references and non-secret connection metadata.

mod catalog;
mod error;
mod model;
mod validation;

pub use catalog::CredentialCatalog;
pub use error::{CredentialError, CredentialErrorCode};
pub use model::{
    ApprovedCredential, CredentialLookupRequest, CredentialMetadata, CredentialReference,
    OPAQUE_REFERENCE_BYTES,
};
pub use validation::{MAX_CONNECTOR_BYTES, MAX_DISPLAY_NAME_BYTES, MAX_TENANT_BYTES};
