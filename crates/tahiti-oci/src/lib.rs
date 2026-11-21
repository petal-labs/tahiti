//! A production [`AttestationSource`](tahiti_supply_chain::AttestationSource)
//! for image admission.
//!
//! [`OciAttestationSource`] reads an image's DSSE attestations from its OCI
//! referrers in Azure Container Registry over TLS 1.3 (ADR-055). It
//! exchanges an Entra token for a pull token scoped to one repository,
//! follows blob redirects only to allowed hosts and without the credential,
//! and checks every manifest and blob against its digest and size. It
//! decides no trust: admission verifies everything it returns.

mod config;
mod document;
mod source;
#[cfg(feature = "testing")]
pub mod testing;

pub use config::{
    ACR_SCOPE, DEFAULT_OCI_DEADLINE, DSSE_ARTIFACT_TYPE, MAX_BLOB_HOSTS, MAX_OCI_DEADLINE,
    MAX_OCI_TIMEOUT, OCI_TIMEOUT, OciConfig,
};
pub use document::{MAX_MANIFEST_BYTES, MAX_REFERRERS, MAX_REFERRERS_BYTES};
pub use source::{ACR_TOKEN_REUSE, MAX_CACHED_TOKENS, OciAttestationSource};
