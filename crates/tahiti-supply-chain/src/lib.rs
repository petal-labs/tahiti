//! Image supply-chain admission.
//!
//! A sandbox image is admitted only when it is pinned by digest, comes from
//! an allowed repository, is not revoked, and is covered by in-toto
//! attestations in DSSE envelopes signed by operator-trusted Ed25519 keys: a
//! SLSA provenance statement from an allowed builder, a `CycloneDX` SBOM, and
//! a fresh vulnerability scan without unwaived critical findings. Every
//! decision is audited and fails closed.

mod admission;
mod attestation;
mod audit;
mod driver;
mod error;
mod policy;
mod provenance;
mod reference;
mod release;
mod time;

pub use admission::{AdmittedImage, ImageAdmission};
pub use attestation::{MAX_ATTESTATION_BYTES, MAX_ATTESTATIONS};
pub use audit::{
    ADMISSION_AUDIT_VERSION, AdmissionAuditDecision, AdmissionAuditError, AdmissionAuditEvent,
    AdmissionAuditSink, InMemoryAdmissionAuditSink,
};
pub use driver::{AdmittedSandboxDriver, AttestationFuture, AttestationSource};
pub use error::{
    ADMISSION_ERROR_VERSION, AdmissionError, AdmissionErrorCode, AdmissionErrorEnvelope,
};
pub use policy::{
    MAX_ALLOWED_BUILDERS, MAX_ALLOWED_REPOSITORIES, MAX_REVOKED_DIGESTS, MAX_SCAN_AGE_SECONDS,
    MAX_TRUSTED_KEYS, MAX_VULNERABILITY_WAIVERS, TRUST_POLICY_VERSION, TrustPolicy,
};
pub use provenance::{
    BuildContext, EVIDENCE_BUILD_TYPE, PROVENANCE_TRUST_VERSION, ProvenanceError,
    ProvenanceErrorCode, ProvenanceKey, ProvenanceTrust, VerifiedProvenance, sign_evidence,
    verify_evidence,
};
pub use reference::{ImageReference, MAX_IMAGE_REFERENCE_BYTES};
pub use release::{
    MAX_SCAN_REPORT_BYTES, RELEASE_BUILD_TYPE, RELEASE_BUILDER_ID, RELEASE_IMAGES,
    RELEASE_MAX_SCAN_AGE_SECONDS, RELEASE_MAX_WAIVER_SECONDS, ReleaseAttestations, ReleaseImage,
    ReleaseWaiver, release_trust_policy, sign_release_attestations,
};
