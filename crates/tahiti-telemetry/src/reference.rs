use std::fmt;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::TelemetryError;

/// The shortest accepted reference key.
pub const MIN_REFERENCE_KEY_BYTES: usize = 32;
const DOMAIN: &[u8] = b"tahiti.telemetry.v1";
const REFERENCE_BYTES: usize = 16;

/// What a reference stands for. Each kind is a separate HMAC domain, so the
/// same value never yields the same reference under two kinds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReferenceKind {
    Run,
    Sandbox,
    Request,
    Approval,
    Artifact,
    /// A workspace path, for file operation audit (#77).
    Path,
}

impl ReferenceKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::Sandbox => "sandbox",
            Self::Request => "request",
            Self::Approval => "approval",
            Self::Artifact => "artifact",
            Self::Path => "path",
        }
    }
}

/// Turns identifiers into keyed references, `ref:<kind>:<32 hex>`, so events
/// correlate in a shared telemetry backend without carrying real IDs. Anyone
/// holding the deployment key can recompute a reference from an ID in the
/// authoritative audit; nobody else can reverse or guess one.
///
/// Every reference is scoped, so equal IDs in different tenants never share
/// a reference: a run is unique per deployment and has an empty scope;
/// sandbox, request, and approval references are scoped by their run; an
/// artifact or path reference is scoped by its workspace binding.
pub struct Pseudonymizer {
    key: Zeroizing<Vec<u8>>,
}

impl Pseudonymizer {
    /// Creates a pseudonymizer from a deployment key.
    ///
    /// # Errors
    ///
    /// Rejects keys shorter than [`MIN_REFERENCE_KEY_BYTES`].
    pub fn new(key: &[u8]) -> Result<Self, TelemetryError> {
        if key.len() < MIN_REFERENCE_KEY_BYTES {
            return Err(TelemetryError::invalid_key());
        }
        Ok(Self {
            key: Zeroizing::new(key.to_vec()),
        })
    }

    /// Returns the reference for one identifier within one scope.
    #[must_use]
    pub fn reference(&self, kind: ReferenceKind, scope: &str, value: &str) -> String {
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&self.key) else {
            unreachable!("HMAC accepts keys of any length");
        };
        // Each field is length-prefixed, so no choice of scope and value can
        // produce the same input as another.
        for field in [
            DOMAIN,
            kind.as_str().as_bytes(),
            scope.as_bytes(),
            value.as_bytes(),
        ] {
            mac.update(&(field.len() as u64).to_be_bytes());
            mac.update(field);
        }
        let digest = mac.finalize().into_bytes();
        format!("ref:{}:{}", kind.as_str(), hex(&digest[..REFERENCE_BYTES]))
    }
}

impl fmt::Debug for Pseudonymizer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Pseudonymizer { redacted: true }")
    }
}

/// Encodes bytes as lowercase hexadecimal.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| {
            [
                DIGITS[usize::from(byte >> 4)],
                DIGITS[usize::from(byte & 0x0f)],
            ]
        })
        .map(char::from)
        .collect()
}
