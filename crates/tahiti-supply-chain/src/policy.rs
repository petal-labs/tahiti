use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use ed25519_dalek::VerifyingKey;
use serde::Deserialize;

use crate::reference::{valid_digest, valid_name};
use crate::{AdmissionError, AdmissionErrorCode};

/// The schema version of a trust policy document.
pub const TRUST_POLICY_VERSION: u16 = 1;
pub const MAX_TRUSTED_KEYS: usize = 16;
pub const MAX_ALLOWED_REPOSITORIES: usize = 256;
pub const MAX_ALLOWED_BUILDERS: usize = 16;
pub const MAX_REVOKED_DIGESTS: usize = 4_096;
pub const MAX_VULNERABILITY_WAIVERS: usize = 256;
pub const MAX_SCAN_AGE_SECONDS: u64 = 30 * 24 * 60 * 60;
const MAX_POLICY_BYTES: usize = 1_048_576;
const MAX_TEXT_BYTES: usize = 256;

/// A vulnerability accepted for one digest until an expiry.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Waiver {
    pub(crate) digest: String,
    pub(crate) vulnerability_id: String,
    pub(crate) expires_unix_ms: u64,
}

/// An immutable, revisioned image trust policy.
///
/// Every field is exact: repositories, builders, digests, and key IDs are
/// compared whole, never as prefixes or patterns. An image is admitted only
/// when the policy positively trusts everything about it.
#[derive(Clone)]
pub struct TrustPolicy {
    revision: u64,
    pub(crate) keys: BTreeMap<String, VerifyingKey>,
    pub(crate) repositories: BTreeSet<String>,
    pub(crate) builders: BTreeSet<String>,
    pub(crate) revoked_digests: BTreeSet<String>,
    pub(crate) revoked_keys: BTreeSet<String>,
    pub(crate) max_scan_age_ms: u64,
    pub(crate) waivers: Vec<Waiver>,
}

impl TrustPolicy {
    /// Decodes a policy strictly: another schema version, an unknown field,
    /// trailing data, or any value outside its bounds fails.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for any invalid document.
    pub fn from_json(document: &[u8]) -> Result<Self, AdmissionError> {
        let invalid = || AdmissionError::new(AdmissionErrorCode::Configuration);
        if document.len() > MAX_POLICY_BYTES {
            return Err(invalid());
        }
        let probe: VersionProbe = serde_json::from_slice(document).map_err(|_error| invalid())?;
        if probe.version != TRUST_POLICY_VERSION {
            return Err(invalid());
        }
        let wire: PolicyWire = serde_json::from_slice(document).map_err(|_error| invalid())?;
        wire.validate().ok_or_else(invalid)
    }

    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Reports whether a key is trusted and not revoked.
    pub(crate) fn key(&self, key_id: &str) -> Option<&VerifyingKey> {
        if self.revoked_keys.contains(key_id) {
            return None;
        }
        self.keys.get(key_id)
    }

    /// Reports whether an unexpired waiver covers this finding.
    pub(crate) fn waived(&self, digest: &str, vulnerability_id: &str, now_unix_ms: u64) -> bool {
        self.waivers.iter().any(|waiver| {
            waiver.digest == digest
                && waiver.vulnerability_id == vulnerability_id
                && waiver.expires_unix_ms > now_unix_ms
        })
    }
}

impl fmt::Debug for TrustPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "TrustPolicy {{ revision: {}, redacted: true }}",
            self.revision
        )
    }
}

#[derive(Deserialize)]
struct VersionProbe {
    version: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyWire {
    #[serde(rename = "version")]
    _version: u16,
    revision: u64,
    trusted_keys: Vec<KeyWire>,
    allowed_repositories: Vec<String>,
    allowed_builders: Vec<String>,
    revoked_digests: Vec<String>,
    revoked_key_ids: Vec<String>,
    max_scan_age_seconds: u64,
    vulnerability_waivers: Vec<WaiverWire>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyWire {
    key_id: String,
    public_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WaiverWire {
    digest: String,
    vulnerability_id: String,
    expires_unix_ms: u64,
}

impl PolicyWire {
    fn validate(self) -> Option<TrustPolicy> {
        let within = self.revision > 0
            && (1..=MAX_TRUSTED_KEYS).contains(&self.trusted_keys.len())
            && (1..=MAX_ALLOWED_REPOSITORIES).contains(&self.allowed_repositories.len())
            && (1..=MAX_ALLOWED_BUILDERS).contains(&self.allowed_builders.len())
            && self.revoked_digests.len() <= MAX_REVOKED_DIGESTS
            && self.revoked_key_ids.len() <= MAX_TRUSTED_KEYS
            && self.vulnerability_waivers.len() <= MAX_VULNERABILITY_WAIVERS
            && (1..=MAX_SCAN_AGE_SECONDS).contains(&self.max_scan_age_seconds);
        if !within {
            return None;
        }
        let mut keys = BTreeMap::new();
        for key in self.trusted_keys {
            if !valid_code(&key.key_id) {
                return None;
            }
            let verifying = decode_key(&key.public_key)?;
            if keys.insert(key.key_id, verifying).is_some() {
                return None;
            }
        }
        let repositories = unique(self.allowed_repositories, valid_name)?;
        let builders = unique(self.allowed_builders, |builder| {
            builder.starts_with("https://") && valid_text(builder)
        })?;
        let revoked_digests = unique(self.revoked_digests, valid_digest)?;
        let revoked_keys = unique(self.revoked_key_ids, |key_id| keys.contains_key(key_id))?;
        let mut waivers = Vec::with_capacity(self.vulnerability_waivers.len());
        for waiver in self.vulnerability_waivers {
            if !valid_digest(&waiver.digest)
                || !valid_code(&waiver.vulnerability_id.to_ascii_lowercase())
                || waiver.expires_unix_ms == 0
            {
                return None;
            }
            waivers.push(Waiver {
                digest: waiver.digest,
                vulnerability_id: waiver.vulnerability_id,
                expires_unix_ms: waiver.expires_unix_ms,
            });
        }
        Some(TrustPolicy {
            revision: self.revision,
            keys,
            repositories,
            builders,
            revoked_digests,
            revoked_keys,
            max_scan_age_ms: self.max_scan_age_seconds * 1_000,
            waivers,
        })
    }
}

/// Collects values that are each valid and pairwise distinct.
fn unique(values: Vec<String>, valid: impl Fn(&str) -> bool) -> Option<BTreeSet<String>> {
    let count = values.len();
    let set: BTreeSet<String> = values.into_iter().filter(|value| valid(value)).collect();
    (set.len() == count).then_some(set)
}

fn decode_key(hex: &str) -> Option<VerifyingKey> {
    if hex.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    VerifyingKey::from_bytes(&bytes).ok()
}

/// Accepts a short lowercase identifier, such as a key ID.
pub(crate) fn valid_code(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._:-".contains(&byte)
        })
}

fn valid_text(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TEXT_BYTES
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}
