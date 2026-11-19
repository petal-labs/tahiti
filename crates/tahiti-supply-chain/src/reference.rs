use std::fmt;

use crate::{AdmissionError, AdmissionErrorCode};

pub const MAX_IMAGE_REFERENCE_BYTES: usize = 512;
const DIGEST_PREFIX: &str = "sha256:";
const DIGEST_HEX_BYTES: usize = 64;

/// A digest-pinned image reference: `registry/path@sha256:<64 hex>`.
///
/// Tags are refused even beside a digest: a tag is mutable, so naming one
/// suggests the caller trusts a name rather than the bytes.
#[derive(Clone, Eq, PartialEq)]
pub struct ImageReference {
    repository: String,
    digest: String,
}

impl ImageReference {
    /// Parses a reference.
    ///
    /// # Errors
    ///
    /// Returns `MutableReference` for a reference without a digest or with a
    /// tag, and `InvalidReference` for anything else that is malformed.
    pub fn parse(value: &str) -> Result<Self, AdmissionError> {
        let invalid = || AdmissionError::new(AdmissionErrorCode::InvalidReference);
        if value.is_empty() || value.len() > MAX_IMAGE_REFERENCE_BYTES {
            return Err(invalid());
        }
        let Some((name, digest)) = value.split_once('@') else {
            return Err(if valid_name(strip_tag(value)) {
                AdmissionError::new(AdmissionErrorCode::MutableReference)
            } else {
                invalid()
            });
        };
        if !valid_digest(digest) {
            return Err(invalid());
        }
        let untagged = strip_tag(name);
        if !valid_name(untagged) {
            return Err(invalid());
        }
        if untagged != name {
            return Err(AdmissionError::new(AdmissionErrorCode::MutableReference));
        }
        Ok(Self {
            repository: name.to_owned(),
            digest: digest.to_owned(),
        })
    }

    /// Returns `registry/path`, without the digest.
    #[must_use]
    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// Returns `sha256:<64 hex>`.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Returns the digest's hexadecimal part.
    pub(crate) fn digest_hex(&self) -> &str {
        &self.digest[DIGEST_PREFIX.len()..]
    }
}

impl fmt::Debug for ImageReference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "ImageReference({}@{})",
            self.repository, self.digest
        )
    }
}

/// Removes a `:tag` from the last path component, if there is one. A colon
/// in the registry, before the first `/`, is a port, not a tag.
fn strip_tag(name: &str) -> &str {
    let last = name.rfind('/').map_or(0, |index| index + 1);
    match name[last..].find(':') {
        Some(colon) if last > 0 => &name[..last + colon],
        _ => name,
    }
}

pub(crate) fn valid_digest(value: &str) -> bool {
    value.strip_prefix(DIGEST_PREFIX).is_some_and(|hex| {
        hex.len() == DIGEST_HEX_BYTES
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// Accepts `registry/component(/component)*`: a lowercase DNS registry with
/// an optional port, and lowercase path components.
pub(crate) fn valid_name(name: &str) -> bool {
    let Some((registry, path)) = name.split_once('/') else {
        return false;
    };
    valid_registry(registry) && path.split('/').all(valid_component)
}

fn valid_registry(registry: &str) -> bool {
    let (host, port) = match registry.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (registry, None),
    };
    let valid_port = port.is_none_or(|port| {
        !port.is_empty() && port.len() <= 5 && port.bytes().all(|byte| byte.is_ascii_digit())
    });
    let labels: Vec<_> = host.split('.').collect();
    valid_port
        && (labels.len() >= 2 || host == "localhost")
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

fn valid_component(component: &str) -> bool {
    let bytes = component.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(byte))
}
