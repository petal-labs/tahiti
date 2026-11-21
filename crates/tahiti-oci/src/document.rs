//! The OCI documents a fetch reads, decoded into typed, bounded values.
//! Anything else in them, such as annotations, is ignored.

use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tahiti_azure::{AzureError, AzureErrorKind};

use crate::config::DSSE_ARTIFACT_TYPE;

pub(crate) const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub(crate) const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
/// The most descriptors one referrers answer may list.
pub const MAX_REFERRERS: usize = 256;
/// The largest referrers answer read.
pub const MAX_REFERRERS_BYTES: usize = 1_048_576;
/// The largest referrer manifest read.
pub const MAX_MANIFEST_BYTES: usize = 65_536;

pub(crate) fn malformed() -> AzureError {
    AzureError::of(AzureErrorKind::Malformed)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDescriptor {
    media_type: String,
    digest: String,
    size: u64,
    #[serde(default)]
    artifact_type: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawIndex {
    schema_version: u32,
    media_type: String,
    manifests: Vec<RawDescriptor>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawManifest {
    schema_version: u32,
    media_type: String,
    #[serde(default)]
    artifact_type: Option<String>,
    layers: Vec<RawDescriptor>,
    #[serde(default)]
    subject: Option<RawDescriptor>,
}

/// Content named by its digest and size.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Content {
    pub(crate) digest: String,
    pub(crate) size: usize,
}

impl Content {
    fn of(descriptor: &RawDescriptor, limit: usize) -> Result<Self, AzureError> {
        let size = usize::try_from(descriptor.size).map_err(|_error| malformed())?;
        if !valid_digest(&descriptor.digest) {
            return Err(malformed());
        }
        if size > limit {
            return Err(AzureError::of(AzureErrorKind::TooLarge));
        }
        Ok(Self {
            digest: descriptor.digest.clone(),
            size,
        })
    }

    /// Checks that `bytes` are exactly this content.
    pub(crate) fn verify(&self, bytes: &[u8]) -> Result<(), AzureError> {
        if bytes.len() == self.size && sha256(bytes) == self.digest {
            Ok(())
        } else {
            Err(malformed())
        }
    }
}

/// The attestation manifests among an image's referrers. Referrers of
/// any other type, such as other signature formats, are skipped.
pub(crate) fn attestation_manifests(
    answer: &[u8],
    max_attestations: usize,
) -> Result<Vec<Content>, AzureError> {
    let index: RawIndex = serde_json::from_slice(answer).map_err(|_error| malformed())?;
    if index.schema_version != 2 || index.media_type != OCI_INDEX {
        return Err(malformed());
    }
    if index.manifests.len() > MAX_REFERRERS {
        return Err(AzureError::of(AzureErrorKind::TooLarge));
    }
    let mut manifests: Vec<Content> = Vec::new();
    for descriptor in &index.manifests {
        if descriptor.media_type != OCI_MANIFEST
            || descriptor.artifact_type.as_deref() != Some(DSSE_ARTIFACT_TYPE)
        {
            continue;
        }
        let content = Content::of(descriptor, MAX_MANIFEST_BYTES)?;
        if !manifests.contains(&content) {
            manifests.push(content);
        }
    }
    if manifests.len() > max_attestations {
        return Err(AzureError::of(AzureErrorKind::TooLarge));
    }
    Ok(manifests)
}

/// The envelope layer of an attestation manifest that is exactly
/// `manifest` and refers to `subject`.
pub(crate) fn envelope_layer(
    manifest: &Content,
    bytes: &[u8],
    subject: &str,
    max_envelope_bytes: usize,
) -> Result<Content, AzureError> {
    manifest.verify(bytes)?;
    let parsed: RawManifest = serde_json::from_slice(bytes).map_err(|_error| malformed())?;
    let refers_to_subject = parsed
        .subject
        .as_ref()
        .is_some_and(|referred| referred.digest == subject);
    let [layer] = parsed.layers.as_slice() else {
        return Err(malformed());
    };
    if parsed.schema_version != 2
        || parsed.media_type != OCI_MANIFEST
        || parsed.artifact_type.as_deref() != Some(DSSE_ARTIFACT_TYPE)
        || !refers_to_subject
        || layer.media_type != DSSE_ARTIFACT_TYPE
    {
        return Err(malformed());
    }
    Content::of(layer, max_envelope_bytes)
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::from("sha256:"), |mut digest, byte| {
            use std::fmt::Write as _;
            let _infallible = write!(digest, "{byte:02x}");
            digest
        })
}

fn valid_digest(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}
