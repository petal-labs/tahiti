//! A workspace volume's record, kept on its claim and protected by an
//! HMAC, and its verification against the claim's live storage class and
//! volume.

use std::collections::BTreeMap;

use hmac::{Hmac, Mac};
use k8s_openapi::api::{
    core::v1::{PersistentVolume, PersistentVolumeClaim},
    storage::v1::StorageClass,
};
use sha2::Sha256;
use tahiti_workspace::{KeyReference, VolumeBackendError, WorkspaceVolumeRecord};

use crate::config::{AZURE_DISK_DRIVER, DiskCatalog, DiskClass, RecordKey};

pub(crate) const VOLUME_ID: &str = "tahiti.dev/volume-id";
pub(crate) const OWNER_BINDING: &str = "tahiti.dev/owner-binding";
pub(crate) const KEY_REFERENCE: &str = "tahiti.dev/key-reference";
pub(crate) const ENCRYPTED: &str = "tahiti.dev/encrypted-at-rest";
pub(crate) const ABANDONED: &str = "tahiti.dev/abandoned";
pub(crate) const RECORD_MAC: &str = "tahiti.dev/record-mac";
pub(crate) const ATTACHED_COMPUTE: &str = "tahiti.dev/attached-compute";
pub(crate) const ATTACHMENT_MAC: &str = "tahiti.dev/attachment-mac";
pub(crate) const COMPONENT: &str = "tahiti.dev/component";
pub(crate) const WORKSPACE_VOLUME: &str = "workspace-volume";
/// Exactly one pod may mount a workspace disk.
pub(crate) const ACCESS_MODE: &str = "ReadWriteOncePod";
const DISK_ENCRYPTION_SET: &str = "diskEncryptionSetID";
const RETAIN: &str = "Retain";

type HmacSha256 = Hmac<Sha256>;

/// The claim's name for a volume ID, `vol_<32 hex>`.
pub(crate) fn claim_name(volume_id: &str) -> Option<String> {
    let hex = volume_id.strip_prefix("vol_")?;
    (hex.len() == 32
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    .then(|| format!("tahiti-ws-{hex}"))
}

fn mac(key: &RecordKey, domain: &str, fields: &[&str]) -> HmacSha256 {
    // HMAC takes a key of any length.
    let mut mac = HmacSha256::new_from_slice(&key.0).unwrap_or_else(|_never| unreachable!());
    mac.update(domain.as_bytes());
    for field in fields {
        mac.update(b"\0");
        mac.update(field.as_bytes());
    }
    mac
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        use std::fmt::Write as _;
        let _infallible = write!(text, "{byte:02x}");
        text
    })
}

fn verify_mac(mac: HmacSha256, expected: &str) -> bool {
    let Some(bytes) = unhex(expected) else {
        return false;
    };
    mac.verify_slice(&bytes).is_ok()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() != 64 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(text.get(index..index + 2)?, 16).ok())
        .collect()
}

fn flag(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

/// The record's fields as they are protected.
struct Fields<'a> {
    volume_id: &'a str,
    owner_binding: &'a str,
    key_reference: &'a str,
    encrypted: &'a str,
    abandoned: &'a str,
    storage_class: &'a str,
}

impl Fields<'_> {
    fn mac(&self, key: &RecordKey) -> HmacSha256 {
        mac(
            key,
            "tahiti-disk-record-v1",
            &[
                self.volume_id,
                self.owner_binding,
                self.key_reference,
                self.encrypted,
                self.abandoned,
                self.storage_class,
            ],
        )
    }
}

/// The annotations of a new claim for `desired`, on `class`.
pub(crate) fn annotations(
    desired: &WorkspaceVolumeRecord,
    class: &DiskClass,
    key: &RecordKey,
) -> BTreeMap<String, String> {
    let fields = Fields {
        volume_id: desired.volume_id(),
        owner_binding: desired.owner_binding(),
        key_reference: desired.key_reference().as_str(),
        encrypted: flag(desired.encrypted_at_rest()),
        abandoned: flag(desired.abandoned()),
        storage_class: &class.storage_class,
    };
    BTreeMap::from([
        (VOLUME_ID.to_owned(), fields.volume_id.to_owned()),
        (OWNER_BINDING.to_owned(), fields.owner_binding.to_owned()),
        (KEY_REFERENCE.to_owned(), fields.key_reference.to_owned()),
        (ENCRYPTED.to_owned(), fields.encrypted.to_owned()),
        (ABANDONED.to_owned(), fields.abandoned.to_owned()),
        (
            RECORD_MAC.to_owned(),
            hex(&fields.mac(key).finalize().into_bytes()),
        ),
    ])
}

/// Who a claim says holds it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Holder {
    Nobody,
    Compute(String),
    /// A holder annotation without a valid MAC, or a MAC without a holder.
    Unverifiable,
}

pub(crate) fn holder(claim: &PersistentVolumeClaim, volume_id: &str, key: &RecordKey) -> Holder {
    let annotations = claim.metadata.annotations.as_ref();
    let compute = annotations.and_then(|all| all.get(ATTACHED_COMPUTE));
    let tag = annotations.and_then(|all| all.get(ATTACHMENT_MAC));
    match (compute, tag) {
        (None, None) => Holder::Nobody,
        (Some(compute), Some(tag)) if verify_mac(attachment_mac(key, volume_id, compute), tag) => {
            Holder::Compute(compute.clone())
        }
        _other => Holder::Unverifiable,
    }
}

fn attachment_mac(key: &RecordKey, volume_id: &str, compute_id: &str) -> HmacSha256 {
    mac(key, "tahiti-disk-attachment-v1", &[volume_id, compute_id])
}

/// Sets or clears the claim's holder.
pub(crate) fn set_holder(
    claim: &mut PersistentVolumeClaim,
    volume_id: &str,
    compute_id: Option<&str>,
    key: &RecordKey,
) {
    let annotations = claim.metadata.annotations.get_or_insert_with(BTreeMap::new);
    if let Some(compute) = compute_id {
        annotations.insert(ATTACHED_COMPUTE.to_owned(), compute.to_owned());
        annotations.insert(
            ATTACHMENT_MAC.to_owned(),
            hex(&attachment_mac(key, volume_id, compute)
                .finalize()
                .into_bytes()),
        );
    } else {
        annotations.remove(ATTACHED_COMPUTE);
        annotations.remove(ATTACHMENT_MAC);
    }
}

/// What the cluster holds for one claim, read before verifying it.
pub(crate) struct Observed<'a> {
    pub(crate) claim: &'a PersistentVolumeClaim,
    /// The claim's storage class, or `None` when it does not exist.
    pub(crate) storage_class: Option<&'a StorageClass>,
    /// The bound volume, when the claim names one and it exists.
    pub(crate) volume: Option<&'a PersistentVolume>,
}

/// The record a claim holds.
///
/// A claim that is not a Tahiti workspace claim for `volume_id` is a
/// conflict. A claim whose record or encryption cannot be verified (a bad
/// MAC, a storage class or volume that is not this key's Disk Encryption
/// Set, or anything but a single-pod Azure Disk claim) is returned as
/// unencrypted, so the manager refuses it as an integrity failure without
/// touching its data. A claim being deleted, or whose disk is gone, is
/// abandoned.
pub(crate) fn record(
    observed: &Observed<'_>,
    volume_id: &str,
    catalog: &DiskCatalog,
    key: &RecordKey,
) -> Result<WorkspaceVolumeRecord, VolumeBackendError> {
    let claim = observed.claim;
    let annotation = |name: &str| {
        claim
            .metadata
            .annotations
            .as_ref()
            .and_then(|all| all.get(name))
            .map(String::as_str)
    };
    let ours = claim_name(volume_id)
        .is_some_and(|name| claim.metadata.name.as_deref() == Some(&name))
        && annotation(VOLUME_ID) == Some(volume_id);
    let (Some(owner), Some(reference), Some(encrypted), Some(abandoned), Some(tag)) = (
        annotation(OWNER_BINDING),
        annotation(KEY_REFERENCE),
        annotation(ENCRYPTED),
        annotation(ABANDONED),
        annotation(RECORD_MAC),
    ) else {
        return Err(VolumeBackendError::conflict());
    };
    if !ours || !matches!(encrypted, "true" | "false") || !matches!(abandoned, "true" | "false") {
        return Err(VolumeBackendError::conflict());
    }
    let key_reference =
        KeyReference::new(reference).map_err(|_error| VolumeBackendError::conflict())?;
    let spec = claim.spec.as_ref();
    let storage_class = spec
        .and_then(|spec| spec.storage_class_name.as_deref())
        .unwrap_or_default();
    let authentic = verify_mac(
        Fields {
            volume_id,
            owner_binding: owner,
            key_reference: reference,
            encrypted,
            abandoned,
            storage_class,
        }
        .mac(key),
        tag,
    );
    let single_pod = spec
        .and_then(|spec| spec.access_modes.as_deref())
        .is_some_and(|modes| modes == [ACCESS_MODE]);
    let class = catalog
        .for_key(&key_reference)
        .filter(|class| class.storage_class == storage_class);
    let bound = spec.and_then(|spec| spec.volume_name.as_deref());
    let encrypted_disks = class.is_some_and(|class| {
        observed
            .storage_class
            .is_some_and(|found| storage_class_encrypts(found, class))
            && match (bound, observed.volume) {
                (None, _) => true,
                (Some(_name), Some(volume)) => volume_encrypts(volume, claim, class),
                // The disk is gone, so there is nothing to encrypt. The
                // claim is abandoned, and nothing of it ever attaches, but
                // its signed record can still be retired (#189).
                (Some(_name), None) => true,
            }
    });
    WorkspaceVolumeRecord::from_metadata(
        volume_id,
        owner,
        key_reference,
        encrypted == "true" && authentic && single_pod && encrypted_disks,
        abandoned == "true" || terminating(observed),
    )
    .map_err(|_error| VolumeBackendError::conflict())
}

/// Whether the claim is being deleted, or its disk is gone: it can only be
/// destroyed, never recovered.
pub(crate) fn terminating(observed: &Observed<'_>) -> bool {
    let claim = observed.claim;
    let bound = claim
        .spec
        .as_ref()
        .and_then(|spec| spec.volume_name.as_deref());
    claim.metadata.deletion_timestamp.is_some()
        || bound.is_some() && observed.volume.is_none()
        || claim
            .status
            .as_ref()
            .and_then(|status| status.phase.as_deref())
            == Some("Lost")
}

/// Whether the claim carries the retirement marker. Only meaningful once
/// [`record`] has verified the claim's MAC.
pub(crate) fn retired(claim: &PersistentVolumeClaim) -> bool {
    claim
        .metadata
        .annotations
        .as_ref()
        .and_then(|all| all.get(ABANDONED))
        .is_some_and(|value| value == "true")
}

/// Re-signs the claim's verified `record` with the retirement marker set
/// to `retired`, leaving every other field as it is.
pub(crate) fn set_retired(
    claim: &mut PersistentVolumeClaim,
    record: &WorkspaceVolumeRecord,
    retired: bool,
    key: &RecordKey,
) {
    let storage_class = claim
        .spec
        .as_ref()
        .and_then(|spec| spec.storage_class_name.clone())
        .unwrap_or_default();
    let fields = Fields {
        volume_id: record.volume_id(),
        owner_binding: record.owner_binding(),
        key_reference: record.key_reference().as_str(),
        encrypted: flag(true),
        abandoned: flag(retired),
        storage_class: &storage_class,
    };
    let tag = hex(&fields.mac(key).finalize().into_bytes());
    let annotations = claim.metadata.annotations.get_or_insert_with(BTreeMap::new);
    annotations.insert(ABANDONED.to_owned(), flag(retired).to_owned());
    annotations.insert(RECORD_MAC.to_owned(), tag);
}

fn parameter<'a>(parameters: Option<&'a BTreeMap<String, String>>, name: &str) -> Option<&'a str> {
    parameters?
        .iter()
        .find(|(key, _value)| key.eq_ignore_ascii_case(name))
        .map(|(_key, value)| value.as_str())
}

pub(crate) fn storage_class_encrypts(found: &StorageClass, class: &DiskClass) -> bool {
    found.metadata.name.as_deref() == Some(class.storage_class.as_str())
        && found.provisioner == AZURE_DISK_DRIVER
        && found.reclaim_policy.as_deref() == Some(RETAIN)
        && parameter(found.parameters.as_ref(), DISK_ENCRYPTION_SET)
            .is_some_and(|set| set.eq_ignore_ascii_case(&class.disk_encryption_set))
}

fn volume_encrypts(
    volume: &PersistentVolume,
    claim: &PersistentVolumeClaim,
    class: &DiskClass,
) -> bool {
    let Some(spec) = volume.spec.as_ref() else {
        return false;
    };
    let csi = spec.csi.as_ref();
    let claimed_by_this = spec.claim_ref.as_ref().is_some_and(|reference| {
        reference.name == claim.metadata.name
            && reference.namespace == claim.metadata.namespace
            && reference.uid == claim.metadata.uid
    });
    volume.metadata.name.as_deref()
        == claim
            .spec
            .as_ref()
            .and_then(|spec| spec.volume_name.as_deref())
        && claimed_by_this
        && spec.storage_class_name.as_deref() == Some(class.storage_class.as_str())
        && spec.persistent_volume_reclaim_policy.as_deref() == Some(RETAIN)
        && csi.is_some_and(|csi| csi.driver == AZURE_DISK_DRIVER)
        && parameter(
            csi.and_then(|csi| csi.volume_attributes.as_ref()),
            DISK_ENCRYPTION_SET,
        )
        .is_some_and(|set| set.eq_ignore_ascii_case(&class.disk_encryption_set))
}
