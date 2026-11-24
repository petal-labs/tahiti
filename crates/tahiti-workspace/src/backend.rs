use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use sha2::{Digest, Sha256};

use crate::{KeyReference, WorkspaceVolumeAttachment, WorkspaceVolumeError, WorkspaceVolumeTarget};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VolumeBackendErrorCode {
    NotFound,
    Conflict,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VolumeBackendError {
    code: VolumeBackendErrorCode,
}

impl VolumeBackendError {
    const fn new(code: VolumeBackendErrorCode) -> Self {
        Self { code }
    }

    #[must_use]
    pub const fn not_found() -> Self {
        Self::new(VolumeBackendErrorCode::NotFound)
    }

    #[must_use]
    pub const fn conflict() -> Self {
        Self::new(VolumeBackendErrorCode::Conflict)
    }

    #[must_use]
    pub const fn unavailable() -> Self {
        Self::new(VolumeBackendErrorCode::Unavailable)
    }

    #[must_use]
    pub const fn code(&self) -> VolumeBackendErrorCode {
        self.code
    }
}

impl fmt::Display for VolumeBackendError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("workspace volume backend operation failed")
    }
}

impl Error for VolumeBackendError {}

#[derive(Clone, Eq, PartialEq)]
pub struct WorkspaceVolumeRecord {
    volume_id: String,
    owner_binding: String,
    key_reference: KeyReference,
    encrypted_at_rest: bool,
    abandoned: bool,
}

impl WorkspaceVolumeRecord {
    pub(crate) fn new(volume_id: &str, owner_binding: &str, key_reference: KeyReference) -> Self {
        Self {
            volume_id: volume_id.to_owned(),
            owner_binding: owner_binding.to_owned(),
            key_reference,
            encrypted_at_rest: true,
            abandoned: false,
        }
    }

    /// Reconstructs validated metadata returned by a durable backend adapter.
    ///
    /// # Errors
    ///
    /// Rejects malformed opaque identifiers before manager integrity checks.
    pub fn from_metadata(
        volume_id: impl Into<String>,
        owner_binding: impl Into<String>,
        key_reference: KeyReference,
        encrypted_at_rest: bool,
        abandoned: bool,
    ) -> Result<Self, WorkspaceVolumeError> {
        let volume_id = volume_id.into();
        let owner_binding = owner_binding.into();
        if !valid_volume_id(&volume_id) || !valid_digest(&owner_binding) {
            return Err(WorkspaceVolumeError::invalid_request());
        }
        Ok(Self {
            volume_id,
            owner_binding,
            key_reference,
            encrypted_at_rest,
            abandoned,
        })
    }

    #[must_use]
    pub fn volume_id(&self) -> &str {
        &self.volume_id
    }

    #[must_use]
    pub fn owner_binding(&self) -> &str {
        &self.owner_binding
    }

    #[must_use]
    pub const fn key_reference(&self) -> &KeyReference {
        &self.key_reference
    }

    #[must_use]
    pub const fn encrypted_at_rest(&self) -> bool {
        self.encrypted_at_rest
    }

    #[must_use]
    pub const fn abandoned(&self) -> bool {
        self.abandoned
    }
}

impl fmt::Debug for WorkspaceVolumeRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WorkspaceVolumeRecord { redacted: true }")
    }
}

/// A volume's live resource, as an operator lifecycle command sees it
/// (#189). It reads metadata only.
#[derive(Clone, Eq, PartialEq)]
pub struct VolumeResource {
    resource_uid: String,
    record: WorkspaceVolumeRecord,
    retired: bool,
    terminating: bool,
    holder: Option<String>,
}

impl VolumeResource {
    /// # Errors
    ///
    /// Rejects a malformed resource UID or holder.
    pub fn new(
        resource_uid: &str,
        record: WorkspaceVolumeRecord,
        retired: bool,
        terminating: bool,
        holder: Option<&str>,
    ) -> Result<Self, WorkspaceVolumeError> {
        crate::model::validate_resource_uid(resource_uid)?;
        if let Some(holder) = holder {
            crate::model::validate_compute_id(holder)?;
        }
        Ok(Self {
            resource_uid: resource_uid.to_owned(),
            record,
            retired,
            terminating,
            holder: holder.map(str::to_owned),
        })
    }

    /// The identity of this one disk instance, such as a Kubernetes UID. A
    /// volume deleted and created again has a new one.
    #[must_use]
    pub fn resource_uid(&self) -> &str {
        &self.resource_uid
    }

    /// The verified record. It is abandoned when retired or terminating.
    #[must_use]
    pub const fn record(&self) -> &WorkspaceVolumeRecord {
        &self.record
    }

    /// Whether the record carries the signed retirement marker.
    #[must_use]
    pub const fn retired(&self) -> bool {
        self.retired
    }

    /// Whether the volume is being deleted or its disk is gone.
    #[must_use]
    pub const fn terminating(&self) -> bool {
        self.terminating
    }

    #[must_use]
    pub fn holder(&self) -> Option<&str> {
        self.holder.as_deref()
    }
}

impl fmt::Debug for VolumeResource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VolumeResource { redacted: true }")
    }
}

pub trait WorkspaceVolumeBackend: Send + Sync {
    /// Atomically creates one encrypted volume or returns the existing record.
    ///
    /// # Errors
    ///
    /// Returns a sanitized storage error without exposing volume content.
    fn ensure(
        &self,
        desired: &WorkspaceVolumeRecord,
    ) -> Result<WorkspaceVolumeRecord, VolumeBackendError>;

    /// Reads metadata only; implementations must not read payload bytes.
    ///
    /// # Errors
    ///
    /// Returns a sanitized storage error.
    fn inspect(&self, volume_id: &str) -> Result<WorkspaceVolumeRecord, VolumeBackendError>;

    /// Computes the durable content checksum only while the volume is detached.
    ///
    /// Implementations must compute this from disk state without returning file
    /// bytes, process memory, browser state, credentials, or other runtime state.
    ///
    /// # Errors
    ///
    /// Returns a conflict when a writer remains attached.
    fn snapshot_checksum(&self, volume_id: &str) -> Result<String, VolumeBackendError>;

    /// Atomically verifies detached disk contents and attaches replacement compute.
    ///
    /// # Errors
    ///
    /// Returns a conflict when the checksum changed or another writer is attached.
    fn attach_snapshot(
        &self,
        volume_id: &str,
        compute_id: &str,
        expected_checksum: &str,
    ) -> Result<(), VolumeBackendError>;

    /// Exclusively attaches a volume to one compute identity.
    ///
    /// # Errors
    ///
    /// Returns a conflict for another live attachment.
    fn attach(&self, volume_id: &str, compute_id: &str) -> Result<(), VolumeBackendError>;

    /// Detaches only the matching compute identity and is idempotent when absent.
    ///
    /// # Errors
    ///
    /// Returns a conflict for a different live attachment.
    fn detach(&self, volume_id: &str, compute_id: &str) -> Result<(), VolumeBackendError>;

    /// Returns the compute that holds the volume, or `None`. Reads metadata
    /// only. A backend that cannot answer is unavailable, so nothing is
    /// released on a guess.
    ///
    /// # Errors
    ///
    /// Returns not found for an unknown volume, a conflict for a holder
    /// that cannot be verified, and unavailable otherwise.
    fn holder(&self, _volume_id: &str) -> Result<Option<String>, VolumeBackendError> {
        Err(VolumeBackendError::unavailable())
    }

    /// The volume's live resource, for operator lifecycle commands. Reads
    /// metadata only. A backend that cannot answer is unavailable.
    ///
    /// # Errors
    ///
    /// Returns not found for an unknown volume, a conflict for a holder that
    /// cannot be verified, and unavailable otherwise.
    fn resource(&self, _volume_id: &str) -> Result<VolumeResource, VolumeBackendError> {
        Err(VolumeBackendError::unavailable())
    }

    /// Sets or clears the signed retirement marker, only on the resource
    /// with `resource_uid`. A retired volume never attaches. Retiring
    /// requires that nothing holds the volume. Setting the marker it
    /// already has is a no-op.
    ///
    /// # Errors
    ///
    /// Returns not found for an unknown volume, and a conflict for another
    /// resource UID, a holder, an unverifiable record, or a concurrent
    /// change.
    fn set_retired(
        &self,
        _volume_id: &str,
        _resource_uid: &str,
        _retired: bool,
    ) -> Result<(), VolumeBackendError> {
        Err(VolumeBackendError::unavailable())
    }
}

#[derive(Clone, Default)]
pub struct MemoryWorkspaceVolumeBackend {
    state: Arc<Mutex<MemoryState>>,
    failing: Arc<AtomicBool>,
    attach_calls: Arc<AtomicUsize>,
    payload_reads: Arc<AtomicUsize>,
    created: Arc<AtomicUsize>,
}

#[derive(Default)]
struct MemoryState {
    volumes: BTreeMap<String, MemoryVolume>,
}

struct MemoryVolume {
    /// The record; its `abandoned` flag is the retirement marker.
    record: WorkspaceVolumeRecord,
    attached_compute: Option<String>,
    payload: Vec<u8>,
    resource_uid: String,
    /// Being deleted, or its disk lost.
    terminating: bool,
}

impl MemoryVolume {
    /// The record as a reader sees it: abandoned when retired or
    /// terminating.
    fn observed(&self) -> WorkspaceVolumeRecord {
        let mut record = self.record.clone();
        record.abandoned |= self.terminating;
        record
    }
}

impl MemoryWorkspaceVolumeBackend {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn fail(&self) {
        self.failing.store(true, Ordering::Release);
    }

    pub fn recover(&self) {
        self.failing.store(false, Ordering::Release);
    }

    #[must_use]
    pub fn attach_calls(&self) -> usize {
        self.attach_calls.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn payload_reads(&self) -> usize {
        self.payload_reads.load(Ordering::Acquire)
    }

    /// Returns the number of durable test volumes.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error if the backend state is unavailable.
    pub fn volume_count(&self) -> Result<usize, VolumeBackendError> {
        self.state
            .lock()
            .map(|state| state.volumes.len())
            .map_err(|_error| VolumeBackendError::unavailable())
    }

    /// Writes a deterministic test payload through a live attachment.
    ///
    /// # Errors
    ///
    /// Fails if the attachment is not current.
    pub fn write_fixture(
        &self,
        attachment: &WorkspaceVolumeAttachment,
        payload: &[u8],
    ) -> Result<(), VolumeBackendError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_error| VolumeBackendError::unavailable())?;
        let volume = state
            .volumes
            .get_mut(attachment.target.volume_id())
            .ok_or_else(VolumeBackendError::not_found)?;
        if volume.attached_compute.as_deref() != Some(attachment.compute_id()) {
            return Err(VolumeBackendError::conflict());
        }
        volume.payload = payload.to_vec();
        Ok(())
    }

    /// Returns the payload checksum through a live attachment.
    ///
    /// # Errors
    ///
    /// Fails if the attachment is not current.
    pub fn checksum(
        &self,
        attachment: &WorkspaceVolumeAttachment,
    ) -> Result<String, VolumeBackendError> {
        let state = self
            .state
            .lock()
            .map_err(|_error| VolumeBackendError::unavailable())?;
        let volume = state
            .volumes
            .get(attachment.target.volume_id())
            .ok_or_else(VolumeBackendError::not_found)?;
        if volume.attached_compute.as_deref() != Some(attachment.compute_id()) {
            return Err(VolumeBackendError::conflict());
        }
        self.payload_reads.fetch_add(1, Ordering::AcqRel);
        Ok(format!("{:x}", Sha256::digest(&volume.payload)))
    }

    /// Corrupts a fixture without returning its payload, for negative tests.
    ///
    /// # Errors
    ///
    /// Rejects unknown targets or mutation classes.
    pub fn tamper_fixture(
        &self,
        target: &WorkspaceVolumeTarget,
        mutation: &str,
        payload: &[u8],
    ) -> Result<(), VolumeBackendError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_error| VolumeBackendError::unavailable())?;
        let volume = state
            .volumes
            .get_mut(target.volume_id())
            .ok_or_else(VolumeBackendError::not_found)?;
        match mutation {
            "abandoned" => volume.record.abandoned = true,
            "lost" => volume.terminating = true,
            "owner" => "tampered-owner".clone_into(&mut volume.record.owner_binding),
            "key" => {
                volume.record.key_reference = KeyReference::new("keyref_tampered_0123456789")
                    .map_err(|_error| VolumeBackendError::conflict())?;
            }
            "encryption" => volume.record.encrypted_at_rest = false,
            "payload" => {}
            _ => return Err(VolumeBackendError::conflict()),
        }
        volume.payload = payload.to_vec();
        Ok(())
    }

    fn available(&self) -> Result<(), VolumeBackendError> {
        if self.failing.load(Ordering::Acquire) {
            return Err(VolumeBackendError::unavailable());
        }
        Ok(())
    }
}

impl WorkspaceVolumeBackend for MemoryWorkspaceVolumeBackend {
    fn ensure(
        &self,
        desired: &WorkspaceVolumeRecord,
    ) -> Result<WorkspaceVolumeRecord, VolumeBackendError> {
        self.available()?;
        let mut state = self
            .state
            .lock()
            .map_err(|_error| VolumeBackendError::unavailable())?;
        let created = &self.created;
        let volume = state
            .volumes
            .entry(desired.volume_id.clone())
            .or_insert_with(|| MemoryVolume {
                record: desired.clone(),
                attached_compute: None,
                payload: Vec::new(),
                resource_uid: format!("uid-{}", created.fetch_add(1, Ordering::AcqRel) + 1),
                terminating: false,
            });
        Ok(volume.observed())
    }

    fn inspect(&self, volume_id: &str) -> Result<WorkspaceVolumeRecord, VolumeBackendError> {
        self.available()?;
        self.state
            .lock()
            .map_err(|_error| VolumeBackendError::unavailable())?
            .volumes
            .get(volume_id)
            .map(MemoryVolume::observed)
            .ok_or_else(VolumeBackendError::not_found)
    }

    fn snapshot_checksum(&self, volume_id: &str) -> Result<String, VolumeBackendError> {
        self.available()?;
        let state = self
            .state
            .lock()
            .map_err(|_error| VolumeBackendError::unavailable())?;
        let volume = state
            .volumes
            .get(volume_id)
            .ok_or_else(VolumeBackendError::not_found)?;
        if volume.attached_compute.is_some() {
            return Err(VolumeBackendError::conflict());
        }
        self.payload_reads.fetch_add(1, Ordering::AcqRel);
        Ok(format!("{:x}", Sha256::digest(&volume.payload)))
    }

    fn attach_snapshot(
        &self,
        volume_id: &str,
        compute_id: &str,
        expected_checksum: &str,
    ) -> Result<(), VolumeBackendError> {
        self.available()?;
        let mut state = self
            .state
            .lock()
            .map_err(|_error| VolumeBackendError::unavailable())?;
        let volume = state
            .volumes
            .get_mut(volume_id)
            .ok_or_else(VolumeBackendError::not_found)?;
        let checksum = format!("{:x}", Sha256::digest(&volume.payload));
        if volume.attached_compute.is_some() || checksum != expected_checksum {
            return Err(VolumeBackendError::conflict());
        }
        volume.attached_compute = Some(compute_id.to_owned());
        self.attach_calls.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn attach(&self, volume_id: &str, compute_id: &str) -> Result<(), VolumeBackendError> {
        self.available()?;
        let mut state = self
            .state
            .lock()
            .map_err(|_error| VolumeBackendError::unavailable())?;
        let volume = state
            .volumes
            .get_mut(volume_id)
            .ok_or_else(VolumeBackendError::not_found)?;
        if volume
            .attached_compute
            .as_deref()
            .is_some_and(|current| current != compute_id)
        {
            return Err(VolumeBackendError::conflict());
        }
        volume.attached_compute = Some(compute_id.to_owned());
        self.attach_calls.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn holder(&self, volume_id: &str) -> Result<Option<String>, VolumeBackendError> {
        self.available()?;
        self.state
            .lock()
            .map_err(|_error| VolumeBackendError::unavailable())?
            .volumes
            .get(volume_id)
            .map(|volume| volume.attached_compute.clone())
            .ok_or_else(VolumeBackendError::not_found)
    }

    fn detach(&self, volume_id: &str, compute_id: &str) -> Result<(), VolumeBackendError> {
        self.available()?;
        let mut state = self
            .state
            .lock()
            .map_err(|_error| VolumeBackendError::unavailable())?;
        let volume = state
            .volumes
            .get_mut(volume_id)
            .ok_or_else(VolumeBackendError::not_found)?;
        if volume
            .attached_compute
            .as_deref()
            .is_some_and(|current| current != compute_id)
        {
            return Err(VolumeBackendError::conflict());
        }
        volume.attached_compute = None;
        Ok(())
    }

    fn resource(&self, volume_id: &str) -> Result<VolumeResource, VolumeBackendError> {
        self.available()?;
        let state = self
            .state
            .lock()
            .map_err(|_error| VolumeBackendError::unavailable())?;
        let volume = state
            .volumes
            .get(volume_id)
            .ok_or_else(VolumeBackendError::not_found)?;
        VolumeResource::new(
            &volume.resource_uid,
            volume.observed(),
            volume.record.abandoned,
            volume.terminating,
            volume.attached_compute.as_deref(),
        )
        .map_err(|_error| VolumeBackendError::conflict())
    }

    fn set_retired(
        &self,
        volume_id: &str,
        resource_uid: &str,
        retired: bool,
    ) -> Result<(), VolumeBackendError> {
        self.available()?;
        let mut state = self
            .state
            .lock()
            .map_err(|_error| VolumeBackendError::unavailable())?;
        let volume = state
            .volumes
            .get_mut(volume_id)
            .ok_or_else(VolumeBackendError::not_found)?;
        if volume.resource_uid != resource_uid || (retired && volume.attached_compute.is_some()) {
            return Err(VolumeBackendError::conflict());
        }
        volume.record.abandoned = retired;
        Ok(())
    }
}

impl fmt::Debug for MemoryWorkspaceVolumeBackend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryWorkspaceVolumeBackend { redacted: true }")
    }
}

fn valid_volume_id(value: &str) -> bool {
    value.strip_prefix("vol_").is_some_and(valid_digest)
}

fn valid_digest(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}
