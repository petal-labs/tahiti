use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::{PublishedArtifact, QuarantinedArtifact};

#[derive(Clone)]
pub struct ArtifactPublication {
    receipt_id: String,
    request_binding: String,
    artifact: PublishedArtifact,
    bytes: Arc<[u8]>,
}

impl ArtifactPublication {
    pub(crate) fn new(
        receipt_id: String,
        artifact: PublishedArtifact,
        quarantined: &QuarantinedArtifact,
    ) -> Self {
        Self {
            receipt_id,
            request_binding: artifact.publication_binding(),
            artifact,
            bytes: quarantined.shared_bytes(),
        }
    }

    #[must_use]
    pub fn receipt_id(&self) -> &str {
        &self.receipt_id
    }

    #[must_use]
    pub const fn artifact(&self) -> &PublishedArtifact {
        &self.artifact
    }

    #[must_use]
    pub fn request_binding(&self) -> &str {
        &self.request_binding
    }

    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for ArtifactPublication {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ArtifactPublication { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactStoreError {
    Conflict,
    Integrity,
    NotFound,
    Unavailable,
}

impl fmt::Display for ArtifactStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("artifact store operation failed")
    }
}

impl Error for ArtifactStoreError {}

pub trait ArtifactStore: Send + Sync {
    /// Atomically publishes immutable bytes and an idempotent scoped receipt.
    ///
    /// # Errors
    ///
    /// Rejects idempotency reuse or immutable-object mismatch.
    fn publish(
        &self,
        publication: &ArtifactPublication,
    ) -> Result<PublishedArtifact, ArtifactStoreError>;
}

#[derive(Clone, Default)]
pub struct MemoryArtifactStore {
    state: Arc<Mutex<MemoryState>>,
    failing: Arc<AtomicBool>,
}

#[derive(Default)]
struct MemoryState {
    objects: BTreeMap<String, Arc<[u8]>>,
    receipts: BTreeMap<String, StoredReceipt>,
}

struct StoredReceipt {
    request_binding: String,
    artifact: PublishedArtifact,
}

impl MemoryArtifactStore {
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

    /// Reads immutable bytes for consumer verification.
    ///
    /// # Errors
    ///
    /// Returns a sanitized storage error.
    pub fn read(&self, artifact_id: &str) -> Result<Vec<u8>, ArtifactStoreError> {
        self.state
            .lock()
            .map_err(|_error| ArtifactStoreError::Unavailable)?
            .objects
            .get(artifact_id)
            .map(|bytes| bytes.to_vec())
            .ok_or(ArtifactStoreError::NotFound)
    }

    /// Returns immutable object count.
    ///
    /// # Errors
    ///
    /// Returns a sanitized storage error.
    pub fn object_count(&self) -> Result<usize, ArtifactStoreError> {
        self.state
            .lock()
            .map(|state| state.objects.len())
            .map_err(|_error| ArtifactStoreError::Unavailable)
    }

    /// Returns scoped idempotency receipt count.
    ///
    /// # Errors
    ///
    /// Returns a sanitized storage error.
    pub fn receipt_count(&self) -> Result<usize, ArtifactStoreError> {
        self.state
            .lock()
            .map(|state| state.receipts.len())
            .map_err(|_error| ArtifactStoreError::Unavailable)
    }
}

impl ArtifactStore for MemoryArtifactStore {
    fn publish(
        &self,
        publication: &ArtifactPublication,
    ) -> Result<PublishedArtifact, ArtifactStoreError> {
        if self.failing.load(Ordering::Acquire) {
            return Err(ArtifactStoreError::Unavailable);
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_error| ArtifactStoreError::Unavailable)?;
        if let Some(existing) = state.receipts.get(publication.receipt_id()) {
            return if existing.request_binding == publication.request_binding() {
                Ok(existing.artifact.clone())
            } else {
                Err(ArtifactStoreError::Conflict)
            };
        }
        if let Some(existing) = state.objects.get(publication.artifact().artifact_id()) {
            if existing.as_ref() != publication.bytes() {
                return Err(ArtifactStoreError::Integrity);
            }
        } else {
            state.objects.insert(
                publication.artifact().artifact_id().to_owned(),
                publication.bytes.clone(),
            );
        }
        state.receipts.insert(
            publication.receipt_id().to_owned(),
            StoredReceipt {
                request_binding: publication.request_binding().to_owned(),
                artifact: publication.artifact().clone(),
            },
        );
        Ok(publication.artifact().clone())
    }
}

impl fmt::Debug for MemoryArtifactStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryArtifactStore { redacted: true }")
    }
}
