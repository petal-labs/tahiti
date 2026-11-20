use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::model::immutable_bytes;

#[derive(Clone)]
pub struct QuarantinedArtifact {
    id: String,
    bytes: Arc<[u8]>,
}

impl QuarantinedArtifact {
    /// The bytes a trusted quarantine holds under `id`. Only an
    /// [`ArtifactQuarantine`] implementation returns one, after it has
    /// durably and immutably stored exactly these bytes.
    #[must_use]
    pub fn new(id: &str, bytes: Vec<u8>) -> Self {
        Self {
            id: id.to_owned(),
            bytes: immutable_bytes(bytes),
        }
    }

    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn shared_bytes(&self) -> Arc<[u8]> {
        self.bytes.clone()
    }
}

impl fmt::Debug for QuarantinedArtifact {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("QuarantinedArtifact { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactQuarantineError {
    Conflict,
    Unavailable,
}

impl fmt::Display for ArtifactQuarantineError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("artifact quarantine operation failed")
    }
}

impl Error for ArtifactQuarantineError {}

pub trait ArtifactQuarantine: Send + Sync {
    /// Idempotently copies bytes into trusted immutable quarantine storage.
    ///
    /// # Errors
    ///
    /// Returns conflict for an identifier reused with different bytes.
    fn stage(
        &self,
        id: &str,
        bytes: Vec<u8>,
    ) -> Result<QuarantinedArtifact, ArtifactQuarantineError>;
}

#[derive(Clone, Default)]
pub struct MemoryQuarantineStore {
    entries: Arc<Mutex<BTreeMap<String, Arc<[u8]>>>>,
    failing: Arc<AtomicBool>,
}

impl MemoryQuarantineStore {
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

    /// Returns retained quarantine entry count.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error if storage is unavailable.
    pub fn count(&self) -> Result<usize, ArtifactQuarantineError> {
        self.entries
            .lock()
            .map(|entries| entries.len())
            .map_err(|_error| ArtifactQuarantineError::Unavailable)
    }
}

impl ArtifactQuarantine for MemoryQuarantineStore {
    fn stage(
        &self,
        id: &str,
        bytes: Vec<u8>,
    ) -> Result<QuarantinedArtifact, ArtifactQuarantineError> {
        if self.failing.load(Ordering::Acquire) {
            return Err(ArtifactQuarantineError::Unavailable);
        }
        let mut entries = self
            .entries
            .lock()
            .map_err(|_error| ArtifactQuarantineError::Unavailable)?;
        match entries.get(id) {
            Some(existing) if existing.as_ref() != bytes => {
                return Err(ArtifactQuarantineError::Conflict);
            }
            Some(existing) => {
                return Ok(QuarantinedArtifact {
                    id: id.to_owned(),
                    bytes: existing.clone(),
                });
            }
            None => {}
        }
        let artifact = QuarantinedArtifact::new(id, bytes);
        entries.insert(id.to_owned(), artifact.shared_bytes());
        Ok(artifact)
    }
}

impl fmt::Debug for MemoryQuarantineStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryQuarantineStore { redacted: true }")
    }
}
