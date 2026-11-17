use std::{
    error::Error,
    fmt,
    sync::{Arc, Mutex},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RevocationStoreError;

impl RevocationStoreError {
    #[must_use]
    pub const fn unavailable() -> Self {
        Self
    }
}

impl fmt::Display for RevocationStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("revocation state storage failed")
    }
}

impl Error for RevocationStoreError {}

pub trait RevocationStateStore: Send + Sync {
    /// Loads the complete bounded revocation snapshot.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when durable state is unavailable.
    fn load(&self) -> Result<Option<Vec<u8>>, RevocationStoreError>;

    /// Atomically replaces the snapshot only when it still equals `expected`.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when durable state is unavailable.
    fn compare_and_swap(
        &self,
        expected: Option<&[u8]>,
        state: &[u8],
    ) -> Result<bool, RevocationStoreError>;
}

#[derive(Clone, Default)]
pub struct MemoryRevocationStateStore {
    state: Arc<Mutex<Option<Vec<u8>>>>,
}

impl MemoryRevocationStateStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl RevocationStateStore for MemoryRevocationStateStore {
    fn load(&self) -> Result<Option<Vec<u8>>, RevocationStoreError> {
        self.state
            .lock()
            .map(|state| state.clone())
            .map_err(|_error| RevocationStoreError)
    }

    fn compare_and_swap(
        &self,
        expected: Option<&[u8]>,
        state: &[u8],
    ) -> Result<bool, RevocationStoreError> {
        let mut current = self.state.lock().map_err(|_error| RevocationStoreError)?;
        if current.as_deref() != expected {
            return Ok(false);
        }
        *current = Some(state.to_vec());
        Ok(true)
    }
}

impl fmt::Debug for MemoryRevocationStateStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryRevocationStateStore { redacted: true }")
    }
}
