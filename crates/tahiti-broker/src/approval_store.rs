use std::{
    error::Error,
    fmt,
    sync::{Arc, Mutex},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApprovalStoreError;

impl ApprovalStoreError {
    #[must_use]
    pub const fn unavailable() -> Self {
        Self
    }
}

impl fmt::Display for ApprovalStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("approval state storage failed")
    }
}

impl Error for ApprovalStoreError {}

pub trait ApprovalStateStore: Send + Sync {
    /// Loads the complete bounded approval state snapshot.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when durable state is unavailable.
    fn load(&self) -> Result<Option<Vec<u8>>, ApprovalStoreError>;

    /// Atomically replaces the snapshot only when it still equals `expected`.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when durable state is unavailable.
    fn compare_and_swap(
        &self,
        expected: Option<&[u8]>,
        state: &[u8],
    ) -> Result<bool, ApprovalStoreError>;
}

#[derive(Clone, Default)]
pub struct MemoryApprovalStateStore {
    state: Arc<Mutex<Option<Vec<u8>>>>,
}

impl MemoryApprovalStateStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl ApprovalStateStore for MemoryApprovalStateStore {
    fn load(&self) -> Result<Option<Vec<u8>>, ApprovalStoreError> {
        self.state
            .lock()
            .map(|state| state.clone())
            .map_err(|_error| ApprovalStoreError)
    }

    fn compare_and_swap(
        &self,
        expected: Option<&[u8]>,
        state: &[u8],
    ) -> Result<bool, ApprovalStoreError> {
        let mut current = self.state.lock().map_err(|_error| ApprovalStoreError)?;
        if current.as_deref() != expected {
            return Ok(false);
        }
        *current = Some(state.to_vec());
        Ok(true)
    }
}

impl fmt::Debug for MemoryApprovalStateStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryApprovalStateStore { redacted: true }")
    }
}
