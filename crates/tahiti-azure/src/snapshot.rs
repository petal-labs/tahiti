use std::fmt;

use crate::{
    AzureError, BlobContainer, BlobName, Precondition, PutOutcome, blocking::BlockingRuntime,
};
use tahiti_broker::{
    ApprovalStateStore, ApprovalStoreError, MAX_APPROVAL_STATE_BYTES, MAX_REVOCATION_STATE_BYTES,
    RevocationStateStore, RevocationStoreError,
};
use tahiti_manager::{MAX_ANCHOR_BYTES, ManagerError, StateAnchor};

/// One snapshot blob, replaced whole by compare-and-swap on its entity tag.
///
/// The store traits are synchronous, so calls run on a runtime this
/// snapshot owns. That is safe from any thread, a runtime worker included.
struct BlobSnapshot {
    container: BlobContainer,
    name: BlobName,
    limit: usize,
    runtime: BlockingRuntime,
}

impl BlobSnapshot {
    fn new(container: BlobContainer, name: BlobName, limit: usize) -> Result<Self, AzureError> {
        Ok(Self {
            container,
            name,
            limit,
            runtime: BlockingRuntime::new("tahiti-azure-blob")?,
        })
    }

    fn run<T: Send + 'static>(
        &self,
        work: impl std::future::Future<Output = Result<T, AzureError>> + Send + 'static,
    ) -> Result<T, AzureError> {
        self.runtime.run(work)
    }

    fn load(&self) -> Result<Option<Vec<u8>>, AzureError> {
        let (container, name, limit) = (self.container.clone(), self.name.clone(), self.limit);
        self.run(async move { container.get(&name, limit).await })
            .map(|stored| stored.map(|blob| blob.bytes.to_vec()))
    }

    /// Replaces the snapshot only while it still equals `expected`. The
    /// read and the conditional write are one compare-and-swap: a writer
    /// that changes the blob in between moves its entity tag, and this
    /// write is then refused.
    fn compare_and_swap(&self, expected: Option<&[u8]>, state: &[u8]) -> Result<bool, AzureError> {
        if state.len() > self.limit {
            return Err(AzureError::of(crate::AzureErrorKind::TooLarge));
        }
        let (container, name, limit) = (self.container.clone(), self.name.clone(), self.limit);
        let expected = expected.map(<[u8]>::to_vec);
        let state = state.to_vec();
        self.run(async move {
            let current = container.get(&name, limit).await?;
            let precondition = match (current, expected) {
                (None, None) => Precondition::Absent,
                (Some(current), Some(expected)) if current.bytes == expected => {
                    Precondition::Matches(current.etag)
                }
                _changed => return Ok(false),
            };
            let outcome = container.put(&name, &state, &precondition).await?;
            Ok(outcome == PutOutcome::Written)
        })
    }
}

impl fmt::Debug for BlobSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BlobSnapshot")
            .field("container", &self.container)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// The approval ledger's state (ADR-026) in one Azure blob. Any number of
/// ledgers on any number of hosts may share it.
#[derive(Debug)]
pub struct BlobApprovalStateStore(BlobSnapshot);

impl BlobApprovalStateStore {
    /// # Errors
    ///
    /// Returns a configuration error when the store's runtime cannot start.
    pub fn new(container: BlobContainer, name: BlobName) -> Result<Self, AzureError> {
        BlobSnapshot::new(container, name, MAX_APPROVAL_STATE_BYTES).map(Self)
    }
}

impl ApprovalStateStore for BlobApprovalStateStore {
    fn load(&self) -> Result<Option<Vec<u8>>, ApprovalStoreError> {
        self.0
            .load()
            .map_err(|_error| ApprovalStoreError::unavailable())
    }

    fn compare_and_swap(
        &self,
        expected: Option<&[u8]>,
        state: &[u8],
    ) -> Result<bool, ApprovalStoreError> {
        self.0
            .compare_and_swap(expected, state)
            .map_err(|_error| ApprovalStoreError::unavailable())
    }
}

/// The revocation registry's state (ADR-027) in one Azure blob. Any number
/// of registries on any number of hosts may share it.
#[derive(Debug)]
pub struct BlobRevocationStateStore(BlobSnapshot);

impl BlobRevocationStateStore {
    /// # Errors
    ///
    /// Returns a configuration error when the store's runtime cannot start.
    pub fn new(container: BlobContainer, name: BlobName) -> Result<Self, AzureError> {
        BlobSnapshot::new(container, name, MAX_REVOCATION_STATE_BYTES).map(Self)
    }
}

impl RevocationStateStore for BlobRevocationStateStore {
    fn load(&self) -> Result<Option<Vec<u8>>, RevocationStoreError> {
        self.0
            .load()
            .map_err(|_error| RevocationStoreError::unavailable())
    }

    fn compare_and_swap(
        &self,
        expected: Option<&[u8]>,
        state: &[u8],
    ) -> Result<bool, RevocationStoreError> {
        self.0
            .compare_and_swap(expected, state)
            .map_err(|_error| RevocationStoreError::unavailable())
    }
}

/// The lease manager's rollback anchor (#146) in one Azure blob, outside
/// the volume that holds the state it anchors. Restoring that volume never
/// restores the anchor, so a restored older state is refused.
#[derive(Debug)]
pub struct BlobStateAnchor(BlobSnapshot);

impl BlobStateAnchor {
    /// # Errors
    ///
    /// Returns a configuration error when the anchor's runtime cannot start.
    pub fn new(container: BlobContainer, name: BlobName) -> Result<Self, AzureError> {
        BlobSnapshot::new(container, name, MAX_ANCHOR_BYTES).map(Self)
    }
}

impl StateAnchor for BlobStateAnchor {
    fn load(&self) -> Result<Option<Vec<u8>>, ManagerError> {
        self.0.load().map_err(|_error| ManagerError::persistence())
    }

    fn compare_and_swap(&self, expected: Option<&[u8]>, next: &[u8]) -> Result<bool, ManagerError> {
        self.0
            .compare_and_swap(expected, next)
            .map_err(|_error| ManagerError::persistence())
    }
}
