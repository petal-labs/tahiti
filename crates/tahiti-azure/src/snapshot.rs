use std::{fmt, future::Future, sync::mpsc};

use tahiti_broker::{
    ApprovalStateStore, ApprovalStoreError, MAX_APPROVAL_STATE_BYTES, MAX_REVOCATION_STATE_BYTES,
    RevocationStateStore, RevocationStoreError,
};
use tokio::runtime::Runtime;

use crate::{AzureError, BlobContainer, BlobName, Precondition, PutOutcome};

/// One snapshot blob, replaced whole by compare-and-swap on its entity tag.
///
/// The store traits are synchronous, so calls run on a runtime this
/// snapshot owns. That is safe from any thread, a runtime worker included.
struct BlobSnapshot {
    container: BlobContainer,
    name: BlobName,
    limit: usize,
    runtime: Option<Runtime>,
}

impl BlobSnapshot {
    fn new(container: BlobContainer, name: BlobName, limit: usize) -> Result<Self, AzureError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("tahiti-azure-blob")
            .enable_all()
            .build()
            .map_err(|_error| AzureError::configuration())?;
        Ok(Self {
            container,
            name,
            limit,
            runtime: Some(runtime),
        })
    }

    fn run<T: Send + 'static>(
        &self,
        work: impl Future<Output = Result<T, AzureError>> + Send + 'static,
    ) -> Result<T, AzureError> {
        let runtime = self.runtime.as_ref().ok_or_else(AzureError::unavailable)?;
        let (sender, receiver) = mpsc::sync_channel(1);
        runtime.spawn(async move {
            let _receiver_gone = sender.send(work.await);
        });
        receiver
            .recv()
            .map_err(|_closed| AzureError::unavailable())?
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

impl Drop for BlobSnapshot {
    fn drop(&mut self) {
        // Dropping a runtime blocks, which panics inside another runtime;
        // shutting it down in the background never does.
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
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
