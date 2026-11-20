use std::{future::Future, sync::mpsc};

use tokio::runtime::Runtime;

use crate::AzureError;

/// A one-thread runtime that runs Azure calls for a synchronous trait. It is
/// safe to call from any thread, a runtime worker included, and to drop
/// inside another runtime.
pub struct BlockingRuntime(Option<Runtime>);

impl BlockingRuntime {
    /// # Errors
    ///
    /// Returns a configuration error when the runtime cannot start.
    pub fn new(thread_name: &str) -> Result<Self, AzureError> {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name(thread_name)
            .enable_all()
            .build()
            .map(|runtime| Self(Some(runtime)))
            .map_err(|_error| AzureError::configuration())
    }

    /// Runs `work` on the runtime and waits for it.
    ///
    /// # Errors
    ///
    /// Returns `work`'s error, or `Unavailable` when the runtime has stopped.
    pub fn run<T: Send + 'static>(
        &self,
        work: impl Future<Output = Result<T, AzureError>> + Send + 'static,
    ) -> Result<T, AzureError> {
        let runtime = self.0.as_ref().ok_or_else(AzureError::unavailable)?;
        let (sender, receiver) = mpsc::sync_channel(1);
        runtime.spawn(async move {
            let _receiver_gone = sender.send(work.await);
        });
        receiver
            .recv()
            .map_err(|_closed| AzureError::unavailable())?
    }
}

impl Drop for BlockingRuntime {
    fn drop(&mut self) {
        // Dropping a runtime blocks, which panics inside another runtime;
        // shutting it down in the background never does.
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}
