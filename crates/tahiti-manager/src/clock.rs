use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use crate::ManagerError;

pub trait Clock: Send + Sync {
    /// Returns the current Unix time in milliseconds.
    ///
    /// # Errors
    ///
    /// Returns a sanitized internal error when the clock cannot be represented.
    fn now_unix_ms(&self) -> Result<u64, ManagerError>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_ms(&self) -> Result<u64, ManagerError> {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_error| ManagerError::internal())?;
        u64::try_from(elapsed.as_millis()).map_err(|_error| ManagerError::internal())
    }
}

#[derive(Clone, Debug)]
pub struct FakeClock {
    now_unix_ms: Arc<AtomicU64>,
}

impl FakeClock {
    #[must_use]
    pub fn new(now_unix_ms: u64) -> Self {
        Self {
            now_unix_ms: Arc::new(AtomicU64::new(now_unix_ms)),
        }
    }

    pub fn set(&self, now_unix_ms: u64) {
        self.now_unix_ms.store(now_unix_ms, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_unix_ms(&self) -> Result<u64, ManagerError> {
        Ok(self.now_unix_ms.load(Ordering::SeqCst))
    }
}
