//! Persistent sandbox lifecycle and exclusive lease ownership.

mod audit;
mod clock;
mod error;
mod input;
mod manager;
mod state;
mod store;

pub use audit::{AuditEvent, LeaseAudit};
pub use clock::{Clock, FakeClock, SystemClock};
pub use error::{ManagerError, ManagerErrorCode};
pub use input::{
    IdempotentAcquireRequest, LeaseRequest, LeaseTarget, MAX_IDEMPOTENCY_KEY_BYTES,
    MAX_LEASE_DURATION_MS,
};
pub use manager::LeaseManager;
pub use state::IDEMPOTENCY_RETENTION_MS;
pub use store::{FileStateStore, MAX_STATE_BYTES, MemoryStateStore, StateStore};
