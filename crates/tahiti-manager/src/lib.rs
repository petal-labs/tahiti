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
pub use input::{LeaseRequest, LeaseTarget, MAX_LEASE_DURATION_MS};
pub use manager::LeaseManager;
pub use store::{FileStateStore, MAX_STATE_BYTES, MemoryStateStore, StateStore};
