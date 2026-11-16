//! Persistent sandbox lifecycle and exclusive lease ownership.

mod audit;
mod clock;
mod error;
mod input;
mod manager;
mod reconcile;
mod reconcile_audit;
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
pub use reconcile::{ReconcileReport, ReconcileStatus};
pub use reconcile_audit::{
    AuditSinkError, CleanupOutcome, CleanupReason, FileLifecycleAuditSink, LifecycleAuditEvent,
    LifecycleAuditSink, MemoryLifecycleAuditSink,
};
pub use state::{IDEMPOTENCY_RETENTION_MS, MAX_RECONCILE_ATTEMPTS};
pub use store::{FileStateStore, MAX_STATE_BYTES, MemoryStateStore, StateStore};
