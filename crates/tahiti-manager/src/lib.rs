//! Persistent sandbox lifecycle and exclusive lease ownership.

mod anchor;
mod audit;
mod clock;
mod error;
mod input;
mod manager;
mod pause;
mod pause_audit;
mod reconcile;
mod reconcile_audit;
mod state;
mod store;

pub use anchor::{MAX_ANCHOR_BYTES, MemoryStateAnchor, StateAnchor};
pub use audit::{AuditEvent, LeaseAudit};
pub use clock::{Clock, FakeClock, SystemClock};
pub use error::{ManagerError, ManagerErrorCode};
pub use input::{
    ExhaustedCleanup, IdempotentAcquireRequest, LeaseRequest, LeaseTarget,
    MAX_IDEMPOTENCY_KEY_BYTES, MAX_LEASE_DURATION_MS,
};
pub use manager::LeaseManager;
pub use pause_audit::{
    MemoryPauseResumeAuditSink, PauseResumeAuditDecision, PauseResumeAuditError,
    PauseResumeAuditEvent, PauseResumeAuditSink,
};
pub use reconcile::{ExhaustedCleanupStatus, ReconcileReport, ReconcileStatus};
pub use reconcile_audit::{
    AuditSinkError, CleanupOutcome, CleanupReason, FileLifecycleAuditSink, LifecycleAuditEvent,
    LifecycleAuditSink, MemoryLifecycleAuditSink,
};
pub use state::{IDEMPOTENCY_RETENTION_MS, MAX_RECONCILE_ATTEMPTS};
pub use store::{FileStateStore, MAX_STATE_BYTES, MemoryStateStore, StateStore};
