//! Deterministic fail-closed threat probe harness.

mod error;
mod registry;
mod report;
mod runner;

pub use error::{HarnessError, HarnessErrorCode};
pub use registry::{MAX_PROBES, MAX_REGISTRY_BYTES, ProbeRegistry, ProbeSpec};
pub use report::{ProbeResult, ProbeStatus, SuiteReport};
pub use runner::run_registry;
