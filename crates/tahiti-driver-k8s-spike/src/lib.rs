//! Fail-closed Kubernetes runtime conformance spike.

mod config;
mod error;
mod manifest;
mod report;
mod runner;

pub use config::ConformanceConfig;
pub use error::{DriverError, DriverErrorCode};
pub use manifest::render_sandbox;
pub use report::{ConformanceReport, RuntimeEvidence};
pub use runner::run_conformance;
