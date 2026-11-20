//! Reproducible capacity and performance benchmark.
//!
//! Every sandbox is created through the production Kubernetes driver, so
//! its runtime preflight, hardened manifest, deny-all isolation policy, and
//! resource limits all apply while it is measured. Each sandbox's live pod is
//! checked for those controls before anything is measured on it. The
//! configuration can choose only what to measure, never how a sandbox runs.

mod backend;
mod config;
mod controls;
mod error;
mod guest;
mod runner;
mod stats;

pub use backend::{Backend, DriverBackend};
pub use config::{BenchConfig, MAX_CONFIG_BYTES, MAX_DENSITY, ProfileConfig};
pub use controls::verify_controls;
pub use error::{BenchError, BenchErrorCode};
pub use guest::{Guest, Kubectl, Usage};
pub use runner::{Density, ProfileReport, run_profile};
pub use stats::Distribution;
