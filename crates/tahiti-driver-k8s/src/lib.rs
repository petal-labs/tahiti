//! Hardened Kubernetes Agent Sandbox lifecycle driver.

mod api;
mod config;
mod driver;
mod manifest;
mod state;

pub use config::KubernetesDriverConfig;
pub use driver::KubernetesSandboxDriver;

#[cfg(test)]
pub(crate) use manifest::{render_isolation_policy, render_sandbox};
#[cfg(test)]
pub(crate) use state::map_state;

#[cfg(test)]
mod tests;
