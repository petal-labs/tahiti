//! Hardened Kubernetes Agent Sandbox lifecycle driver.

mod api;
mod config;
mod driver;
mod guest;
mod manifest;
mod runtime;
mod state;

pub use config::{Adr005LocalDevelopment, KubernetesDriverConfig, RuntimeProfile};
pub use driver::KubernetesSandboxDriver;
pub use guest::{
    GUEST_BINARY, GUEST_PORT, MAX_GUEST_BUNDLE_BYTES, MAX_INTERCEPTION_AUTHORITY_BYTES,
};
pub use runtime::{
    InMemoryRuntimeAuditSink, RUNTIME_AUDIT_VERSION, RuntimeAuditDecision, RuntimeAuditError,
    RuntimeAuditEvent, RuntimeAuditSink, RuntimeRefusal,
};

#[cfg(test)]
pub(crate) use manifest::{render_isolation_policy, render_sandbox, render_sandbox_for};
#[cfg(test)]
pub(crate) use state::map_state;

#[cfg(test)]
mod tests;
