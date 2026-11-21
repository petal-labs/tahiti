//! Automated failure and disaster-recovery fault suite.
//!
//! Every scenario injects one fault into the real Tahiti components, drives
//! recovery, and asserts the documented end state. Each runs twice per
//! direction between two isolated tenant/workspace fixtures. The second run
//! proves recovery is repeatable. The other fixture proves the fault and its
//! recovery neither disturb nor hand anything to another tenant.

mod area;
mod artifacts;
mod audit;
mod azure_disk;
mod broker;
mod cortex;
mod github;
mod lease;
mod node;
mod registry;
mod restart;
mod support;
mod telemetry;
mod workspace;
mod workspace_mount;

pub use area::FaultArea;
pub use broker::OAUTH_TOKEN;
use tahiti_red_team::{Probe, Registry};

/// The fault suite's registry, `security/recovery.json`.
pub type RecoveryRegistry = Registry<FaultArea>;

/// Every registered fault scenario, against the real components.
#[must_use]
pub fn catalog() -> Vec<Probe<FaultArea>> {
    vec![
        node::scenario(),
        restart::scenario(),
        broker::outage_scenario(),
        workspace::key_outage_scenario(),
        workspace::storage_outage_scenario(),
        audit::scenario(),
        lease::scenario(),
        broker::revocation_scenario(),
        broker::interrupted_scenario(),
        broker::state_outage_scenario(),
        broker::audit_outage_scenario(),
        workspace::key_vault_outage_scenario(),
        artifacts::scenario(),
        github::scenario(),
        cortex::scenario(),
        telemetry::scenario(),
        registry::scenario(),
        azure_disk::scenario(),
        workspace_mount::scenario(),
    ]
}
