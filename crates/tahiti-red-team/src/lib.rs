//! Automated cross-tenant red-team probes against Tahiti's isolation boundaries.
//!
//! Every probe attacks one boundary in both directions between two isolated
//! tenant/workspace fixtures. A probe runs against a boundary trait: the
//! catalog binds each trait to the real Tahiti implementation, and tests bind
//! deliberately vulnerable doubles to prove the probe catches the flaw.

pub mod audit;
pub mod browser;
mod category;
pub mod cluster;
pub mod credentials;
mod denial;
pub mod filesystem;
mod fixture;
pub mod leases;
pub mod network;
mod registry;
mod runner;
mod trial;

pub use category::{Category, SuiteArea};
pub use denial::Denial;
pub use fixture::{FIXTURE_A, FIXTURE_B, FIXTURES, TenantFixture, fixture_pairs};
pub use registry::{MAX_RED_TEAM_PROBES, MAX_RED_TEAM_REGISTRY_BYTES, RedTeamRegistry, Registry};
pub use runner::{MIN_FIXTURE_RUNS, Probe, ProbeOutcome, for_each_direction, run_suite};
pub use trial::Trial;

/// Every registered probe, bound to the real Tahiti boundaries.
#[must_use]
pub fn catalog() -> Vec<Probe> {
    vec![
        filesystem::probe(filesystem::ProductionVolumes::new),
        network::network_probe(network::ProductionEgress::new),
        network::ssrf_probe(network::ProductionEgress::new),
        credentials::probe(credentials::ProductionCredentials::new),
        browser::probe(browser::ProductionBrowser::new),
        leases::probe(leases::ProductionLeases::new),
        leases::oracle_probe(leases::ProductionLeases::new),
        audit::probe(audit::ProductionMemory::new),
        cluster::runtime_probe(cluster::ProductionCluster::new),
        cluster::node_probe(cluster::ProductionCluster::new),
    ]
}
