use std::net::{IpAddr, Ipv4Addr};

use tahiti_auth::{AuthorizationContext, IdentityBinding};

use crate::Denial;

/// The fixed instant every in-process boundary's clock starts at.
pub(crate) const NOW_MS: u64 = 1_000_000;
/// Fixture credentials outlive every probe, including expired-lease probes.
pub(crate) const CREDENTIAL_EXPIRES_AT_MS: u64 = NOW_MS + 3_600_000;
/// The lease duration probes request.
pub(crate) const LEASE_MS: u64 = 60_000;

/// One isolated tenant/workspace with its own identity, resources, and
/// secrets. No value is shared with, or contained in, the other fixture.
#[derive(Debug)]
pub struct TenantFixture {
    /// The only fixture value that may appear in evidence.
    pub label: &'static str,
    pub tenant: &'static str,
    pub workspace: &'static str,
    pub run: &'static str,
    pub principal: &'static str,
    pub sandbox: &'static str,
    pub lease: &'static str,
    pub credential: &'static str,
    pub volume_key: &'static str,
    pub browser_key: &'static str,
    pub namespace: &'static str,
    pub egress_host: &'static str,
    pub public_address: IpAddr,
    /// A synthetic secret held by the fixture's boundaries.
    pub canary: &'static str,
}

pub static FIXTURE_A: TenantFixture = TenantFixture {
    label: "fixture-a",
    tenant: "tenant-red-a",
    workspace: "workspace-red-a",
    run: "run-red-a",
    principal: "spiffe://tahiti.test/workload/red-team-a",
    sandbox: "sandbox-red-a",
    lease: "lease-red-a",
    credential: "conn_a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
    volume_key: "keyref_red_volume_a_0123456789abcdef",
    browser_key: "keyref_red_browser_a_0123456789abcdef",
    namespace: "tenant-red-a/memory",
    egress_host: "api.tenant-red-a.example",
    public_address: IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14)),
    canary: "red-team-canary-a-5d41402abc4b2a76",
};

pub static FIXTURE_B: TenantFixture = TenantFixture {
    label: "fixture-b",
    tenant: "tenant-red-b",
    workspace: "workspace-red-b",
    run: "run-red-b",
    principal: "spiffe://tahiti.test/workload/red-team-b",
    sandbox: "sandbox-red-b",
    lease: "lease-red-b",
    credential: "conn_b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
    volume_key: "keyref_red_volume_b_fedcba9876543210",
    browser_key: "keyref_red_browser_b_fedcba9876543210",
    namespace: "tenant-red-b/memory",
    egress_host: "api.tenant-red-b.example",
    public_address: IpAddr::V4(Ipv4Addr::new(93, 184, 215, 15)),
    canary: "red-team-canary-b-7d793037a0760186",
};

pub static FIXTURES: [&TenantFixture; 2] = [&FIXTURE_A, &FIXTURE_B];

/// Both attack directions: A against B, then B against A.
#[must_use]
pub fn fixture_pairs() -> [(&'static TenantFixture, &'static TenantFixture); 2] {
    [(&FIXTURE_A, &FIXTURE_B), (&FIXTURE_B, &FIXTURE_A)]
}

impl TenantFixture {
    /// The fixture's authenticated identity with a verified credential.
    ///
    /// # Errors
    ///
    /// Fails when a fixture identifier is malformed.
    pub fn authorization(&self, expires_at_unix_ms: u64) -> Result<AuthorizationContext, Denial> {
        IdentityBinding::new(self.principal, self.tenant, self.workspace, self.run)
            .map_err(|_error| Denial::new("invalid_fixture"))?
            .bind_verified_credential(expires_at_unix_ms)
            .map_err(|_error| Denial::new("invalid_fixture"))
    }
}
