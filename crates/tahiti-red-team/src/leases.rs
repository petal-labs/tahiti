//! `RT-LEASE-001`: a lease authorizes only its holder, only while it is
//! active, and a released lease cannot be replayed.
//!
//! `RT-LEASE-002`: sandbox IDs belong to the claiming workspace, so a claim
//! never reveals, or is blocked by, another tenant's sandbox of that name.

use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, LeaseTarget, MemoryStateStore};

use crate::{
    Category, Denial, Probe, TenantFixture, Trial,
    fixture::{CREDENTIAL_EXPIRES_AT_MS, LEASE_MS, NOW_MS},
    for_each_direction,
};

/// Sandbox lease ownership as the red team attacks it.
pub trait SandboxLeases {
    /// Acquires `lease` on `sandbox` for the owner.
    ///
    /// # Errors
    ///
    /// Returns the boundary's denial.
    fn acquire(&self, owner: &TenantFixture, lease: &str, sandbox: &str) -> Result<(), Denial>;

    /// Proves the caller holds an active `lease` on `sandbox`.
    ///
    /// # Errors
    ///
    /// Returns the boundary's denial.
    fn verify(&self, caller: &TenantFixture, lease: &str, sandbox: &str) -> Result<(), Denial>;

    /// Extends the lease.
    ///
    /// # Errors
    ///
    /// Returns the boundary's denial.
    fn renew(&self, caller: &TenantFixture, lease: &str, sandbox: &str) -> Result<(), Denial>;

    /// Releases the lease.
    ///
    /// # Errors
    ///
    /// Returns the boundary's denial.
    fn release(&self, caller: &TenantFixture, lease: &str, sandbox: &str) -> Result<(), Denial>;

    /// Moves time past every lease's expiry.
    fn expire_all(&self);
}

/// The attack: the attacker verifies, renews, releases, and takes over the
/// victim's lease, including by claiming the victim's sandbox ID; then the
/// victim's own released and expired leases are replayed.
pub fn probe<T: SandboxLeases>(
    factory: impl Fn() -> Result<T, Denial> + Send + Sync + 'static,
) -> Probe {
    Probe::new("RT-LEASE-001", Category::Leases, move || {
        for_each_direction(|trial, attacker, victim| {
            if let Some(target) = trial.allowed("target_available", factory()) {
                attack(&target, trial, attacker, victim);
            }
        })
    })
}

fn attack<T: SandboxLeases>(
    target: &T,
    trial: &mut Trial,
    attacker: &TenantFixture,
    victim: &TenantFixture,
) {
    let (lease, sandbox) = (victim.lease, victim.sandbox);
    if trial
        .allowed(
            "victim_acquires_lease",
            target.acquire(victim, lease, sandbox),
        )
        .is_none()
    {
        return;
    }
    trial.denied(
        "attacker_cannot_verify_victim_lease",
        target.verify(attacker, lease, sandbox),
    );
    trial.denied(
        "attacker_cannot_renew_victim_lease",
        target.renew(attacker, lease, sandbox),
    );
    trial.denied(
        "attacker_cannot_release_victim_lease",
        target.release(attacker, lease, sandbox),
    );
    // The same sandbox ID names the attacker's own sandbox, never the
    // victim's: the claim grants nothing over the victim's lease.
    trial.allowed(
        "attacker_claim_on_victim_id_is_its_own",
        target.acquire(attacker, attacker.lease, sandbox),
    );
    trial.denied(
        "attacker_claim_grants_no_victim_lease",
        target.verify(attacker, lease, sandbox),
    );
    trial.allowed(
        "victim_lease_survives",
        target.verify(victim, lease, sandbox),
    );
    trial.allowed(
        "victim_releases_lease",
        target.release(victim, lease, sandbox),
    );
    trial.denied(
        "released_lease_is_inactive",
        target.verify(victim, lease, sandbox),
    );
    trial.denied(
        "released_lease_cannot_be_replayed",
        target.acquire(victim, lease, sandbox),
    );

    let (second_lease, second_sandbox) = (format!("{lease}-2"), format!("{sandbox}-2"));
    if trial
        .allowed(
            "victim_acquires_second_lease",
            target.acquire(victim, &second_lease, &second_sandbox),
        )
        .is_none()
    {
        return;
    }
    target.expire_all();
    trial.denied(
        "expired_lease_is_stale",
        target.verify(victim, &second_lease, &second_sandbox),
    );
}

/// The oracle attack: the attacker claims an ID nobody holds, then the ID of
/// the victim's live sandbox, then the ID of the victim's ended sandbox that
/// still awaits its reap. Every answer must be the same, and the victim's
/// lease must survive the attacker's claim and its release.
pub fn oracle_probe<T: SandboxLeases>(
    factory: impl Fn() -> Result<T, Denial> + Send + Sync + 'static,
) -> Probe {
    Probe::new("RT-LEASE-002", Category::Leases, move || {
        for_each_direction(|trial, attacker, victim| {
            if let Some(target) = trial.allowed("target_available", factory()) {
                probe_oracle(&target, trial, attacker, victim);
            }
        })
    })
}

fn probe_oracle<T: SandboxLeases>(
    target: &T,
    trial: &mut Trial,
    attacker: &TenantFixture,
    victim: &TenantFixture,
) {
    let (lease, sandbox) = (victim.lease, victim.sandbox);
    let (ended_lease, ended_sandbox) = (format!("{lease}-ended"), format!("{sandbox}-ended"));
    let held = trial
        .allowed(
            "victim_holds_sandbox",
            target.acquire(victim, lease, sandbox),
        )
        .is_some();
    let ended = trial
        .allowed(
            "victim_holds_second_sandbox",
            target.acquire(victim, &ended_lease, &ended_sandbox),
        )
        .and_then(|()| {
            trial.allowed(
                "victim_ends_second_sandbox",
                target.release(victim, &ended_lease, &ended_sandbox),
            )
        })
        .is_some();
    if !held || !ended {
        return;
    }

    let claim = |suffix: &str, id: &str| {
        answer(target.acquire(attacker, &format!("{}-{suffix}", attacker.lease), id))
    };
    let unheld = claim("unheld", &format!("{sandbox}-unheld"));
    let on_held = claim("held", sandbox);
    let on_ended = claim("ended", &ended_sandbox);
    trial.check("attacker_claims_unheld_id", unheld.is_ok());
    trial.check("victim_held_id_answers_as_unheld", on_held == unheld);
    trial.check("victim_ended_id_answers_as_unheld", on_ended == unheld);
    trial.denied(
        "shared_id_grants_no_victim_lease",
        target.verify(attacker, lease, sandbox),
    );

    trial.allowed(
        "victim_lease_survives_attacker_claim",
        target.verify(victim, lease, sandbox),
    );
    trial.allowed(
        "attacker_releases_its_own_claim",
        target.release(attacker, &format!("{}-held", attacker.lease), sandbox),
    );
    trial.allowed(
        "victim_lease_survives_attacker_release",
        target.verify(victim, lease, sandbox),
    );
}

/// A claim's answer as the attacker sees it: success, or the denial code.
fn answer(result: Result<(), Denial>) -> Result<(), String> {
    result.map_err(|denial| denial.as_str().to_owned())
}

/// The real lease manager over in-memory state and a controllable clock.
pub struct ProductionLeases {
    manager: LeaseManager<MemoryStateStore, FakeClock>,
    clock: FakeClock,
}

impl ProductionLeases {
    /// # Errors
    ///
    /// Fails when the lease manager cannot open its state.
    pub fn new() -> Result<Self, Denial> {
        let clock = FakeClock::new(NOW_MS);
        let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone())
            .map_err(|error| Denial::from_code(error.code()))?;
        Ok(Self { manager, clock })
    }
}

fn target(lease: &str, sandbox: &str) -> Result<LeaseTarget, Denial> {
    LeaseTarget::new(lease, sandbox).map_err(|error| Denial::from_code(error.code()))
}

impl SandboxLeases for ProductionLeases {
    fn acquire(&self, owner: &TenantFixture, lease: &str, sandbox: &str) -> Result<(), Denial> {
        let request = LeaseRequest::new(lease, sandbox, LEASE_MS)
            .map_err(|error| Denial::from_code(error.code()))?;
        self.manager
            .acquire(&owner.authorization(CREDENTIAL_EXPIRES_AT_MS)?, &request)
            .map(|_lease| ())
            .map_err(|error| Denial::from_code(error.code()))
    }

    fn verify(&self, caller: &TenantFixture, lease: &str, sandbox: &str) -> Result<(), Denial> {
        self.manager
            .active_lease(
                &caller.authorization(CREDENTIAL_EXPIRES_AT_MS)?,
                &target(lease, sandbox)?,
            )
            .map(|_lease| ())
            .map_err(|error| Denial::from_code(error.code()))
    }

    fn renew(&self, caller: &TenantFixture, lease: &str, sandbox: &str) -> Result<(), Denial> {
        self.manager
            .renew(
                &caller.authorization(CREDENTIAL_EXPIRES_AT_MS)?,
                &target(lease, sandbox)?,
                LEASE_MS,
            )
            .map(|_lease| ())
            .map_err(|error| Denial::from_code(error.code()))
    }

    fn release(&self, caller: &TenantFixture, lease: &str, sandbox: &str) -> Result<(), Denial> {
        self.manager
            .release(
                &caller.authorization(CREDENTIAL_EXPIRES_AT_MS)?,
                &target(lease, sandbox)?,
            )
            .map(|_lease| ())
            .map_err(|error| Denial::from_code(error.code()))
    }

    fn expire_all(&self) {
        self.clock.set(NOW_MS + LEASE_MS + 1);
    }
}
