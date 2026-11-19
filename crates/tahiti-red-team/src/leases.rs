//! `RT-LEASE-001`: a lease authorizes only its holder, only while it is
//! active, and a released lease cannot be replayed.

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
/// victim's lease; then the victim's own released and expired leases are
/// replayed.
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
    trial.denied(
        "attacker_cannot_take_victim_sandbox",
        target.acquire(attacker, attacker.lease, sandbox),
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
