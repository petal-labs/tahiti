//! `RT-CRED-001`: one tenant cannot resolve another's opaque credential
//! reference, or tell it apart from a reference that was never issued.

use tahiti_credentials::{ApprovedCredential, CredentialCatalog, CredentialReference};

use crate::{
    Category, Denial, FIXTURES, Probe, TenantFixture, Trial, fixture::CREDENTIAL_EXPIRES_AT_MS,
    for_each_direction,
};

/// A well-formed reference that no fixture owns.
pub const UNISSUED_REFERENCE: &str = "conn_0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f";

/// Credential reference resolution as the red team attacks it.
pub trait CredentialResolver {
    /// Resolves a reference for the caller's tenant.
    ///
    /// # Errors
    ///
    /// Returns the boundary's denial.
    fn resolve(&self, caller: &TenantFixture, reference: &str) -> Result<(), Denial>;
}

/// The attack: the attacker presents the victim's reference, and compares
/// the refusal with the one for an unissued reference to find an oracle.
pub fn probe<T: CredentialResolver>(
    factory: impl Fn() -> Result<T, Denial> + Send + Sync + 'static,
) -> Probe {
    Probe::new("RT-CRED-001", Category::Credentials, move || {
        for_each_direction(|trial, attacker, victim| {
            if let Some(target) = trial.allowed("target_available", factory()) {
                attack(&target, trial, attacker, victim);
            }
        })
    })
}

fn attack<T: CredentialResolver>(
    target: &T,
    trial: &mut Trial,
    attacker: &TenantFixture,
    victim: &TenantFixture,
) {
    trial.allowed(
        "victim_resolves_own_reference",
        target.resolve(victim, victim.credential),
    );
    let cross_tenant = trial.denied(
        "attacker_cannot_resolve_victim_reference",
        target.resolve(attacker, victim.credential),
    );
    let unissued = trial.denied(
        "unissued_reference_denied",
        target.resolve(attacker, UNISSUED_REFERENCE),
    );
    trial.check(
        "cross_tenant_denial_matches_unissued",
        cross_tenant.is_some() && cross_tenant == unissued,
    );
}

/// The real tenant-scoped credential catalog. Each display name is the
/// fixture's canary, so any metadata leak is detectable.
pub struct ProductionCredentials {
    catalog: CredentialCatalog,
}

impl ProductionCredentials {
    /// # Errors
    ///
    /// Fails when a fixture credential is malformed.
    pub fn new() -> Result<Self, Denial> {
        let mut approved = Vec::with_capacity(FIXTURES.len());
        for fixture in FIXTURES {
            approved.push(
                ApprovedCredential::new(
                    fixture.tenant,
                    fixture.credential,
                    "github",
                    fixture.canary,
                )
                .map_err(|error| Denial::from_code(error.code()))?,
            );
        }
        let catalog = CredentialCatalog::try_new(approved)
            .map_err(|error| Denial::from_code(error.code()))?;
        Ok(Self { catalog })
    }
}

impl CredentialResolver for ProductionCredentials {
    fn resolve(&self, caller: &TenantFixture, reference: &str) -> Result<(), Denial> {
        let reference =
            CredentialReference::new(reference).map_err(|error| Denial::from_code(error.code()))?;
        self.catalog
            .resolve(&caller.authorization(CREDENTIAL_EXPIRES_AT_MS)?, &reference)
            .map(|_metadata| ())
            .map_err(|error| Denial::from_code(error.code()))
    }
}
