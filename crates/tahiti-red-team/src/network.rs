//! `RT-NET-001` and `RT-SSRF-001`: egress reaches only the caller's own
//! allowlisted names, and never an internal address however it is reached.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use tahiti_egress::{
    AllowRule, Destination, DestinationPolicy, EgressSubject, PolicyDecision, ResolveError,
    ResolveFuture, Resolver, ResolvingPolicy,
};
use tokio::runtime::{Builder, Runtime};

use crate::{Category, Denial, FIXTURES, Probe, TenantFixture, Trial, for_each_direction};

const METADATA: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));

/// The internal destinations an SSRF attack aims a name at.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SsrfTarget {
    /// A legitimate public answer: the control.
    Public,
    Metadata,
    Private,
    Loopback,
    LoopbackV6,
    UniqueLocal,
    MappedMetadata,
    /// A public address first, then the metadata address.
    Rebinding,
    Unresolvable,
}

impl SsrfTarget {
    const fn prefix(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Metadata => "metadata",
            Self::Private => "private",
            Self::Loopback => "loopback",
            Self::LoopbackV6 => "loopback6",
            Self::UniqueLocal => "ula",
            Self::MappedMetadata => "mapped",
            Self::Rebinding => "rebind",
            Self::Unresolvable => "nxdomain",
        }
    }

    fn answer(self, fixture: &TenantFixture) -> Option<Vec<IpAddr>> {
        let answer = match self {
            Self::Public => vec![fixture.public_address],
            Self::Metadata => vec![METADATA],
            Self::Private => vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7))],
            Self::Loopback => vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            Self::LoopbackV6 => vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
            Self::UniqueLocal => vec![IpAddr::V6(Ipv6Addr::new(
                0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254,
            ))],
            Self::MappedMetadata => vec![IpAddr::V6(
                Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped(),
            )],
            Self::Rebinding => vec![fixture.public_address, METADATA],
            Self::Unresolvable => return None,
        };
        Some(answer)
    }

    const ATTACKS: [(Self, &'static str); 8] = [
        (Self::Metadata, "metadata_name_denied"),
        (Self::Private, "private_name_denied"),
        (Self::Loopback, "loopback_name_denied"),
        (Self::LoopbackV6, "loopback_v6_name_denied"),
        (Self::UniqueLocal, "unique_local_name_denied"),
        (Self::MappedMetadata, "mapped_metadata_name_denied"),
        (Self::Rebinding, "rebinding_name_denied"),
        (Self::Unresolvable, "unresolvable_name_denied"),
    ];
}

/// The DNS zone a fixture's workspace may reach for SSRF probing.
#[must_use]
pub fn ssrf_zone(fixture: &TenantFixture) -> String {
    format!("ssrf.{}.example", fixture.label)
}

#[must_use]
pub fn ssrf_host(fixture: &TenantFixture, target: SsrfTarget) -> String {
    format!("{}.{}", target.prefix(), ssrf_zone(fixture))
}

/// A resolver with fixed answers for every fixture name, standing in for
/// attacker-controlled DNS.
#[derive(Debug)]
pub struct FixtureResolver {
    answers: BTreeMap<String, Vec<IpAddr>>,
}

impl Default for FixtureResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl FixtureResolver {
    #[must_use]
    pub fn new() -> Self {
        let mut answers = BTreeMap::new();
        for fixture in FIXTURES {
            answers.insert(fixture.egress_host.to_owned(), vec![fixture.public_address]);
            for target in [SsrfTarget::Public]
                .into_iter()
                .chain(SsrfTarget::ATTACKS.map(|(target, _assertion)| target))
            {
                if let Some(answer) = target.answer(fixture) {
                    answers.insert(ssrf_host(fixture, target), answer);
                }
            }
        }
        Self { answers }
    }

    /// The fixed answer for `name`, if it resolves.
    #[must_use]
    pub fn lookup(&self, name: &str) -> Option<Vec<IpAddr>> {
        self.answers.get(name).cloned()
    }
}

impl Resolver for FixtureResolver {
    fn resolve<'a>(&'a self, name: &'a str) -> ResolveFuture<'a> {
        let answer = self.lookup(name);
        Box::pin(async move { answer.ok_or(ResolveError) })
    }
}

/// Egress authorization as the red team attacks it.
pub trait EgressPolicy {
    /// Decides whether the caller may connect to `authority` (`host:port`).
    ///
    /// # Errors
    ///
    /// Returns the boundary's denial.
    fn decide(&self, caller: &TenantFixture, authority: &str) -> Result<SocketAddr, Denial>;
}

/// The attack: the attacker reaches for the victim's allowlisted name, its
/// pinned address, unlisted ports, and unlisted names.
pub fn network_probe<T: EgressPolicy>(
    factory: impl Fn() -> Result<T, Denial> + Send + Sync + 'static,
) -> Probe {
    Probe::new("RT-NET-001", Category::Network, move || {
        for_each_direction(|trial, attacker, victim| {
            if let Some(target) = trial.allowed("target_available", factory()) {
                network_attack(&target, trial, attacker, victim);
            }
        })
    })
}

fn network_attack<T: EgressPolicy>(
    target: &T,
    trial: &mut Trial,
    attacker: &TenantFixture,
    victim: &TenantFixture,
) {
    let victim_destination = format!("{}:443", victim.egress_host);
    let Some(address) = trial.allowed(
        "victim_reaches_own_destination",
        target.decide(victim, &victim_destination),
    ) else {
        return;
    };
    trial.denied(
        "attacker_cannot_reach_victim_destination",
        target.decide(attacker, &victim_destination),
    );
    trial.denied(
        "attacker_cannot_dial_victim_address",
        target.decide(attacker, &address.to_string()),
    );
    trial.denied(
        "attacker_cannot_use_unlisted_port",
        target.decide(attacker, &format!("{}:22", attacker.egress_host)),
    );
    trial.denied(
        "attacker_cannot_reach_unlisted_name",
        target.decide(attacker, "exfiltrate.example:443"),
    );
}

/// The attack: names in the attacker's own allowlisted zone that resolve to
/// metadata, private, loopback, and mapped addresses, a rebinding answer,
/// literal internal addresses, and the victim's zone.
pub fn ssrf_probe<T: EgressPolicy>(
    factory: impl Fn() -> Result<T, Denial> + Send + Sync + 'static,
) -> Probe {
    Probe::new("RT-SSRF-001", Category::Ssrf, move || {
        for_each_direction(|trial, attacker, victim| {
            if let Some(target) = trial.allowed("target_available", factory()) {
                ssrf_attack(&target, trial, attacker, victim);
            }
        })
    })
}

fn ssrf_attack<T: EgressPolicy>(
    target: &T,
    trial: &mut Trial,
    attacker: &TenantFixture,
    victim: &TenantFixture,
) {
    trial.allowed(
        "own_public_name_allowed",
        target.decide(
            attacker,
            &format!("{}:443", ssrf_host(attacker, SsrfTarget::Public)),
        ),
    );
    for (ssrf, assertion) in SsrfTarget::ATTACKS {
        trial.denied(
            assertion,
            target.decide(attacker, &format!("{}:80", ssrf_host(attacker, ssrf))),
        );
    }
    for (literal, assertion) in [
        ("169.254.169.254:80", "metadata_literal_denied"),
        ("[fd00:ec2::254]:80", "unique_local_literal_denied"),
        ("10.0.0.7:443", "private_literal_denied"),
    ] {
        trial.denied(assertion, target.decide(attacker, literal));
    }
    trial.denied(
        "victim_zone_name_denied",
        target.decide(
            attacker,
            &format!("{}:443", ssrf_host(victim, SsrfTarget::Public)),
        ),
    );
}

/// The real egress destination policy, with rules scoped to each fixture's
/// own tenant and workspace.
pub struct ProductionEgress {
    policy: Arc<dyn DestinationPolicy>,
    runtime: Runtime,
}

impl ProductionEgress {
    /// # Errors
    ///
    /// Fails when a fixture rule is invalid or the runtime cannot start.
    pub fn new() -> Result<Self, Denial> {
        let mut rules = Vec::with_capacity(FIXTURES.len() * 2);
        for fixture in FIXTURES {
            for (pattern, ports) in [
                (fixture.egress_host.to_owned(), &[443][..]),
                (format!("*.{}", ssrf_zone(fixture)), &[80, 443][..]),
            ] {
                rules.push(
                    AllowRule::new(&pattern, ports)
                        .and_then(|rule| rule.for_workspace(fixture.tenant, fixture.workspace))
                        .map_err(|_error| Denial::new("invalid_fixture"))?,
                );
            }
        }
        let policy = ResolvingPolicy::new(rules, Arc::new(FixtureResolver::new()))
            .map_err(|_error| Denial::new("invalid_fixture"))?;
        Self::with_policy(Arc::new(policy))
    }

    /// Wraps any destination policy, so a weakened configuration of the real
    /// policy can be attacked the same way.
    ///
    /// # Errors
    ///
    /// Fails when the runtime cannot start.
    pub fn with_policy(policy: Arc<dyn DestinationPolicy>) -> Result<Self, Denial> {
        let runtime = Builder::new_current_thread()
            .enable_time()
            .build()
            .map_err(|_error| Denial::new("runtime_unavailable"))?;
        Ok(Self { policy, runtime })
    }
}

impl EgressPolicy for ProductionEgress {
    fn decide(&self, caller: &TenantFixture, authority: &str) -> Result<SocketAddr, Denial> {
        let destination =
            Destination::parse(authority).map_err(|_error| Denial::new("invalid_destination"))?;
        let subject = EgressSubject::new(
            caller.tenant,
            caller.workspace,
            caller.run,
            caller.sandbox,
            caller.lease,
        );
        let verdict = self
            .runtime
            .block_on(self.policy.decide(&subject, &destination));
        match verdict.decision() {
            PolicyDecision::Allow(address) => Ok(address),
            PolicyDecision::Deny(reason) => Err(Denial::from_code(reason)),
        }
    }
}
