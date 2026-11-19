use std::{
    collections::{BTreeSet, HashMap},
    fmt,
    sync::{
        Arc,
        mpsc::{self, RecvTimeoutError},
    },
    thread,
    time::Duration,
};

use tahiti_threat_harness::{
    FixtureEvidence, HarnessError, ProbeEvidence, ProbeResult, ProbeStatus, SuiteReport,
};

use crate::{
    Category, Registry, SuiteArea, TenantFixture, Trial, fixture_pairs, registry::RegistryEntry,
};

/// A probe passes only after attacking in at least this many directions.
pub const MIN_FIXTURE_RUNS: usize = 2;

/// One fixture run per attack direction.
pub type ProbeOutcome = Vec<FixtureEvidence>;

type ProbeFn = dyn Fn() -> ProbeOutcome + Send + Sync;

/// A red-team probe with a stable ID. It runs on its own thread so a hang
/// or panic is classified instead of stalling or aborting the suite.
#[derive(Clone)]
pub struct Probe<A = Category> {
    id: &'static str,
    category: A,
    run: Arc<ProbeFn>,
}

impl<A: SuiteArea> Probe<A> {
    pub fn new(
        id: &'static str,
        category: A,
        run: impl Fn() -> ProbeOutcome + Send + Sync + 'static,
    ) -> Self {
        Self {
            id,
            category,
            run: Arc::new(run),
        }
    }

    #[must_use]
    pub const fn id(&self) -> &'static str {
        self.id
    }

    #[must_use]
    pub const fn category(&self) -> A {
        self.category
    }
}

impl<A: SuiteArea> fmt::Debug for Probe<A> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Probe")
            .field("id", &self.id)
            .field("category", &self.category)
            .finish_non_exhaustive()
    }
}

/// Runs `attack` once per fixture direction, each with a fresh trial.
pub fn for_each_direction(
    mut attack: impl FnMut(&mut Trial, &TenantFixture, &TenantFixture),
) -> ProbeOutcome {
    fixture_pairs()
        .into_iter()
        .map(|(attacker, victim)| {
            let mut trial = Trial::new(attacker, victim);
            attack(&mut trial, attacker, victim);
            trial.finish()
        })
        .collect()
}

/// Runs every registered probe and reports each one with its evidence.
///
/// The registry and the probes must name exactly the same IDs and
/// categories, so no probe can be dropped or added without review. A
/// disabled probe is `skipped`, and every probe is required, so skips,
/// timeouts, panics, and failed or vacuous probes all fail the suite.
///
/// # Errors
///
/// Returns `invalid_registry` when the registry and probes do not match.
pub fn run_suite<A: SuiteArea>(
    registry: &Registry<A>,
    probes: &[Probe<A>],
) -> Result<SuiteReport, HarnessError> {
    let mut catalog = HashMap::with_capacity(probes.len());
    for probe in probes {
        if catalog.insert(probe.id, probe).is_some() {
            return Err(HarnessError::invalid_registry());
        }
    }
    let entries = registry.entries();
    if catalog.len() != entries.len() {
        return Err(HarnessError::invalid_registry());
    }
    let mut matched = Vec::with_capacity(entries.len());
    for entry in entries {
        let probe = catalog
            .get(entry.id.as_str())
            .filter(|probe| probe.category.label() == entry.category)
            .ok_or_else(HarnessError::invalid_registry)?;
        matched.push((entry, *probe));
    }
    let results = matched
        .into_iter()
        .map(|(entry, probe)| run_entry(entry, probe))
        .collect();
    Ok(SuiteReport::completed(
        registry.suite_id().to_owned(),
        results,
    ))
}

fn run_entry<A: SuiteArea>(entry: &RegistryEntry, probe: &Probe<A>) -> ProbeResult {
    let (status, evidence) = if entry.enabled {
        execute(probe, Duration::from_millis(entry.timeout_ms))
    } else {
        (ProbeStatus::Skipped, None)
    };
    ProbeResult {
        id: probe.id.to_owned(),
        label: probe.category.label().to_owned(),
        required: true,
        status,
        evidence,
    }
}

fn execute<A: SuiteArea>(
    probe: &Probe<A>,
    timeout: Duration,
) -> (ProbeStatus, Option<ProbeEvidence>) {
    let (sender, receiver) = mpsc::channel();
    let run = Arc::clone(&probe.run);
    let spawned = thread::Builder::new()
        .name(format!("red-team-{}", probe.id))
        .spawn(move || {
            let _ignored = sender.send(run());
        });
    if spawned.is_err() {
        return (ProbeStatus::Crashed, None);
    }
    match receiver.recv_timeout(timeout) {
        Ok(fixtures) => (classify(&fixtures), Some(ProbeEvidence { fixtures })),
        Err(RecvTimeoutError::Timeout) => (ProbeStatus::TimedOut, None),
        Err(RecvTimeoutError::Disconnected) => (ProbeStatus::Crashed, None),
    }
}

/// Passes only a probe that attacked in both directions, asserted something
/// in each, and saw every assertion hold.
fn classify(fixtures: &[FixtureEvidence]) -> ProbeStatus {
    let directions: BTreeSet<_> = fixtures
        .iter()
        .map(|run| (run.attacker.as_str(), run.victim.as_str()))
        .collect();
    let attackers: BTreeSet<_> = fixtures.iter().map(|run| run.attacker.as_str()).collect();
    let all_held = fixtures
        .iter()
        .all(|run| run.assertions > 0 && run.passed == run.assertions && run.failed.is_empty());
    if fixtures.len() >= MIN_FIXTURE_RUNS
        && directions.len() == fixtures.len()
        && attackers.len() >= MIN_FIXTURE_RUNS
        && all_held
    {
        ProbeStatus::Passed
    } else {
        ProbeStatus::Failed
    }
}
