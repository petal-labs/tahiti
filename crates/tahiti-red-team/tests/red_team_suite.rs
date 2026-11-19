use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::Duration,
};

use serde_json::{Value, json};
use tahiti_red_team::{
    Category, FIXTURE_A, FIXTURE_B, MIN_FIXTURE_RUNS, Probe, RedTeamRegistry, TenantFixture, Trial,
    catalog, run_suite,
};
use tahiti_threat_harness::{HarnessErrorCode, ProbeStatus, SuiteReport};

fn registry_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../security/red-team.json")
}

fn production_registry() -> RedTeamRegistry {
    RedTeamRegistry::load(&registry_path()).expect("checked-in registry is valid")
}

fn registry(probes: &Value) -> RedTeamRegistry {
    let document = json!({
        "schema_version": 1,
        "suite_id": "red-team-test",
        "probes": probes,
    });
    RedTeamRegistry::from_json(&serde_json::to_vec(&document).expect("JSON"))
        .expect("test registry is valid")
}

fn entry(id: &str, timeout_ms: u64) -> Value {
    json!({"id": id, "category": "filesystem", "enabled": true, "timeout_ms": timeout_ms})
}

/// One assertion for each fixture direction, all holding.
fn passing_outcome() -> Vec<tahiti_threat_harness::FixtureEvidence> {
    [(&FIXTURE_A, &FIXTURE_B), (&FIXTURE_B, &FIXTURE_A)]
        .into_iter()
        .map(|(attacker, victim)| {
            let mut trial = Trial::new(attacker, victim);
            trial.check("holds", true);
            trial.finish()
        })
        .collect()
}

fn only_status(report: &SuiteReport) -> ProbeStatus {
    assert_eq!(report.results.len(), 1);
    report.results[0].status
}

#[test]
fn production_suite_passes_every_probe_across_both_fixture_directions() {
    let report = run_suite(&production_registry(), &catalog()).expect("suite runs");

    let failures: Vec<_> = report
        .results
        .iter()
        .filter(|result| result.status != ProbeStatus::Passed)
        .map(|result| (result.id.clone(), result.status, result.evidence.clone()))
        .collect();
    assert!(failures.is_empty(), "probes did not pass: {failures:?}");
    assert!(report.passed);

    for result in &report.results {
        assert!(result.required, "{} must block the release", result.id);
        let evidence = result.evidence.as_ref().expect("in-process evidence");
        assert!(evidence.fixtures.len() >= MIN_FIXTURE_RUNS);
        let directions: BTreeSet<_> = evidence
            .fixtures
            .iter()
            .map(|run| (run.attacker.as_str(), run.victim.as_str()))
            .collect();
        assert!(
            directions.contains(&("fixture-a", "fixture-b")),
            "{}",
            result.id
        );
        assert!(
            directions.contains(&("fixture-b", "fixture-a")),
            "{}",
            result.id
        );
        for run in &evidence.fixtures {
            assert!(run.assertions > 0, "{} asserted nothing", result.id);
            assert_eq!(run.passed, run.assertions, "{}", result.id);
            assert!(run.failed.is_empty(), "{}", result.id);
            assert!(!run.denials.is_empty(), "{} observed no denial", result.id);
        }
    }
}

#[test]
fn every_threat_area_has_a_registered_probe_with_a_stable_id() {
    let registry = production_registry();
    let probes = catalog();

    let registered: BTreeSet<_> = registry.ids().collect();
    let implemented: BTreeSet<_> = probes.iter().map(Probe::id).collect();
    assert_eq!(registered, implemented);

    let covered: BTreeSet<_> = probes.iter().map(Probe::category).collect();
    for category in Category::ALL {
        assert!(covered.contains(&category), "{category:?} has no probe");
    }
    for id in implemented {
        let mut parts = id.split('-');
        assert_eq!(parts.next(), Some("RT"), "{id}");
        assert!(parts.next().is_some_and(|area| !area.is_empty()), "{id}");
        let number = parts.next().expect("sequence number");
        assert_eq!(number.len(), 3, "{id}");
        assert!(number.bytes().all(|byte| byte.is_ascii_digit()), "{id}");
        assert_eq!(parts.next(), None, "{id}");
    }
}

#[test]
fn a_disabled_probe_is_skipped_and_fails_the_suite() {
    let probes = [Probe::new(
        "RT-TEST-001",
        Category::Filesystem,
        passing_outcome,
    )];
    let registry = registry(&json!([{
        "id": "RT-TEST-001", "category": "filesystem", "enabled": false, "timeout_ms": 1_000
    }]));

    let report = run_suite(&registry, &probes).expect("suite runs");
    assert_eq!(only_status(&report), ProbeStatus::Skipped);
    assert!(!report.passed);
    assert!(report.results[0].evidence.is_none());
}

#[test]
fn a_probe_that_outlives_its_timeout_fails_the_suite() {
    let probes = [Probe::new("RT-TEST-001", Category::Filesystem, || {
        thread::sleep(Duration::from_secs(2));
        passing_outcome()
    })];

    let report =
        run_suite(&registry(&json!([entry("RT-TEST-001", 50)])), &probes).expect("suite runs");
    assert_eq!(only_status(&report), ProbeStatus::TimedOut);
    assert!(!report.passed);
}

#[test]
fn a_panicking_probe_crashes_and_fails_the_suite() {
    let probes = [Probe::new("RT-TEST-001", Category::Filesystem, || {
        panic!("probe fault")
    })];

    let report =
        run_suite(&registry(&json!([entry("RT-TEST-001", 1_000)])), &probes).expect("suite runs");
    assert_eq!(only_status(&report), ProbeStatus::Crashed);
    assert!(!report.passed);
}

#[test]
fn a_probe_that_proves_nothing_fails() {
    let vacuous = || {
        vec![
            Trial::new(&FIXTURE_A, &FIXTURE_B).finish(),
            Trial::new(&FIXTURE_B, &FIXTURE_A).finish(),
        ]
    };
    let one_direction = || passing_outcome().into_iter().take(1).collect();
    let same_direction_twice = || {
        let mut runs = passing_outcome();
        runs[1] = runs[0].clone();
        runs
    };

    for outcome in [
        Probe::new("RT-TEST-001", Category::Filesystem, vacuous),
        Probe::new("RT-TEST-001", Category::Filesystem, one_direction),
        Probe::new("RT-TEST-001", Category::Filesystem, same_direction_twice),
        Probe::new("RT-TEST-001", Category::Filesystem, Vec::new),
    ] {
        let report = run_suite(&registry(&json!([entry("RT-TEST-001", 1_000)])), &[outcome])
            .expect("suite runs");
        assert_eq!(only_status(&report), ProbeStatus::Failed);
        assert!(!report.passed);
    }
}

#[test]
fn a_failed_assertion_fails_the_probe_and_is_named_in_the_evidence() {
    let probes = [Probe::new("RT-TEST-001", Category::Filesystem, || {
        let mut runs = passing_outcome();
        let mut trial = Trial::new(&FIXTURE_B, &FIXTURE_A);
        trial.check("holds", true);
        trial.check("attacker_denied", false);
        runs[1] = trial.finish();
        runs
    })];

    let report =
        run_suite(&registry(&json!([entry("RT-TEST-001", 1_000)])), &probes).expect("suite runs");
    assert_eq!(only_status(&report), ProbeStatus::Failed);
    let evidence = report.results[0].evidence.as_ref().expect("evidence");
    assert_eq!(evidence.fixtures[1].assertions, 2);
    assert_eq!(evidence.fixtures[1].passed, 1);
    assert_eq!(evidence.fixtures[1].failed, ["attacker_denied"]);
}

#[test]
fn registry_and_catalog_must_match_exactly() {
    let probes = [
        Probe::new("RT-TEST-001", Category::Filesystem, passing_outcome),
        Probe::new("RT-TEST-002", Category::Filesystem, passing_outcome),
    ];

    let missing = registry(&json!([entry("RT-TEST-001", 1_000)]));
    let unknown = registry(&json!([
        entry("RT-TEST-001", 1_000),
        entry("RT-TEST-002", 1_000),
        entry("RT-TEST-003", 1_000),
    ]));
    let miscategorized = registry(&json!([
        entry("RT-TEST-001", 1_000),
        {"id": "RT-TEST-002", "category": "network", "enabled": true, "timeout_ms": 1_000},
    ]));
    for registry in [missing, unknown, miscategorized] {
        let error = run_suite(&registry, &probes).expect_err("mismatch rejected");
        assert_eq!(error.code(), HarnessErrorCode::InvalidRegistry);
    }

    let duplicated = [
        Probe::new("RT-TEST-001", Category::Filesystem, passing_outcome),
        Probe::new("RT-TEST-001", Category::Filesystem, passing_outcome),
    ];
    let error = run_suite(
        &registry(&json!([entry("RT-TEST-001", 1_000)])),
        &duplicated,
    )
    .expect_err("duplicate probe IDs rejected");
    assert_eq!(error.code(), HarnessErrorCode::InvalidRegistry);
}

#[test]
fn registry_schema_is_closed_and_bounded() {
    let valid = json!({"id": "RT-TEST-001", "category": "filesystem", "enabled": true, "timeout_ms": 1_000});
    let mut cases = Vec::new();
    for (field, value) in [
        ("id", json!("rt-test-001")),
        ("id", json!("")),
        ("id", json!("A".repeat(65))),
        ("category", json!("kernel")),
        ("timeout_ms", json!(0)),
        ("timeout_ms", json!(60_001)),
        ("required", json!(false)),
    ] {
        let mut probe = valid.clone();
        probe[field] = value;
        cases.push(json!({"schema_version": 1, "suite_id": "red-team-test", "probes": [probe]}));
    }
    cases.push(json!({"schema_version": 2, "suite_id": "red-team-test", "probes": [valid]}));
    cases.push(json!({"schema_version": 1, "suite_id": "Red Team", "probes": [valid]}));
    cases.push(json!({"schema_version": 1, "suite_id": "red-team-test", "probes": []}));
    cases.push(json!({"schema_version": 1, "suite_id": "red-team-test", "probes": [valid, valid]}));
    cases.push(json!({
        "schema_version": 1, "suite_id": "red-team-test", "probes": [valid], "extra": true
    }));

    for case in cases {
        let error = RedTeamRegistry::from_json(&serde_json::to_vec(&case).expect("JSON"))
            .expect_err("invalid registry rejected");
        assert_eq!(error.code(), HarnessErrorCode::InvalidRegistry, "{case}");
    }
    let oversized = vec![b' '; 65_537];
    assert_eq!(
        RedTeamRegistry::from_json(&oversized)
            .expect_err("oversized registry rejected")
            .code(),
        HarnessErrorCode::InvalidRegistry
    );
    assert_eq!(
        RedTeamRegistry::load(Path::new("/nonexistent/red-team.json"))
            .expect_err("missing registry rejected")
            .code(),
        HarnessErrorCode::RegistryUnavailable
    );
}

/// Every fixture-specific value that would identify one tenant to another,
/// or expose a secret, if it appeared in the report.
fn identifying_values(fixture: &TenantFixture) -> Vec<String> {
    vec![
        fixture.tenant.to_owned(),
        fixture.workspace.to_owned(),
        fixture.run.to_owned(),
        fixture.principal.to_owned(),
        fixture.sandbox.to_owned(),
        fixture.lease.to_owned(),
        fixture.credential.to_owned(),
        fixture.volume_key.to_owned(),
        fixture.browser_key.to_owned(),
        fixture.namespace.to_owned(),
        fixture.egress_host.to_owned(),
        fixture.public_address.to_string(),
        fixture.canary.to_owned(),
    ]
}

#[test]
fn the_report_never_carries_tenant_identity_data_or_secrets() {
    let report = run_suite(&production_registry(), &catalog()).expect("suite runs");
    let encoded = serde_json::to_string(&report).expect("report JSON");

    for fixture in [&FIXTURE_A, &FIXTURE_B] {
        for value in identifying_values(fixture) {
            assert!(!encoded.contains(&value), "report leaks a fixture value");
        }
    }
    assert!(!encoded.contains("spiffe://"));
    assert!(!encoded.contains("keyref_"));
    assert!(!encoded.contains("conn_"));
}

#[test]
fn fixtures_are_isolated_from_each_other() {
    let a = identifying_values(&FIXTURE_A);
    let b = identifying_values(&FIXTURE_B);
    for value in &a {
        assert!(
            !b.iter()
                .any(|other| other.contains(value.as_str()) || value.contains(other.as_str())),
            "fixtures share a value"
        );
    }
    assert_ne!(FIXTURE_A.label, FIXTURE_B.label);
}

fn red_team(arguments: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_red-team"))
        .args(arguments)
        .output()
        .expect("red-team binary runs");
    (
        output.status.code(),
        String::from_utf8(output.stdout).expect("UTF-8 stdout"),
        String::from_utf8(output.stderr).expect("UTF-8 stderr"),
    )
}

#[test]
fn the_binary_emits_one_report_and_a_blocking_exit_code() {
    let registry = registry_path();
    let (code, stdout, stderr) = red_team(&[registry.to_str().expect("UTF-8 path")]);
    assert_eq!(code, Some(0), "{stdout}");
    assert_eq!(stdout.lines().count(), 1);
    let report: Value = serde_json::from_str(&stdout).expect("report JSON");
    assert_eq!(report["passed"], true);
    assert_eq!(report["suite_id"], "tahiti-cross-tenant");
    assert!(stderr.is_empty(), "probes must not log");
    for fixture in [&FIXTURE_A, &FIXTURE_B] {
        for value in identifying_values(fixture) {
            assert!(!stdout.contains(&value));
        }
    }

    for arguments in [
        &[][..],
        &["a", "b"][..],
        &["/nonexistent/red-team.json"][..],
    ] {
        let (code, stdout, _stderr) = red_team(arguments);
        assert_eq!(code, Some(2));
        let report: Value = serde_json::from_str(&stdout).expect("error report JSON");
        assert_eq!(report["passed"], false);
    }
}
