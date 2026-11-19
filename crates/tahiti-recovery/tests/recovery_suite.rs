use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;
use tahiti_recovery::{FaultArea, OAUTH_TOKEN, RecoveryRegistry, catalog};
use tahiti_red_team::{FIXTURE_A, FIXTURE_B, MIN_FIXTURE_RUNS, Probe, TenantFixture, run_suite};
use tahiti_threat_harness::ProbeStatus;

fn registry_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../security/recovery.json")
}

fn production_registry() -> RecoveryRegistry {
    RecoveryRegistry::load(&registry_path()).expect("checked-in registry is valid")
}

#[test]
fn every_injected_fault_recovers_to_its_documented_state_in_both_directions() {
    let report = run_suite(&production_registry(), &catalog()).expect("suite runs");

    let failures: Vec<_> = report
        .results
        .iter()
        .filter(|result| result.status != ProbeStatus::Passed)
        .map(|result| (result.id.clone(), result.status, result.evidence.clone()))
        .collect();
    assert!(failures.is_empty(), "faults did not recover: {failures:?}");
    assert!(report.passed);

    for result in &report.results {
        assert!(result.required, "{} must block the release", result.id);
        let evidence = result.evidence.as_ref().expect("fault evidence");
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
            assert_eq!(
                run.passed, run.assertions,
                "{}: {:?}",
                result.id, run.failed
            );
            // Every scenario proves some operation fails closed during the fault.
            assert!(!run.denials.is_empty(), "{} observed no refusal", result.id);
        }
    }
}

#[test]
fn every_fault_in_scope_has_a_registered_scenario_with_a_stable_id() {
    let registry = production_registry();
    let scenarios = catalog();

    let registered: BTreeSet<_> = registry.ids().collect();
    let implemented: BTreeSet<_> = scenarios.iter().map(Probe::id).collect();
    assert_eq!(registered, implemented);

    let covered: BTreeSet<_> = scenarios.iter().map(Probe::category).collect();
    for area in FaultArea::ALL {
        assert!(covered.contains(&area), "{area:?} has no scenario");
    }
    for id in implemented {
        let mut parts = id.split('-');
        assert_eq!(parts.next(), Some("FAULT"), "{id}");
        assert!(parts.next().is_some_and(|area| !area.is_empty()), "{id}");
        let number = parts.next().expect("sequence number");
        assert_eq!(number.len(), 3, "{id}");
        assert!(number.bytes().all(|byte| byte.is_ascii_digit()), "{id}");
        assert_eq!(parts.next(), None, "{id}");
    }
}

#[test]
fn a_disabled_fault_scenario_fails_the_suite() {
    let document = std::fs::read_to_string(registry_path()).expect("registry");
    let disabled = document.replacen("\"enabled\": true", "\"enabled\": false", 1);
    let registry = RecoveryRegistry::from_json(disabled.as_bytes()).expect("still valid");

    let report = run_suite(&registry, &catalog()).expect("suite runs");
    assert!(!report.passed);
    assert_eq!(report.results[0].status, ProbeStatus::Skipped);
}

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
        fixture.namespace.to_owned(),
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
    assert!(!encoded.contains(OAUTH_TOKEN));
    assert!(!encoded.contains("spiffe://"));
    assert!(!encoded.contains("keyref_"));
    assert!(!encoded.contains("conn_"));
    assert!(!encoded.contains("grant_"));
}

fn recovery(arguments: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_recovery"))
        .args(arguments)
        .output()
        .expect("recovery binary runs");
    (
        output.status.code(),
        String::from_utf8(output.stdout).expect("UTF-8 stdout"),
        String::from_utf8(output.stderr).expect("UTF-8 stderr"),
    )
}

#[test]
fn the_binary_emits_one_report_and_a_blocking_exit_code() {
    let registry = registry_path();
    let (code, stdout, stderr) = recovery(&[registry.to_str().expect("UTF-8 path")]);
    assert_eq!(code, Some(0), "{stdout}");
    assert_eq!(stdout.lines().count(), 1);
    let report: Value = serde_json::from_str(&stdout).expect("report JSON");
    assert_eq!(report["passed"], true);
    assert_eq!(report["suite_id"], "tahiti-recovery");
    assert!(stderr.is_empty(), "scenarios must not log");

    for arguments in [
        &[][..],
        &["a", "b"][..],
        &["/nonexistent/recovery.json"][..],
    ] {
        let (code, stdout, _stderr) = recovery(arguments);
        assert_eq!(code, Some(2));
        let report: Value = serde_json::from_str(&stdout).expect("error report JSON");
        assert_eq!(report["passed"], false);
    }
}
