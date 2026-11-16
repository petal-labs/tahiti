use std::{
    fs,
    path::PathBuf,
    process::{self, Command},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use tahiti_phase0_gate::{GateErrorCode, verify_gate};

static FIXTURE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock must be after epoch")
            .as_nanos();
        let sequence = FIXTURE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "tahiti-phase0-{}-{nonce}-{sequence}",
            process::id()
        ));
        fs::create_dir_all(root.join("docs/adr")).expect("fixture directories must be created");
        fs::create_dir_all(root.join("runtime/evidence"))
            .expect("fixture directories must be created");
        fs::create_dir_all(root.join("security")).expect("fixture directories must be created");
        fs::write(
            root.join("docs/adr/005-runtime-selection.md"),
            "# ADR\n\n- Status: Accepted\n",
        )
        .expect("ADR must be written");
        fs::write(
            root.join("docs/adr/009-control-protocol.md"),
            "# ADR\n\n- Status: Accepted\n",
        )
        .expect("ADR must be written");
        fs::write(root.join("runtime/evidence/run.json"), runtime_evidence())
            .expect("runtime evidence must be written");
        fs::write(root.join("security/probes.json"), probes(true))
            .expect("probe registry must be written");
        fs::write(root.join("evidence.json"), manifest("deny")).expect("manifest must be written");
        Self { root }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    fn verify(&self) -> Result<tahiti_phase0_gate::GateReport, tahiti_phase0_gate::GateError> {
        verify_gate(&self.path("evidence.json"), &self.root)
    }

    fn replace_manifest(&self, original: &str, replacement: &str) {
        replace_in_file(&self.path("evidence.json"), original, replacement);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).expect("fixture must be removed");
    }
}

#[test]
fn accepts_complete_phase_zero_evidence() {
    let fixture = Fixture::new();
    assert!(fixture.verify().is_ok());
}

#[test]
fn fails_when_evidence_is_missing() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.path("runtime/evidence/run.json"))
        .expect("runtime evidence must be removable");

    let error = fixture.verify().expect_err("missing evidence must fail");
    assert_eq!(error.code(), GateErrorCode::MissingEvidence);
}

#[test]
fn fails_when_required_probe_is_skipped() {
    let fixture = Fixture::new();
    fs::write(fixture.path("security/probes.json"), probes(false))
        .expect("probe registry must be updated");

    let error = fixture
        .verify()
        .expect_err("skipped required probe must fail");
    assert_eq!(error.code(), GateErrorCode::RequiredProbeSkipped);
}

#[test]
fn fails_when_runtime_silently_downgrades() {
    let fixture = Fixture::new();
    fs::write(fixture.path("evidence.json"), manifest("allow-runc"))
        .expect("manifest must be updated");

    let error = fixture.verify().expect_err("runtime downgrade must fail");
    assert_eq!(error.code(), GateErrorCode::RuntimeDowngrade);
}

#[test]
fn rejects_unknown_manifest_fields() {
    let fixture = Fixture::new();
    fixture.replace_manifest(
        r#""phase":"phase-0""#,
        r#""phase":"phase-0","unexpected":true"#,
    );

    assert_error(&fixture, GateErrorCode::InvalidManifest);
}

#[test]
fn rejects_failed_ci_evidence() {
    let fixture = Fixture::new();
    fixture.replace_manifest(r#""conclusion":"success""#, r#""conclusion":"failure""#);

    assert_error(&fixture, GateErrorCode::EvidenceFailed);
}

#[test]
fn rejects_substituted_merge_attestation() {
    let fixture = Fixture::new();
    fixture.replace_manifest(
        "e830784dfe437cc219dccce75c93cc1235e66dc0",
        "0123456789abcdef0123456789abcdef01234567",
    );

    assert_error(&fixture, GateErrorCode::InvalidManifest);
}

#[test]
fn rejects_unaccepted_decision() {
    let fixture = Fixture::new();
    fixture.replace_manifest(r#""status":"accepted""#, r#""status":"proposed""#);

    assert_error(&fixture, GateErrorCode::DecisionNotAccepted);
}

#[test]
fn rejects_failed_runtime_evidence() {
    let fixture = Fixture::new();
    replace_in_file(
        &fixture.path("runtime/evidence/run.json"),
        r#""passed":true"#,
        r#""passed":false"#,
    );

    assert_error(&fixture, GateErrorCode::EvidenceFailed);
}

#[test]
fn rejects_paths_that_escape_the_repository() {
    let fixture = Fixture::new();
    fixture.replace_manifest(
        r#""threat_registry":"security/probes.json""#,
        r#""threat_registry":"../probes.json""#,
    );

    assert_error(&fixture, GateErrorCode::InvalidManifest);
}

#[test]
fn reports_a_missing_manifest_without_leaking_its_path() {
    let fixture = Fixture::new();
    let missing = fixture.path("secret-name.json");
    let error = verify_gate(&missing, &fixture.root).expect_err("missing manifest must fail");

    assert_eq!(error.code(), GateErrorCode::MissingEvidence);
    assert!(!error.to_string().contains("secret-name"));
}

#[test]
fn command_emits_a_bounded_success_report() {
    let fixture = Fixture::new();
    let output = Command::new(env!("CARGO_BIN_EXE_phase0-gate"))
        .arg(fixture.path("evidence.json"))
        .arg(&fixture.root)
        .output()
        .expect("gate command must run");

    assert!(output.status.success());
    assert_eq!(
        output.stdout,
        br#"{"phase":"phase-0","status":"passed","verified_work_items":5}"#
    );
    assert_eq!(output.stderr, Vec::<u8>::new());
}

#[test]
fn command_rejects_invalid_invocation() {
    let output = Command::new(env!("CARGO_BIN_EXE_phase0-gate"))
        .output()
        .expect("gate command must run");

    assert!(!output.status.success());
    assert_eq!(output.stdout, Vec::<u8>::new());
    let error = String::from_utf8(output.stderr).expect("error report must be UTF-8");
    assert!(error.contains(r#""code":"invalid_manifest""#));
}

fn assert_error(fixture: &Fixture, expected: GateErrorCode) {
    let error = fixture.verify().expect_err("invalid gate input must fail");
    assert_eq!(error.code(), expected);
}

fn replace_in_file(path: &std::path::Path, original: &str, replacement: &str) {
    let contents = fs::read_to_string(path).expect("fixture must be readable");
    assert!(contents.contains(original), "fixture token must exist");
    fs::write(path, contents.replacen(original, replacement, 1)).expect("fixture must be updated");
}

fn probes(enabled: bool) -> String {
    format!(
        r#"{{"schema_version":1,"suite_id":"test","probes":[{{"id":"P-1","label":"container-vm","required":true,"enabled":{enabled},"timeout_ms":1000,"command":"probe.sh","args":[],"expected_exit_code":0}}]}}"#
    )
}

fn runtime_evidence() -> &'static str {
    r#"{"schema_version":1,"captured_at":"2026-11-16","environment":{"provider":"azure","region":"westus2","resource_group":"test","vm_size":"test","host_kernel":"1","kata_guest_kernel":"2","kubernetes":"1","containerd":"1","metrics_server":"1","agent_sandbox":"1","kata":"1","gvisor":"1"},"passed":true,"evidence":[{"runtime_class":"kata-qemu","cold_start_p50_ms":1,"cold_start_p95_ms":2,"memory_mib":1,"ready_density":1,"exec_latency_ms":1,"filesystem_latency_ms":1,"browser_headless":true,"security_invariants":true,"operational_findings":[]},{"runtime_class":"gvisor","cold_start_p50_ms":1,"cold_start_p95_ms":2,"memory_mib":1,"ready_density":1,"exec_latency_ms":1,"filesystem_latency_ms":1,"browser_headless":true,"security_invariants":true,"operational_findings":[]}]}"#
}

fn manifest(fallback: &str) -> String {
    let items = (1..=5).map(work_item).collect::<Vec<_>>().join(",");
    format!(
        r#"{{"schema_version":1,"phase":"phase-0","work_items":[{items}],"decisions":[{{"id":"ADR-005","path":"docs/adr/005-runtime-selection.md","status":"accepted"}},{{"id":"ADR-009","path":"docs/adr/009-control-protocol.md","status":"accepted"}}],"runtime_policy":{{"production_default":"kata-qemu","fallback":"{fallback}","comparison_runtime":"gvisor","local_developer_mode":"credential-free-no-production-endpoints"}},"threat_registry":"security/probes.json","runtime_evidence":"runtime/evidence/run.json"}}"#
    )
}

fn work_item(index: u8) -> String {
    let issue = index + 1;
    let pr = index + 58;
    let (commit, run, checks) = work_evidence(index);
    format!(
        r#"{{"id":"TH-00.{index}","issue":{issue},"issue_state":"closed","issue_url":"https://github.com/petal-labs/tahiti/issues/{issue}","pr":{pr},"pr_state":"merged","pr_url":"https://github.com/petal-labs/tahiti/pull/{pr}","merge_commit":"{commit}","ci_run_url":"https://github.com/petal-labs/tahiti/actions/runs/{run}","required_checks":[{checks}],"evidence_paths":["docs/adr/005-runtime-selection.md"]}}"#
    )
}

fn work_evidence(index: u8) -> (&'static str, &'static str, &'static str) {
    match index {
        1 => (
            "e830784dfe437cc219dccce75c93cc1235e66dc0",
            "43807427483",
            r#"{"name":"Bootstrap contract and negative gates","conclusion":"success"},{"name":"Unsafe code policy","conclusion":"success"},{"name":"Dependency policy","conclusion":"success"}"#,
        ),
        2 => (
            "a56002a5bd89ff2c505362990f45dc9666774735",
            "43808721936",
            r#"{"name":"Protocol interoperability","conclusion":"success"}"#,
        ),
        3 => (
            "2b5d76b31f2778b783cca4f92e647c1dd9db524a",
            "43810569914",
            r#"{"name":"Authenticated request identity","conclusion":"success"}"#,
        ),
        4 => (
            "5e92c8ee95e63b7dff5e2a7b3371f159a9e6e8a9",
            "43812229493",
            r#"{"name":"Threat probes (container-vm)","conclusion":"success"}"#,
        ),
        5 => (
            "b17682069d812398bfb9f3033c59fdb77a21636a",
            "43818536419",
            r#"{"name":"Runtime feasibility driver contract","conclusion":"success"}"#,
        ),
        _ => unreachable!(),
    }
}
