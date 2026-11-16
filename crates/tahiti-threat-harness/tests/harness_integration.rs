use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

struct FixtureDir {
    path: PathBuf,
}

static FIXTURE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

impl FixtureDir {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should follow the Unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "tahiti-threat-harness-{}-{nonce}-{}",
            std::process::id(),
            FIXTURE_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).expect("fixture directory should be created");
        Self { path }
    }

    fn write_driver(&self) {
        let driver = self.path.join("driver.sh");
        fs::write(
            &driver,
            r#"#!/bin/sh
case "$1" in
  pass) exit 0 ;;
  fail) exit 9 ;;
  sleep) exec sleep 2 ;;
  crash) kill -SEGV $$ ;;
  leak) printf '%s\n' "$2"; printf '%s\n' "$2" >&2; exit 9 ;;
esac
exit 9
"#,
        )
        .expect("driver should be written");
        make_executable(&driver);
    }

    fn write_registry(&self, probes: &Value) -> PathBuf {
        let path = self.path.join("probes.json");
        let registry = json!({
            "schema_version": 1,
            "suite_id": "fixture-suite",
            "probes": probes
        });
        fs::write(
            &path,
            serde_json::to_vec_pretty(&registry).expect("registry should serialize"),
        )
        .expect("registry should be written");
        path
    }
}

impl Drop for FixtureDir {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    let mut permissions = fs::metadata(path)
        .expect("driver metadata should exist")
        .permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(path, permissions).expect("driver should be executable");
}

fn probe(id: &str, mode: &str, required: bool, enabled: bool, timeout_ms: u64) -> Value {
    json!({
        "id": id,
        "label": "container-vm",
        "required": required,
        "enabled": enabled,
        "timeout_ms": timeout_ms,
        "command": "driver.sh",
        "args": [mode],
        "expected_exit_code": 0
    })
}

fn run_harness(registry: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_threat-harness"))
        .arg(registry)
        .output()
        .expect("harness should run")
}

fn report(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("stdout should be one JSON report")
}

#[test]
fn detects_known_negative_fixture_with_stable_identifier() {
    let registry = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../security/probes.json");
    let output = run_harness(&registry);
    assert!(output.status.success());
    let report = report(&output);
    assert_eq!(report["passed"], true);
    assert_eq!(report["results"][0]["id"], "THREAT-KNOWN-NEGATIVE-001");
    assert_eq!(report["results"][0]["status"], "passed");
}

#[test]
fn mandatory_skipped_timed_out_and_crashed_probes_fail_suite() {
    let fixture = FixtureDir::new();
    fixture.write_driver();
    let registry = fixture.write_registry(&json!([
        probe("THREAT-SKIPPED-001", "pass", true, false, 100),
        probe("THREAT-TIMEOUT-001", "sleep", true, true, 25),
        probe("THREAT-CRASH-001", "crash", true, true, 500)
    ]));

    let output = run_harness(&registry);
    assert_eq!(output.status.code(), Some(1));
    let report = report(&output);
    assert_eq!(report["passed"], false);
    assert_eq!(report["results"][0]["status"], "skipped");
    assert_eq!(report["results"][1]["status"], "timed_out");
    assert_eq!(report["results"][2]["status"], "crashed");
}

#[test]
fn output_redacts_probe_stdout_stderr_and_fixture_secrets() {
    let fixture = FixtureDir::new();
    fixture.write_driver();
    let secret = format!(
        "fixture-sensitive-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should follow the Unix epoch")
            .as_nanos()
    );
    let mut leaking_probe = probe("THREAT-REDACTION-001", "leak", true, true, 500);
    leaking_probe["args"] = json!(["leak", secret]);
    let registry = fixture.write_registry(&json!([leaking_probe]));

    let output = run_harness(&registry);
    assert_eq!(output.status.code(), Some(1));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!combined.contains(&secret));
    assert_eq!(report(&output)["results"][0]["status"], "failed");
}

#[test]
fn invalid_registry_fails_with_sanitized_machine_readable_error() {
    let fixture = FixtureDir::new();
    let secret = format!(
        "invalid-sensitive-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should follow the Unix epoch")
            .as_nanos()
    );
    let registry = fixture.path.join("probes.json");
    fs::write(&registry, format!(r#"{{"unknown":"{secret}"}}"#))
        .expect("invalid registry should be written");

    let output = run_harness(&registry);
    assert_eq!(output.status.code(), Some(2));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!combined.contains(&secret));
    assert_eq!(report(&output)["error"]["code"], "invalid_registry");
    assert_eq!(
        report(&output)["error"]["message"],
        "probe registry is invalid"
    );
}
