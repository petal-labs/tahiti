//! `tahiti doctor` preflight CLI tests (#204).

mod support;

use std::{path::Path, process::Command};

use serde_json::{Value, json};
use support::{MARKER, Pki, TempDir, WORKLOAD_A, WORKLOAD_B};

fn document(dir: &TempDir, pki: &Pki) -> Value {
    let tls = pki.write_server_files(dir);
    let reference_key = dir.join("reference.key");
    std::fs::write(&reference_key, [9_u8; 32]).expect("reference key");
    json!({
        "version": 1,
        "listen": "127.0.0.1:0",
        "tls": {
            "certificate_chain": tls.certificate_chain,
            "private_key": tls.private_key,
            "client_ca": tls.client_ca,
        },
        "identities": [
            {"principal": WORKLOAD_A, "tenant": "tenant-a", "workspace": "workspace-a", "run": "run-a"},
            {"principal": WORKLOAD_B, "tenant": "tenant-b", "workspace": "workspace-b", "run": "run-b"},
        ],
        "allowed_images": [
            "registry.example/guest@sha256:1111111111111111111111111111111111111111111111111111111111111111"
        ],
        "leases": {"duration_ms": 900_000},
        "reconcile": {"interval_ms": 5_000},
        "state": {"path": dir.join("state.json")},
        "audit": {
            "control": dir.join("control.jsonl"),
            "lifecycle": dir.join("lifecycle.jsonl"),
            "exec": dir.join("exec.jsonl"),
            "files": dir.join("files.jsonl"),
            "runtime": dir.join("runtime.jsonl"),
            "reference_key": reference_key,
        },
        "kubernetes": {"namespace": "tahiti-sandboxes"},
    })
}

fn run_doctor(args: &[&str], home: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_tahiti"))
        .arg("doctor")
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("KUBECONFIG", home.join("no-kubeconfig"))
        .output()
        .expect("run tahiti doctor")
}

#[test]
fn doctor_offline_passes_on_complete_valid_config_and_emits_json() {
    let dir = TempDir::new("doctor-pass");
    let pki = Pki::new();
    let config = dir.join("config.json");
    std::fs::write(
        &config,
        serde_json::to_vec(&document(&dir, &pki)).expect("json"),
    )
    .expect("write");

    let output = run_doctor(
        &[
            "--config",
            config.to_str().expect("path"),
            "--offline",
            "--json",
        ],
        &dir.path,
    );
    assert_eq!(output.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&output.stdout).expect("doctor json");
    assert_eq!(report["passed"], json!(true));
    assert!(report["checks"].as_array().expect("checks").len() >= 6);
}

#[test]
fn doctor_fails_closed_on_invalid_config_bad_tls_and_missing_cluster() {
    let dir = TempDir::new("doctor-fail");
    let pki = Pki::new();
    let config = dir.join("config.json");

    // Bad CLI usage exits 2.
    let bad_usage = run_doctor(&[], &dir.path);
    assert_eq!(bad_usage.status.code(), Some(2));

    // Invalid config fails closed without leaking markers.
    let mut invalid = document(&dir, &pki);
    invalid["identities"][0]["tenant"] = json!(format!("{MARKER}/bad"));
    std::fs::write(&config, serde_json::to_vec(&invalid).expect("json")).expect("write");
    let bad_cfg = run_doctor(
        &["--config", config.to_str().expect("path"), "--offline"],
        &dir.path,
    );
    assert_eq!(bad_cfg.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&bad_cfg.stdout);
    assert!(stdout.contains("[FAIL] config:"));
    assert!(!stdout.contains(MARKER));

    // Mismatched TLS key fails closed on the tls check.
    let mut bad_tls = document(&dir, &pki);
    let other_key = dir.join("wrong.key");
    std::fs::write(&other_key, Pki::new().server().key_pem).expect("other key");
    bad_tls["tls"]["private_key"] = json!(other_key);
    std::fs::write(&config, serde_json::to_vec(&bad_tls).expect("json")).expect("write");
    let tls_out = run_doctor(
        &[
            "--config",
            config.to_str().expect("path"),
            "--offline",
            "--json",
        ],
        &dir.path,
    );
    assert_eq!(tls_out.status.code(), Some(1));
    let tls_report: Value = serde_json::from_slice(&tls_out.stdout).expect("json");
    assert_eq!(tls_report["passed"], json!(false));
    assert!(
        tls_report["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .any(|check| check["name"] == "tls" && check["status"] == "fail")
    );

    // Without --offline and with no kubeconfig, doctor fails closed on kubernetes_api.
    std::fs::write(
        &config,
        serde_json::to_vec(&document(&dir, &pki)).expect("json"),
    )
    .expect("write");
    let live_out = run_doctor(
        &["--config", config.to_str().expect("path"), "--json"],
        &dir.path,
    );
    assert_eq!(live_out.status.code(), Some(1));
    let live_report: Value = serde_json::from_slice(&live_out.stdout).expect("json");
    assert_eq!(live_report["passed"], json!(false));
    assert!(
        live_report["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .any(|check| check["name"] == "kubernetes_api" && check["status"] == "fail")
    );
}
