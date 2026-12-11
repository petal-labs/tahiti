//! CLI invocation tests for the `tahiti` binary.
//!
//! Kept in a dedicated integration test binary so child-process `fork()` calls
//! never race with in-process `flock`-based `FileStateStore` tests (#199).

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

fn run(args: &[&str], home: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_tahiti"))
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("KUBECONFIG", home.join("no-kubeconfig"))
        .output()
        .expect("run tahiti")
}

#[test]
fn the_binary_exits_without_serving_on_any_invalid_input() {
    let dir = TempDir::new("binary");
    let pki = Pki::new();

    let usage = run(&[], &dir.path);
    assert_eq!(usage.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&usage.stderr),
        "tahiti: usage: tahiti --config <path>\n"
    );

    let config = dir.join("config.json");
    let mut invalid = document(&dir, &pki);
    invalid["identities"][0]["tenant"] = json!(format!("{MARKER}/x"));
    std::fs::write(&config, serde_json::to_vec(&invalid).expect("json")).expect("config");
    let refused = run(&["--config", config.to_str().expect("path")], &dir.path);
    assert_eq!(refused.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(stderr, "tahiti: service configuration is invalid\n");
    assert!(!stderr.contains(MARKER));

    std::fs::write(
        &config,
        serde_json::to_vec(&document(&dir, &pki)).expect("json"),
    )
    .expect("config");
    let no_cluster = run(&["--config", config.to_str().expect("path")], &dir.path);
    assert_eq!(no_cluster.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&no_cluster.stderr),
        "tahiti: the Kubernetes API is unavailable\n"
    );
}
