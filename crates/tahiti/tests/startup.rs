//! The service starts only from a complete, valid configuration and only
//! once every security dependency is proven.

mod support;

use std::{path::Path, process::Command, sync::Arc};

use serde_json::{Value, json};
use support::{MARKER, Pki, TempDir, TestBackend, WORKLOAD_A, WORKLOAD_B};
use tahiti::{NoGuestHelper, ServiceConfig, StartupError, prepare};

/// A complete configuration whose files live in `dir`.
fn document(dir: &TempDir, pki: &Pki) -> Value {
    let tls = pki.write_server_files(dir);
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
            "runtime": dir.join("runtime.jsonl"),
        },
        "kubernetes": {"namespace": "tahiti-sandboxes"},
    })
}

fn parse(document: &Value) -> Result<ServiceConfig, tahiti::ConfigError> {
    ServiceConfig::from_json(&serde_json::to_vec(document).expect("json"))
}

fn set(document: &Value, pointer: &str, value: Value) -> Value {
    let mut changed = document.clone();
    *changed.pointer_mut(pointer).expect("pointer") = value;
    changed
}

fn remove(document: &Value, parent: &str, field: &str) -> Value {
    let mut changed = document.clone();
    changed
        .pointer_mut(parent)
        .and_then(Value::as_object_mut)
        .expect("object")
        .remove(field);
    changed
}

#[test]
fn the_configuration_is_closed_complete_and_bounded() {
    let dir = TempDir::new("config");
    let pki = Pki::new();
    let valid = document(&dir, &pki);
    let config = parse(&valid).expect("a complete configuration");
    assert_eq!(config.lease_duration_ms(), 900_000);
    assert_eq!(config.identities().len(), 2);
    assert_eq!(format!("{config:?}"), "ServiceConfig { redacted: true }");

    let control = valid["audit"]["control"].clone();
    let principal = |value: &str| json!([{"principal": value, "tenant": "tenant-a", "workspace": "workspace-a", "run": "run-a"}]);
    let invalid = [
        (
            "unknown field",
            set(
                &valid,
                "/kubernetes",
                json!({"namespace": "ns", "runtime": "gvisor"}),
            ),
        ),
        ("unknown top-level field", {
            let mut changed = valid.clone();
            changed["allow_insecure"] = json!(true);
            changed
        }),
        ("another version", set(&valid, "/version", json!(2))),
        ("no client CA", remove(&valid, "/tls", "client_ca")),
        ("no private key", remove(&valid, "/tls", "private_key")),
        ("no identities", set(&valid, "/identities", json!([]))),
        ("no identity list", remove(&valid, "", "identities")),
        ("no audit stream", remove(&valid, "/audit", "exec")),
        ("no state", remove(&valid, "", "state")),
        (
            "no lease duration",
            remove(&valid, "/leases", "duration_ms"),
        ),
        (
            "duplicate principal",
            set(&valid, "/identities/1/principal", json!(WORKLOAD_A)),
        ),
        (
            "not a SPIFFE principal",
            set(&valid, "/identities", principal("https://tahiti.test/a")),
        ),
        (
            "malformed tenant",
            set(&valid, "/identities/0/tenant", json!("Tenant A")),
        ),
        (
            "relative path",
            set(&valid, "/state/path", json!("state.json")),
        ),
        (
            "traversing path",
            set(
                &valid,
                "/audit/control",
                json!("/var/lib/tahiti/../../etc/passwd"),
            ),
        ),
        ("shared audit file", set(&valid, "/audit/exec", control)),
        (
            "lease too short",
            set(&valid, "/leases/duration_ms", json!(999)),
        ),
        (
            "lease too long",
            set(&valid, "/leases/duration_ms", json!(86_400_001)),
        ),
        (
            "reconcile too often",
            set(&valid, "/reconcile/interval_ms", json!(99)),
        ),
        (
            "reconcile too rarely",
            set(&valid, "/reconcile/interval_ms", json!(60_001)),
        ),
        (
            "invalid namespace",
            set(&valid, "/kubernetes/namespace", json!("Not_A_Label")),
        ),
        ("unparsable listen", set(&valid, "/listen", json!(MARKER))),
    ];
    for (name, document) in invalid {
        let error = parse(&document)
            .err()
            .unwrap_or_else(|| panic!("{name} must be refused"));
        assert_eq!(
            error.to_string(),
            "service configuration is invalid",
            "{name}"
        );
    }

    let mut oversized = serde_json::to_vec(&valid).expect("json");
    oversized.resize(tahiti::MAX_CONFIG_BYTES + 1, b' ');
    assert!(ServiceConfig::from_json(&oversized).is_err(), "oversized");
    assert!(
        ServiceConfig::from_json(b"{\"version\":1} trailing").is_err(),
        "trailing data"
    );
}

#[tokio::test]
async fn the_service_starts_only_once_every_security_dependency_is_proven() {
    let dir = TempDir::new("startup");
    let pki = Pki::new();
    let valid = document(&dir, &pki);
    let start = |document: Value, backend: Arc<TestBackend>| async move {
        prepare(
            parse(&document).expect("config"),
            backend,
            Arc::new(NoGuestHelper),
        )
        .await
    };
    let healthy = || Arc::new(TestBackend::default());

    let prepared = start(valid.clone(), healthy())
        .await
        .expect("a proven service");
    assert_eq!(prepared.reconcile_interval.as_millis(), 5_000);
    drop(prepared);

    let missing = dir.join("missing.pem");
    let empty = dir.join("empty.pem");
    std::fs::write(&empty, "").expect("empty pem");
    let corrupt = dir.join("corrupt-state.json");
    std::fs::write(&corrupt, br#"{"version":1,"records":"not a map"}"#).expect("corrupt");
    let unwritable = dir.join("no-such-directory").join("control.jsonl");
    let failing = healthy();
    failing.fail_preflight();

    let cases = [
        (
            "missing key",
            set(&valid, "/tls/private_key", json!(missing)),
            healthy(),
            StartupError::Tls,
        ),
        (
            "empty client CA",
            set(&valid, "/tls/client_ca", json!(empty)),
            healthy(),
            StartupError::Tls,
        ),
        (
            "mismatched key",
            set(&valid, "/tls/private_key", json!(write_other_key(&dir))),
            healthy(),
            StartupError::Tls,
        ),
        (
            "unwritable audit",
            set(&valid, "/audit/control", json!(unwritable)),
            healthy(),
            StartupError::Audit,
        ),
        (
            "unverified runtime",
            valid.clone(),
            failing,
            StartupError::Runtime,
        ),
        (
            "corrupt state",
            set(&valid, "/state/path", json!(corrupt)),
            healthy(),
            StartupError::State,
        ),
    ];
    for (name, document, backend, expected) in cases {
        let error = start(document, Arc::clone(&backend))
            .await
            .err()
            .unwrap_or_else(|| panic!("{name} must not start"));
        assert_eq!(error, expected, "{name}");
        assert_eq!(backend.creates(), 0, "{name}: nothing was created");
    }
}

fn write_other_key(dir: &TempDir) -> std::path::PathBuf {
    let path = dir.join("other.key");
    std::fs::write(&path, Pki::new().server().key_pem).expect("other key");
    path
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

#[test]
fn the_shipped_example_configuration_is_valid() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/service/config.example.json");
    let config = ServiceConfig::load(&path).expect("the example the install guide starts from");
    assert_eq!(config.namespace(), "tahiti-sandboxes");
    assert_eq!(config.lease_duration_ms(), 900_000);
}
