//! The service starts only from a complete, valid configuration and only
//! once every security dependency is proven.

mod support;

use std::{path::Path, process::Command, sync::Arc};

use serde_json::{Value, json};
use support::{MARKER, OPERATOR, Pki, TempDir, TestBackend, TestVolumes, WORKLOAD_A, WORKLOAD_B};
use tahiti::{NoGuestHelper, ServiceConfig, StartupError, WorkspaceVolumes, prepare};

/// `document` with a workspace volumes section whose files live in `dir`.
fn with_volumes(document: &Value, dir: &TempDir) -> Value {
    let mut changed = document.clone();
    changed["workspace_volumes"] = json!({
        "disk_catalog": dir.join("disk-catalog.json"),
        "key_catalog": dir.join("key-catalog.json"),
        "record_key": dir.join("record.key"),
        "roots": dir.join("roots.pem"),
        "audit": dir.join("volume.jsonl"),
    });
    changed
}

/// `document` with a valid rollback anchor section, then `value` at
/// `pointer` inside it.
fn with_anchor(document: &Value, pointer: &str, value: Value) -> Value {
    let mut changed = document.clone();
    changed["state"]["anchor"] = json!({
        "account_url": "https://account.blob.core.windows.net",
        "container": "tahiti-state",
        "blob": "manager/anchor.json",
        "roots": "/etc/tahiti-volumes/roots.pem",
    });
    let anchor = &mut changed["state"]["anchor"];
    match anchor.pointer_mut(pointer) {
        Some(slot) => *slot = value,
        None => {
            anchor[pointer.trim_start_matches('/')] = value;
        }
    }
    changed
}

/// `document` with an egress proxy section whose files live in `dir`, and
/// egress rules for workload A.
fn with_egress(document: &Value, dir: &TempDir, pki: &Pki) -> Value {
    std::fs::write(dir.join("egress-roots.pem"), pki.root_pem()).expect("roots");
    let mut changed = document.clone();
    changed["egress"] = json!({
        "listen": "0.0.0.0:8444",
        "roots": dir.join("egress-roots.pem"),
        "audit": dir.join("egress.jsonl"),
    });
    changed["identities"][0]["egress"] = json!([
        {"host": "api.example.com", "ports": [443]},
        {"host": "*.pkg.example.org", "ports": [80, 443]},
    ]);
    changed
}

/// A complete configuration whose files live in `dir`.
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
            None,
            None,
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
            "unwritable file audit",
            set(
                &valid,
                "/audit/files",
                json!(dir.join("no-such-directory").join("files.jsonl")),
            ),
            healthy(),
            StartupError::Audit,
        ),
        (
            "missing reference key",
            set(&valid, "/audit/reference_key", json!(missing)),
            healthy(),
            StartupError::Configuration,
        ),
        (
            "short reference key",
            set(&valid, "/audit/reference_key", json!(short_key(&dir))),
            healthy(),
            StartupError::Configuration,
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

#[test]
fn the_file_audit_stream_and_reference_key_are_required() {
    let dir = TempDir::new("file-audit-config");
    let valid = document(&dir, &Pki::new());
    for (name, document) in [
        ("no file audit stream", remove(&valid, "/audit", "files")),
        (
            "no reference key",
            remove(&valid, "/audit", "reference_key"),
        ),
        (
            "file audit shared with control",
            set(&valid, "/audit/files", valid["audit"]["control"].clone()),
        ),
        (
            "relative reference key",
            set(&valid, "/audit/reference_key", json!("reference.key")),
        ),
    ] {
        assert!(parse(&document).is_err(), "{name} must be refused");
    }
}

/// A reference key one byte shorter than ADR-043's minimum.
fn short_key(dir: &TempDir) -> std::path::PathBuf {
    let path = dir.join("short-reference.key");
    std::fs::write(&path, [9_u8; 31]).expect("short key");
    path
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

#[test]
fn a_workspace_volumes_section_is_closed_and_complete() {
    let dir = TempDir::new("volume-config");
    let pki = Pki::new();
    let valid = document(&dir, &pki);
    parse(&with_volumes(&valid, &dir)).expect("a complete section");
    let invalid = [
        (
            "relative volume catalog",
            set(
                &with_volumes(&valid, &dir),
                "/workspace_volumes/disk_catalog",
                json!("catalog.json"),
            ),
        ),
        (
            "volume audit shared with control",
            set(
                &with_volumes(&valid, &dir),
                "/workspace_volumes/audit",
                valid["audit"]["control"].clone(),
            ),
        ),
        ("unknown volume field", {
            let mut unknown = with_volumes(&valid, &dir);
            unknown["workspace_volumes"]["extra"] = json!(true);
            unknown
        }),
        (
            "incomplete volumes",
            remove(
                &with_volumes(&valid, &dir),
                "/workspace_volumes",
                "record_key",
            ),
        ),
    ];
    for (name, document) in invalid {
        assert!(parse(&document).is_err(), "{name} must be refused");
    }
}

#[tokio::test]
async fn workspace_volumes_start_only_when_configured_and_audited() {
    let dir = TempDir::new("volume-startup");
    let pki = Pki::new();
    let valid = document(&dir, &pki);
    let unwritable = dir.join("no-such-directory").join("volume.jsonl");
    let healthy = || Arc::new(TestBackend::default());

    // Workspace volumes are given exactly when the configuration names them,
    // and their audit stream must be writable like the others.
    let start_with = |document: Value, volumes: Option<Arc<dyn WorkspaceVolumes>>| async move {
        prepare(
            parse(&document).expect("config"),
            healthy(),
            Arc::new(NoGuestHelper),
            volumes,
            None,
        )
        .await
    };
    let volumes = || Some(TestVolumes::new().volumes);
    let configured = with_volumes(&valid, &dir);
    start_with(configured.clone(), volumes())
        .await
        .expect("a service with workspace volumes");
    for (name, document, volumes, expected) in [
        (
            "volumes without configuration",
            valid.clone(),
            volumes(),
            StartupError::Configuration,
        ),
        (
            "configuration without volumes",
            configured.clone(),
            None,
            StartupError::Configuration,
        ),
        (
            "unwritable volume audit",
            set(&configured, "/workspace_volumes/audit", json!(unwritable)),
            volumes(),
            StartupError::Audit,
        ),
    ] {
        let error = start_with(document, volumes)
            .await
            .err()
            .unwrap_or_else(|| panic!("{name} must not start"));
        assert_eq!(error, expected, "{name}");
    }
}

#[test]
fn an_egress_section_and_identity_rules_are_closed_and_bounded() {
    let dir = TempDir::new("egress-config");
    let pki = Pki::new();
    let valid = with_egress(&document(&dir, &pki), &dir, &pki);
    let config = parse(&valid).expect("a complete egress section");
    let egress = config.egress().expect("egress");
    assert_eq!(egress.listen().port(), 8444);
    assert_eq!(egress.principals(), [WORKLOAD_A]);
    assert_eq!(egress.rules().len(), 2);

    let too_many: Vec<Value> = (0..33)
        .map(|index| json!({"host": format!("h{index}.example.com"), "ports": [443]}))
        .collect();
    let invalid = [
        (
            "port zero",
            set(&valid, "/egress/listen", json!("0.0.0.0:0")),
        ),
        (
            "relative roots",
            set(&valid, "/egress/roots", json!("roots.pem")),
        ),
        (
            "audit shared with control",
            set(&valid, "/egress/audit", valid["audit"]["control"].clone()),
        ),
        ("unknown field", {
            let mut unknown = valid.clone();
            unknown["egress"]["extra"] = json!(true);
            unknown
        }),
        ("missing roots", remove(&valid, "/egress", "roots")),
        ("rules without a proxy", remove(&valid, "", "egress")),
        (
            "an address instead of a name",
            set(&valid, "/identities/0/egress/0/host", json!("10.0.0.1")),
        ),
        (
            "every name",
            set(&valid, "/identities/0/egress/0/host", json!("*")),
        ),
        (
            "no ports",
            set(&valid, "/identities/0/egress/0/ports", json!([])),
        ),
        (
            "port zero rule",
            set(&valid, "/identities/0/egress/0/ports", json!([0])),
        ),
        ("unknown rule field", {
            let mut unknown = valid.clone();
            unknown["identities"][0]["egress"][0]["scheme"] = json!("https");
            unknown
        }),
        (
            "too many rules",
            set(&valid, "/identities/0/egress", json!(too_many)),
        ),
    ];
    for (name, document) in invalid {
        assert!(parse(&document).is_err(), "{name} must be refused");
    }
    // No section and no rules is a service without egress.
    let plain = parse(&document(&dir, &pki)).expect("no egress");
    assert!(plain.egress().is_none());
}

#[tokio::test]
async fn the_egress_proxy_starts_only_with_its_address_roots_and_audit() {
    let dir = TempDir::new("egress-startup");
    let pki = Pki::new();
    let valid = with_egress(&document(&dir, &pki), &dir, &pki);
    let start = |document: Value, address: Option<std::net::IpAddr>| async move {
        let mut config = parse(&document).expect("config");
        if let Some(address) = address {
            config.advertise_egress_at(address);
        }
        prepare(
            config,
            Arc::new(TestBackend::default()),
            Arc::new(NoGuestHelper),
            None,
            None,
        )
        .await
    };
    let pod: std::net::IpAddr = "10.244.0.20".parse().expect("ip");
    let prepared = start(valid.clone(), Some(pod))
        .await
        .expect("egress starts");
    let egress = prepared.egress.as_ref().expect("prepared egress");
    assert_eq!(egress.listen.port(), 8444);
    assert_eq!(
        egress.advertised,
        "10.244.0.20:8444".parse().expect("address")
    );

    std::fs::write(dir.join("empty-roots.pem"), b"").expect("empty roots");
    for (name, document, address, expected) in [
        (
            "no advertised address",
            valid.clone(),
            None,
            StartupError::Configuration,
        ),
        (
            "empty roots",
            set(&valid, "/egress/roots", json!(dir.join("empty-roots.pem"))),
            Some(pod),
            StartupError::Configuration,
        ),
        (
            "unwritable egress audit",
            set(
                &valid,
                "/egress/audit",
                json!(dir.join("no-such-directory").join("egress.jsonl")),
            ),
            Some(pod),
            StartupError::Audit,
        ),
    ] {
        let error = start(document, address)
            .await
            .err()
            .unwrap_or_else(|| panic!("{name} must not start"));
        assert_eq!(error, expected, "{name}");
    }
}

/// `document` with an operators section whose audit lives in `dir`: the
/// operator manages tenant A.
fn with_operators(document: &Value, dir: &TempDir) -> Value {
    let mut changed = document.clone();
    changed["operators"] = json!({
        "audit": dir.join("operator.jsonl"),
        "identities": [{"principal": OPERATOR, "tenants": ["tenant-a"]}],
    });
    changed
}

#[test]
fn an_operators_section_is_closed_bounded_and_separate_from_workloads() {
    let dir = TempDir::new("operator-config");
    let pki = Pki::new();
    let valid = document(&dir, &pki);
    parse(&with_operators(&valid, &dir)).expect("a complete section");
    let configured = with_operators(&valid, &dir);
    let too_many: Vec<Value> = (0..=tahiti::MAX_OPERATORS)
        .map(|index| json!({"principal": format!("spiffe://tahiti.test/operator/{index}"), "tenants": ["tenant-a"]}))
        .collect();
    let invalid = [
        (
            "no operators",
            set(&configured, "/operators/identities", json!([])),
        ),
        (
            "too many operators",
            set(&configured, "/operators/identities", json!(too_many)),
        ),
        (
            "an operator that is also a workload",
            set(
                &configured,
                "/operators/identities/0/principal",
                json!(WORKLOAD_A),
            ),
        ),
        (
            "a duplicate operator",
            set(
                &configured,
                "/operators/identities",
                json!([
                    {"principal": OPERATOR, "tenants": ["tenant-a"]},
                    {"principal": OPERATOR, "tenants": ["tenant-b"]},
                ]),
            ),
        ),
        (
            "no tenants",
            set(&configured, "/operators/identities/0/tenants", json!([])),
        ),
        (
            "a duplicate tenant",
            set(
                &configured,
                "/operators/identities/0/tenants",
                json!(["tenant-a", "tenant-a"]),
            ),
        ),
        (
            "a malformed tenant",
            set(
                &configured,
                "/operators/identities/0/tenants",
                json!(["Tenant:A"]),
            ),
        ),
        (
            "a principal that is not a SPIFFE ID",
            set(
                &configured,
                "/operators/identities/0/principal",
                json!("https://operator"),
            ),
        ),
        (
            "a relative audit",
            set(&configured, "/operators/audit", json!("operator.jsonl")),
        ),
        (
            "operator audit shared with control",
            set(
                &configured,
                "/operators/audit",
                valid["audit"]["control"].clone(),
            ),
        ),
        ("unknown operator field", {
            let mut unknown = configured.clone();
            unknown["operators"]["identities"][0]["admin"] = json!(true);
            unknown
        }),
        (
            "no operator audit",
            remove(&configured, "/operators", "audit"),
        ),
    ];
    for (name, document) in invalid {
        assert!(parse(&document).is_err(), "{name} must be refused");
    }
}

#[tokio::test]
async fn operators_are_served_only_once_their_audit_is_proven() {
    let dir = TempDir::new("operator-startup");
    let pki = Pki::new();
    let configured = with_operators(&document(&dir, &pki), &dir);
    let start_with = |document: Value| async move {
        prepare(
            parse(&document).expect("config"),
            Arc::new(TestBackend::default()),
            Arc::new(NoGuestHelper),
            None,
            None,
        )
        .await
    };
    let unwritable = dir.join("no-such-directory").join("operator.jsonl");
    let error = start_with(set(&configured, "/operators/audit", json!(unwritable)))
        .await
        .expect_err("an unwritable operator audit must not start");
    assert_eq!(error, StartupError::Audit);

    let prepared = start_with(configured)
        .await
        .expect("a service with operators");
    let now = prepared.service.now_unix_ms().expect("now");
    let operator = pki.workload(&[OPERATOR]);
    let authorized = prepared
        .service
        .operators()
        .authorize(Some(&operator.chain), now)
        .expect("the configured operator");
    assert!(
        prepared
            .service
            .operators()
            .manages(&authorized, "tenant-a")
    );
    assert!(
        !prepared
            .service
            .operators()
            .manages(&authorized, "tenant-b")
    );
    // A workload is never an operator.
    let workload = pki.workload(&[WORKLOAD_A]);
    assert!(
        prepared
            .service
            .operators()
            .authorize(Some(&workload.chain), now)
            .is_err()
    );
}

#[tokio::test]
async fn lease_state_starts_only_when_unheld_and_no_older_than_its_anchor() {
    use tahiti_manager::{
        FakeClock, FileStateStore, LeaseManager, LeaseRequest, LeaseTarget, MemoryStateAnchor,
        StateAnchor,
    };

    let dir = TempDir::new("anchor");
    let pki = Pki::new();
    let valid = document(&dir, &pki);
    let anchored = with_anchor(&valid, "/blob", json!("manager/anchor.json"));
    let start = |document: Value, anchor: Option<Arc<dyn StateAnchor>>| async move {
        prepare(
            parse(&document).expect("config"),
            Arc::new(TestBackend::default()),
            Arc::new(NoGuestHelper),
            None,
            anchor,
        )
        .await
    };
    let anchor = MemoryStateAnchor::new();
    let shared = || Some(Arc::new(anchor.clone()) as Arc<dyn StateAnchor>);

    // The anchor is given exactly when the configuration names it.
    assert_eq!(
        start(valid.clone(), shared()).await.err(),
        Some(StartupError::Configuration)
    );
    assert_eq!(
        start(anchored.clone(), None).await.err(),
        Some(StartupError::Configuration)
    );

    // A release, committed after a backup was taken.
    let state = dir.join("state.json");
    let backup = dir.join("state-backup.json");
    {
        let owner =
            tahiti_auth::IdentityBinding::new(WORKLOAD_A, "tenant-a", "workspace-a", "run-a")
                .expect("identity")
                .bind_verified_credential(u64::MAX)
                .expect("credential");
        let manager = LeaseManager::open_anchored(
            FileStateStore::open(&state).expect("lock"),
            FakeClock::new(5_000),
            Arc::new(anchor.clone()),
        )
        .expect("manager");
        manager
            .acquire(
                &owner,
                &LeaseRequest::new("lease-1", "sandbox-1", 60_000).expect("request"),
            )
            .expect("acquire");
        std::fs::copy(&state, &backup).expect("back up");
        manager
            .release(
                &owner,
                &LeaseTarget::new("lease-1", "sandbox-1").expect("target"),
            )
            .expect("release");
    }

    let held = FileStateStore::open(&state).expect("another manager");
    assert_eq!(
        start(anchored.clone(), shared()).await.err(),
        Some(StartupError::StateHeld)
    );
    drop(held);
    drop(
        start(anchored.clone(), shared())
            .await
            .expect("the current state"),
    );

    std::fs::copy(&backup, &state).expect("restore the older snapshot");
    let refused = start(anchored.clone(), shared())
        .await
        .expect_err("refused");
    assert_eq!(refused, StartupError::StateRolledBack);
    assert_eq!(
        refused.to_string(),
        "lease state is older than its rollback anchor"
    );
}

#[test]
fn the_rollback_anchor_configuration_is_closed_and_bounded() {
    let dir = TempDir::new("anchor-config");
    let pki = Pki::new();
    let valid = document(&dir, &pki);
    let anchored =
        parse(&with_anchor(&valid, "/blob", json!("manager/anchor.json"))).expect("a valid anchor");
    let settings = anchored.state_anchor().expect("anchor");
    assert_eq!(settings.container, "tahiti-state");
    assert!(parse(&valid).expect("no anchor").state_anchor().is_none());
    for (name, document) in [
        (
            "plain-HTTP anchor account",
            with_anchor(&valid, "/account_url", json!("http://account.example")),
        ),
        (
            "anchor account with a path",
            with_anchor(&valid, "/account_url", json!("https://account.example/x")),
        ),
        (
            "malformed anchor container",
            with_anchor(&valid, "/container", json!("Tahiti_State")),
        ),
        (
            "traversing anchor blob",
            with_anchor(&valid, "/blob", json!("manager/../anchor.json")),
        ),
        (
            "relative anchor roots",
            with_anchor(&valid, "/roots", json!("roots.pem")),
        ),
        (
            "unknown anchor field",
            with_anchor(&valid, "/versioned", json!(true)),
        ),
    ] {
        assert!(parse(&document).is_err(), "{name} must be refused");
    }
}

#[test]
fn a_browser_profiles_section_needs_operators_and_a_key_catalog() {
    let dir = TempDir::new("profile-config");
    let pki = Pki::new();
    let valid = document(&dir, &pki);
    let profiles = |document: &Value, root: Value| {
        let mut changed = document.clone();
        changed["browser_profiles"] = json!({ "root": root });
        changed
    };
    let complete = with_operators(&with_volumes(&valid, &dir), &dir);
    let config = parse(&profiles(
        &complete,
        json!("/var/lib/tahiti/browser-profiles"),
    ))
    .expect("a complete section");
    assert_eq!(
        config.browser_profiles().map(|paths| paths.root.clone()),
        Some(std::path::PathBuf::from("/var/lib/tahiti/browser-profiles"))
    );
    assert!(
        parse(&complete)
            .expect("without")
            .browser_profiles()
            .is_none()
    );
    let invalid = [
        ("relative root", profiles(&complete, json!("profiles"))),
        (
            "no key catalog",
            profiles(&with_operators(&valid, &dir), json!("/profiles")),
        ),
        (
            "no operators",
            profiles(&with_volumes(&valid, &dir), json!("/profiles")),
        ),
        ("unknown field", {
            let mut unknown = profiles(&complete, json!("/profiles"));
            unknown["browser_profiles"]["extra"] = json!(true);
            unknown
        }),
        (
            "missing root",
            remove(
                &profiles(&complete, json!("/profiles")),
                "/browser_profiles",
                "root",
            ),
        ),
    ];
    for (name, document) in invalid {
        assert!(parse(&document).is_err(), "{name} must be refused");
    }
}
