//! Dynamic allowlist and identity reload tests (#204).

mod support;

use std::sync::Arc;

use serde_json::{Value, json};
use support::{OPERATOR, Pki, TempDir, TestBackend, WORKLOAD_A, WORKLOAD_B};
use tahiti::{NoGuestHelper, ServiceConfig, ServiceErrorKind, StartupError, prepare};

const IMAGE_A: &str = "registry.example/guest@sha256:1111111111111111111111111111111111111111111111111111111111111111";
const IMAGE_B: &str = "registry.example/guest@sha256:2222222222222222222222222222222222222222222222222222222222222222";

fn config_document(dir: &TempDir, pki: &Pki) -> Value {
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
        ],
        "operators": {
            "audit": dir.join("operator.jsonl"),
            "identities": [
                {"principal": OPERATOR, "tenants": ["tenant-a"]},
            ],
        },
        "allowed_images": [IMAGE_A],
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

fn image_spec(sandbox_id: &str, image: &str) -> tahiti_protocol::SandboxSpec {
    let mut spec = support::spec(sandbox_id, &[]);
    image.clone_into(&mut spec.image);
    spec
}

#[tokio::test]
async fn reloading_valid_policy_updates_identities_and_allowed_images_live() {
    let dir = TempDir::new("reload-valid");
    let pki = Pki::new();
    let doc = config_document(&dir, &pki);
    let config_path = dir.join("config.json");
    std::fs::write(&config_path, serde_json::to_vec(&doc).expect("json")).expect("write");

    let prepared = prepare(
        ServiceConfig::load(&config_path).expect("initial config"),
        Arc::new(TestBackend::default()),
        Arc::new(NoGuestHelper),
        None,
        None,
    )
    .await
    .expect("prepared");
    let reloader = prepared.reloader();
    let auth_a = tahiti_auth::IdentityBinding::new(WORKLOAD_A, "tenant-a", "workspace-a", "run-a")
        .expect("binding")
        .bind_verified_credential(u64::MAX)
        .expect("context");

    let cert_a = pki.workload(&[WORKLOAD_A]);
    let cert_b = pki.workload(&[WORKLOAD_B]);
    let now = prepared.service.now_unix_ms().expect("now");

    // Before reload: IMAGE_A allowed, IMAGE_B refused, WORKLOAD_B not bound.
    assert!(
        prepared
            .service
            .identities()
            .authorize(Some(&cert_a.chain), now)
            .is_ok()
    );
    assert!(
        prepared
            .service
            .identities()
            .authorize(Some(&cert_b.chain), now)
            .is_err()
    );
    let refused = prepared
        .service
        .create_sandbox(&auth_a, "req-b-before", image_spec("sbx-b1", IMAGE_B))
        .await
        .expect_err("IMAGE_B initially refused");
    assert_eq!(refused.kind(), ServiceErrorKind::Forbidden);
    prepared
        .service
        .create_sandbox(&auth_a, "req-a-before", image_spec("sbx-a1", IMAGE_A))
        .await
        .expect("IMAGE_A initially allowed");

    // Update config on disk: add WORKLOAD_B and switch allowed_images to [IMAGE_B].
    let mut updated = doc.clone();
    updated["identities"] = json!([
        {"principal": WORKLOAD_A, "tenant": "tenant-a", "workspace": "workspace-a", "run": "run-a"},
        {"principal": WORKLOAD_B, "tenant": "tenant-b", "workspace": "workspace-b", "run": "run-b"},
    ]);
    updated["allowed_images"] = json!([IMAGE_B]);
    std::fs::write(&config_path, serde_json::to_vec(&updated).expect("json")).expect("write");

    reloader
        .reload_from_file(&config_path)
        .expect("valid reload succeeds");

    // After reload: WORKLOAD_B is bound, IMAGE_B is allowed, IMAGE_A is now refused.
    assert!(
        prepared
            .service
            .identities()
            .authorize(Some(&cert_b.chain), now)
            .is_ok()
    );
    prepared
        .service
        .create_sandbox(&auth_a, "req-b-after", image_spec("sbx-b2", IMAGE_B))
        .await
        .expect("IMAGE_B allowed after reload");
    let refused_a = prepared
        .service
        .create_sandbox(&auth_a, "req-a-after", image_spec("sbx-a2", IMAGE_A))
        .await
        .expect_err("IMAGE_A refused after reload");
    assert_eq!(refused_a.kind(), ServiceErrorKind::Forbidden);
}

#[tokio::test]
async fn reloading_invalid_policy_fails_closed_and_keeps_previous_policy_intact() {
    let dir = TempDir::new("reload-invalid");
    let pki = Pki::new();
    let doc = config_document(&dir, &pki);
    let config_path = dir.join("config.json");
    std::fs::write(&config_path, serde_json::to_vec(&doc).expect("json")).expect("write");

    let prepared = prepare(
        ServiceConfig::load(&config_path).expect("initial config"),
        Arc::new(TestBackend::default()),
        Arc::new(NoGuestHelper),
        None,
        None,
    )
    .await
    .expect("prepared");
    let reloader = prepared.reloader();
    let auth_a = tahiti_auth::IdentityBinding::new(WORKLOAD_A, "tenant-a", "workspace-a", "run-a")
        .expect("binding")
        .bind_verified_credential(u64::MAX)
        .expect("context");

    // 1. Tag image in allowed_images fails closed.
    let mut bad_tag = doc.clone();
    bad_tag["allowed_images"] = json!(["registry.example/guest:latest"]);
    std::fs::write(&config_path, serde_json::to_vec(&bad_tag).expect("json")).expect("write");
    assert_eq!(
        reloader.reload_from_file(&config_path),
        Err(StartupError::Configuration)
    );

    // 2. Unknown field fails closed.
    let mut bad_field = doc.clone();
    bad_field["allow_all"] = json!(true);
    std::fs::write(&config_path, serde_json::to_vec(&bad_field).expect("json")).expect("write");
    assert_eq!(
        reloader.reload_from_file(&config_path),
        Err(StartupError::Configuration)
    );

    // 3. Operator principal overlapping with a workload principal fails closed.
    let mut overlap = doc.clone();
    overlap["identities"] = json!([
        {"principal": OPERATOR, "tenant": "tenant-a", "workspace": "workspace-a", "run": "run-a"},
    ]);
    // Remove operators from the candidate file so ServiceConfig::load succeeds,
    // verifying Service::reload_policy enforces separation against the running operators.
    overlap.as_object_mut().expect("object").remove("operators");
    std::fs::write(&config_path, serde_json::to_vec(&overlap).expect("json")).expect("write");
    assert_eq!(
        reloader.reload_from_file(&config_path),
        Err(StartupError::Internal)
    );

    // Previous valid policy remains completely intact.
    let cert_a = pki.workload(&[WORKLOAD_A]);
    let cert_op = pki.workload(&[OPERATOR]);
    let now = prepared.service.now_unix_ms().expect("now");
    assert!(
        prepared
            .service
            .identities()
            .authorize(Some(&cert_a.chain), now)
            .is_ok()
    );
    assert!(
        prepared
            .service
            .identities()
            .authorize(Some(&cert_op.chain), now)
            .is_err()
    );
    prepared
        .service
        .create_sandbox(&auth_a, "req-still-ok", image_spec("sbx-ok", IMAGE_A))
        .await
        .expect("previous IMAGE_A policy still active");
    let still_refused = prepared
        .service
        .create_sandbox(&auth_a, "req-still-no", image_spec("sbx-no", IMAGE_B))
        .await
        .expect_err("previous policy still refuses IMAGE_B");
    assert_eq!(still_refused.kind(), ServiceErrorKind::Forbidden);
}

#[tokio::test]
async fn reloading_egress_upstream_tls_updates_live_and_rejects_invalid_config() {
    use tahiti_tls::KeyExchangePolicy;

    let dir = TempDir::new("reload-upstream-tls");
    let pki = Pki::new();
    let mut doc = config_document(&dir, &pki);
    let roots_path = dir.join("roots.pem");
    std::fs::write(&roots_path, pki.root_pem()).expect("roots pem");
    doc["egress"] = json!({
        "listen": "127.0.0.1:8444",
        "roots": roots_path,
        "audit": dir.join("egress.jsonl"),
        "upstream_tls": {
            "kx": "hybrid",
            "overrides": [
                {"host": "legacy.example.com", "ports": [443], "kx": "classical"},
            ],
        },
    });
    let config_path = dir.join("config.json");
    std::fs::write(&config_path, serde_json::to_vec(&doc).expect("json")).expect("write");

    let mut initial = ServiceConfig::load(&config_path).expect("initial config");
    initial.advertise_egress_at("127.0.0.1".parse().expect("ip"));
    let prepared = prepare(
        initial,
        Arc::new(TestBackend::default()),
        Arc::new(NoGuestHelper),
        None,
        None,
    )
    .await
    .expect("prepared");
    let reloader = prepared.reloader();
    let proxy = prepared
        .egress
        .as_ref()
        .expect("egress proxy")
        .proxy
        .clone();

    // Initial policy: default hybrid, legacy.example.com:443 overridden to classical.
    let active = proxy.upstream_tls_policy();
    assert_eq!(active.default_kx(), KeyExchangePolicy::Hybrid);
    let legacy = active.resolve("legacy.example.com", 443);
    assert_eq!(legacy.key_exchange, KeyExchangePolicy::Classical);
    assert!(legacy.override_applied);
    let modern = active.resolve("modern.example.com", 443);
    assert_eq!(modern.key_exchange, KeyExchangePolicy::Hybrid);
    assert!(!modern.override_applied);

    // Invalid reload candidates fail closed and keep the previous upstream_tls intact.
    for invalid in [
        json!({"kx": "rsa"}),
        json!({"kx": "hybrid", "unknown_field": true}),
        json!({"kx": "hybrid", "overrides": [{"host": "10.0.0.1", "kx": "classical"}]}),
        json!({"kx": "hybrid", "overrides": [{"host": "legacy.example.com", "ports": [0], "kx": "classical"}]}),
        json!({"kx": "hybrid", "overrides": [
            {"host": "legacy.example.com", "ports": [443], "kx": "classical"},
            {"host": "legacy.example.com", "ports": [443], "kx": "hybrid"},
        ]}),
    ] {
        let mut bad = doc.clone();
        bad["egress"]["upstream_tls"] = invalid;
        std::fs::write(&config_path, serde_json::to_vec(&bad).expect("json")).expect("write");
        assert_eq!(
            reloader.reload_from_file(&config_path),
            Err(StartupError::Configuration)
        );
        let unchanged = proxy.upstream_tls_policy();
        assert_eq!(
            unchanged.resolve("legacy.example.com", 443).key_exchange,
            KeyExchangePolicy::Classical
        );
        assert_eq!(
            unchanged.resolve("modern.example.com", 443).key_exchange,
            KeyExchangePolicy::Hybrid
        );
    }

    // Valid reload updates default kx and overrides atomically on the live proxy.
    let mut updated = doc.clone();
    updated["egress"]["upstream_tls"] = json!({
        "kx": "classical",
        "overrides": [{"host": "*.pqc.example.com", "kx": "hybrid"}],
    });
    std::fs::write(&config_path, serde_json::to_vec(&updated).expect("json")).expect("write");
    reloader
        .reload_from_file(&config_path)
        .expect("valid upstream_tls reload");

    let next_policy = proxy.upstream_tls_policy();
    assert_eq!(next_policy.default_kx(), KeyExchangePolicy::Classical);
    let pqc = next_policy.resolve("api.pqc.example.com", 443);
    assert_eq!(pqc.key_exchange, KeyExchangePolicy::Hybrid);
    assert!(pqc.override_applied);
    let other = next_policy.resolve("other.example.com", 443);
    assert_eq!(other.key_exchange, KeyExchangePolicy::Classical);
    assert!(!other.override_applied);
}

#[tokio::test]
async fn reloading_egress_roots_updates_live_rejects_malformed_and_tracks_metadata() {
    let dir = TempDir::new("reload-egress-roots");
    let pki_a = Pki::new();
    let pki_b = Pki::new();
    let mut doc = config_document(&dir, &pki_a);
    let roots_path = dir.join("roots.pem");
    std::fs::write(&roots_path, pki_a.root_pem()).expect("roots pem");
    doc["egress"] = json!({
        "listen": "127.0.0.1:8444",
        "roots": roots_path,
        "audit": dir.join("egress.jsonl"),
    });
    let config_path = dir.join("config.json");
    std::fs::write(&config_path, serde_json::to_vec(&doc).expect("json")).expect("write");

    let mut initial = ServiceConfig::load(&config_path).expect("initial config");
    initial.advertise_egress_at("127.0.0.1".parse().expect("ip"));
    let prepared = prepare(
        initial,
        Arc::new(TestBackend::default()),
        Arc::new(NoGuestHelper),
        None,
        None,
    )
    .await
    .expect("prepared");
    let reloader = prepared.reloader();
    let egress = prepared.egress.as_ref().expect("egress");

    // Initial metadata reflects 1 loaded root and a fresh bundle.
    let initial_meta = egress.roots_metadata();
    assert_eq!(initial_meta.root_count, 1);
    assert!(initial_meta.newest_not_before_unix_seconds.is_some());
    assert_eq!(initial_meta.bundle_age_days, Some(0));

    // Malformed, empty, or partially corrupted roots files are rejected and
    // leave the previous bundle and metadata intact.
    let partial_corrupt = format!(
        "{}\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        pki_a.root_pem()
    );
    for malformed in [
        "",
        "not a pem certificate",
        "-----BEGIN CERTIFICATE-----\n!!!invalid-base64!!!\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        partial_corrupt.as_str(),
    ] {
        std::fs::write(&roots_path, malformed).expect("write malformed");
        assert_eq!(
            reloader.reload_from_file(&config_path),
            Err(StartupError::Configuration)
        );
        assert_eq!(
            egress.roots_metadata(),
            initial_meta,
            "rejected reload must keep previous trust bundle metadata"
        );
    }

    // Valid updated bundle with two roots reloads atomically without restart.
    let combined = format!("{}\n{}", pki_a.root_pem(), pki_b.root_pem());
    std::fs::write(&roots_path, &combined).expect("write combined roots");
    reloader
        .reload_from_file(&config_path)
        .expect("valid roots reload");

    let updated_meta = egress.roots_metadata();
    assert_eq!(updated_meta.root_count, 2);
    assert!(updated_meta.newest_not_before_unix_seconds.is_some());
    assert_eq!(updated_meta.bundle_age_days, Some(0));

    // Release the exclusive state lock before running offline `tahiti doctor`.
    drop(reloader);
    drop(prepared);

    // Offline `tahiti doctor` surfaces the root count and bundle age.
    let report = tahiti::diagnose(&config_path, true).await;
    assert!(report.passed, "doctor should pass on valid roots: {report}");
    let egress_check = report
        .checks
        .iter()
        .find(|check| check.name == "egress")
        .expect("egress check");
    assert!(
        egress_check.detail.contains("2 root(s)"),
        "doctor detail should report root count: {}",
        egress_check.detail
    );
    assert!(
        egress_check.detail.contains("age 0d"),
        "doctor detail should report bundle age: {}",
        egress_check.detail
    );
}
