use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use tahiti_driver_k8s_spike::{
    ConformanceConfig, DriverErrorCode, render_sandbox, run_conformance,
};

fn config(runtime_classes: &[&str]) -> ConformanceConfig {
    serde_json::from_value(serde_json::json!({
        "schema_version": 1,
        "namespace": "tahiti-conformance",
        "runtime_classes": runtime_classes,
        "iterations": 3,
        "density": 2,
        "timeout_seconds": 120,
        "hello_image": "registry.k8s.io/e2e-test-images/busybox@sha256:a9155b13325b2abef48e71de77bb8ac015412a566829f621d06bfae5c699b1b9",
        "browser_image": "docker.io/chromedp/headless-shell@sha256:8c574e39f0db5c1d9efe7c472c6e0fcfc1d91ac0be70eb1dead0f2d52cf104cc"
    })).expect("fixture config should deserialize")
}

#[test]
fn unsupported_runtime_errors_without_fallback() {
    let error = config(&["kata-qemu", "unsupported"])
        .validate_supported(&["kata-qemu".to_owned()])
        .expect_err("unsupported runtime must fail");
    assert_eq!(error.code(), DriverErrorCode::UnsupportedRuntimeClass);
    assert_eq!(error.message(), "declared RuntimeClass is unavailable");
}

#[test]
fn manifest_denies_credentials_host_access_and_privilege() {
    let manifest = render_sandbox(&config(&["kata-qemu"]), "kata-qemu", "hello-001")
        .expect("valid config should render");
    let pod = &manifest["spec"]["podTemplate"]["spec"];
    assert_eq!(pod["runtimeClassName"], "kata-qemu");
    assert_eq!(pod["automountServiceAccountToken"], false);
    assert_eq!(pod["hostNetwork"], false);
    assert_eq!(pod["hostPID"], false);
    assert_eq!(pod["hostIPC"], false);
    assert!(pod.get("serviceAccountName").is_none());
    let browser = pod["containers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|container| container["name"] == "browser")
        .unwrap();
    assert!(browser.get("command").is_none());
    assert!(browser.get("args").is_none());
    // Readiness is checked inside the container: the node baseline denies
    // every connection into a sandbox, including kubelet HTTP probes.
    assert!(browser["readinessProbe"].get("httpGet").is_none());
    let probe = browser["readinessProbe"]["exec"]["command"]
        .as_array()
        .expect("exec readiness probe");
    assert_eq!(probe[0], "/usr/bin/bash");
    assert!(
        probe[2]
            .as_str()
            .expect("script")
            .contains("/dev/tcp/127.0.0.1/9222")
    );
    assert!(
        probe[2]
            .as_str()
            .expect("script")
            .contains("Host: 127.0.0.1")
    );
    assert!(
        pod["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v.get("hostPath").is_none())
    );
    for container in pod["containers"].as_array().unwrap() {
        assert_eq!(container["securityContext"]["privileged"], false);
        assert_eq!(
            container["securityContext"]["allowPrivilegeEscalation"],
            false
        );
        assert_eq!(
            container["securityContext"]["capabilities"]["drop"][0],
            "ALL"
        );
        assert!(container.get("env").is_none());
        assert!(container.get("envFrom").is_none());
    }
}

#[test]
fn conformance_sandboxes_schedule_only_on_attested_sandbox_nodes() {
    // Like production sandboxes: only on nodes that verified the deny-all
    // baseline, and tolerating the taint that keeps everything else off them.
    let manifest = render_sandbox(&config(&["kata-qemu"]), "kata-qemu", "hello-001")
        .expect("valid config should render");
    let pod = &manifest["spec"]["podTemplate"]["spec"];
    assert_eq!(
        pod["nodeSelector"],
        serde_json::json!({"tahiti.dev/network-baseline": "v1"})
    );
    assert_eq!(
        pod["tolerations"],
        serde_json::json!([{
            "key": "tahiti.dev/sandbox",
            "operator": "Equal",
            "value": "true",
            "effect": "NoSchedule"
        }])
    );
}

#[test]
fn fake_cluster_provisions_each_runtime_and_captures_matrix() {
    let script = fake_kubectl();
    let mut fixture = config(&["kata-qemu", "gvisor"]);
    fixture.iterations = 1;
    fixture.density = 1;
    let report = run_conformance(&fixture, &script).expect("fake matrix should pass");
    assert!(report.passed);
    assert_eq!(report.evidence.len(), 2);
    assert!(report.evidence.iter().all(|item| item.memory_mib == 42));
    fs::remove_file(script).expect("fake kubectl should be removed");
}

fn fake_kubectl() -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "tahiti-fake-kubectl-{}-{nonce}",
        std::process::id()
    ));
    fs::write(&path, r#"#!/bin/sh
set -eu
case "$1 $2" in
  "get runtimeclass") printf '%s\n' '{"items":[{"metadata":{"name":"kata-qemu"}},{"metadata":{"name":"gvisor"}}]}' ;;
  "create -f") cat >/dev/null ;;
  "wait --for=condition=Ready") : ;;
  "get pod")
    case "$3" in *gvisor*) runtime=gvisor ;; *) runtime=kata-qemu ;; esac
    printf '{"spec":{"runtimeClassName":"%s","automountServiceAccountToken":false,"hostNetwork":false,"hostPID":false,"hostIPC":false,"volumes":[{"name":"workspace","emptyDir":{}}],"containers":[{"securityContext":{"privileged":false,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}\n' "$runtime"
    ;;
  "exec tahiti"*) : ;;
  "top pod") printf '%s\n' 'pod 1m 42Mi' ;;
  "delete sandbox") : ;;
  *) exit 9 ;;
esac
"#).expect("fake kubectl should be written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut permissions = fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o700);
        fs::set_permissions(&path, permissions).unwrap();
    }
    path
}
