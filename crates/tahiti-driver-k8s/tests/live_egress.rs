//! Opt-in live proof that a Kata sandbox on an attested node has no egress.
//!
//! Requires a namespace dedicated to Tahiti, at least one node running the
//! ADR-018 baseline (tainted `tahiti.dev/sandbox=true:NoSchedule` and labeled
//! `tahiti.dev/network-baseline=v1`), `kubectl` on `PATH` for the current
//! context, and an image whose entrypoint stays running and which contains
//! `/usr/local/bin/tahiti-egress-probe`.
use std::{env, process::Command, sync::Arc, time::Duration};

use tahiti_auth::IdentityBinding;
use tahiti_driver::{CancellationToken, SandboxDriver, SandboxTarget};
use tahiti_driver_k8s::{
    InMemoryRuntimeAuditSink, KubernetesDriverConfig, KubernetesSandboxDriver,
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec, SandboxState};

const NAMESPACE_ENV: &str = "TAHITI_LIVE_NAMESPACE";
const PROBE_IMAGE_ENV: &str = "TAHITI_LIVE_PROBE_IMAGE";
const RUN: &str = "run-live-egress";
const SANDBOX: &str = "live-egress-probe";

#[tokio::test]
#[ignore = "requires a live namespace, baseline-attested node, and probe image"]
async fn kata_guest_cannot_reach_any_external_destination() {
    let namespace = env::var(NAMESPACE_ENV).expect("TAHITI_LIVE_NAMESPACE must be set");
    let image = env::var(PROBE_IMAGE_ENV).expect("TAHITI_LIVE_PROBE_IMAGE must be set");
    let config = KubernetesDriverConfig::new(namespace.clone()).expect("namespace");
    let audit = Arc::new(InMemoryRuntimeAuditSink::new());
    let driver = KubernetesSandboxDriver::try_default(&config, audit.clone())
        .await
        .expect("Kubernetes client must load");
    let binding = IdentityBinding::new(
        "spiffe://tahiti.test/workload/live-egress",
        "tenant-live",
        "workspace-live",
        RUN,
    )
    .expect("live identity");
    let authorization = binding.context();
    let cancellation = CancellationToken::new();
    let spec = SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: SANDBOX.to_owned(),
        image,
        scopes: Vec::new(),
    };
    let target = SandboxTarget::new(spec.version, SANDBOX.to_owned()).expect("target");

    driver
        .destroy(authorization, &target, &cancellation)
        .await
        .expect("pre-test cleanup");
    driver
        .create(authorization, &spec, &cancellation)
        .await
        .expect("create sandbox");
    let mut state = SandboxState::Pending;
    for _attempt in 0..180 {
        state = driver
            .status(authorization, &target, &cancellation)
            .await
            .expect("status")
            .state;
        if state != SandboxState::Pending {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    let probe = (state == SandboxState::Ready).then(|| run_probe(&namespace));
    driver
        .destroy(authorization, &target, &cancellation)
        .await
        .expect("post-test cleanup");
    assert_eq!(state, SandboxState::Ready, "sandbox never became Ready");
    let (success, report) = probe.expect("probe ran");
    assert!(
        success,
        "a guest reached an external destination:\n{report}"
    );
    assert!(!report.contains(r#""outcome":"reached""#), "{report}");
}

fn run_probe(namespace: &str) -> (bool, String) {
    let selector = format!("app.kubernetes.io/managed-by=tahiti,tahiti.dev/run={RUN}");
    let pod = Command::new("kubectl")
        .args(["get", "pods", "-n", namespace, "-l", &selector])
        .args(["-o", "jsonpath={.items[0].metadata.name}"])
        .output()
        .expect("kubectl get pods");
    let pod = String::from_utf8(pod.stdout).expect("pod name");
    assert!(!pod.is_empty(), "sandbox pod not found");
    let output = Command::new("kubectl")
        .args(["exec", "-n", namespace, &pod, "-c", "workload", "--"])
        .args([
            "/usr/local/bin/tahiti-egress-probe",
            "--expect",
            "denied",
            "--defaults",
        ])
        .output()
        .expect("kubectl exec");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}
