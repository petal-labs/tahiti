//! Live Kata production-profile qualification (ADR-005). Run it only on a
//! dedicated, credential-free test cluster, through
//! `scripts/qualify-kata-profile.sh`.

use std::{env, process::Command, sync::Arc, time::Duration};

use tahiti_auth::IdentityBinding;
use tahiti_driver::{CancellationToken, SandboxDriver, SandboxTarget};
use tahiti_driver_k8s::{
    InMemoryRuntimeAuditSink, KubernetesDriverConfig, KubernetesSandboxDriver, RuntimeAuditDecision,
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec, SandboxState};

const NAMESPACE_ENV: &str = "TAHITI_LIVE_NAMESPACE";
const PROBE_IMAGE_ENV: &str = "TAHITI_LIVE_PROBE_IMAGE";
const RUN: &str = "run-kata-qualification";
const SANDBOX: &str = "kata-qualification";

/// Paths a VM-isolated guest must not see: the hypervisor device, any
/// container runtime socket, and a mounted Kubernetes credential.
const FORBIDDEN: &[&str] = &[
    "/dev/kvm",
    "/run/containerd/containerd.sock",
    "/var/run/containerd/containerd.sock",
    "/var/run/docker.sock",
    "/run/crio/crio.sock",
    "/var/run/secrets/kubernetes.io/serviceaccount/token",
];

#[tokio::test]
#[ignore = "requires a live Kata cluster, a baseline-attested node, and a probe image"]
async fn a_production_sandbox_runs_in_a_kata_vm_with_runtime_identity_audited() {
    let namespace = env::var(NAMESPACE_ENV).expect("TAHITI_LIVE_NAMESPACE must be set");
    let image = env::var(PROBE_IMAGE_ENV).expect("TAHITI_LIVE_PROBE_IMAGE must be set");
    let config = KubernetesDriverConfig::new(namespace.clone()).expect("namespace");
    let audit = Arc::new(InMemoryRuntimeAuditSink::new());
    let driver = KubernetesSandboxDriver::try_default(&config, audit.clone())
        .await
        .expect("Kubernetes client must load");
    let binding = IdentityBinding::new(
        "spiffe://tahiti.test/workload/kata-qualification",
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
        .expect("create on the verified Kata runtime");
    let mut state = SandboxState::Pending;
    for _attempt in 0..240 {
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
    let observed = (state == SandboxState::Ready).then(|| observe(&namespace));
    driver
        .destroy(authorization, &target, &cancellation)
        .await
        .expect("post-test cleanup");
    assert_eq!(state, SandboxState::Ready, "sandbox never became Ready");
    let observed = observed.expect("the guest was observed");

    assert_eq!(
        observed.runtime_class, "kata-qemu",
        "the pod ran on another RuntimeClass"
    );
    assert!(!observed.node_kernel.is_empty() && !observed.guest_kernel.is_empty());
    assert_ne!(
        observed.guest_kernel, observed.node_kernel,
        "the guest shares the node's kernel, so it is not behind a VM boundary"
    );
    assert!(
        observed.visible.is_empty(),
        "the guest can see host resources: {:?}",
        observed.visible
    );

    let events = audit.events().expect("runtime audit");
    assert_eq!(events.len(), 1, "one create, one runtime decision");
    let event = &events[0];
    assert_eq!(event.decision(), RuntimeAuditDecision::Admitted);
    assert_eq!(event.runtime_class(), "kata-qemu");
    assert_eq!(event.observed_handler(), Some("kata-qemu"));
    assert_eq!(event.isolation(), "vm");
    assert!(event.production());
    println!(
        "{{\"runtime_class\":\"{}\",\"handler\":\"{}\",\"node_kernel\":\"{}\",\"guest_kernel\":\"{}\"}}",
        observed.runtime_class,
        event.observed_handler().unwrap_or_default(),
        observed.node_kernel,
        observed.guest_kernel
    );
}

struct Observation {
    runtime_class: String,
    node_kernel: String,
    guest_kernel: String,
    visible: Vec<String>,
}

fn kubectl(args: &[&str]) -> String {
    let output = Command::new("kubectl")
        .args(args)
        .output()
        .expect("kubectl");
    assert!(output.status.success(), "kubectl {args:?} failed");
    String::from_utf8(output.stdout)
        .expect("utf-8")
        .trim()
        .to_owned()
}

fn observe(namespace: &str) -> Observation {
    let selector = format!("app.kubernetes.io/managed-by=tahiti,tahiti.dev/run={RUN}");
    let pod = kubectl(&[
        "get",
        "pods",
        "-n",
        namespace,
        "-l",
        &selector,
        "-o",
        "jsonpath={.items[0].metadata.name}",
    ]);
    assert!(!pod.is_empty(), "sandbox pod not found");
    let runtime_class = kubectl(&[
        "get",
        "pod",
        "-n",
        namespace,
        &pod,
        "-o",
        "jsonpath={.spec.runtimeClassName}",
    ]);
    let node = kubectl(&[
        "get",
        "pod",
        "-n",
        namespace,
        &pod,
        "-o",
        "jsonpath={.spec.nodeName}",
    ]);
    let node_kernel = kubectl(&[
        "get",
        "node",
        &node,
        "-o",
        "jsonpath={.status.nodeInfo.kernelVersion}",
    ]);
    let guest_kernel = kubectl(&[
        "exec", "-n", namespace, &pod, "-c", "workload", "--", "uname", "-r",
    ]);
    let visible = FORBIDDEN
        .iter()
        .filter(|path| {
            Command::new("kubectl")
                .args([
                    "exec", "-n", namespace, &pod, "-c", "workload", "--", "test", "-e", path,
                ])
                .status()
                .expect("kubectl exec")
                .success()
        })
        .map(|path| (*path).to_owned())
        .collect();
    Observation {
        runtime_class,
        node_kernel,
        guest_kernel,
        visible,
    }
}
