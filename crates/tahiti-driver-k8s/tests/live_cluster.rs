use std::{env, sync::Arc, time::Duration};

use tahiti_auth::IdentityBinding;
use tahiti_driver::{CancellationToken, SandboxDriver, SandboxTarget};
use tahiti_driver_k8s::{
    InMemoryRuntimeAuditSink, KubernetesDriverConfig, KubernetesSandboxDriver, RuntimeAuditDecision,
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec, SandboxState};

const NAMESPACE_ENV: &str = "TAHITI_LIVE_NAMESPACE";
const IMAGE_ENV: &str = "TAHITI_LIVE_IMAGE";

#[tokio::test]
#[ignore = "requires an explicit live Kubernetes namespace and image"]
async fn sandbox_reaches_ready_and_is_destroyed() {
    let namespace = env::var(NAMESPACE_ENV).expect("TAHITI_LIVE_NAMESPACE must be set");
    let image = env::var(IMAGE_ENV).expect("TAHITI_LIVE_IMAGE must be set");
    let config = KubernetesDriverConfig::new(namespace).expect("namespace must be valid");
    let audit = Arc::new(InMemoryRuntimeAuditSink::new());
    let driver = KubernetesSandboxDriver::try_default(&config, audit.clone())
        .await
        .expect("Kubernetes client must load");
    let authorization = IdentityBinding::new(
        "spiffe://tahiti.test/workload/live-smoke",
        "tenant-live",
        "workspace-live",
        "run-issue-9",
    )
    .expect("live identity must be valid");
    let authorization = authorization.context();
    let cancellation = CancellationToken::new();
    let spec = SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: "issue-9-live-smoke".to_owned(),
        image,
        scopes: Vec::new(),
    };
    let target = SandboxTarget::new(spec.version, spec.sandbox_id.clone()).expect("valid target");

    driver
        .destroy(authorization, &target, &cancellation)
        .await
        .expect("pre-test cleanup must succeed");
    let created = driver.create(authorization, &spec, &cancellation).await;
    if let Err(error) = created {
        let _cleanup = driver.destroy(authorization, &target, &cancellation).await;
        panic!("sandbox create failed: {error}");
    }

    let observed = wait_for_terminal(&driver, authorization, &target, &cancellation).await;
    driver
        .destroy(authorization, &target, &cancellation)
        .await
        .expect("post-test cleanup must succeed");
    let observed = observed.expect("sandbox status must succeed");
    assert_eq!(observed, SandboxState::Ready);
    // The runtime identity is observable in audit: the create was admitted
    // only after the cluster's kata-qemu class proved to be Kata.
    let events = audit.events().expect("runtime audit");
    let admitted = events
        .iter()
        .find(|event| event.decision() == RuntimeAuditDecision::Admitted)
        .expect("the create was admitted to a verified runtime");
    assert_eq!(admitted.runtime_class(), "kata-qemu");
    assert_eq!(admitted.observed_handler(), Some("kata-qemu"));
    assert_eq!(admitted.isolation(), "vm");
    assert!(admitted.production());
}

async fn wait_for_terminal(
    driver: &KubernetesSandboxDriver,
    authorization: &tahiti_auth::AuthorizationContext,
    target: &SandboxTarget,
    cancellation: &CancellationToken,
) -> Result<SandboxState, tahiti_driver::DriverError> {
    for _attempt in 0..120 {
        let state = driver
            .status(authorization, target, cancellation)
            .await?
            .state;
        if state != SandboxState::Pending {
            return Ok(state);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Ok(SandboxState::Pending)
}
