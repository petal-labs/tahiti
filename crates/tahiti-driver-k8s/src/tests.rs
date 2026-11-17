use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use serde_json::{Value, json};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_driver::{
    CancellationToken, DriverErrorCode, LeasedSandboxDriver, ReconcileDriver, ReconcileTarget,
    SandboxDriver, SandboxTarget,
};
use tahiti_manager::{
    FakeClock, LeaseManager, LeaseRequest, LeaseTarget, MemoryLifecycleAuditSink, MemoryStateStore,
    ReconcileStatus,
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec, SandboxState};

use crate::{
    KubernetesDriverConfig, KubernetesSandboxDriver,
    api::{ApiError, ApiFuture, ResourceApi},
    map_state, render_isolation_policy, render_sandbox,
};

const TENANT_LABEL: &str = "tahiti.dev/tenant";
const WORKSPACE_LABEL: &str = "tahiti.dev/workspace";
const RUN_LABEL: &str = "tahiti.dev/run";
const LEASE_LABEL: &str = "tahiti.dev/lease";

#[test]
fn vetted_template_is_hardened_owned_and_pinned_to_kata() {
    let manifest = render_sandbox(&authorization(), &spec("registry.test/workload@sha256:111"))
        .expect("valid request must render");

    assert_eq!(manifest["apiVersion"], "agents.x-k8s.io/v1beta1");
    assert_eq!(manifest["kind"], "Sandbox");
    assert_eq!(manifest["metadata"]["labels"][TENANT_LABEL], "tenant-a");
    assert_eq!(
        manifest["metadata"]["labels"][WORKSPACE_LABEL],
        "workspace-a"
    );
    assert_eq!(manifest["metadata"]["labels"][RUN_LABEL], "run-a");

    let pod = &manifest["spec"]["podTemplate"]["spec"];
    assert_eq!(pod["runtimeClassName"], "kata-qemu");
    assert_eq!(pod["automountServiceAccountToken"], false);
    assert_eq!(pod["hostNetwork"], false);
    assert_eq!(pod["hostPID"], false);
    assert_eq!(pod["hostIPC"], false);
    assert!(pod.get("serviceAccountName").is_none());
    assert!(
        pod["volumes"]
            .as_array()
            .expect("volumes")
            .iter()
            .all(|v| v.get("hostPath").is_none())
    );

    let security = &pod["containers"][0]["securityContext"];
    assert_eq!(security["privileged"], false);
    assert_eq!(security["allowPrivilegeEscalation"], false);
    assert_eq!(security["readOnlyRootFilesystem"], true);
    assert_eq!(security["capabilities"]["drop"], json!(["ALL"]));
}

#[test]
fn image_text_cannot_inject_pod_fields() {
    let injected = r#"image\",\"securityContext\":{\"privileged\":true}"#;
    let manifest = render_sandbox(&authorization(), &spec(injected))
        .expect("structurally safe text must remain a string");
    let pod = &manifest["spec"]["podTemplate"]["spec"];

    assert_eq!(pod["containers"][0]["image"], injected);
    assert_eq!(pod["containers"][0]["securityContext"]["privileged"], false);
    assert_eq!(pod["runtimeClassName"], "kata-qemu");
}

#[test]
fn conditions_map_to_stable_protocol_states() {
    for (resource, expected) in [
        (json!({}), SandboxState::Pending),
        (
            ready_condition("True", "DependenciesReady"),
            SandboxState::Ready,
        ),
        (
            ready_condition("False", "DependenciesNotReady"),
            SandboxState::Pending,
        ),
        (
            ready_condition("False", "ReconcilerError"),
            SandboxState::Pending,
        ),
        (ready_condition("False", "PodFailed"), SandboxState::Failed),
        (
            ready_condition("False", "InvalidConfiguration"),
            SandboxState::Failed,
        ),
        (
            ready_condition("False", "PodSucceeded"),
            SandboxState::Stopped,
        ),
        (
            json!({"metadata":{"deletionTimestamp":"2026-11-16T00:00:00Z"}}),
            SandboxState::Stopped,
        ),
        (
            json!({"metadata":{"generation":2},"status":{"conditions":[{"type":"Ready","status":"True","reason":"DependenciesReady","observedGeneration":1}]}}),
            SandboxState::Pending,
        ),
    ] {
        assert_eq!(map_state(&resource), expected);
    }
}

#[tokio::test]
async fn valid_request_creates_owned_sandbox_and_reaches_ready() {
    let api = Arc::new(FakeApi::default());
    let driver = driver_for(api.clone());
    let authorization = authorization();
    let request = spec("registry.test/workload@sha256:111");
    let cancellation = CancellationToken::new();

    let created = driver
        .create(&authorization, &request, &cancellation)
        .await
        .expect("create must succeed");
    assert_eq!(created.state, SandboxState::Pending);
    let name = api.only_name();
    api.mark_ready(&name);

    let observed = driver
        .status(&authorization, &target(), &cancellation)
        .await
        .expect("status must succeed");
    assert_eq!(observed.state, SandboxState::Ready);
}

#[tokio::test]
async fn phase_one_gate_releases_and_reaps_after_manager_restart() {
    let api = Arc::new(FakeApi::default());
    let driver = driver_for(api.clone());
    let authorization = authorization();
    let cancellation = CancellationToken::new();
    let store = MemoryStateStore::new();
    let manager = LeaseManager::open(store.clone(), FakeClock::new(1_000)).expect("open manager");
    manager
        .acquire(
            &authorization,
            &LeaseRequest::new("lease-1", "sandbox-1", 500).expect("lease request"),
        )
        .expect("acquire lease");

    let created = driver
        .create_leased(
            &authorization,
            &spec("registry.test/workload@sha256:111"),
            "lease-1",
            &cancellation,
        )
        .await
        .expect("create leased sandbox");
    assert_eq!(created.state, SandboxState::Pending);
    let name = api.only_name();
    api.mark_ready(&name);
    assert_eq!(
        driver
            .status(&authorization, &target(), &cancellation)
            .await
            .expect("observe ready sandbox")
            .state,
        SandboxState::Ready
    );

    manager
        .release(
            &authorization,
            &LeaseTarget::new("lease-1", "sandbox-1").expect("lease target"),
        )
        .expect("release lease");
    drop(manager);

    let restarted = LeaseManager::open(store, FakeClock::new(1_001)).expect("restart manager");
    let report = restarted
        .reconcile_once(&driver, &MemoryLifecycleAuditSink::new(), &cancellation)
        .await
        .expect("reconcile released sandbox");
    assert_eq!(report.status(), ReconcileStatus::Reaped);
    assert!(!api.contains(&name));
    assert_eq!(api.deleted_uids(), vec!["uid-1"]);
}

#[tokio::test]
async fn retries_are_idempotent_but_conflicting_specs_fail() {
    let api = Arc::new(FakeApi::default());
    let driver = driver_for(api.clone());
    let authorization = authorization();
    let cancellation = CancellationToken::new();
    let original = spec("registry.test/workload@sha256:111");

    driver
        .create(&authorization, &original, &cancellation)
        .await
        .expect("first create must succeed");
    driver
        .create(&authorization, &original, &cancellation)
        .await
        .expect("same create must be idempotent");

    let error = driver
        .create(
            &authorization,
            &spec("registry.test/other@sha256:222"),
            &cancellation,
        )
        .await
        .expect_err("different spec must conflict");
    assert_eq!(error.code(), DriverErrorCode::Conflict);
    assert_eq!(api.create_attempts(), 3);
}

#[tokio::test]
async fn destroy_checks_ownership_and_deletes_only_the_exact_resource() {
    let api = Arc::new(FakeApi::default());
    let driver = driver_for(api.clone());
    let authorization = authorization();
    let cancellation = CancellationToken::new();

    driver
        .create(
            &authorization,
            &spec("registry.test/workload@sha256:111"),
            &cancellation,
        )
        .await
        .expect("create must succeed");
    let expected_name = api.only_name();
    api.insert("unrelated", json!({"metadata":{"name":"unrelated"}}));

    let stopped = driver
        .destroy(&authorization, &target(), &cancellation)
        .await
        .expect("destroy must succeed");
    assert_eq!(stopped.state, SandboxState::Stopped);
    assert_eq!(api.deleted(), vec![expected_name]);
    assert_eq!(api.deleted_uids(), vec!["uid-1"]);
    assert!(api.contains("unrelated"));

    let repeated = driver
        .destroy(&authorization, &target(), &cancellation)
        .await
        .expect("destroy must be idempotent");
    assert_eq!(repeated.state, SandboxState::Stopped);
}

#[tokio::test]
async fn tampered_ownership_fails_closed_without_deleting() {
    let api = Arc::new(FakeApi::default());
    let driver = driver_for(api.clone());
    let authorization = authorization();
    let cancellation = CancellationToken::new();

    driver
        .create(
            &authorization,
            &spec("registry.test/workload@sha256:111"),
            &cancellation,
        )
        .await
        .expect("create must succeed");
    let name = api.only_name();
    api.set_label(&name, "tahiti.dev/owner", "attacker");

    for error in [
        driver
            .status(&authorization, &target(), &cancellation)
            .await
            .expect_err("status must reject changed ownership"),
        driver
            .destroy(&authorization, &target(), &cancellation)
            .await
            .expect_err("destroy must reject changed ownership"),
    ] {
        assert_eq!(error.code(), DriverErrorCode::NotFound);
        assert!(!error.to_string().contains("attacker"));
    }
    assert_eq!(api.deleted(), Vec::<String>::new());
}

#[tokio::test]
async fn status_never_reports_ready_after_runtime_is_weakened() {
    let api = Arc::new(FakeApi::default());
    let driver = driver_for(api.clone());
    let authorization = authorization();
    let cancellation = CancellationToken::new();

    driver
        .create(
            &authorization,
            &spec("registry.test/workload@sha256:111"),
            &cancellation,
        )
        .await
        .expect("create must succeed");
    let name = api.only_name();
    api.mark_ready(&name);
    api.set_runtime(&name, "runc");

    let error = driver
        .status(&authorization, &target(), &cancellation)
        .await
        .expect_err("weakened runtime must fail closed");
    assert_eq!(error.code(), DriverErrorCode::Internal);
    assert_eq!(error.to_string(), "sandbox driver failed");
}

#[tokio::test]
async fn cancellation_prevents_create_and_destroy_mutations() {
    let api = Arc::new(FakeApi::default());
    let driver = driver_for(api.clone());
    let authorization = authorization();
    let cancelled = CancellationToken::new();
    cancelled.cancel();

    let create_error = driver
        .create(
            &authorization,
            &spec("registry.test/workload@sha256:111"),
            &cancelled,
        )
        .await
        .expect_err("cancelled create must fail");
    assert_eq!(create_error.code(), DriverErrorCode::Cancelled);
    assert_eq!(api.create_attempts(), 0);

    let destroy_error = driver
        .destroy(&authorization, &target(), &cancelled)
        .await
        .expect_err("cancelled destroy must fail");
    assert_eq!(destroy_error.code(), DriverErrorCode::Cancelled);
    assert_eq!(api.deleted(), Vec::<String>::new());
}

#[tokio::test]
async fn leased_resource_is_observed_and_reaped_with_uid_precondition() {
    let api = Arc::new(FakeApi::default());
    let driver = driver_for(api.clone());
    let cancellation = CancellationToken::new();
    driver
        .create_leased(
            &authorization(),
            &spec("registry.test/workload@sha256:111"),
            "lease-1",
            &cancellation,
        )
        .await
        .expect("create leased sandbox");
    let target = reconcile_target("workspace-a", "lease-1");
    let observation = driver
        .observe(&target, &cancellation)
        .await
        .expect("observe")
        .expect("resource present");
    assert_eq!(observation.resource_uid(), "uid-1");

    driver
        .reap(&target, &observation, &cancellation)
        .await
        .expect("reap exact observation");
    assert_eq!(api.deleted_uids(), vec!["uid-1"]);
}

#[tokio::test]
async fn altered_labels_cannot_be_reaped() {
    let api = Arc::new(FakeApi::default());
    let driver = driver_for(api.clone());
    let cancellation = CancellationToken::new();
    driver
        .create_leased(
            &authorization(),
            &spec("registry.test/workload@sha256:111"),
            "lease-1",
            &cancellation,
        )
        .await
        .expect("create leased sandbox");
    let name = api.only_name();
    let target = reconcile_target("workspace-a", "lease-1");
    let observation = driver
        .observe(&target, &cancellation)
        .await
        .expect("observe")
        .expect("resource present");
    api.set_label(&name, LEASE_LABEL, "lease-attacker");

    let error = driver
        .reap(&target, &observation, &cancellation)
        .await
        .expect_err("altered lease label must fail closed");
    assert_eq!(error.code(), DriverErrorCode::NotFound);
    assert!(api.contains(&name));
    assert_eq!(api.deleted(), Vec::<String>::new());
}

#[tokio::test]
async fn cross_workspace_and_stale_observations_cannot_delete() {
    let api = Arc::new(FakeApi::default());
    let driver = driver_for(api.clone());
    let cancellation = CancellationToken::new();
    driver
        .create_leased(
            &authorization(),
            &spec("registry.test/workload@sha256:111"),
            "lease-1",
            &cancellation,
        )
        .await
        .expect("create leased sandbox");
    let name = api.only_name();
    let target = reconcile_target("workspace-a", "lease-1");
    let observation = driver
        .observe(&target, &cancellation)
        .await
        .expect("observe")
        .expect("resource present");

    let other_workspace = reconcile_target("workspace-b", "lease-1");
    driver
        .reap(&other_workspace, &observation, &cancellation)
        .await
        .expect("other workspace has no matching resource");
    assert!(api.contains(&name));

    api.set_uid(&name, "uid-2");
    let stale = driver
        .reap(&target, &observation, &cancellation)
        .await
        .expect_err("stale UID must not delete replacement");
    assert_eq!(stale.code(), DriverErrorCode::Conflict);
    assert!(api.contains(&name));
    assert_eq!(api.deleted(), Vec::<String>::new());
}

#[test]
fn configuration_rejects_invalid_namespaces_and_has_no_runtime_override() {
    let config = KubernetesDriverConfig::new("tahiti-system").expect("valid namespace");
    assert_eq!(config.namespace(), "tahiti-system");
    for invalid in ["", "Uppercase", "../default", "-leading"] {
        let error = KubernetesDriverConfig::new(invalid).expect_err("invalid namespace must fail");
        assert_eq!(error.code(), DriverErrorCode::InvalidRequest);
    }
}

fn ready_condition(status: &str, reason: &str) -> Value {
    json!({"status":{"conditions":[{"type":"Ready","status":status,"reason":reason}]}})
}

fn authorization() -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/unit",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("authorization fixture")
    .context()
    .clone()
}

fn spec(image: &str) -> SandboxSpec {
    SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: "sandbox-1".to_owned(),
        image: image.to_owned(),
        scopes: Vec::new(),
    }
}

fn target() -> SandboxTarget {
    SandboxTarget::new(ProtocolVersion::current(), "sandbox-1".to_owned()).expect("target fixture")
}

fn reconcile_target(workspace: &str, lease_id: &str) -> ReconcileTarget {
    ReconcileTarget::new(
        ProtocolVersion::current(),
        "tenant-a",
        workspace,
        "run-a",
        lease_id,
        "sandbox-1",
    )
    .expect("reconcile target")
}

#[derive(Default)]
struct FakeApi {
    state: Mutex<FakeState>,
}

#[derive(Default)]
struct FakeState {
    resources: BTreeMap<String, Value>,
    deleted: Vec<String>,
    deleted_uids: Vec<String>,
    create_attempts: usize,
    fail_creates: bool,
}

impl FakeApi {
    fn only_name(&self) -> String {
        let state = self.state.lock().expect("fake lock");
        assert_eq!(state.resources.len(), 1);
        state
            .resources
            .keys()
            .next()
            .expect("resource name")
            .clone()
    }

    fn mark_ready(&self, name: &str) {
        let mut state = self.state.lock().expect("fake lock");
        state.resources.get_mut(name).expect("resource")["status"] =
            json!({"conditions":[{"type":"Ready","status":"True","reason":"DependenciesReady"}]});
    }

    fn set_label(&self, name: &str, key: &str, value: &str) {
        let mut state = self.state.lock().expect("fake lock");
        state.resources.get_mut(name).expect("resource")["metadata"]["labels"][key] =
            Value::String(value.to_owned());
    }

    fn set_runtime(&self, name: &str, runtime: &str) {
        let mut state = self.state.lock().expect("fake lock");
        state.resources.get_mut(name).expect("resource")["spec"]["podTemplate"]["spec"]["runtimeClassName"] =
            Value::String(runtime.to_owned());
    }

    fn set_node_selector(&self, name: &str, selector: Value) {
        let mut state = self.state.lock().expect("fake lock");
        state.resources.get_mut(name).expect("resource")["spec"]["podTemplate"]["spec"]["nodeSelector"] =
            selector;
    }

    fn set_uid(&self, name: &str, uid: &str) {
        self.state
            .lock()
            .expect("fake lock")
            .resources
            .get_mut(name)
            .expect("resource")["metadata"]["uid"] = Value::String(uid.to_owned());
    }

    fn insert(&self, name: &str, resource: Value) {
        self.state
            .lock()
            .expect("fake lock")
            .resources
            .insert(name.to_owned(), resource);
    }

    fn contains(&self, name: &str) -> bool {
        self.state
            .lock()
            .expect("fake lock")
            .resources
            .contains_key(name)
    }

    fn deleted(&self) -> Vec<String> {
        self.state.lock().expect("fake lock").deleted.clone()
    }

    fn deleted_uids(&self) -> Vec<String> {
        self.state.lock().expect("fake lock").deleted_uids.clone()
    }

    fn fail_creates(&self) {
        self.state.lock().expect("fake lock").fail_creates = true;
    }

    fn remove(&self, name: &str) {
        self.state.lock().expect("fake lock").resources.remove(name);
    }

    fn create_attempts(&self) -> usize {
        self.state.lock().expect("fake lock").create_attempts
    }
}

impl ResourceApi for FakeApi {
    fn create(&self, manifest: Value) -> ApiFuture<'_, Value> {
        Box::pin(async move {
            let name = manifest["metadata"]["name"]
                .as_str()
                .expect("rendered name")
                .to_owned();
            let mut state = self.state.lock().expect("fake lock");
            state.create_attempts += 1;
            if state.fail_creates {
                return Err(ApiError::Failed);
            }
            if state.resources.contains_key(&name) {
                return Err(ApiError::AlreadyExists);
            }
            let mut created = manifest;
            created["metadata"]["uid"] = Value::String("uid-1".to_owned());
            state.resources.insert(name, created.clone());
            Ok(created)
        })
    }

    fn get<'a>(&'a self, name: &'a str) -> ApiFuture<'a, Value> {
        Box::pin(async move {
            self.state
                .lock()
                .expect("fake lock")
                .resources
                .get(name)
                .cloned()
                .ok_or(ApiError::NotFound)
        })
    }

    fn delete<'a>(&'a self, name: &'a str, uid: &'a str) -> ApiFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.state.lock().expect("fake lock");
            let Some(resource) = state.resources.get(name) else {
                return Err(ApiError::NotFound);
            };
            if resource["metadata"]["uid"].as_str() != Some(uid) {
                return Err(ApiError::AlreadyExists);
            }
            state.resources.remove(name);
            state.deleted.push(name.to_owned());
            state.deleted_uids.push(uid.to_owned());
            Ok(())
        })
    }
}

fn driver_for(api: Arc<FakeApi>) -> KubernetesSandboxDriver {
    KubernetesSandboxDriver::with_apis(api, Arc::new(FakeApi::default()))
}

const ISOLATION_POLICY: &str = "tahiti-sandbox-isolation";

#[test]
fn isolation_policy_denies_all_traffic_for_every_sandbox_pod() {
    let policy = render_isolation_policy();
    assert_eq!(policy["apiVersion"], "networking.k8s.io/v1");
    assert_eq!(policy["kind"], "NetworkPolicy");
    assert_eq!(policy["metadata"]["name"], ISOLATION_POLICY);
    assert_eq!(
        policy["spec"]["podSelector"],
        json!({"matchLabels": {"app.kubernetes.io/managed-by": "tahiti"}})
    );
    assert_eq!(policy["spec"]["policyTypes"], json!(["Ingress", "Egress"]));
    assert!(
        policy["spec"].get("ingress").is_none(),
        "no ingress is allowed"
    );
    assert!(
        policy["spec"].get("egress").is_none(),
        "no egress is allowed"
    );

    let sandbox = render_sandbox(&authorization(), &spec("registry.test/workload@sha256:111"))
        .expect("render");
    assert_eq!(
        sandbox["spec"]["podTemplate"]["metadata"]["labels"]["app.kubernetes.io/managed-by"],
        "tahiti",
        "every sandbox pod is selected by the isolation policy"
    );
}

#[tokio::test]
async fn sandboxes_are_created_only_after_isolation_is_in_place() {
    let sandboxes = Arc::new(FakeApi::default());
    let policies = Arc::new(FakeApi::default());
    policies.fail_creates();
    let driver = KubernetesSandboxDriver::with_apis(sandboxes.clone(), policies.clone());
    let cancellation = CancellationToken::new();
    let request = spec("registry.test/workload@sha256:111");

    let error = driver
        .create(&authorization(), &request, &cancellation)
        .await
        .expect_err("no isolation, no sandbox");
    assert_eq!(error.code(), DriverErrorCode::Internal);
    let error = driver
        .create_leased(&authorization(), &request, "lease-1", &cancellation)
        .await
        .expect_err("no isolation, no leased sandbox");
    assert_eq!(error.code(), DriverErrorCode::Internal);
    assert_eq!(sandboxes.create_attempts(), 0);

    let policies = Arc::new(FakeApi::default());
    let driver = KubernetesSandboxDriver::with_apis(sandboxes.clone(), policies.clone());
    driver
        .create(&authorization(), &request, &cancellation)
        .await
        .expect("isolated create");
    assert!(policies.contains(ISOLATION_POLICY));
    let mut other = spec("registry.test/workload@sha256:111");
    other.sandbox_id = "sandbox-2".to_owned();
    driver
        .create(&authorization(), &other, &cancellation)
        .await
        .expect("an existing intact policy is reused");
    assert_eq!(policies.create_attempts(), 2);
}

#[tokio::test]
async fn weakened_or_missing_isolation_blocks_create_and_ready() {
    let request = spec("registry.test/workload@sha256:111");
    let cancellation = CancellationToken::new();
    let weakened = [
        ("egress", json!([{}])),
        (
            "ingress",
            json!([{"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}]),
        ),
        ("policyTypes", json!(["Ingress"])),
        (
            "podSelector",
            json!({"matchLabels": {"app.kubernetes.io/managed-by": "other"}}),
        ),
        ("podSelector", json!({})),
    ];
    for (field, value) in &weakened {
        let sandboxes = Arc::new(FakeApi::default());
        let policies = Arc::new(FakeApi::default());
        let mut policy = render_isolation_policy();
        policy["spec"][*field] = value.clone();
        policies.insert(ISOLATION_POLICY, policy);
        let driver = KubernetesSandboxDriver::with_apis(sandboxes.clone(), policies);
        let error = driver
            .create(&authorization(), &request, &cancellation)
            .await
            .expect_err("weakened isolation");
        assert_eq!(error.code(), DriverErrorCode::Internal, "{field}");
        assert_eq!(sandboxes.create_attempts(), 0, "{field}");
    }

    let sandboxes = Arc::new(FakeApi::default());
    let policies = Arc::new(FakeApi::default());
    let driver = KubernetesSandboxDriver::with_apis(sandboxes.clone(), policies.clone());
    driver
        .create(&authorization(), &request, &cancellation)
        .await
        .expect("create");
    sandboxes.mark_ready(&sandboxes.only_name());
    let ready = driver
        .status(&authorization(), &target(), &cancellation)
        .await
        .expect("status");
    assert_eq!(ready.state, SandboxState::Ready);

    let mut tampered = render_isolation_policy();
    tampered["spec"]["egress"] = json!([{}]);
    policies.insert(ISOLATION_POLICY, tampered);
    let error = driver
        .status(&authorization(), &target(), &cancellation)
        .await
        .expect_err("never Ready with open egress");
    assert_eq!(error.code(), DriverErrorCode::Internal);
    policies.remove(ISOLATION_POLICY);
    let error = driver
        .status(&authorization(), &target(), &cancellation)
        .await
        .expect_err("never Ready without isolation");
    assert_eq!(error.code(), DriverErrorCode::Internal);
}

const BASELINE_LABEL: &str = "tahiti.dev/network-baseline";

#[test]
fn sandbox_pods_schedule_only_on_nodes_attested_for_the_network_baseline() {
    let manifest = render_sandbox(&authorization(), &spec("registry.test/workload@sha256:111"))
        .expect("render");
    let pod = &manifest["spec"]["podTemplate"]["spec"];
    assert_eq!(pod["nodeSelector"], json!({BASELINE_LABEL: "v1"}));
    assert_eq!(
        pod["tolerations"],
        json!([{
            "key": "tahiti.dev/sandbox",
            "operator": "Equal",
            "value": "true",
            "effect": "NoSchedule"
        }])
    );
    assert!(pod.get("affinity").is_none(), "no alternative placement");
}

#[tokio::test]
async fn status_never_reports_a_sandbox_placed_off_attested_nodes() {
    for weakened in [json!(null), json!({}), json!({BASELINE_LABEL: "v0"})] {
        let api = Arc::new(FakeApi::default());
        let driver = driver_for(api.clone());
        let cancellation = CancellationToken::new();
        driver
            .create(
                &authorization(),
                &spec("registry.test/workload@sha256:111"),
                &cancellation,
            )
            .await
            .expect("create");
        let name = api.only_name();
        api.mark_ready(&name);
        api.set_node_selector(&name, weakened.clone());
        let error = driver
            .status(&authorization(), &target(), &cancellation)
            .await
            .expect_err("unattested placement must fail closed");
        assert_eq!(error.code(), DriverErrorCode::Internal, "{weakened}");
    }
}
