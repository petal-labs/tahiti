use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use serde_json::{Value, json};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_driver::{
    CancellationToken, DriverErrorCode, LeasedSandboxDriver, ReconcileDriver, ReconcileTarget,
    SandboxDriver, SandboxTarget, WorkspaceMount,
};
use tahiti_manager::{
    FakeClock, LeaseManager, LeaseRequest, LeaseTarget, MemoryLifecycleAuditSink, MemoryStateStore,
    ReconcileStatus,
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec, SandboxState};

use crate::{
    Adr005LocalDevelopment, InMemoryRuntimeAuditSink, KubernetesDriverConfig,
    KubernetesSandboxDriver, RuntimeAuditDecision, RuntimeProfile, RuntimeRefusal,
    api::{ApiError, ApiFuture, ResourceApi, RuntimeClassApi, SecretApi},
    map_state, render_isolation_policy, render_sandbox, render_sandbox_for,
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

    fn resource(&self, name: &str) -> Value {
        self.state.lock().expect("fake lock").resources[name].clone()
    }

    fn edit_pod(&self, name: &str, edit: &dyn Fn(&mut Value)) {
        let mut state = self.state.lock().expect("fake lock");
        edit(&mut state.resources.get_mut(name).expect("resource")["spec"]["podTemplate"]["spec"]);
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

/// `RuntimeClasses` as the cluster reports them, or an unreachable API.
struct FakeRuntimeClasses {
    classes: BTreeMap<String, Value>,
    failing: bool,
}

impl FakeRuntimeClasses {
    fn with(classes: &[(&str, &str)]) -> Arc<Self> {
        Arc::new(Self {
            classes: classes
                .iter()
                .map(|(name, handler)| {
                    (
                        (*name).to_owned(),
                        json!({"apiVersion": "node.k8s.io/v1", "kind": "RuntimeClass",
                               "metadata": {"name": name}, "handler": handler,
                               "overhead": {"podFixed": {"cpu": "250m", "memory": "160Mi"}}}),
                    )
                })
                .collect(),
            failing: false,
        })
    }

    fn unreachable() -> Arc<Self> {
        Arc::new(Self {
            classes: BTreeMap::new(),
            failing: true,
        })
    }
}

impl RuntimeClassApi for FakeRuntimeClasses {
    fn get<'a>(&'a self, name: &'a str) -> ApiFuture<'a, Value> {
        Box::pin(async move {
            if self.failing {
                return Err(ApiError::Failed);
            }
            self.classes.get(name).cloned().ok_or(ApiError::NotFound)
        })
    }
}

struct Rig {
    driver: KubernetesSandboxDriver,
    sandboxes: Arc<FakeApi>,
    audit: Arc<InMemoryRuntimeAuditSink>,
}

fn rig(runtimes: Arc<FakeRuntimeClasses>, profile: RuntimeProfile) -> Rig {
    let sandboxes = Arc::new(FakeApi::default());
    let audit = Arc::new(InMemoryRuntimeAuditSink::new());
    let driver = KubernetesSandboxDriver::with_runtime(
        sandboxes.clone(),
        Arc::new(FakeApi::default()),
        runtimes,
        audit.clone(),
        profile,
    );
    Rig {
        driver,
        sandboxes,
        audit,
    }
}

fn kata() -> Arc<FakeRuntimeClasses> {
    FakeRuntimeClasses::with(&[
        ("kata-qemu", "kata-qemu"),
        ("gvisor", "runsc"),
        ("runc", "runc"),
    ])
}

#[test]
fn the_production_profile_is_the_default_and_pins_kata() {
    let config = KubernetesDriverConfig::new("tahiti-system").expect("valid namespace");
    let profile = config.runtime_profile();
    assert_eq!(profile, RuntimeProfile::Production);
    assert_eq!(profile.runtime_class(), "kata-qemu");
    assert_eq!(profile.handler(), "kata-qemu");
    assert_eq!(profile.isolation(), "vm");
    assert!(profile.is_production());

    let manifest = render_sandbox(&authorization(), &spec("registry.test/workload@sha256:111"))
        .expect("render");
    assert_eq!(
        manifest["spec"]["podTemplate"]["spec"]["runtimeClassName"],
        "kata-qemu"
    );
    assert_eq!(
        manifest["metadata"]["labels"]["tahiti.dev/runtime-profile"],
        "production"
    );
    assert_eq!(
        manifest["metadata"]["labels"]["tahiti.dev/runtime-class"],
        "kata-qemu"
    );
}

#[test]
fn gvisor_requires_the_adr005_local_development_approval_and_is_never_production() {
    let config = KubernetesDriverConfig::local_development_gvisor(
        "tahiti-dev",
        Adr005LocalDevelopment::acknowledge_not_production(),
    )
    .expect("valid namespace");
    let profile = config.runtime_profile();
    assert_eq!(profile, RuntimeProfile::LocalDevelopmentGvisor);
    assert_eq!(profile.runtime_class(), "gvisor");
    assert_eq!(profile.handler(), "runsc");
    assert_eq!(profile.isolation(), "user-space-kernel");
    assert!(!profile.is_production());
    assert!(
        KubernetesDriverConfig::local_development_gvisor(
            "Invalid",
            Adr005LocalDevelopment::acknowledge_not_production()
        )
        .is_err()
    );

    let manifest = render_sandbox_for(
        &authorization(),
        &spec("registry.test/workload@sha256:111"),
        profile,
    )
    .expect("render");
    assert_eq!(
        manifest["spec"]["podTemplate"]["spec"]["runtimeClassName"],
        "gvisor"
    );
    assert_eq!(
        manifest["metadata"]["labels"]["tahiti.dev/runtime-profile"],
        "local-development"
    );

    // These are the only two profiles: no runtime is chosen by name.
    for profile in [
        RuntimeProfile::Production,
        RuntimeProfile::LocalDevelopmentGvisor,
    ] {
        match profile {
            RuntimeProfile::Production | RuntimeProfile::LocalDevelopmentGvisor => {}
        }
    }
}

#[tokio::test]
async fn create_fails_closed_unless_the_runtime_class_is_backed_by_the_expected_handler() {
    let cancellation = CancellationToken::new();
    let request = spec("registry.test/workload@sha256:111");
    for (runtimes, reason) in [
        (
            FakeRuntimeClasses::with(&[("gvisor", "runsc")]),
            RuntimeRefusal::Missing,
        ),
        // A class named kata-qemu that is really runc, or gVisor, is refused.
        (
            FakeRuntimeClasses::with(&[("kata-qemu", "runc")]),
            RuntimeRefusal::HandlerMismatch,
        ),
        (
            FakeRuntimeClasses::with(&[("kata-qemu", "runsc")]),
            RuntimeRefusal::HandlerMismatch,
        ),
        (
            FakeRuntimeClasses::unreachable(),
            RuntimeRefusal::Unverified,
        ),
    ] {
        let rig = rig(runtimes, RuntimeProfile::Production);
        let error = rig
            .driver
            .create(&authorization(), &request, &cancellation)
            .await
            .expect_err("no verified Kata runtime, no sandbox");
        assert_eq!(error.code(), DriverErrorCode::RuntimeUnavailable);
        assert_eq!(error.to_string(), "sandbox runtime is unavailable");
        let error = rig
            .driver
            .create_leased(&authorization(), &request, "lease-1", &cancellation)
            .await
            .expect_err("no verified Kata runtime, no leased sandbox");
        assert_eq!(error.code(), DriverErrorCode::RuntimeUnavailable);
        assert_eq!(
            rig.sandboxes.create_attempts(),
            0,
            "nothing falls back to another runtime"
        );
        let events = rig.audit.events().expect("audit");
        assert_eq!(events.len(), 2);
        for event in events {
            assert_eq!(event.decision(), RuntimeAuditDecision::Refused);
            assert_eq!(event.refusal(), Some(reason));
            assert_eq!(event.runtime_class(), "kata-qemu");
            assert_eq!(event.expected_handler(), "kata-qemu");
        }
    }

    // The development profile requires gVisor's own handler just as strictly.
    let rig = rig(
        FakeRuntimeClasses::with(&[("gvisor", "runc")]),
        RuntimeProfile::LocalDevelopmentGvisor,
    );
    let error = rig
        .driver
        .create(&authorization(), &request, &cancellation)
        .await
        .expect_err("gvisor backed by runc");
    assert_eq!(error.code(), DriverErrorCode::RuntimeUnavailable);
    assert_eq!(rig.sandboxes.create_attempts(), 0);
}

#[tokio::test]
async fn runtime_identity_is_audited_before_any_sandbox_is_created() {
    let rig = rig(kata(), RuntimeProfile::Production);
    let cancellation = CancellationToken::new();
    rig.driver
        .create(
            &authorization(),
            &spec("registry.test/workload@sha256:111"),
            &cancellation,
        )
        .await
        .expect("create on verified Kata");
    let events = rig.audit.events().expect("audit");
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.version(), 1);
    assert_eq!(event.decision(), RuntimeAuditDecision::Admitted);
    assert_eq!(event.refusal(), None);
    assert_eq!(event.profile(), RuntimeProfile::Production);
    assert_eq!(event.runtime_class(), "kata-qemu");
    assert_eq!(event.expected_handler(), "kata-qemu");
    assert_eq!(event.observed_handler(), Some("kata-qemu"));
    assert_eq!(event.isolation(), "vm");
    assert!(event.production());
    assert_eq!(event.resource_name(), rig.sandboxes.only_name());
    assert_eq!(format!("{event:?}"), "RuntimeAuditEvent { redacted: true }");

    // No audit, no sandbox.
    let failing = Arc::new(InMemoryRuntimeAuditSink::new());
    failing.fail();
    let sandboxes = Arc::new(FakeApi::default());
    let driver = KubernetesSandboxDriver::with_runtime(
        sandboxes.clone(),
        Arc::new(FakeApi::default()),
        kata(),
        failing,
        RuntimeProfile::Production,
    );
    let error = driver
        .create(
            &authorization(),
            &spec("registry.test/workload@sha256:111"),
            &cancellation,
        )
        .await
        .expect_err("audit failure");
    assert_eq!(error.code(), DriverErrorCode::Internal);
    assert_eq!(sandboxes.create_attempts(), 0);
}

#[tokio::test]
async fn a_sandbox_found_on_another_runtime_is_never_reported_or_reused() {
    let cancellation = CancellationToken::new();
    let request = spec("registry.test/workload@sha256:111");
    for (profile, foreign) in [
        (RuntimeProfile::Production, "gvisor"),
        (RuntimeProfile::Production, "runc"),
        (RuntimeProfile::LocalDevelopmentGvisor, "kata-qemu"),
    ] {
        let rig = rig(kata(), profile);
        rig.driver
            .create(&authorization(), &request, &cancellation)
            .await
            .expect("create");
        let name = rig.sandboxes.only_name();
        rig.sandboxes.mark_ready(&name);
        rig.sandboxes.set_runtime(&name, foreign);
        let error = rig
            .driver
            .status(&authorization(), &target(), &cancellation)
            .await
            .expect_err("a sandbox on another runtime fails closed");
        assert_eq!(error.code(), DriverErrorCode::Internal);
        let error = rig
            .driver
            .create(&authorization(), &request, &cancellation)
            .await
            .expect_err("and is never reused by a retry");
        assert_ne!(error.code(), DriverErrorCode::RuntimeUnavailable);

        // A relabelled profile is caught even when the class name matches.
        rig.sandboxes.set_runtime(&name, profile.runtime_class());
        rig.sandboxes
            .set_label(&name, "tahiti.dev/runtime-profile", "tampered");
        assert!(
            rig.driver
                .status(&authorization(), &target(), &cancellation)
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn preflight_proves_the_runtime_and_isolation_before_a_service_starts() {
    let verified = rig(kata(), RuntimeProfile::Production);
    verified
        .driver
        .preflight()
        .await
        .expect("verified Kata and deny-all isolation");
    let events = verified.audit.events().expect("audit");
    assert_eq!(events.len(), 1, "the preflight decision is audited");
    assert_eq!(events[0].decision(), RuntimeAuditDecision::Admitted);
    assert_eq!(
        verified.sandboxes.create_attempts(),
        0,
        "preflight creates no sandbox"
    );

    for runtimes in [
        FakeRuntimeClasses::with(&[("kata-qemu", "runc")]),
        FakeRuntimeClasses::with(&[("gvisor", "runsc")]),
        FakeRuntimeClasses::unreachable(),
    ] {
        let error = rig(runtimes, RuntimeProfile::Production)
            .driver
            .preflight()
            .await
            .expect_err("no verified Kata runtime, no service");
        assert_eq!(error.code(), DriverErrorCode::RuntimeUnavailable);
    }

    let failing = Arc::new(InMemoryRuntimeAuditSink::new());
    failing.fail();
    let unaudited = KubernetesSandboxDriver::with_runtime(
        Arc::new(FakeApi::default()),
        Arc::new(FakeApi::default()),
        kata(),
        failing,
        RuntimeProfile::Production,
    );
    unaudited
        .preflight()
        .await
        .expect_err("an audit outage refuses to start");

    let policies = Arc::new(FakeApi::default());
    let mut weakened = render_isolation_policy();
    weakened["spec"]["egress"] = json!([{}]);
    policies.insert(ISOLATION_POLICY, weakened);
    let driver = KubernetesSandboxDriver::with_apis(Arc::new(FakeApi::default()), policies);
    driver
        .preflight()
        .await
        .expect_err("a weakened isolation policy refuses to start");
}

fn mount(claim: &str) -> WorkspaceMount {
    WorkspaceMount::new(claim).expect("mount")
}

#[tokio::test]
async fn a_leased_sandbox_mounts_exactly_its_attached_workspace_claim() {
    let api = Arc::new(FakeApi::default());
    let driver = driver_for(api.clone());
    let cancellation = CancellationToken::new();
    let workload = spec("registry.test/workload@sha256:111");
    driver
        .create_leased_with_workspace(
            &authorization(),
            &workload,
            "lease-1",
            &mount("tahiti-ws-0123456789abcdef0123456789abcdef"),
            &cancellation,
        )
        .await
        .expect("create with workspace");
    let name = api.only_name();
    let resource = api.resource(&name);
    let pod = &resource["spec"]["podTemplate"]["spec"];
    assert_eq!(
        pod["volumes"],
        json!([
            {"name": "workspace", "persistentVolumeClaim": {"claimName": "tahiti-ws-0123456789abcdef0123456789abcdef"}},
            {"name": "tmp", "emptyDir": {"sizeLimit": "256Mi"}},
            crate::guest::bundle_volume("lease-1"),
        ])
    );
    assert_eq!(
        pod["containers"][0]["volumeMounts"][0],
        json!({"name": "workspace", "mountPath": "/workspace"})
    );
    assert_eq!(
        pod["securityContext"]["fsGroupChangePolicy"],
        "OnRootMismatch"
    );
    assert_eq!(
        resource["metadata"]["labels"]["tahiti.dev/workspace-claim"],
        "tahiti-ws-0123456789abcdef0123456789abcdef"
    );

    // A retry finds the same claim; a different claim, or none, conflicts.
    driver
        .create_leased_with_workspace(
            &authorization(),
            &workload,
            "lease-1",
            &mount("tahiti-ws-0123456789abcdef0123456789abcdef"),
            &cancellation,
        )
        .await
        .expect("idempotent retry");
    let other = driver
        .create_leased_with_workspace(
            &authorization(),
            &workload,
            "lease-1",
            &mount("tahiti-ws-ffffffffffffffffffffffffffffffff"),
            &cancellation,
        )
        .await
        .expect_err("another claim");
    assert_eq!(other.code(), DriverErrorCode::Conflict);
    let none = driver
        .create_leased(&authorization(), &workload, "lease-1", &cancellation)
        .await
        .expect_err("no claim");
    assert_eq!(none.code(), DriverErrorCode::Conflict);
}

type PodEdit = Box<dyn Fn(&mut Value)>;

#[tokio::test]
async fn a_sandbox_with_extra_swapped_or_missing_volumes_is_never_reported() {
    let claim = "tahiti-ws-0123456789abcdef0123456789abcdef";
    let tampers: [(&str, PodEdit); 6] = [
        (
            "an injected secret",
            Box::new(|pod: &mut Value| {
                pod["volumes"]
                    .as_array_mut()
                    .expect("volumes")
                    .push(json!({"name": "token", "secret": {"secretName": "control-plane"}}));
            }),
        ),
        (
            "a swapped claim",
            Box::new(|pod: &mut Value| {
                pod["volumes"][0]["persistentVolumeClaim"]["claimName"] =
                    json!("tahiti-ws-ffffffffffffffffffffffffffffffff");
            }),
        ),
        (
            "a read-only claim",
            Box::new(|pod: &mut Value| {
                pod["volumes"][0]["persistentVolumeClaim"]["readOnly"] = json!(true);
            }),
        ),
        (
            "an ephemeral workspace under a claim label",
            Box::new(|pod: &mut Value| {
                pod["volumes"][0] = json!({"name": "workspace", "emptyDir": {}});
            }),
        ),
        (
            "a missing workspace",
            Box::new(|pod: &mut Value| {
                pod["volumes"].as_array_mut().expect("volumes").remove(0);
            }),
        ),
        (
            "a projected volume as tmp",
            Box::new(|pod: &mut Value| {
                pod["volumes"][1] = json!({"name": "tmp", "projected": {"sources": []}});
            }),
        ),
    ];
    for (case, tamper) in tampers {
        let api = Arc::new(FakeApi::default());
        let driver = driver_for(api.clone());
        let cancellation = CancellationToken::new();
        driver
            .create_leased_with_workspace(
                &authorization(),
                &spec("registry.test/workload@sha256:111"),
                "lease-1",
                &mount(claim),
                &cancellation,
            )
            .await
            .expect("create");
        let name = api.only_name();
        api.mark_ready(&name);
        api.edit_pod(&name, &*tamper);
        let error = driver
            .status(&authorization(), &target(), &cancellation)
            .await
            .expect_err(case);
        assert_eq!(error.code(), DriverErrorCode::Internal, "{case}");
    }

    // An ephemeral sandbox labelled with a claim is refused too.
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
    api.set_label(&name, "tahiti.dev/workspace-claim", claim);
    assert_eq!(
        driver
            .status(&authorization(), &target(), &cancellation)
            .await
            .expect_err("labelled ephemeral sandbox")
            .code(),
        DriverErrorCode::Internal
    );
}

#[test]
fn workspace_mounts_name_only_dns_labels() {
    for claim in [
        "",
        "Tahiti-Ws",
        "-tahiti",
        "tahiti-",
        "tahiti_ws",
        "a.b",
        &"a".repeat(64),
    ] {
        assert!(WorkspaceMount::new(claim).is_err(), "{claim:?}");
    }
    assert_eq!(mount("tahiti-ws-1").claim(), "tahiti-ws-1");
    assert_eq!(
        format!("{:?}", mount("tahiti-ws-1")),
        "WorkspaceMount { redacted: true }"
    );
}

/// Records the bundle Secrets a driver writes; it has no read, like the
/// service's own permissions.
#[derive(Default)]
pub(crate) struct FakeSecrets {
    secrets: Mutex<BTreeMap<String, Value>>,
    fail: std::sync::atomic::AtomicBool,
}

impl FakeSecrets {
    fn secret(&self, name: &str) -> Option<Value> {
        self.secrets.lock().expect("secrets").get(name).cloned()
    }

    fn names(&self) -> Vec<String> {
        self.secrets
            .lock()
            .expect("secrets")
            .keys()
            .cloned()
            .collect()
    }

    fn fail(&self) {
        self.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl SecretApi for FakeSecrets {
    fn put(&self, manifest: Value) -> ApiFuture<'_, ()> {
        Box::pin(async move {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(ApiError::Failed);
            }
            let name = manifest["metadata"]["name"]
                .as_str()
                .expect("secret name")
                .to_owned();
            self.secrets.lock().expect("secrets").insert(name, manifest);
            Ok(())
        })
    }

    fn remove<'a>(&'a self, name: &'a str) -> ApiFuture<'a, ()> {
        Box::pin(async move {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(ApiError::Failed);
            }
            self.secrets.lock().expect("secrets").remove(name);
            Ok(())
        })
    }
}

const LEASE: &str = "lease_0123456789abcdef0123456789abcdef";
const GUEST_INGRESS_POLICY: &str = "tahiti-guest-ingress";

fn bundle_secret() -> String {
    crate::guest::bundle_secret_for_lease(LEASE)
}

struct GuestRig {
    api: Arc<FakeApi>,
    policies: Arc<FakeApi>,
    secrets: Arc<FakeSecrets>,
    driver: KubernetesSandboxDriver,
}

fn guest_rig() -> GuestRig {
    let api = Arc::new(FakeApi::default());
    let policies = Arc::new(FakeApi::default());
    let secrets = Arc::new(FakeSecrets::default());
    let driver = KubernetesSandboxDriver::with_apis(api.clone(), policies.clone())
        .with_secrets(secrets.clone());
    GuestRig {
        api,
        policies,
        secrets,
        driver,
    }
}

impl GuestRig {
    async fn create(&self) -> String {
        self.driver
            .create_leased(
                &authorization(),
                &spec("registry.test/guest@sha256:111"),
                LEASE,
                &CancellationToken::new(),
            )
            .await
            .expect("create leased");
        self.api.only_name()
    }

    fn mark_ready_at(&self, name: &str, address: &str) {
        self.api.mark_ready(name);
        let mut state = self.api.state.lock().expect("fake lock");
        state.resources.get_mut(name).expect("resource")["status"]["podIPs"] = json!([address]);
    }

    async fn address(&self, lease_id: &str) -> Result<std::net::SocketAddr, DriverErrorCode> {
        self.driver
            .guest_address(
                &authorization(),
                lease_id,
                "sandbox-1",
                &CancellationToken::new(),
            )
            .await
            .map_err(|error| error.code())
    }
}

#[tokio::test]
async fn a_leased_sandbox_runs_its_guest_helper_with_only_its_own_bundle() {
    let rig = guest_rig();
    let name = rig.create().await;
    let pod = rig.api.resource(&name)["spec"]["podTemplate"]["spec"].clone();
    let container = &pod["containers"][0];
    assert_eq!(
        container["command"],
        json!([
            "/usr/local/bin/tahiti-guest",
            "--bundle",
            "/run/tahiti/guest/bundle.json",
            "--workspace",
            "/workspace",
            "--listen",
            "0.0.0.0:7443"
        ])
    );
    assert!(container.get("args").is_none());
    assert_eq!(
        container["ports"],
        json!([{"name": "guest", "containerPort": 7443, "protocol": "TCP"}])
    );
    assert_eq!(
        container["volumeMounts"][2],
        json!({"name": "guest-bundle", "mountPath": "/run/tahiti/guest", "readOnly": true})
    );
    assert_eq!(
        pod["volumes"][2],
        json!({"name": "guest-bundle", "secret": {
            "secretName": bundle_secret(),
            "defaultMode": 0o400,
            "items": [
                {"key": "bundle.json", "path": "bundle.json"},
                {"key": "interception-ca.pem", "path": "interception-ca.pem"},
            ],
        }})
    );
    // The guest keeps every other control: no token, read-only root, its
    // own user and group, which own the bundle through the fsGroup.
    assert_eq!(pod["automountServiceAccountToken"], false);
    assert_eq!(container["securityContext"]["readOnlyRootFilesystem"], true);
    assert_eq!(pod["securityContext"]["runAsUser"], 65532);
    assert_eq!(pod["securityContext"]["runAsGroup"], 65532);
    assert_eq!(pod["securityContext"]["fsGroup"], 65532);

    // An unleased sandbox has no lease to bind a guest to: it runs its image
    // unchanged and mounts no bundle.
    let unleased =
        render_sandbox(&authorization(), &spec("registry.test/guest@sha256:111")).expect("render");
    let unleased = &unleased["spec"]["podTemplate"]["spec"];
    assert!(unleased["containers"][0].get("command").is_none());
    assert!(unleased["containers"][0].get("ports").is_none());
    assert_eq!(unleased["volumes"].as_array().map(Vec::len), Some(2));
}

#[tokio::test]
async fn a_sandbox_whose_guest_was_changed_is_never_reported_or_reached() {
    let tampers: [(&str, PodEdit); 8] = [
        (
            "another command",
            Box::new(|pod| pod["containers"][0]["command"] = json!(["/bin/sh"])),
        ),
        (
            "added arguments",
            Box::new(|pod| pod["containers"][0]["args"] = json!(["--listen", "0.0.0.0:1"])),
        ),
        (
            "no command",
            Box::new(|pod| {
                pod["containers"][0]
                    .as_object_mut()
                    .expect("container")
                    .remove("command");
            }),
        ),
        (
            "another port",
            Box::new(|pod| {
                pod["containers"][0]["ports"] =
                    json!([{"name": "guest", "containerPort": 22, "protocol": "TCP"}]);
            }),
        ),
        (
            "a writable bundle",
            Box::new(|pod| pod["containers"][0]["volumeMounts"][2]["readOnly"] = json!(false)),
        ),
        (
            "another lease's bundle",
            Box::new(|pod| {
                pod["volumes"][2]["secret"]["secretName"] =
                    json!("tahiti-guest-ffffffffffffffffffffffffffffffff");
            }),
        ),
        (
            "a group-writable bundle",
            Box::new(|pod| pod["volumes"][2]["secret"]["defaultMode"] = json!(0o660)),
        ),
        (
            "no bundle",
            Box::new(|pod| {
                pod["volumes"].as_array_mut().expect("volumes").pop();
                pod["containers"][0]["volumeMounts"]
                    .as_array_mut()
                    .expect("mounts")
                    .pop();
            }),
        ),
    ];
    for (tamper, edit) in tampers {
        let rig = guest_rig();
        let name = rig.create().await;
        rig.mark_ready_at(&name, "10.244.1.7");
        rig.api.edit_pod(&name, &*edit);
        assert_eq!(
            rig.address(LEASE).await,
            Err(DriverErrorCode::Internal),
            "{tamper}"
        );
        rig.driver
            .status(&authorization(), &target(), &CancellationToken::new())
            .await
            .expect_err(tamper);
    }
}

#[tokio::test]
async fn the_guest_is_reached_only_at_its_ready_sandbox_address() {
    let rig = guest_rig();
    let name = rig.create().await;
    assert_eq!(
        rig.address(LEASE).await,
        Err(DriverErrorCode::Internal),
        "a pending sandbox has no guest yet"
    );
    rig.api.mark_ready(&name);
    assert_eq!(
        rig.address(LEASE).await,
        Err(DriverErrorCode::Internal),
        "a ready sandbox that reports no address"
    );
    rig.mark_ready_at(&name, "10.244.1.7");
    assert_eq!(
        rig.address(LEASE).await,
        Ok("10.244.1.7:7443".parse().expect("address"))
    );
    assert_eq!(
        rig.address("lease_ffffffffffffffffffffffffffffffff").await,
        Err(DriverErrorCode::NotFound),
        "another lease of the same sandbox ID"
    );
    rig.mark_ready_at(&name, "not-an-address");
    assert_eq!(rig.address(LEASE).await, Err(DriverErrorCode::Internal));

    // A weakened guest ingress policy is never trusted to reach a guest.
    rig.mark_ready_at(&name, "10.244.1.7");
    let mut broad = rig.policies.resource(GUEST_INGRESS_POLICY);
    broad["spec"]["ingress"][0]["from"] = json!([{}]);
    rig.policies.insert(GUEST_INGRESS_POLICY, broad);
    assert_eq!(rig.address(LEASE).await, Err(DriverErrorCode::Internal));
}

#[test]
fn guest_ingress_admits_only_the_service_pods_to_the_guest_port() {
    let policy = crate::guest::render_guest_ingress_policy("tahiti-system");
    assert_eq!(policy["metadata"]["name"], GUEST_INGRESS_POLICY);
    assert_eq!(
        policy["spec"],
        json!({
            "podSelector": {"matchLabels": {"app.kubernetes.io/managed-by": "tahiti"}},
            "policyTypes": ["Ingress"],
            "ingress": [{
                "from": [{
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "tahiti-system"}},
                    "podSelector": {"matchLabels": {"app.kubernetes.io/name": "tahiti"}},
                }],
                "ports": [{"protocol": "TCP", "port": 7443}],
            }],
        })
    );
    // The deny-all isolation policy still has no rules at all.
    assert!(crate::manifest::is_isolating(&render_isolation_policy()));
}

#[tokio::test]
async fn sandboxes_are_created_only_while_guest_ingress_admits_nothing_more() {
    let weakened: [(&str, PodEdit); 6] = [
        (
            "any source",
            Box::new(|spec| spec["ingress"][0]["from"] = json!([{}])),
        ),
        (
            "any namespace",
            Box::new(|spec| {
                spec["ingress"][0]["from"][0]
                    .as_object_mut()
                    .expect("peer")
                    .remove("namespaceSelector");
            }),
        ),
        (
            "another namespace",
            Box::new(|spec| {
                spec["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"] =
                    json!("default");
            }),
        ),
        (
            "every port",
            Box::new(|spec| {
                spec["ingress"][0]
                    .as_object_mut()
                    .expect("rule")
                    .remove("ports");
            }),
        ),
        (
            "an added egress rule",
            Box::new(|spec| {
                spec["policyTypes"] = json!(["Ingress", "Egress"]);
                spec["egress"] = json!([{}]);
            }),
        ),
        (
            "a second rule",
            Box::new(|spec| {
                spec["ingress"]
                    .as_array_mut()
                    .expect("rules")
                    .push(json!({"ports": [{"protocol": "TCP", "port": 22}]}));
            }),
        ),
    ];
    for (weakening, edit) in weakened {
        let rig = guest_rig();
        let mut policy = crate::guest::render_guest_ingress_policy("tahiti-system");
        edit(&mut policy["spec"]);
        rig.policies.insert(GUEST_INGRESS_POLICY, policy);
        rig.driver.preflight().await.expect_err(weakening);
        rig.driver
            .create_leased(
                &authorization(),
                &spec("registry.test/guest@sha256:111"),
                LEASE,
                &CancellationToken::new(),
            )
            .await
            .expect_err(weakening);
        assert_eq!(rig.api.create_attempts(), 0, "{weakening}");
    }

    // A missing policy is created, exactly.
    let rig = guest_rig();
    rig.driver.preflight().await.expect("preflight");
    assert_eq!(
        rig.policies.resource(GUEST_INGRESS_POLICY)["spec"],
        crate::guest::render_guest_ingress_policy("tahiti-system")["spec"]
    );
}

#[tokio::test]
async fn a_bundle_is_written_rotated_and_withdrawn_only_for_its_lease() {
    let rig = guest_rig();
    let cancellation = CancellationToken::new();
    rig.driver
        .deliver_guest_bundle(
            &authorization(),
            LEASE,
            "sandbox-1",
            b"{\"first\":1}",
            &cancellation,
        )
        .await
        .expect("deliver");
    let secret = rig.secrets.secret(&bundle_secret()).expect("bundle secret");
    assert_eq!(secret["kind"], "Secret");
    assert_eq!(secret["type"], "Opaque");
    // Without egress, the interception authority's file is empty.
    assert_eq!(
        secret["data"],
        json!({"bundle.json": "eyJmaXJzdCI6MX0=", "interception-ca.pem": ""})
    );
    assert_eq!(secret["metadata"]["labels"][LEASE_LABEL], LEASE);
    assert_eq!(secret["metadata"]["labels"][TENANT_LABEL], "tenant-a");
    assert_eq!(
        secret["metadata"]["labels"]["tahiti.dev/sandbox"],
        "sandbox-1"
    );

    // A rotation rewrites the one Secret.
    rig.driver
        .deliver_guest_bundle(
            &authorization(),
            LEASE,
            "sandbox-1",
            b"{\"second\":2}",
            &cancellation,
        )
        .await
        .expect("rotate");
    assert_eq!(rig.secrets.names(), vec![bundle_secret()]);
    assert_eq!(
        rig.secrets.secret(&bundle_secret()).expect("secret")["data"],
        json!({"bundle.json": "eyJzZWNvbmQiOjJ9", "interception-ca.pem": ""})
    );

    for bad in [Vec::new(), vec![b'x'; crate::MAX_GUEST_BUNDLE_BYTES + 1]] {
        let error = rig
            .driver
            .deliver_guest_bundle(&authorization(), LEASE, "sandbox-1", &bad, &cancellation)
            .await
            .expect_err("empty or oversized");
        assert_eq!(error.code(), DriverErrorCode::InvalidRequest);
    }
    let error = rig
        .driver
        .deliver_guest_bundle(&authorization(), "", "sandbox-1", b"{}", &cancellation)
        .await
        .expect_err("no lease");
    assert_eq!(error.code(), DriverErrorCode::InvalidRequest);

    // Withdrawal removes it, and is idempotent.
    let target = ReconcileTarget::new(
        ProtocolVersion::current(),
        "tenant-a",
        "workspace-a",
        "run-a",
        LEASE,
        "sandbox-1",
    )
    .expect("target");
    for _attempt in 0..2 {
        rig.driver
            .withdraw_guest_bundle(&target, &cancellation)
            .await
            .expect("withdraw");
    }
    assert_eq!(rig.secrets.names(), Vec::<String>::new());

    rig.secrets.fail();
    let error = rig
        .driver
        .deliver_guest_bundle(&authorization(), LEASE, "sandbox-1", b"{}", &cancellation)
        .await
        .expect_err("an unavailable API");
    assert_eq!(error.code(), DriverErrorCode::Internal);
    rig.driver
        .withdraw_guest_bundle(&target, &cancellation)
        .await
        .expect_err("an unavailable API");
}

#[test]
fn the_manager_namespace_is_configurable_but_never_the_sandbox_namespace() {
    let config = KubernetesDriverConfig::new("tahiti-sandboxes").expect("config");
    assert_eq!(config.manager_namespace(), "tahiti-system");
    let moved = config
        .clone()
        .with_manager_namespace("tahiti-control")
        .expect("another namespace");
    assert_eq!(moved.manager_namespace(), "tahiti-control");
    for invalid in ["tahiti-sandboxes", "", "Upper"] {
        let error = config
            .clone()
            .with_manager_namespace(invalid)
            .expect_err("invalid manager namespace");
        assert_eq!(error.code(), DriverErrorCode::InvalidRequest);
    }
}

const GUEST_EGRESS_POLICY: &str = "tahiti-guest-egress";

fn egress_rig() -> GuestRig {
    let mut rig = guest_rig();
    rig.driver = rig.driver.with_guest_egress_port(8444);
    rig
}

#[tokio::test]
async fn sandboxes_are_created_only_while_guest_egress_reaches_only_the_proxy() {
    // Without a proxy port, no egress policy exists at all.
    let rig = guest_rig();
    rig.driver.preflight().await.expect("preflight");
    assert!(!rig.policies.contains(GUEST_EGRESS_POLICY));

    // With one, a missing policy is created, exactly.
    let rig = egress_rig();
    rig.driver.preflight().await.expect("preflight");
    let policy = crate::guest::render_guest_egress_policy("tahiti-system", 8444);
    assert_eq!(policy["metadata"]["name"], GUEST_EGRESS_POLICY);
    assert_eq!(
        policy["spec"],
        json!({
            "podSelector": {"matchLabels": {"app.kubernetes.io/managed-by": "tahiti"}},
            "policyTypes": ["Egress"],
            "egress": [{
                "to": [{
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "tahiti-system"}},
                    "podSelector": {"matchLabels": {"app.kubernetes.io/name": "tahiti"}},
                }],
                "ports": [{"protocol": "TCP", "port": 8444}],
            }],
        })
    );
    assert_eq!(
        rig.policies.resource(GUEST_EGRESS_POLICY)["spec"],
        policy["spec"]
    );
    rig.create().await;

    let weakened: [(&str, PodEdit); 5] = [
        (
            "any destination",
            Box::new(|spec| spec["egress"][0]["to"] = json!([{}])),
        ),
        (
            "another namespace",
            Box::new(|spec| {
                spec["egress"][0]["to"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"] =
                    json!("default");
            }),
        ),
        (
            "every port",
            Box::new(|spec| {
                spec["egress"][0]
                    .as_object_mut()
                    .expect("rule")
                    .remove("ports");
            }),
        ),
        (
            "an added ingress rule",
            Box::new(|spec| {
                spec["policyTypes"] = json!(["Egress", "Ingress"]);
                spec["ingress"] = json!([{}]);
            }),
        ),
        (
            "a second rule",
            Box::new(|spec| {
                spec["egress"]
                    .as_array_mut()
                    .expect("rules")
                    .push(json!({"ports": [{"protocol": "UDP", "port": 53}]}));
            }),
        ),
    ];
    for (weakening, edit) in weakened {
        let rig = egress_rig();
        let mut policy = crate::guest::render_guest_egress_policy("tahiti-system", 8444);
        edit(&mut policy["spec"]);
        rig.policies.insert(GUEST_EGRESS_POLICY, policy.clone());
        rig.driver.preflight().await.expect_err(weakening);
        rig.driver
            .create_leased(
                &authorization(),
                &spec("registry.test/guest@sha256:111"),
                LEASE,
                &CancellationToken::new(),
            )
            .await
            .expect_err(weakening);
        assert_eq!(rig.api.create_attempts(), 0, "{weakening}");
        assert_eq!(
            rig.policies.resource(GUEST_EGRESS_POLICY)["spec"],
            policy["spec"],
            "a weakened policy is never repaired: {weakening}"
        );
    }
}

#[tokio::test]
async fn a_granted_guests_interception_authority_is_mounted_beside_its_bundle() {
    let rig = guest_rig();
    let cancellation = CancellationToken::new();
    // With egress, the authority's certificate is mounted beside the bundle.
    rig.driver
        .deliver_guest_credentials(
            &authorization(),
            LEASE,
            "sandbox-1",
            b"{\"third\":3}",
            Some(b"-----BEGIN CERTIFICATE-----"),
            &cancellation,
        )
        .await
        .expect("deliver with egress");
    assert_eq!(
        rig.secrets.secret(&bundle_secret()).expect("secret")["data"]["interception-ca.pem"],
        "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t"
    );
    let error = rig
        .driver
        .deliver_guest_credentials(
            &authorization(),
            LEASE,
            "sandbox-1",
            b"{}",
            Some(&vec![
                b'x';
                crate::guest::MAX_INTERCEPTION_AUTHORITY_BYTES + 1
            ]),
            &cancellation,
        )
        .await
        .expect_err("an oversized authority");
    assert_eq!(error.code(), DriverErrorCode::InvalidRequest);
}

#[tokio::test]
async fn ml_dsa_sized_bundle_and_interception_authority_pass_while_oversized_fail_closed() {
    const K8S_SECRET_LIMIT_BYTES: usize = 1_048_576;
    const {
        assert!(
            crate::MAX_GUEST_BUNDLE_BYTES >= 65_536,
            "MAX_GUEST_BUNDLE_BYTES must be >= 65_536 for ML-DSA readiness"
        );
        assert!(
            crate::guest::MAX_INTERCEPTION_AUTHORITY_BYTES >= 16_384,
            "MAX_INTERCEPTION_AUTHORITY_BYTES must be >= 16_384 for ML-DSA-87 CA certs"
        );
    }

    let rig = guest_rig();
    let cancellation = CancellationToken::new();
    let ml_dsa_bundle = vec![b'a'; 42_000];
    let ml_dsa_authority = vec![b'b'; 10_240];
    rig.driver
        .deliver_guest_credentials(
            &authorization(),
            LEASE,
            "sandbox-1",
            &ml_dsa_bundle,
            Some(&ml_dsa_authority),
            &cancellation,
        )
        .await
        .expect("42 KiB bundle + 10 KiB authority must be accepted");

    let secret = rig.secrets.secret(&bundle_secret()).expect("secret");
    let encoded_secret = serde_json::to_vec(&secret).expect("serialize secret");
    assert!(
        encoded_secret.len() < K8S_SECRET_LIMIT_BYTES,
        "rendered Secret ({} bytes) must remain well under Kubernetes 1 MiB limit",
        encoded_secret.len()
    );

    let oversized_bundle = vec![b'a'; crate::MAX_GUEST_BUNDLE_BYTES + 1];
    assert_eq!(
        rig.driver
            .deliver_guest_credentials(
                &authorization(),
                LEASE,
                "sandbox-1",
                &oversized_bundle,
                Some(&ml_dsa_authority),
                &cancellation,
            )
            .await
            .expect_err("bundle above MAX_GUEST_BUNDLE_BYTES must fail closed")
            .code(),
        DriverErrorCode::InvalidRequest
    );

    let oversized_authority = vec![b'b'; crate::guest::MAX_INTERCEPTION_AUTHORITY_BYTES + 1];
    assert_eq!(
        rig.driver
            .deliver_guest_credentials(
                &authorization(),
                LEASE,
                "sandbox-1",
                &ml_dsa_bundle,
                Some(&oversized_authority),
                &cancellation,
            )
            .await
            .expect_err("authority above MAX_INTERCEPTION_AUTHORITY_BYTES must fail closed")
            .code(),
        DriverErrorCode::InvalidRequest
    );
}

/// The admission policy (ADR-060) is tested against the driver's own
/// manifests, kept in `tests/admission/fixtures`, so the policy and the
/// templates cannot drift apart. `TAHITI_UPDATE_ADMISSION_FIXTURES=1`
/// rewrites them.
#[test]
fn the_admission_fixtures_are_the_drivers_own_manifests() {
    let image = format!("registry.test/workload@sha256:{}", "1".repeat(64));
    let leased = |workspace: Option<&WorkspaceMount>| {
        crate::manifest::render_leased_sandbox(
            &authorization(),
            &spec(&image),
            LEASE,
            workspace,
            RuntimeProfile::Production,
        )
        .expect("leased sandbox")
    };
    let fixtures = [
        ("sandbox-ephemeral.json", leased(None)),
        (
            "sandbox-claim.json",
            leased(Some(&mount("tahiti-ws-0123456789abcdef0123456789abcdef"))),
        ),
        ("networkpolicy-isolation.json", render_isolation_policy()),
        (
            "networkpolicy-guest-ingress.json",
            crate::guest::render_guest_ingress_policy(crate::config::DEFAULT_MANAGER_NAMESPACE),
        ),
        (
            "networkpolicy-guest-egress.json",
            crate::guest::render_guest_egress_policy(
                crate::config::DEFAULT_MANAGER_NAMESPACE,
                8444,
            ),
        ),
    ];
    let directory =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/admission/fixtures");
    for (name, manifest) in fixtures {
        let rendered = format!(
            "{}\n",
            serde_json::to_string_pretty(&manifest).expect("json")
        );
        let path = directory.join(name);
        if std::env::var_os("TAHITI_UPDATE_ADMISSION_FIXTURES").is_some() {
            std::fs::create_dir_all(&directory).expect("fixture directory");
            std::fs::write(&path, &rendered).expect("fixture written");
        }
        let kept = std::fs::read_to_string(&path).unwrap_or_default();
        assert_eq!(
            kept, rendered,
            "{name} differs from the driver's manifest; rerun with TAHITI_UPDATE_ADMISSION_FIXTURES=1"
        );
    }
}
