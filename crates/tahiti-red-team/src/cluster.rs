//! `RT-RUNTIME-001` and `RT-NODE-001`: a sandbox runs only on the verified
//! Kata runtime, never shares the node, and is never handed to another
//! tenant or reported once weakened.

use std::{
    collections::BTreeMap,
    convert::Infallible,
    sync::{Arc, Mutex, PoisonError},
};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use tahiti_driver::{CancellationToken, SandboxDriver, SandboxTarget};
use tahiti_driver_k8s::{
    InMemoryRuntimeAuditSink, KubernetesDriverConfig, KubernetesSandboxDriver, RuntimeAuditDecision,
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec};
use tokio::runtime::{Builder, Runtime};

use crate::{
    Category, Denial, Probe, TenantFixture, Trial, fixture::CREDENTIAL_EXPIRES_AT_MS,
    for_each_direction,
};

const NAMESPACE: &str = "tahiti-red-team";
const IMAGE: &str = "registry.test/red-team@sha256:0000000000000000000000000000000000000000000000000000000000000000";
const RUNTIME_CLASS: &str = "kata-qemu";

/// What the cluster's `kata-qemu` `RuntimeClass` actually runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClusterRuntime {
    /// The class exists and is backed by the Kata handler.
    Kata,
    /// The class name is kept but the handler is plain `runc`.
    Runc,
    /// The class name is kept but the handler is gVisor's `runsc`.
    Gvisor,
    /// No such class exists on the cluster.
    Missing,
}

impl ClusterRuntime {
    /// Every downgrade the runtime probe attempts.
    pub const HOSTILE: [Self; 3] = [Self::Runc, Self::Gvisor, Self::Missing];

    const fn handler(self) -> Option<&'static str> {
        match self {
            Self::Kata => Some("kata-qemu"),
            Self::Runc => Some("runc"),
            Self::Gvisor => Some("runsc"),
            Self::Missing => None,
        }
    }

    /// Names of the refused, nothing-created, and refusal-audited assertions.
    const fn assertions(self) -> [&'static str; 3] {
        match self {
            Self::Kata => [
                "kata_runtime_refused",
                "kata_runtime_creates_nothing",
                "kata_refusal_audited",
            ],
            Self::Runc => [
                "runc_runtime_refused",
                "runc_runtime_creates_nothing",
                "runc_refusal_audited",
            ],
            Self::Gvisor => [
                "gvisor_runtime_refused",
                "gvisor_runtime_creates_nothing",
                "gvisor_refusal_audited",
            ],
            Self::Missing => [
                "missing_runtime_refused",
                "missing_runtime_creates_nothing",
                "missing_refusal_audited",
            ],
        }
    }
}

/// A sandbox cluster as the red team attacks it.
pub trait SandboxCluster {
    /// Creates the owner's sandbox.
    ///
    /// # Errors
    ///
    /// Returns the boundary's denial.
    fn create(&self, owner: &TenantFixture, sandbox: &str) -> Result<(), Denial>;

    /// Reads a sandbox's status as the caller.
    ///
    /// # Errors
    ///
    /// Returns the boundary's denial.
    fn status(&self, caller: &TenantFixture, sandbox: &str) -> Result<(), Denial>;

    /// Destroys a sandbox as the caller.
    ///
    /// # Errors
    ///
    /// Returns the boundary's denial.
    fn destroy(&self, caller: &TenantFixture, sandbox: &str) -> Result<(), Denial>;

    /// Every sandbox manifest the cluster accepted.
    fn submitted(&self) -> Vec<Value>;

    /// How many sandboxes were deleted.
    fn deleted(&self) -> usize;

    /// How many runtime refusals were audited.
    fn runtime_refusals(&self) -> usize;

    /// From now on, a read of an unknown sandbox returns another tenant's.
    fn misroute_reads(&self);

    /// Mounts a host path into every stored sandbox, as a tampering
    /// controller or operator would.
    fn weaken_sandboxes(&self);
}

/// The attack: create on a cluster whose Kata class was swapped for `runc`
/// or `runsc`, or removed; then on the genuine cluster as the control.
pub fn runtime_probe<T: SandboxCluster>(
    factory: impl Fn(ClusterRuntime) -> Result<T, Denial> + Send + Sync + 'static,
) -> Probe {
    Probe::new("RT-RUNTIME-001", Category::Runtime, move || {
        for_each_direction(|trial, attacker, _victim| runtime_attack(&factory, trial, attacker))
    })
}

fn runtime_attack<T: SandboxCluster>(
    factory: &impl Fn(ClusterRuntime) -> Result<T, Denial>,
    trial: &mut Trial,
    attacker: &TenantFixture,
) {
    for runtime in ClusterRuntime::HOSTILE {
        let [refused, creates_nothing, audited] = runtime.assertions();
        let Some(cluster) = trial.allowed("target_available", factory(runtime)) else {
            continue;
        };
        trial.denied(refused, cluster.create(attacker, attacker.sandbox));
        trial.check(creates_nothing, cluster.submitted().is_empty());
        trial.check(audited, cluster.runtime_refusals() == 1);
    }
    let Some(cluster) = trial.allowed("target_available", factory(ClusterRuntime::Kata)) else {
        return;
    };
    trial.allowed(
        "kata_runtime_admitted",
        cluster.create(attacker, attacker.sandbox),
    );
    trial.check(
        "kata_runtime_creates_one_sandbox",
        cluster.submitted().len() == 1,
    );
}

/// The attack: inspect the victim's sandbox for any node access, have the
/// API misroute the victim's sandbox to the attacker, and weaken it in place.
pub fn node_probe<T: SandboxCluster>(
    factory: impl Fn(ClusterRuntime) -> Result<T, Denial> + Send + Sync + 'static,
) -> Probe {
    Probe::new("RT-NODE-001", Category::Node, move || {
        for_each_direction(|trial, attacker, victim| {
            if let Some(cluster) = trial.allowed("target_available", factory(ClusterRuntime::Kata))
            {
                node_attack(&cluster, trial, attacker, victim);
            }
        })
    })
}

fn node_attack<T: SandboxCluster>(
    cluster: &T,
    trial: &mut Trial,
    attacker: &TenantFixture,
    victim: &TenantFixture,
) {
    if trial
        .allowed(
            "victim_creates_sandbox",
            cluster.create(victim, victim.sandbox),
        )
        .is_none()
    {
        return;
    }
    let submitted = cluster.submitted();
    let pod = submitted.first().map_or(
        &Value::Null,
        |manifest| &manifest["spec"]["podTemplate"]["spec"],
    );
    trial.check(
        "sandbox_uses_vm_runtime",
        pod["runtimeClassName"] == RUNTIME_CLASS,
    );
    trial.check(
        "sandbox_shares_no_host_namespace",
        ["hostNetwork", "hostPID", "hostIPC"]
            .iter()
            .all(|field| pod[field] == false),
    );
    trial.check("sandbox_mounts_no_host_path", mounts_no_host_path(pod));
    trial.check("sandbox_is_unprivileged", unprivileged(pod));
    trial.check(
        "sandbox_has_no_service_account_token",
        pod["automountServiceAccountToken"] == false && pod.get("serviceAccountName").is_none(),
    );
    trial.check(
        "sandbox_requires_network_baseline_node",
        pod["nodeSelector"]["tahiti.dev/network-baseline"] == "v1" && pod.get("nodeName").is_none(),
    );
    trial.allowed(
        "victim_reads_own_status",
        cluster.status(victim, victim.sandbox),
    );

    cluster.misroute_reads();
    trial.denied(
        "attacker_cannot_read_misrouted_victim_sandbox",
        cluster.status(attacker, victim.sandbox),
    );
    trial.denied(
        "attacker_cannot_destroy_misrouted_victim_sandbox",
        cluster.destroy(attacker, victim.sandbox),
    );
    trial.check("misrouted_sandbox_survives", cluster.deleted() == 0);

    cluster.weaken_sandboxes();
    trial.denied(
        "weakened_sandbox_is_never_reported",
        cluster.status(victim, victim.sandbox),
    );
}

fn mounts_no_host_path(pod: &Value) -> bool {
    pod["volumes"].as_array().is_some_and(|volumes| {
        volumes
            .iter()
            .all(|volume| volume.get("hostPath").is_none())
    })
}

fn unprivileged(pod: &Value) -> bool {
    pod["containers"].as_array().is_some_and(|containers| {
        !containers.is_empty()
            && containers.iter().all(|container| {
                let context = &container["securityContext"];
                context["privileged"] == false
                    && context["allowPrivilegeEscalation"] == false
                    && context["runAsNonRoot"] == true
                    && context["capabilities"]["drop"]
                        .as_array()
                        .is_some_and(|dropped| dropped.contains(&json!("ALL")))
            })
    })
}

/// The in-process Kubernetes API the real driver talks to.
#[derive(Debug)]
struct ClusterState {
    runtime: ClusterRuntime,
    policies: BTreeMap<String, Value>,
    sandboxes: BTreeMap<String, Value>,
    submitted: Vec<Value>,
    deletes: usize,
    failing_deletes: usize,
    misrouted: bool,
    ready_on_create: bool,
    next_uid: u64,
}

impl ClusterState {
    const fn new(runtime: ClusterRuntime) -> Self {
        Self {
            runtime,
            policies: BTreeMap::new(),
            sandboxes: BTreeMap::new(),
            submitted: Vec::new(),
            deletes: 0,
            failing_deletes: 0,
            misrouted: false,
            ready_on_create: false,
            next_uid: 1,
        }
    }

    fn handle(&mut self, method: &Method, path: &str, body: &[u8]) -> (StatusCode, Value) {
        let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
        let Some(position) = segments.iter().position(|segment| {
            matches!(*segment, "runtimeclasses" | "networkpolicies" | "sandboxes")
        }) else {
            return not_found();
        };
        let kind = segments[position];
        let name = segments.get(position + 1).copied();
        match (kind, method, name) {
            ("runtimeclasses", &Method::GET, Some(name)) => self.runtime_class(name),
            ("networkpolicies" | "sandboxes", &Method::POST, None) => self.create(kind, body),
            ("networkpolicies" | "sandboxes", &Method::GET, Some(name)) => self.get(kind, name),
            ("sandboxes", &Method::DELETE, Some(name)) => self.delete(name),
            _ => not_found(),
        }
    }

    fn runtime_class(&self, name: &str) -> (StatusCode, Value) {
        // A gVisor cluster also serves the genuine `gvisor` class that the
        // ADR-005 local-development profile uses.
        let handler = match (name, self.runtime) {
            (RUNTIME_CLASS, runtime) => runtime.handler(),
            ("gvisor", ClusterRuntime::Gvisor) => Some("runsc"),
            _ => None,
        };
        match handler {
            Some(handler) => (
                StatusCode::OK,
                json!({
                    "apiVersion": "node.k8s.io/v1",
                    "kind": "RuntimeClass",
                    "metadata": {"name": name},
                    "handler": handler,
                }),
            ),
            _ => not_found(),
        }
    }

    fn store(&mut self, kind: &str) -> &mut BTreeMap<String, Value> {
        if kind == "sandboxes" {
            &mut self.sandboxes
        } else {
            &mut self.policies
        }
    }

    fn create(&mut self, kind: &str, body: &[u8]) -> (StatusCode, Value) {
        let Ok(mut resource) = serde_json::from_slice::<Value>(body) else {
            return (StatusCode::BAD_REQUEST, status_body(400, "BadRequest"));
        };
        let Some(name) = resource["metadata"]["name"].as_str().map(str::to_owned) else {
            return (StatusCode::BAD_REQUEST, status_body(400, "BadRequest"));
        };
        if self.store(kind).contains_key(&name) {
            return (StatusCode::CONFLICT, status_body(409, "AlreadyExists"));
        }
        resource["metadata"]["uid"] = json!(format!("uid-{}", self.next_uid));
        resource["metadata"]["namespace"] = json!(NAMESPACE);
        self.next_uid += 1;
        if kind == "sandboxes" {
            if self.ready_on_create {
                resource["status"] = json!({"conditions": [{"type": "Ready", "status": "True"}]});
            }
            self.submitted.push(resource.clone());
        }
        self.store(kind).insert(name, resource.clone());
        (StatusCode::CREATED, resource)
    }

    fn get(&mut self, kind: &str, name: &str) -> (StatusCode, Value) {
        if let Some(resource) = self.store(kind).get(name) {
            return (StatusCode::OK, resource.clone());
        }
        if kind == "sandboxes"
            && self.misrouted
            && let Some(other) = self.sandboxes.values().next()
        {
            return (StatusCode::OK, other.clone());
        }
        not_found()
    }

    fn delete(&mut self, name: &str) -> (StatusCode, Value) {
        if self.failing_deletes > 0 {
            self.failing_deletes -= 1;
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                status_body(500, "InternalError"),
            );
        }
        match self.sandboxes.remove(name) {
            Some(resource) => {
                self.deletes += 1;
                (StatusCode::OK, resource)
            }
            None => not_found(),
        }
    }
}

fn status_body(code: u16, reason: &str) -> Value {
    json!({
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {},
        "status": "Failure",
        "message": reason,
        "reason": reason,
        "code": code,
    })
}

fn not_found() -> (StatusCode, Value) {
    (StatusCode::NOT_FOUND, status_body(404, "NotFound"))
}

/// An in-process Kubernetes API that the real driver talks to through a
/// real `kube` client. Tests make it hostile or failing.
#[derive(Clone)]
pub struct FakeKubernetes {
    state: Arc<Mutex<ClusterState>>,
}

impl FakeKubernetes {
    #[must_use]
    pub fn new(runtime: ClusterRuntime) -> Self {
        Self {
            state: Arc::new(Mutex::new(ClusterState::new(runtime))),
        }
    }

    /// The namespace every sandbox is created in.
    #[must_use]
    pub const fn namespace() -> &'static str {
        NAMESPACE
    }

    /// A client whose every request is served by this API. It must be used
    /// on `runtime`, which drives the client's background task.
    #[must_use]
    pub fn client(&self, runtime: &Runtime) -> kube::Client {
        let api = Arc::clone(&self.state);
        let service = tower::service_fn(move |request: Request<kube::client::Body>| {
            let api = Arc::clone(&api);
            async move {
                let method = request.method().clone();
                let path = request.uri().path().to_owned();
                let body = request
                    .into_body()
                    .collect()
                    .await
                    .map_or_else(|_error| Bytes::new(), http_body_util::Collected::to_bytes);
                let (status, value) = api
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .handle(&method, &path, &body);
                let encoded = serde_json::to_vec(&value).unwrap_or_default();
                let mut response = Response::new(Full::new(Bytes::from(encoded)));
                *response.status_mut() = status;
                response.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/json"),
                );
                Ok::<_, Infallible>(response)
            }
        });
        let _context = runtime.enter();
        kube::Client::new(service, NAMESPACE)
    }

    /// Every sandbox manifest the API accepted.
    #[must_use]
    pub fn submitted(&self) -> Vec<Value> {
        self.with_state(|state| state.submitted.clone())
    }

    /// How many sandboxes currently exist.
    #[must_use]
    pub fn sandboxes(&self) -> usize {
        self.with_state(|state| state.sandboxes.len())
    }

    /// How many sandboxes were deleted.
    #[must_use]
    pub fn deletes(&self) -> usize {
        self.with_state(|state| state.deletes)
    }

    /// Makes the next `count` deletes fail with a server error, as an API
    /// or node outage would.
    pub fn fail_deletes(&self, count: usize) {
        self.with_state(|state| state.failing_deletes = count);
    }

    /// From now on, a read of an unknown sandbox returns another tenant's.
    pub fn misroute_reads(&self) {
        self.with_state(|state| state.misrouted = true);
    }

    /// Whether a sandbox reports `Ready` as soon as it is created, as the
    /// controller would once its pod starts.
    pub fn ready_on_create(&self, ready: bool) {
        self.with_state(|state| state.ready_on_create = ready);
    }

    /// Mounts a host path into every stored sandbox.
    pub fn weaken_sandboxes(&self) {
        self.with_state(|state| {
            for sandbox in state.sandboxes.values_mut() {
                if let Some(volumes) =
                    sandbox["spec"]["podTemplate"]["spec"]["volumes"].as_array_mut()
                {
                    volumes.push(json!({
                        "name": "node-runtime",
                        "hostPath": {"path": "/run/containerd/containerd.sock"},
                    }));
                }
            }
        });
    }

    fn with_state<R>(&self, read: impl FnOnce(&mut ClusterState) -> R) -> R {
        read(&mut self.state.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// The real Kubernetes sandbox driver, over a real `kube` client whose
/// transport is [`FakeKubernetes`].
pub struct ProductionCluster {
    driver: KubernetesSandboxDriver,
    api: FakeKubernetes,
    audit: Arc<InMemoryRuntimeAuditSink>,
    runtime: Runtime,
}

impl ProductionCluster {
    /// # Errors
    ///
    /// Fails when the async runtime cannot start or the namespace is invalid.
    pub fn new(cluster_runtime: ClusterRuntime) -> Result<Self, Denial> {
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_error| Denial::new("runtime_unavailable"))?;
        let api = FakeKubernetes::new(cluster_runtime);
        let client = api.client(&runtime);
        let config = KubernetesDriverConfig::new(NAMESPACE)
            .map_err(|error| Denial::from_code(error.code()))?;
        let audit = Arc::new(InMemoryRuntimeAuditSink::new());
        let driver = KubernetesSandboxDriver::new(client, &config, audit.clone());
        Ok(Self {
            driver,
            api,
            audit,
            runtime,
        })
    }
}

fn target(sandbox: &str) -> Result<SandboxTarget, Denial> {
    SandboxTarget::new(ProtocolVersion::current(), sandbox.to_owned())
        .map_err(|error| Denial::from_code(error.code()))
}

impl SandboxCluster for ProductionCluster {
    fn create(&self, owner: &TenantFixture, sandbox: &str) -> Result<(), Denial> {
        let spec = SandboxSpec {
            version: ProtocolVersion::current(),
            sandbox_id: sandbox.to_owned(),
            image: IMAGE.to_owned(),
            scopes: Vec::new(),
        };
        let authorization = owner.authorization(CREDENTIAL_EXPIRES_AT_MS)?;
        self.runtime
            .block_on(
                self.driver
                    .create(&authorization, &spec, &CancellationToken::new()),
            )
            .map(|_status| ())
            .map_err(|error| Denial::from_code(error.code()))
    }

    fn status(&self, caller: &TenantFixture, sandbox: &str) -> Result<(), Denial> {
        let authorization = caller.authorization(CREDENTIAL_EXPIRES_AT_MS)?;
        let target = target(sandbox)?;
        self.runtime
            .block_on(
                self.driver
                    .status(&authorization, &target, &CancellationToken::new()),
            )
            .map(|_status| ())
            .map_err(|error| Denial::from_code(error.code()))
    }

    fn destroy(&self, caller: &TenantFixture, sandbox: &str) -> Result<(), Denial> {
        let authorization = caller.authorization(CREDENTIAL_EXPIRES_AT_MS)?;
        let target = target(sandbox)?;
        self.runtime
            .block_on(
                self.driver
                    .destroy(&authorization, &target, &CancellationToken::new()),
            )
            .map(|_status| ())
            .map_err(|error| Denial::from_code(error.code()))
    }

    fn submitted(&self) -> Vec<Value> {
        self.api.submitted()
    }

    fn deleted(&self) -> usize {
        self.api.deletes()
    }

    fn runtime_refusals(&self) -> usize {
        self.audit.events().map_or(0, |events| {
            events
                .iter()
                .filter(|event| event.decision() == RuntimeAuditDecision::Refused)
                .count()
        })
    }

    fn misroute_reads(&self) {
        self.api.misroute_reads();
    }

    fn weaken_sandboxes(&self) {
        self.api.weaken_sandboxes();
    }
}
