//! An in-process Kubernetes API for tests and the recovery suite.
//!
//! It holds storage classes, persistent volume claims and the volumes bound
//! to them, and checksum jobs. Like a cluster with the Azure Disk CSI
//! driver:
//! - a claim binds to a new volume when a pod first mounts it, and the
//!   volume carries its storage class's parameters as CSI attributes;
//! - replacing a claim requires its current resource version;
//! - a checksum job's pod reads the claim's disk, a simulated tree, and
//!   reports the [`Tree::checksum`] that [`READER_SCRIPT`](crate::READER_SCRIPT)
//!   computes, unless a pod already mounts the claim.

use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    fmt::Write as _,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tahiti_workspace::WorkspaceVolumeAttachment;

use crate::{
    backend::ATTACHES,
    config::AZURE_DISK_DRIVER,
    record::{ATTACHED_COMPUTE, claim_name},
};

/// The owner, group, and permissions a workload's new files get.
const WORKLOAD_ID: u32 = 65_532;

/// One entry of a simulated disk.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Entry {
    File(Vec<u8>),
    Directory,
    Link(String),
    /// A FIFO, socket, or device.
    Other,
}

/// A simulated disk: entries by path below the root, such as `./a/b`, with
/// their permissions, owner, and group.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Tree(BTreeMap<String, (Entry, u32, u32, u32)>);

impl Tree {
    /// A freshly formatted ext4 disk: only `lost+found`.
    #[must_use]
    pub fn formatted() -> Self {
        let mut tree = Self::default();
        tree.put("./lost+found", Entry::Directory, 0o700, 0, 0);
        tree
    }

    /// Adds or replaces the entry at `path`, with `mode` in octal.
    pub fn put(&mut self, path: &str, entry: Entry, mode: u32, uid: u32, gid: u32) {
        self.0.insert(path.to_owned(), (entry, mode, uid, gid));
    }

    /// Writes a workload file at `path`, creating its directories.
    pub fn write(&mut self, path: &str, bytes: &[u8]) {
        let mut parent = String::from(".");
        let segments: Vec<&str> = path.trim_start_matches("./").split('/').collect();
        for segment in &segments[..segments.len().saturating_sub(1)] {
            parent = format!("{parent}/{segment}");
            self.0.entry(parent.clone()).or_insert((
                Entry::Directory,
                0o755,
                WORKLOAD_ID,
                WORKLOAD_ID,
            ));
        }
        self.put(
            &format!("./{}", segments.join("/")),
            Entry::File(bytes.to_vec()),
            0o644,
            WORKLOAD_ID,
            WORKLOAD_ID,
        );
    }

    /// The digest the reader script computes for this tree.
    #[must_use]
    pub fn checksum(&self) -> String {
        let hex = |bytes: &[u8]| {
            bytes.iter().fold(String::new(), |mut text, byte| {
                let _infallible = write!(text, "{byte:02x}");
                text
            })
        };
        let mut lines = String::new();
        for (path, (entry, mode, uid, gid)) in &self.0 {
            let (kind, size, content) = match entry {
                Entry::File(bytes) => ("f", bytes.len().to_string(), hex(&Sha256::digest(bytes))),
                Entry::Directory => ("d", "-".to_owned(), "-".to_owned()),
                Entry::Link(target) => ("l", "-".to_owned(), hex(target.as_bytes())),
                Entry::Other => ("o", "-".to_owned(), "-".to_owned()),
            };
            let _infallible = writeln!(
                lines,
                "{} {kind} {mode:o} {uid} {gid} {size} {content}",
                hex(path.as_bytes())
            );
        }
        hex(&Sha256::digest(lines.as_bytes()))
    }

    /// A `BusyBox` `sh` script that builds this tree below `/volume`.
    #[must_use]
    pub fn setup_script(&self) -> String {
        let quote = |value: &str| format!("'{}'", value.replace('\'', r"'\''"));
        let mut script = String::from("set -eu\n");
        for (path, (entry, mode, uid, gid)) in &self.0 {
            let target = quote(&format!("/volume/{}", path.trim_start_matches("./")));
            let create = match entry {
                Entry::File(bytes) => {
                    let octal: String = bytes.iter().fold(String::new(), |mut text, byte| {
                        let _infallible = write!(text, "\\{byte:03o}");
                        text
                    });
                    format!("printf '{octal}' > {target}")
                }
                Entry::Directory => format!("mkdir -p {target}"),
                Entry::Link(destination) => format!("ln -s {} {target}", quote(destination)),
                Entry::Other => format!("mkfifo {target}"),
            };
            let _infallible = writeln!(script, "{create}");
            let _infallible = writeln!(script, "chown -h {uid}:{gid} {target}");
            if !matches!(entry, Entry::Link(_)) {
                let _infallible = writeln!(script, "chmod {mode:o} {target}");
            }
        }
        script
    }
}

/// The API a request reaches.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resource {
    StorageClass,
    Volume,
    ClaimRead,
    ClaimWrite,
    Job,
    Pods,
}

/// A way for the fake to answer. It applies to every later request on its
/// resource until [`FakeCluster::recover`].
#[derive(Clone, Debug)]
pub enum ClusterFault {
    /// Requests are answered with this status.
    Status(Resource, u16),
    /// Requests are never answered.
    Stall(Resource),
    /// Requests get `200` with a body that is not the resource.
    Malformed(Resource),
    /// The next this-many claim replacements lose a race: they are refused
    /// `409` after another writer bumps the claim's resource version.
    LoseRaces(usize),
    /// While the next checksum job runs, another backend attaches the
    /// claim, writes, and detaches it again.
    AttachDuringChecksum,
}

/// How the checksum reader ends.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReaderBehavior {
    /// It reports the disk's checksum.
    Checksum,
    /// It exits with this code and no message.
    Exit(i32),
    /// It exits cleanly with this message.
    Message(String),
    /// It writes the disk's checksum, then exits with this code.
    FailAfterChecksum(i32),
}

/// Ways to change a claim or what it depends on, behind the backend's back.
#[derive(Clone, Debug)]
pub enum Tamper {
    /// Sets one of the claim's annotations.
    Annotation(&'static str, String),
    /// Removes one of the claim's annotations.
    RemoveAnnotation(&'static str),
    /// Sets one of the bound volume's CSI attributes.
    VolumeAttribute(&'static str, String),
    /// Sets one of the claim's storage class's parameters.
    StorageClassParameter(&'static str, String),
    /// Sets the claim's storage class's reclaim policy.
    ReclaimPolicy(&'static str),
    /// Sets the claim's access modes.
    AccessModes(Vec<&'static str>),
    /// Deletes the bound volume, as when its disk is gone.
    DeleteVolume,
    /// Binds the claim's volume to another claim.
    VolumeClaimedElsewhere,
    /// Sets the claim's phase, such as `Lost`.
    Phase(&'static str),
    /// Marks the claim as being deleted.
    Deleting,
    /// Changes the disk's content without an attach.
    Content(&'static str, Vec<u8>),
}

#[derive(Default)]
struct State {
    storage_classes: BTreeMap<String, Value>,
    claims: BTreeMap<String, Value>,
    volumes: BTreeMap<String, Value>,
    jobs: BTreeMap<String, Value>,
    pods: BTreeMap<String, Value>,
    trees: BTreeMap<String, Tree>,
    mounted: BTreeSet<String>,
    submitted: Vec<Value>,
    requests: Vec<(Method, String)>,
    fault: Option<ClusterFault>,
    reader: Option<ReaderBehavior>,
    version: u64,
}

impl State {
    fn next_version(&mut self) -> String {
        self.version += 1;
        self.version.to_string()
    }
}

/// The fake cluster API.
#[derive(Clone)]
pub struct FakeCluster {
    namespace: String,
    state: Arc<Mutex<State>>,
}

fn status_body(code: u16, reason: &str) -> Value {
    json!({
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {},
        "status": if code < 300 { "Success" } else { "Failure" },
        "reason": reason,
        "code": code,
    })
}

impl FakeCluster {
    /// An empty cluster whose claims live in `namespace`.
    #[must_use]
    pub fn new(namespace: &str) -> Self {
        Self {
            namespace: namespace.to_owned(),
            state: Arc::new(Mutex::new(State {
                reader: Some(ReaderBehavior::Checksum),
                ..State::default()
            })),
        }
    }

    fn with<R>(&self, work: impl FnOnce(&mut State) -> R) -> R {
        work(&mut self.state.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// A client whose every request this API serves. Await it on the
    /// backend's runtime, as `AzureDiskVolumeBackend::new` does.
    ///
    /// # Errors
    ///
    /// Never fails; the type is the one `AzureDiskVolumeBackend::new` takes.
    pub fn client(
        &self,
    ) -> impl std::future::Future<Output = Result<kube::Client, kube::Error>> + Send + 'static {
        let cluster = self.clone();
        async move {
            let service = tower::service_fn(move |request: Request<kube::client::Body>| {
                let cluster = cluster.clone();
                async move {
                    let method = request.method().clone();
                    let path = request.uri().path().to_owned();
                    let query = request.uri().query().unwrap_or_default().to_owned();
                    let body = request
                        .into_body()
                        .collect()
                        .await
                        .map_or_else(|_error| Bytes::new(), http_body_util::Collected::to_bytes);
                    let (status, value) = cluster.handle(&method, &path, &query, &body).await;
                    let mut response = Response::new(Full::new(Bytes::from(value)));
                    *response.status_mut() = status;
                    response.headers_mut().insert(
                        http::header::CONTENT_TYPE,
                        http::HeaderValue::from_static("application/json"),
                    );
                    Ok::<_, Infallible>(response)
                }
            });
            Ok(kube::Client::new(service, "default"))
        }
    }

    /// Adds an Azure Disk storage class encrypting with
    /// `disk_encryption_set`, reclaiming `Retain`.
    pub fn add_storage_class(&self, name: &str, disk_encryption_set: &str) {
        self.with(|state| {
            state.storage_classes.insert(
                name.to_owned(),
                json!({
                    "apiVersion": "storage.k8s.io/v1",
                    "kind": "StorageClass",
                    "metadata": {"name": name},
                    "provisioner": AZURE_DISK_DRIVER,
                    "parameters": {
                        "skuName": "StandardSSD_LRS",
                        "diskEncryptionSetID": disk_encryption_set,
                    },
                    "reclaimPolicy": "Retain",
                    "volumeBindingMode": "WaitForFirstConsumer",
                }),
            );
        });
    }

    /// Writes `bytes` at `path` through a live attachment, binding the
    /// claim to a disk as its first pod would.
    ///
    /// # Panics
    ///
    /// Panics unless the claim exists and `attachment` holds it.
    pub fn write(&self, attachment: &WorkspaceVolumeAttachment, path: &str, bytes: &[u8]) {
        let name = self.held(attachment);
        self.with(|state| {
            let volume = bind(state, &self.namespace, &name);
            state
                .trees
                .entry(volume)
                .or_insert_with(Tree::formatted)
                .write(path, bytes);
        });
    }

    /// The disk's checksum through a live attachment.
    ///
    /// # Panics
    ///
    /// Panics unless the claim exists and `attachment` holds it.
    #[must_use]
    pub fn checksum(&self, attachment: &WorkspaceVolumeAttachment) -> String {
        let name = self.held(attachment);
        self.with(|state| {
            let volume = bind(state, &self.namespace, &name);
            state
                .trees
                .entry(volume)
                .or_insert_with(Tree::formatted)
                .checksum()
        })
    }

    fn held(&self, attachment: &WorkspaceVolumeAttachment) -> String {
        let name = claim_name(attachment.target().volume_id()).expect("volume id");
        let holder = self.with(|state| {
            state.claims.get(&name).map(|claim| {
                claim["metadata"]["annotations"][ATTACHED_COMPUTE]
                    .as_str()
                    .map(str::to_owned)
            })
        });
        assert_eq!(
            holder.expect("claim exists").as_deref(),
            Some(attachment.compute_id()),
            "the attachment holds the claim"
        );
        name
    }

    /// Changes a claim behind the backend's back.
    ///
    /// # Panics
    ///
    /// Panics when the claim, or what the change needs, does not exist.
    pub fn tamper(&self, volume_id: &str, tamper: Tamper) {
        let name = claim_name(volume_id).expect("volume id");
        self.with(|state| {
            let claim = state.claims.get_mut(&name).expect("claim");
            let class = claim["spec"]["storageClassName"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let volume = claim["spec"]["volumeName"].as_str().map(str::to_owned);
            match tamper {
                Tamper::Annotation(key, value) => {
                    claim["metadata"]["annotations"][key] = Value::String(value);
                }
                Tamper::RemoveAnnotation(key) => {
                    if let Some(annotations) = claim["metadata"]["annotations"].as_object_mut() {
                        annotations.remove(key);
                    }
                }
                Tamper::AccessModes(modes) => claim["spec"]["accessModes"] = json!(modes),
                Tamper::Deleting => {
                    claim["metadata"]["deletionTimestamp"] = json!("2026-11-21T00:00:00Z");
                }
                Tamper::VolumeAttribute(key, value) => {
                    let volume = volume.expect("bound");
                    state.volumes.get_mut(&volume).expect("volume")["spec"]["csi"]
                        ["volumeAttributes"][key] = Value::String(value);
                }
                Tamper::DeleteVolume => {
                    state.volumes.remove(&volume.expect("bound"));
                }
                Tamper::VolumeClaimedElsewhere => {
                    state.volumes.get_mut(&volume.expect("bound")).expect("volume")["spec"]
                        ["claimRef"]["uid"] = json!("uid-another-claim");
                }
                Tamper::Phase(phase) => claim["status"]["phase"] = json!(phase),
                Tamper::StorageClassParameter(key, value) => {
                    state.storage_classes.get_mut(&class).expect("class")["parameters"][key] =
                        Value::String(value);
                }
                Tamper::ReclaimPolicy(policy) => {
                    state.storage_classes.get_mut(&class).expect("class")["reclaimPolicy"] =
                        json!(policy);
                }
                Tamper::Content(path, bytes) => {
                    let volume = volume.expect("bound");
                    state
                        .trees
                        .entry(volume)
                        .or_insert_with(Tree::formatted)
                        .write(path, &bytes);
                }
            }
            let version = state.next_version();
            if let Some(claim) = state.claims.get_mut(&name) {
                claim["metadata"]["resourceVersion"] = json!(version);
            }
        });
    }

    /// Simulates a pod outside Tahiti mounting the claim, which a
    /// single-pod claim then refuses to any other pod.
    ///
    /// # Panics
    ///
    /// Panics for a malformed volume ID.
    pub fn mount(&self, volume_id: &str, mounted: bool) {
        let name = claim_name(volume_id).expect("volume id");
        self.with(|state| {
            if mounted {
                state.mounted.insert(name);
            } else {
                state.mounted.remove(&name);
            }
        });
    }

    pub fn reader(&self, behavior: ReaderBehavior) {
        self.with(|state| state.reader = Some(behavior));
    }

    pub fn fail(&self, fault: ClusterFault) {
        self.with(|state| state.fault = Some(fault));
    }

    pub fn recover(&self) {
        self.with(|state| state.fault = None);
    }

    /// One claim as stored.
    #[must_use]
    pub fn claim(&self, volume_id: &str) -> Option<Value> {
        let name = claim_name(volume_id)?;
        self.with(|state| state.claims.get(&name).cloned())
    }

    #[must_use]
    pub fn claims(&self) -> usize {
        self.with(|state| state.claims.len())
    }

    /// Every checksum job submitted, in order.
    #[must_use]
    pub fn submitted_jobs(&self) -> Vec<Value> {
        self.with(|state| state.submitted.clone())
    }

    /// Checksum jobs that still exist.
    #[must_use]
    pub fn live_jobs(&self) -> usize {
        self.with(|state| state.jobs.len())
    }

    /// Every request, as method and path.
    #[must_use]
    pub fn requests(&self) -> Vec<(Method, String)> {
        self.with(|state| state.requests.clone())
    }

    async fn handle(
        &self,
        method: &Method,
        path: &str,
        query: &str,
        body: &[u8],
    ) -> (StatusCode, Vec<u8>) {
        let resource = resource_of(method, path);
        let fault = self.with(|state| {
            state.requests.push((method.clone(), path.to_owned()));
            state.fault.clone()
        });
        match (&fault, resource) {
            (Some(ClusterFault::Status(on, code)), Some(resource)) if *on == resource => {
                return (
                    StatusCode::from_u16(*code).unwrap_or(StatusCode::IM_A_TEAPOT),
                    status_body(*code, "Injected").to_string().into_bytes(),
                );
            }
            (Some(ClusterFault::Stall(on)), Some(resource)) if *on == resource => {
                tokio::time::sleep(Duration::from_secs(3_600)).await;
            }
            (Some(ClusterFault::Malformed(on)), Some(resource)) if *on == resource => {
                return (StatusCode::OK, b"{\"kind\": 7}".to_vec());
            }
            _other => {}
        }
        let (status, value) =
            self.with(|state| route(state, &self.namespace, method, path, query, body));
        (status, value.to_string().into_bytes())
    }
}

fn resource_of(method: &Method, path: &str) -> Option<Resource> {
    if path.starts_with("/apis/storage.k8s.io/v1/storageclasses/") {
        Some(Resource::StorageClass)
    } else if path.starts_with("/api/v1/persistentvolumes/") {
        Some(Resource::Volume)
    } else if path.contains("/persistentvolumeclaims") {
        Some(if *method == Method::GET {
            Resource::ClaimRead
        } else {
            Resource::ClaimWrite
        })
    } else if path.contains("/jobs") {
        Some(Resource::Job)
    } else if path.ends_with("/pods") {
        Some(Resource::Pods)
    } else {
        None
    }
}

fn not_found() -> (StatusCode, Value) {
    (StatusCode::NOT_FOUND, status_body(404, "NotFound"))
}

fn route(
    state: &mut State,
    namespace: &str,
    method: &Method,
    path: &str,
    query: &str,
    body: &[u8],
) -> (StatusCode, Value) {
    let claims = format!("/api/v1/namespaces/{namespace}/persistentvolumeclaims");
    let jobs = format!("/apis/batch/v1/namespaces/{namespace}/jobs");
    let pods = format!("/api/v1/namespaces/{namespace}/pods");
    if let Some(name) = path.strip_prefix("/apis/storage.k8s.io/v1/storageclasses/") {
        return found(state.storage_classes.get(name));
    }
    if let Some(name) = path.strip_prefix("/api/v1/persistentvolumes/") {
        return found(state.volumes.get(name));
    }
    if path == claims && *method == Method::POST {
        return create_claim(state, namespace, body);
    }
    if let Some(name) = path.strip_prefix(&format!("{claims}/")) {
        return match *method {
            Method::GET => found(state.claims.get(name)),
            Method::PUT => replace_claim(state, name, body),
            _ => not_found(),
        };
    }
    if path == jobs && *method == Method::POST {
        return create_job(state, namespace, body);
    }
    if let Some(name) = path.strip_prefix(&format!("{jobs}/")) {
        if *method != Method::DELETE || state.jobs.remove(name).is_none() {
            return not_found();
        }
        state
            .pods
            .retain(|_pod, value| value["metadata"]["labels"]["job-name"] != name);
        return (StatusCode::OK, status_body(200, "Deleted"));
    }
    if path == pods && *method == Method::GET {
        let selector = query
            .split('&')
            .find_map(|pair| pair.strip_prefix("labelSelector="))
            .map_or_else(String::new, |value| {
                value.replace("%3D", "=").replace("%3d", "=")
            });
        let job = selector
            .strip_prefix("job-name=")
            .unwrap_or_default()
            .to_owned();
        let items: Vec<Value> = state
            .pods
            .values()
            .filter(|pod| pod["metadata"]["labels"]["job-name"] == job.as_str())
            .cloned()
            .collect();
        return (
            StatusCode::OK,
            json!({"apiVersion": "v1", "kind": "PodList", "metadata": {}, "items": items}),
        );
    }
    not_found()
}

fn found(value: Option<&Value>) -> (StatusCode, Value) {
    value.map_or_else(not_found, |value| (StatusCode::OK, value.clone()))
}

fn create_claim(state: &mut State, namespace: &str, body: &[u8]) -> (StatusCode, Value) {
    let Ok(mut claim) = serde_json::from_slice::<Value>(body) else {
        return (StatusCode::BAD_REQUEST, status_body(400, "BadRequest"));
    };
    let name = claim["metadata"]["name"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    if state.claims.contains_key(&name) {
        return (StatusCode::CONFLICT, status_body(409, "AlreadyExists"));
    }
    let version = state.next_version();
    claim["metadata"]["namespace"] = json!(namespace);
    claim["metadata"]["uid"] = json!(format!("uid-{version}"));
    claim["metadata"]["resourceVersion"] = json!(version);
    claim["status"] = json!({"phase": "Pending"});
    state.claims.insert(name, claim.clone());
    (StatusCode::CREATED, claim)
}

fn replace_claim(state: &mut State, name: &str, body: &[u8]) -> (StatusCode, Value) {
    let Ok(mut claim) = serde_json::from_slice::<Value>(body) else {
        return (StatusCode::BAD_REQUEST, status_body(400, "BadRequest"));
    };
    if let Some(ClusterFault::LoseRaces(count)) = state.fault.clone()
        && count > 0
    {
        state.fault = (count > 1).then_some(ClusterFault::LoseRaces(count - 1));
        let version = state.next_version();
        if let Some(stored) = state.claims.get_mut(name) {
            stored["metadata"]["resourceVersion"] = json!(version);
        }
        return (StatusCode::CONFLICT, status_body(409, "Conflict"));
    }
    let Some(stored) = state.claims.get(name) else {
        return not_found();
    };
    if claim["metadata"]["resourceVersion"] != stored["metadata"]["resourceVersion"] {
        return (StatusCode::CONFLICT, status_body(409, "Conflict"));
    }
    // A replace changes metadata and spec, never status.
    claim["status"] = stored["status"].clone();
    claim["metadata"]["uid"] = stored["metadata"]["uid"].clone();
    claim["spec"]["volumeName"] = stored["spec"]["volumeName"].clone();
    claim["metadata"]["resourceVersion"] = json!(state.next_version());
    state.claims.insert(name.to_owned(), claim.clone());
    (StatusCode::OK, claim)
}

/// Binds the claim to a new volume, as the CSI provisioner does for its
/// first pod, and returns the volume's name.
fn bind(state: &mut State, namespace: &str, name: &str) -> String {
    let claim = state.claims.get(name).cloned().unwrap_or_default();
    if let Some(volume) = claim["spec"]["volumeName"].as_str() {
        return volume.to_owned();
    }
    let class = claim["spec"]["storageClassName"]
        .as_str()
        .unwrap_or_default();
    let parameters = state
        .storage_classes
        .get(class)
        .map_or_else(|| json!({}), |class| class["parameters"].clone());
    let reclaim = state
        .storage_classes
        .get(class)
        .map_or_else(|| json!("Delete"), |class| class["reclaimPolicy"].clone());
    let volume = format!(
        "pvc-{}",
        claim["metadata"]["uid"].as_str().unwrap_or_default()
    );
    let mut attributes = parameters;
    attributes["storage.kubernetes.io/csiProvisionerIdentity"] = json!("fake-provisioner");
    state.volumes.insert(
        volume.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "PersistentVolume",
            "metadata": {"name": volume},
            "spec": {
                "capacity": {"storage": claim["spec"]["resources"]["requests"]["storage"]},
                "accessModes": claim["spec"]["accessModes"],
                "persistentVolumeReclaimPolicy": reclaim,
                "storageClassName": class,
                "claimRef": {
                    "kind": "PersistentVolumeClaim",
                    "namespace": namespace,
                    "name": name,
                    "uid": claim["metadata"]["uid"],
                },
                "csi": {
                    "driver": AZURE_DISK_DRIVER,
                    "volumeHandle": format!("/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/nodes/providers/Microsoft.Compute/disks/{volume}"),
                    "volumeAttributes": attributes,
                },
            },
            "status": {"phase": "Bound"},
        }),
    );
    let version = state.next_version();
    if let Some(stored) = state.claims.get_mut(name) {
        stored["spec"]["volumeName"] = json!(volume);
        stored["status"] = json!({"phase": "Bound"});
        stored["metadata"]["resourceVersion"] = json!(version);
    }
    volume
}

fn create_job(state: &mut State, namespace: &str, body: &[u8]) -> (StatusCode, Value) {
    let Ok(mut job) = serde_json::from_slice::<Value>(body) else {
        return (StatusCode::BAD_REQUEST, status_body(400, "BadRequest"));
    };
    let name = job["metadata"]["name"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    if state.jobs.contains_key(&name) {
        return (StatusCode::CONFLICT, status_body(409, "AlreadyExists"));
    }
    state.submitted.push(job.clone());
    if matches!(state.fault, Some(ClusterFault::AttachDuringChecksum)) {
        state.fault = None;
        let claim =
            job["spec"]["template"]["spec"]["volumes"][0]["persistentVolumeClaim"]["claimName"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
        let version = state.next_version();
        if let Some(stored) = state.claims.get_mut(&claim) {
            let attaches = stored["metadata"]["annotations"][ATTACHES]
                .as_str()
                .and_then(|count| count.parse::<u64>().ok())
                .unwrap_or_default();
            stored["metadata"]["annotations"][ATTACHES] = json!((attaches + 1).to_string());
            stored["metadata"]["resourceVersion"] = json!(version);
        }
    }
    job["metadata"]["namespace"] = json!(namespace);
    state.jobs.insert(name.clone(), job.clone());
    let claim = job["spec"]["template"]["spec"]["volumes"][0]["persistentVolumeClaim"]["claimName"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let state_of_pod = if state.mounted.contains(&claim) || !state.claims.contains_key(&claim) {
        // The pod cannot start while another pod mounts the claim.
        json!({"phase": "Pending"})
    } else {
        let volume = bind(state, namespace, &claim);
        let checksum = state
            .trees
            .entry(volume)
            .or_insert_with(Tree::formatted)
            .checksum();
        let (code, message) = match state.reader.clone().unwrap_or(ReaderBehavior::Checksum) {
            ReaderBehavior::Checksum => (0, format!("{checksum}\n")),
            ReaderBehavior::Exit(code) => (code, String::new()),
            ReaderBehavior::Message(message) => (0, message),
            ReaderBehavior::FailAfterChecksum(code) => (code, format!("{checksum}\n")),
        };
        json!({
            "phase": if code == 0 { "Succeeded" } else { "Failed" },
            "containerStatuses": [{
                "name": "checksum",
                "ready": false,
                "restartCount": 0,
                "image": job["spec"]["template"]["spec"]["containers"][0]["image"],
                "imageID": "",
                "state": {"terminated": {"exitCode": code, "message": message}},
            }],
        })
    };
    state.pods.insert(
        format!("{name}-pod"),
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": format!("{name}-pod"), "namespace": namespace, "labels": {"job-name": name}},
            "status": state_of_pod,
        }),
    );
    (StatusCode::CREATED, job)
}
