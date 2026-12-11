//! A real service over real mutual TLS, with a scriptable sandbox backend,
//! in-memory audit, and in-process guest helpers.
#![allow(dead_code)]

pub mod client;

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use client::{Client, ClientIdentity};
use http_body_util::{BodyExt as _, Full};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tahiti::{
    DeliveryError, DeliveryFuture, EgressGrants, EgressRegistrationError, GuestDelivery,
    IdentityPolicy, ManagedVolumes, MemoryControlAuditSink, MemoryOperatorAuditSink, NoGuestHelper,
    OperatorBinding, OperatorPolicy, PreflightFuture, SandboxBackend, Service, ServiceParts,
    TlsPaths, WorkspaceVolumes,
};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_driver::{
    CancellationToken, DriverError, DriverFuture, DriverResult, LeasedSandboxDriver,
    ReconcileDriver, ReconcileFuture, ReconcileObservation, ReconcileTarget, WorkspaceMount,
};
use tahiti_guest_channel::{
    EgressGrant, ExecConfig, GuestBundle, GuestServer, MemoryExecAuditSink, MemoryFileAuditSink,
};
use tahiti_guest_channel::{Pseudonymizer, ReferenceKind};
use tahiti_manager::{
    LeaseManager, LeaseTarget, MemoryLifecycleAuditSink, MemoryStateStore, SystemClock,
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec, SandboxState, SandboxStatus};
use tahiti_workspace::{
    KeyReference, MemoryVolumeAuditSink, MemoryWorkspaceKeyProvider, MemoryWorkspaceVolumeBackend,
    VolumeAuditSink, WorkspaceVolumeBackend as _, WorkspaceVolumeManager,
};
use tokio::{net::TcpListener, sync::watch};

/// The service's deployment reference key in tests.
pub const REFERENCE_KEY: [u8; 32] = [9; 32];

/// The path reference the service records for `path` in a workspace, as an
/// investigator holding the key would recompute it.
pub fn path_ref(tenant: &str, workspace: &str, path: &str) -> String {
    let binding = {
        use sha2::{Digest as _, Sha256};
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut hasher = Sha256::new();
        for part in ["tahiti-artifact-workspace-v1", tenant, workspace] {
            hasher.update((part.len() as u64).to_be_bytes());
            hasher.update(part.as_bytes());
        }
        let digest = hasher.finalize();
        digest
            .iter()
            .flat_map(|byte| {
                [
                    DIGITS[usize::from(byte >> 4)],
                    DIGITS[usize::from(byte & 0x0f)],
                ]
            })
            .map(char::from)
            .collect::<String>()
    };
    Pseudonymizer::new(&REFERENCE_KEY)
        .expect("reference key")
        .reference(ReferenceKind::Path, &binding, path)
}

pub const WORKLOAD_A: &str = "spiffe://tahiti.test/workload/a";
pub const WORKLOAD_B: &str = "spiffe://tahiti.test/workload/b";
/// The operator, who may manage tenant A's resources only.
pub const OPERATOR: &str = "spiffe://tahiti.test/operator/a";
/// A well-formed principal that no binding names.
pub const UNBOUND: &str = "spiffe://tahiti.test/workload/unbound";
/// Text a test plants in requests; no response may ever echo it.
pub const MARKER: &str = "planted-secret-marker";
/// The proxy address a test service names in egress bundles.
pub const PROXY: &str = "10.244.0.20:8444";

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

/// A private directory removed when dropped.
pub struct TempDir {
    pub path: PathBuf,
}

impl TempDir {
    pub fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-service-{label}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("temp dir");
        Self { path }
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ignored = std::fs::remove_dir_all(&self.path);
    }
}

/// A certificate authority for the server and for workload identities.
pub struct Pki {
    pub root: CertificateDer<'static>,
    root_pem: String,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
}

pub struct Leaf {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivatePkcs8KeyDer<'static>,
    pub chain_pem: String,
    pub key_pem: String,
}

impl Leaf {
    pub fn identity(&self) -> ClientIdentity {
        ClientIdentity::new(
            self.chain.clone(),
            PrivateKeyDer::Pkcs8(self.key.clone_key()),
        )
    }
}

impl Pki {
    /// The root certificate, PEM-encoded.
    pub fn root_pem(&self) -> &str {
        &self.root_pem
    }

    pub fn new() -> Self {
        let key = rcgen::KeyPair::generate().expect("key");
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let certificate = params.self_signed(&key).expect("authority");
        Self {
            root: certificate.der().clone(),
            root_pem: certificate.pem(),
            issuer: rcgen::Issuer::new(params, key),
        }
    }

    pub fn server(&self) -> Leaf {
        let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("params");
        self.sign(&params)
    }

    /// A workload certificate naming `principals` as URI SANs.
    pub fn workload(&self, principals: &[&str]) -> Leaf {
        let mut params = rcgen::CertificateParams::default();
        params.subject_alt_names = principals
            .iter()
            .map(|principal| {
                rcgen::SanType::URI(rcgen::string::Ia5String::try_from(*principal).expect("uri"))
            })
            .collect();
        self.sign(&params)
    }

    pub fn expired_workload(&self, principal: &str) -> Leaf {
        let mut params = rcgen::CertificateParams::default();
        params.subject_alt_names = vec![rcgen::SanType::URI(
            rcgen::string::Ia5String::try_from(principal).expect("uri"),
        )];
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        self.sign(&params)
    }

    fn sign(&self, params: &rcgen::CertificateParams) -> Leaf {
        let key = rcgen::KeyPair::generate().expect("key");
        let certificate = params.signed_by(&key, &self.issuer).expect("leaf");
        Leaf {
            chain: vec![certificate.der().clone()],
            key: PrivatePkcs8KeyDer::from(key.serialize_der()),
            chain_pem: certificate.pem(),
            key_pem: key.serialize_pem(),
        }
    }

    /// Writes the server's TLS material and this CA as the client CA.
    pub fn write_server_files(&self, dir: &TempDir) -> TlsPaths {
        let server = self.server();
        let paths = TlsPaths {
            certificate_chain: dir.join("server.crt"),
            private_key: dir.join("server.key"),
            client_ca: dir.join("client-ca.crt"),
        };
        std::fs::write(&paths.certificate_chain, &server.chain_pem).expect("chain");
        std::fs::write(&paths.private_key, &server.key_pem).expect("key");
        std::fs::write(&paths.client_ca, &self.root_pem).expect("client ca");
        paths
    }
}

/// A sandbox runtime whose behavior a test scripts. Created sandboxes stay
/// until reaped.
#[derive(Default)]
pub struct TestBackend {
    running: Mutex<HashMap<String, String>>,
    /// The workspace claim each lease's sandbox mounts, or `None` for an
    /// ephemeral workspace.
    mounts: Mutex<HashMap<String, Option<String>>>,
    /// While set, each create waits for a permit before it lands.
    gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    waiting: AtomicUsize,
    creates: AtomicUsize,
    reaps: AtomicUsize,
    fail_creates: AtomicBool,
    fail_reaps: AtomicBool,
    pending: AtomicBool,
    fail_preflight: AtomicBool,
}

impl TestBackend {
    /// The claim the lease's sandbox mounts at `/workspace`, or `None` for
    /// an ephemeral workspace or no sandbox.
    pub fn mounted(&self, lease_id: &str) -> Option<String> {
        self.mounts
            .lock()
            .expect("mounts")
            .get(lease_id)
            .cloned()
            .flatten()
    }

    /// Holds every later create until the returned gate is notified.
    pub fn hold_creates(&self) -> Arc<tokio::sync::Notify> {
        let gate = Arc::new(tokio::sync::Notify::new());
        *self.gate.lock().expect("gate") = Some(Arc::clone(&gate));
        gate
    }

    /// How many creates are waiting at the gate.
    pub fn waiting(&self) -> usize {
        self.waiting.load(Ordering::SeqCst)
    }

    async fn pass_gate(&self) {
        let gate = self.gate.lock().expect("gate").clone();
        if let Some(gate) = gate {
            self.waiting.fetch_add(1, Ordering::SeqCst);
            gate.notified().await;
            self.waiting.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Whether the lease's sandbox was created.
    pub fn created(&self, lease_id: &str) -> bool {
        self.mounts.lock().expect("mounts").contains_key(lease_id)
    }

    fn start(
        &self,
        spec: &SandboxSpec,
        lease_id: &str,
        mount: Option<&WorkspaceMount>,
    ) -> DriverResult {
        self.creates.fetch_add(1, Ordering::SeqCst);
        if self.fail_creates.load(Ordering::SeqCst) {
            return Err(DriverError::internal());
        }
        self.running
            .lock()
            .expect("running")
            .entry(lease_id.to_owned())
            .or_insert_with(|| format!("uid-{lease_id}"));
        self.mounts.lock().expect("mounts").insert(
            lease_id.to_owned(),
            mount.map(|mount| mount.claim().to_owned()),
        );
        let state = if self.pending.load(Ordering::SeqCst) {
            SandboxState::Pending
        } else {
            SandboxState::Ready
        };
        Ok(SandboxStatus {
            version: ProtocolVersion::current(),
            sandbox_id: spec.sandbox_id.clone(),
            state,
        })
    }

    pub fn creates(&self) -> usize {
        self.creates.load(Ordering::SeqCst)
    }

    pub fn reaps(&self) -> usize {
        self.reaps.load(Ordering::SeqCst)
    }

    pub fn running(&self) -> usize {
        self.running.lock().expect("running").len()
    }

    /// Fails every later reap while set, as when the cluster API is down.
    pub fn fail_reaps(&self, failing: bool) {
        self.fail_reaps.store(failing, Ordering::SeqCst);
    }

    /// The UID of the lease's running sandbox resource, as an operator
    /// reads it from the cluster.
    pub fn uid(&self, lease_id: &str) -> Option<String> {
        self.running.lock().expect("running").get(lease_id).cloned()
    }

    /// Deletes the lease's sandbox resource outside the service, as an
    /// operator may in the cluster.
    pub fn remove(&self, lease_id: &str) {
        self.running.lock().expect("running").remove(lease_id);
    }

    pub fn fail_creates(&self, failing: bool) {
        self.fail_creates.store(failing, Ordering::SeqCst);
    }

    pub fn stay_pending(&self, pending: bool) {
        self.pending.store(pending, Ordering::SeqCst);
    }

    pub fn fail_preflight(&self) {
        self.fail_preflight.store(true, Ordering::SeqCst);
    }
}

impl LeasedSandboxDriver for TestBackend {
    fn create_leased<'a>(
        &'a self,
        _authorization: &'a AuthorizationContext,
        spec: &'a SandboxSpec,
        lease_id: &'a str,
        _cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        Box::pin(async move { self.start(spec, lease_id, None) })
    }

    fn create_leased_with_workspace<'a>(
        &'a self,
        _authorization: &'a AuthorizationContext,
        spec: &'a SandboxSpec,
        lease_id: &'a str,
        workspace: &'a WorkspaceMount,
        _cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        Box::pin(async move {
            self.pass_gate().await;
            self.start(spec, lease_id, Some(workspace))
        })
    }
}

impl ReconcileDriver for TestBackend {
    fn observe<'a>(
        &'a self,
        target: &'a ReconcileTarget,
        _cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, Option<ReconcileObservation>> {
        Box::pin(async move {
            let uid = self
                .running
                .lock()
                .expect("running")
                .get(target.lease_id())
                .cloned();
            uid.map(|uid| ReconcileObservation::new(&uid)).transpose()
        })
    }

    fn reap<'a>(
        &'a self,
        target: &'a ReconcileTarget,
        _observation: &'a ReconcileObservation,
        _cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, ()> {
        Box::pin(async move {
            if self.fail_reaps.load(Ordering::SeqCst) {
                return Err(DriverError::internal());
            }
            if self
                .running
                .lock()
                .expect("running")
                .remove(target.lease_id())
                .is_some()
            {
                self.reaps.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        })
    }
}

impl SandboxBackend for TestBackend {
    fn preflight(&self) -> PreflightFuture<'_> {
        Box::pin(async move {
            if self.fail_preflight.load(Ordering::SeqCst) {
                Err(DriverError::runtime_unavailable())
            } else {
                Ok(())
            }
        })
    }
}

/// Starts one real guest helper per lease, with its own workspace, when its
/// bundle is delivered, and rotates its credentials on later deliveries, as
/// a sandbox's guest reads its mounted bundle. The current executable is the
/// exec shim, so only a test binary that answers the shim flag can run
/// commands.
#[derive(Default)]
pub struct InProcessGuests {
    servers: Mutex<HashMap<String, (GuestServer, SocketAddr)>>,
    bundles: Mutex<HashMap<String, GuestBundle>>,
    workspaces: Mutex<Vec<TempDir>>,
    deliveries: Mutex<Vec<String>>,
    withdrawals: Mutex<Vec<String>>,
    fail_deliveries: AtomicBool,
    fail_withdrawals: AtomicBool,
}

impl InProcessGuests {
    /// The lease of every delivery, in order.
    pub fn deliveries(&self) -> Vec<String> {
        self.deliveries.lock().expect("deliveries").clone()
    }

    /// The lease of every successful withdrawal, in order.
    pub fn withdrawals(&self) -> Vec<String> {
        self.withdrawals.lock().expect("withdrawals").clone()
    }

    /// The bundle last delivered for `lease_id`.
    pub fn bundle(&self, lease_id: &str) -> Option<GuestBundle> {
        self.bundles.lock().expect("bundles").get(lease_id).cloned()
    }

    pub fn fail_deliveries(&self, fail: bool) {
        self.fail_deliveries.store(fail, Ordering::SeqCst);
    }

    pub fn fail_withdrawals(&self, fail: bool) {
        self.fail_withdrawals.store(fail, Ordering::SeqCst);
    }

    async fn start(&self, target: &LeaseTarget, bundle: &GuestBundle) -> Result<(), DeliveryError> {
        if let Some((server, _address)) = self
            .servers
            .lock()
            .map_err(|_error| DeliveryError)?
            .get(target.lease_id())
        {
            return server.rotate(bundle).map_err(|_error| DeliveryError);
        }
        let workspace = TempDir::new("workspace");
        let shim = std::env::current_exe().map_err(|_error| DeliveryError)?;
        let config = ExecConfig::new(&workspace.path, &shim).map_err(|_error| DeliveryError)?;
        let server =
            GuestServer::with_exec(bundle, config, SystemClock).map_err(|_error| DeliveryError)?;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_error| DeliveryError)?;
        let address = listener.local_addr().map_err(|_error| DeliveryError)?;
        let serving = server.clone();
        tokio::spawn(async move { serving.serve(listener).await });
        self.servers
            .lock()
            .map_err(|_error| DeliveryError)?
            .insert(target.lease_id().to_owned(), (server, address));
        self.workspaces
            .lock()
            .map_err(|_error| DeliveryError)?
            .push(workspace);
        Ok(())
    }
}

impl GuestDelivery for InProcessGuests {
    fn deliver<'a>(
        &'a self,
        _authorization: &'a AuthorizationContext,
        target: &'a LeaseTarget,
        bundle: GuestBundle,
    ) -> DeliveryFuture<'a> {
        Box::pin(async move {
            if self.fail_deliveries.load(Ordering::SeqCst) {
                return Err(DeliveryError);
            }
            self.start(target, &bundle).await?;
            self.bundles
                .lock()
                .map_err(|_error| DeliveryError)?
                .insert(target.lease_id().to_owned(), bundle);
            self.deliveries
                .lock()
                .map_err(|_error| DeliveryError)?
                .push(target.lease_id().to_owned());
            Ok(())
        })
    }

    fn locate<'a>(
        &'a self,
        _authorization: &'a AuthorizationContext,
        target: &'a LeaseTarget,
    ) -> DeliveryFuture<'a, SocketAddr> {
        Box::pin(async move {
            self.servers
                .lock()
                .map_err(|_error| DeliveryError)?
                .get(target.lease_id())
                .map(|(_server, address)| *address)
                .ok_or(DeliveryError)
        })
    }

    fn withdraw<'a>(&'a self, target: &'a ReconcileTarget) -> DeliveryFuture<'a> {
        Box::pin(async move {
            if self.fail_withdrawals.load(Ordering::SeqCst) {
                return Err(DeliveryError);
            }
            self.withdrawals
                .lock()
                .map_err(|_error| DeliveryError)?
                .push(target.lease_id().to_owned());
            Ok(())
        })
    }
}

/// Records every grant the service registers with its proxy, and can fail.
#[derive(Default)]
pub struct RecordingGrants {
    registered: Mutex<Vec<EgressGrant>>,
    revoked: Mutex<Vec<String>>,
    fail: AtomicBool,
}

impl RecordingGrants {
    /// Every registered grant, in order.
    pub fn registered(&self) -> Vec<EgressGrant> {
        self.registered.lock().expect("registered").clone()
    }

    /// The name of every revoked grant, in order.
    pub fn revoked(&self) -> Vec<String> {
        self.revoked.lock().expect("revoked").clone()
    }

    pub fn fail(&self, fail: bool) {
        self.fail.store(fail, Ordering::SeqCst);
    }
}

impl EgressGrants for RecordingGrants {
    fn register(&self, grant: EgressGrant) -> Result<(), EgressRegistrationError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(EgressRegistrationError);
        }
        self.registered.lock().expect("registered").push(grant);
        Ok(())
    }

    fn revoke(&self, name: &str) {
        self.revoked.lock().expect("revoked").push(name.to_owned());
    }
}

pub struct Options {
    /// Lease state shared with an earlier service, as after a restart.
    pub store: Option<MemoryStateStore>,
    pub lease_duration_ms: u64,
    pub reconcile_interval: Option<Duration>,
    pub guests: Guests,
    pub volumes: Option<Arc<dyn WorkspaceVolumes>>,
    /// Attach the recording proxy grants at [`PROXY`]; workload A alone has
    /// egress rules.
    pub egress: bool,
}

pub enum Guests {
    InProcess,
    None,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            store: None,
            lease_duration_ms: 600_000,
            reconcile_interval: None,
            guests: Guests::InProcess,
            volumes: None,
            egress: true,
        }
    }
}

/// A running service on a loopback port.
pub struct TestService {
    pub url: String,
    pub address: SocketAddr,
    pub pki: Pki,
    pub service: Arc<Service<MemoryStateStore, SystemClock>>,
    pub backend: Arc<TestBackend>,
    /// The in-process guests, unused under [`Guests::None`].
    pub guests: Arc<InProcessGuests>,
    /// The proxy grants, attached unless [`Options::egress`] is false.
    pub grants: Arc<RecordingGrants>,
    pub control_audit: Arc<MemoryControlAuditSink>,
    pub lifecycle_audit: Arc<MemoryLifecycleAuditSink>,
    pub exec_audit: Arc<MemoryExecAuditSink>,
    pub file_audit: Arc<MemoryFileAuditSink>,
    pub operator_audit: Arc<MemoryOperatorAuditSink>,
    stop: watch::Sender<bool>,
    _files: TempDir,
}

impl Drop for TestService {
    fn drop(&mut self) {
        self.stop.send_replace(true);
        self.service.shut_down();
    }
}

pub fn bindings() -> Vec<IdentityBinding> {
    vec![
        IdentityBinding::new(WORKLOAD_A, "tenant-a", "workspace-a", "run-a").expect("binding"),
        IdentityBinding::new(WORKLOAD_B, "tenant-b", "workspace-b", "run-b").expect("binding"),
    ]
}

impl TestService {
    pub async fn start() -> Self {
        Self::start_with(Options::default()).await
    }

    pub async fn start_with(options: Options) -> Self {
        let pki = Pki::new();
        let files = TempDir::new("tls");
        let tls = tahiti::tls_config(&pki.write_server_files(&files)).expect("tls");
        let backend = Arc::new(TestBackend::default());
        let control_audit = Arc::new(MemoryControlAuditSink::new());
        let lifecycle_audit = Arc::new(MemoryLifecycleAuditSink::new());
        let exec_audit = Arc::new(MemoryExecAuditSink::new());
        let file_audit = Arc::new(MemoryFileAuditSink::new());
        let operator_audit = Arc::new(MemoryOperatorAuditSink::new());
        let in_process = Arc::new(InProcessGuests::default());
        let guests: Arc<dyn GuestDelivery> = match options.guests {
            Guests::InProcess => Arc::clone(&in_process) as _,
            Guests::None => Arc::new(NoGuestHelper),
        };
        let service = Arc::new(
            Service::new(ServiceParts {
                manager: LeaseManager::open(options.store.unwrap_or_default(), SystemClock)
                    .expect("manager"),
                clock: SystemClock,
                backend: Arc::clone(&backend) as Arc<dyn SandboxBackend>,
                guests,
                identities: IdentityPolicy::new(bindings())
                    .expect("identities")
                    .with_egress([WORKLOAD_A])
                    .expect("egress identities"),
                control_audit: Arc::clone(&control_audit) as _,
                lifecycle_audit: Arc::clone(&lifecycle_audit) as _,
                exec_audit: Arc::clone(&exec_audit) as _,
                file_audit: Arc::clone(&file_audit) as _,
                references: Arc::new(Pseudonymizer::new(&REFERENCE_KEY).expect("reference key")),
                lease_duration_ms: options.lease_duration_ms,
                volumes: options.volumes,
            })
            .expect("service")
            .with_operators(
                OperatorPolicy::new(vec![
                    OperatorBinding::new(OPERATOR, &["tenant-a"]).expect("operator"),
                ])
                .expect("operators"),
                Arc::clone(&operator_audit) as _,
            )
            .expect("operators are not workloads"),
        );
        let grants = Arc::new(RecordingGrants::default());
        if options.egress {
            service
                .attach_egress(
                    Arc::clone(&grants) as Arc<dyn EgressGrants>,
                    PROXY.parse().expect("proxy"),
                )
                .expect("attach egress");
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let (stop, shutdown) = watch::channel(false);
        tokio::spawn(tahiti::serve(
            Arc::clone(&service),
            listener,
            tls,
            shutdown.clone(),
        ));
        if let Some(interval) = options.reconcile_interval {
            tokio::spawn(tahiti::reconcile_continuously(
                Arc::clone(&service),
                interval,
                shutdown,
            ));
        }
        Self {
            url: format!("https://localhost:{}", address.port()),
            address,
            pki,
            service,
            backend,
            guests: in_process,
            grants,
            control_audit,
            lifecycle_audit,
            exec_audit,
            file_audit,
            operator_audit,
            stop,
            _files: files,
        }
    }

    pub fn client(&self, principal: &str) -> Client {
        self.client_with(Some(self.pki.workload(&[principal]).identity()))
    }

    pub fn client_with(&self, identity: Option<ClientIdentity>) -> Client {
        Client::new(&self.url, std::slice::from_ref(&self.pki.root), identity).expect("client")
    }

    /// Sends one hand-built request as workload A and returns the status,
    /// the negotiated version header, and the body.
    pub async fn raw(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Raw {
        let leaf = self.pki.workload(&[WORKLOAD_A]);
        raw_request(self, &leaf, method, path, headers, body).await
    }

    /// Sends one hand-built request with `leaf`'s certificate.
    pub async fn raw_with(
        &self,
        leaf: &Leaf,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Raw {
        raw_request(self, leaf, method, path, headers, body).await
    }
}

#[derive(Debug)]
pub struct Raw {
    pub status: u16,
    pub version: Option<String>,
    pub content_type: Option<String>,
    pub body: Bytes,
}

impl Raw {
    /// The closed error envelope, which must not echo planted input.
    pub fn error_code(&self) -> String {
        let envelope: tahiti_protocol::ErrorEnvelope =
            tahiti_protocol::decode(&self.body).expect("closed error envelope");
        assert!(
            !envelope.message.contains(MARKER),
            "error echoed request input"
        );
        assert_eq!(self.content_type.as_deref(), Some("application/json"));
        serde_json::to_value(envelope.code)
            .expect("code")
            .as_str()
            .expect("code text")
            .to_owned()
    }
}

async fn raw_request(
    service: &TestService,
    leaf: &Leaf,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Raw {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(service.pki.root.clone()).expect("root");
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("tls13")
    .with_root_certificates(roots)
    .with_client_auth_cert(
        leaf.chain.clone(),
        PrivateKeyDer::Pkcs8(leaf.key.clone_key()),
    )
    .expect("client auth");
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let stream = tokio::net::TcpStream::connect(service.address)
        .await
        .expect("connect");
    let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            rustls_pki_types::ServerName::try_from("localhost").expect("name"),
            stream,
        )
        .await
        .expect("handshake");
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .expect("http handshake");
    tokio::spawn(connection);
    let mut builder = http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "localhost");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let response = sender
        .send_request(builder.body(Full::new(Bytes::from(body))).expect("request"))
        .await
        .expect("response");
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let (status, version, content_type) = (
        response.status().as_u16(),
        header("tahiti-protocol-version"),
        header("content-type"),
    );
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    Raw {
        status,
        version,
        content_type,
        body,
    }
}

pub fn spec(sandbox_id: &str, scopes: &[&str]) -> SandboxSpec {
    SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox_id.to_owned(),
        image: "registry.test/workload@sha256:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
        scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
    }
}

pub fn key(value: &str) -> client::IdempotencyKey {
    client::IdempotencyKey::new(value).expect("key")
}

/// Polls `condition` every 20 ms for up to `limit`.
pub async fn eventually(limit: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < deadline {
        if condition() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    condition()
}

pub fn assert_no_marker(path: &Path) {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    assert!(!text.contains(MARKER), "a file leaked planted input");
}

/// The claim name the test volumes report: `tahiti-ws-<hex>`.
pub fn test_claim(volume_id: &str) -> Option<String> {
    volume_id
        .strip_prefix("vol_")
        .map(|hex| format!("tahiti-ws-{hex}"))
}

/// Workspace volumes over the memory backend, keyed for both fixture
/// workspaces, with the backend and audit returned for inspection.
pub struct TestVolumes {
    pub volumes: Arc<dyn WorkspaceVolumes>,
    pub backend: MemoryWorkspaceVolumeBackend,
    pub keys: MemoryWorkspaceKeyProvider,
    pub audit: Arc<MemoryVolumeAuditSink>,
}

impl TestVolumes {
    pub fn new() -> Self {
        let backend = MemoryWorkspaceVolumeBackend::new();
        let audit = Arc::new(MemoryVolumeAuditSink::new());
        let keys = MemoryWorkspaceKeyProvider::try_new([
            (
                ("tenant-a", "workspace-a"),
                KeyReference::new("keyref_service_a_0123456789abcdef").expect("key"),
            ),
            (
                ("tenant-b", "workspace-b"),
                KeyReference::new("keyref_service_b_0123456789abcdef").expect("key"),
            ),
        ])
        .expect("keys");
        let manager = WorkspaceVolumeManager::new(
            backend.clone(),
            keys.clone(),
            SystemClock,
            Arc::clone(&audit) as Arc<dyn VolumeAuditSink>,
        );
        Self {
            volumes: Arc::new(ManagedVolumes::new(manager, test_claim)),
            backend,
            keys,
            audit,
        }
    }

    /// The resource UID of the volume `claim` names, as an operator reads
    /// it from the cluster.
    pub fn uid(&self, claim: &str) -> String {
        let volume_id = claim.replace("tahiti-ws-", "vol_");
        self.backend
            .resource(&volume_id)
            .expect("resource")
            .resource_uid()
            .to_owned()
    }

    /// The compute holding `tenant`/`workspace`'s volume.
    pub fn holder(&self, volume_id: &str) -> Option<String> {
        self.backend.holder(volume_id).ok().flatten()
    }
}
