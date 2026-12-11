//! The protocol operations, independent of HTTP.
//!
//! Every operation takes an authorization derived from the caller's verified
//! certificate, records its control audit event before any effect, and
//! checks the lease on every protected action. Uncertain state fails closed.

use std::{
    collections::{HashMap, HashSet},
    fmt,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock, PoisonError, RwLock},
};

use ring::rand::{SecureRandom as _, SystemRandom};
use sha2::{Digest as _, Sha256};
use tahiti_auth::AuthorizationContext;
use tahiti_driver::{
    CancellationToken, DriverError, LeasedSandboxDriver, ReconcileDriver, ReconcileFuture,
    ReconcileObservation, ReconcileTarget,
};
use tahiti_guest_channel::{
    EGRESS_SCOPE, EXEC_SCOPE, EgressGrant, ExecAuditSink, ExecSession, ExecTermination, FileAudit,
    FileAuditSink, FileSession, GuestChannelClient, GuestChannelError, GuestChannelErrorCode,
    GuestCredentialIssuer, ManagerCredential, OutputStream, ProxyIdentity, Pseudonymizer,
};
use tahiti_manager::{
    AuditSinkError, Clock, ExhaustedCleanup, IdempotentAcquireRequest, LeaseManager, LeaseTarget,
    LifecycleAuditEvent, LifecycleAuditSink, ManagerError, ManagerErrorCode, ReconcileStatus,
    StateStore,
};
use tahiti_protocol::{
    DirectoryCreateRequest, DirectoryCreateResult, ExecRequest, ExecResult, ExecTerminationKind,
    FileListRequest, FileListing, FileReadRequest, FileReadResult, FileWriteRequest,
    FileWriteResult, Lease, LeaseRenewRequest, MAX_EXEC_STREAM_BYTES, ProtocolVersion,
    SandboxClaim, SandboxSpec, SandboxState, SandboxStatus,
};
use tokio::sync::{Semaphore, watch};

use crate::{
    ServiceError, ServiceErrorKind,
    audit::{
        ControlAuditEvent, ControlAuditSink, ControlOperation, OperatorAuditEvent,
        OperatorAuditSink, OperatorOperation,
    },
    egress::{EgressAttachment, EgressGrants},
    guest::{DeliveryError, GuestDelivery},
    identity::IdentityPolicy,
    operator::{
        ExhaustedSandboxClear, ExhaustedSandboxCleared, OperatorContext, OperatorPolicy,
        RecoverOutcome, RetireOutcome, VolumeDestruction, VolumeLifecycleRequest, VolumeRecovered,
        VolumeRetired,
    },
    volumes::{VolumeLifecycleError, VolumeMountError, WorkspaceVolumes},
};

/// The most commands running at once across every sandbox. A further exec
/// is refused rather than queued.
pub const MAX_ACTIVE_EXECS: usize = 64;
/// The most ended leases one reconciliation pass reaps.
pub const MAX_REAPS_PER_PASS: usize = 32;

pub type PreflightFuture<'a> = Pin<Box<dyn Future<Output = Result<(), DriverError>> + Send + 'a>>;

/// The sandbox runtime the service drives: lease-bound creation, UID-bound
/// reaping, and a startup proof that the runtime is the one configured.
pub trait SandboxBackend: LeasedSandboxDriver + ReconcileDriver {
    /// Proves the runtime and its isolation before any request is served.
    fn preflight(&self) -> PreflightFuture<'_>;
}

impl SandboxBackend for tahiti_driver_k8s::KubernetesSandboxDriver {
    fn preflight(&self) -> PreflightFuture<'_> {
        Box::pin(Self::preflight(self))
    }
}

/// Everything a [`Service`] is built from.
pub struct ServiceParts<S, C> {
    pub manager: LeaseManager<S, C>,
    pub clock: C,
    pub backend: Arc<dyn SandboxBackend>,
    pub guests: Arc<dyn GuestDelivery>,
    pub identities: IdentityPolicy,
    pub control_audit: Arc<dyn ControlAuditSink>,
    pub lifecycle_audit: Arc<dyn LifecycleAuditSink>,
    pub exec_audit: Arc<dyn ExecAuditSink>,
    /// Where file writes and directory creation are audited (#77).
    pub file_audit: Arc<dyn FileAuditSink>,
    /// Keys the path references in file audit (ADR-043).
    pub references: Arc<Pseudonymizer>,
    /// How long every granted or renewed lease lasts.
    pub lease_duration_ms: u64,
    /// Each workspace's persistent volume, mounted into its sandbox. Without
    /// it, sandboxes get an ephemeral workspace.
    pub volumes: Option<Arc<dyn WorkspaceVolumes>>,
}

/// A lease's guest credentials, and the guest's address once its sandbox
/// is ready.
#[derive(Clone)]
struct Endpoint {
    authorization: AuthorizationContext,
    target: LeaseTarget,
    address: Option<SocketAddr>,
    credential: Arc<ManagerCredential>,
    /// The lease's egress grant, registered with the proxy, when it has one.
    grant: Option<EgressGrant>,
}

/// A guest whose address the service has found.
struct Located {
    endpoint: Endpoint,
    address: SocketAddr,
}

struct RuntimePolicy {
    identities: Arc<IdentityPolicy>,
    allowed_images: Option<Arc<HashSet<String>>>,
}

pub struct Service<S, C> {
    manager: Arc<LeaseManager<S, C>>,
    clock: C,
    backend: Arc<dyn SandboxBackend>,
    guests: Arc<dyn GuestDelivery>,
    /// Reloadable identity bindings and digest-pinned image allowlist (#202, #204).
    policy: RwLock<RuntimePolicy>,
    /// The operators, and where their commands are audited. Without them,
    /// no operator command is served.
    operators: OperatorPolicy,
    operator_audit: Option<Arc<dyn OperatorAuditSink>>,
    control_audit: Arc<dyn ControlAuditSink>,
    lifecycle_audit: Arc<dyn LifecycleAuditSink>,
    exec_audit: Arc<dyn ExecAuditSink>,
    file_audit: Arc<dyn FileAuditSink>,
    references: Arc<Pseudonymizer>,
    lease_duration_ms: u64,
    volumes: Option<Arc<dyn WorkspaceVolumes>>,
    /// The egress proxy, once attached. Until then no sandbox gets egress.
    egress: OnceLock<EgressAttachment>,
    issuer: GuestCredentialIssuer<C>,
    guest_client: GuestChannelClient<C>,
    /// Delivered guest credentials and found guests, by lease ID. The guest
    /// authority lives only in this process, so a restart forgets them and
    /// the next create replay or renewal delivers fresh credentials.
    endpoints: Mutex<HashMap<String, Endpoint>>,
    execs: Arc<Semaphore>,
    shutdown: watch::Sender<bool>,
    random: SystemRandom,
}

impl<S, C> fmt::Debug for Service<S, C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Service { redacted: true }")
    }
}

impl<S: StateStore + 'static, C: Clock + Clone + 'static> Service<S, C> {
    /// # Errors
    ///
    /// Returns an internal error when the guest credential authority cannot
    /// be created.
    pub fn new(parts: ServiceParts<S, C>) -> Result<Self, ServiceError> {
        let issuer = GuestCredentialIssuer::new(parts.clock.clone())
            .map_err(|_error| ServiceError::internal())?;
        Ok(Self {
            guest_client: GuestChannelClient::new(parts.clock.clone()),
            manager: Arc::new(parts.manager),
            clock: parts.clock,
            backend: parts.backend,
            guests: parts.guests,
            policy: RwLock::new(RuntimePolicy {
                identities: Arc::new(parts.identities),
                allowed_images: None,
            }),
            operators: OperatorPolicy::default(),
            operator_audit: None,
            control_audit: parts.control_audit,
            lifecycle_audit: parts.lifecycle_audit,
            exec_audit: parts.exec_audit,
            file_audit: parts.file_audit,
            references: parts.references,
            lease_duration_ms: parts.lease_duration_ms,
            volumes: parts.volumes,
            egress: OnceLock::new(),
            issuer,
            endpoints: Mutex::new(HashMap::new()),
            execs: Arc::new(Semaphore::new(MAX_ACTIVE_EXECS)),
            shutdown: watch::channel(false).0,
            random: SystemRandom::new(),
        })
    }

    #[must_use]
    pub fn identities(&self) -> Arc<IdentityPolicy> {
        Arc::clone(
            &self
                .policy
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .identities,
        )
    }

    #[must_use]
    pub fn allowed_images(&self) -> Option<Arc<HashSet<String>>> {
        self.policy
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .allowed_images
            .as_ref()
            .map(Arc::clone)
    }

    /// Serves the operator commands to `operators`, auditing each in
    /// `audit` before it acts (#145).
    ///
    /// # Errors
    ///
    /// `Internal` when an operator is also a workload: neither may act as
    /// the other.
    pub fn with_operators(
        mut self,
        operators: OperatorPolicy,
        audit: Arc<dyn OperatorAuditSink>,
    ) -> Result<Self, ServiceError> {
        let identities = self.identities();
        if operators
            .principals()
            .any(|principal| identities.binds(principal))
        {
            return Err(ServiceError::internal());
        }
        self.operators = operators;
        self.operator_audit = Some(audit);
        Ok(self)
    }

    #[must_use]
    pub const fn operators(&self) -> &OperatorPolicy {
        &self.operators
    }

    /// Restricts `createSandbox` to exact digest-pinned images in `images`.
    #[must_use]
    pub fn with_allowed_images(self, images: HashSet<String>) -> Self {
        self.policy
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .allowed_images = Some(Arc::new(images));
        self
    }

    /// Atomically replaces the active workload identity bindings and
    /// digest-pinned image allowlist (#204).
    ///
    /// Refuses the reload without mutating the active policy if any operator
    /// principal is also bound as a workload.
    ///
    /// # Errors
    ///
    /// Returns `Internal` when the candidate policy violates operator/workload
    /// separation.
    pub fn reload_policy(
        &self,
        identities: IdentityPolicy,
        allowed_images: Option<HashSet<String>>,
    ) -> Result<(), ServiceError> {
        if self
            .operators
            .principals()
            .any(|principal| identities.binds(principal))
        {
            return Err(ServiceError::internal());
        }
        let mut policy = self.policy.write().unwrap_or_else(PoisonError::into_inner);
        policy.identities = Arc::new(identities);
        policy.allowed_images = allowed_images.map(Arc::new);
        Ok(())
    }

    /// Attaches the egress proxy, which guests reach at `proxy` (ADR-059).
    /// From then on a sandbox that asks for `network.egress`, of an identity
    /// with egress rules, has its grant registered with `grants`.
    ///
    /// # Errors
    ///
    /// `Internal` when a proxy is already attached.
    pub fn attach_egress(
        &self,
        grants: Arc<dyn EgressGrants>,
        proxy: SocketAddr,
    ) -> Result<(), ServiceError> {
        self.egress
            .set(EgressAttachment { grants, proxy })
            .map_err(|_attached| ServiceError::internal())
    }

    /// A fresh server identity for the egress proxy, from the authority that
    /// signs every guest's egress certificate. It lives at most 15 minutes,
    /// so the proxy rotates it.
    ///
    /// # Errors
    ///
    /// `Internal` when the authority cannot issue it.
    pub fn proxy_identity(&self) -> Result<ProxyIdentity, ServiceError> {
        self.issuer
            .issue_proxy_identity()
            .map_err(|_error| ServiceError::internal())
    }

    /// The lease state the egress proxy checks every request against.
    #[must_use]
    pub fn leases(&self) -> Arc<LeaseManager<S, C>> {
        Arc::clone(&self.manager)
    }

    /// The trusted clock every lease and identity decision uses.
    ///
    /// # Errors
    ///
    /// Returns an internal error when trusted time is unavailable.
    pub fn now_unix_ms(&self) -> Result<u64, ServiceError> {
        self.clock
            .now_unix_ms()
            .map_err(|_error| ServiceError::internal())
    }

    /// Stops every running exec; their guests kill the process trees.
    pub fn shut_down(&self) {
        self.shutdown.send_replace(true);
    }

    /// `createSandbox`: claims `spec.sandbox_id` under `key`, delivers its
    /// guest credentials, creates the sandbox once, and finds its guest when
    /// it is ready. A replay returns the same lease; a replay of a claim that
    /// has ended reports `stopped` and creates nothing.
    ///
    /// # Errors
    ///
    /// `LeaseConflict` when another claim in the caller's workspace holds the
    /// sandbox or the key named another request, and `Internal` when audit, state, guest delivery, or
    /// the runtime fails. A runtime failure marks the sandbox `failed`; a
    /// failed delivery creates nothing and releases the claim.
    pub async fn create_sandbox(
        &self,
        authorization: &AuthorizationContext,
        key: &str,
        spec: SandboxSpec,
    ) -> Result<SandboxClaim, ServiceError> {
        let lease_id = self.new_lease_id()?;
        let request =
            IdempotentAcquireRequest::new(key, &lease_id, spec.clone(), self.lease_duration_ms)
                .map_err(|_error| ServiceError::invalid_request())?;
        self.record(
            ControlOperation::CreateSandbox,
            authorization,
            Some(&spec.sandbox_id),
            None,
        )?;
        // Disallowed images are refused before anything is claimed.
        if let Some(allowed) = self.allowed_images()
            && !allowed.contains(&spec.image)
        {
            tracing::warn!(
                operation = "create_sandbox",
                outcome = "denied",
                reason = "image_not_allowed"
            );
            return Err(ServiceError::new(ServiceErrorKind::Forbidden));
        }
        // Egress is refused before anything is claimed.
        let egress = requests_egress(&spec);
        if egress && !self.egress_allowed(authorization) {
            tracing::warn!(
                operation = "create_sandbox",
                outcome = "denied",
                reason = "egress_not_allowed"
            );
            return Err(ServiceError::new(ServiceErrorKind::Forbidden));
        }
        let lease = self
            .manager
            .acquire_idempotent(authorization, &request)
            .map_err(|error| acquire_error(&error))?;
        let target = LeaseTarget::new(&lease.lease_id, &lease.sandbox_id)
            .map_err(|_error| ServiceError::internal())?;
        let state = match self.manager.status(authorization, &target) {
            Ok(status) => status.state,
            Err(error) if is_ended(&error) => SandboxState::Stopped,
            Err(_error) => return Err(ServiceError::internal()),
        };
        let state = match state {
            SandboxState::Pending => {
                self.provision(authorization, key, &spec, &target, egress)
                    .await?
            }
            other => other,
        };
        Ok(SandboxClaim {
            version: ProtocolVersion::current(),
            sandbox_id: lease.sandbox_id,
            state,
            lease_id: lease.lease_id,
            expires_at_unix_ms: lease.expires_at_unix_ms,
        })
    }

    async fn provision(
        &self,
        authorization: &AuthorizationContext,
        key: &str,
        spec: &SandboxSpec,
        target: &LeaseTarget,
        egress: bool,
    ) -> Result<SandboxState, ServiceError> {
        let cancellation = CancellationToken::new();
        // The workspace volume is attached to this lease before any sandbox
        // exists, so a sandbox never starts on a volume another lease holds.
        let mount = match &self.volumes {
            Some(volumes) => match volumes
                .attach(authorization, target.lease_id(), &cancellation)
                .await
            {
                Ok(mount) => Some(mount),
                Err(error) => {
                    self.refuse(authorization, key, spec);
                    return Err(match error {
                        VolumeMountError::Conflict => {
                            ServiceError::new(ServiceErrorKind::LeaseConflict)
                        }
                        VolumeMountError::Unavailable => ServiceError::internal(),
                    });
                }
            },
            None => None,
        };
        // The guest's bundle exists before its sandbox does: the sandbox's
        // pod cannot start without it.
        if self
            .prepare_guest(authorization, target, egress)
            .await
            .is_err()
        {
            self.refuse(authorization, key, spec);
            return Err(ServiceError::internal());
        }
        let created = match &mount {
            Some(mount) => {
                self.backend
                    .create_leased_with_workspace(
                        authorization,
                        spec,
                        target.lease_id(),
                        mount,
                        &cancellation,
                    )
                    .await
            }
            None => {
                self.backend
                    .create_leased(authorization, spec, target.lease_id(), &cancellation)
                    .await
            }
        };
        let Ok(status) = created else {
            let _failed = self
                .manager
                .transition(authorization, target, SandboxState::Failed);
            return Err(ServiceError::internal());
        };
        if !matches!(status.state, SandboxState::Pending | SandboxState::Ready) {
            let _failed = self
                .manager
                .transition(authorization, target, SandboxState::Failed);
            return Ok(SandboxState::Failed);
        }
        if let Err(error) = self.manager.transition(authorization, target, status.state) {
            // The lease ended while the sandbox was being created, so
            // reconciliation may already have found nothing to reap and
            // released the workspace volume. Reap what was just created and
            // release again, so no sandbox outlives its lease or runs on a
            // volume it no longer holds.
            if is_ended(&error) {
                self.abandon(authorization, spec, target, &cancellation)
                    .await;
            }
            return Err(lease_error(&error));
        }
        if status.state == SandboxState::Ready {
            self.locate_guest(authorization, target).await;
        }
        Ok(status.state)
    }

    /// Nothing was created, so nothing is kept: the claim this key made is
    /// released, and the next reconciliation frees the sandbox ID for a
    /// retry and releases anything the lease was given.
    fn refuse(&self, authorization: &AuthorizationContext, key: &str, spec: &SandboxSpec) {
        let _released = self
            .manager
            .release_claim(authorization, key, &spec.sandbox_id);
    }

    /// Reaps the sandbox an ended lease's create left behind, and releases
    /// the lease's workspace volume, as reconciliation would. It is best
    /// effort: if it fails, the sandbox is left for an operator, and its
    /// claim still admits only one pod, so no second sandbox shares the
    /// disk.
    async fn abandon(
        &self,
        authorization: &AuthorizationContext,
        spec: &SandboxSpec,
        target: &LeaseTarget,
        cancellation: &CancellationToken,
    ) {
        let Ok(reconcile) = ReconcileTarget::new(
            spec.version,
            authorization.tenant(),
            authorization.workspace(),
            authorization.run(),
            target.lease_id(),
            target.sandbox_id(),
        ) else {
            return;
        };
        let backend = Backend {
            driver: self.backend.as_ref(),
            volumes: self.volumes.as_deref(),
            guests: self.guests.as_ref(),
        };
        if let Ok(Some(observation)) = backend.observe(&reconcile, cancellation).await {
            let _reaped = backend.reap(&reconcile, &observation, cancellation).await;
        }
    }

    /// Delivers the lease's guest credentials unless this process already
    /// did, as on a replay of a create that is still pending.
    async fn prepare_guest(
        &self,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
        egress: bool,
    ) -> Result<(), DeliveryError> {
        if self.endpoint_for(target.lease_id()).is_some() {
            return Ok(());
        }
        self.deliver(authorization, target, egress).await
    }

    /// Issues fresh guest credentials for the lease and hands them to the
    /// runtime. On success the service uses them from then on; a guest
    /// already found keeps its address, since the guest helper accepts the
    /// rotated bundle for the same binding.
    ///
    /// With `egress`, the lease's grant is registered with the proxy before
    /// the bundle that holds its certificate is delivered, and keeps the
    /// lease's interception authority. A failed registration delivers
    /// nothing; a failed first delivery revokes the grant it registered.
    async fn deliver(
        &self,
        authorization: &AuthorizationContext,
        target: &LeaseTarget,
        egress: bool,
    ) -> Result<(), DeliveryError> {
        let previous = self
            .endpoint_for(target.lease_id())
            .and_then(|endpoint| endpoint.grant);
        let attachment = if egress {
            Some(self.egress.get().ok_or(DeliveryError)?)
        } else {
            None
        };
        let issued = match attachment {
            Some(attachment) => self.issuer.issue_egress(
                &self.manager,
                authorization,
                target,
                attachment.proxy,
                previous.as_ref(),
            ),
            None => self.issuer.issue(&self.manager, authorization, target),
        }
        .map_err(|_error| DeliveryError)?;
        let grant = issued.egress_grant().cloned();
        if let (Some(attachment), Some(grant)) = (attachment, &grant) {
            attachment
                .grants
                .register(grant.clone())
                .map_err(|_error| DeliveryError)?;
        }
        let (bundle, credential) = issued.into_parts();
        if let Err(error) = self.guests.deliver(authorization, target, bundle).await {
            if let (Some(attachment), Some(grant), None) = (attachment, &grant, &previous) {
                attachment.grants.revoke(grant.name());
            }
            return Err(error);
        }
        let mut endpoints = self.endpoints.lock().map_err(|_error| DeliveryError)?;
        let address = endpoints
            .get(target.lease_id())
            .and_then(|endpoint| endpoint.address);
        endpoints.insert(
            target.lease_id().to_owned(),
            Endpoint {
                authorization: authorization.clone(),
                target: target.clone(),
                address,
                credential: Arc::new(credential),
                grant,
            },
        );
        Ok(())
    }

    /// Whether a proxy is attached and the caller's identity has egress
    /// rules.
    fn egress_allowed(&self, authorization: &AuthorizationContext) -> bool {
        self.egress.get().is_some() && self.identities().allows_egress(authorization)
    }

    /// Whether the lease's guest has egress: its current grant says so, or,
    /// after a restart forgot it, the spec the lease was claimed with asked
    /// for it and is still allowed.
    fn lease_has_egress(&self, authorization: &AuthorizationContext, target: &LeaseTarget) -> bool {
        match self.endpoint_for(target.lease_id()) {
            Some(endpoint) => endpoint.grant.is_some(),
            None => {
                self.egress_allowed(authorization)
                    && self
                        .manager
                        .lease_spec(authorization, target)
                        .ok()
                        .flatten()
                        .is_some_and(|spec| requests_egress(&spec))
            }
        }
    }

    /// Records where the ready sandbox's guest listens. Until it is found,
    /// the lease's exec and file operations refuse.
    async fn locate_guest(&self, authorization: &AuthorizationContext, target: &LeaseTarget) {
        if self.endpoint_for(target.lease_id()).is_none() {
            return;
        }
        if let Ok(address) = self.guests.locate(authorization, target).await
            && let Ok(mut endpoints) = self.endpoints.lock()
            && let Some(endpoint) = endpoints.get_mut(target.lease_id())
        {
            endpoint.address = Some(address);
        }
    }

    /// `releaseSandbox`: releases the claim `key` made on `sandbox_id`.
    /// Release is idempotent and always reports `stopped`; reconciliation
    /// reaps the sandbox.
    ///
    /// # Errors
    ///
    /// `ExpiredIdentity` for an expired credential and `Internal` when audit
    /// or state fails.
    pub fn release_sandbox(
        &self,
        authorization: &AuthorizationContext,
        key: &str,
        sandbox_id: &str,
    ) -> Result<SandboxStatus, ServiceError> {
        self.record(
            ControlOperation::ReleaseSandbox,
            authorization,
            Some(sandbox_id),
            None,
        )?;
        let status = self
            .manager
            .release_claim(authorization, key, sandbox_id)
            .map_err(|error| match error.code() {
                ManagerErrorCode::InvalidRequest => ServiceError::invalid_request(),
                ManagerErrorCode::ExpiredAuthorization => {
                    ServiceError::new(ServiceErrorKind::ExpiredIdentity)
                }
                _ => ServiceError::internal(),
            })?;
        // The released lease's egress grant is revoked at once.
        self.forget_ended_endpoints();
        Ok(status)
    }

    /// `getLease`: the caller's active lease.
    ///
    /// # Errors
    ///
    /// `Forbidden` for an unknown lease or another workload's, which look the
    /// same, and `StaleLease` for the caller's own ended lease.
    pub fn get_lease(
        &self,
        authorization: &AuthorizationContext,
        lease_id: &str,
    ) -> Result<Lease, ServiceError> {
        self.record(
            ControlOperation::GetLease,
            authorization,
            None,
            Some(lease_id),
        )?;
        self.manager
            .lease_by_id(authorization, lease_id)
            .map_err(|error| match error.code() {
                ManagerErrorCode::NotFound => ServiceError::new(ServiceErrorKind::Forbidden),
                ManagerErrorCode::StaleLease => ServiceError::stale_lease(),
                ManagerErrorCode::InvalidRequest => ServiceError::invalid_request(),
                _ => ServiceError::internal(),
            })
    }

    /// `renewLease`: extends the caller's active lease by the configured
    /// duration and delivers fresh guest credentials to its sandbox.
    ///
    /// # Errors
    ///
    /// `StaleLease` for a released, expired, superseded, or foreign lease.
    pub async fn renew_lease(
        &self,
        authorization: &AuthorizationContext,
        lease_id: &str,
        request: &LeaseRenewRequest,
    ) -> Result<Lease, ServiceError> {
        let target = LeaseTarget::new(lease_id, &request.sandbox_id)
            .map_err(|_error| ServiceError::invalid_request())?;
        self.record(
            ControlOperation::RenewLease,
            authorization,
            Some(&request.sandbox_id),
            Some(lease_id),
        )?;
        let lease = self
            .manager
            .renew(authorization, &target, self.lease_duration_ms)
            .map_err(|error| lease_error(&error))?;
        // Rotate the guest's credentials, or deliver fresh ones after a
        // restart forgot them. A failed rotation keeps the current ones,
        // which still work until their own expiry.
        let state = self
            .manager
            .status(authorization, &target)
            .map(|status| status.state);
        if matches!(state, Ok(SandboxState::Pending | SandboxState::Ready)) {
            let egress = self.lease_has_egress(authorization, &target);
            let _delivered = self.deliver(authorization, &target, egress).await;
        }
        if state == Ok(SandboxState::Ready) {
            self.locate_guest(authorization, &target).await;
        }
        Ok(lease)
    }

    /// `execSandbox`: starts the command in the lease's guest and returns
    /// once it is accepted. The command runs until it exits, times out, or
    /// the lease ends; its output is not returned (ADR-009).
    ///
    /// # Errors
    ///
    /// `StaleLease` for a lease that cannot act, `Forbidden` without the
    /// exec scope, `GuestUnavailable` without a delivered guest, and
    /// `Internal` when audit fails or [`MAX_ACTIVE_EXECS`] are running.
    pub fn exec(
        self: &Arc<Self>,
        authorization: &AuthorizationContext,
        lease_id: &str,
        request: ExecRequest,
    ) -> Result<(), ServiceError> {
        self.record(
            ControlOperation::ExecSandbox,
            authorization,
            Some(&request.sandbox_id),
            Some(lease_id),
        )?;
        let located = self.endpoint(authorization, lease_id, &request.sandbox_id)?;
        if !request.scopes.iter().any(|scope| scope == EXEC_SCOPE) {
            return Err(ServiceError::new(ServiceErrorKind::Forbidden));
        }
        let permit = Arc::clone(&self.execs)
            .try_acquire_owned()
            .map_err(|_error| ServiceError::internal())?;
        let service = Arc::clone(self);
        let mut shutdown = self.shutdown.subscribe();
        tokio::spawn(async move {
            let _permit = permit;
            let session = ExecSession {
                manager: &service.manager,
                authorization: &located.endpoint.authorization,
                target: &located.endpoint.target,
                credential: &located.endpoint.credential,
                address: located.address,
                audit: service.exec_audit.as_ref(),
            };
            let cancel = async move {
                let _stopped = shutdown.wait_for(|stopped| *stopped).await;
            };
            // The exec audit records how the command ended.
            let _termination = service
                .guest_client
                .exec(&session, &request, cancel, |_stream, _chunk| {})
                .await;
        });
        Ok(())
    }

    /// `execSandbox` (protocol 1.9+): runs the command in the leased guest,
    /// captures up to [`MAX_EXEC_STREAM_BYTES`] of stdout and stderr each, and
    /// returns the bounded [`ExecResult`].
    ///
    /// Output bytes are never written to audit logs, tracing logs, or error
    /// envelopes.
    ///
    /// # Errors
    ///
    /// The errors of [`Service::exec`], plus `InvalidRequest` when the guest
    /// rejects the command or `GuestUnavailable` when the guest channel fails.
    pub async fn exec_and_wait(
        &self,
        authorization: &AuthorizationContext,
        lease_id: &str,
        request: &ExecRequest,
    ) -> Result<ExecResult, ServiceError> {
        self.record(
            ControlOperation::ExecSandbox,
            authorization,
            Some(&request.sandbox_id),
            Some(lease_id),
        )?;
        let located = self.endpoint(authorization, lease_id, &request.sandbox_id)?;
        if !request.scopes.iter().any(|scope| scope == EXEC_SCOPE) {
            return Err(ServiceError::new(ServiceErrorKind::Forbidden));
        }
        let _permit = Arc::clone(&self.execs)
            .try_acquire_owned()
            .map_err(|_error| ServiceError::internal())?;
        let mut shutdown = self.shutdown.subscribe();
        let session = ExecSession {
            manager: &self.manager,
            authorization: &located.endpoint.authorization,
            target: &located.endpoint.target,
            credential: &located.endpoint.credential,
            address: located.address,
            audit: self.exec_audit.as_ref(),
        };
        let cancel = async move {
            let _stopped = shutdown.wait_for(|stopped| *stopped).await;
        };
        let mut capture = OutputCapture::default();
        let started = std::time::Instant::now();
        let termination = self
            .guest_client
            .exec(&session, request, cancel, |stream, chunk| {
                capture.push(stream, chunk);
            })
            .await
            .map_err(|error| guest_error(&error))?;
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        capture.into_result(termination, duration_ms)
    }

    /// `readFile`.
    ///
    /// # Errors
    ///
    /// The lease and guest errors of [`Service::exec`], and
    /// `InvalidRequest` when the guest refuses the path.
    pub async fn read_file(
        &self,
        authorization: &AuthorizationContext,
        lease_id: &str,
        request: &FileReadRequest,
    ) -> Result<FileReadResult, ServiceError> {
        self.record(
            ControlOperation::ReadFile,
            authorization,
            Some(&request.sandbox_id),
            Some(lease_id),
        )?;
        let endpoint = self.endpoint(authorization, lease_id, &request.sandbox_id)?;
        self.guest_client
            .read_file(&self.session(&endpoint), request)
            .await
            .map_err(|error| guest_error(&error))
    }

    /// `listFiles`.
    ///
    /// # Errors
    ///
    /// The errors of [`Service::read_file`].
    pub async fn list_files(
        &self,
        authorization: &AuthorizationContext,
        lease_id: &str,
        request: &FileListRequest,
    ) -> Result<FileListing, ServiceError> {
        self.record(
            ControlOperation::ListFiles,
            authorization,
            Some(&request.sandbox_id),
            Some(lease_id),
        )?;
        let endpoint = self.endpoint(authorization, lease_id, &request.sandbox_id)?;
        self.guest_client
            .list_files(&self.session(&endpoint), request)
            .await
            .map_err(|error| guest_error(&error))
    }

    /// `writeFile`.
    ///
    /// # Errors
    ///
    /// The errors of [`Service::read_file`].
    pub async fn write_file(
        &self,
        authorization: &AuthorizationContext,
        lease_id: &str,
        request: &FileWriteRequest,
        content: &[u8],
    ) -> Result<FileWriteResult, ServiceError> {
        self.record(
            ControlOperation::WriteFile,
            authorization,
            Some(&request.sandbox_id),
            Some(lease_id),
        )?;
        let endpoint = self.endpoint(authorization, lease_id, &request.sandbox_id)?;
        let binding = workspace_binding(authorization);
        self.guest_client
            .write_file(
                &self.session(&endpoint),
                &self.file_audit(&binding),
                request,
                content,
            )
            .await
            .map_err(|error| guest_error(&error))
    }

    /// `createDirectory`.
    ///
    /// # Errors
    ///
    /// The errors of [`Service::read_file`].
    pub async fn create_directory(
        &self,
        authorization: &AuthorizationContext,
        lease_id: &str,
        request: &DirectoryCreateRequest,
    ) -> Result<DirectoryCreateResult, ServiceError> {
        self.record(
            ControlOperation::CreateDirectory,
            authorization,
            Some(&request.sandbox_id),
            Some(lease_id),
        )?;
        let endpoint = self.endpoint(authorization, lease_id, &request.sandbox_id)?;
        let binding = workspace_binding(authorization);
        self.guest_client
            .create_directory(
                &self.session(&endpoint),
                &self.file_audit(&binding),
                request,
            )
            .await
            .map_err(|error| guest_error(&error))
    }

    /// One reconciliation pass: marks expired leases, then reaps up to
    /// [`MAX_REAPS_PER_PASS`] ended sandboxes, each UID-bound and audited
    /// before deletion. Returns how many were reaped or found already gone.
    ///
    /// # Errors
    ///
    /// Returns an internal error when state, audit, or the runtime fails, or
    /// a sandbox has exhausted its cleanup retries. The pass stops there; the
    /// next pass retries.
    pub async fn reconcile(&self) -> Result<usize, ServiceError> {
        self.manager
            .expire()
            .map_err(|_error| ServiceError::internal())?;
        let cancellation = CancellationToken::new();
        let backend = Backend {
            driver: self.backend.as_ref(),
            volumes: self.volumes.as_deref(),
            guests: self.guests.as_ref(),
        };
        let audit = Lifecycle(self.lifecycle_audit.as_ref());
        let mut reaped = 0;
        let mut outcome = Ok(());
        for _pass in 0..MAX_REAPS_PER_PASS {
            match self
                .manager
                .reconcile_once(&backend, &audit, &cancellation)
                .await
            {
                Ok(report) if report.status() == ReconcileStatus::NoWork => break,
                Ok(_report) => reaped += 1,
                Err(_error) => {
                    outcome = Err(ServiceError::internal());
                    break;
                }
            }
        }
        self.forget_ended_endpoints();
        outcome.map(|()| reaped)
    }

    /// Operator command: finishes the cleanup of a sandbox whose retries
    /// are exhausted, so its ID can be leased again (#145). The sandbox's
    /// resource is deleted only by the UID the operator confirmed, and its
    /// guest credentials and workspace volume are released as after any
    /// cleanup.
    ///
    /// # Errors
    ///
    /// `Forbidden` for a tenant the operator does not manage, before any
    /// audit or effect; `SandboxLive` for a live lease or a cleanup with
    /// retries left; `ResourceUnconfirmed` for a running resource under
    /// another UID; and `Internal` when audit, state, or the cluster fails,
    /// which leaves the record reserved for a retry.
    pub async fn clear_exhausted_sandbox(
        &self,
        operator: &OperatorContext,
        request: &ExhaustedSandboxClear,
    ) -> Result<ExhaustedSandboxCleared, ServiceError> {
        let cleanup = ExhaustedCleanup::new(
            &request.tenant,
            &request.workspace,
            &request.sandbox_id,
            &request.lease_id,
            request.resource_uid.as_deref(),
        )
        .map_err(|_error| ServiceError::invalid_request())?;
        if !self.operators.manages(operator, cleanup.tenant()) {
            return Err(ServiceError::new(ServiceErrorKind::Forbidden));
        }
        let audit = self
            .operator_audit
            .as_ref()
            .ok_or(ServiceError::internal())?;
        audit
            .record(&OperatorAuditEvent::clear_exhausted(
                operator.principal(),
                &cleanup,
                self.now_unix_ms()?,
            ))
            .map_err(|_error| ServiceError::internal())?;
        let backend = Backend {
            driver: self.backend.as_ref(),
            volumes: self.volumes.as_deref(),
            guests: self.guests.as_ref(),
        };
        let status = self
            .manager
            .clear_exhausted(
                &cleanup,
                &backend,
                &Lifecycle(self.lifecycle_audit.as_ref()),
                &CancellationToken::new(),
            )
            .await
            .map_err(|error| match error.code() {
                ManagerErrorCode::NotExhausted => ServiceError::new(ServiceErrorKind::SandboxLive),
                ManagerErrorCode::ResourceUnconfirmed => {
                    ServiceError::new(ServiceErrorKind::ResourceUnconfirmed)
                }
                ManagerErrorCode::InvalidRequest => ServiceError::invalid_request(),
                _ => ServiceError::internal(),
            })?;
        self.forget_ended_endpoints();
        Ok(ExhaustedSandboxCleared {
            version: ProtocolVersion::current(),
            outcome: status.into(),
        })
    }

    /// Operator command: quarantines a workspace's detached volume for
    /// destruction (#189). From then on it never mounts. The reply names
    /// the key to destroy, and whether any other workspace uses it.
    ///
    /// # Errors
    ///
    /// See [`Self::volume_command`]; `VolumeAttached` while a sandbox holds
    /// the volume.
    pub async fn retire_volume(
        &self,
        operator: &OperatorContext,
        request: &VolumeLifecycleRequest,
    ) -> Result<VolumeRetired, ServiceError> {
        let volumes = self.volume_command(operator, request, OperatorOperation::RetireVolume)?;
        let retirement = volumes
            .retire(&request.tenant, &request.workspace, &request.resource_uid)
            .await
            .map_err(volume_error)?;
        Ok(VolumeRetired {
            version: ProtocolVersion::current(),
            outcome: if retirement.already_retired() {
                RetireOutcome::AlreadyRetired
            } else {
                RetireOutcome::Retired
            },
            key_name: retirement.key_name().to_owned(),
            key_exclusive: retirement.key_exclusive(),
        })
    }

    /// Operator command: returns a retired volume to service, while its
    /// disk is intact and its key still verifies.
    ///
    /// # Errors
    ///
    /// See [`Self::volume_command`]; `VolumeUnrecoverable` for a volume
    /// being deleted or whose disk is gone, and `Internal` for a key that
    /// no longer verifies.
    pub async fn recover_volume(
        &self,
        operator: &OperatorContext,
        request: &VolumeLifecycleRequest,
    ) -> Result<VolumeRecovered, ServiceError> {
        let volumes = self.volume_command(operator, request, OperatorOperation::RecoverVolume)?;
        let changed = volumes
            .recover(&request.tenant, &request.workspace, &request.resource_uid)
            .await
            .map_err(volume_error)?;
        Ok(VolumeRecovered {
            version: ProtocolVersion::current(),
            outcome: if changed {
                RecoverOutcome::Recovered
            } else {
                RecoverOutcome::AlreadyActive
            },
        })
    }

    /// Operator command: the retired volume's key state. Only `purged`
    /// means its data is unrecoverable. It changes nothing.
    ///
    /// # Errors
    ///
    /// See [`Self::volume_command`]; `VolumeNotRetired` for a volume that
    /// is not retired, and `Internal` for an uncertain answer.
    pub async fn confirm_volume_destroyed(
        &self,
        operator: &OperatorContext,
        request: &VolumeLifecycleRequest,
    ) -> Result<VolumeDestruction, ServiceError> {
        let volumes =
            self.volume_command(operator, request, OperatorOperation::ConfirmVolumeDestroyed)?;
        let state = volumes
            .confirm_destroyed(&request.tenant, &request.workspace, &request.resource_uid)
            .await
            .map_err(volume_error)?;
        Ok(VolumeDestruction {
            version: ProtocolVersion::current(),
            key: state.into(),
        })
    }

    /// Authorizes and audits one volume command: `Forbidden` for a tenant
    /// the operator does not manage, before any audit or effect; then the
    /// operator audit event, without which it is `Internal`. A service
    /// without workspace volumes has none to manage, which is `Internal`.
    fn volume_command(
        &self,
        operator: &OperatorContext,
        request: &VolumeLifecycleRequest,
        operation: OperatorOperation,
    ) -> Result<&dyn WorkspaceVolumes, ServiceError> {
        if !self.operators.manages(operator, &request.tenant) {
            return Err(ServiceError::new(ServiceErrorKind::Forbidden));
        }
        let volumes = self.volumes.as_deref().ok_or(ServiceError::internal())?;
        let audit = self
            .operator_audit
            .as_ref()
            .ok_or(ServiceError::internal())?;
        audit
            .record(&OperatorAuditEvent::volume(
                operation,
                operator.principal(),
                request,
                self.now_unix_ms()?,
            ))
            .map_err(|_error| ServiceError::internal())?;
        Ok(volumes)
    }

    /// Forgets the credentials of every ended lease and revokes its egress
    /// grant.
    fn forget_ended_endpoints(&self) {
        let mut ended = Vec::new();
        if let Ok(mut endpoints) = self.endpoints.lock() {
            endpoints.retain(|_lease, endpoint| {
                let active = self
                    .manager
                    .active_lease(&endpoint.authorization, &endpoint.target)
                    .is_ok();
                if !active && let Some(grant) = &endpoint.grant {
                    ended.push(grant.name().to_owned());
                }
                active
            });
        }
        if let Some(attachment) = self.egress.get() {
            for name in ended {
                attachment.grants.revoke(&name);
            }
        }
    }

    fn endpoint_for(&self, lease_id: &str) -> Option<Endpoint> {
        self.endpoints
            .lock()
            .ok()
            .and_then(|endpoints| endpoints.get(lease_id).cloned())
    }

    /// The guest endpoint of the caller's active lease on `sandbox_id`.
    fn endpoint(
        &self,
        authorization: &AuthorizationContext,
        lease_id: &str,
        sandbox_id: &str,
    ) -> Result<Located, ServiceError> {
        let target = LeaseTarget::new(lease_id, sandbox_id)
            .map_err(|_error| ServiceError::invalid_request())?;
        self.manager
            .active_lease(authorization, &target)
            .map_err(|error| lease_error(&error))?;
        self.endpoint_for(lease_id)
            .filter(|endpoint| endpoint.target == target)
            .and_then(|endpoint| {
                endpoint
                    .address
                    .map(|address| Located { endpoint, address })
            })
            .ok_or(ServiceError::new(ServiceErrorKind::GuestUnavailable))
    }

    /// File operation audit for one workspace.
    fn file_audit<'a>(&'a self, workspace_binding: &'a str) -> FileAudit<'a> {
        FileAudit {
            sink: self.file_audit.as_ref(),
            references: &self.references,
            workspace_binding,
        }
    }

    fn session<'a>(&'a self, located: &'a Located) -> FileSession<'a, S, C> {
        FileSession {
            manager: &self.manager,
            authorization: &located.endpoint.authorization,
            target: &located.endpoint.target,
            credential: &located.endpoint.credential,
            address: located.address,
        }
    }

    fn record(
        &self,
        operation: ControlOperation,
        authorization: &AuthorizationContext,
        sandbox_id: Option<&str>,
        lease_id: Option<&str>,
    ) -> Result<(), ServiceError> {
        let event = ControlAuditEvent::new(
            operation,
            authorization,
            sandbox_id,
            lease_id,
            self.now_unix_ms()?,
        );
        self.control_audit
            .record(&event)
            .map_err(|_error| ServiceError::internal())
    }

    /// A fresh, unguessable lease ID: `lease_` and 32 hexadecimal digits.
    fn new_lease_id(&self) -> Result<String, ServiceError> {
        use std::fmt::Write as _;
        let mut bytes = [0_u8; 16];
        self.random
            .fill(&mut bytes)
            .map_err(|_error| ServiceError::internal())?;
        Ok(bytes.iter().fold(String::from("lease_"), |mut text, byte| {
            let _written = write!(text, "{byte:02x}");
            text
        }))
    }
}

const fn volume_error(error: VolumeLifecycleError) -> ServiceError {
    ServiceError::new(match error {
        VolumeLifecycleError::Invalid => ServiceErrorKind::InvalidRequest,
        VolumeLifecycleError::Unconfirmed => ServiceErrorKind::VolumeUnconfirmed,
        VolumeLifecycleError::Attached => ServiceErrorKind::VolumeAttached,
        VolumeLifecycleError::NotRetired => ServiceErrorKind::VolumeNotRetired,
        VolumeLifecycleError::Unrecoverable => ServiceErrorKind::VolumeUnrecoverable,
        VolumeLifecycleError::Unverifiable => ServiceErrorKind::VolumeUnverifiable,
        VolumeLifecycleError::Unavailable => ServiceErrorKind::Internal,
    })
}

fn requests_egress(spec: &SandboxSpec) -> bool {
    spec.scopes.iter().any(|scope| scope == EGRESS_SCOPE)
}

const fn is_ended(error: &ManagerError) -> bool {
    matches!(
        error.code(),
        ManagerErrorCode::StaleLease | ManagerErrorCode::NotFound
    )
}

fn acquire_error(error: &ManagerError) -> ServiceError {
    match error.code() {
        ManagerErrorCode::Conflict => ServiceError::new(ServiceErrorKind::LeaseConflict),
        ManagerErrorCode::InvalidRequest => ServiceError::invalid_request(),
        ManagerErrorCode::ExpiredAuthorization => {
            ServiceError::new(ServiceErrorKind::ExpiredIdentity)
        }
        _ => ServiceError::internal(),
    }
}

/// A lease that cannot act, including another workload's, is `stale_lease`.
fn lease_error(error: &ManagerError) -> ServiceError {
    match error.code() {
        ManagerErrorCode::NotFound | ManagerErrorCode::StaleLease => ServiceError::stale_lease(),
        ManagerErrorCode::InvalidRequest => ServiceError::invalid_request(),
        ManagerErrorCode::ExpiredAuthorization => {
            ServiceError::new(ServiceErrorKind::ExpiredIdentity)
        }
        _ => ServiceError::internal(),
    }
}

/// The caller's workspace binding: the one artifact references use
/// (ADR-043), so a path reference never correlates across workspaces.
fn workspace_binding(authorization: &AuthorizationContext) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hasher = Sha256::new();
    for part in [
        "tahiti-artifact-workspace-v1",
        authorization.tenant(),
        authorization.workspace(),
    ] {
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
        .collect()
}

fn guest_error(error: &GuestChannelError) -> ServiceError {
    match error.code() {
        GuestChannelErrorCode::Forbidden => ServiceError::new(ServiceErrorKind::Forbidden),
        GuestChannelErrorCode::InvalidRequest
        | GuestChannelErrorCode::ChecksumMismatch
        | GuestChannelErrorCode::Rejected
        | GuestChannelErrorCode::NotFound
        | GuestChannelErrorCode::NotADirectory
        | GuestChannelErrorCode::IsADirectory
        | GuestChannelErrorCode::UnsupportedFileType
        | GuestChannelErrorCode::AlreadyExists
        | GuestChannelErrorCode::QuotaExceeded => ServiceError::invalid_request(),
        GuestChannelErrorCode::Audit | GuestChannelErrorCode::Internal => ServiceError::internal(),
        GuestChannelErrorCode::Unconfirmed => ServiceError::new(ServiceErrorKind::Unconfirmed),
        GuestChannelErrorCode::Expired
        | GuestChannelErrorCode::Unauthenticated
        | GuestChannelErrorCode::Unavailable
        | GuestChannelErrorCode::InvalidResponse
        | GuestChannelErrorCode::InvalidBundle
        | GuestChannelErrorCode::InvalidConfiguration
        | GuestChannelErrorCode::Privileged => {
            ServiceError::new(ServiceErrorKind::GuestUnavailable)
        }
    }
}

/// Lends the backend to the manager's reconciliation, which takes a sized
/// driver, and, once an ended lease's sandbox is gone, withdraws its guest
/// credentials (ADR-058) and releases its workspace volume (ADR-057).
///
/// The release is part of the manager's cleanup step: if it fails, the step
/// fails and the manager retries it from its durable state, so no release
/// is lost to an outage or a restart.
struct Backend<'a> {
    driver: &'a dyn SandboxBackend,
    volumes: Option<&'a dyn WorkspaceVolumes>,
    guests: &'a dyn GuestDelivery,
}

impl Backend<'_> {
    async fn release(
        &self,
        target: &ReconcileTarget,
        cancellation: &CancellationToken,
    ) -> Result<(), DriverError> {
        // Withdrawal is idempotent, so it goes first: a retry after a failed
        // volume release withdraws again and moves on.
        self.guests
            .withdraw(target)
            .await
            .map_err(|_error| DriverError::internal())?;
        match self.volumes {
            Some(volumes) => volumes
                .release(
                    target.tenant(),
                    target.workspace(),
                    target.lease_id(),
                    cancellation,
                )
                .await
                .map_err(|_error| DriverError::internal()),
            None => Ok(()),
        }
    }
}

impl ReconcileDriver for Backend<'_> {
    fn observe<'a>(
        &'a self,
        target: &'a ReconcileTarget,
        cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, Option<ReconcileObservation>> {
        Box::pin(async move {
            let observation = self.driver.observe(target, cancellation).await?;
            // Nothing to reap, so the cleanup ends here: release now.
            if observation.is_none() {
                self.release(target, cancellation).await?;
            }
            Ok(observation)
        })
    }

    fn reap<'a>(
        &'a self,
        target: &'a ReconcileTarget,
        observation: &'a ReconcileObservation,
        cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, ()> {
        Box::pin(async move {
            self.driver.reap(target, observation, cancellation).await?;
            self.release(target, cancellation).await
        })
    }
}

struct Lifecycle<'a>(&'a dyn LifecycleAuditSink);

impl LifecycleAuditSink for Lifecycle<'_> {
    fn record(&self, event: &LifecycleAuditEvent) -> Result<(), AuditSinkError> {
        self.0.record(event)
    }
}

#[derive(Default)]
struct OutputCapture {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
    stderr_truncated: bool,
}

impl OutputCapture {
    fn push(&mut self, stream: OutputStream, chunk: &[u8]) {
        let (buffer, truncated) = match stream {
            OutputStream::Stdout => (&mut self.stdout, &mut self.stdout_truncated),
            OutputStream::Stderr => (&mut self.stderr, &mut self.stderr_truncated),
        };
        let remaining = MAX_EXEC_STREAM_BYTES.saturating_sub(buffer.len());
        if remaining > 0 {
            let take = chunk.len().min(remaining);
            buffer.extend_from_slice(&chunk[..take]);
            if take < chunk.len() {
                *truncated = true;
            }
        } else if !chunk.is_empty() {
            *truncated = true;
        }
    }

    fn into_result(
        mut self,
        termination: ExecTermination,
        duration_ms: u64,
    ) -> Result<ExecResult, ServiceError> {
        let (kind, exit_code, signal) = match termination {
            ExecTermination::Exited { code } => (ExecTerminationKind::Exited, Some(code), None),
            ExecTermination::Signaled { signal } => {
                (ExecTerminationKind::Signaled, None, Some(signal))
            }
            ExecTermination::TimedOut => (ExecTerminationKind::TimedOut, None, None),
            ExecTermination::OutputLimitExceeded => {
                if !self.stdout_truncated && !self.stderr_truncated {
                    self.stdout_truncated = true;
                    self.stderr_truncated = true;
                }
                (ExecTerminationKind::OutputLimitExceeded, None, None)
            }
            ExecTermination::Cancelled => (ExecTerminationKind::Cancelled, None, None),
        };
        let stdout =
            ExecResult::encode_stream(&self.stdout).map_err(|_error| ServiceError::internal())?;
        let stderr =
            ExecResult::encode_stream(&self.stderr).map_err(|_error| ServiceError::internal())?;
        Ok(ExecResult {
            version: ProtocolVersion::current(),
            termination: kind,
            exit_code,
            signal,
            stdout,
            stderr,
            stdout_truncated: self.stdout_truncated,
            stderr_truncated: self.stderr_truncated,
            duration_ms,
        })
    }
}
