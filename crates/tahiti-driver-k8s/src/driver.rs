use std::{net::SocketAddr, sync::Arc};

use kube::Client;
use tahiti_auth::AuthorizationContext;
use tahiti_driver::{
    CancellationToken, DriverError, DriverFuture, LeasedSandboxDriver, ReconcileDriver,
    ReconcileFuture, ReconcileObservation, ReconcileTarget, SandboxDriver, SandboxTarget,
    WorkspaceMount,
};
use tahiti_protocol::{SandboxSpec, SandboxState, SandboxStatus, negotiate};

use crate::{
    RuntimeAuditSink, RuntimeProfile,
    api::{
        ApiError, KubeResourceApi, KubeRuntimeClasses, KubeSecrets, ResourceApi, RuntimeClassApi,
        SecretApi,
    },
    config::KubernetesDriverConfig,
    guest::{
        GUEST_EGRESS_POLICY_NAME, GUEST_INGRESS_POLICY_NAME, MAX_GUEST_BUNDLE_BYTES,
        MAX_INTERCEPTION_AUTHORITY_BYTES, bundle_labels, bundle_secret_for_lease, guest_address,
        is_guest_egress, is_guest_ingress, render_bundle_secret, render_guest_egress_policy,
        render_guest_ingress_policy,
    },
    manifest::{
        ISOLATION_POLICY_NAME, LEASE_LABEL, is_hardened, is_isolating, label_value, owner_labels,
        owns, owns_reconciliation, reconciliation_name, render_isolation_policy,
        render_leased_sandbox, render_sandbox_for, resource_name, spec_matches,
    },
    runtime::check,
    state::map_state,
};

/// The resource name a preflight runtime decision is audited under; it names
/// no sandbox and no tenant.
const PREFLIGHT_RESOURCE: &str = "preflight";

pub struct KubernetesSandboxDriver {
    api: Arc<dyn ResourceApi>,
    policies: Arc<dyn ResourceApi>,
    secrets: Arc<dyn SecretApi>,
    runtimes: Arc<dyn RuntimeClassApi>,
    audit: Arc<dyn RuntimeAuditSink>,
    profile: RuntimeProfile,
    manager_namespace: String,
    /// The egress proxy's port on the service's pods, when it runs one.
    guest_egress_port: Option<u16>,
}

impl KubernetesSandboxDriver {
    /// Creates a driver from an existing Kubernetes client.
    ///
    /// The client needs `create` and `get` on `networkpolicies` and
    /// `create`, `patch`, and `delete` on `secrets` in the namespace, and
    /// `get` on cluster-scoped `runtimeclasses`, in addition to the Sandbox
    /// resource permissions. Every create's runtime decision is recorded in
    /// `audit` before the sandbox is created.
    #[must_use]
    pub fn new(
        client: Client,
        config: &KubernetesDriverConfig,
        audit: Arc<dyn RuntimeAuditSink>,
    ) -> Self {
        Self {
            api: Arc::new(KubeResourceApi::sandboxes(
                client.clone(),
                config.namespace(),
            )),
            policies: Arc::new(KubeResourceApi::network_policies(
                client.clone(),
                config.namespace(),
            )),
            secrets: Arc::new(KubeSecrets::new(client.clone(), config.namespace())),
            runtimes: Arc::new(KubeRuntimeClasses::new(client)),
            audit,
            profile: config.runtime_profile(),
            manager_namespace: config.manager_namespace().to_owned(),
            guest_egress_port: config.guest_egress_port(),
        }
    }

    /// Loads the default Kubernetes client configuration and creates a driver.
    ///
    /// # Errors
    ///
    /// Returns a sanitized internal error when client configuration cannot be loaded.
    pub async fn try_default(
        config: &KubernetesDriverConfig,
        audit: Arc<dyn RuntimeAuditSink>,
    ) -> Result<Self, DriverError> {
        tahiti_tls::install_default_provider();
        let client = Client::try_default()
            .await
            .map_err(|_error| DriverError::internal())?;
        Ok(Self::new(client, config, audit))
    }

    /// Returns the runtime profile every sandbox of this driver runs under.
    #[must_use]
    pub const fn runtime_profile(&self) -> RuntimeProfile {
        self.profile
    }

    /// A production driver whose cluster has a verified `kata-qemu` class.
    #[cfg(test)]
    pub(crate) fn with_apis(api: Arc<dyn ResourceApi>, policies: Arc<dyn ResourceApi>) -> Self {
        Self::with_runtime(
            api,
            policies,
            Arc::new(crate::api::StaticRuntimeClass(serde_json::json!({
                "metadata": {"name": "kata-qemu"},
                "handler": "kata-qemu",
            }))),
            Arc::new(crate::InMemoryRuntimeAuditSink::new()),
            RuntimeProfile::Production,
        )
    }

    #[cfg(test)]
    pub(crate) fn with_runtime(
        api: Arc<dyn ResourceApi>,
        policies: Arc<dyn ResourceApi>,
        runtimes: Arc<dyn RuntimeClassApi>,
        audit: Arc<dyn RuntimeAuditSink>,
        profile: RuntimeProfile,
    ) -> Self {
        Self {
            api,
            policies,
            secrets: Arc::new(crate::tests::FakeSecrets::default()),
            runtimes,
            audit,
            profile,
            manager_namespace: crate::config::DEFAULT_MANAGER_NAMESPACE.to_owned(),
            guest_egress_port: None,
        }
    }

    #[cfg(test)]
    pub(crate) const fn with_guest_egress_port(mut self, port: u16) -> Self {
        self.guest_egress_port = Some(port);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_secrets(mut self, secrets: Arc<dyn SecretApi>) -> Self {
        self.secrets = secrets;
        self
    }

    /// Proves, before a service accepts any request, that the profile's
    /// `RuntimeClass` is backed by its handler and that the namespace
    /// isolation policy denies all traffic. The runtime decision is audited
    /// like a create's. Nothing is created except a missing isolation policy.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeUnavailable` when the runtime is missing, mismatched,
    /// or unreadable, and a sanitized internal error when the decision cannot
    /// be audited or isolation is weakened or unreadable.
    pub async fn preflight(&self) -> Result<(), DriverError> {
        self.verify_runtime(PREFLIGHT_RESOURCE).await?;
        self.ensure_isolation().await?;
        self.ensure_guest_ingress().await?;
        self.ensure_guest_egress().await
    }

    /// Proves the profile's `RuntimeClass` is backed by its handler and
    /// records the decision before anything is created. A missing,
    /// mismatched, or unreadable class refuses the create: no sandbox ever
    /// falls back to another runtime.
    async fn verify_runtime(&self, resource_name: &str) -> Result<(), DriverError> {
        let event = check(self.runtimes.as_ref(), self.profile, resource_name).await;
        self.audit
            .record(&event)
            .map_err(|_error| DriverError::internal())?;
        if event.refusal().is_some() {
            return Err(DriverError::runtime_unavailable());
        }
        Ok(())
    }

    /// Ensures the namespace isolation policy exists and still denies all
    /// traffic before any sandbox can be created. An existing policy is
    /// verified, never repaired: a weakened one fails closed.
    async fn ensure_isolation(&self) -> Result<(), DriverError> {
        match self.policies.create(render_isolation_policy()).await {
            Ok(_created) => Ok(()),
            Err(ApiError::AlreadyExists) => self.verify_isolation().await,
            Err(error) => Err(map_isolation_error(error)),
        }
    }

    async fn verify_isolation(&self) -> Result<(), DriverError> {
        let policy = self
            .policies
            .get(ISOLATION_POLICY_NAME)
            .await
            .map_err(map_isolation_error)?;
        if is_isolating(&policy) {
            Ok(())
        } else {
            Err(DriverError::internal())
        }
    }

    /// Ensures the one policy that admits the service's pods to the guest
    /// port exists and admits nothing more. Like the isolation policy, an
    /// existing one is verified, never repaired.
    async fn ensure_guest_ingress(&self) -> Result<(), DriverError> {
        match self
            .policies
            .create(render_guest_ingress_policy(&self.manager_namespace))
            .await
        {
            Ok(_created) => Ok(()),
            Err(ApiError::AlreadyExists) => self.verify_guest_ingress().await,
            Err(error) => Err(map_isolation_error(error)),
        }
    }

    /// With an egress proxy, creates its guest egress policy if it is
    /// missing and verifies it exactly; a weakened one is never repaired.
    async fn ensure_guest_egress(&self) -> Result<(), DriverError> {
        let Some(port) = self.guest_egress_port else {
            return Ok(());
        };
        match self
            .policies
            .create(render_guest_egress_policy(&self.manager_namespace, port))
            .await
        {
            Ok(_created) => Ok(()),
            Err(ApiError::AlreadyExists) => self.verify_guest_egress().await,
            Err(error) => Err(map_isolation_error(error)),
        }
    }

    async fn verify_guest_egress(&self) -> Result<(), DriverError> {
        let Some(port) = self.guest_egress_port else {
            return Ok(());
        };
        let policy = self
            .policies
            .get(GUEST_EGRESS_POLICY_NAME)
            .await
            .map_err(map_isolation_error)?;
        if is_guest_egress(&policy, &self.manager_namespace, port) {
            Ok(())
        } else {
            Err(DriverError::internal())
        }
    }

    async fn verify_guest_ingress(&self) -> Result<(), DriverError> {
        let policy = self
            .policies
            .get(GUEST_INGRESS_POLICY_NAME)
            .await
            .map_err(map_isolation_error)?;
        if is_guest_ingress(&policy, &self.manager_namespace) {
            Ok(())
        } else {
            Err(DriverError::internal())
        }
    }

    /// Writes `bundle` as the guest credentials of `lease_id`'s sandbox, or
    /// replaces them to rotate. Call it before the sandbox is created: the
    /// sandbox's pod does not start until its bundle exists.
    ///
    /// # Errors
    ///
    /// Returns invalid-request for an empty or oversized bundle or an
    /// invalid lease, and a sanitized internal error when the write fails.
    pub async fn deliver_guest_bundle(
        &self,
        authorization: &AuthorizationContext,
        lease_id: &str,
        sandbox_id: &str,
        bundle: &[u8],
        cancellation: &CancellationToken,
    ) -> Result<(), DriverError> {
        self.deliver_guest_credentials(
            authorization,
            lease_id,
            sandbox_id,
            bundle,
            None,
            cancellation,
        )
        .await
    }

    /// Like [`KubernetesSandboxDriver::deliver_guest_bundle`], and with egress
    /// also writes the interception authority's certificate beside the
    /// bundle, where the guest's tools are told to trust it (ADR-059).
    ///
    /// # Errors
    ///
    /// The errors of [`KubernetesSandboxDriver::deliver_guest_bundle`], and
    /// invalid-request for an oversized authority.
    pub async fn deliver_guest_credentials(
        &self,
        authorization: &AuthorizationContext,
        lease_id: &str,
        sandbox_id: &str,
        bundle: &[u8],
        interception_authority: Option<&[u8]>,
        cancellation: &CancellationToken,
    ) -> Result<(), DriverError> {
        check_cancelled(cancellation)?;
        let authority = interception_authority.unwrap_or_default();
        if bundle.is_empty()
            || bundle.len() > MAX_GUEST_BUNDLE_BYTES
            || authority.len() > MAX_INTERCEPTION_AUTHORITY_BYTES
        {
            return Err(DriverError::invalid_request());
        }
        let target = leased_target(authorization, lease_id, sandbox_id)?;
        let labels = bundle_labels(&owner_labels(&target), lease_id);
        self.secrets
            .put(render_bundle_secret(&labels, lease_id, bundle, authority))
            .await
            .map_err(map_api_error)
    }

    /// The guest helper's address in `lease_id`'s ready sandbox.
    ///
    /// # Errors
    ///
    /// Returns not-found for a sandbox of another owner or lease, and a
    /// sanitized internal error for one that is not ready, not hardened,
    /// reports no address, or whose isolation or guest ingress policy is
    /// missing or weakened.
    pub async fn guest_address(
        &self,
        authorization: &AuthorizationContext,
        lease_id: &str,
        sandbox_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<SocketAddr, DriverError> {
        check_cancelled(cancellation)?;
        let target = leased_target(authorization, lease_id, sandbox_id)?;
        let resource = self
            .api
            .get(&reconciliation_name(&target))
            .await
            .map_err(map_api_error)?;
        if !owns_reconciliation(&resource, &target)
            || resource["metadata"]["labels"][LEASE_LABEL].as_str() != Some(&label_value(lease_id))
        {
            return Err(DriverError::not_found());
        }
        if !is_hardened(&resource, self.profile) || map_state(&resource) != SandboxState::Ready {
            return Err(DriverError::internal());
        }
        self.verify_isolation().await?;
        self.verify_guest_ingress().await?;
        self.verify_guest_egress().await?;
        guest_address(&resource).ok_or_else(DriverError::internal)
    }

    /// Deletes `target`'s guest bundle. Run it once the sandbox is reaped; a
    /// bundle already gone is not an error.
    ///
    /// # Errors
    ///
    /// Returns a sanitized internal error when the delete fails.
    pub async fn withdraw_guest_bundle(
        &self,
        target: &ReconcileTarget,
        cancellation: &CancellationToken,
    ) -> Result<(), DriverError> {
        check_cancelled(cancellation)?;
        self.secrets
            .remove(&bundle_secret_for_lease(target.lease_id()))
            .await
            .map_err(map_api_error)
    }

    async fn create_inner(
        &self,
        authorization: &AuthorizationContext,
        spec: &SandboxSpec,
        cancellation: &CancellationToken,
    ) -> Result<SandboxStatus, DriverError> {
        check_cancelled(cancellation)?;
        let version = negotiate(spec.version).map_err(|_error| DriverError::invalid_request())?;
        let manifest = render_sandbox_for(authorization, spec, self.profile)?;
        self.verify_runtime(&resource_name(authorization, &spec.sandbox_id))
            .await?;
        self.ensure_isolation().await?;
        check_cancelled(cancellation)?;
        let result = self.api.create(manifest).await;
        check_cancelled(cancellation)?;
        let resource = match result {
            Ok(resource) => resource,
            Err(ApiError::AlreadyExists) => self.existing_for_retry(authorization, spec).await?,
            Err(error) => return Err(map_api_error(error)),
        };
        if !owns(&resource, authorization) {
            return Err(DriverError::not_found());
        }
        if !spec_matches(&resource, spec, None, self.profile) {
            return Err(DriverError::internal());
        }
        Ok(status(version, &spec.sandbox_id, map_state(&resource)))
    }

    async fn existing_for_retry(
        &self,
        authorization: &AuthorizationContext,
        spec: &SandboxSpec,
    ) -> Result<serde_json::Value, DriverError> {
        let name = resource_name(authorization, &spec.sandbox_id);
        let resource = self.api.get(&name).await.map_err(map_api_error)?;
        if !owns(&resource, authorization) {
            return Err(DriverError::not_found());
        }
        if !is_hardened(&resource, self.profile) {
            return Err(DriverError::internal());
        }
        if !spec_matches(&resource, spec, None, self.profile) {
            return Err(DriverError::conflict());
        }
        Ok(resource)
    }

    async fn create_leased_inner(
        &self,
        authorization: &AuthorizationContext,
        spec: &SandboxSpec,
        lease_id: &str,
        workspace: Option<&WorkspaceMount>,
        cancellation: &CancellationToken,
    ) -> Result<SandboxStatus, DriverError> {
        check_cancelled(cancellation)?;
        let version = negotiate(spec.version).map_err(|_error| DriverError::invalid_request())?;
        let target = ReconcileTarget::new(
            version,
            authorization.tenant(),
            authorization.workspace(),
            authorization.run(),
            lease_id,
            &spec.sandbox_id,
        )?;
        let manifest =
            render_leased_sandbox(authorization, spec, lease_id, workspace, self.profile)?;
        self.verify_runtime(&reconciliation_name(&target)).await?;
        self.ensure_isolation().await?;
        self.ensure_guest_ingress().await?;
        self.ensure_guest_egress().await?;
        check_cancelled(cancellation)?;
        let result = self.api.create(manifest).await;
        check_cancelled(cancellation)?;
        let resource = match result {
            Ok(resource) => resource,
            Err(ApiError::AlreadyExists) => self
                .api
                .get(&reconciliation_name(&target))
                .await
                .map_err(map_api_error)?,
            Err(error) => return Err(map_api_error(error)),
        };
        if !owns_reconciliation(&resource, &target) {
            return Err(DriverError::not_found());
        }
        // A retry must find the same workspace mounted, or none if it asked
        // for none.
        if !spec_matches(&resource, spec, workspace, self.profile) {
            return Err(DriverError::conflict());
        }
        Ok(status(version, &spec.sandbox_id, map_state(&resource)))
    }

    async fn observe_reconciliation(
        &self,
        target: &ReconcileTarget,
        cancellation: &CancellationToken,
    ) -> Result<Option<ReconcileObservation>, DriverError> {
        check_cancelled(cancellation)?;
        let name = reconciliation_name(target);
        let resource = match self.api.get(&name).await {
            Ok(resource) => resource,
            Err(ApiError::NotFound) => return Ok(None),
            Err(error) => return Err(map_api_error(error)),
        };
        check_cancelled(cancellation)?;
        if !owns_reconciliation(&resource, target) {
            return Err(DriverError::not_found());
        }
        let uid = resource["metadata"]["uid"]
            .as_str()
            .ok_or_else(DriverError::internal)?;
        Ok(Some(ReconcileObservation::new(uid)?))
    }

    async fn reap_observation(
        &self,
        target: &ReconcileTarget,
        observation: &ReconcileObservation,
        cancellation: &CancellationToken,
    ) -> Result<(), DriverError> {
        check_cancelled(cancellation)?;
        let name = reconciliation_name(target);
        let resource = match self.api.get(&name).await {
            Ok(resource) => resource,
            Err(ApiError::NotFound) => return Ok(()),
            Err(error) => return Err(map_api_error(error)),
        };
        if !owns_reconciliation(&resource, target) {
            return Err(DriverError::not_found());
        }
        if resource["metadata"]["uid"].as_str() != Some(observation.resource_uid()) {
            return Err(DriverError::conflict());
        }
        check_cancelled(cancellation)?;
        match self.api.delete(&name, observation.resource_uid()).await {
            Ok(()) | Err(ApiError::NotFound) => Ok(()),
            Err(error) => Err(map_api_error(error)),
        }
    }

    async fn status_inner(
        &self,
        authorization: &AuthorizationContext,
        target: &SandboxTarget,
        cancellation: &CancellationToken,
    ) -> Result<SandboxStatus, DriverError> {
        check_cancelled(cancellation)?;
        let name = resource_name(authorization, target.sandbox_id());
        let resource = self.api.get(&name).await.map_err(map_api_error)?;
        check_cancelled(cancellation)?;
        if !owns(&resource, authorization) {
            return Err(DriverError::not_found());
        }
        if !is_hardened(&resource, self.profile) {
            return Err(DriverError::internal());
        }
        // A sandbox whose network isolation is missing or weakened is never
        // reported, so it can never be handed out as Ready.
        self.verify_isolation().await?;
        Ok(status(
            target.version(),
            target.sandbox_id(),
            map_state(&resource),
        ))
    }

    async fn destroy_inner(
        &self,
        authorization: &AuthorizationContext,
        target: &SandboxTarget,
        cancellation: &CancellationToken,
    ) -> Result<SandboxStatus, DriverError> {
        check_cancelled(cancellation)?;
        let name = resource_name(authorization, target.sandbox_id());
        let resource = match self.api.get(&name).await {
            Ok(resource) => resource,
            Err(ApiError::NotFound) => {
                return Ok(status(
                    target.version(),
                    target.sandbox_id(),
                    SandboxState::Stopped,
                ));
            }
            Err(error) => return Err(map_api_error(error)),
        };
        if !owns(&resource, authorization) {
            return Err(DriverError::not_found());
        }
        let uid = resource["metadata"]["uid"]
            .as_str()
            .ok_or_else(DriverError::internal)?;
        check_cancelled(cancellation)?;
        match self.api.delete(&name, uid).await {
            Ok(()) | Err(ApiError::NotFound) => Ok(status(
                target.version(),
                target.sandbox_id(),
                SandboxState::Stopped,
            )),
            Err(error) => Err(map_api_error(error)),
        }
    }
}

impl LeasedSandboxDriver for KubernetesSandboxDriver {
    fn create_leased<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        spec: &'a SandboxSpec,
        lease_id: &'a str,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        Box::pin(async move {
            self.create_leased_inner(authorization, spec, lease_id, None, cancellation)
                .await
        })
    }

    fn create_leased_with_workspace<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        spec: &'a SandboxSpec,
        lease_id: &'a str,
        workspace: &'a WorkspaceMount,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        Box::pin(async move {
            self.create_leased_inner(authorization, spec, lease_id, Some(workspace), cancellation)
                .await
        })
    }
}

impl ReconcileDriver for KubernetesSandboxDriver {
    fn observe<'a>(
        &'a self,
        target: &'a ReconcileTarget,
        cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, Option<ReconcileObservation>> {
        Box::pin(async move { self.observe_reconciliation(target, cancellation).await })
    }

    fn reap<'a>(
        &'a self,
        target: &'a ReconcileTarget,
        observation: &'a ReconcileObservation,
        cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, ()> {
        Box::pin(async move {
            self.reap_observation(target, observation, cancellation)
                .await
        })
    }
}

impl SandboxDriver for KubernetesSandboxDriver {
    fn create<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        spec: &'a SandboxSpec,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        Box::pin(async move { self.create_inner(authorization, spec, cancellation).await })
    }

    fn status<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        target: &'a SandboxTarget,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        Box::pin(async move { self.status_inner(authorization, target, cancellation).await })
    }

    fn destroy<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        target: &'a SandboxTarget,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        Box::pin(async move {
            self.destroy_inner(authorization, target, cancellation)
                .await
        })
    }
}

fn leased_target(
    authorization: &AuthorizationContext,
    lease_id: &str,
    sandbox_id: &str,
) -> Result<ReconcileTarget, DriverError> {
    ReconcileTarget::new(
        tahiti_protocol::ProtocolVersion::current(),
        authorization.tenant(),
        authorization.workspace(),
        authorization.run(),
        lease_id,
        sandbox_id,
    )
}

fn check_cancelled(cancellation: &CancellationToken) -> Result<(), DriverError> {
    if cancellation.is_cancelled() {
        Err(DriverError::cancelled())
    } else {
        Ok(())
    }
}

fn map_api_error(error: ApiError) -> DriverError {
    match error {
        ApiError::NotFound => DriverError::not_found(),
        ApiError::AlreadyExists => DriverError::conflict(),
        ApiError::Failed => DriverError::internal(),
    }
}

/// A missing policy or an API failure both mean isolation is not proven.
fn map_isolation_error(_error: ApiError) -> DriverError {
    DriverError::internal()
}

fn status(
    version: tahiti_protocol::ProtocolVersion,
    sandbox_id: &str,
    state: SandboxState,
) -> SandboxStatus {
    SandboxStatus {
        version,
        sandbox_id: sandbox_id.to_owned(),
        state,
    }
}
