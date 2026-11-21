use std::sync::Arc;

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
    api::{ApiError, KubeResourceApi, KubeRuntimeClasses, ResourceApi, RuntimeClassApi},
    config::KubernetesDriverConfig,
    manifest::{
        ISOLATION_POLICY_NAME, is_hardened, is_isolating, owns, owns_reconciliation,
        reconciliation_name, render_isolation_policy, render_leased_sandbox, render_sandbox_for,
        resource_name, spec_matches,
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
    runtimes: Arc<dyn RuntimeClassApi>,
    audit: Arc<dyn RuntimeAuditSink>,
    profile: RuntimeProfile,
}

impl KubernetesSandboxDriver {
    /// Creates a driver from an existing Kubernetes client.
    ///
    /// The client needs `create` and `get` on `networkpolicies` in the
    /// namespace and `get` on cluster-scoped `runtimeclasses`, in addition
    /// to the Sandbox resource permissions. Every create's runtime decision
    /// is recorded in `audit` before the sandbox is created.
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
            runtimes: Arc::new(KubeRuntimeClasses::new(client)),
            audit,
            profile: config.runtime_profile(),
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
            runtimes,
            audit,
            profile,
        }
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
        self.ensure_isolation().await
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
