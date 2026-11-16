use std::sync::Arc;

use kube::Client;
use tahiti_auth::AuthorizationContext;
use tahiti_driver::{CancellationToken, DriverError, DriverFuture, SandboxDriver, SandboxTarget};
use tahiti_protocol::{SandboxSpec, SandboxState, SandboxStatus, negotiate};

use crate::{
    api::{ApiError, KubeSandboxApi, SandboxApi},
    config::KubernetesDriverConfig,
    manifest::{is_hardened, owns, render_sandbox, resource_name, spec_matches},
    state::map_state,
};

pub struct KubernetesSandboxDriver {
    api: Arc<dyn SandboxApi>,
}

impl KubernetesSandboxDriver {
    /// Creates a driver from an existing Kubernetes client.
    #[must_use]
    pub fn new(client: Client, config: &KubernetesDriverConfig) -> Self {
        Self {
            api: Arc::new(KubeSandboxApi::new(client, config.namespace())),
        }
    }

    /// Loads the default Kubernetes client configuration and creates a driver.
    ///
    /// # Errors
    ///
    /// Returns a sanitized internal error when client configuration cannot be loaded.
    pub async fn try_default(config: &KubernetesDriverConfig) -> Result<Self, DriverError> {
        let client = Client::try_default()
            .await
            .map_err(|_error| DriverError::internal())?;
        Ok(Self::new(client, config))
    }

    #[cfg(test)]
    pub(crate) fn with_api(api: Arc<dyn SandboxApi>) -> Self {
        Self { api }
    }

    async fn create_inner(
        &self,
        authorization: &AuthorizationContext,
        spec: &SandboxSpec,
        cancellation: &CancellationToken,
    ) -> Result<SandboxStatus, DriverError> {
        check_cancelled(cancellation)?;
        let version = negotiate(spec.version).map_err(|_error| DriverError::invalid_request())?;
        let manifest = render_sandbox(authorization, spec)?;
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
        if !spec_matches(&resource, spec) {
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
        if !is_hardened(&resource) {
            return Err(DriverError::internal());
        }
        if !spec_matches(&resource, spec) {
            return Err(DriverError::conflict());
        }
        Ok(resource)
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
        if !is_hardened(&resource) {
            return Err(DriverError::internal());
        }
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
