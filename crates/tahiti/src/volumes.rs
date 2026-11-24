//! The persistent workspace volume each sandbox mounts (ADR-057).
//!
//! Before a sandbox is created, the service claims its workspace's volume
//! and attaches it to the sandbox's lease, then has the driver mount exactly
//! that claim. The attachment is released only after reconciliation has
//! reaped the sandbox, from the manager's durable cleanup, so a failed
//! release is retried rather than lost.

use std::{fmt, future::Future, pin::Pin, sync::Arc};

use tahiti_auth::AuthorizationContext;
use tahiti_driver::{CancellationToken, WorkspaceMount};
use tahiti_manager::Clock;
use tahiti_workspace::{
    KeyDestructionState, VolumeErrorCode, VolumeRetirement, WorkspaceKeyProvider,
    WorkspaceVolumeBackend, WorkspaceVolumeError, WorkspaceVolumeManager,
};

/// Why a workspace volume could not be attached or released.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VolumeMountError {
    /// Another compute holds the workspace's volume.
    Conflict,
    /// Identity, key, audit, the backend, or the claim's integrity is
    /// uncertain.
    Unavailable,
}

pub type VolumeFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, VolumeMountError>> + Send + 'a>>;

/// Why an operator volume command refused (#189). Nothing changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VolumeLifecycleError {
    /// The request is malformed.
    Invalid,
    /// The workspace has no volume with the resource UID named.
    Unconfirmed,
    /// A compute holds the volume.
    Attached,
    /// The volume is not retired.
    NotRetired,
    /// The volume is being deleted or its disk is gone.
    Unrecoverable,
    /// The volume's record does not verify.
    Unverifiable,
    /// Identity, key, audit, or the backend is uncertain.
    Unavailable,
}

pub type LifecycleFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, VolumeLifecycleError>> + Send + 'a>>;

fn unavailable<'a, T: Send + 'a>() -> LifecycleFuture<'a, T> {
    Box::pin(async { Err(VolumeLifecycleError::Unavailable) })
}

/// Attaches and releases the one persistent volume of a workspace.
pub trait WorkspaceVolumes: Send + Sync {
    /// Claims the caller's workspace volume, attaches it to `lease_id`, and
    /// returns the claim the sandbox mounts.
    fn attach<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        lease_id: &'a str,
        cancellation: &'a CancellationToken,
    ) -> VolumeFuture<'a, WorkspaceMount>;

    /// Releases `lease_id`'s attachment once its sandbox is gone. Releasing
    /// what `lease_id` does not hold changes nothing.
    fn release<'a>(
        &'a self,
        tenant: &'a str,
        workspace: &'a str,
        lease_id: &'a str,
        cancellation: &'a CancellationToken,
    ) -> VolumeFuture<'a, ()>;

    /// Operator command: quarantines the workspace's detached volume with
    /// `resource_uid` for destruction. Volumes that offer no lifecycle
    /// refuse every command.
    fn retire<'a>(
        &'a self,
        _tenant: &'a str,
        _workspace: &'a str,
        _resource_uid: &'a str,
    ) -> LifecycleFuture<'a, VolumeRetirement> {
        unavailable()
    }

    /// Operator command: returns a retired, intact volume to service, and
    /// says whether anything changed.
    fn recover<'a>(
        &'a self,
        _tenant: &'a str,
        _workspace: &'a str,
        _resource_uid: &'a str,
    ) -> LifecycleFuture<'a, bool> {
        unavailable()
    }

    /// Operator command: the retired volume's key state. Only `Purged`
    /// means its data is unrecoverable.
    fn confirm_destroyed<'a>(
        &'a self,
        _tenant: &'a str,
        _workspace: &'a str,
        _resource_uid: &'a str,
    ) -> LifecycleFuture<'a, KeyDestructionState> {
        unavailable()
    }
}

fn lifecycle_error(error: &WorkspaceVolumeError) -> VolumeLifecycleError {
    match error.code() {
        VolumeErrorCode::InvalidRequest => VolumeLifecycleError::Invalid,
        VolumeErrorCode::Unconfirmed => VolumeLifecycleError::Unconfirmed,
        VolumeErrorCode::Attached => VolumeLifecycleError::Attached,
        VolumeErrorCode::NotRetired => VolumeLifecycleError::NotRetired,
        VolumeErrorCode::Unrecoverable => VolumeLifecycleError::Unrecoverable,
        VolumeErrorCode::Integrity => VolumeLifecycleError::Unverifiable,
        _other => VolumeLifecycleError::Unavailable,
    }
}

/// Runs one blocking operator command off the async runtime. A panic or a
/// stopped runtime is uncertainty, never success.
async fn lifecycle<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, WorkspaceVolumeError> + Send + 'static,
) -> Result<T, VolumeLifecycleError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_error| VolumeLifecycleError::Unavailable)?
        .map_err(|error| lifecycle_error(&error))
}

/// [`WorkspaceVolumes`] over a [`WorkspaceVolumeManager`], whose blocking
/// calls run off the async runtime. `claim_name` maps a volume ID to the
/// claim that holds it, such as `tahiti_azure_disk::workspace_claim`.
pub struct ManagedVolumes<B, P, K> {
    manager: Arc<WorkspaceVolumeManager<B, P, K>>,
    claim_name: fn(&str) -> Option<String>,
}

impl<B, P, K> ManagedVolumes<B, P, K> {
    #[must_use]
    pub fn new(
        manager: WorkspaceVolumeManager<B, P, K>,
        claim_name: fn(&str) -> Option<String>,
    ) -> Self {
        Self {
            manager: Arc::new(manager),
            claim_name,
        }
    }
}

impl<B, P, K> fmt::Debug for ManagedVolumes<B, P, K> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ManagedVolumes { redacted: true }")
    }
}

/// Runs `work` on a blocking thread and waits for it. A panic or a stopped
/// runtime is uncertainty, never success.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, VolumeMountError> + Send + 'static,
) -> Result<T, VolumeMountError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_error| VolumeMountError::Unavailable)?
}

impl<B, P, K> WorkspaceVolumes for ManagedVolumes<B, P, K>
where
    B: WorkspaceVolumeBackend + 'static,
    P: WorkspaceKeyProvider + 'static,
    K: Clock + 'static,
{
    fn attach<'a>(
        &'a self,
        authorization: &'a AuthorizationContext,
        lease_id: &'a str,
        cancellation: &'a CancellationToken,
    ) -> VolumeFuture<'a, WorkspaceMount> {
        let (manager, claim_name) = (Arc::clone(&self.manager), self.claim_name);
        let (authorization, lease_id, cancellation) = (
            authorization.clone(),
            lease_id.to_owned(),
            cancellation.clone(),
        );
        Box::pin(blocking(move || {
            let mapped = |error: tahiti_workspace::WorkspaceVolumeError| match error.code() {
                VolumeErrorCode::Conflict => VolumeMountError::Conflict,
                _other => VolumeMountError::Unavailable,
            };
            let target = manager
                .claim(&authorization, &cancellation)
                .map_err(mapped)?;
            manager
                .attach(&authorization, &target, &lease_id, &cancellation)
                .map_err(mapped)?;
            claim_name(target.volume_id())
                .and_then(|claim| WorkspaceMount::new(&claim).ok())
                .ok_or(VolumeMountError::Unavailable)
        }))
    }

    fn release<'a>(
        &'a self,
        tenant: &'a str,
        workspace: &'a str,
        lease_id: &'a str,
        cancellation: &'a CancellationToken,
    ) -> VolumeFuture<'a, ()> {
        let manager = Arc::clone(&self.manager);
        let (tenant, workspace, lease_id, cancellation) = (
            tenant.to_owned(),
            workspace.to_owned(),
            lease_id.to_owned(),
            cancellation.clone(),
        );
        Box::pin(blocking(move || {
            manager
                .release(&tenant, &workspace, &lease_id, &cancellation)
                .map_err(|_error| VolumeMountError::Unavailable)
        }))
    }

    fn retire<'a>(
        &'a self,
        tenant: &'a str,
        workspace: &'a str,
        resource_uid: &'a str,
    ) -> LifecycleFuture<'a, VolumeRetirement> {
        let (manager, tenant, workspace, uid) =
            owned(&self.manager, tenant, workspace, resource_uid);
        Box::pin(lifecycle(move || {
            manager.retire(&tenant, &workspace, &uid, &CancellationToken::new())
        }))
    }

    fn recover<'a>(
        &'a self,
        tenant: &'a str,
        workspace: &'a str,
        resource_uid: &'a str,
    ) -> LifecycleFuture<'a, bool> {
        let (manager, tenant, workspace, uid) =
            owned(&self.manager, tenant, workspace, resource_uid);
        Box::pin(lifecycle(move || {
            manager.recover(&tenant, &workspace, &uid, &CancellationToken::new())
        }))
    }

    fn confirm_destroyed<'a>(
        &'a self,
        tenant: &'a str,
        workspace: &'a str,
        resource_uid: &'a str,
    ) -> LifecycleFuture<'a, KeyDestructionState> {
        let (manager, tenant, workspace, uid) =
            owned(&self.manager, tenant, workspace, resource_uid);
        Box::pin(lifecycle(move || {
            manager.confirm_destroyed(&tenant, &workspace, &uid, &CancellationToken::new())
        }))
    }
}

/// The manager and owned copies of a command's arguments, for a blocking
/// thread.
fn owned<M>(
    manager: &Arc<M>,
    tenant: &str,
    workspace: &str,
    resource_uid: &str,
) -> (Arc<M>, String, String, String) {
    (
        Arc::clone(manager),
        tenant.to_owned(),
        workspace.to_owned(),
        resource_uid.to_owned(),
    )
}
