//! The browser profiles an operator may delete (#190).
//!
//! The service holds the browser profile store, so a broker it hosts shares
//! the store's holds. Every hold is also a lock on the store's root, so a
//! profile any process on that root holds is refused as well. Deleting a
//! profile removes its files and closes it to its key; the operator then
//! destroys the key in Key Vault, and the service confirms that only when
//! Key Vault reports it with certainty.

use std::{fmt, future::Future, pin::Pin, sync::Arc};

use tahiti_browser::{
    BrowserProfileKeyProvider, BrowserProfileStore, ProfileKeyDestruction, ProfileRemoval,
    ProfileStoreErrorCode, browser_profile_id,
};

/// Why a browser profile command refused. Nothing changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileCommandError {
    /// The request is malformed.
    Invalid,
    /// The profile ID is not the workspace's.
    Unconfirmed,
    /// A browser session holds the profile.
    Held,
    /// The profile is not deleted.
    NotDeleted,
    /// The store, the key binding, or the key manager is uncertain.
    Unavailable,
}

pub type ProfileFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, ProfileCommandError>> + Send + 'a>>;

/// What deleting a profile did, and the key whose destruction finishes it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileDeletion {
    pub removal: ProfileRemoval,
    /// The key's name in Key Vault.
    pub key_name: String,
    /// Whether no other profile is bound to the key. Never destroy a key
    /// that is not: another workspace's profile uses it.
    pub key_exclusive: bool,
}

/// The operator commands over one browser profile store.
pub trait BrowserProfiles: Send + Sync {
    /// Deletes the workspace's profile named by `profile_id`, unless a
    /// browser session holds it.
    fn delete<'a>(
        &'a self,
        tenant: &'a str,
        workspace: &'a str,
        profile_id: &'a str,
    ) -> ProfileFuture<'a, ProfileDeletion>;

    /// The deleted profile's key state. Only `Purged` means the key is gone.
    fn confirm_destroyed<'a>(
        &'a self,
        tenant: &'a str,
        workspace: &'a str,
        profile_id: &'a str,
    ) -> ProfileFuture<'a, ProfileKeyDestruction>;
}

/// [`BrowserProfiles`] over a store and the catalog that binds each
/// profile's key. Blocking calls run off the async runtime.
pub struct ManagedProfiles<S, K> {
    store: Arc<S>,
    keys: Arc<K>,
}

impl<S, K> ManagedProfiles<S, K> {
    #[must_use]
    pub fn new(store: Arc<S>, keys: K) -> Self {
        Self {
            store,
            keys: Arc::new(keys),
        }
    }
}

impl<S, K> fmt::Debug for ManagedProfiles<S, K> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ManagedProfiles { redacted: true }")
    }
}

/// The request names exactly the workspace's own profile.
fn confirmed(tenant: &str, workspace: &str, profile_id: &str) -> Result<(), ProfileCommandError> {
    let expected =
        browser_profile_id(tenant, workspace).map_err(|_error| ProfileCommandError::Invalid)?;
    if expected == profile_id {
        Ok(())
    } else {
        Err(ProfileCommandError::Unconfirmed)
    }
}

/// Runs one blocking command off the async runtime. A panic or a stopped
/// runtime is uncertainty, never success.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, ProfileCommandError> + Send + 'static,
) -> Result<T, ProfileCommandError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_error| ProfileCommandError::Unavailable)?
}

impl<S, K> BrowserProfiles for ManagedProfiles<S, K>
where
    S: BrowserProfileStore + 'static,
    K: BrowserProfileKeyProvider + 'static,
{
    fn delete<'a>(
        &'a self,
        tenant: &'a str,
        workspace: &'a str,
        profile_id: &'a str,
    ) -> ProfileFuture<'a, ProfileDeletion> {
        let (store, keys) = (Arc::clone(&self.store), Arc::clone(&self.keys));
        let (tenant, workspace, profile_id) = (
            tenant.to_owned(),
            workspace.to_owned(),
            profile_id.to_owned(),
        );
        Box::pin(blocking(move || {
            confirmed(&tenant, &workspace, &profile_id)?;
            // Without the binding, the key to destroy is unknown: delete
            // nothing.
            let binding = keys
                .key_binding(&tenant, &workspace)
                .map_err(|_error| ProfileCommandError::Unavailable)?;
            let removal = store
                .delete(&profile_id, binding.reference())
                .map_err(|error| match error.code() {
                    ProfileStoreErrorCode::Conflict => ProfileCommandError::Held,
                    ProfileStoreErrorCode::NotFound => ProfileCommandError::Invalid,
                    ProfileStoreErrorCode::Unavailable => ProfileCommandError::Unavailable,
                })?;
            Ok(ProfileDeletion {
                removal,
                key_name: binding.name().to_owned(),
                key_exclusive: binding.exclusive(),
            })
        }))
    }

    fn confirm_destroyed<'a>(
        &'a self,
        tenant: &'a str,
        workspace: &'a str,
        profile_id: &'a str,
    ) -> ProfileFuture<'a, ProfileKeyDestruction> {
        let (store, keys) = (Arc::clone(&self.store), Arc::clone(&self.keys));
        let (tenant, workspace, profile_id) = (
            tenant.to_owned(),
            workspace.to_owned(),
            profile_id.to_owned(),
        );
        Box::pin(blocking(move || {
            confirmed(&tenant, &workspace, &profile_id)?;
            let deleted_under = store
                .deleted_key(&profile_id)
                .map_err(|_error| ProfileCommandError::Unavailable)?
                .ok_or(ProfileCommandError::NotDeleted)?;
            let binding = keys
                .key_binding(&tenant, &workspace)
                .map_err(|_error| ProfileCommandError::Unavailable)?;
            // A binding that moved to another key since the deletion cannot
            // say anything about the key the profile was deleted under.
            if binding.reference() != &deleted_under {
                return Err(ProfileCommandError::Unavailable);
            }
            keys.key_destruction(&tenant, &workspace)
                .map_err(|_error| ProfileCommandError::Unavailable)
        }))
    }
}
