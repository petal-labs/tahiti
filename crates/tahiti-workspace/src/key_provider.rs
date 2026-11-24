use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::{KeyReference, model::WorkspaceScope};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyProviderError;

impl fmt::Display for KeyProviderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("workspace key reference is unavailable")
    }
}

impl Error for KeyProviderError {}

/// Where a workspace's key stands in its lifecycle (ADR-050).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyDestructionState {
    /// The key exists, enabled or not.
    Present,
    /// The key is deleted but recoverable until it is purged.
    SoftDeleted,
    /// Neither the key nor a deleted key of its name exists: whatever it
    /// encrypted is unrecoverable.
    Purged,
}

/// A workspace's key as the catalog binds it, read without the key
/// manager: what an operator destroys to destroy the volume's data.
#[derive(Clone, Eq, PartialEq)]
pub struct WorkspaceKeyBinding {
    reference: KeyReference,
    name: String,
    exclusive: bool,
}

impl WorkspaceKeyBinding {
    #[must_use]
    pub fn new(reference: KeyReference, name: impl Into<String>, exclusive: bool) -> Self {
        Self {
            reference,
            name: name.into(),
            exclusive,
        }
    }

    #[must_use]
    pub const fn reference(&self) -> &KeyReference {
        &self.reference
    }

    /// The key's name in the key manager.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether no other workspace's volume uses the same key. Destroying a
    /// shared key destroys every volume it encrypts.
    #[must_use]
    pub const fn exclusive(&self) -> bool {
        self.exclusive
    }
}

impl fmt::Debug for WorkspaceKeyBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WorkspaceKeyBinding { redacted: true }")
    }
}

pub trait WorkspaceKeyProvider: Send + Sync {
    /// Resolves an opaque external key-manager reference for one workspace.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the mapping is missing or unavailable.
    fn resolve(&self, tenant: &str, workspace: &str) -> Result<KeyReference, KeyProviderError>;

    /// The workspace's key as the catalog binds it, without verifying it in
    /// the key manager, so it is known even once the key is destroyed. A
    /// provider without a catalog refuses.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the workspace has no binding.
    fn key_binding(
        &self,
        _tenant: &str,
        _workspace: &str,
    ) -> Result<WorkspaceKeyBinding, KeyProviderError> {
        Err(KeyProviderError)
    }

    /// Whether the workspace's key is present, soft-deleted, or purged. An
    /// uncertain answer is an error, never `Purged`.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the binding is missing or the key
    /// manager cannot answer with certainty.
    fn key_destruction(
        &self,
        _tenant: &str,
        _workspace: &str,
    ) -> Result<KeyDestructionState, KeyProviderError> {
        Err(KeyProviderError)
    }
}

#[derive(Clone)]
pub struct MemoryWorkspaceKeyProvider {
    bindings: Arc<BTreeMap<(String, String), KeyReference>>,
    /// Each key's lifecycle, by reference; absent means present.
    destruction: Arc<Mutex<BTreeMap<KeyReference, KeyDestructionState>>>,
    failing: Arc<AtomicBool>,
}

impl MemoryWorkspaceKeyProvider {
    /// Creates a bounded, immutable workspace-to-key-reference catalog.
    ///
    /// # Errors
    ///
    /// Rejects duplicate or excessive bindings.
    pub fn try_new<T, W>(
        bindings: impl IntoIterator<Item = ((T, W), KeyReference)>,
    ) -> Result<Self, KeyProviderError>
    where
        T: AsRef<str>,
        W: AsRef<str>,
    {
        let mut catalog = BTreeMap::new();
        for ((tenant, workspace), key) in bindings {
            let scope = WorkspaceScope::from_parts(tenant.as_ref(), workspace.as_ref())
                .map_err(|()| KeyProviderError)?;
            if catalog
                .insert(
                    (scope.tenant().to_owned(), scope.workspace().to_owned()),
                    key,
                )
                .is_some()
                || catalog.len() > 10_000
            {
                return Err(KeyProviderError);
            }
        }
        if catalog.is_empty() {
            return Err(KeyProviderError);
        }
        Ok(Self {
            bindings: Arc::new(catalog),
            destruction: Arc::new(Mutex::new(BTreeMap::new())),
            failing: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Moves the workspace's key to `state`, as an operator deleting it in
    /// the key manager would. A key that is not present no longer resolves.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error for an unbound workspace.
    pub fn set_destruction(
        &self,
        tenant: &str,
        workspace: &str,
        state: KeyDestructionState,
    ) -> Result<(), KeyProviderError> {
        let key = self.binding(tenant, workspace)?.clone();
        self.destruction
            .lock()
            .map_err(|_error| KeyProviderError)?
            .insert(key, state);
        Ok(())
    }

    fn binding(&self, tenant: &str, workspace: &str) -> Result<&KeyReference, KeyProviderError> {
        self.bindings
            .get(&(tenant.to_owned(), workspace.to_owned()))
            .ok_or(KeyProviderError)
    }

    fn state_of(&self, key: &KeyReference) -> Result<KeyDestructionState, KeyProviderError> {
        if self.failing.load(Ordering::Acquire) {
            return Err(KeyProviderError);
        }
        Ok(self
            .destruction
            .lock()
            .map_err(|_error| KeyProviderError)?
            .get(key)
            .copied()
            .unwrap_or(KeyDestructionState::Present))
    }

    pub fn fail(&self) {
        self.failing.store(true, Ordering::Release);
    }

    pub fn recover(&self) {
        self.failing.store(false, Ordering::Release);
    }
}

impl WorkspaceKeyProvider for MemoryWorkspaceKeyProvider {
    fn resolve(&self, tenant: &str, workspace: &str) -> Result<KeyReference, KeyProviderError> {
        if self.failing.load(Ordering::Acquire) {
            return Err(KeyProviderError);
        }
        let key = self.binding(tenant, workspace)?;
        if self.state_of(key)? != KeyDestructionState::Present {
            return Err(KeyProviderError);
        }
        Ok(key.clone())
    }

    fn key_binding(
        &self,
        tenant: &str,
        workspace: &str,
    ) -> Result<WorkspaceKeyBinding, KeyProviderError> {
        let key = self.binding(tenant, workspace)?;
        let users = self.bindings.values().filter(|other| *other == key).count();
        Ok(WorkspaceKeyBinding::new(
            key.clone(),
            key.as_str(),
            users == 1,
        ))
    }

    fn key_destruction(
        &self,
        tenant: &str,
        workspace: &str,
    ) -> Result<KeyDestructionState, KeyProviderError> {
        self.state_of(self.binding(tenant, workspace)?)
    }
}

impl fmt::Debug for MemoryWorkspaceKeyProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryWorkspaceKeyProvider { redacted: true }")
    }
}
