use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    sync::{
        Arc,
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

pub trait WorkspaceKeyProvider: Send + Sync {
    /// Resolves an opaque external key-manager reference for one workspace.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the mapping is missing or unavailable.
    fn resolve(&self, tenant: &str, workspace: &str) -> Result<KeyReference, KeyProviderError>;
}

#[derive(Clone)]
pub struct MemoryWorkspaceKeyProvider {
    bindings: Arc<BTreeMap<(String, String), KeyReference>>,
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
            failing: Arc::new(AtomicBool::new(false)),
        })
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
        self.bindings
            .get(&(tenant.to_owned(), workspace.to_owned()))
            .cloned()
            .ok_or(KeyProviderError)
    }
}

impl fmt::Debug for MemoryWorkspaceKeyProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryWorkspaceKeyProvider { redacted: true }")
    }
}
