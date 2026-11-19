use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt,
};

use serde::Deserialize;

use crate::MemoryError;
use crate::validation::valid_identifier;

/// The schema version of a namespace binding document.
pub const NAMESPACE_BINDINGS_VERSION: u16 = 1;
pub const MAX_NAMESPACE_BINDINGS: usize = 1_024;
pub const MAX_NAMESPACE_BYTES: usize = 128;
const MAX_BINDINGS_DOCUMENT_BYTES: usize = 262_144;

/// What a workspace may do in its namespace.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum MemoryAccess {
    Read,
    ReadWrite,
}

/// Binds one tenant's workspace to the Cortex namespace it may use.
#[derive(Clone, Eq, PartialEq)]
pub struct NamespaceBinding {
    tenant: String,
    workspace: String,
    namespace: String,
    access: MemoryAccess,
}

impl NamespaceBinding {
    /// Creates one binding.
    ///
    /// # Errors
    ///
    /// Rejects malformed identity fields and namespaces that are not lowercase
    /// slash-separated segments.
    pub fn new(
        tenant: &str,
        workspace: &str,
        namespace: &str,
        access: MemoryAccess,
    ) -> Result<Self, MemoryError> {
        if !valid_identifier(tenant) || !valid_identifier(workspace) || !valid_namespace(namespace)
        {
            return Err(MemoryError::configuration());
        }
        Ok(Self {
            tenant: tenant.to_owned(),
            workspace: workspace.to_owned(),
            namespace: namespace.to_owned(),
            access,
        })
    }

    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    #[must_use]
    pub const fn access(&self) -> MemoryAccess {
        self.access
    }
}

impl fmt::Debug for NamespaceBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("NamespaceBinding { redacted: true }")
    }
}

fn valid_namespace(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_NAMESPACE_BYTES
        && value.split('/').all(|segment| {
            !matches!(segment, "" | "." | "..")
                && segment.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
                })
        })
}

/// An immutable, revisioned mapping from workspaces to namespaces. A
/// workspace without a binding has no memory access.
#[derive(Clone)]
pub struct NamespaceBindings {
    revision: u64,
    bindings: BTreeMap<(String, String), NamespaceBinding>,
}

impl NamespaceBindings {
    /// Creates a mapping at an operator-assigned revision, which audit records
    /// name so every decision can be traced to the mapping that made it.
    ///
    /// # Errors
    ///
    /// Rejects revision zero, more than [`MAX_NAMESPACE_BINDINGS`] bindings, a
    /// workspace bound twice, and a namespace bound for more than one tenant.
    pub fn try_new(
        revision: u64,
        bindings: impl IntoIterator<Item = NamespaceBinding>,
    ) -> Result<Self, MemoryError> {
        if revision == 0 {
            return Err(MemoryError::configuration());
        }
        let mut by_workspace = BTreeMap::new();
        let mut tenants: BTreeMap<String, String> = BTreeMap::new();
        for binding in bindings {
            if by_workspace.len() == MAX_NAMESPACE_BINDINGS {
                return Err(MemoryError::configuration());
            }
            match tenants.entry(binding.namespace.clone()) {
                Entry::Occupied(tenant) if *tenant.get() != binding.tenant => {
                    return Err(MemoryError::configuration());
                }
                Entry::Occupied(_) => {}
                Entry::Vacant(slot) => {
                    slot.insert(binding.tenant.clone());
                }
            }
            let key = (binding.tenant.clone(), binding.workspace.clone());
            if by_workspace.insert(key, binding).is_some() {
                return Err(MemoryError::configuration());
            }
        }
        Ok(Self {
            revision,
            bindings: by_workspace,
        })
    }

    /// Decodes a binding document strictly: another schema version, an
    /// unknown field, trailing data, or an oversized document fails.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for any invalid document.
    pub fn from_json(document: &[u8]) -> Result<Self, MemoryError> {
        if document.len() > MAX_BINDINGS_DOCUMENT_BYTES {
            return Err(MemoryError::configuration());
        }
        // Probe the version first, so a future schema is refused as a version
        // rather than parsed by the shape of this one.
        let probe: VersionProbe =
            serde_json::from_slice(document).map_err(|_error| MemoryError::configuration())?;
        if probe.version != NAMESPACE_BINDINGS_VERSION {
            return Err(MemoryError::configuration());
        }
        let wire: DocumentWire =
            serde_json::from_slice(document).map_err(|_error| MemoryError::configuration())?;
        let bindings = wire
            .bindings
            .into_iter()
            .map(|binding| {
                NamespaceBinding::new(
                    &binding.tenant,
                    &binding.workspace,
                    &binding.namespace,
                    binding.access,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::try_new(wire.revision, bindings)
    }

    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the binding of one trusted tenant and workspace.
    #[must_use]
    pub fn lookup(&self, tenant: &str, workspace: &str) -> Option<&NamespaceBinding> {
        self.bindings
            .get(&(tenant.to_owned(), workspace.to_owned()))
    }
}

impl fmt::Debug for NamespaceBindings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("NamespaceBindings { redacted: true }")
    }
}

#[derive(Deserialize)]
struct VersionProbe {
    version: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DocumentWire {
    #[serde(rename = "version")]
    _version: u16,
    revision: u64,
    bindings: Vec<BindingWire>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingWire {
    tenant: String,
    workspace: String,
    namespace: String,
    access: MemoryAccess,
}
