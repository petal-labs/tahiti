use std::{collections::HashMap, fmt};

use tahiti_auth::AuthorizationContext;

use crate::{ApprovedCredential, CredentialError, CredentialMetadata, CredentialReference};

type CatalogKey = (String, String);

#[derive(Clone, Default)]
pub struct CredentialCatalog {
    entries: HashMap<CatalogKey, CredentialMetadata>,
}

impl CredentialCatalog {
    /// Builds a tenant-scoped catalog and rejects ambiguous duplicate references.
    ///
    /// # Errors
    ///
    /// Returns a sanitized configuration error when a tenant has duplicate IDs.
    pub fn try_new(
        approved: impl IntoIterator<Item = ApprovedCredential>,
    ) -> Result<Self, CredentialError> {
        let mut entries = HashMap::new();
        for credential in approved {
            let (tenant, metadata) = credential.into_parts();
            let key = (tenant, metadata.reference().as_str().to_owned());
            if entries.insert(key, metadata).is_some() {
                return Err(CredentialError::configuration());
            }
        }
        Ok(Self { entries })
    }

    /// Resolves only references owned by the authenticated tenant.
    ///
    /// Unknown and cross-tenant references deliberately return the same error.
    ///
    /// # Errors
    ///
    /// Returns a sanitized unavailable error when the reference is not approved.
    pub fn resolve(
        &self,
        authorization: &AuthorizationContext,
        reference: &CredentialReference,
    ) -> Result<CredentialMetadata, CredentialError> {
        let key = (
            authorization.tenant().to_owned(),
            reference.as_str().to_owned(),
        );
        self.entries
            .get(&key)
            .cloned()
            .ok_or_else(CredentialError::unavailable)
    }
}

impl fmt::Debug for CredentialCatalog {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CredentialCatalog { redacted: true }")
    }
}
