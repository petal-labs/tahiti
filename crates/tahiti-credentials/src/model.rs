use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::CredentialError;
use crate::validation::{validate_connector, validate_display_name, validate_tenant};

const REFERENCE_PREFIX: &str = "conn_";
const REFERENCE_HEX_BYTES: usize = 32;
pub const OPAQUE_REFERENCE_BYTES: usize = REFERENCE_PREFIX.len() + REFERENCE_HEX_BYTES;

#[derive(Clone, Eq, Hash, PartialEq)]
pub struct CredentialReference(String);

impl CredentialReference {
    /// Parses a fixed-format, 128-bit opaque connection reference.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the reference is malformed.
    pub fn new(value: &str) -> Result<Self, CredentialError> {
        let payload = value.strip_prefix(REFERENCE_PREFIX);
        let valid = value.len() == OPAQUE_REFERENCE_BYTES
            && payload.is_some_and(|hex| {
                hex.len() == REFERENCE_HEX_BYTES
                    && hex
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            });
        if !valid {
            return Err(CredentialError::invalid_reference());
        }
        Ok(Self(value.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for CredentialReference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CredentialReference { redacted: true }")
    }
}

impl Serialize for CredentialReference {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CredentialReference {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(&value).map_err(de::Error::custom)
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialLookupRequest {
    #[serde(rename = "credential_id")]
    reference: CredentialReference,
}

impl CredentialLookupRequest {
    /// Creates a validated metadata lookup request.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the reference is malformed.
    pub fn new(reference: &str) -> Result<Self, CredentialError> {
        Ok(Self {
            reference: CredentialReference::new(reference)?,
        })
    }

    #[must_use]
    pub const fn reference(&self) -> &CredentialReference {
        &self.reference
    }
}

impl fmt::Debug for CredentialLookupRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CredentialLookupRequest { redacted: true }")
    }
}

#[derive(Clone, Eq, PartialEq, Serialize)]
pub struct CredentialMetadata {
    #[serde(rename = "credential_id")]
    reference: CredentialReference,
    connector: String,
    display_name: String,
}

impl CredentialMetadata {
    #[must_use]
    pub const fn reference(&self) -> &CredentialReference {
        &self.reference
    }

    #[must_use]
    pub fn connector(&self) -> &str {
        &self.connector
    }

    #[must_use]
    pub fn display_name(&self) -> &str {
        &self.display_name
    }
}

impl fmt::Debug for CredentialMetadata {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CredentialMetadata { redacted: true }")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct ApprovedCredential {
    tenant: String,
    metadata: CredentialMetadata,
}

impl ApprovedCredential {
    /// Defines one tenant-owned, approved connection without credential material.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when an identifier or metadata field is malformed.
    pub fn new(
        tenant: &str,
        reference: &str,
        connector: &str,
        display_name: &str,
    ) -> Result<Self, CredentialError> {
        validate_tenant(tenant)?;
        validate_connector(connector)?;
        validate_display_name(display_name)?;
        Ok(Self {
            tenant: tenant.to_owned(),
            metadata: CredentialMetadata {
                reference: CredentialReference::new(reference)?,
                connector: connector.to_owned(),
                display_name: display_name.to_owned(),
            },
        })
    }

    pub(crate) fn into_parts(self) -> (String, CredentialMetadata) {
        (self.tenant, self.metadata)
    }
}

impl fmt::Debug for ApprovedCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApprovedCredential { redacted: true }")
    }
}
