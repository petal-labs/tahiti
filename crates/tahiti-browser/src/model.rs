use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tahiti_auth::AuthorizationContext;

use crate::BrowserError;

const MAX_KEY_REFERENCE_BYTES: usize = 128;
const MAX_URL_BYTES: usize = 2_048;
pub(crate) const MAX_TITLE_BYTES: usize = 256;
const DIGEST_HEX_BYTES: usize = 32;

/// Opaque broker-chosen session identifier; it grants nothing on its own.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BrowserSessionId(String);

impl BrowserSessionId {
    pub(crate) fn derive(owner: &SessionOwner, now: u64, sequence: u64) -> Self {
        Self(format!(
            "bsess_{}",
            digest(
                "tahiti-browser-session-v1",
                &[
                    &owner.tenant,
                    &owner.workspace,
                    &owner.run,
                    &now.to_string(),
                    &sequence.to_string(),
                ],
            )
        ))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for BrowserSessionId {
    type Error = BrowserError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if !valid_prefixed_digest(&value, "bsess_") {
            return Err(BrowserError::invalid_request());
        }
        Ok(Self(value))
    }
}

impl From<BrowserSessionId> for String {
    fn from(value: BrowserSessionId) -> Self {
        value.0
    }
}

impl fmt::Debug for BrowserSessionId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrowserSessionId { redacted: true }")
    }
}

/// Short-lived element reference from one snapshot generation.
///
/// It is meaningful only inside its session, lease, and page document, and
/// never encodes DOM or CDP node identifiers.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BrowserElementId(String);

impl BrowserElementId {
    pub(crate) fn derive(fields: &[&str]) -> Self {
        Self(format!(
            "bel_{}",
            digest("tahiti-browser-element-v1", fields)
        ))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for BrowserElementId {
    type Error = BrowserError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if !valid_prefixed_digest(&value, "bel_") {
            return Err(BrowserError::invalid_request());
        }
        Ok(Self(value))
    }
}

impl From<BrowserElementId> for String {
    fn from(value: BrowserElementId) -> Self {
        value.0
    }
}

impl fmt::Debug for BrowserElementId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrowserElementId { redacted: true }")
    }
}

/// Bounded, non-sensitive description of the active page.
#[derive(Clone, Eq, PartialEq, Serialize)]
pub struct PageMetadata {
    url: String,
    title: String,
}

impl PageMetadata {
    /// Validates browser-reported page metadata before it leaves the broker.
    ///
    /// # Errors
    ///
    /// Rejects empty or oversized URLs, oversized titles, and control characters.
    pub fn new(url: impl Into<String>, title: impl Into<String>) -> Result<Self, BrowserError> {
        let url = crate::navigation::sanitize_page_url(&url.into());
        let title = crate::snapshot::redact_text(&title.into());
        let printable = |value: &str| !value.chars().any(char::is_control);
        if url.is_empty()
            || url.len() > MAX_URL_BYTES
            || title.len() > MAX_TITLE_BYTES
            || !printable(&url)
            || !printable(&title)
        {
            return Err(BrowserError::browser_unavailable());
        }
        Ok(Self { url, title })
    }

    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    pub(crate) fn is_blank(&self) -> bool {
        self.url == "about:blank"
    }
}

impl fmt::Debug for PageMetadata {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PageMetadata { redacted: true }")
    }
}

/// Opaque key-manager reference for one browser profile, never key material.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct BrowserProfileKeyReference(String);

impl BrowserProfileKeyReference {
    /// Creates a bounded opaque reference.
    ///
    /// # Errors
    ///
    /// Rejects values outside the bounded `keyref_` identifier format.
    pub fn new(value: impl Into<String>) -> Result<Self, BrowserError> {
        let value = value.into();
        let valid = value.starts_with("keyref_")
            && value.len() <= MAX_KEY_REFERENCE_BYTES
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
        if !valid {
            return Err(BrowserError::invalid_request());
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for BrowserProfileKeyReference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrowserProfileKeyReference { redacted: true }")
    }
}

/// Persistent profile scope: tenant and workspace, never run.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ProfileScope {
    tenant: String,
    workspace: String,
}

impl ProfileScope {
    pub(crate) fn from_parts(tenant: &str, workspace: &str) -> Result<Self, ()> {
        if !valid_scope_value(tenant) || !valid_scope_value(workspace) {
            return Err(());
        }
        Ok(Self {
            tenant: tenant.to_owned(),
            workspace: workspace.to_owned(),
        })
    }

    pub(crate) fn tenant(&self) -> &str {
        &self.tenant
    }

    pub(crate) fn workspace(&self) -> &str {
        &self.workspace
    }

    pub(crate) fn owner_binding(&self) -> String {
        digest(
            "tahiti-browser-profile-owner-v1",
            &[&self.tenant, &self.workspace],
        )
    }

    pub(crate) fn profile_id(&self) -> String {
        format!(
            "bprof_{}",
            digest(
                "tahiti-browser-profile-v1",
                &[&self.tenant, &self.workspace]
            )
        )
    }
}

/// Live session scope: the authenticated tenant, workspace, and run.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct SessionOwner {
    tenant: String,
    workspace: String,
    run: String,
}

impl SessionOwner {
    pub(crate) fn from_authorization(authorization: &AuthorizationContext) -> Self {
        Self {
            tenant: authorization.tenant().to_owned(),
            workspace: authorization.workspace().to_owned(),
            run: authorization.run().to_owned(),
        }
    }

    pub(crate) fn profile_scope(&self) -> ProfileScope {
        ProfileScope {
            tenant: self.tenant.clone(),
            workspace: self.workspace.clone(),
        }
    }

    pub(crate) fn tenant(&self) -> &str {
        &self.tenant
    }

    pub(crate) fn workspace(&self) -> &str {
        &self.workspace
    }

    pub(crate) fn run(&self) -> &str {
        &self.run
    }
}

pub(crate) fn valid_profile_id(value: &str) -> bool {
    valid_prefixed_digest(value, "bprof_")
}

pub(crate) fn valid_session_id(value: &str) -> bool {
    valid_prefixed_digest(value, "bsess_")
}

pub(crate) fn valid_digest(value: &str) -> bool {
    value.len() == DIGEST_HEX_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn valid_prefixed(value: &str, prefix: &str) -> bool {
    valid_prefixed_digest(value, prefix)
}

pub(crate) fn digest_fields(domain: &str, fields: &[&str]) -> String {
    digest(domain, fields)
}

fn valid_prefixed_digest(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(valid_digest)
}

fn digest(domain: &str, fields: &[&str]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    for field in fields {
        hasher.update([0]);
        hasher.update(field.as_bytes());
    }
    let encoded = format!("{:x}", hasher.finalize());
    encoded[..DIGEST_HEX_BYTES].to_owned()
}

fn valid_scope_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':' | b'/')
        })
}
