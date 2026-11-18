//! Exclusive user/agent browser control (ADR-036).

use std::{collections::BTreeSet, fmt};

use serde::{Deserialize, Serialize};
use tahiti_auth::{AuthorizationContext, IdentityBinding};

use crate::{
    BrowserElementId, BrowserError, NavigationUrl,
    api::{valid_option_label, valid_typed_text},
    model::{digest_fields, valid_prefixed},
};

const MAX_TAKEOVER_ENTRIES: usize = 1_024;

/// Which human principals may take over browser sessions of which
/// tenant and workspace. An empty policy denies every takeover.
#[derive(Clone)]
pub struct TakeoverPolicy {
    entries: BTreeSet<(String, String, String)>,
}

impl TakeoverPolicy {
    /// Builds an immutable, bounded policy of `(principal, tenant, workspace)`.
    ///
    /// # Errors
    ///
    /// Rejects malformed identities, duplicates, and more than 1,024 entries.
    pub fn try_new<P, T, W>(
        entries: impl IntoIterator<Item = (P, T, W)>,
    ) -> Result<Self, BrowserError>
    where
        P: AsRef<str>,
        T: AsRef<str>,
        W: AsRef<str>,
    {
        let mut policy = BTreeSet::new();
        for (principal, tenant, workspace) in entries {
            let (principal, tenant, workspace) =
                (principal.as_ref(), tenant.as_ref(), workspace.as_ref());
            IdentityBinding::new(principal, tenant, workspace, "takeover-policy")
                .map_err(|_error| BrowserError::invalid_request())?;
            if policy.len() >= MAX_TAKEOVER_ENTRIES
                || !policy.insert((
                    principal.to_owned(),
                    tenant.to_owned(),
                    workspace.to_owned(),
                ))
            {
                return Err(BrowserError::invalid_request());
            }
        }
        Ok(Self { entries: policy })
    }

    pub(crate) fn permits(&self, authorization: &AuthorizationContext) -> bool {
        self.entries.contains(&(
            authorization.principal().to_owned(),
            authorization.tenant().to_owned(),
            authorization.workspace().to_owned(),
        ))
    }
}

impl fmt::Debug for TakeoverPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TakeoverPolicy { redacted: true }")
    }
}

/// Opaque identifier of one user's control lease over one browser session.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BrowserControlId(String);

impl BrowserControlId {
    pub(crate) fn derive(fields: &[&str]) -> Self {
        Self(format!(
            "bctl_{}",
            digest_fields("tahiti-browser-control-v1", fields)
        ))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for BrowserControlId {
    type Error = BrowserError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if !valid_prefixed(&value, "bctl_") {
            return Err(BrowserError::invalid_request());
        }
        Ok(Self(value))
    }
}

impl From<BrowserControlId> for String {
    fn from(value: BrowserControlId) -> Self {
        value.0
    }
}

impl fmt::Debug for BrowserControlId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrowserControlId { redacted: true }")
    }
}

/// What a controlling user may do: the agent's typed vocabulary, without
/// credential autofill and without the agent's sandbox lease.
#[derive(Clone, Eq, PartialEq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum UserAction {
    Snapshot {},
    Navigate {
        url: String,
    },
    Click {
        element_id: BrowserElementId,
    },
    TypeText {
        element_id: BrowserElementId,
        text: String,
    },
    SelectOption {
        element_id: BrowserElementId,
        option: String,
    },
}

impl UserAction {
    pub(crate) fn valid(&self) -> bool {
        match self {
            Self::Snapshot {} | Self::Click { .. } => true,
            Self::Navigate { url } => NavigationUrl::parse(url).is_ok(),
            Self::TypeText { text, .. } => valid_typed_text(text),
            Self::SelectOption { option, .. } => valid_option_label(option),
        }
    }
}

impl fmt::Debug for UserAction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("UserAction { redacted: true }")
    }
}
