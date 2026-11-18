use std::fmt;

use serde::{Deserialize, Serialize};
use tahiti_manager::LeaseTarget;

use crate::{
    AccessibilitySnapshot, AutofillAuthorityRef, AutofillField, BrowserControlId, BrowserElementId,
    BrowserError, BrowserSessionId, DownloadSummary, NavigationUrl, PageMetadata, UserAction,
};

pub const MAX_REQUEST_BYTES: usize = 8 * 1_024;
/// Longest text one `type_text` action may enter, in characters.
pub const MAX_TYPED_TEXT_CHARS: usize = 1_024;
/// Longest option label a `select_option` action may name, in bytes.
pub const MAX_OPTION_LABEL_BYTES: usize = 256;

/// The complete guest-reachable browser vocabulary for this boundary.
///
/// Requests never carry identity, profile, script, selector, coordinate, or
/// CDP fields. The authenticated context supplies scope, element IDs come from
/// the broker's snapshots, and navigation URLs are validated before use.
#[derive(Clone, Eq, PartialEq, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrowserRequest {
    StartBlankPage {},
    PageMetadata {
        session_id: BrowserSessionId,
    },
    StopSession {
        session_id: BrowserSessionId,
    },
    AccessibilitySnapshot {
        session_id: BrowserSessionId,
        lease_id: String,
        sandbox_id: String,
    },
    Navigate {
        session_id: BrowserSessionId,
        lease_id: String,
        sandbox_id: String,
        url: String,
    },
    Click {
        session_id: BrowserSessionId,
        lease_id: String,
        sandbox_id: String,
        element_id: BrowserElementId,
    },
    TypeText {
        session_id: BrowserSessionId,
        lease_id: String,
        sandbox_id: String,
        element_id: BrowserElementId,
        text: String,
    },
    SelectOption {
        session_id: BrowserSessionId,
        lease_id: String,
        sandbox_id: String,
        element_id: BrowserElementId,
        option: String,
    },
    /// Fills a broker-held credential; the request carries only opaque
    /// references, never a value.
    Autofill {
        session_id: BrowserSessionId,
        lease_id: String,
        sandbox_id: String,
        element_id: BrowserElementId,
        field: AutofillField,
        request_id: String,
        credential_id: String,
        grant_id: String,
    },
    /// Reports the session's downloads and their quarantine state.
    ListDownloads {
        session_id: BrowserSessionId,
        lease_id: String,
        sandbox_id: String,
    },
    /// A policy-listed user takes exclusive control of the session.
    TakeControl {
        session_id: BrowserSessionId,
    },
    RenewControl {
        session_id: BrowserSessionId,
        control_id: BrowserControlId,
    },
    ReleaseControl {
        session_id: BrowserSessionId,
        control_id: BrowserControlId,
    },
    /// One action by the controlling user, authorized by its control lease.
    UserAction {
        session_id: BrowserSessionId,
        control_id: BrowserControlId,
        action: UserAction,
    },
}

/// Accepts printable text of at most `MAX_TYPED_TEXT_CHARS` characters;
/// newlines and tabs are the only control characters allowed.
pub(crate) fn valid_typed_text(text: &str) -> bool {
    text.chars().count() <= MAX_TYPED_TEXT_CHARS
        && text
            .chars()
            .all(|character| !character.is_control() || matches!(character, '\n' | '\t'))
}

pub(crate) fn valid_option_label(option: &str) -> bool {
    !option.is_empty()
        && option.len() <= MAX_OPTION_LABEL_BYTES
        && !option.chars().any(char::is_control)
}

impl BrowserRequest {
    /// Parses one bounded JSON request.
    ///
    /// # Errors
    ///
    /// Rejects oversized, malformed, unknown, or extra-field requests.
    pub fn from_json(bytes: &[u8]) -> Result<Self, BrowserError> {
        if bytes.is_empty() || bytes.len() > MAX_REQUEST_BYTES {
            return Err(BrowserError::invalid_request());
        }
        let request: Self =
            serde_json::from_slice(bytes).map_err(|_error| BrowserError::invalid_request())?;
        let valid = match &request {
            Self::StartBlankPage {}
            | Self::PageMetadata { .. }
            | Self::StopSession { .. }
            | Self::TakeControl { .. }
            | Self::RenewControl { .. }
            | Self::ReleaseControl { .. } => true,
            Self::UserAction { action, .. } => action.valid(),
            Self::AccessibilitySnapshot {
                lease_id,
                sandbox_id,
                ..
            }
            | Self::ListDownloads {
                lease_id,
                sandbox_id,
                ..
            }
            | Self::Click {
                lease_id,
                sandbox_id,
                ..
            } => LeaseTarget::new(lease_id, sandbox_id).is_ok(),
            Self::Navigate {
                lease_id,
                sandbox_id,
                url,
                ..
            } => {
                LeaseTarget::new(lease_id, sandbox_id).is_ok() && NavigationUrl::parse(url).is_ok()
            }
            Self::TypeText {
                lease_id,
                sandbox_id,
                text,
                ..
            } => LeaseTarget::new(lease_id, sandbox_id).is_ok() && valid_typed_text(text),
            Self::SelectOption {
                lease_id,
                sandbox_id,
                option,
                ..
            } => LeaseTarget::new(lease_id, sandbox_id).is_ok() && valid_option_label(option),
            Self::Autofill {
                lease_id,
                sandbox_id,
                request_id,
                credential_id,
                grant_id,
                ..
            } => {
                LeaseTarget::new(lease_id, sandbox_id).is_ok()
                    && AutofillAuthorityRef::new(request_id, credential_id, grant_id).is_ok()
            }
        };
        if !valid {
            return Err(BrowserError::invalid_request());
        }
        Ok(request)
    }
}

impl fmt::Debug for BrowserRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let operation = match self {
            Self::StartBlankPage {} => "start_blank_page",
            Self::PageMetadata { .. } => "page_metadata",
            Self::StopSession { .. } => "stop_session",
            Self::AccessibilitySnapshot { .. } => "accessibility_snapshot",
            Self::Navigate { .. } => "navigate",
            Self::Click { .. } => "click",
            Self::TypeText { .. } => "type_text",
            Self::SelectOption { .. } => "select_option",
            Self::Autofill { .. } => "autofill",
            Self::ListDownloads { .. } => "list_downloads",
            Self::TakeControl { .. } => "take_control",
            Self::RenewControl { .. } => "renew_control",
            Self::ReleaseControl { .. } => "release_control",
            Self::UserAction { .. } => "user_action",
        };
        write!(formatter, "BrowserRequest {{ operation: {operation} }}")
    }
}

#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum BrowserResponse {
    SessionStarted {
        session_id: BrowserSessionId,
        page: PageMetadata,
    },
    PageMetadata {
        page: PageMetadata,
    },
    SessionStopped {
        session_id: BrowserSessionId,
    },
    AccessibilitySnapshot {
        snapshot: AccessibilitySnapshot,
    },
    ActionCompleted {
        page: PageMetadata,
        /// Downloads this action started or changed.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        downloads: Vec<DownloadSummary>,
    },
    Downloads {
        downloads: Vec<DownloadSummary>,
    },
    ControlTaken {
        control_id: BrowserControlId,
        expires_at_unix_ms: u64,
        snapshot: AccessibilitySnapshot,
    },
    ControlRenewed {
        expires_at_unix_ms: u64,
    },
    ControlReleased {},
}

impl fmt::Debug for BrowserResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let result = match self {
            Self::SessionStarted { .. } => "session_started",
            Self::PageMetadata { .. } => "page_metadata",
            Self::SessionStopped { .. } => "session_stopped",
            Self::AccessibilitySnapshot { .. } => "accessibility_snapshot",
            Self::ActionCompleted { .. } => "action_completed",
            Self::Downloads { .. } => "downloads",
            Self::ControlTaken { .. } => "control_taken",
            Self::ControlRenewed { .. } => "control_renewed",
            Self::ControlReleased {} => "control_released",
        };
        write!(formatter, "BrowserResponse {{ result: {result} }}")
    }
}
