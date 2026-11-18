use std::fmt;

use serde::{Deserialize, Serialize};
use tahiti_manager::LeaseTarget;

use crate::{AccessibilitySnapshot, BrowserError, BrowserSessionId, PageMetadata};

pub const MAX_REQUEST_BYTES: usize = 1_024;

/// The complete guest-reachable browser vocabulary for this boundary.
///
/// Requests never carry identity, profile, URL, script, or CDP fields; the
/// authenticated context supplies scope and the broker chooses every path.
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
        if let Self::AccessibilitySnapshot {
            lease_id,
            sandbox_id,
            ..
        } = &request
        {
            LeaseTarget::new(lease_id, sandbox_id)
                .map_err(|_error| BrowserError::invalid_request())?;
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
}

impl fmt::Debug for BrowserResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let result = match self {
            Self::SessionStarted { .. } => "session_started",
            Self::PageMetadata { .. } => "page_metadata",
            Self::SessionStopped { .. } => "session_stopped",
            Self::AccessibilitySnapshot { .. } => "accessibility_snapshot",
        };
        write!(formatter, "BrowserResponse {{ result: {result} }}")
    }
}
