use std::{error::Error, fmt};

use serde_json::{Map, Value};
use tahiti_broker::BrokerCancellationToken;

/// The largest Cortex reply the broker parses.
pub const MAX_CORTEX_REPLY_BYTES: usize = 262_144;

/// One Cortex MCP tool call, built only by the broker after authorization.
/// Its `namespace` argument is the authorized namespace, and it carries no
/// credential: the transport owns the Cortex endpoint and its credential.
pub struct CortexCall {
    tool: &'static str,
    arguments: Map<String, Value>,
}

impl CortexCall {
    pub(crate) fn new(
        tool: &'static str,
        namespace: &str,
        mut arguments: Map<String, Value>,
    ) -> Self {
        arguments.insert("namespace".to_owned(), Value::String(namespace.to_owned()));
        Self { tool, arguments }
    }

    /// Returns the Cortex tool name, such as `context_get`.
    #[must_use]
    pub const fn tool(&self) -> &'static str {
        self.tool
    }

    /// Returns the authorized namespace.
    #[must_use]
    pub fn namespace(&self) -> &str {
        self.arguments
            .get("namespace")
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    /// Returns the complete tool arguments, including `namespace`.
    #[must_use]
    pub const fn arguments(&self) -> &Map<String, Value> {
        &self.arguments
    }
}

impl fmt::Debug for CortexCall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "CortexCall {{ tool: {:?}, redacted: true }}",
            self.tool
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CortexErrorCode {
    /// Cortex was not reached, so nothing happened.
    Unavailable,
    /// Cortex refused the call.
    Rejected,
    /// A conditional write found another version.
    Conflict,
    /// The call may or may not have taken effect.
    OutcomeUnknown,
    /// The call was cancelled after dispatch.
    Cancelled,
}

/// A transport failure. It carries only a code, so no Cortex message,
/// address, or credential can travel through it.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CortexError {
    code: CortexErrorCode,
}

impl CortexError {
    const fn new(code: CortexErrorCode) -> Self {
        Self { code }
    }
    #[must_use]
    pub const fn unavailable() -> Self {
        Self::new(CortexErrorCode::Unavailable)
    }
    #[must_use]
    pub const fn rejected() -> Self {
        Self::new(CortexErrorCode::Rejected)
    }
    #[must_use]
    pub const fn conflict() -> Self {
        Self::new(CortexErrorCode::Conflict)
    }
    #[must_use]
    pub const fn outcome_unknown() -> Self {
        Self::new(CortexErrorCode::OutcomeUnknown)
    }
    #[must_use]
    pub const fn cancelled() -> Self {
        Self::new(CortexErrorCode::Cancelled)
    }
    #[must_use]
    pub const fn code(&self) -> CortexErrorCode {
        self.code
    }
}

impl fmt::Debug for CortexError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CortexError { redacted: true }")
    }
}

impl fmt::Display for CortexError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("cortex call failed")
    }
}

impl Error for CortexError {}

/// Reaches Cortex from inside the trusted broker. An implementation holds
/// the Cortex endpoint and any service credential, sends one MCP
/// `tools/call` with exactly [`CortexCall::arguments`], and returns the
/// tool's structured JSON content. Workloads never reach Cortex directly:
/// Cortex has no per-request authorization, so the broker is the boundary.
pub trait CortexTransport: Send + Sync {
    /// Performs one already-authorized call.
    ///
    /// # Errors
    ///
    /// Returns a code that states whether the call may have taken effect.
    fn call(
        &self,
        call: &CortexCall,
        cancellation: &BrokerCancellationToken,
    ) -> Result<Vec<u8>, CortexError>;
}
