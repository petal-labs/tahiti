use serde::{Deserialize, Serialize};

use crate::validation::{
    validate_argv, validate_cwd, validate_identifier, validate_image, validate_scopes,
};
use crate::{ProtocolError, ProtocolVersion, Validate};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxSpec {
    pub version: ProtocolVersion,
    pub sandbox_id: String,
    pub image: String,
    pub scopes: Vec<String>,
}

impl Validate for SandboxSpec {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        validate_identifier(&self.sandbox_id)?;
        validate_image(&self.image)?;
        validate_scopes(&self.scopes)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxState {
    Pending,
    Ready,
    Stopped,
    Failed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxStatus {
    pub version: ProtocolVersion,
    pub sandbox_id: String,
    pub state: SandboxState,
}

impl Validate for SandboxStatus {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        validate_identifier(&self.sandbox_id)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub version: ProtocolVersion,
    pub lease_id: String,
    pub sandbox_id: String,
    pub expires_at_unix_ms: u64,
}

impl Validate for Lease {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        validate_identifier(&self.lease_id)?;
        validate_identifier(&self.sandbox_id)?;
        if self.expires_at_unix_ms == 0 {
            return Err(ProtocolError::invalid_request());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecRequest {
    pub version: ProtocolVersion,
    pub sandbox_id: String,
    pub argv: Vec<String>,
    /// Workspace-relative working directory; the workspace root when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    pub timeout_ms: u32,
    pub scopes: Vec<String>,
}

impl Validate for ExecRequest {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        validate_identifier(&self.sandbox_id)?;
        validate_argv(&self.argv)?;
        if let Some(cwd) = &self.cwd {
            validate_cwd(cwd)?;
        }
        if !(1..=300_000).contains(&self.timeout_ms) {
            return Err(ProtocolError::invalid_request());
        }
        validate_scopes(&self.scopes)
    }
}
