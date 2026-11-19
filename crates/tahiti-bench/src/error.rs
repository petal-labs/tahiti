use std::{error::Error, fmt};

use serde::Serialize;

/// Why a benchmark stopped. Every code is a refusal to report numbers that
/// could not be measured with all controls in place.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchErrorCode {
    InvalidConfig,
    /// The profile's runtime is missing or backed by another handler.
    RuntimeUnavailable,
    /// A sandbox was observed without one of its security controls.
    ControlDisabled,
    /// A sandbox did not become ready, or a command did not finish, in time.
    TimedOut,
    SandboxFailed,
    SandboxNotFound,
    GuestCommandFailed,
    ClusterUnavailable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BenchError {
    code: BenchErrorCode,
}

impl BenchError {
    #[must_use]
    pub const fn new(code: BenchErrorCode) -> Self {
        Self { code }
    }

    #[must_use]
    pub const fn code(&self) -> BenchErrorCode {
        self.code
    }
}

impl fmt::Display for BenchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.code {
            BenchErrorCode::InvalidConfig => "benchmark configuration is invalid",
            BenchErrorCode::RuntimeUnavailable => "the profile's runtime is unavailable",
            BenchErrorCode::ControlDisabled => "a sandbox security control is disabled",
            BenchErrorCode::TimedOut => "a benchmark step timed out",
            BenchErrorCode::SandboxFailed => "a sandbox failed",
            BenchErrorCode::SandboxNotFound => "a sandbox was not found",
            BenchErrorCode::GuestCommandFailed => "a guest command failed",
            BenchErrorCode::ClusterUnavailable => "the cluster is unavailable",
        })
    }
}

impl Error for BenchError {}
