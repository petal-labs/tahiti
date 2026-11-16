use std::{error::Error, fmt};

use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GateErrorCode {
    InvalidManifest,
    MissingEvidence,
    RequiredProbeSkipped,
    RuntimeDowngrade,
    DecisionNotAccepted,
    EvidenceFailed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GateError {
    code: GateErrorCode,
    message: &'static str,
}

impl GateError {
    pub(crate) const fn invalid_manifest() -> Self {
        Self::new(GateErrorCode::InvalidManifest, "gate manifest is invalid")
    }

    pub(crate) const fn missing_evidence() -> Self {
        Self::new(
            GateErrorCode::MissingEvidence,
            "required evidence is missing",
        )
    }

    pub(crate) const fn required_probe_skipped() -> Self {
        Self::new(
            GateErrorCode::RequiredProbeSkipped,
            "a required threat probe is disabled",
        )
    }

    pub(crate) const fn runtime_downgrade() -> Self {
        Self::new(
            GateErrorCode::RuntimeDowngrade,
            "runtime policy permits a downgrade",
        )
    }

    pub(crate) const fn decision_not_accepted() -> Self {
        Self::new(
            GateErrorCode::DecisionNotAccepted,
            "a required decision is not accepted",
        )
    }

    pub(crate) const fn evidence_failed() -> Self {
        Self::new(
            GateErrorCode::EvidenceFailed,
            "required evidence did not pass",
        )
    }

    const fn new(code: GateErrorCode, message: &'static str) -> Self {
        Self { code, message }
    }

    #[must_use]
    pub const fn code(&self) -> GateErrorCode {
        self.code
    }

    #[must_use]
    pub const fn message(&self) -> &'static str {
        self.message
    }
}

impl fmt::Display for GateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message)
    }
}

impl Error for GateError {}

#[cfg(test)]
mod tests {
    use super::{GateError, GateErrorCode};

    #[test]
    fn errors_expose_only_sanitized_values() {
        let error = GateError::invalid_manifest();
        assert_eq!(error.code(), GateErrorCode::InvalidManifest);
        assert_eq!(error.message(), "gate manifest is invalid");
        assert_eq!(error.to_string(), "gate manifest is invalid");
    }
}
