use std::{error::Error, fmt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TelemetryErrorCode {
    /// A reference key is too short.
    InvalidKey,
    /// An event name or code is outside the v1 schema.
    InvalidEvent,
    /// No event ID could be generated.
    RandomnessUnavailable,
    /// A sink could not accept the event.
    Unavailable,
}

/// A telemetry failure. It carries only a code, never event content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TelemetryError {
    code: TelemetryErrorCode,
}

impl TelemetryError {
    const fn new(code: TelemetryErrorCode) -> Self {
        Self { code }
    }
    #[must_use]
    pub const fn invalid_key() -> Self {
        Self::new(TelemetryErrorCode::InvalidKey)
    }
    #[must_use]
    pub const fn invalid_event() -> Self {
        Self::new(TelemetryErrorCode::InvalidEvent)
    }
    #[must_use]
    pub const fn randomness_unavailable() -> Self {
        Self::new(TelemetryErrorCode::RandomnessUnavailable)
    }
    #[must_use]
    pub const fn unavailable() -> Self {
        Self::new(TelemetryErrorCode::Unavailable)
    }
    #[must_use]
    pub const fn code(&self) -> TelemetryErrorCode {
        self.code
    }
}

impl fmt::Display for TelemetryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("tahiti telemetry failed")
    }
}

impl Error for TelemetryError {}
