//! Versioned, redacted Tahiti telemetry.
//!
//! Telemetry is derived from authoritative audit records and never replaces
//! them: events carry closed names, stable codes, and keyed references, and
//! are emitted only after the audit has recorded the decision. Schema v1 is
//! shared with the Go `PetalFlow` integration.

mod error;
mod event;
mod reference;
mod sink;

pub use error::{TelemetryError, TelemetryErrorCode};
pub use event::{
    TELEMETRY_SCHEMA_VERSION, TelemetryCategory, TelemetryEvent, TelemetryOutcome, TelemetryValue,
};
pub use reference::{MIN_REFERENCE_KEY_BYTES, Pseudonymizer, ReferenceKind};
pub use sink::{InMemoryTelemetrySink, ObservedAudit, TelemetrySink, ToTelemetry};
