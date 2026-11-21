//! A production [`TelemetrySink`](tahiti_telemetry::TelemetrySink) for
//! Tahiti telemetry.
//!
//! [`OtlpLogExporter`] exports schema v1 events as OTLP/HTTP JSON log
//! records over TLS 1.3, optionally with a bearer credential (ADR-054). It
//! never blocks the audited operation: `emit` only queues, and every record
//! it could not deliver is counted in [`OtlpStats`]. Nothing but the event's
//! schema attributes and the service name leaves the process.

mod config;
mod encode;
mod exporter;
#[cfg(feature = "testing")]
pub mod testing;

pub use config::{
    DEFAULT_OTLP_FLUSH_INTERVAL, DEFAULT_OTLP_QUEUE, DEFAULT_OTLP_RETRY_DELAY, MAX_OTLP_ATTEMPTS,
    MAX_OTLP_BATCH, MAX_OTLP_FLUSH_INTERVAL, MAX_OTLP_QUEUE, MAX_OTLP_RETRY_AFTER, OTLP_LOGS_PATH,
    OTLP_TIMEOUT, OtlpConfig,
};
pub use exporter::{MAX_OTLP_RESPONSE_BYTES, OtlpLogExporter, OtlpStats};
