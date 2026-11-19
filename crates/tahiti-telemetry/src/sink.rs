use std::{
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use crate::{Pseudonymizer, TelemetryError, TelemetryEvent};

/// Maps one authoritative audit record into a telemetry event.
pub trait ToTelemetry {
    /// Builds the event, replacing every identifier with a keyed reference.
    ///
    /// # Errors
    ///
    /// Returns an error when the record cannot be expressed in schema v1.
    fn to_telemetry(&self, pseudonyms: &Pseudonymizer) -> Result<TelemetryEvent, TelemetryError>;
}

/// Exports telemetry events, for example as OpenTelemetry log records.
pub trait TelemetrySink: Send + Sync {
    /// Accepts one event.
    ///
    /// # Errors
    ///
    /// Returns an error when the event could not be exported.
    fn emit(&self, event: &TelemetryEvent) -> Result<(), TelemetryError>;
}

/// Wraps an authoritative audit sink so each recorded decision also becomes
/// a telemetry event.
///
/// The audit always comes first: if it fails, nothing is emitted and the
/// audit error is returned, so telemetry never reports what audit did not
/// keep. Telemetry is best effort: a mapping or export failure is counted in
/// [`ObservedAudit::dropped`] and never fails or changes the audited
/// operation.
pub struct ObservedAudit<S> {
    audit: S,
    telemetry: Arc<dyn TelemetrySink>,
    pseudonyms: Arc<Pseudonymizer>,
    dropped: AtomicU64,
}

impl<S> ObservedAudit<S> {
    #[must_use]
    pub fn new(
        audit: S,
        telemetry: Arc<dyn TelemetrySink>,
        pseudonyms: Arc<Pseudonymizer>,
    ) -> Self {
        Self {
            audit,
            telemetry,
            pseudonyms,
            dropped: AtomicU64::new(0),
        }
    }

    /// Returns the authoritative audit sink.
    #[must_use]
    pub const fn audit(&self) -> &S {
        &self.audit
    }

    /// Returns how many audited events produced no telemetry.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Records `event` with `record`, then emits its telemetry.
    ///
    /// # Errors
    ///
    /// Returns exactly the audit error, if the audit failed.
    pub fn observe<E: ToTelemetry, R>(
        &self,
        event: &E,
        record: impl FnOnce(&S) -> Result<(), R>,
    ) -> Result<(), R> {
        record(&self.audit)?;
        let emitted = event
            .to_telemetry(&self.pseudonyms)
            .and_then(|telemetry| self.telemetry.emit(&telemetry));
        if emitted.is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

impl<S> fmt::Debug for ObservedAudit<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ObservedAudit { redacted: true }")
    }
}

/// An in-process sink for tests and local inspection.
#[derive(Default)]
pub struct InMemoryTelemetrySink {
    events: Mutex<Vec<TelemetryEvent>>,
    failing: AtomicBool,
}

impl InMemoryTelemetrySink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes later emits fail, to simulate an exporter outage.
    pub fn fail(&self) {
        self.failing.store(true, Ordering::SeqCst);
    }

    /// Ends a simulated outage.
    pub fn recover(&self) {
        self.failing.store(false, Ordering::SeqCst);
    }

    /// Returns a copy of the accepted events.
    ///
    /// # Errors
    ///
    /// Returns an error when the buffer is unavailable.
    pub fn events(&self) -> Result<Vec<TelemetryEvent>, TelemetryError> {
        self.events
            .lock()
            .map(|events| events.clone())
            .map_err(|_error| TelemetryError::unavailable())
    }
}

impl TelemetrySink for InMemoryTelemetrySink {
    fn emit(&self, event: &TelemetryEvent) -> Result<(), TelemetryError> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(TelemetryError::unavailable());
        }
        self.events
            .lock()
            .map_err(|_error| TelemetryError::unavailable())?
            .push(event.clone());
        Ok(())
    }
}

impl fmt::Debug for InMemoryTelemetrySink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("InMemoryTelemetrySink { redacted: true }")
    }
}
