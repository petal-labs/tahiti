use std::{fmt, sync::Arc, time::Duration};

use rustls::time_provider::TimeProvider;
use rustls_pki_types::UnixTime;
use tahiti_manager::Clock;

/// Feeds the trusted Tahiti clock into rustls certificate validity checks.
pub struct ClockTimeProvider<C: ?Sized> {
    clock: Arc<C>,
}

impl<C: ?Sized> ClockTimeProvider<C> {
    #[must_use]
    pub const fn new(clock: Arc<C>) -> Self {
        Self { clock }
    }
}

impl<C: ?Sized> fmt::Debug for ClockTimeProvider<C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ClockTimeProvider")
    }
}

impl<C: Clock + ?Sized> TimeProvider for ClockTimeProvider<C> {
    fn current_time(&self) -> Option<UnixTime> {
        let now = self.clock.now_unix_ms().ok()?;
        Some(UnixTime::since_unix_epoch(Duration::from_millis(now)))
    }
}
