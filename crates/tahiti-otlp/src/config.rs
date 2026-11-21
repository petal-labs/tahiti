use std::{fmt, net::SocketAddr, sync::Arc, time::Duration};

use http::Uri;
use tahiti_azure::{AzureError, AzureErrorKind, TokenSource};

/// The OTLP/HTTP path for logs, appended to the collector's origin.
pub const OTLP_LOGS_PATH: &str = "/v1/logs";
/// Events held for export before `emit` refuses more.
pub const DEFAULT_OTLP_QUEUE: usize = 2_048;
/// The largest queue an exporter may hold.
pub const MAX_OTLP_QUEUE: usize = 65_536;
/// The most records sent in one request.
pub const MAX_OTLP_BATCH: usize = 512;
/// How long a partial batch waits for more records.
pub const DEFAULT_OTLP_FLUSH_INTERVAL: Duration = Duration::from_secs(1);
/// The longest a partial batch may wait.
pub const MAX_OTLP_FLUSH_INTERVAL: Duration = Duration::from_secs(60);
/// The deadline of one export attempt, credential included.
pub const OTLP_TIMEOUT: Duration = Duration::from_secs(10);
/// Attempts per batch, for the failures OTLP defines as retryable.
pub const MAX_OTLP_ATTEMPTS: u32 = 3;
/// The first retry's delay; each later one doubles it.
pub const DEFAULT_OTLP_RETRY_DELAY: Duration = Duration::from_millis(500);
/// The longest `Retry-After` honoured. A collector asking for longer gets
/// the batch dropped rather than stalling every later one.
pub const MAX_OTLP_RETRY_AFTER: Duration = Duration::from_secs(5);
const MAX_SERVICE_NAME_BYTES: usize = 64;

fn configuration() -> AzureError {
    AzureError::of(AzureErrorKind::Configuration)
}

/// Where and how an [`OtlpLogExporter`](crate::OtlpLogExporter) exports.
#[derive(Clone)]
pub struct OtlpConfig {
    pub(crate) endpoint: String,
    pub(crate) service_name: String,
    pub(crate) address: Option<SocketAddr>,
    pub(crate) bearer: Option<Arc<dyn TokenSource>>,
    pub(crate) queue_capacity: usize,
    pub(crate) batch_records: usize,
    pub(crate) flush_interval: Duration,
    pub(crate) timeout: Duration,
    pub(crate) retry_delay: Duration,
}

impl OtlpConfig {
    /// Exports to the collector at `endpoint`, an HTTPS origin such as
    /// `https://otel-collector.observability:4318`, as `service_name`.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for an endpoint that is not an HTTPS
    /// origin without credentials, and for a service name that is not 1 to
    /// 64 bytes of lowercase letters, digits, and `_ . -`.
    pub fn new(endpoint: &str, service_name: &str) -> Result<Self, AzureError> {
        let uri: Uri = endpoint.parse().map_err(|_error| configuration())?;
        let origin_only = uri.path_and_query().is_none_or(|path| path.as_str() == "/");
        let authority = uri.authority().ok_or_else(configuration)?;
        if uri.scheme_str() != Some("https")
            || authority.as_str().contains('@')
            || authority.host().is_empty()
            || !origin_only
        {
            return Err(configuration());
        }
        let valid_service = !service_name.is_empty()
            && service_name.len() <= MAX_SERVICE_NAME_BYTES
            && service_name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_.-".contains(&byte)
            });
        if !valid_service {
            return Err(configuration());
        }
        Ok(Self {
            endpoint: format!("https://{authority}"),
            service_name: service_name.to_owned(),
            address: None,
            bearer: None,
            queue_capacity: DEFAULT_OTLP_QUEUE,
            batch_records: MAX_OTLP_BATCH,
            flush_interval: DEFAULT_OTLP_FLUSH_INTERVAL,
            timeout: OTLP_TIMEOUT,
            retry_delay: DEFAULT_OTLP_RETRY_DELAY,
        })
    }

    /// Sends `Authorization: Bearer` with a token from `tokens` on every
    /// request.
    #[must_use]
    pub fn with_bearer(mut self, tokens: Arc<dyn TokenSource>) -> Self {
        self.bearer = Some(tokens);
        self
    }

    /// Connects to `address` instead of resolving the endpoint's host, while
    /// still verifying the certificate for the host.
    #[must_use]
    pub const fn with_address(mut self, address: SocketAddr) -> Self {
        self.address = Some(address);
        self
    }

    /// # Errors
    ///
    /// Returns a configuration error outside `1..=MAX_OTLP_QUEUE`.
    pub fn with_queue_capacity(mut self, capacity: usize) -> Result<Self, AzureError> {
        if !(1..=MAX_OTLP_QUEUE).contains(&capacity) {
            return Err(configuration());
        }
        self.queue_capacity = capacity;
        Ok(self)
    }

    /// # Errors
    ///
    /// Returns a configuration error outside `1..=MAX_OTLP_BATCH`.
    pub fn with_batch_records(mut self, records: usize) -> Result<Self, AzureError> {
        if !(1..=MAX_OTLP_BATCH).contains(&records) {
            return Err(configuration());
        }
        self.batch_records = records;
        Ok(self)
    }

    /// # Errors
    ///
    /// Returns a configuration error for zero or more than
    /// [`MAX_OTLP_FLUSH_INTERVAL`].
    pub fn with_flush_interval(mut self, interval: Duration) -> Result<Self, AzureError> {
        if interval.is_zero() || interval > MAX_OTLP_FLUSH_INTERVAL {
            return Err(configuration());
        }
        self.flush_interval = interval;
        Ok(self)
    }

    /// Bounds each export attempt by `timeout` instead of [`OTLP_TIMEOUT`].
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Starts retry backoff at `delay` instead of
    /// [`DEFAULT_OTLP_RETRY_DELAY`].
    #[must_use]
    pub const fn with_retry_delay(mut self, delay: Duration) -> Self {
        self.retry_delay = delay;
        self
    }
}

impl fmt::Debug for OtlpConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OtlpConfig")
            .field("endpoint", &self.endpoint)
            .field("service_name", &self.service_name)
            .field("bearer", &self.bearer.is_some())
            .field("queue_capacity", &self.queue_capacity)
            .field("batch_records", &self.batch_records)
            .finish_non_exhaustive()
    }
}
