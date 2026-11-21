use std::{
    fmt,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use http::{
    Request, StatusCode,
    header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST, RETRY_AFTER},
};
use http_body_util::Full;
use rustls_pki_types::CertificateDer;
use serde_json::Value;
use tahiti_azure::{AzureError, AzureErrorKind, HttpsClient};
use tahiti_telemetry::{TelemetryError, TelemetryEvent, TelemetrySink};

use crate::{
    config::{MAX_OTLP_ATTEMPTS, MAX_OTLP_RETRY_AFTER, OTLP_LOGS_PATH, OtlpConfig},
    encode,
};

/// The largest collector answer read.
pub const MAX_OTLP_RESPONSE_BYTES: usize = 65_536;

/// What became of the events given to an exporter.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OtlpStats {
    /// Records the collector accepted.
    pub exported: u64,
    /// Records dropped because their export failed: refused, unreachable,
    /// out of attempts, or with an answer that confirmed nothing.
    pub failed: u64,
    /// Records the collector reported as rejected in a partial success.
    pub rejected: u64,
    /// Events `emit` refused because the queue was full.
    pub queue_full: u64,
}

#[derive(Default)]
struct Counters {
    exported: AtomicU64,
    failed: AtomicU64,
    rejected: AtomicU64,
    queue_full: AtomicU64,
}

impl Counters {
    fn add(counter: &AtomicU64, records: usize) {
        counter.fetch_add(
            u64::try_from(records).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    fn snapshot(&self) -> OtlpStats {
        OtlpStats {
            exported: self.exported.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            queue_full: self.queue_full.load(Ordering::Relaxed),
        }
    }
}

enum Message {
    Event(Box<TelemetryEvent>),
    Flush(SyncSender<()>),
}

/// Exports telemetry events as OTLP/HTTP JSON log records (ADR-054).
///
/// `emit` never waits: it only queues the event, and refuses it when the
/// bounded queue is full, so a slow or failed collector never delays or
/// fails the audited operation. A worker thread sends batches over TLS 1.3,
/// retries only what OTLP defines as retryable, and counts every record it
/// could not deliver in [`OtlpLogExporter::stats`].
pub struct OtlpLogExporter {
    sender: Mutex<Option<SyncSender<Message>>>,
    done: Mutex<Receiver<()>>,
    counters: Arc<Counters>,
    endpoint: String,
    service_name: String,
}

impl OtlpLogExporter {
    /// Starts the worker thread, trusting only `roots`.
    ///
    /// # Errors
    ///
    /// Returns a configuration error when no root is usable, and
    /// `Unavailable` when the worker cannot start.
    pub fn start(
        config: OtlpConfig,
        roots: &[CertificateDer<'static>],
    ) -> Result<Self, AzureError> {
        if roots.is_empty() {
            return Err(AzureError::of(AzureErrorKind::Configuration));
        }
        let mut client = HttpsClient::new(&config.endpoint, roots)?;
        if let Some(address) = config.address {
            client = client.with_address(address);
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_error| AzureError::of(AzureErrorKind::Unavailable))?;
        let (sender, receiver) = mpsc::sync_channel(config.queue_capacity);
        let (finished, done) = mpsc::sync_channel(1);
        let counters = Arc::new(Counters::default());
        let (endpoint, service_name) = (config.endpoint.clone(), config.service_name.clone());
        let worker = Worker {
            client,
            config,
            counters: Arc::clone(&counters),
        };
        thread::Builder::new()
            .name("tahiti-otlp".to_owned())
            .spawn(move || {
                runtime.block_on(worker.run(&receiver));
                let _gone = finished.send(());
            })
            .map_err(|_error| AzureError::of(AzureErrorKind::Unavailable))?;
        Ok(Self {
            sender: Mutex::new(Some(sender)),
            done: Mutex::new(done),
            counters,
            endpoint,
            service_name,
        })
    }

    #[must_use]
    pub fn stats(&self) -> OtlpStats {
        self.counters.snapshot()
    }

    /// Exports everything queued before this call, waiting at most
    /// `timeout`. Returns whether that finished in time.
    #[must_use]
    pub fn flush(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let (acknowledge, acknowledged) = mpsc::sync_channel(1);
        let mut message = Message::Flush(acknowledge);
        loop {
            let sent = {
                let sender = self.sender.lock().unwrap_or_else(PoisonError::into_inner);
                match sender.as_ref() {
                    Some(sender) => sender.try_send(message),
                    None => return false,
                }
            };
            match sent {
                Ok(()) => break,
                Err(TrySendError::Full(returned)) if Instant::now() < deadline => {
                    message = returned;
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_full_or_gone) => return false,
            }
        }
        acknowledged
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .is_ok()
    }

    /// Stops accepting events, exports everything queued, and returns the
    /// final counts, or `None` when that takes longer than `timeout`.
    #[must_use]
    pub fn shutdown(self, timeout: Duration) -> Option<OtlpStats> {
        drop(
            self.sender
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        self.done
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv_timeout(timeout)
            .ok()
            .map(|()| self.counters.snapshot())
    }
}

impl TelemetrySink for OtlpLogExporter {
    fn emit(&self, event: &TelemetryEvent) -> Result<(), TelemetryError> {
        let sender = self.sender.lock().unwrap_or_else(PoisonError::into_inner);
        let sender = sender.as_ref().ok_or_else(TelemetryError::unavailable)?;
        match sender.try_send(Message::Event(Box::new(event.clone()))) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_event)) => {
                Counters::add(&self.counters.queue_full, 1);
                Err(TelemetryError::unavailable())
            }
            Err(TrySendError::Disconnected(_event)) => Err(TelemetryError::unavailable()),
        }
    }
}

impl fmt::Debug for OtlpLogExporter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OtlpLogExporter")
            .field("endpoint", &self.endpoint)
            .field("service_name", &self.service_name)
            .field("stats", &self.counters.snapshot())
            .finish_non_exhaustive()
    }
}

/// How one export attempt ended.
enum Attempt {
    /// The collector answered: these records were accepted and rejected.
    Answered { accepted: usize, rejected: usize },
    /// OTLP allows a retry, after the collector's delay if it named one.
    Retry(Option<Duration>),
    /// The batch is lost.
    Dropped,
}

struct Worker {
    client: HttpsClient,
    config: OtlpConfig,
    counters: Arc<Counters>,
}

impl Worker {
    /// Collects batches until every sender is gone, then exports what is
    /// left.
    async fn run(self, receiver: &Receiver<Message>) {
        let mut open = true;
        while open {
            let mut batch = Vec::new();
            let mut acknowledgements = Vec::new();
            match receiver.recv() {
                Ok(Message::Event(event)) => batch.push(*event),
                Ok(Message::Flush(acknowledge)) => acknowledgements.push(acknowledge),
                Err(_gone) => break,
            }
            let deadline = Instant::now() + self.config.flush_interval;
            while acknowledgements.is_empty() && batch.len() < self.config.batch_records {
                match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                    Ok(Message::Event(event)) => batch.push(*event),
                    Ok(Message::Flush(acknowledge)) => acknowledgements.push(acknowledge),
                    Err(RecvTimeoutError::Timeout) => break,
                    Err(RecvTimeoutError::Disconnected) => {
                        open = false;
                        break;
                    }
                }
            }
            if !batch.is_empty() {
                self.export(&batch).await;
            }
            for acknowledge in acknowledgements {
                let _gone = acknowledge.send(());
            }
        }
    }

    async fn export(&self, batch: &[TelemetryEvent]) {
        let observed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let body = Bytes::from(encode::logs_request(
            &self.config.service_name,
            batch,
            observed,
        ));
        let mut delay = self.config.retry_delay;
        for attempt in 1..=MAX_OTLP_ATTEMPTS {
            match self.attempt(&body, batch.len()).await {
                Attempt::Answered { accepted, rejected } => {
                    Counters::add(&self.counters.exported, accepted);
                    Counters::add(&self.counters.rejected, rejected);
                    return;
                }
                Attempt::Retry(after) if attempt < MAX_OTLP_ATTEMPTS => {
                    let wait = after.unwrap_or(delay);
                    if wait > MAX_OTLP_RETRY_AFTER {
                        break;
                    }
                    tokio::time::sleep(wait).await;
                    delay = delay.saturating_mul(2);
                }
                Attempt::Retry(_) | Attempt::Dropped => break,
            }
        }
        Counters::add(&self.counters.failed, batch.len());
    }

    async fn attempt(&self, body: &Bytes, records: usize) -> Attempt {
        tokio::time::timeout(self.config.timeout, self.send(body, records))
            .await
            .unwrap_or(Attempt::Retry(None))
    }

    async fn send(&self, body: &Bytes, records: usize) -> Attempt {
        let mut request = Request::post(OTLP_LOGS_PATH)
            .header(HOST, self.client.authority())
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_LENGTH, body.len());
        if let Some(tokens) = &self.config.bearer {
            let Ok(header) = tokens.token().await.and_then(|token| token.authorization()) else {
                return Attempt::Retry(None);
            };
            request = request.header(AUTHORIZATION, header);
        }
        let Ok(request) = request.body(Full::new(body.clone())) else {
            return Attempt::Dropped;
        };
        let (parts, answer) = match self
            .client
            .send(request, MAX_OTLP_RESPONSE_BYTES, self.config.timeout)
            .await
        {
            Ok(response) => response,
            Err(error) => {
                return match error.kind() {
                    AzureErrorKind::Unavailable
                    | AzureErrorKind::Interrupted
                    | AzureErrorKind::Timeout => Attempt::Retry(None),
                    _other => Attempt::Dropped,
                };
            }
        };
        match parts.status {
            StatusCode::OK => accepted(&answer, records),
            StatusCode::TOO_MANY_REQUESTS
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT => Attempt::Retry(
                parts
                    .headers
                    .get(RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.trim().parse::<u64>().ok())
                    .map(Duration::from_secs),
            ),
            // Refused, unauthenticated, too large, redirected, or failed in
            // a way OTLP never retries.
            _other => Attempt::Dropped,
        }
    }
}

/// Reads a success answer: empty, or a JSON object whose optional partial
/// success names how many records were rejected. An answer that cannot be
/// read confirms nothing, so the batch counts as failed.
fn accepted(answer: &[u8], records: usize) -> Attempt {
    if answer.iter().all(u8::is_ascii_whitespace) {
        return Attempt::Answered {
            accepted: records,
            rejected: 0,
        };
    }
    let Ok(Value::Object(answer)) = serde_json::from_slice::<Value>(answer) else {
        return Attempt::Dropped;
    };
    let rejected = match answer
        .get("partialSuccess")
        .and_then(|partial| partial.get("rejectedLogRecords"))
    {
        None | Some(Value::Null) => 0,
        Some(Value::Number(count)) => match count.as_u64() {
            Some(count) => count,
            None => return Attempt::Dropped,
        },
        Some(Value::String(count)) => match count.parse::<u64>() {
            Ok(count) => count,
            Err(_error) => return Attempt::Dropped,
        },
        Some(_other) => return Attempt::Dropped,
    };
    let rejected = usize::try_from(rejected).unwrap_or(usize::MAX).min(records);
    Attempt::Answered {
        accepted: records - rejected,
        rejected,
    }
}
