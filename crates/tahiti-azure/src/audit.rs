use std::{
    fmt,
    future::Future,
    sync::{Mutex, PoisonError, mpsc},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tahiti_broker::{
    ApprovalAuditError, ApprovalAuditEvent, ApprovalAuditSink, AuditError, BrokerAuditEvent,
    BrokerAuditSink, RevocationAuditError, RevocationAuditEvent, RevocationAuditSink,
};
use tahiti_driver_k8s::{RuntimeAuditError, RuntimeAuditEvent, RuntimeAuditSink};
use tahiti_egress::{EgressAuditError, EgressAuditEvent, EgressAuditSink};
use tahiti_memory::{MemoryAuditError, MemoryAuditEvent, MemoryAuditSink};
use tahiti_workspace::{VolumeAuditError, VolumeAuditEvent, VolumeAuditSink};
use tokio::runtime::Runtime;

use crate::{AppendOutcome, AzureError, AzureErrorKind, BlobContainer, BlobName, PutOutcome};

/// The schema version of every audit record.
pub const AUDIT_RECORD_VERSION: u16 = 1;
/// The largest encoded record, newline included.
pub const MAX_AUDIT_RECORD_BYTES: usize = 65_536;
/// Records per segment before the log rolls to a new one; Azure allows
/// 50,000 blocks per append blob.
pub const MAX_SEGMENT_RECORDS: u64 = 49_000;
const MAX_PREFIX_BYTES: usize = 192;
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// One line of an audit segment. `prev` is the SHA-256 of the previous
/// line, newline included, so a dropped, reordered, or injected line breaks
/// the chain.
#[derive(Serialize)]
struct Record<'a, E: Serialize> {
    v: u16,
    seq: u64,
    prev: &'a str,
    kind: &'static str,
    event: &'a E,
}

/// The first line of every segment.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SegmentHeader {
    segment: String,
    /// The segment this one continues, when this process rolled over.
    previous_segment: Option<String>,
    /// The hash of the last line confirmed in `previous_segment`.
    previous_hash: Option<String>,
}

struct Segment {
    name: BlobName,
    position: u64,
    seq: u64,
    last_hash: String,
    /// Set when an append's outcome is unknown; the next record starts a
    /// new segment instead of guessing.
    poisoned: bool,
}

/// An append-only, hash-chained audit log in Azure append blobs (ADR-049).
///
/// Each process writes its own segments under `prefix`, one record per
/// append block, each conditioned on the segment's current end. A record
/// is durable when `append` returns; one that cannot be confirmed fails,
/// so the effect it would have authorized does not happen. The container
/// carries a time-based immutability policy that allows only appends.
pub struct BlobAuditLog {
    container: BlobContainer,
    prefix: String,
    segment: Mutex<Segment>,
    runtime: Option<Runtime>,
}

impl BlobAuditLog {
    /// Opens a log under `prefix` by creating its first segment.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for an invalid prefix, and the
    /// service's error when the first segment cannot be created: a log
    /// that cannot write refuses to open.
    pub fn open(container: BlobContainer, prefix: &str) -> Result<Self, AzureError> {
        if prefix.len() > MAX_PREFIX_BYTES {
            return Err(AzureError::configuration());
        }
        BlobName::new(prefix)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("tahiti-azure-audit")
            .enable_all()
            .build()
            .map_err(|_error| AzureError::configuration())?;
        let log = Self {
            container,
            prefix: prefix.to_owned(),
            segment: Mutex::new(Segment {
                name: BlobName::new(prefix)?,
                position: 0,
                seq: 0,
                last_hash: GENESIS.to_owned(),
                poisoned: true,
            }),
            runtime: Some(runtime),
        };
        {
            let mut segment = log.lock();
            log.start_segment(&mut segment, false)?;
        }
        Ok(log)
    }

    /// The segment records are being written to.
    #[must_use]
    pub fn segment(&self) -> String {
        self.lock().name.as_str().to_owned()
    }

    /// Durably appends one record of `kind` holding `event`.
    ///
    /// # Errors
    ///
    /// Returns `TooLarge` for a record over [`MAX_AUDIT_RECORD_BYTES`], and
    /// any service failure. The record is then unconfirmed: it may exist,
    /// but the caller must treat it as not written.
    pub fn append<E: Serialize>(&self, kind: &'static str, event: &E) -> Result<(), AzureError> {
        let mut segment = self.lock();
        if segment.poisoned || segment.seq >= MAX_SEGMENT_RECORDS {
            self.start_segment(&mut segment, true)?;
        }
        let line = encode(&Record {
            v: AUDIT_RECORD_VERSION,
            seq: segment.seq,
            prev: &segment.last_hash,
            kind,
            event,
        })?;
        self.write_line(&mut segment, line)
    }

    fn start_segment(&self, segment: &mut Segment, linked: bool) -> Result<(), AzureError> {
        let name = BlobName::new(&format!(
            "{}/{:013}-{}.jsonl",
            self.prefix,
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_error| AzureError::configuration())?
                .as_millis(),
            random_hex()?
        ))?;
        let header = SegmentHeader {
            segment: name.as_str().to_owned(),
            previous_segment: linked.then(|| segment.name.as_str().to_owned()),
            previous_hash: linked.then(|| segment.last_hash.clone()),
        };
        let (container, created) = (self.container.clone(), name.clone());
        match self.run(async move { container.create_append_blob(&created).await })? {
            PutOutcome::Written => {}
            PutOutcome::PreconditionFailed => return Err(AzureError::unavailable()),
        }
        let line = encode(&Record {
            v: AUDIT_RECORD_VERSION,
            seq: 0,
            prev: GENESIS,
            kind: "segment",
            event: &header,
        })?;
        *segment = Segment {
            name,
            position: 0,
            seq: 0,
            last_hash: GENESIS.to_owned(),
            poisoned: false,
        };
        self.write_line(segment, line)
    }

    fn write_line(&self, segment: &mut Segment, line: Vec<u8>) -> Result<(), AzureError> {
        let (container, name, position) = (
            self.container.clone(),
            segment.name.clone(),
            segment.position,
        );
        let hash = hex(&Sha256::digest(&line));
        let outcome = self.run(async move { container.append_block(&name, &line, position).await });
        match outcome {
            Ok(AppendOutcome::Appended { next, blocks }) if blocks == segment.seq + 1 => {
                segment.position = next;
                segment.seq += 1;
                segment.last_hash = hash;
                Ok(())
            }
            // Another writer, or a block whose reply was lost: the chain
            // can no longer be extended with certainty.
            Ok(_mismatch) => {
                segment.poisoned = true;
                Err(AzureError::unavailable())
            }
            Err(error) => {
                segment.poisoned = true;
                Err(error)
            }
        }
    }

    fn run<T: Send + 'static>(
        &self,
        work: impl Future<Output = Result<T, AzureError>> + Send + 'static,
    ) -> Result<T, AzureError> {
        let runtime = self.runtime.as_ref().ok_or_else(AzureError::unavailable)?;
        let (sender, receiver) = mpsc::sync_channel(1);
        runtime.spawn(async move {
            let _receiver_gone = sender.send(work.await);
        });
        receiver
            .recv()
            .map_err(|_closed| AzureError::unavailable())?
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Segment> {
        self.segment.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for BlobAuditLog {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

impl fmt::Debug for BlobAuditLog {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BlobAuditLog")
            .field("container", &self.container)
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

fn encode<E: Serialize>(record: &Record<'_, E>) -> Result<Vec<u8>, AzureError> {
    let mut line = serde_json::to_vec(record).map_err(|_error| AzureError::malformed())?;
    line.push(b'\n');
    if line.len() > MAX_AUDIT_RECORD_BYTES {
        return Err(AzureError::of(AzureErrorKind::TooLarge));
    }
    Ok(line)
}

fn random_hex() -> Result<String, AzureError> {
    let mut bytes = [0_u8; 8];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_error| AzureError::configuration())?;
    Ok(hex(&bytes))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            let _written = write!(text, "{byte:02x}");
            text
        })
}

/// What a verified segment holds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SegmentSummary {
    /// Records after the header.
    pub records: u64,
    /// The hash of the last line.
    pub last_hash: String,
    pub previous_segment: Option<String>,
    pub previous_hash: Option<String>,
}

/// Why a segment does not verify. Neither variant carries record content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChainError {
    /// A line is not a record of this schema, or the first is no header.
    Malformed { line: u64 },
    /// A line's `seq` or `prev` does not follow the line before it.
    Broken { line: u64 },
    /// The segment does not end with a newline: a write was cut short.
    Truncated,
}

impl fmt::Display for ChainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed { line } => write!(formatter, "audit line {line} is malformed"),
            Self::Broken { line } => write!(formatter, "audit chain breaks at line {line}"),
            Self::Truncated => formatter.write_str("audit segment is truncated"),
        }
    }
}

impl std::error::Error for ChainError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRecord {
    v: u16,
    seq: u64,
    prev: String,
    kind: String,
    event: serde_json::Value,
}

/// Verifies one segment as written by [`BlobAuditLog`]: a header first,
/// then records whose `seq` counts up from 0 and whose `prev` is the
/// SHA-256 of the line before.
///
/// # Errors
///
/// Returns the first line that does not follow, or `Truncated`.
pub fn verify_segment(content: &[u8]) -> Result<SegmentSummary, ChainError> {
    if content.last() != Some(&b'\n') {
        return Err(ChainError::Truncated);
    }
    let mut expected_prev = GENESIS.to_owned();
    let mut summary = None;
    let mut count = 0_u64;
    for line in content.split_inclusive(|byte| *byte == b'\n') {
        let record: StoredRecord =
            serde_json::from_slice(line).map_err(|_error| ChainError::Malformed { line: count })?;
        if record.v != AUDIT_RECORD_VERSION {
            return Err(ChainError::Malformed { line: count });
        }
        if record.seq != count || record.prev != expected_prev {
            return Err(ChainError::Broken { line: count });
        }
        if count == 0 {
            let header: SegmentHeader = (record.kind == "segment")
                .then(|| serde_json::from_value(record.event).ok())
                .flatten()
                .ok_or(ChainError::Malformed { line: 0 })?;
            summary = Some(SegmentSummary {
                records: 0,
                last_hash: String::new(),
                previous_segment: header.previous_segment,
                previous_hash: header.previous_hash,
            });
        } else if record.kind == "segment" {
            return Err(ChainError::Malformed { line: count });
        }
        expected_prev = hex(&Sha256::digest(line));
        count += 1;
    }
    let mut summary = summary.ok_or(ChainError::Malformed { line: 0 })?;
    summary.records = count - 1;
    summary.last_hash = expected_prev;
    Ok(summary)
}

/// Every Tahiti audit stream in one [`BlobAuditLog`]. Each record names its
/// kind, so one log may serve several sinks.
#[derive(Clone, Debug)]
pub struct BlobAuditSink(std::sync::Arc<BlobAuditLog>);

impl BlobAuditSink {
    #[must_use]
    pub const fn new(log: std::sync::Arc<BlobAuditLog>) -> Self {
        Self(log)
    }
}

impl BrokerAuditSink for BlobAuditSink {
    fn record(&self, event: &BrokerAuditEvent) -> Result<(), AuditError> {
        self.0
            .append("broker", event)
            .map_err(|_error| AuditError::unavailable())
    }
}

impl ApprovalAuditSink for BlobAuditSink {
    fn record(&self, event: &ApprovalAuditEvent) -> Result<(), ApprovalAuditError> {
        self.0
            .append("approval", event)
            .map_err(|_error| ApprovalAuditError::unavailable())
    }
}

impl RevocationAuditSink for BlobAuditSink {
    fn record(&self, event: &RevocationAuditEvent) -> Result<(), RevocationAuditError> {
        self.0
            .append("revocation", event)
            .map_err(|_error| RevocationAuditError::unavailable())
    }
}

impl MemoryAuditSink for BlobAuditSink {
    fn record(&self, event: &MemoryAuditEvent) -> Result<(), MemoryAuditError> {
        self.0
            .append("memory", event)
            .map_err(|_error| MemoryAuditError::unavailable())
    }
}

impl VolumeAuditSink for BlobAuditSink {
    fn record(&self, event: &VolumeAuditEvent) -> Result<(), VolumeAuditError> {
        self.0
            .append("volume", event)
            .map_err(|_error| VolumeAuditError)
    }
}

impl EgressAuditSink for BlobAuditSink {
    fn record(&self, event: &EgressAuditEvent) -> Result<(), EgressAuditError> {
        self.0
            .append("egress", event)
            .map_err(|_error| EgressAuditError)
    }
}

impl RuntimeAuditSink for BlobAuditSink {
    fn record(&self, event: &RuntimeAuditEvent) -> Result<(), RuntimeAuditError> {
        self.0
            .append("runtime", event)
            .map_err(|_error| RuntimeAuditError)
    }
}
