//! Per-workspace egress budgets, enforced by the proxy (ADR-022).

use std::{
    collections::HashMap,
    error::Error,
    fmt,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use hyper::body::{Body, Frame};
use tahiti_manager::Clock;

use crate::EgressSubject;

/// Longest quota window.
pub const MAX_QUOTA_WINDOW: Duration = Duration::from_hours(7 * 24);
/// Longest permitted tunnel lifetime.
pub const MAX_TUNNEL_DURATION: Duration = Duration::from_hours(24);
/// Most per-workspace overrides one configuration holds.
pub const MAX_WORKSPACE_OVERRIDES: usize = 1_024;
const MAX_SCOPE_BYTES: usize = 128;
/// Usage entries kept before idle, expired entries are pruned.
const PRUNE_THRESHOLD: usize = 4_096;

pub(crate) type BoxError = Box<dyn Error + Send + Sync>;

/// One workspace's egress budget. Requests and bytes (request and response
/// bodies combined) reset at fixed, clock-aligned window boundaries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EgressLimits {
    pub window: Duration,
    pub requests: u64,
    pub bytes: u64,
    pub concurrent_tunnels: u32,
    pub tunnel_duration: Duration,
}

impl Default for EgressLimits {
    /// 1,000 requests and 1 GiB per hour, 16 concurrent tunnels, and tunnels
    /// of at most 10 minutes.
    fn default() -> Self {
        Self {
            window: Duration::from_secs(3_600),
            requests: 1_000,
            bytes: 1_073_741_824,
            concurrent_tunnels: 16,
            tunnel_duration: Duration::from_secs(600),
        }
    }
}

impl EgressLimits {
    fn validate(&self) -> Result<(), InvalidQuota> {
        let valid = self.requests > 0
            && self.bytes > 0
            && self.concurrent_tunnels > 0
            && self.window.as_millis() > 0
            && self.window <= MAX_QUOTA_WINDOW
            && !self.tunnel_duration.is_zero()
            && self.tunnel_duration <= MAX_TUNNEL_DURATION;
        if valid { Ok(()) } else { Err(InvalidQuota) }
    }

    fn window_ms(&self) -> u64 {
        u64::try_from(self.window.as_millis()).unwrap_or(u64::MAX)
    }
}

/// A limit or override that failed validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidQuota;

/// Which budget a request or tunnel exhausted.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaKind {
    Requests,
    Bytes,
    /// Concurrent tunnels.
    Concurrency,
    /// A tunnel reached its maximum lifetime.
    Duration,
}

/// Limits for every workspace: a default plus per-workspace overrides.
#[derive(Clone, Debug, Default)]
pub struct EgressQuotas {
    default: EgressLimits,
    workspaces: HashMap<(String, String), EgressLimits>,
}

impl EgressQuotas {
    /// # Errors
    ///
    /// Rejects zero limits, windows over [`MAX_QUOTA_WINDOW`], and tunnel
    /// durations of zero or over [`MAX_TUNNEL_DURATION`].
    pub fn new(default: EgressLimits) -> Result<Self, InvalidQuota> {
        default.validate()?;
        Ok(Self {
            default,
            workspaces: HashMap::new(),
        })
    }

    /// Sets the limits for one workspace of one tenant.
    ///
    /// # Errors
    ///
    /// Rejects invalid limits, empty or oversized names, and more than
    /// [`MAX_WORKSPACE_OVERRIDES`] overrides.
    pub fn with_workspace(
        mut self,
        tenant: &str,
        workspace: &str,
        limits: EgressLimits,
    ) -> Result<Self, InvalidQuota> {
        limits.validate()?;
        let valid_name = |name: &str| !name.is_empty() && name.len() <= MAX_SCOPE_BYTES;
        if !valid_name(tenant) || !valid_name(workspace) {
            return Err(InvalidQuota);
        }
        let key = (tenant.to_owned(), workspace.to_owned());
        if !self.workspaces.contains_key(&key) && self.workspaces.len() >= MAX_WORKSPACE_OVERRIDES {
            return Err(InvalidQuota);
        }
        self.workspaces.insert(key, limits);
        Ok(self)
    }

    fn limits_for(&self, subject: &EgressSubject) -> EgressLimits {
        self.workspaces
            .get(&(subject.tenant().to_owned(), subject.workspace().to_owned()))
            .copied()
            .unwrap_or(self.default)
    }
}

#[derive(Default)]
struct Usage {
    window: u64,
    requests: u64,
    bytes: u64,
    tunnels: u32,
}

/// Authoritative in-memory counters. Every reservation happens under one
/// lock before the request or bytes move, so parallel streams cannot
/// overshoot a budget. A poisoned lock refuses everything.
pub(crate) struct QuotaLedger {
    quotas: EgressQuotas,
    usage: Mutex<HashMap<(String, String), Usage>>,
}

impl QuotaLedger {
    pub(crate) fn new(quotas: EgressQuotas) -> Self {
        Self {
            quotas,
            usage: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn tunnel_duration(&self, subject: &EgressSubject) -> Duration {
        self.quotas.limits_for(subject).tunnel_duration
    }

    fn with_usage<R>(
        &self,
        subject: &EgressSubject,
        now_ms: u64,
        apply: impl FnOnce(&mut Usage, &EgressLimits) -> R,
    ) -> Option<R> {
        let limits = self.quotas.limits_for(subject);
        let window = now_ms / limits.window_ms();
        let mut usage = self.usage.lock().ok()?;
        if usage.len() > PRUNE_THRESHOLD {
            usage.retain(|_key, entry| entry.tunnels > 0 || entry.window == window);
        }
        let entry = usage
            .entry((subject.tenant().to_owned(), subject.workspace().to_owned()))
            .or_default();
        if entry.window != window {
            entry.window = window;
            entry.requests = 0;
            entry.bytes = 0;
        }
        Some(apply(entry, &limits))
    }

    /// Admits a new tunnel unless the workspace's request or byte budget is
    /// spent or it already has its maximum of concurrent tunnels.
    pub(crate) fn open_tunnel(
        self: &Arc<Self>,
        subject: &EgressSubject,
        now_ms: u64,
    ) -> Result<TunnelPermit, QuotaKind> {
        self.with_usage(subject, now_ms, |usage, limits| {
            if usage.requests >= limits.requests {
                Err(QuotaKind::Requests)
            } else if usage.bytes >= limits.bytes {
                Err(QuotaKind::Bytes)
            } else if usage.tunnels >= limits.concurrent_tunnels {
                Err(QuotaKind::Concurrency)
            } else {
                usage.tunnels += 1;
                Ok(())
            }
        })
        .unwrap_or(Err(QuotaKind::Concurrency))?;
        Ok(TunnelPermit {
            ledger: Arc::clone(self),
            key: (subject.tenant().to_owned(), subject.workspace().to_owned()),
        })
    }

    /// Counts one request, retries included, before it is forwarded.
    pub(crate) fn begin_request(
        &self,
        subject: &EgressSubject,
        now_ms: u64,
    ) -> Result<(), QuotaKind> {
        self.with_usage(subject, now_ms, |usage, limits| {
            if usage.requests >= limits.requests {
                Err(QuotaKind::Requests)
            } else if usage.bytes >= limits.bytes {
                Err(QuotaKind::Bytes)
            } else {
                usage.requests += 1;
                Ok(())
            }
        })
        .unwrap_or(Err(QuotaKind::Requests))
    }

    /// Reserves up to `wanted` bytes and returns how many may move.
    pub(crate) fn charge(&self, subject: &EgressSubject, wanted: u64, now_ms: u64) -> u64 {
        self.with_usage(subject, now_ms, |usage, limits| {
            let allowed = wanted.min(limits.bytes.saturating_sub(usage.bytes));
            usage.bytes += allowed;
            allowed
        })
        .unwrap_or(0)
    }
}

/// One admitted tunnel. Dropping it frees the concurrency slot.
pub(crate) struct TunnelPermit {
    ledger: Arc<QuotaLedger>,
    key: (String, String),
}

impl Drop for TunnelPermit {
    fn drop(&mut self) {
        if let Ok(mut usage) = self.ledger.usage.lock()
            && let Some(entry) = usage.get_mut(&self.key)
        {
            entry.tunnels = entry.tunnels.saturating_sub(1);
        }
    }
}

/// Byte counts for one request, charged against the workspace budget as
/// they move.
pub(crate) struct Meter {
    ledger: Arc<QuotaLedger>,
    subject: EgressSubject,
    clock: Arc<dyn Clock>,
    up: AtomicU64,
    down: AtomicU64,
    upload_exceeded: AtomicBool,
    download_exceeded: AtomicBool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Direction {
    Up,
    Down,
}

impl Meter {
    pub(crate) fn new(
        ledger: Arc<QuotaLedger>,
        subject: EgressSubject,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            ledger,
            subject,
            clock,
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            upload_exceeded: AtomicBool::new(false),
            download_exceeded: AtomicBool::new(false),
        }
    }

    fn charge(&self, direction: Direction, wanted: u64) -> u64 {
        let allowed = match self.clock.now_unix_ms() {
            Ok(now) => self.ledger.charge(&self.subject, wanted, now),
            Err(_error) => 0,
        };
        let (counter, exceeded) = match direction {
            Direction::Up => (&self.up, &self.upload_exceeded),
            Direction::Down => (&self.down, &self.download_exceeded),
        };
        counter.fetch_add(allowed, Ordering::SeqCst);
        if allowed < wanted {
            exceeded.store(true, Ordering::SeqCst);
        }
        allowed
    }

    pub(crate) fn bytes_up(&self) -> u64 {
        self.up.load(Ordering::SeqCst)
    }

    pub(crate) fn bytes_down(&self) -> u64 {
        self.down.load(Ordering::SeqCst)
    }

    pub(crate) fn upload_exceeded(&self) -> bool {
        self.upload_exceeded.load(Ordering::SeqCst)
    }

    pub(crate) fn exceeded(&self) -> bool {
        self.upload_exceeded() || self.download_exceeded.load(Ordering::SeqCst)
    }
}

/// The byte budget is spent; the stream ends here.
#[derive(Clone, Copy, Debug)]
pub(crate) struct QuotaExhausted;

impl fmt::Display for QuotaExhausted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("egress byte budget exhausted")
    }
}

impl Error for QuotaExhausted {}

/// A body that charges every data frame before releasing it. At the budget
/// it releases exactly the remaining bytes, then fails, which aborts the
/// HTTP message and closes the tunnel.
pub(crate) struct Metered<B> {
    inner: B,
    meter: Arc<Meter>,
    direction: Direction,
    stopped: bool,
    /// Keeps per-request state alive until the body is finished or dropped.
    _guard: Option<Arc<dyn Send + Sync>>,
}

impl<B> Metered<B> {
    pub(crate) fn new(
        inner: B,
        meter: Arc<Meter>,
        direction: Direction,
        guard: Option<Arc<dyn Send + Sync>>,
    ) -> Self {
        Self {
            inner,
            meter,
            direction,
            stopped: false,
            _guard: guard,
        }
    }
}

impl<B> Body for Metered<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.stopped {
            return Poll::Ready(Some(Err(QuotaExhausted.into())));
        }
        let frame = match Pin::new(&mut self.inner).poll_frame(context) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => return Poll::Ready(None),
            Poll::Ready(Some(Err(error))) => return Poll::Ready(Some(Err(error.into()))),
            Poll::Ready(Some(Ok(frame))) => frame,
        };
        let mut data = match frame.into_data() {
            Ok(data) => data,
            Err(frame) => return Poll::Ready(Some(Ok(frame))),
        };
        let wanted = data.len() as u64;
        let allowed = self.meter.charge(self.direction, wanted);
        if allowed < wanted {
            self.stopped = true;
            if allowed == 0 {
                return Poll::Ready(Some(Err(QuotaExhausted.into())));
            }
            data.truncate(usize::try_from(allowed).unwrap_or(0));
        }
        Poll::Ready(Some(Ok(Frame::data(data))))
    }

    fn is_end_stream(&self) -> bool {
        !self.stopped && self.inner.is_end_stream()
    }
}
