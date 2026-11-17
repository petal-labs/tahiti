mod support;

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, StatusCode};
use support::{Fixture, NOW_MS};
use tahiti_egress::{
    EgressAuditEvent, EgressAuditSink, EgressClientErrorCode, EgressDecision, EgressLimits,
    EgressQuotas, QuotaKind,
};

const MIRROR: &str = "mirror.example.com:443";

fn limits() -> EgressLimits {
    EgressLimits {
        window: Duration::from_secs(3_600),
        requests: 1_000,
        bytes: 10_000_000,
        concurrent_tunnels: 64,
        tunnel_duration: Duration::from_secs(600),
    }
}

fn quotas(change: impl FnOnce(&mut EgressLimits)) -> EgressQuotas {
    let mut limits = limits();
    change(&mut limits);
    EgressQuotas::new(limits).expect("quotas")
}

fn exceeded(fixture: &Fixture) -> Vec<QuotaKind> {
    fixture
        .audit
        .events()
        .iter()
        .filter(|event| event.decision() == EgressDecision::QuotaExceeded)
        .filter_map(EgressAuditEvent::quota)
        .collect()
}

fn completed(fixture: &Fixture) -> Vec<EgressAuditEvent> {
    fixture
        .audit
        .events()
        .into_iter()
        .filter(|event| event.decision() == EgressDecision::RequestCompleted)
        .collect()
}

#[tokio::test]
async fn the_request_cap_returns_a_stable_429_until_the_window_resets() {
    let fixture = Fixture::with_quotas(quotas(|limits| limits.requests = 3)).await;
    let identity = fixture.scoped_guest();
    let mut session = fixture.https(&identity, "mirror.example.com").await;
    for _request in 0..3 {
        assert_eq!(
            session.get("/ok").await.expect("get").status,
            StatusCode::OK
        );
    }
    for _retry in 0..2 {
        let reply = session.get("/ok").await.expect("get");
        assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(reply.body, "");
    }
    let error = fixture
        .client(&identity)
        .connect(fixture.address, MIRROR)
        .await
        .expect_err("no new tunnel while the budget is spent");
    assert_eq!(error.code(), EgressClientErrorCode::QuotaExceeded);
    assert_eq!(exceeded(&fixture), [QuotaKind::Requests; 3]);

    // The next window restores the budget.
    fixture.clock.set(NOW_MS + 3_600_000);
    fixture
        .proxy
        .rotate(&fixture.issuer.issue_proxy_identity().expect("proxy"))
        .expect("rotate");
    let target = fixture.lease(&fixture.owner, "lease-2", "sandbox-2");
    let fresh = fixture.guest(&fixture.owner, &target);
    let mut session = fixture.https(&fresh, "mirror.example.com").await;
    assert_eq!(
        session.get("/ok").await.expect("get").status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_byte_cap_truncates_exactly_and_closes_the_tunnel() {
    let fixture = Fixture::with_quotas(quotas(|limits| limits.bytes = 1_000)).await;
    let identity = fixture.scoped_guest();
    let mut session = fixture.https(&identity, "mirror.example.com").await;
    assert_eq!(
        session.get("/bytes/600").await.expect("get").body.len(),
        600
    );
    assert!(
        session.get("/bytes/600").await.is_err(),
        "the response is cut at the cap"
    );
    let records = completed(&fixture);
    let delivered: u64 = records
        .iter()
        .map(|event| event.request().expect("summary").bytes_down())
        .sum();
    assert_eq!(delivered, 1_000, "exactly the budget, never more");
    assert_eq!(exceeded(&fixture), [QuotaKind::Bytes]);

    let error = fixture
        .client(&identity)
        .connect(fixture.address, MIRROR)
        .await
        .expect_err("spent budget");
    assert_eq!(error.code(), EgressClientErrorCode::QuotaExceeded);
}

#[tokio::test]
async fn uploads_count_against_the_byte_cap() {
    let fixture = Fixture::with_quotas(quotas(|limits| limits.bytes = 1_000)).await;
    let identity = fixture.scoped_guest();
    let mut session = fixture.https(&identity, "mirror.example.com").await;
    let reply = session
        .post("/upload", vec![b'u'; 700])
        .await
        .expect("upload");
    assert_eq!(reply.body, "700");
    let summary = completed(&fixture)[0].request().cloned().expect("summary");
    assert_eq!((summary.bytes_up(), summary.bytes_down()), (700, 3));

    let mut session = fixture.https(&identity, "mirror.example.com").await;
    let refused = session.post("/upload", vec![b'u'; 700]).await;
    assert!(
        refused.map_or(true, |reply| reply.status == StatusCode::TOO_MANY_REQUESTS),
        "an upload past the cap never completes"
    );
    assert!(exceeded(&fixture).contains(&QuotaKind::Bytes));
}

#[tokio::test]
async fn concurrent_tunnels_are_capped_per_workspace() {
    let fixture = Fixture::with_quotas(quotas(|limits| limits.concurrent_tunnels = 2)).await;
    let identity = fixture.scoped_guest();
    let first = fixture.https(&identity, "mirror.example.com").await;
    let _second = fixture.https(&identity, "mirror.example.com").await;
    let error = fixture
        .client(&identity)
        .connect(fixture.address, MIRROR)
        .await
        .expect_err("third tunnel");
    assert_eq!(error.code(), EgressClientErrorCode::QuotaExceeded);
    assert_eq!(exceeded(&fixture), [QuotaKind::Concurrency]);

    // Another workspace has its own budget.
    let owner_b = support::owner("workspace-b");
    let target_b = fixture.lease(&owner_b, "lease-b", "sandbox-b");
    let identity_b = fixture.guest(&owner_b, &target_b);
    let _other = fixture.https(&identity_b, "mirror.example.com").await;

    drop(first);
    let mut reopened = None;
    for _attempt in 0..50 {
        if let Ok(tunnel) = fixture
            .client(&identity)
            .connect(fixture.address, MIRROR)
            .await
        {
            reopened = Some(tunnel);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(reopened.is_some(), "closing a tunnel frees its slot");
}

#[tokio::test]
async fn tunnels_close_at_their_maximum_duration() {
    let fixture = Fixture::with_quotas(quotas(|limits| {
        limits.tunnel_duration = Duration::from_millis(400);
    }))
    .await;
    let identity = fixture.scoped_guest();
    let mut session = fixture.https(&identity, "mirror.example.com").await;
    assert_eq!(
        session.get("/ok").await.expect("get").status,
        StatusCode::OK
    );
    tokio::time::sleep(Duration::from_millis(700)).await;
    let after = tokio::time::timeout(Duration::from_secs(2), session.get("/ok"))
        .await
        .expect("prompt");
    assert!(after.is_err(), "the tunnel closed at its maximum duration");
    assert_eq!(exceeded(&fixture), [QuotaKind::Duration]);
}

#[tokio::test]
async fn parallel_streams_and_retries_cannot_exceed_the_caps() {
    let fixture = Arc::new(
        Fixture::with_quotas(quotas(|limits| {
            limits.bytes = 10_000;
            limits.requests = 12;
        }))
        .await,
    );
    let identity = Arc::new(fixture.scoped_guest());
    let mut workers = Vec::new();
    for _worker in 0..8 {
        let fixture = Arc::clone(&fixture);
        let identity = Arc::clone(&identity);
        workers.push(tokio::spawn(async move {
            let Ok(tunnel) = fixture
                .client(&identity)
                .connect(fixture.address, MIRROR)
                .await
            else {
                return 0;
            };
            let mut session =
                support::Https::open(tunnel, &identity, "mirror.example.com", &fixture.clock).await;
            let mut received = 0;
            for _retry in 0..3 {
                match session.get("/bytes/3000").await {
                    Ok(reply) => received += reply.body.len(),
                    Err(_closed) => break,
                }
            }
            received
        }));
    }
    let mut delivered = 0;
    for worker in workers {
        delivered += worker.await.expect("worker");
    }
    assert!(
        delivered <= 10_000,
        "{delivered} bytes delivered past the cap"
    );
    let recorded: u64 = completed(&fixture)
        .iter()
        .map(|event| event.request().expect("summary").bytes_down())
        .sum();
    assert_eq!(recorded, 10_000, "every byte is counted exactly once");
    let started = fixture
        .audit
        .events()
        .iter()
        .filter(|event| event.decision() == EgressDecision::RequestStarted)
        .count();
    assert!(started <= 12, "{started} requests passed a cap of 12");
}

#[tokio::test]
async fn request_records_correlate_without_secrets() {
    let fixture = Fixture::new().await;
    let identity = fixture.scoped_guest();
    let mut session = fixture.https(&identity, "mirror.example.com").await;
    let request = Request::get("/private?token=SECRET-QUERY&x=1#SECRET-FRAGMENT")
        .header("host", "mirror.example.com")
        .header("authorization", "Bearer SECRET-BEARER")
        .header("cookie", "session=SECRET-COOKIE")
        .body(Full::new(Bytes::new()))
        .expect("request");
    assert_eq!(
        session.send(request).await.expect("reply").body,
        "PRIVATE-CONTENT"
    );

    let events = fixture.audit.events();
    let rendered = format!("{events:?}");
    for secret in [
        "SECRET-QUERY",
        "SECRET-FRAGMENT",
        "SECRET-BEARER",
        "SECRET-COOKIE",
        "PRIVATE-CONTENT",
        "token",
    ] {
        assert!(!rendered.contains(secret), "{secret} leaked into audit");
    }

    let allowed = events
        .iter()
        .find(|event| event.decision() == EgressDecision::Allowed)
        .expect("allowed");
    let record = completed(&fixture).pop().expect("completed");
    let summary = record.request().expect("summary");
    let subject = record.subject().expect("subject");
    assert_eq!((subject.run(), subject.lease_id()), ("run-a", "lease-1"));
    assert_eq!(record.destination(), Some(MIRROR));
    assert_eq!(
        record.tunnel(),
        allowed.tunnel(),
        "correlates with the policy decision"
    );
    assert!(allowed.tunnel().is_some());
    assert_eq!(
        allowed.pinned(),
        Some(format!("{}:443", support::PUBLIC_V4).parse().expect("addr"))
    );
    assert_eq!(summary.method(), "GET");
    assert_eq!(summary.path(), "/private");
    assert_eq!(summary.status(), Some(200));
    assert_eq!(summary.bytes_down(), 15);
    assert_eq!(summary.sequence(), 1);
}

#[tokio::test]
async fn long_paths_are_capped_in_audit() {
    let fixture = Fixture::new().await;
    let identity = fixture.scoped_guest();
    let mut session = fixture.https(&identity, "mirror.example.com").await;
    let path = format!("/{}", "a".repeat(1_000));
    let _reply = session.get(&path).await.expect("get");
    let record = completed(&fixture).pop().expect("completed");
    assert_eq!(record.request().expect("summary").path().len(), 256);
}

/// Stores records except `request_started`, which fails.
#[derive(Default)]
struct FailOnRequestStart {
    inner: tahiti_egress::MemoryEgressAuditSink,
}

impl EgressAuditSink for FailOnRequestStart {
    fn record(&self, event: &EgressAuditEvent) -> Result<(), tahiti_egress::EgressAuditError> {
        if event.decision() == EgressDecision::RequestStarted {
            return Err(tahiti_egress::EgressAuditError);
        }
        self.inner.record(event)
    }
}

#[tokio::test]
async fn unrecorded_requests_are_never_forwarded() {
    let fixture = Fixture::build_with(
        Arc::new(support::resolving_policy()),
        Some(Arc::new(FailOnRequestStart::default())),
        None,
    )
    .await;
    let identity = fixture.scoped_guest();
    let mut session = fixture.https(&identity, "mirror.example.com").await;
    let reply = session.get("/ok").await.expect("reply");
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    fixture.assert_upstream_untouched();
}

#[test]
fn limits_are_validated() {
    for change in [
        (|limits: &mut EgressLimits| limits.requests = 0) as fn(&mut EgressLimits),
        |limits| limits.bytes = 0,
        |limits| limits.concurrent_tunnels = 0,
        |limits| limits.window = Duration::ZERO,
        |limits| limits.window = Duration::from_hours(8 * 24),
        |limits| limits.tunnel_duration = Duration::ZERO,
    ] {
        let mut invalid = limits();
        change(&mut invalid);
        assert!(EgressQuotas::new(invalid).is_err());
    }
    let quotas = EgressQuotas::new(limits()).expect("quotas");
    assert!(quotas.clone().with_workspace("", "w", limits()).is_err());
    assert!(
        quotas
            .with_workspace("tenant-a", "workspace-a", limits())
            .is_ok()
    );
}
