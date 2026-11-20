//! The append-blob audit log: every record is durable before the call
//! returns, chained so a dropped, reordered, or injected line is detected,
//! refused when it cannot be confirmed, and never rewritten.

use std::{sync::Arc, time::Duration};

use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_azure::{
    BlobAuditLog, BlobAuditSink, BlobContainer, BlobName, ChainError, MAX_AUDIT_RECORD_BYTES,
    Precondition, PutOutcome,
    testing::{BlobFault, FAKE_TOKEN, FakeBlobService, FixedToken},
    verify_segment,
};
use tahiti_broker::{
    ApprovalGrant, ApprovalInput, ApprovalLedger, BrokerActionRequest, BrokerActionScope,
    BrokerAuditSink, BrokerAuthorizer, BrokerIdentityScope, BrokerPolicy, BrokerRule,
    MemoryApprovalStateStore, MemoryRevocationStateStore, RevocationAuditSink, RevocationChecker,
    RevocationRegistry,
};
use tahiti_credentials::{ApprovedCredential, CredentialCatalog};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, MemoryStateStore};

const CONTAINER: &str = "tahiti-audit";
const PREFIX: &str = "audit/broker";
const NOW_MS: u64 = 50_000;
const GRANT: &str = "grant_0123456789abcdef0123456789abcdef";
const CONNECTION: &str = "conn_0123456789abcdef0123456789abcdef";
const RESOURCE: &str = "repository:petal-labs/tahiti";
const DESTINATION: &str = "https://api.github.test";

fn service() -> FakeBlobService {
    let service = FakeBlobService::start(&[CONTAINER]);
    service.set_immutable(true);
    service
}

fn container(service: &FakeBlobService) -> BlobContainer {
    BlobContainer::new(
        &service.url(),
        CONTAINER,
        &[service.root()],
        Arc::new(FixedToken::new(FAKE_TOKEN)),
    )
    .expect("container")
    .with_timeout(Duration::from_secs(2))
}

fn open(service: &FakeBlobService) -> Arc<BlobAuditLog> {
    Arc::new(BlobAuditLog::open(container(service), PREFIX).expect("log"))
}

fn segments(service: &FakeBlobService) -> Vec<Vec<u8>> {
    service
        .names(CONTAINER, PREFIX)
        .iter()
        .map(|name| service.get_raw(CONTAINER, name).expect("segment"))
        .collect()
}

fn lines(segment: &[u8]) -> Vec<serde_json::Value> {
    segment
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).expect("line"))
        .collect()
}

#[test]
fn records_are_durable_chained_and_verify() {
    let service = service();
    let log = open(&service);
    for index in 0..5 {
        log.append("test", &serde_json::json!({ "index": index }))
            .expect("append");
    }
    let [segment] = segments(&service).try_into().expect("one segment");
    let summary = verify_segment(&segment).expect("verifies");
    assert_eq!(summary.records, 5);
    assert_eq!(summary.previous_segment, None);
    let records = lines(&segment);
    assert_eq!(records[0]["kind"], "segment");
    assert_eq!(records[0]["event"]["segment"], log.segment());
    assert_eq!(records[3]["seq"], 3);
    assert_eq!(records[3]["event"]["index"], 2);
}

#[test]
fn a_dropped_reordered_injected_or_altered_line_is_detected() {
    let service = service();
    let log = open(&service);
    for index in 0..4 {
        log.append("test", &serde_json::json!({ "index": index }))
            .expect("append");
    }
    let [segment] = segments(&service).try_into().expect("one segment");
    let original: Vec<&[u8]> = segment.split_inclusive(|byte| *byte == b'\n').collect();
    let join = |parts: &[&[u8]]| parts.concat();

    let mut dropped = original.clone();
    dropped.remove(2);
    assert_eq!(
        verify_segment(&join(&dropped)),
        Err(ChainError::Broken { line: 2 })
    );

    let mut reordered = original.clone();
    reordered.swap(2, 3);
    assert_eq!(
        verify_segment(&join(&reordered)),
        Err(ChainError::Broken { line: 2 })
    );

    let mut injected = original.clone();
    injected.insert(4, original[4]);
    assert!(verify_segment(&join(&injected)).is_err());

    let altered = String::from_utf8(segment.clone()).expect("utf-8").replacen(
        "\"index\":1",
        "\"index\":9",
        1,
    );
    assert_eq!(
        verify_segment(altered.as_bytes()),
        Err(ChainError::Broken { line: 3 })
    );

    assert_eq!(
        verify_segment(&segment[..segment.len() - 1]),
        Err(ChainError::Truncated)
    );
    assert_eq!(
        verify_segment(&join(&original[1..])),
        Err(ChainError::Broken { line: 0 })
    );
}

#[test]
fn records_are_never_rewritten_or_deleted() {
    let service = service();
    let log = open(&service);
    log.append("test", &serde_json::json!({ "index": 0 }))
        .expect("append");
    let name = BlobName::new(&log.segment()).expect("name");
    let blobs = container(&service);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let stored = runtime
        .block_on(blobs.get(&name, 1 << 20))
        .expect("read")
        .expect("present");
    // Neither an overwrite nor a create over the segment is written; the
    // immutability policy and the precondition each refuse it.
    for precondition in [Precondition::Matches(stored.etag), Precondition::Absent] {
        let outcome = runtime.block_on(blobs.put(&name, b"rewritten", &precondition));
        assert!(!matches!(outcome, Ok(PutOutcome::Written)), "{outcome:?}");
    }
    let segment = service.get_raw(CONTAINER, name.as_str()).expect("segment");
    assert_eq!(verify_segment(&segment).expect("intact").records, 1);
}

#[test]
fn an_unconfirmed_append_fails_and_the_log_continues_in_a_linked_segment() {
    let service = service();
    let log = open(&service);
    log.append("test", &serde_json::json!({ "index": 0 }))
        .expect("append");
    let first = log.segment();

    // The block lands but its reply is lost: the caller is told it failed,
    // and nothing further is chained onto an uncertain end.
    service.set_fault(BlobFault::LoseAppendReply);
    assert!(
        log.append("test", &serde_json::json!({ "index": 1 }))
            .is_err()
    );
    // Another writer appends to the segment: refused, never overwritten.
    log.append("test", &serde_json::json!({ "index": 2 }))
        .expect("a new segment");
    let second = log.segment();
    assert_ne!(first, second);

    service.set_fault(BlobFault::RaceNextAppend(b"{\"forged\":true}\n".to_vec()));
    assert!(
        log.append("test", &serde_json::json!({ "index": 3 }))
            .is_err()
    );
    log.append("test", &serde_json::json!({ "index": 4 }))
        .expect("a third segment");
    let third = log.segment();

    let first_summary =
        verify_segment(&service.get_raw(CONTAINER, &first).expect("first")).expect("verifies");
    assert_eq!(
        first_summary.records, 2,
        "the unconfirmed record landed and still chains"
    );
    let second_content = service.get_raw(CONTAINER, &second).expect("second");
    assert!(
        verify_segment(&second_content).is_err(),
        "the foreign append is detected"
    );
    let third_summary =
        verify_segment(&service.get_raw(CONTAINER, &third).expect("third")).expect("verifies");
    assert_eq!(third_summary.records, 1);
    assert_eq!(
        third_summary.previous_segment.as_deref(),
        Some(second.as_str())
    );
    let second_header = &lines(&second_content)[0];
    assert_eq!(second_header["event"]["previous_segment"], first.as_str());
}

#[test]
fn every_backend_fault_refuses_the_record() {
    let service = service();
    let log = open(&service);
    for fault in [
        BlobFault::Unavailable,
        BlobFault::Unauthenticated,
        BlobFault::ContainerMissing,
        BlobFault::Stall,
    ] {
        service.set_fault(fault.clone());
        assert!(
            log.append(
                "test",
                &serde_json::json!({ "fault": format!("{fault:?}") })
            )
            .is_err(),
            "{fault:?}"
        );
    }
    service.set_fault(BlobFault::None);
    log.append("test", &serde_json::json!({ "recovered": true }))
        .expect("recovered");
    for segment in segments(&service) {
        verify_segment(&segment).expect("every segment verifies");
    }
}

#[test]
fn an_oversized_record_is_refused_before_anything_is_sent() {
    let service = service();
    let log = open(&service);
    let requests = service.requests();
    let segment = log.segment();
    let huge = "x".repeat(MAX_AUDIT_RECORD_BYTES);
    assert!(
        log.append("test", &serde_json::json!({ "huge": huge }))
            .is_err()
    );
    assert_eq!(service.requests(), requests);
    log.append("test", &serde_json::json!({ "small": true }))
        .expect("the log is unaffected");
    assert_eq!(log.segment(), segment);
}

#[test]
fn a_log_that_cannot_write_refuses_to_open() {
    let missing = FakeBlobService::start(&["another-container"]);
    assert!(BlobAuditLog::open(container(&missing), PREFIX).is_err());
    let service = service();
    service.set_fault(BlobFault::Unavailable);
    assert!(BlobAuditLog::open(container(&service), PREFIX).is_err());
    service.set_fault(BlobFault::None);
    for prefix in ["", "/audit", "audit/../x", "Audit", &"a".repeat(200)] {
        assert!(
            BlobAuditLog::open(container(&service), prefix).is_err(),
            "{prefix:?}"
        );
    }
}

fn owner() -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/audit-test",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("identity")
    .bind_verified_credential(u64::MAX)
    .expect("credential")
}

fn authorizer(
    clock: &FakeClock,
    audit: Arc<dyn BrokerAuditSink>,
) -> BrokerAuthorizer<MemoryStateStore, FakeClock> {
    let manager = LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("manager");
    manager
        .acquire(
            &owner(),
            &LeaseRequest::new("lease-a", "sandbox-a", 20_000).expect("lease request"),
        )
        .expect("lease");
    let catalog = CredentialCatalog::try_new([ApprovedCredential::new(
        "tenant-a",
        CONNECTION,
        "github",
        "Test GitHub",
    )
    .expect("credential")])
    .expect("catalog");
    let rule = BrokerRule::new(
        BrokerIdentityScope::new("tenant-a", "workspace-a", "run-a").expect("identity scope"),
        scope(),
    );
    BrokerAuthorizer::new(
        manager,
        catalog,
        BrokerPolicy::try_new([rule]).expect("policy"),
        audit,
    )
}

fn scope() -> BrokerActionScope {
    BrokerActionScope::new(CONNECTION, "github", "issues.create", RESOURCE, DESTINATION)
        .expect("scope")
}

fn request() -> BrokerActionRequest {
    BrokerActionRequest::new(
        "req_0123456789abcdef0123456789abcdef",
        "lease-a",
        "sandbox-a",
        scope(),
    )
    .expect("request")
}

#[test]
fn the_broker_path_records_every_decision_before_it_takes_effect() {
    let service = service();
    let sink = BlobAuditSink::new(open(&service));
    let clock = FakeClock::new(NOW_MS);
    let registry = Arc::new(
        RevocationRegistry::open(
            MemoryRevocationStateStore::new(),
            clock.clone(),
            Arc::new(sink.clone()) as Arc<dyn RevocationAuditSink>,
        )
        .expect("registry"),
    );
    let ledger = ApprovalLedger::open(
        MemoryApprovalStateStore::new(),
        clock.clone(),
        Arc::new(sink.clone()),
        Arc::clone(&registry) as Arc<dyn RevocationChecker>,
    )
    .expect("ledger");
    let authorizer = authorizer(&clock, Arc::new(sink.clone()));
    let input = ApprovalInput::try_new([("title", "Audit")], b"body").expect("input");

    let action = authorizer
        .authorize(&owner(), &request())
        .expect("authorized");
    ledger
        .issue(ApprovalGrant::for_action(GRANT, &action, &input, NOW_MS + 5_000, 1).expect("grant"))
        .expect("issue");
    ledger.consume(action, GRANT, &input).expect("consumed");
    registry.revoke_connector("github").expect("revoked");

    // With the audit store down, nothing is authorized, consumed, or revoked.
    service.set_fault(BlobFault::Unavailable);
    assert!(authorizer.authorize(&owner(), &request()).is_err());
    assert!(registry.revoke_grant(GRANT).is_err());
    service.set_fault(BlobFault::None);

    let records: Vec<serde_json::Value> = segments(&service)
        .iter()
        .inspect(|segment| {
            verify_segment(segment).expect("verifies");
        })
        .flat_map(|segment| lines(segment))
        .filter(|record| record["kind"] != "segment")
        .collect();
    let kinds: Vec<&str> = records
        .iter()
        .map(|record| record["kind"].as_str().expect("kind"))
        .collect();
    assert!(kinds.contains(&"broker"), "{kinds:?}");
    assert!(kinds.contains(&"approval"), "{kinds:?}");
    assert!(kinds.contains(&"revocation"), "{kinds:?}");
    let broker = records
        .iter()
        .find(|record| record["kind"] == "broker")
        .expect("broker record");
    assert_eq!(broker["event"]["decision"], "allowed");
    assert_eq!(broker["event"]["subject"]["tenant"], "tenant-a");
    let all = serde_json::to_string(&records).expect("json");
    assert!(!all.contains(FAKE_TOKEN));
    assert!(
        !all.contains("body"),
        "approval input is recorded only by digest"
    );
}
