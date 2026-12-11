//! The operator command that clears an exhausted sandbox (#145), against the
//! real service over mutual TLS: authorized per tenant, audited before it
//! acts, idempotent, bound to the resource UID, and refused for anything
//! still live.

mod support;

use serde_json::{Value, json};
use support::{OPERATOR, Raw, TestService, UNBOUND, WORKLOAD_A, WORKLOAD_B, key, spec};
use tahiti::OperatorOperation;
use tahiti_manager::{CleanupOutcome, CleanupReason};
use tahiti_protocol::ProtocolVersion;

const CLEAR: &str = "/v1/operator/sandboxes/clear-exhausted";
const HEADERS: [(&str, &str); 2] = [
    ("tahiti-protocol-version", "1.7"),
    ("content-type", "application/json"),
];

/// Creates `sandbox` as `principal`, releases it, and fails its cleanup
/// until the reconciler gives up. Returns its lease.
async fn exhausted(service: &TestService, principal: &str, sandbox: &str) -> String {
    let client = service.client(principal);
    let claim = client
        .create_sandbox(&key("claim-1"), &spec(sandbox, &[]))
        .await
        .expect("create");
    client
        .release_sandbox(&key("claim-1"), sandbox)
        .await
        .expect("release");
    service.backend.fail_reaps(true);
    for _pass in 0..4 {
        assert!(service.service.reconcile().await.is_err(), "cleanup fails");
    }
    service.backend.fail_reaps(false);
    claim.lease_id
}

fn body(tenant: &str, workspace: &str, sandbox: &str, lease: &str, uid: Option<&str>) -> Vec<u8> {
    let mut request = json!({
        "version": ProtocolVersion::current(),
        "tenant": tenant,
        "workspace": workspace,
        "sandbox_id": sandbox,
        "lease_id": lease,
    });
    if let Some(uid) = uid {
        request["resource_uid"] = json!(uid);
    }
    serde_json::to_vec(&request).expect("body")
}

async fn clear_as(service: &TestService, principal: &str, body: Vec<u8>) -> Raw {
    let leaf = service.pki.workload(&[principal]);
    service.raw_with(&leaf, "POST", CLEAR, &HEADERS, body).await
}

fn outcome(raw: &Raw) -> String {
    assert_eq!(raw.status, 200, "{raw:?}");
    let reply: Value = serde_json::from_slice(&raw.body).expect("reply");
    assert_eq!(
        reply["version"],
        serde_json::to_value(ProtocolVersion::current()).expect("version")
    );
    assert_eq!(reply.as_object().map(serde_json::Map::len), Some(2));
    reply["outcome"].as_str().expect("outcome").to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_operator_clears_an_exhausted_sandbox_by_its_confirmed_uid() {
    let service = TestService::start().await;
    let lease = exhausted(&service, WORKLOAD_A, "sbx-1").await;
    let uid = service.backend.uid(&lease).expect("still running");

    // The resource still runs: without its UID, nothing is reaped.
    let unconfirmed = clear_as(
        &service,
        OPERATOR,
        body("tenant-a", "workspace-a", "sbx-1", &lease, None),
    )
    .await;
    assert_eq!(
        (unconfirmed.status, unconfirmed.error_code().as_str()),
        (409, "lease_conflict")
    );
    assert_eq!(service.backend.reaps(), 0);

    let cleared = clear_as(
        &service,
        OPERATOR,
        body("tenant-a", "workspace-a", "sbx-1", &lease, Some(&uid)),
    )
    .await;
    assert_eq!(outcome(&cleared), "reaped");
    assert_eq!(service.backend.reaps(), 1);

    // Again: nothing left to do.
    let again = clear_as(
        &service,
        OPERATOR,
        body("tenant-a", "workspace-a", "sbx-1", &lease, Some(&uid)),
    )
    .await;
    assert_eq!(outcome(&again), "already_clear");
    assert_eq!(service.backend.reaps(), 1);

    // Every request was audited before it acted, naming the operator.
    let events = service.operator_audit.events().expect("operator audit");
    assert_eq!(events.len(), 3);
    for event in &events {
        assert_eq!(event.operation(), OperatorOperation::ClearExhaustedSandbox);
        assert_eq!(event.principal(), OPERATOR);
        assert_eq!(event.tenant(), "tenant-a");
        assert_eq!(event.sandbox_id(), Some("sbx-1"));
        assert_eq!(event.lease_id(), Some(lease.as_str()));
    }
    let lifecycle = service.lifecycle_audit.events().expect("lifecycle audit");
    let operator: Vec<_> = lifecycle
        .iter()
        .filter(|event| event.reason() == CleanupReason::OperatorRequested)
        .map(tahiti_manager::LifecycleAuditEvent::outcome)
        .collect();
    assert_eq!(
        operator,
        [
            CleanupOutcome::Started,
            CleanupOutcome::Refused,
            CleanupOutcome::Started,
            CleanupOutcome::Reaped
        ]
    );

    // The sandbox ID is free again.
    service
        .client(WORKLOAD_A)
        .create_sandbox(&key("claim-2"), &spec("sbx-1", &[]))
        .await
        .expect("sandbox ID is leased again");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_gone_sandbox_is_cleared_without_a_uid() {
    let service = TestService::start().await;
    let lease = exhausted(&service, WORKLOAD_A, "sbx-1").await;
    // The operator deleted it in the cluster themselves.
    service.backend.remove(&lease);

    let cleared = clear_as(
        &service,
        OPERATOR,
        body("tenant-a", "workspace-a", "sbx-1", &lease, None),
    )
    .await;
    assert_eq!(outcome(&cleared), "already_absent");
    // Its guest credentials are withdrawn, as after any cleanup.
    assert!(service.guests.withdrawals().contains(&lease));
}

#[tokio::test(flavor = "multi_thread")]
async fn no_operator_reaches_another_tenant_or_a_live_sandbox() {
    let service = TestService::start().await;
    let lease_b = exhausted(&service, WORKLOAD_B, "sbx-b").await;
    let uid_b = service.backend.uid(&lease_b).expect("running");

    // Tenant B is not this operator's: refused before any audit or effect.
    let foreign = clear_as(
        &service,
        OPERATOR,
        body("tenant-b", "workspace-b", "sbx-b", &lease_b, Some(&uid_b)),
    )
    .await;
    assert_eq!(
        (foreign.status, foreign.error_code().as_str()),
        (403, "forbidden")
    );
    // Tenant B's record named under tenant A is simply not there.
    let renamed = clear_as(
        &service,
        OPERATOR,
        body("tenant-a", "workspace-b", "sbx-b", &lease_b, Some(&uid_b)),
    )
    .await;
    assert_eq!(outcome(&renamed), "already_clear");
    assert_eq!(service.backend.reaps(), 0);
    assert!(service.backend.uid(&lease_b).is_some());

    // A live sandbox with an active lease.
    let claim = service
        .client(WORKLOAD_A)
        .create_sandbox(&key("live"), &spec("sbx-live", &[]))
        .await
        .expect("create");
    let uid = service.backend.uid(&claim.lease_id).expect("running");
    let live = clear_as(
        &service,
        OPERATOR,
        body(
            "tenant-a",
            "workspace-a",
            "sbx-live",
            &claim.lease_id,
            Some(&uid),
        ),
    )
    .await;
    assert_eq!(
        (live.status, live.error_code().as_str()),
        (409, "lease_conflict")
    );
    assert_eq!(service.backend.reaps(), 0);
    assert!(service.backend.uid(&claim.lease_id).is_some());

    // Only the renamed and live requests were authorized, so only they
    // were audited.
    assert_eq!(service.operator_audit.events().expect("audit").len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn only_an_operator_identity_reaches_operator_commands() {
    let service = TestService::start().await;
    let lease = exhausted(&service, WORKLOAD_A, "sbx-1").await;
    let request = || body("tenant-a", "workspace-a", "sbx-1", &lease, None);

    // A workload of the same tenant, or an unbound principal, is no
    // operator.
    for principal in [WORKLOAD_A, UNBOUND] {
        let refused = clear_as(&service, principal, request()).await;
        assert_eq!(
            (refused.status, refused.error_code().as_str()),
            (403, "forbidden")
        );
    }
    // The handshake refuses an expired operator certificate; behind it, the
    // operator policy refuses one too.
    let expired = service.pki.expired_workload(OPERATOR);
    let now = service.service.now_unix_ms().expect("now");
    let refusal = service
        .service
        .operators()
        .authorize(Some(&expired.chain), now)
        .expect_err("expired operator");
    assert_eq!(refusal.kind(), tahiti::ServiceErrorKind::ExpiredIdentity);
    let current = service.pki.workload(&[OPERATOR]);
    assert_eq!(
        service
            .service
            .operators()
            .authorize(Some(&current.chain), now)
            .expect("operator")
            .principal(),
        OPERATOR
    );
    // An operator is no workload.
    let leaf = service.pki.workload(&[OPERATOR]);
    let workload = service
        .raw_with(
            &leaf,
            "POST",
            "/v1/sandboxes",
            &[
                ("tahiti-protocol-version", "1.7"),
                ("content-type", "application/json"),
                ("idempotency-key", "operator-claim"),
            ],
            serde_json::to_vec(&spec("sbx-2", &[])).expect("spec"),
        )
        .await;
    assert_eq!(
        (workload.status, workload.error_code().as_str()),
        (401, "invalid_identity")
    );
    assert_eq!(service.operator_audit.events().expect("audit").len(), 0);
    assert!(service.backend.uid(&lease).is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn operator_requests_are_closed_bounded_and_audited_first() {
    let service = TestService::start().await;
    let lease = exhausted(&service, WORKLOAD_A, "sbx-1").await;
    let leaf = service.pki.workload(&[OPERATOR]);
    let valid: Value =
        serde_json::from_slice(&body("tenant-a", "workspace-a", "sbx-1", &lease, None))
            .expect("valid");
    let mut unknown = valid.clone();
    unknown["force"] = json!(true);
    let mut traversal = valid.clone();
    traversal["sandbox_id"] = json!("../sbx-1");
    let mut uid = valid.clone();
    uid["resource_uid"] = json!("uid with spaces");
    let mut missing = valid.clone();
    missing.as_object_mut().expect("object").remove("lease_id");
    for document in [unknown, traversal, uid, missing] {
        let refused = service
            .raw_with(
                &leaf,
                "POST",
                CLEAR,
                &HEADERS,
                serde_json::to_vec(&document).expect("body"),
            )
            .await;
        assert_eq!(
            (refused.status, refused.error_code().as_str()),
            (400, "invalid_request")
        );
    }
    let method = service
        .raw_with(&leaf, "GET", CLEAR, &HEADERS[..1], Vec::new())
        .await;
    assert_eq!(method.status, 405);
    assert_eq!(service.operator_audit.events().expect("audit").len(), 0);

    // Without durable audit, nothing acts.
    service.backend.remove(&lease);
    service.operator_audit.fail();
    let unaudited = service
        .raw_with(
            &leaf,
            "POST",
            CLEAR,
            &HEADERS,
            serde_json::to_vec(&valid).expect("body"),
        )
        .await;
    assert_eq!(
        (unaudited.status, unaudited.error_code().as_str()),
        (500, "internal")
    );
    service.operator_audit.recover();
    let cleared = service
        .raw_with(
            &leaf,
            "POST",
            CLEAR,
            &HEADERS,
            serde_json::to_vec(&valid).expect("body"),
        )
        .await;
    assert_eq!(outcome(&cleared), "already_absent");
}

#[test]
fn an_operator_can_never_also_be_a_workload() {
    use std::sync::Arc;

    use tahiti::{
        IdentityPolicy, MemoryControlAuditSink, MemoryOperatorAuditSink, NoGuestHelper,
        OperatorBinding, OperatorPolicy, SandboxBackend, Service, ServiceErrorKind, ServiceParts,
    };
    use tahiti_manager::{LeaseManager, MemoryLifecycleAuditSink, MemoryStateStore, SystemClock};

    let service = Service::new(ServiceParts {
        manager: LeaseManager::open(MemoryStateStore::new(), SystemClock).expect("manager"),
        clock: SystemClock,
        backend: Arc::new(support::TestBackend::default()) as Arc<dyn SandboxBackend>,
        guests: Arc::new(NoGuestHelper),
        identities: IdentityPolicy::new(support::bindings()).expect("identities"),
        control_audit: Arc::new(MemoryControlAuditSink::new()),
        lifecycle_audit: Arc::new(MemoryLifecycleAuditSink::new()),
        exec_audit: Arc::new(tahiti_guest_channel::MemoryExecAuditSink::new()),
        file_audit: Arc::new(tahiti_guest_channel::MemoryFileAuditSink::new()),
        references: Arc::new(
            tahiti_guest_channel::Pseudonymizer::new(&support::REFERENCE_KEY).expect("key"),
        ),
        lease_duration_ms: 60_000,
        volumes: None,
    })
    .expect("service");
    let error = service
        .with_operators(
            OperatorPolicy::new(vec![
                OperatorBinding::new(WORKLOAD_A, &["tenant-a"]).expect("binding"),
            ])
            .expect("policy"),
            Arc::new(MemoryOperatorAuditSink::new()),
        )
        .expect_err("a workload principal is no operator");
    assert_eq!(error.kind(), ServiceErrorKind::Internal);
}
