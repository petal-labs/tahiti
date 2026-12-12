//! Protocol 1.7 against the real service, over mutual TLS, through the
//! versioned Rust client and hand-built requests.

mod support;

use std::time::Duration;

use support::client::{Client, ClientError, ClientErrorKind};
use support::{
    Guests, MARKER, Options, TestService, UNBOUND, WORKLOAD_A, WORKLOAD_B, eventually, key, spec,
};
use tahiti::ControlOperation;
use tahiti_guest_channel::{FS_READ_SCOPE, FS_WRITE_SCOPE, FileAuditOutcome};
use tahiti_protocol::{
    DirectoryCreateRequest, ErrorCode, FileListRequest, FileReadRequest, FileWriteRequest,
    LeaseRenewRequest, ProtocolVersion, SandboxState,
};

/// A hand-built request and the refusal it must get: name, method, path,
/// headers, body, status, and code.
type Case<'a> = (
    &'a str,
    &'a str,
    &'a str,
    Vec<(&'a str, &'a str)>,
    Vec<u8>,
    u16,
    &'a str,
);

fn server_code(error: &ClientError) -> (u16, ErrorCode) {
    assert_eq!(error.kind(), ClientErrorKind::Server, "{error:?}");
    (
        error.status().expect("status"),
        error.code().expect("server code"),
    )
}

fn read(sandbox: &str, path: &str) -> FileReadRequest {
    FileReadRequest {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox.to_owned(),
        path: path.to_owned(),
        offset: 0,
        max_bytes: 1_024,
        scopes: vec![FS_READ_SCOPE.to_owned()],
    }
}

fn renew(sandbox: &str) -> LeaseRenewRequest {
    LeaseRenewRequest {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox.to_owned(),
    }
}

fn sha256_hex(content: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    use std::fmt::Write as _;
    Sha256::digest(content)
        .iter()
        .fold(String::new(), |mut text, byte| {
            let _written = write!(text, "{byte:02x}");
            text
        })
}

async fn write(client: &Client, lease: &str, sandbox: &str, path: &str, content: &[u8]) {
    let request = FileWriteRequest {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox.to_owned(),
        path: path.to_owned(),
        size: content.len() as u64,
        sha256: sha256_hex(content),
        overwrite: false,
        scopes: vec![FS_WRITE_SCOPE.to_owned()],
    };
    client
        .write_file(lease, &request, content)
        .await
        .expect("write");
}

#[tokio::test]
async fn a_sandbox_is_claimed_used_renewed_and_released_over_mutual_tls() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_A);
    let sandbox = "sbx-1";
    let scopes = [FS_READ_SCOPE, FS_WRITE_SCOPE];

    let claim = client
        .create_sandbox(&key("claim-1"), &spec(sandbox, &scopes))
        .await
        .expect("create");
    assert_eq!(claim.state, SandboxState::Ready);
    assert!(claim.lease_id.starts_with("lease_") && claim.lease_id.len() == 38);
    let replay = client
        .create_sandbox(&key("claim-1"), &spec(sandbox, &scopes))
        .await
        .expect("replay");
    assert_eq!(replay, claim, "a replay returns the same claim");
    assert_eq!(service.backend.creates(), 1, "a replay creates nothing");

    let lease = client.get_lease(&claim.lease_id).await.expect("get lease");
    assert_eq!(lease.expires_at_unix_ms, claim.expires_at_unix_ms);

    use_the_workspace(&client, &claim.lease_id, sandbox).await;

    tokio::time::sleep(Duration::from_millis(5)).await;
    let renewed = client
        .renew_lease(&claim.lease_id, &renew(sandbox))
        .await
        .expect("renew");
    assert!(renewed.expires_at_unix_ms > claim.expires_at_unix_ms);
    let after_renewal = client
        .read_file(&claim.lease_id, &read(sandbox, "notes/today.txt"))
        .await
        .expect("the rotated guest credentials still reach the guest");
    assert_eq!(after_renewal.decoded_data().expect("data"), b"hello guest");

    let released = client
        .release_sandbox(&key("claim-1"), sandbox)
        .await
        .expect("release");
    assert_eq!(released.state, SandboxState::Stopped);
    for error in [
        client
            .get_lease(&claim.lease_id)
            .await
            .expect_err("released"),
        client
            .read_file(&claim.lease_id, &read(sandbox, "notes/today.txt"))
            .await
            .expect_err("released"),
        client
            .renew_lease(&claim.lease_id, &renew(sandbox))
            .await
            .expect_err("released"),
    ] {
        assert_eq!(server_code(&error), (409, ErrorCode::StaleLease));
    }
    let ended = client
        .create_sandbox(&key("claim-1"), &spec(sandbox, &scopes))
        .await
        .expect("replay of an ended claim");
    assert_eq!(ended.lease_id, claim.lease_id);
    assert_eq!(ended.state, SandboxState::Stopped);
    assert_eq!(service.backend.creates(), 1);

    // Every authenticated request was audited, with identifiers only.
    let events = service.control_audit.events().expect("audit");
    assert!(events.iter().all(|event| event.tenant() == "tenant-a"));
    assert_eq!(events[0].operation(), ControlOperation::CreateSandbox);
    let rendered = format!("{events:?}");
    assert!(!rendered.contains("today"), "audit never names a path");
}

/// Creates, writes, reads, and lists through the lease's own guest.
async fn use_the_workspace(client: &Client, lease: &str, sandbox: &str) {
    // The data plane reaches the sandbox's own guest under the lease.
    let mkdir = DirectoryCreateRequest {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox.to_owned(),
        path: "notes".to_owned(),
        parents: false,
        scopes: vec![FS_WRITE_SCOPE.to_owned()],
    };
    let created = client.create_directory(lease, &mkdir).await.expect("mkdir");
    assert!(created.created);
    write(client, lease, sandbox, "notes/today.txt", b"hello guest").await;
    let content = client
        .read_file(lease, &read(sandbox, "notes/today.txt"))
        .await
        .expect("read");
    assert_eq!(content.decoded_data().expect("data"), b"hello guest");
    let listing = client
        .list_files(
            lease,
            &FileListRequest {
                version: ProtocolVersion::current(),
                sandbox_id: sandbox.to_owned(),
                path: Some("notes".to_owned()),
                scopes: vec![FS_READ_SCOPE.to_owned()],
            },
        )
        .await
        .expect("list");
    assert_eq!(listing.entries.len(), 1);
    assert_eq!(listing.entries[0].name, "today.txt");
}

#[tokio::test]
async fn a_held_sandbox_refuses_another_claim_as_a_lease_conflict() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_A);
    client
        .create_sandbox(&key("first"), &spec("sbx-1", &[]))
        .await
        .expect("first claim");

    let error = client
        .create_sandbox(&key("second"), &spec("sbx-1", &[]))
        .await
        .expect_err("a sandbox has one writer");
    assert_eq!(server_code(&error), (409, ErrorCode::LeaseConflict));
    let changed = client
        .create_sandbox(&key("first"), &spec("sbx-1", &[FS_READ_SCOPE]))
        .await
        .expect_err("a key names one request");
    assert_eq!(server_code(&changed), (409, ErrorCode::LeaseConflict));
    assert_eq!(service.backend.creates(), 1);
}

#[tokio::test]
async fn concurrent_replays_share_one_claim_and_racing_claims_have_one_winner() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_A);

    let replays = futures(8, |_index| {
        let client = client.clone();
        async move {
            client
                .create_sandbox(&key("same"), &spec("sbx-1", &[]))
                .await
        }
    })
    .await;
    let leases: Vec<String> = replays
        .into_iter()
        .map(|claim| claim.expect("replay").lease_id)
        .collect();
    assert!(leases.windows(2).all(|pair| pair[0] == pair[1]));

    let racing = futures(8, |index| {
        let client = client.clone();
        async move {
            client
                .create_sandbox(&key(&format!("racer-{index}")), &spec("sbx-2", &[]))
                .await
        }
    })
    .await;
    let winners = racing.iter().filter(|claim| claim.is_ok()).count();
    assert_eq!(winners, 1, "exactly one claim wins a sandbox");
    for loser in racing.iter().filter_map(|claim| claim.as_ref().err()) {
        assert_eq!(server_code(loser), (409, ErrorCode::LeaseConflict));
    }
}

async fn futures<F, T>(count: usize, make: impl Fn(usize) -> F) -> Vec<T>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let handles: Vec<_> = (0..count).map(|index| tokio::spawn(make(index))).collect();
    let mut results = Vec::with_capacity(count);
    for handle in handles {
        results.push(handle.await.expect("task"));
    }
    results
}

#[tokio::test]
async fn a_workload_can_neither_see_nor_use_another_tenants_lease() {
    let service = TestService::start().await;
    let owner = service.client(WORKLOAD_A);
    let intruder = service.client(WORKLOAD_B);
    let claim = owner
        .create_sandbox(&key("claim-a"), &spec("sbx-a", &[FS_READ_SCOPE]))
        .await
        .expect("create");

    let looked = intruder
        .get_lease(&claim.lease_id)
        .await
        .expect_err("another tenant's lease");
    let unknown = intruder
        .get_lease("lease_00000000000000000000000000000000")
        .await
        .expect_err("an unknown lease");
    assert_eq!(server_code(&looked), (403, ErrorCode::Forbidden));
    assert_eq!(
        server_code(&looked),
        server_code(&unknown),
        "a foreign lease looks unknown"
    );
    for error in [
        intruder
            .renew_lease(&claim.lease_id, &renew("sbx-a"))
            .await
            .expect_err("renew"),
        intruder
            .read_file(&claim.lease_id, &read("sbx-a", "anything"))
            .await
            .expect_err("read"),
    ] {
        assert_eq!(server_code(&error), (409, ErrorCode::StaleLease));
    }
    let released = intruder
        .release_sandbox(&key("claim-a"), "sbx-a")
        .await
        .expect("release is idempotent");
    assert_eq!(released.state, SandboxState::Stopped);
    owner
        .get_lease(&claim.lease_id)
        .await
        .expect("the owner's lease is untouched");
}

#[tokio::test]
async fn a_claim_reveals_nothing_about_another_tenants_sandbox_of_the_same_id() {
    let service = TestService::start().await;
    let owner = service.client(WORKLOAD_A);
    let other = service.client(WORKLOAD_B);
    let held = owner
        .create_sandbox(&key("claim-a"), &spec("sbx-1", &[]))
        .await
        .expect("A holds sbx-1");
    owner
        .create_sandbox(&key("claim-a2"), &spec("sbx-2", &[]))
        .await
        .expect("A holds sbx-2");
    owner
        .release_sandbox(&key("claim-a2"), "sbx-2")
        .await
        .expect("A ends sbx-2, which waits to be reaped");

    let unheld = other
        .create_sandbox(&key("claim-b0"), &spec("sbx-0", &[]))
        .await
        .expect("B claims an ID nobody holds");
    for (claim_key, sandbox) in [("claim-b1", "sbx-1"), ("claim-b2", "sbx-2")] {
        let claim = other
            .create_sandbox(&key(claim_key), &spec(sandbox, &[]))
            .await
            .expect("B claims an ID that A holds, as if nobody did");
        assert_eq!(claim.sandbox_id, sandbox);
        assert_eq!(claim.state, unheld.state);
        assert_ne!(claim.lease_id, held.lease_id);
        other
            .get_lease(&claim.lease_id)
            .await
            .expect("B's lease is its own");
    }

    // B's claim, use, and release of sbx-1 leave A's sbx-1 untouched.
    other
        .release_sandbox(&key("claim-b1"), "sbx-1")
        .await
        .expect("B releases its sbx-1");
    let lease = owner
        .get_lease(&held.lease_id)
        .await
        .expect("A's lease is untouched");
    assert_eq!(lease.expires_at_unix_ms, held.expires_at_unix_ms);
    let error = other
        .renew_lease(&held.lease_id, &renew("sbx-1"))
        .await
        .expect_err("the shared ID grants B nothing over A's lease");
    assert_eq!(server_code(&error), (409, ErrorCode::StaleLease));
    let error = owner
        .create_sandbox(&key("claim-a3"), &spec("sbx-1", &[]))
        .await
        .expect_err("A's own workspace still holds sbx-1");
    assert_eq!(server_code(&error), (409, ErrorCode::LeaseConflict));
}

#[tokio::test]
async fn only_a_trusted_bound_workload_certificate_reaches_the_service() {
    let service = TestService::start().await;

    let anonymous = service.client_with(None);
    let foreign_pki = support::Pki::new();
    let foreign = service.client_with(Some(foreign_pki.workload(&[WORKLOAD_A]).identity()));
    let expired = service.client_with(Some(service.pki.expired_workload(WORKLOAD_A).identity()));
    for client in [&anonymous, &foreign, &expired] {
        let error = client
            .get_lease("lease_01")
            .await
            .expect_err("the handshake refuses");
        assert_eq!(error.kind(), ClientErrorKind::Transport);
    }

    for leaf in [
        service.pki.workload(&[UNBOUND]),
        service.pki.workload(&[]),
        service.pki.workload(&[WORKLOAD_A, WORKLOAD_B]),
        service.pki.workload(&["https://tahiti.test/workload/a"]),
    ] {
        let error = service
            .client_with(Some(leaf.identity()))
            .create_sandbox(&key("k"), &spec("sbx-1", &[]))
            .await
            .expect_err("no single bound SPIFFE identity");
        assert_eq!(server_code(&error), (401, ErrorCode::InvalidIdentity));
    }
    assert_eq!(service.backend.creates(), 0);
    assert_eq!(service.control_audit.events().expect("audit").len(), 0);
}

#[tokio::test]
async fn malformed_requests_are_refused_with_stable_redacted_envelopes() {
    let service = TestService::start().await;
    let json = [
        ("tahiti-protocol-version", "1.7"),
        ("content-type", "application/json"),
        ("idempotency-key", "k1"),
    ];
    let spec_body = |extra: &str| {
        format!(
            r#"{{"version":{{"major":1,"minor":7}},"sandbox_id":"sbx-1","image":"registry.test/w@sha256:1111111111111111111111111111111111111111111111111111111111111111","scopes":[]{extra}}}"#
        )
        .into_bytes()
    };
    let read_body = br#"{"version":{"major":1,"minor":7},"sandbox_id":"sbx-1","path":"a","max_bytes":1,"scopes":["fs.read"]}"#.to_vec();
    let lease = ("tahiti-lease-id", "lease_01");

    let cases: Vec<Case<'_>> = vec![
        ("tenant field", "POST", "/v1/sandboxes", json.to_vec(),
            spec_body(&format!(r#","tenant":"{MARKER}""#)), 400, "invalid_request"),
        ("unknown field", "POST", "/v1/sandboxes", json.to_vec(),
            spec_body(r#","privileged":true"#), 400, "invalid_request"),
        ("tenant header", "POST", "/v1/sandboxes",
            [json.as_slice(), &[("x-tahiti-tenant", MARKER)]].concat(), spec_body(""), 400, "untrusted_identity"),
        ("bearer token", "POST", "/v1/sandboxes",
            [json.as_slice(), &[("authorization", "Bearer planted-secret-marker")]].concat(), spec_body(""), 400, "untrusted_identity"),
        ("forwarded certificate", "GET", "/v1/leases/lease_01",
            vec![("tahiti-protocol-version", "1.7"), ("x-forwarded-client-cert", MARKER)], Vec::new(), 400, "untrusted_identity"),
        ("oversized body", "POST", "/v1/sandboxes", json.to_vec(),
            vec![b' '; 65_537], 413, "message_too_large"),
        ("trailing data", "POST", "/v1/sandboxes", json.to_vec(),
            [spec_body(""), b"{}".to_vec()].concat(), 400, "invalid_request"),
        ("missing version", "GET", "/v1/leases/lease_01", Vec::new(), Vec::new(), 400, "invalid_request"),
        ("malformed version", "GET", "/v1/leases/lease_01",
            vec![("tahiti-protocol-version", "1.x")], Vec::new(), 400, "invalid_request"),
        ("another major", "GET", "/v1/leases/lease_01",
            vec![("tahiti-protocol-version", "2.0")], Vec::new(), 426, "incompatible_version"),
        ("body major", "POST", "/v1/sandboxes", json.to_vec(),
            br#"{"version":{"major":2,"minor":0},"sandbox_id":"sbx-1","image":"registry.test/w@sha256:1111111111111111111111111111111111111111111111111111111111111111","scopes":[]}"#.to_vec(),
            426, "incompatible_version"),
        ("data plane below 1.6", "POST", "/v1/files/read",
            vec![("tahiti-protocol-version", "1.5"), ("content-type", "application/json"), lease],
            read_body.clone(), 426, "incompatible_version"),
        ("renewal below 1.7", "POST", "/v1/leases/lease_01/renew",
            vec![("tahiti-protocol-version", "1.6"), ("content-type", "application/json")],
            br#"{"version":{"major":1,"minor":7},"sandbox_id":"sbx-1"}"#.to_vec(), 426, "incompatible_version"),
        ("missing lease", "POST", "/v1/files/read",
            vec![("tahiti-protocol-version", "1.7"), ("content-type", "application/json")],
            read_body.clone(), 400, "invalid_request"),
        ("traversing lease", "POST", "/v1/files/read",
            vec![("tahiti-protocol-version", "1.7"), ("content-type", "application/json"), ("tahiti-lease-id", "../x")],
            read_body.clone(), 400, "invalid_request"),
        ("duplicate lease", "POST", "/v1/files/read",
            vec![("tahiti-protocol-version", "1.7"), ("content-type", "application/json"), lease, lease],
            read_body.clone(), 400, "invalid_request"),
        ("missing key", "POST", "/v1/sandboxes",
            vec![("tahiti-protocol-version", "1.7"), ("content-type", "application/json")], spec_body(""), 400, "invalid_request"),
        ("unsafe key", "POST", "/v1/sandboxes",
            vec![("tahiti-protocol-version", "1.7"), ("content-type", "application/json"), ("idempotency-key", "a/b")],
            spec_body(""), 400, "invalid_request"),
        ("wrong media type", "POST", "/v1/sandboxes",
            vec![("tahiti-protocol-version", "1.7"), ("content-type", "text/plain"), ("idempotency-key", "k1")],
            spec_body(""), 400, "invalid_request"),
        ("traversing sandbox", "POST", "/v1/sandboxes/..%2Fx/release",
            vec![("tahiti-protocol-version", "1.7"), ("idempotency-key", "k1")], Vec::new(), 400, "invalid_request"),
        ("release with a body", "POST", "/v1/sandboxes/sbx-1/release",
            vec![("tahiti-protocol-version", "1.7"), ("idempotency-key", "k1")], b"{}".to_vec(), 400, "invalid_request"),
        ("query string", "GET", "/v1/leases/lease_01?tenant=planted-secret-marker",
            vec![("tahiti-protocol-version", "1.7")], Vec::new(), 400, "invalid_request"),
        ("unpublished path", "GET", "/v1/admin", vec![("tahiti-protocol-version", "1.7")], Vec::new(), 404, "invalid_request"),
        ("wrong method", "GET", "/v1/sandboxes", vec![("tahiti-protocol-version", "1.7")], Vec::new(), 405, "invalid_request"),
    ];
    for (name, method, path, headers, body, status, code) in cases {
        let raw = service.raw(method, path, &headers, body).await;
        assert_eq!(raw.status, status, "{name}");
        assert_eq!(raw.error_code(), code, "{name}");
        assert!(
            raw.version.is_some(),
            "{name}: the version header is always set"
        );
    }
    assert_eq!(
        service.backend.creates(),
        0,
        "no malformed request created anything"
    );
}

#[tokio::test]
async fn an_expired_lease_is_stale_and_reconciliation_reaps_its_sandbox() {
    let service = TestService::start_with(Options {
        lease_duration_ms: 1_000,
        reconcile_interval: Some(Duration::from_millis(100)),
        ..Options::default()
    })
    .await;
    let client = service.client(WORKLOAD_A);
    let claim = client
        .create_sandbox(&key("short"), &spec("sbx-1", &[FS_READ_SCOPE]))
        .await
        .expect("create");
    assert_eq!(service.backend.running(), 1);

    tokio::time::sleep(Duration::from_millis(1_200)).await;
    for error in [
        client
            .get_lease(&claim.lease_id)
            .await
            .expect_err("expired"),
        client
            .read_file(&claim.lease_id, &read("sbx-1", "a"))
            .await
            .expect_err("expired"),
        client
            .renew_lease(&claim.lease_id, &renew("sbx-1"))
            .await
            .expect_err("renewal never revives an ended lease"),
    ] {
        assert_eq!(server_code(&error), (409, ErrorCode::StaleLease));
    }
    assert!(
        eventually(Duration::from_secs(5), || service.backend.reaps() == 1).await,
        "continuous reconciliation reaps the expired sandbox"
    );
    assert_ne!(service.lifecycle_audit.events().expect("audit").len(), 0);
    let next = client
        .create_sandbox(&key("next"), &spec("sbx-1", &[]))
        .await
        .expect("a reaped sandbox ID can be claimed again");
    assert_ne!(next.lease_id, claim.lease_id);
}

#[tokio::test]
async fn an_audit_outage_refuses_every_operation_before_any_effect() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_A);

    service.control_audit.fail();
    let error = client
        .create_sandbox(&key("k1"), &spec("sbx-1", &[]))
        .await
        .expect_err("no audit, no create");
    assert_eq!(server_code(&error), (500, ErrorCode::Internal));
    assert_eq!(service.backend.creates(), 0);

    service.control_audit.recover();
    let claim = client
        .create_sandbox(&key("k1"), &spec("sbx-1", &[]))
        .await
        .expect("create once audit is back");

    service.control_audit.fail();
    for error in [
        client
            .renew_lease(&claim.lease_id, &renew("sbx-1"))
            .await
            .expect_err("renew"),
        client
            .release_sandbox(&key("k1"), "sbx-1")
            .await
            .expect_err("release"),
        client.get_lease(&claim.lease_id).await.expect_err("read"),
        client
            .read_file(&claim.lease_id, &read("sbx-1", "a"))
            .await
            .expect_err("data plane"),
    ] {
        assert_eq!(server_code(&error), (500, ErrorCode::Internal));
    }
    service.control_audit.recover();
    let lease = client
        .get_lease(&claim.lease_id)
        .await
        .expect("the refused release and renewal changed nothing");
    assert_eq!(lease.expires_at_unix_ms, claim.expires_at_unix_ms);
}

#[tokio::test]
async fn a_runtime_failure_marks_the_sandbox_failed_and_never_ready() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_A);
    service.backend.fail_creates(true);

    let error = client
        .create_sandbox(&key("k1"), &spec("sbx-1", &[FS_READ_SCOPE]))
        .await
        .expect_err("the runtime refused");
    assert_eq!(server_code(&error), (500, ErrorCode::Internal));

    service.backend.fail_creates(false);
    let replay = client
        .create_sandbox(&key("k1"), &spec("sbx-1", &[FS_READ_SCOPE]))
        .await
        .expect("replay");
    assert_eq!(replay.state, SandboxState::Failed);
    let refused = client
        .read_file(&replay.lease_id, &read("sbx-1", "a"))
        .await
        .expect_err("a failed sandbox has no guest");
    assert_eq!(server_code(&refused), (500, ErrorCode::Internal));
}

#[tokio::test]
async fn a_pending_sandbox_becomes_ready_on_replay_and_only_then_has_a_guest() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_A);
    service.backend.stay_pending(true);

    let pending = client
        .create_sandbox(&key("k1"), &spec("sbx-1", &[FS_READ_SCOPE]))
        .await
        .expect("create");
    assert_eq!(pending.state, SandboxState::Pending);
    let refused = client
        .read_file(&pending.lease_id, &read("sbx-1", "a"))
        .await
        .expect_err("no guest before ready");
    assert_eq!(server_code(&refused), (500, ErrorCode::Internal));

    service.backend.stay_pending(false);
    let ready = client
        .create_sandbox(&key("k1"), &spec("sbx-1", &[FS_READ_SCOPE]))
        .await
        .expect("replay");
    assert_eq!(ready.state, SandboxState::Ready);
    assert_eq!(ready.lease_id, pending.lease_id);
}

#[tokio::test]
async fn without_a_delivered_guest_the_data_plane_refuses() {
    let service = TestService::start_with(Options {
        guests: Guests::None,
        ..Options::default()
    })
    .await;
    let client = service.client(WORKLOAD_A);
    let claim = client
        .create_sandbox(&key("k1"), &spec("sbx-1", &[FS_READ_SCOPE]))
        .await
        .expect("the control plane works without a guest helper");
    assert_eq!(claim.state, SandboxState::Ready);

    let error = client
        .read_file(&claim.lease_id, &read("sbx-1", "a"))
        .await
        .expect_err("no guest helper, no data plane");
    assert_eq!(server_code(&error), (500, ErrorCode::Internal));
}

#[tokio::test]
async fn after_a_restart_renewal_delivers_fresh_guest_credentials() {
    let store = tahiti_manager::MemoryStateStore::new();
    let before = TestService::start_with(Options {
        store: Some(store.clone()),
        ..Options::default()
    })
    .await;
    let claim = before
        .client(WORKLOAD_A)
        .create_sandbox(&key("k1"), &spec("sbx-1", &[FS_READ_SCOPE]))
        .await
        .expect("create");
    drop(before);

    let after = TestService::start_with(Options {
        store: Some(store),
        ..Options::default()
    })
    .await;
    let client = after.client(WORKLOAD_A);
    client
        .get_lease(&claim.lease_id)
        .await
        .expect("the lease survives the restart");
    let forgotten = client
        .read_file(&claim.lease_id, &read("sbx-1", "missing.txt"))
        .await
        .expect_err("the guest authority did not survive");
    assert_eq!(server_code(&forgotten), (500, ErrorCode::Internal));

    client
        .renew_lease(&claim.lease_id, &renew("sbx-1"))
        .await
        .expect("renew");
    let reached = client
        .read_file(&claim.lease_id, &read("sbx-1", "missing.txt"))
        .await
        .expect_err("the guest answers that the file is missing");
    assert_eq!(
        server_code(&reached),
        (400, ErrorCode::InvalidRequest),
        "renewal delivered credentials the guest accepts"
    );
}

#[tokio::test]
async fn service_file_audit_scopes_path_refs_by_workspace() {
    let service = TestService::start().await;
    let scopes = [FS_WRITE_SCOPE];
    let mut leases = Vec::new();
    for (principal, sandbox) in [(WORKLOAD_A, "sbx-a"), (WORKLOAD_B, "sbx-b")] {
        let client = service.client(principal);
        let claim = client
            .create_sandbox(&key(&format!("claim-{sandbox}")), &spec(sandbox, &scopes))
            .await
            .expect("create");
        write(&client, &claim.lease_id, sandbox, "same.txt", b"one").await;
        leases.push((client, claim.lease_id, sandbox));
    }
    // Tenant A writes the same path again, in a new file name's place.
    let (client, lease, sandbox) = &leases[0];
    write(client, lease, sandbox, "other.txt", b"two").await;

    let events = service.file_audit.events();
    let terminal: Vec<_> = events
        .iter()
        .filter(|event| event.outcome() != FileAuditOutcome::Started)
        .collect();
    assert_eq!(terminal.len(), 3, "one terminal record per write");
    assert!(
        terminal
            .iter()
            .all(|event| event.outcome() == FileAuditOutcome::Written)
    );
    let (a_same, b_same, a_other) = (
        terminal[0].path_ref(),
        terminal[1].path_ref(),
        terminal[2].path_ref(),
    );
    assert!(a_same.starts_with("ref:path:"));
    assert_ne!(
        a_same, b_same,
        "the same path in two workspaces never correlates"
    );
    assert_ne!(a_same, a_other);
    assert_eq!(
        a_same,
        support::path_ref("tenant-a", "workspace-a", "same.txt"),
        "a holder of the key can test a suspected path"
    );
}

#[tokio::test]
async fn control_plane_rejects_tls12_only_client_hello() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let service = TestService::start().await;
    let mut stream = tokio::net::TcpStream::connect(service.address)
        .await
        .expect("connect");

    // Minimal TLS 1.2-only ClientHello (legacy version 0x0303, no TLS 1.3
    // supported_versions extension).
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x42; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x04, 0xc0, 0x2c, 0xc0, 0x30]);
    body.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
    let mut handshake = vec![0x01];
    let body_len = u32::try_from(body.len()).expect("len");
    handshake.extend_from_slice(&body_len.to_be_bytes()[1..4]);
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x03];
    let rec_len = u16::try_from(handshake.len()).expect("len");
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.extend_from_slice(&handshake);

    stream.write_all(&record).await.expect("write client hello");
    let mut reply = Vec::new();
    let _read = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut reply)).await;
    // Server must either close without a ServerHello or return a TLS Alert
    // record (content type 0x15), never a Handshake record (0x16).
    assert!(
        reply.is_empty() || reply[0] == 0x15,
        "control plane must reject TLS 1.2 ClientHello, got record type {:?}",
        reply.first()
    );
}

#[tokio::test]
async fn control_plane_mtls_negotiates_x25519_mlkem768_and_preserves_spiffe_identity() {
    use http_body_util::{BodyExt as _, Full};
    use rustls_pki_types::PrivateKeyDer;
    use std::sync::Arc;

    let service = TestService::start().await;
    let leaf = service.pki.workload(&[WORKLOAD_A]);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(service.pki.root.clone()).expect("root");
    let mut config = tahiti_tls::client_config_builder()
        .expect("tls13")
        .with_root_certificates(roots)
        .with_client_auth_cert(
            leaf.chain.clone(),
            PrivateKeyDer::Pkcs8(leaf.key.clone_key()),
        )
        .expect("client auth");
    config.alpn_protocols = vec![b"http/1.1".to_vec()];

    let tcp = tokio::net::TcpStream::connect(service.address)
        .await
        .expect("connect");
    let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            rustls_pki_types::ServerName::try_from("localhost").expect("name"),
            tcp,
        )
        .await
        .expect("mTLS handshake");
    assert_eq!(
        stream.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(rustls::crypto::SupportedKxGroup::name),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "control-plane mTLS listener must negotiate X25519MLKEM768"
    );

    // Confirm SPIFFE URI SAN identity binding works end-to-end on the same connection.
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .expect("http handshake");
    tokio::spawn(connection);
    let body = serde_json::to_vec(&spec("sbx-pqc", &[FS_READ_SCOPE])).expect("json");
    let request = http::Request::builder()
        .method("POST")
        .uri("/v1/sandboxes")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header("tahiti-protocol-version", "1.9")
        .header("idempotency-key", "pqc-claim-1")
        .body(Full::new(bytes::Bytes::from(body)))
        .expect("request");
    let response = sender.send_request(request).await.expect("response");
    assert_eq!(response.status(), http::StatusCode::OK);
    let _collected = response.into_body().collect().await.expect("body");
    let events = service.control_audit.events().expect("audit");
    assert!(
        events
            .iter()
            .any(|event| event.tenant() == "tenant-a" && event.sandbox_id() == Some("sbx-pqc")),
        "SPIFFE URI SAN identity must map to tenant-a"
    );
}
