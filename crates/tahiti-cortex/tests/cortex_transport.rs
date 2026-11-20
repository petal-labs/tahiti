//! The memory broker reaching a Cortex MCP server through
//! `CortexSseTransport`: the same broker contract as with the in-memory
//! transport, plus the transport's own failure classification.

use std::{
    io::Write as _,
    sync::Arc,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_azure::{MAX_TOKEN_BYTES, TokenSource};
use tahiti_broker::{BrokerCancellationToken, BrokerRetrySafety};
use tahiti_cortex::{
    CortexCredentialFile, CortexSseTransport,
    testing::{CortexFault, FakeCortex, FixedToken},
};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, MemoryStateStore};
use tahiti_memory::{
    ContextScope, CortexNamespaceBroker, InMemoryAuditSink, MAX_CORTEX_REPLY_BYTES, MemoryAccess,
    MemoryError, MemoryErrorCode, MemoryOperation, MemoryRequest, MemoryResult, NamespaceBinding,
    NamespaceBindings,
};

const NOW_MS: u64 = 1_000;
const REQUEST: &str = "req_0123456789abcdef0123456789abcdef";
const SECRET: &str = "cortex-proxy-secret-do-not-leak";
const RESEARCH: &str = "tenant-a/research";
const BOB_MEMORY: &str = "tenant-b/memory";

type Broker = CortexNamespaceBroker<MemoryStateStore, FakeClock, CortexSseTransport>;

fn owner(tenant: &str, workspace: &str, run: &str) -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/cortex-test",
        tenant,
        workspace,
        run,
    )
    .expect("binding")
    .bind_verified_credential(u64::MAX)
    .expect("credential")
}

fn get(key: &str) -> MemoryOperation {
    MemoryOperation::context_get(key, ContextScope::Persistent).expect("get")
}

fn set(key: &str, value: Value, expected: Option<u64>) -> MemoryOperation {
    MemoryOperation::context_set(key, value, None, expected, ContextScope::Persistent).expect("set")
}

fn list(prefix: &str) -> MemoryOperation {
    MemoryOperation::context_list(Some(prefix), None, None, ContextScope::Persistent).expect("list")
}

fn transport(cortex: &FakeCortex, token: &str) -> CortexSseTransport {
    CortexSseTransport::new(
        &cortex.sse_url(),
        &[cortex.root()],
        Arc::new(FixedToken::new(token)),
    )
    .expect("transport")
    .with_address(cortex.address())
    .with_timeout(Duration::from_secs(2))
}

struct Fixture {
    cortex: FakeCortex,
    broker: Broker,
    alice: AuthorizationContext,
    bob: AuthorizationContext,
}

impl Fixture {
    fn new() -> Self {
        Self::with_token(SECRET)
    }

    fn with_token(token: &str) -> Self {
        let cortex = FakeCortex::start(SECRET);
        let broker = broker(transport(&cortex, token));
        Self {
            cortex,
            broker,
            alice: owner("tenant-a", "workspace-a", "run-a"),
            bob: owner("tenant-b", "workspace-b", "run-b"),
        }
    }

    fn alice(&self, operation: MemoryOperation) -> Result<MemoryResult, MemoryError> {
        self.as_alice(operation, &BrokerCancellationToken::new())
    }

    fn as_alice(
        &self,
        operation: MemoryOperation,
        cancellation: &BrokerCancellationToken,
    ) -> Result<MemoryResult, MemoryError> {
        self.broker.execute(
            &self.alice,
            &MemoryRequest::new(REQUEST, "lease-a", "sandbox-a", operation).expect("request"),
            cancellation,
        )
    }

    fn bob(&self, operation: MemoryOperation) -> Result<MemoryResult, MemoryError> {
        self.broker.execute(
            &self.bob,
            &MemoryRequest::new(REQUEST, "lease-b", "sandbox-b", operation).expect("request"),
            &BrokerCancellationToken::new(),
        )
    }
}

fn broker(transport: CortexSseTransport) -> Broker {
    let clock = FakeClock::new(NOW_MS);
    let manager = Arc::new(LeaseManager::open(MemoryStateStore::new(), clock).expect("manager"));
    for (authorization, lease, sandbox) in [
        (
            owner("tenant-a", "workspace-a", "run-a"),
            "lease-a",
            "sandbox-a",
        ),
        (
            owner("tenant-b", "workspace-b", "run-b"),
            "lease-b",
            "sandbox-b",
        ),
    ] {
        manager
            .acquire(
                &authorization,
                &LeaseRequest::new(lease, sandbox, 600_000).expect("lease"),
            )
            .expect("acquire");
    }
    let bindings = NamespaceBindings::try_new(
        1,
        [
            NamespaceBinding::new("tenant-a", "workspace-a", RESEARCH, MemoryAccess::ReadWrite)
                .expect("binding"),
            NamespaceBinding::new(
                "tenant-b",
                "workspace-b",
                BOB_MEMORY,
                MemoryAccess::ReadWrite,
            )
            .expect("binding"),
        ],
    )
    .expect("bindings");
    CortexNamespaceBroker::new(
        manager,
        bindings,
        Arc::new(InMemoryAuditSink::new()),
        Arc::new(transport),
    )
}

fn expect_error(
    result: Result<MemoryResult, MemoryError>,
    code: MemoryErrorCode,
    retry: BrokerRetrySafety,
) {
    let error = result.expect_err("the call must fail");
    assert_eq!(error.code(), code, "{error:?}");
    assert_eq!(error.retry_safety(), retry);
}

#[test]
fn an_authorized_run_reads_writes_and_lists_through_cortex_mcp() {
    let fixture = Fixture::new();

    assert_eq!(
        fixture.alice(set("plan/a", json!({"step": 1}), None)),
        Ok(MemoryResult::ContextWritten {
            key: "plan/a".to_owned(),
            version: 1,
            previous_version: 0,
        })
    );
    assert_eq!(
        fixture.alice(get("plan/a")),
        Ok(MemoryResult::ContextValue {
            key: "plan/a".to_owned(),
            exists: true,
            value: json!({"step": 1}),
            version: 1,
        })
    );
    assert_eq!(
        fixture.alice(list("plan/")),
        Ok(MemoryResult::ContextKeys {
            keys: vec!["plan/a".to_owned()],
            next_cursor: None,
        })
    );

    // Each call is one MCP session: initialize, initialized, then exactly
    // one tools/call, every request carrying the credential.
    let messages = fixture.cortex.messages();
    let methods: Vec<_> = messages.iter().map(|seen| seen.method.as_str()).collect();
    assert_eq!(
        methods,
        [
            "initialize",
            "notifications/initialized",
            "tools/call",
            "initialize",
            "notifications/initialized",
            "tools/call",
            "initialize",
            "notifications/initialized",
            "tools/call",
        ]
    );
    let calls = fixture.cortex.tool_calls();
    assert_eq!(
        calls.iter().map(|call| call.0.as_str()).collect::<Vec<_>>(),
        ["context_set", "context_get", "context_list"]
    );
    for (_tool, arguments) in &calls {
        assert_eq!(arguments["namespace"], RESEARCH);
    }
    assert_eq!(fixture.cortex.unauthorized(), 0);
    assert_eq!(fixture.cortex.open_sessions(), 0, "every session is closed");
}

#[test]
fn namespaces_stay_isolated_through_the_transport() {
    let fixture = Fixture::new();
    fixture
        .alice(set("plan", json!("alice"), None))
        .expect("alice writes");
    fixture
        .bob(set("plan", json!("bob"), None))
        .expect("bob writes");

    let MemoryResult::ContextValue { value, .. } = fixture.alice(get("plan")).expect("read") else {
        panic!("a value");
    };
    assert_eq!(value, json!("alice"));
    let namespaces: Vec<_> = fixture
        .cortex
        .tool_calls()
        .into_iter()
        .map(|(_tool, arguments)| arguments["namespace"].clone())
        .collect();
    assert_eq!(
        namespaces,
        [json!(RESEARCH), json!(BOB_MEMORY), json!(RESEARCH)]
    );
}

#[test]
fn a_losing_conditional_write_is_a_version_conflict() {
    let fixture = Fixture::new();
    for value in [1, 2] {
        fixture
            .alice(set("plan", json!(value), None))
            .expect("unconditional write");
    }

    expect_error(
        fixture.alice(set("plan", json!(3), Some(1))),
        MemoryErrorCode::VersionConflict,
        BrokerRetrySafety::Never,
    );
    let MemoryResult::ContextValue { value, version, .. } =
        fixture.alice(get("plan")).expect("read")
    else {
        panic!("a value");
    };
    assert_eq!((value, version), (json!(2), 2));
    fixture
        .alice(set("plan", json!(3), Some(2)))
        .expect("the current version wins");
}

#[test]
fn a_failure_before_the_tool_call_is_retry_safe() {
    for fault in [
        CortexFault::RefuseStream,
        CortexFault::NotEventStream,
        CortexFault::ForeignEndpoint,
        CortexFault::NoEndpoint,
        CortexFault::RefuseInitialize,
        CortexFault::UnsupportedProtocol,
    ] {
        let fixture = Fixture::new();
        fixture.cortex.fail(fault.clone());
        expect_error(
            fixture.alice(set("plan", json!(1), None)),
            MemoryErrorCode::CortexUnavailable,
            BrokerRetrySafety::Safe,
        );
        assert!(
            fixture.cortex.tool_calls().is_empty(),
            "{fault:?}: no tool call was sent"
        );
    }

    // Nothing listening at all.
    let cortex = FakeCortex::start(SECRET);
    let transport = transport(&cortex, SECRET);
    drop(cortex);
    expect_error(
        broker(transport).execute(
            &owner("tenant-a", "workspace-a", "run-a"),
            &MemoryRequest::new(REQUEST, "lease-a", "sandbox-a", set("plan", json!(1), None))
                .expect("request"),
            &BrokerCancellationToken::new(),
        ),
        MemoryErrorCode::CortexUnavailable,
        BrokerRetrySafety::Safe,
    );
}

#[test]
fn a_transport_with_the_wrong_credential_is_refused_and_calls_nothing() {
    let fixture = Fixture::with_token("not-the-proxy-secret");
    expect_error(
        fixture.alice(set("plan", json!(1), None)),
        MemoryErrorCode::CortexRejected,
        BrokerRetrySafety::Never,
    );
    assert!(fixture.cortex.messages().is_empty());
    assert_eq!(fixture.cortex.unauthorized(), 1);
}

#[test]
fn a_failure_after_the_tool_call_leaves_a_write_unknown_and_a_read_retryable() {
    for fault in [
        CortexFault::DropAfterCall,
        CortexFault::StallAfterCall,
        CortexFault::FailCall,
        CortexFault::FailAfterApply,
        CortexFault::Reply(b"{not json".to_vec()),
        CortexFault::Reply(br#"{"jsonrpc":"2.0","id":2,"result":{"content":[]}}"#.to_vec()),
    ] {
        let fixture = Fixture::new();
        fixture.cortex.fail(fault.clone());
        let started = Instant::now();
        expect_error(
            fixture.alice(set("plan", json!(1), None)),
            MemoryErrorCode::OutcomeUnknown,
            BrokerRetrySafety::Unsafe,
        );
        assert!(started.elapsed() < Duration::from_secs(5), "{fault:?}");
        assert_eq!(fixture.cortex.tool_calls().len(), 1, "{fault:?}");
        expect_error(
            fixture.alice(get("plan")),
            MemoryErrorCode::OutcomeUnknown,
            BrokerRetrySafety::Safe,
        );
    }
}

#[test]
fn cortex_refusing_the_call_is_rejected_without_its_message() {
    for fault in [
        CortexFault::RejectCall,
        CortexFault::ToolError(format!("internal server error near {SECRET}")),
        CortexFault::Reply(
            format!(r#"{{"jsonrpc":"2.0","id":2,"error":{{"code":-32602,"message":"{SECRET}"}}}}"#)
                .into_bytes(),
        ),
    ] {
        let fixture = Fixture::new();
        fixture.cortex.fail(fault.clone());
        let error = fixture
            .alice(set("plan", json!(1), None))
            .expect_err("rejected");
        assert_eq!(error.code(), MemoryErrorCode::CortexRejected, "{fault:?}");
        assert_eq!(error.retry_safety(), BrokerRetrySafety::Never);
        let shown = format!(
            "{error:?} {error} {}",
            serde_json::to_string(&error.envelope()).expect("envelope")
        );
        assert!(!shown.contains(SECRET), "{shown}");
    }
}

#[test]
fn an_oversized_reply_or_stream_fails_closed() {
    // A reply the transport can read but the broker must not trust: the
    // broker refuses it as it refuses any bad reply after dispatch.
    let huge = "x".repeat(MAX_CORTEX_REPLY_BYTES + 1);
    let fixture = Fixture::new();
    fixture.cortex.fail(CortexFault::Reply(
        json!({"jsonrpc": "2.0", "id": 2, "result": {
            "content": [], "structuredContent": {"schema_version": 1, "key": huge},
        }})
        .to_string()
        .into_bytes(),
    ));
    expect_error(
        fixture.alice(get("plan")),
        MemoryErrorCode::ResponseRejected,
        BrokerRetrySafety::Safe,
    );
    expect_error(
        fixture.alice(set("plan", json!(1), None)),
        MemoryErrorCode::ResponseRejected,
        BrokerRetrySafety::Unsafe,
    );

    // An event or a stream past the transport's own bounds is refused as
    // soon as it crosses them, not at the deadline.
    for fault in [CortexFault::Flood, CortexFault::CommentFlood] {
        let fixture = Fixture::new();
        fixture.cortex.fail(fault.clone());
        let started = Instant::now();
        expect_error(
            fixture.alice(get("plan")),
            MemoryErrorCode::OutcomeUnknown,
            BrokerRetrySafety::Safe,
        );
        assert!(started.elapsed() < Duration::from_secs(1), "{fault:?}");
    }

    let fixture = Fixture::new();
    fixture.cortex.fail(CortexFault::FloodBeforeEndpoint);
    let started = Instant::now();
    expect_error(
        fixture.alice(get("plan")),
        MemoryErrorCode::CortexUnavailable,
        BrokerRetrySafety::Safe,
    );
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn server_pings_comments_and_notifications_are_ignored() {
    let fixture = Fixture::new();
    fixture.cortex.fail(CortexFault::Chatter);
    fixture
        .alice(set("plan", json!(1), None))
        .expect("the write lands despite unrelated messages");
    let MemoryResult::ContextValue { version, .. } = fixture.alice(get("plan")).expect("read")
    else {
        panic!("a value");
    };
    assert_eq!(version, 1);
}

#[test]
fn cancellation_after_the_tool_call_returns_promptly_as_unknown() {
    let fixture = Fixture::new();
    fixture.cortex.fail(CortexFault::StallAfterCall);
    let cancellation = BrokerCancellationToken::new();
    let canceller = cancellation.clone();
    let cortex = fixture.cortex.clone();
    let watcher = std::thread::spawn(move || {
        while cortex.tool_calls().is_empty() {
            std::thread::sleep(Duration::from_millis(5));
        }
        canceller.cancel();
    });
    let started = Instant::now();
    expect_error(
        fixture.as_alice(set("plan", json!(1), None), &cancellation),
        MemoryErrorCode::OutcomeUnknown,
        BrokerRetrySafety::Unsafe,
    );
    assert!(
        started.elapsed() < Duration::from_millis(1_500),
        "cancellation does not wait for the deadline"
    );
    watcher.join().expect("watcher");
}

#[test]
fn the_transport_refuses_an_unsafe_endpoint() {
    let root = FakeCortex::start(SECRET).root();
    for endpoint in [
        "http://cortex.test/sse",
        "https://cortex.test",
        "https://cortex.test/",
        "https://user:pass@cortex.test/sse",
        "https://cortex.test/sse?namespace=tenant-a",
        "https://cortex.test/sse#fragment",
        "https://cortex.test/a/../sse",
        "https://cortex.test//sse",
        "https://cortex.test/s se",
    ] {
        assert!(
            CortexSseTransport::new(
                endpoint,
                std::slice::from_ref(&root),
                Arc::new(FixedToken::new(SECRET)),
            )
            .is_err(),
            "{endpoint}"
        );
    }
    assert!(
        CortexSseTransport::new(
            "https://cortex.test/sse",
            &[],
            Arc::new(FixedToken::new(SECRET))
        )
        .is_err(),
        "no root"
    );
}

#[test]
fn the_credential_never_appears_in_debug_output() {
    let fixture = Fixture::new();
    let transport = transport(&fixture.cortex, SECRET);
    let shown = format!("{transport:?} {:?}", fixture.broker);
    assert!(!shown.contains(SECRET), "{shown}");
}

#[test]
fn the_credential_file_is_read_on_every_call_and_bounded() {
    let directory =
        std::env::temp_dir().join(format!("tahiti-cortex-credential-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("directory");
    let path = directory.join("token");
    let write = |contents: &[u8]| {
        let mut file = std::fs::File::create(&path).expect("create");
        file.write_all(contents).expect("write");
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let source = CortexCredentialFile::new(&path);
    let read = |source: &CortexCredentialFile| runtime.block_on(source.token());

    write(format!("{SECRET}\n").as_bytes());
    let fixture = Fixture::new();
    let transport = CortexSseTransport::new(
        &fixture.cortex.sse_url(),
        &[fixture.cortex.root()],
        Arc::new(CortexCredentialFile::new(&path)),
    )
    .expect("transport")
    .with_address(fixture.cortex.address());
    broker(transport)
        .execute(
            &fixture.alice,
            &MemoryRequest::new(REQUEST, "lease-a", "sandbox-a", get("plan")).expect("request"),
            &BrokerCancellationToken::new(),
        )
        .expect("a mounted secret with a trailing newline authenticates");

    write(b"rotated-secret");
    assert!(read(&source).is_ok(), "a rotated secret is read again");
    let oversized = vec![b'a'; MAX_TOKEN_BYTES + 1];
    for bad in [
        &b""[..],
        b"\n",
        b"two words",
        b"line\nbreak",
        &oversized,
        b"\xff\xfe",
    ] {
        write(bad);
        assert!(read(&source).is_err(), "{bad:?}");
    }
    std::fs::remove_file(&path).expect("remove");
    assert!(read(&source).is_err(), "a missing secret");
    std::fs::remove_dir(&directory).expect("remove directory");
}
