use std::{
    collections::BTreeMap,
    sync::{Arc, Barrier, Mutex},
    thread,
};

use serde_json::{Value, json};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_broker::{BrokerCancellationToken, BrokerRetrySafety};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, LeaseTarget, MemoryStateStore};
use tahiti_memory::{
    ContextScope, CortexCall, CortexError, CortexNamespaceBroker, CortexTransport,
    InMemoryAuditSink, MAX_CONTEXT_KEY_BYTES, MAX_CONTEXT_LIST_LIMIT, MAX_CONTEXT_VALUE_BYTES,
    MAX_CORTEX_REPLY_BYTES, MAX_MEMORY_REQUEST_BYTES, MAX_NAMESPACE_BINDINGS, MEMORY_AUDIT_VERSION,
    MEMORY_ERROR_VERSION, MemoryAccess, MemoryAuditDecision, MemoryAuditError, MemoryAuditEvent,
    MemoryAuditSink, MemoryDenialReason, MemoryError, MemoryErrorCode, MemoryOperation,
    MemoryRequest, MemoryResult, NAMESPACE_BINDINGS_VERSION, NamespaceBinding, NamespaceBindings,
};

const NOW_MS: u64 = 1_000;
const LEASE_MS: u64 = 10_000;
const REQUEST: &str = "req_0123456789abcdef0123456789abcdef";
const CORTEX_SECRET: &str = "cortex-service-token-do-not-leak";
const RESEARCH: &str = "tenant-a/research";
const OTHER: &str = "tenant-a/other";
const BOB_MEMORY: &str = "tenant-b/memory";
const REVISION: u64 = 7;

type Broker = CortexNamespaceBroker<MemoryStateStore, FakeClock, FakeCortex>;

fn owner(tenant: &str, workspace: &str, run: &str, expires: u64) -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/memory-test",
        tenant,
        workspace,
        run,
    )
    .expect("valid binding")
    .bind_verified_credential(expires)
    .expect("valid expiry")
}

fn binding(
    tenant: &str,
    workspace: &str,
    namespace: &str,
    access: MemoryAccess,
) -> NamespaceBinding {
    NamespaceBinding::new(tenant, workspace, namespace, access).expect("valid binding")
}

fn request(lease: &str, sandbox: &str, operation: MemoryOperation) -> MemoryRequest {
    MemoryRequest::new(REQUEST, lease, sandbox, operation).expect("valid request")
}

fn get(key: &str) -> MemoryOperation {
    MemoryOperation::context_get(key, ContextScope::Persistent).expect("valid get")
}

fn set(key: &str, value: Value) -> MemoryOperation {
    MemoryOperation::context_set(key, value, None, None, ContextScope::Persistent)
        .expect("valid set")
}

/// What one Cortex call was asked to do, as the transport received it.
#[derive(Clone, Debug)]
struct Seen {
    tool: String,
    namespace: String,
    arguments: serde_json::Map<String, Value>,
}

#[derive(Clone, Copy)]
enum Failure {
    Unavailable,
    Rejected,
    OutcomeUnknown,
}

/// A namespace, an optional run, and a key: one Cortex context slot.
type Slot = (String, Option<String>, String);

/// A fake Cortex that isolates data by the namespace it is given, as Cortex
/// does, and holds a service credential the way a real transport would.
#[derive(Default)]
struct FakeCortex {
    data: Mutex<BTreeMap<Slot, (Value, u64)>>,
    seen: Mutex<Vec<Seen>>,
    failure: Mutex<Option<Failure>>,
    reply: Mutex<Option<Vec<u8>>>,
    credential: String,
}

impl FakeCortex {
    fn new() -> Self {
        Self {
            credential: CORTEX_SECRET.to_owned(),
            ..Self::default()
        }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().expect("seen").clone()
    }

    fn fail(&self, failure: Failure) {
        *self.failure.lock().expect("failure") = Some(failure);
    }

    fn reply_with(&self, reply: Vec<u8>) {
        *self.reply.lock().expect("reply") = Some(reply);
    }

    fn answer(&self, call: &CortexCall) -> Value {
        let arguments = call.arguments();
        let namespace = arguments["namespace"]
            .as_str()
            .expect("namespace")
            .to_owned();
        let run = arguments
            .get("run_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let mut data = self.data.lock().expect("data");
        match call.tool() {
            "context_get" => {
                let key = arguments["key"].as_str().expect("key").to_owned();
                match data.get(&(namespace, run, key.clone())) {
                    Some((value, version)) => json!({
                        "schema_version": 1, "key": key, "value": value,
                        "version": version, "exists": true,
                        "updated_at": "2026-11-18T00:00:00Z",
                    }),
                    None => json!({
                        "schema_version": 1, "key": key, "value": null,
                        "version": 0, "exists": false,
                    }),
                }
            }
            "context_set" => {
                let key = arguments["key"].as_str().expect("key").to_owned();
                let slot = (namespace, run, key.clone());
                let previous = data.get(&slot).map_or(0, |(_, version)| *version);
                // Cortex checks only a positive expected version.
                if let Some(expected) = arguments.get("expected_version")
                    && expected.as_i64().is_none_or(|expected| expected > 0)
                    && expected.as_u64() != Some(previous)
                {
                    return json!({"conflict": true});
                }
                data.insert(slot, (arguments["value"].clone(), previous + 1));
                json!({
                    "schema_version": 1, "key": key,
                    "version": previous + 1, "previous_version": previous,
                })
            }
            "context_list" => {
                let prefix = arguments
                    .get("prefix")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let keys: Vec<_> = data
                    .keys()
                    .filter(|(ns, scope, key)| {
                        *ns == namespace && *scope == run && key.starts_with(prefix)
                    })
                    .map(|(_, _, key)| key.clone())
                    .collect();
                json!({"schema_version": 1, "keys": keys, "count": keys.len()})
            }
            other => panic!("unexpected Cortex tool {other}"),
        }
    }
}

impl CortexTransport for FakeCortex {
    fn call(
        &self,
        call: &CortexCall,
        cancellation: &BrokerCancellationToken,
    ) -> Result<Vec<u8>, CortexError> {
        assert!(
            !self.credential.is_empty(),
            "the transport holds the Cortex credential"
        );
        self.seen.lock().expect("seen").push(Seen {
            tool: call.tool().to_owned(),
            namespace: call.namespace().to_owned(),
            arguments: call.arguments().clone(),
        });
        if cancellation.is_cancelled() {
            return Err(CortexError::cancelled());
        }
        match *self.failure.lock().expect("failure") {
            Some(Failure::Unavailable) => return Err(CortexError::unavailable()),
            Some(Failure::Rejected) => return Err(CortexError::rejected()),
            Some(Failure::OutcomeUnknown) => return Err(CortexError::outcome_unknown()),
            None => {}
        }
        if let Some(reply) = self.reply.lock().expect("reply").clone() {
            return Ok(reply);
        }
        let answer = self.answer(call);
        if answer.get("conflict").is_some() {
            return Err(CortexError::conflict());
        }
        Ok(serde_json::to_vec(&answer).expect("encode"))
    }
}

struct Fixture {
    broker: Broker,
    cortex: Arc<FakeCortex>,
    audit: Arc<InMemoryAuditSink>,
    manager: Arc<LeaseManager<MemoryStateStore, FakeClock>>,
    clock: FakeClock,
    alice: AuthorizationContext,
    reader: AuthorizationContext,
    deputy: AuthorizationContext,
    bob: AuthorizationContext,
    unbound: AuthorizationContext,
    namesake: AuthorizationContext,
}

impl Fixture {
    fn new() -> Self {
        let clock = FakeClock::new(NOW_MS);
        let manager =
            Arc::new(LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("manager"));
        let alice = owner("tenant-a", "workspace-a", "run-a", u64::MAX);
        let reader = owner("tenant-a", "workspace-r", "run-r", u64::MAX);
        let deputy = owner("tenant-a", "workspace-d", "run-d", u64::MAX);
        let bob = owner("tenant-b", "workspace-b", "run-b", u64::MAX);
        let unbound = owner("tenant-a", "workspace-u", "run-u", u64::MAX);
        // Another tenant's workspace that shares Alice's workspace name.
        let namesake = owner("tenant-b", "workspace-a", "run-n", u64::MAX);
        for (authorization, lease, sandbox) in [
            (&alice, "lease-a", "sandbox-a"),
            (&reader, "lease-r", "sandbox-r"),
            (&deputy, "lease-d", "sandbox-d"),
            (&bob, "lease-b", "sandbox-b"),
            (&unbound, "lease-u", "sandbox-u"),
            (&namesake, "lease-n", "sandbox-n"),
        ] {
            manager
                .acquire(
                    authorization,
                    &LeaseRequest::new(lease, sandbox, LEASE_MS).expect("lease request"),
                )
                .expect("lease acquisition");
        }
        let bindings = NamespaceBindings::try_new(
            REVISION,
            [
                binding("tenant-a", "workspace-a", RESEARCH, MemoryAccess::ReadWrite),
                binding("tenant-a", "workspace-r", RESEARCH, MemoryAccess::Read),
                binding("tenant-a", "workspace-d", OTHER, MemoryAccess::ReadWrite),
                binding(
                    "tenant-b",
                    "workspace-b",
                    BOB_MEMORY,
                    MemoryAccess::ReadWrite,
                ),
            ],
        )
        .expect("bindings");
        let cortex = Arc::new(FakeCortex::new());
        let audit = Arc::new(InMemoryAuditSink::new());
        let broker =
            CortexNamespaceBroker::new(manager.clone(), bindings, audit.clone(), cortex.clone());
        Self {
            broker,
            cortex,
            audit,
            manager,
            clock,
            alice,
            reader,
            deputy,
            bob,
            unbound,
            namesake,
        }
    }

    fn run(
        &self,
        authorization: &AuthorizationContext,
        request: &MemoryRequest,
    ) -> Result<MemoryResult, MemoryError> {
        self.broker
            .execute(authorization, request, &BrokerCancellationToken::new())
    }

    fn alice(&self, operation: MemoryOperation) -> Result<MemoryResult, MemoryError> {
        self.run(&self.alice, &request("lease-a", "sandbox-a", operation))
    }

    fn events(&self) -> Vec<MemoryAuditEvent> {
        self.audit.events().expect("audit events")
    }

    fn last_denial(&self) -> Option<MemoryDenialReason> {
        self.events()
            .last()
            .and_then(MemoryAuditEvent::denial_reason)
    }
}

fn expect_denied(result: Result<MemoryResult, MemoryError>) {
    let error = result.expect_err("the request must be denied");
    assert_eq!(error.code(), MemoryErrorCode::Denied);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Never);
}

#[test]
fn an_authorized_run_reads_and_writes_only_its_namespace() {
    let fixture = Fixture::new();

    let written = fixture
        .alice(set("plan", json!({"step": 1})))
        .expect("authorized write");
    assert_eq!(
        written,
        MemoryResult::ContextWritten {
            key: "plan".to_owned(),
            version: 1,
            previous_version: 0,
        }
    );
    let read = fixture.alice(get("plan")).expect("authorized read");
    assert_eq!(
        read,
        MemoryResult::ContextValue {
            key: "plan".to_owned(),
            exists: true,
            value: json!({"step": 1}),
            version: 1,
        }
    );
    let listed = fixture
        .alice(
            MemoryOperation::context_list(Some("pl"), None, Some(10), ContextScope::Persistent)
                .expect("valid list"),
        )
        .expect("authorized list");
    assert_eq!(
        listed,
        MemoryResult::ContextKeys {
            keys: vec!["plan".to_owned()],
            next_cursor: None,
        }
    );

    // Another workspace of the same tenant is bound to another namespace, so
    // the same key there is a different, empty slot.
    let elsewhere = fixture
        .run(
            &fixture.deputy,
            &request("lease-d", "sandbox-d", get("plan")),
        )
        .expect("authorized read of its own namespace");
    assert!(matches!(
        elsewhere,
        MemoryResult::ContextValue { exists: false, .. }
    ));

    let seen = fixture.cortex.seen();
    let namespaces: Vec<_> = seen.iter().map(|call| call.namespace.as_str()).collect();
    assert_eq!(namespaces, [RESEARCH, RESEARCH, RESEARCH, OTHER]);
    for call in &seen {
        assert_eq!(call.arguments["namespace"], json!(call.namespace));
    }
    let tools: Vec<_> = seen.iter().map(|call| call.tool.as_str()).collect();
    assert_eq!(
        tools,
        ["context_set", "context_get", "context_list", "context_get"]
    );

    let events = fixture.events();
    assert_eq!(events.len(), 4);
    for event in &events {
        assert_eq!(event.decision(), MemoryAuditDecision::Allowed);
        assert_eq!(event.version(), MEMORY_AUDIT_VERSION);
        assert_eq!(event.mapping_revision(), REVISION);
        assert_eq!(event.request_id(), REQUEST);
    }
    assert_eq!(events[0].namespace(), Some(RESEARCH));
    assert_eq!(events[0].operation(), "context_set");
    assert_eq!(events[0].tenant(), "tenant-a");
    assert_eq!(events[0].workspace(), "workspace-a");
    assert_eq!(events[0].run(), "run-a");
    assert_eq!(events[0].lease_id(), "lease-a");
    assert_eq!(events[3].namespace(), Some(OTHER));
}

#[test]
fn cross_namespace_cross_tenant_and_stale_lease_access_is_rejected_at_the_broker() {
    let fixture = Fixture::new();
    fixture
        .alice(set("plan", json!("secret plan")))
        .expect("seed");
    let seeded = fixture.cortex.seen().len();

    // Cross-tenant: Bob presents Alice's lease. The manager refuses because
    // the lease is not his, whatever the request says.
    expect_denied(fixture.run(&fixture.bob, &request("lease-a", "sandbox-a", get("plan"))));
    assert_eq!(
        fixture.last_denial(),
        Some(MemoryDenialReason::InactiveLease)
    );

    // Same tenant, another workspace: the deputy cannot borrow Alice's lease
    // to reach her namespace either.
    expect_denied(fixture.run(
        &fixture.deputy,
        &request("lease-a", "sandbox-a", get("plan")),
    ));
    assert_eq!(
        fixture.last_denial(),
        Some(MemoryDenialReason::InactiveLease)
    );

    // A workspace with no binding has no memory at all.
    expect_denied(fixture.run(
        &fixture.unbound,
        &request("lease-u", "sandbox-u", get("plan")),
    ));
    assert_eq!(fixture.last_denial(), Some(MemoryDenialReason::NoBinding));

    // Bindings are keyed by tenant and workspace together: another tenant's
    // workspace of the same name, under its own live lease, gets nothing.
    expect_denied(fixture.run(
        &fixture.namesake,
        &request("lease-n", "sandbox-n", get("plan")),
    ));
    assert_eq!(fixture.last_denial(), Some(MemoryDenialReason::NoBinding));

    // A read-only binding can read the shared namespace and never write it.
    let shared = fixture
        .run(
            &fixture.reader,
            &request("lease-r", "sandbox-r", get("plan")),
        )
        .expect("read-only binding reads");
    assert!(matches!(
        shared,
        MemoryResult::ContextValue { exists: true, .. }
    ));
    expect_denied(fixture.run(
        &fixture.reader,
        &request("lease-r", "sandbox-r", set("plan", json!("overwritten"))),
    ));
    assert_eq!(fixture.last_denial(), Some(MemoryDenialReason::ReadOnly));

    // Stale lease: once released, Alice's lease cannot act.
    fixture
        .manager
        .release(
            &fixture.alice,
            &LeaseTarget::new("lease-a", "sandbox-a").expect("target"),
        )
        .expect("release");
    expect_denied(fixture.alice(get("plan")));
    assert_eq!(
        fixture.last_denial(),
        Some(MemoryDenialReason::InactiveLease)
    );

    // Only the reader's one allowed read reached Cortex after the seed.
    let after: Vec<_> = fixture.cortex.seen().split_off(seeded);
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].namespace, RESEARCH);
    assert_eq!(after[0].tool, "context_get");
}

#[test]
fn expired_identity_and_expired_leases_cannot_reach_cortex() {
    let fixture = Fixture::new();
    let expired = owner("tenant-a", "workspace-a", "run-a", NOW_MS);
    expect_denied(fixture.run(&expired, &request("lease-a", "sandbox-a", get("plan"))));
    assert_eq!(
        fixture.last_denial(),
        Some(MemoryDenialReason::ExpiredIdentity)
    );

    fixture.clock.set(NOW_MS + LEASE_MS);
    expect_denied(fixture.alice(get("plan")));
    assert_eq!(
        fixture.last_denial(),
        Some(MemoryDenialReason::InactiveLease)
    );

    assert!(fixture.cortex.seen().is_empty());
    for event in fixture.events() {
        assert_eq!(event.decision(), MemoryAuditDecision::Denied);
        assert_eq!(event.namespace(), None, "a denial names no namespace");
        assert_eq!(event.mapping_revision(), REVISION);
    }
}

#[test]
fn payload_supplied_namespace_identity_and_credentials_are_refused() {
    let valid = json!({
        "request_id": REQUEST,
        "lease_id": "lease-a",
        "sandbox_id": "sandbox-a",
        "operation": "context_get",
        "key": "plan",
        "scope": "persistent",
    });
    let parsed: MemoryRequest = serde_json::from_value(valid.clone()).expect("valid request");
    assert_eq!(parsed.operation(), &get("plan"));

    for field in [
        "namespace",
        "tenant",
        "workspace",
        "run",
        "run_id",
        "credential",
        "token",
        "authorization",
    ] {
        let mut spoofed = valid.clone();
        spoofed[field] = json!(BOB_MEMORY);
        assert!(
            serde_json::from_value::<MemoryRequest>(spoofed).is_err(),
            "a request carrying {field} must be refused"
        );
    }

    // Fields of another operation are refused rather than ignored.
    for (field, value) in [
        ("value", json!("x")),
        ("ttl_seconds", json!(60)),
        ("expected_version", json!(1)),
        ("prefix", json!("p")),
        ("cursor", json!("c")),
        ("limit", json!(5)),
    ] {
        let mut mixed = valid.clone();
        mixed[field] = value;
        assert!(
            serde_json::from_value::<MemoryRequest>(mixed).is_err(),
            "context_get must refuse {field}"
        );
    }
    let mut unknown = valid.clone();
    unknown["operation"] = json!("context_delete");
    assert!(serde_json::from_value::<MemoryRequest>(unknown).is_err());
    let mut unscoped = valid.clone();
    unscoped.as_object_mut().expect("object").remove("scope");
    assert!(serde_json::from_value::<MemoryRequest>(unscoped).is_err());

    // The JSON entry point is bounded before parsing: a valid request padded
    // to the bound parses, and one byte more does not.
    let padded = |length: usize| {
        let mut encoded = serde_json::to_vec(&valid).expect("encode");
        encoded.resize(length, b' ');
        encoded
    };
    MemoryRequest::from_json(&padded(MAX_MEMORY_REQUEST_BYTES)).expect("a request at the bound");
    assert_eq!(
        MemoryRequest::from_json(&padded(MAX_MEMORY_REQUEST_BYTES + 1))
            .expect_err("oversized")
            .code(),
        MemoryErrorCode::InvalidRequest
    );
}

#[test]
fn run_scoped_context_is_bound_to_the_trusted_run() {
    let fixture = Fixture::new();
    fixture
        .alice(
            MemoryOperation::context_set("step", json!(3), Some(60), None, ContextScope::Run)
                .expect("valid set"),
        )
        .expect("run-scoped write");
    fixture.alice(get("step")).expect("persistent read");

    let seen = fixture.cortex.seen();
    assert_eq!(seen[0].arguments["run_id"], json!("run-a"));
    assert_eq!(seen[0].arguments["ttl_seconds"], json!(60));
    assert!(seen[1].arguments.get("run_id").is_none());
    // Persistent and run-scoped context are separate slots.
    assert!(matches!(
        fixture.alice(get("step")).expect("read"),
        MemoryResult::ContextValue { exists: false, .. }
    ));
}

#[test]
fn requests_are_typed_and_bounded() {
    let invalid = |result: Result<MemoryOperation, MemoryError>| {
        assert_eq!(
            result.expect_err("invalid operation").code(),
            MemoryErrorCode::InvalidRequest
        );
    };
    let persistent = ContextScope::Persistent;
    invalid(MemoryOperation::context_get("", persistent));
    invalid(MemoryOperation::context_get(
        &"k".repeat(MAX_CONTEXT_KEY_BYTES + 1),
        persistent,
    ));
    invalid(MemoryOperation::context_get("line\nbreak", persistent));
    MemoryOperation::context_get(&"k".repeat(MAX_CONTEXT_KEY_BYTES), persistent)
        .expect("a key at the limit is valid");

    let big = Value::String("v".repeat(MAX_CONTEXT_VALUE_BYTES));
    invalid(MemoryOperation::context_set(
        "k", big, None, None, persistent,
    ));
    invalid(MemoryOperation::context_set(
        "k",
        Value::Null,
        None,
        None,
        persistent,
    ));
    invalid(MemoryOperation::context_set(
        "k",
        json!(1),
        Some(0),
        None,
        persistent,
    ));
    invalid(MemoryOperation::context_set(
        "k",
        json!(1),
        Some(u32::MAX),
        None,
        persistent,
    ));
    // Cortex treats an expected version of 0 as no condition at all, so a
    // create-only-if-absent write would silently overwrite.
    invalid(MemoryOperation::context_set(
        "k",
        json!(1),
        None,
        Some(0),
        persistent,
    ));
    invalid(MemoryOperation::context_list(
        None,
        None,
        Some(0),
        persistent,
    ));
    invalid(MemoryOperation::context_list(
        None,
        None,
        Some(MAX_CONTEXT_LIST_LIMIT + 1),
        persistent,
    ));
    invalid(MemoryOperation::context_list(
        None,
        Some(&"c".repeat(513)),
        None,
        persistent,
    ));

    for (request_id, lease, sandbox) in [
        ("req_short", "lease-a", "sandbox-a"),
        (REQUEST, "", "sandbox-a"),
        (REQUEST, "lease-a", "sandbox/../b"),
    ] {
        assert_eq!(
            MemoryRequest::new(request_id, lease, sandbox, get("k"))
                .expect_err("invalid target")
                .code(),
            MemoryErrorCode::InvalidRequest
        );
    }
}

#[test]
fn namespace_bindings_are_versioned_strict_and_bounded() {
    let document = |version: u16, revision: u64, bindings: Value| {
        serde_json::to_vec(&json!({
            "version": version,
            "revision": revision,
            "bindings": bindings,
        }))
        .expect("encode")
    };
    let one = json!([{
        "tenant": "tenant-a",
        "workspace": "workspace-a",
        "namespace": RESEARCH,
        "access": "read_write",
    }]);
    let parsed =
        NamespaceBindings::from_json(&document(NAMESPACE_BINDINGS_VERSION, 3, one.clone()))
            .expect("valid bindings");
    assert_eq!(parsed.revision(), 3);
    let found = parsed.lookup("tenant-a", "workspace-a").expect("bound");
    assert_eq!(found.namespace(), RESEARCH);
    assert_eq!(found.access(), MemoryAccess::ReadWrite);
    assert!(parsed.lookup("tenant-b", "workspace-a").is_none());

    let configuration = |result: Result<NamespaceBindings, MemoryError>| {
        assert_eq!(
            result.expect_err("invalid bindings").code(),
            MemoryErrorCode::Configuration
        );
    };
    // Another schema version is refused even when its shape is otherwise valid.
    configuration(NamespaceBindings::from_json(&document(2, 3, one.clone())));
    let mut future = json!({"version": 2, "revision": 3, "bindings": one.clone(), "extra": 1});
    configuration(NamespaceBindings::from_json(
        &serde_json::to_vec(&future).expect("encode"),
    ));
    future["version"] = json!(NAMESPACE_BINDINGS_VERSION);
    configuration(NamespaceBindings::from_json(
        &serde_json::to_vec(&future).expect("encode"),
    ));
    configuration(NamespaceBindings::from_json(&document(1, 0, one)));
    configuration(NamespaceBindings::from_json(b"{\"version\":1} trailing"));

    for namespace in [
        "",
        "../x",
        "a//b",
        "/a",
        "a/",
        "Tenant/A",
        "a b",
        &"n".repeat(129),
    ] {
        assert_eq!(
            NamespaceBinding::new("tenant-a", "workspace-a", namespace, MemoryAccess::Read)
                .expect_err("invalid namespace")
                .code(),
            MemoryErrorCode::Configuration,
            "{namespace:?} must be refused"
        );
    }

    // One binding per workspace.
    configuration(NamespaceBindings::try_new(
        1,
        [
            binding("tenant-a", "workspace-a", RESEARCH, MemoryAccess::Read),
            binding("tenant-a", "workspace-a", OTHER, MemoryAccess::Read),
        ],
    ));
    // A namespace never spans tenants.
    configuration(NamespaceBindings::try_new(
        1,
        [
            binding("tenant-a", "workspace-a", RESEARCH, MemoryAccess::Read),
            binding("tenant-b", "workspace-b", RESEARCH, MemoryAccess::Read),
        ],
    ));
    let too_many = (0..=MAX_NAMESPACE_BINDINGS).map(|index| {
        binding(
            "tenant-a",
            &format!("workspace-{index}"),
            RESEARCH,
            MemoryAccess::Read,
        )
    });
    configuration(NamespaceBindings::try_new(1, too_many));
    NamespaceBindings::try_new(1, []).expect("an empty mapping denies everything");
}

#[test]
fn errors_are_versioned_stable_and_redacted() {
    let fixture = Fixture::new();
    let denials = [
        fixture
            .run(&fixture.bob, &request("lease-a", "sandbox-a", get("plan")))
            .expect_err("cross-tenant"),
        fixture
            .run(
                &fixture.unbound,
                &request("lease-u", "sandbox-u", get("plan")),
            )
            .expect_err("unbound"),
        fixture
            .run(
                &fixture.reader,
                &request("lease-r", "sandbox-r", set("plan", json!(1))),
            )
            .expect_err("read-only"),
    ];
    let expected = json!({
        "version": MEMORY_ERROR_VERSION,
        "code": "denied",
        "message": "memory access is not authorized",
        "retry": "never",
    });
    for denial in &denials {
        // Every denial looks the same from outside; only the audit says why.
        assert_eq!(
            serde_json::to_value(denial.envelope()).expect("envelope"),
            expected
        );
        assert_eq!(format!("{denial:?}"), "MemoryError { redacted: true }");
    }

    let codes = [
        (MemoryErrorCode::InvalidRequest, "invalid_request"),
        (MemoryErrorCode::Denied, "denied"),
        (MemoryErrorCode::AuditUnavailable, "audit_unavailable"),
        (MemoryErrorCode::Configuration, "configuration"),
        (MemoryErrorCode::Cancelled, "cancelled"),
        (MemoryErrorCode::CortexUnavailable, "cortex_unavailable"),
        (MemoryErrorCode::CortexRejected, "cortex_rejected"),
        (MemoryErrorCode::VersionConflict, "version_conflict"),
        (MemoryErrorCode::OutcomeUnknown, "outcome_unknown"),
        (MemoryErrorCode::ResponseRejected, "response_rejected"),
        (MemoryErrorCode::Internal, "internal"),
    ];
    for (code, name) in codes {
        assert_eq!(code.as_str(), name);
    }

    for value in [
        format!("{:?}", fixture.broker),
        format!("{:?}", request("lease-a", "sandbox-a", get("plan"))),
        format!("{:?}", fixture.events()[0]),
    ] {
        assert!(
            !value.contains("plan") && !value.contains(RESEARCH),
            "{value}"
        );
    }
}

struct FailingAudit;

impl MemoryAuditSink for FailingAudit {
    fn record(&self, _event: &MemoryAuditEvent) -> Result<(), MemoryAuditError> {
        Err(MemoryAuditError::unavailable())
    }
}

#[test]
fn an_unavailable_audit_fails_closed_before_cortex() {
    let fixture = Fixture::new();
    let broker = fixture.broker.with_audit(Arc::new(FailingAudit));
    let cancellation = BrokerCancellationToken::new();
    for (authorization, lease, sandbox) in [
        (&fixture.alice, "lease-a", "sandbox-a"),
        (&fixture.unbound, "lease-u", "sandbox-u"),
    ] {
        let error = broker
            .execute(
                authorization,
                &request(lease, sandbox, set("plan", json!(1))),
                &cancellation,
            )
            .expect_err("audit failure");
        assert_eq!(error.code(), MemoryErrorCode::AuditUnavailable);
        assert_eq!(error.retry_safety(), BrokerRetrySafety::Safe);
    }
    assert!(fixture.cortex.seen().is_empty());
}

#[test]
fn cortex_credentials_and_internals_never_leave_the_broker() {
    let fixture = Fixture::new();
    fixture.alice(set("plan", json!(1))).expect("seed");
    // The call the transport receives carries no credential: the transport
    // owns it, and the request type has no field for one.
    for call in fixture.cortex.seen() {
        let encoded = serde_json::to_string(&call.arguments).expect("encode");
        assert!(!encoded.contains(CORTEX_SECRET));
        let mut keys: Vec<_> = call.arguments.keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["key", "namespace", "value"]);
    }

    // Additive reply fields, such as a leaked internal, never reach the
    // caller: results are rebuilt from the fields the broker knows.
    fixture.cortex.reply_with(
        serde_json::to_vec(&json!({
            "schema_version": 1, "key": "plan", "value": 1, "version": 1,
            "exists": true, "debug": format!("postgres://cortex:{CORTEX_SECRET}@db"),
        }))
        .expect("encode"),
    );
    let result = fixture.alice(get("plan")).expect("read");
    let encoded = serde_json::to_string(&result).expect("encode");
    assert!(!encoded.contains(CORTEX_SECRET) && !encoded.contains("debug"));
    assert!(
        !encoded.contains(RESEARCH),
        "results never name the namespace"
    );

    // Cortex's own error text never surfaces: errors are static.
    fixture.cortex.reply_with(Vec::new());
    fixture.cortex.fail(Failure::Rejected);
    let error = fixture.alice(get("plan")).expect_err("rejected");
    assert_eq!(error.code(), MemoryErrorCode::CortexRejected);
    let envelope = serde_json::to_string(&error.envelope()).expect("encode");
    assert!(!envelope.contains(CORTEX_SECRET) && !envelope.contains(RESEARCH));
}

#[test]
fn malformed_or_mismatched_cortex_replies_are_rejected() {
    let fixture = Fixture::new();
    let rejected = |reply: Value, operation: MemoryOperation| {
        fixture
            .cortex
            .reply_with(serde_json::to_vec(&reply).expect("encode"));
        let error = fixture.alice(operation).expect_err("rejected reply");
        assert_eq!(error.code(), MemoryErrorCode::ResponseRejected);
        error
    };
    // Another contract version.
    rejected(
        json!({"schema_version": 2, "key": "plan", "value": 1, "version": 1, "exists": true}),
        get("plan"),
    );
    // An answer about another key.
    rejected(
        json!({"schema_version": 1, "key": "other", "value": 1, "version": 1, "exists": true}),
        get("plan"),
    );
    // A negative version.
    rejected(
        json!({"schema_version": 1, "key": "plan", "value": 1, "version": -1, "exists": true}),
        get("plan"),
    );
    // A listing outside the requested prefix, or longer than requested.
    let list = |limit| {
        MemoryOperation::context_list(Some("pl"), None, Some(limit), ContextScope::Persistent)
            .expect("valid list")
    };
    rejected(
        json!({"schema_version": 1, "keys": ["other"], "count": 1}),
        list(10),
    );
    rejected(
        json!({"schema_version": 1, "keys": ["plan", "plane"], "count": 2}),
        list(1),
    );
    // A write acknowledgement whose version does not advance.
    rejected(
        json!({"schema_version": 1, "key": "plan", "version": 1, "previous_version": 1}),
        set("plan", json!(1)),
    );
    // A malformed write acknowledgement is unsafe to retry: it may have landed.
    let error = rejected(json!({"schema_version": 1}), set("plan", json!(1)));
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Unsafe);
    // Oversized and non-JSON replies. The oversized reply is otherwise valid.
    let mut oversized = serde_json::to_vec(
        &json!({"schema_version": 1, "key": "plan", "value": 1, "version": 1, "exists": true}),
    )
    .expect("encode");
    oversized.resize(MAX_CORTEX_REPLY_BYTES + 1, b' ');
    fixture.cortex.reply_with(oversized);
    assert_eq!(
        fixture.alice(get("plan")).expect_err("oversized").code(),
        MemoryErrorCode::ResponseRejected
    );
    // A value attached to a key that does not exist is dropped.
    fixture.cortex.reply_with(
        serde_json::to_vec(&json!({
            "schema_version": 1, "key": "plan", "value": "stray", "version": 0, "exists": false,
        }))
        .expect("encode"),
    );
    assert_eq!(
        fixture.alice(get("plan")).expect("absent key"),
        MemoryResult::ContextValue {
            key: "plan".to_owned(),
            exists: false,
            value: Value::Null,
            version: 0,
        }
    );
    fixture.cortex.reply_with(b"not json".to_vec());
    let error = fixture.alice(get("plan")).expect_err("not json");
    assert_eq!(error.code(), MemoryErrorCode::ResponseRejected);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Safe);
}

#[test]
fn cancellation_failures_and_retries_are_classified() {
    let fixture = Fixture::new();
    let cancelled = BrokerCancellationToken::new();
    cancelled.cancel();
    let error = fixture
        .broker
        .execute(
            &fixture.alice,
            &request("lease-a", "sandbox-a", set("plan", json!(1))),
            &cancelled,
        )
        .expect_err("cancelled");
    assert_eq!(error.code(), MemoryErrorCode::Cancelled);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Safe);
    assert!(
        fixture.cortex.seen().is_empty(),
        "cancelled before dispatch"
    );

    fixture.cortex.fail(Failure::Unavailable);
    let error = fixture
        .alice(set("plan", json!(1)))
        .expect_err("unavailable");
    assert_eq!(error.code(), MemoryErrorCode::CortexUnavailable);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Safe);

    // An unknown outcome is safe to retry for a read and unsafe for a write.
    fixture.cortex.fail(Failure::OutcomeUnknown);
    let error = fixture
        .alice(set("plan", json!(1)))
        .expect_err("unknown write");
    assert_eq!(error.code(), MemoryErrorCode::OutcomeUnknown);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Unsafe);
    let error = fixture.alice(get("plan")).expect_err("unknown read");
    assert_eq!(error.code(), MemoryErrorCode::OutcomeUnknown);
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Safe);

    fixture.cortex.fail(Failure::Rejected);
    let error = fixture.alice(get("plan")).expect_err("rejected");
    assert_eq!(error.retry_safety(), BrokerRetrySafety::Never);
}

#[test]
fn concurrent_conditional_writes_have_exactly_one_winner() {
    let fixture = Arc::new(Fixture::new());
    fixture.alice(set("plan", json!("v1"))).expect("seed");
    let writers = 8;
    let barrier = Arc::new(Barrier::new(writers));
    let handles: Vec<_> = (0..writers)
        .map(|index| {
            let fixture = fixture.clone();
            let barrier = barrier.clone();
            thread::spawn(move || {
                barrier.wait();
                fixture.alice(
                    MemoryOperation::context_set(
                        "plan",
                        json!(index),
                        None,
                        Some(1),
                        ContextScope::Persistent,
                    )
                    .expect("valid set"),
                )
            })
        })
        .collect();
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().expect("writer"))
        .collect();
    let winners = results.iter().filter(|result| result.is_ok()).count();
    assert_eq!(winners, 1);
    for result in results.iter().filter_map(|result| result.as_ref().err()) {
        assert_eq!(result.code(), MemoryErrorCode::VersionConflict);
        assert_eq!(result.retry_safety(), BrokerRetrySafety::Never);
    }
    let seen = fixture.cortex.seen();
    assert!(
        seen.iter()
            .skip(1)
            .all(|call| call.arguments["expected_version"] == json!(1))
    );
}
