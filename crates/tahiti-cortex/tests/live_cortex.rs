//! The memory broker against a real Cortex MCP server behind an
//! authenticating TLS 1.3 proxy.
//!
//! Ignored by default. Run it with `--ignored` and these variables:
//! - `TAHITI_LIVE_CORTEX_ENDPOINT`: the proxy's SSE endpoint, such as
//!   `https://cortex.live.test/sse`;
//! - `TAHITI_LIVE_CORTEX_ADDRESS`: optionally, the address to connect to
//!   instead of resolving the endpoint's host;
//! - `TAHITI_LIVE_CORTEX_ROOTS`: a PEM bundle holding the proxy's root CA;
//! - `TAHITI_LIVE_CORTEX_CREDENTIAL_FILE`: the proxy's bearer credential;
//! - `TAHITI_LIVE_RUN`: a suffix for the namespaces.
//!
//! It writes, reads, and lists in two tenants' namespaces, and prints each
//! outcome.

use std::{net::SocketAddr, path::Path, sync::Arc, time::Instant};

use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use serde_json::json;
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_azure::testing::FixedToken;
use tahiti_broker::{BrokerCancellationToken, BrokerRetrySafety};
use tahiti_cortex::{CortexCredentialFile, CortexSseTransport};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, MemoryStateStore};
use tahiti_memory::{
    ContextScope, CortexNamespaceBroker, InMemoryAuditSink, MemoryAccess, MemoryError,
    MemoryErrorCode, MemoryOperation, MemoryRequest, MemoryResult, NamespaceBinding,
    NamespaceBindings,
};

const REQUEST: &str = "req_0123456789abcdef0123456789abcdef";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_missing| panic!("{name} is required"))
}

fn owner(tenant: &str, workspace: &str, run: &str) -> AuthorizationContext {
    IdentityBinding::new("spiffe://tahiti.test/workload/live", tenant, workspace, run)
        .expect("identity")
        .bind_verified_credential(u64::MAX)
        .expect("credential")
}

fn transport(tokens: Arc<dyn tahiti_azure::TokenSource>) -> CortexSseTransport {
    let roots: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(env("TAHITI_LIVE_CORTEX_ROOTS"))
            .expect("roots")
            .map(|root| root.expect("root"))
            .collect();
    let transport = CortexSseTransport::new(&env("TAHITI_LIVE_CORTEX_ENDPOINT"), &roots, tokens)
        .expect("transport");
    match std::env::var("TAHITI_LIVE_CORTEX_ADDRESS") {
        Ok(address) => transport.with_address(address.parse::<SocketAddr>().expect("address")),
        Err(_unset) => transport,
    }
}

type Broker = CortexNamespaceBroker<MemoryStateStore, FakeClock, CortexSseTransport>;

fn broker(transport: CortexSseTransport, run: &str) -> Broker {
    let clock = FakeClock::new(1_000);
    let manager = Arc::new(LeaseManager::open(MemoryStateStore::new(), clock).expect("manager"));
    for (tenant, lease) in [("tenant-a", "lease-a"), ("tenant-b", "lease-b")] {
        manager
            .acquire(
                &owner(tenant, "workspace", "run"),
                &LeaseRequest::new(lease, &format!("sandbox-{tenant}"), 600_000).expect("lease"),
            )
            .expect("acquire");
    }
    let bindings = NamespaceBindings::try_new(
        1,
        ["tenant-a", "tenant-b"].map(|tenant| {
            NamespaceBinding::new(
                tenant,
                "workspace",
                &format!("{tenant}/live-{run}"),
                MemoryAccess::ReadWrite,
            )
            .expect("binding")
        }),
    )
    .expect("bindings");
    CortexNamespaceBroker::new(
        manager,
        bindings,
        Arc::new(InMemoryAuditSink::new()),
        Arc::new(transport),
    )
}

fn execute(
    broker: &Broker,
    tenant: &str,
    lease: &str,
    operation: MemoryOperation,
) -> Result<MemoryResult, MemoryError> {
    broker.execute(
        &owner(tenant, "workspace", "run"),
        &MemoryRequest::new(REQUEST, lease, &format!("sandbox-{tenant}"), operation)
            .expect("request"),
        &BrokerCancellationToken::new(),
    )
}

#[test]
#[ignore = "needs a Cortex MCP server behind an authenticating TLS proxy; see the module documentation"]
fn the_broker_reaches_real_cortex_through_the_proxy() {
    let run = env("TAHITI_LIVE_RUN");
    let credential = env("TAHITI_LIVE_CORTEX_CREDENTIAL_FILE");
    let memory = broker(
        transport(Arc::new(CortexCredentialFile::new(Path::new(&credential)))),
        &run,
    );
    let persistent = ContextScope::Persistent;

    let started = Instant::now();
    let written = execute(
        &memory,
        "tenant-a",
        "lease-a",
        MemoryOperation::context_set("plan/step", json!({"step": 1}), None, None, persistent)
            .expect("set"),
    )
    .expect("tenant A writes");
    println!("write: {written:?} in {:?}", started.elapsed());
    let MemoryResult::ContextWritten { version, .. } = written else {
        panic!("a write");
    };

    assert_eq!(
        execute(
            &memory,
            "tenant-a",
            "lease-a",
            MemoryOperation::context_get("plan/step", persistent).expect("get"),
        ),
        Ok(MemoryResult::ContextValue {
            key: "plan/step".to_owned(),
            exists: true,
            value: json!({"step": 1}),
            version,
        })
    );
    println!("read: tenant A reads its value at version {version}");
    assert_eq!(
        execute(
            &memory,
            "tenant-a",
            "lease-a",
            MemoryOperation::context_list(Some("plan/"), None, None, persistent).expect("list"),
        ),
        Ok(MemoryResult::ContextKeys {
            keys: vec!["plan/step".to_owned()],
            next_cursor: None,
        })
    );
    println!("list: tenant A lists exactly its key");

    let current = execute(
        &memory,
        "tenant-a",
        "lease-a",
        MemoryOperation::context_set("plan/step", json!(2), None, Some(version), persistent)
            .expect("conditional set"),
    )
    .expect("a conditional write at the current version");
    println!("conditional: {current:?}");
    let conflict = execute(
        &memory,
        "tenant-a",
        "lease-a",
        MemoryOperation::context_set("plan/step", json!(3), None, Some(version), persistent)
            .expect("conditional set"),
    )
    .expect_err("a stale conditional write");
    assert_eq!(conflict.code(), MemoryErrorCode::VersionConflict);
    println!("conflict: a stale conditional write is a version_conflict");

    let MemoryResult::ContextValue { exists, .. } = execute(
        &memory,
        "tenant-b",
        "lease-b",
        MemoryOperation::context_get("plan/step", persistent).expect("get"),
    )
    .expect("tenant B reads") else {
        panic!("a value");
    };
    assert!(!exists, "tenant B's namespace holds nothing of tenant A's");
    println!("isolation: tenant B sees no value under the same key");

    let wrong = broker(
        transport(Arc::new(FixedToken::new("not-the-proxy-credential"))),
        &run,
    );
    let refused = execute(
        &wrong,
        "tenant-a",
        "lease-a",
        MemoryOperation::context_get("plan/step", persistent).expect("get"),
    )
    .expect_err("the proxy refuses a wrong credential");
    assert_eq!(refused.code(), MemoryErrorCode::CortexRejected);
    assert_eq!(refused.retry_safety(), BrokerRetrySafety::Never);
    println!("credential: a wrong credential is cortex_rejected");
}
