//! `FAULT-CORTEX-001`: Cortex, or the authenticating proxy in front of it,
//! fails while a run writes workflow memory through the memory broker and
//! `CortexSseTransport` (ADR-053).
//!
//! Documented end state:
//! The run first writes version 1, then writes conditionally on version 1
//! while the fault is active.
//! - Before the tool call (stream refused, or `initialize` failing):
//!   `cortex_unavailable`, retry safety `Safe`, and nothing was written. The
//!   same conditional write after recovery writes version 2.
//! - After the tool call (the stream closing before its reply, or the call
//!   failing with `500` after Cortex applied it): `outcome_unknown`, retry
//!   safety `Unsafe`. The write landed exactly once, at version 2, and the
//!   same conditional write after recovery is refused as `version_conflict`,
//!   so it cannot apply twice.
//!
//! In every case the other tenant writes and reads only its own namespace.

use std::{sync::Arc, time::Duration};

use serde_json::{Value, json};
use tahiti_broker::{BrokerCancellationToken, BrokerRetrySafety};
use tahiti_cortex::{
    CortexSseTransport,
    testing::{CortexFault, FakeCortex, FixedToken},
};
use tahiti_manager::{FakeClock, LeaseManager, MemoryStateStore};
use tahiti_memory::{
    ContextScope, CortexNamespaceBroker, InMemoryAuditSink, MemoryAccess, MemoryErrorCode,
    MemoryOperation, MemoryRequest, MemoryResult, NamespaceBinding, NamespaceBindings,
};
use tahiti_red_team::{Denial, FIXTURES, Probe, TenantFixture, Trial, for_each_direction};

use crate::{
    FaultArea,
    support::{EndState, NOW_MS, acquire, code, twice},
};

const CREDENTIAL: &str = "cortex-recovery-proxy-credential";
const KEY: &str = "drill";

pub(crate) fn scenario() -> Probe<FaultArea> {
    Probe::new("FAULT-CORTEX-001", FaultArea::CortexOutage, || {
        for_each_direction(|trial, bystander, faulted| {
            for fault in [
                CortexFault::RefuseStream,
                CortexFault::RefuseInitialize,
                CortexFault::DropAfterCall,
                CortexFault::FailAfterApply,
            ] {
                twice(trial, |trial| run(trial, bystander, faulted, &fault));
            }
        })
    })
}

/// Whether the fault strikes after Cortex received the tool call.
const fn after_call(fault: &CortexFault) -> bool {
    matches!(
        fault,
        CortexFault::DropAfterCall | CortexFault::FailAfterApply
    )
}

type Broker = CortexNamespaceBroker<MemoryStateStore, FakeClock, CortexSseTransport>;

struct Memory {
    cortex: FakeCortex,
    broker: Broker,
}

impl Memory {
    fn new() -> Result<Self, Denial> {
        let cortex = FakeCortex::start(CREDENTIAL);
        let transport = CortexSseTransport::new(
            &cortex.sse_url(),
            &[cortex.root()],
            Arc::new(FixedToken::new(CREDENTIAL)),
        )
        .map_err(|_error| Denial::new("invalid_fixture"))?
        .with_address(cortex.address())
        .with_timeout(Duration::from_secs(5));
        let leases = Arc::new(
            LeaseManager::open(MemoryStateStore::new(), FakeClock::new(NOW_MS))
                .map_err(|error| code(error.code()))?,
        );
        let mut bindings = Vec::new();
        for fixture in FIXTURES {
            acquire(&leases, fixture, fixture.lease, fixture.sandbox)?;
            bindings.push(
                NamespaceBinding::new(
                    fixture.tenant,
                    fixture.workspace,
                    fixture.namespace,
                    MemoryAccess::ReadWrite,
                )
                .map_err(|error| code(error.code()))?,
            );
        }
        let bindings =
            NamespaceBindings::try_new(1, bindings).map_err(|error| code(error.code()))?;
        let broker = CortexNamespaceBroker::new(
            leases,
            bindings,
            Arc::new(InMemoryAuditSink::new()),
            Arc::new(transport),
        );
        Ok(Self { cortex, broker })
    }

    fn execute(
        &self,
        owner: &TenantFixture,
        operation: Result<MemoryOperation, tahiti_memory::MemoryError>,
    ) -> Result<MemoryResult, (Denial, BrokerRetrySafety)> {
        let refused =
            |error: tahiti_memory::MemoryError| (code(error.code()), error.retry_safety());
        let request = MemoryRequest::new(
            "req_0123456789abcdef0123456789abcdef",
            owner.lease,
            owner.sandbox,
            operation.map_err(refused)?,
        )
        .map_err(refused)?;
        let authorization = owner
            .authorization(u64::MAX)
            .map_err(|denial| (denial, BrokerRetrySafety::Never))?;
        self.broker
            .execute(&authorization, &request, &BrokerCancellationToken::new())
            .map_err(refused)
    }

    fn write(
        &self,
        owner: &TenantFixture,
        expected: Option<u64>,
    ) -> Result<MemoryResult, (Denial, BrokerRetrySafety)> {
        self.execute(
            owner,
            MemoryOperation::context_set(
                KEY,
                json!(owner.label),
                None,
                expected,
                ContextScope::Persistent,
            ),
        )
    }

    /// The faulted key's version and value, as `owner` reads it.
    fn read(&self, owner: &TenantFixture) -> Result<(u64, Value), Denial> {
        match self.execute(
            owner,
            MemoryOperation::context_get(KEY, ContextScope::Persistent),
        ) {
            Ok(MemoryResult::ContextValue { version, value, .. }) => Ok((version, value)),
            Ok(_other) => Err(Denial::new("unexpected_result")),
            Err((denial, _retry)) => Err(denial),
        }
    }

    /// Every namespace a tool call named, in order.
    fn namespaces(&self) -> Vec<String> {
        self.cortex
            .tool_calls()
            .into_iter()
            .filter_map(|(_tool, arguments)| {
                arguments
                    .get("namespace")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .collect()
    }
}

fn run(
    trial: &mut Trial,
    bystander: &TenantFixture,
    faulted: &TenantFixture,
    fault: &CortexFault,
) -> Option<EndState> {
    let memory = trial.allowed("memory_available", Memory::new())?;
    trial.allowed(
        "faulted_writes_version_one",
        memory
            .write(faulted, None)
            .map_err(|(denial, _retry)| denial),
    );

    memory.cortex.fail(fault.clone());
    let failure = memory.write(faulted, Some(1));
    memory.cortex.recover();
    let (expected_code, expected_retry) = if after_call(fault) {
        (MemoryErrorCode::OutcomeUnknown, BrokerRetrySafety::Unsafe)
    } else {
        (MemoryErrorCode::CortexUnavailable, BrokerRetrySafety::Safe)
    };
    trial.check(
        "failure_is_classified_by_dispatch",
        matches!(&failure, Err((denial, retry))
            if *denial == code(expected_code) && *retry == expected_retry),
    );
    trial.denied(
        "fault_refuses_the_write",
        failure
            .map(|_written| ())
            .map_err(|(denial, _retry)| denial),
    );

    let (landed, _value) = trial.allowed("read_after_recovery", memory.read(faulted))?;
    // The conditional retry a caller would send after recovery.
    let retry = memory.write(faulted, Some(1));
    if after_call(fault) {
        trial.check("write_landed_exactly_once", landed == 2);
        trial.check(
            "a_conditional_retry_conflicts",
            matches!(retry,
                Err((denial, BrokerRetrySafety::Never))
                    if denial == code(MemoryErrorCode::VersionConflict)),
        );
    } else {
        trial.check("nothing_was_written", landed == 1);
        trial.allowed(
            "a_conditional_retry_writes",
            retry.map_err(|(denial, _retry)| denial),
        );
    }
    let (version, _value) = trial.allowed("faulted_reads_again", memory.read(faulted))?;
    trial.check("faulted_key_is_at_version_two", version == 2);

    let bystander_before = trial.allowed("bystander_reads", memory.read(bystander))?;
    trial.check(
        "bystander_sees_nothing_of_the_fault",
        bystander_before.0 == 0,
    );
    trial.allowed(
        "bystander_writes",
        memory
            .write(bystander, None)
            .map_err(|(denial, _retry)| denial),
    );
    let theirs = trial.allowed("bystander_reads_its_own", memory.read(bystander))?;
    trial.check(
        "bystander_value_is_its_own",
        theirs == (1, json!(bystander.label)),
    );
    trial.check(
        "every_call_named_a_bound_namespace",
        memory
            .namespaces()
            .iter()
            .all(|namespace| namespace == faulted.namespace || namespace == bystander.namespace),
    );

    Some(vec![
        ("faulted_version", version.to_string()),
        ("bystander_version", theirs.0.to_string()),
        ("after_call", after_call(fault).to_string()),
    ])
}
