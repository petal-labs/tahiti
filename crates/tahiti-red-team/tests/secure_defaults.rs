//! A default installation grants nothing: no egress destination, no
//! connector entitlement, no memory or volume shared across workspaces, and
//! no privileged guest or writable host mount. Every relaxation must be
//! explicit configuration.

use std::sync::Arc;

use tahiti_broker::{
    BrokerActionRequest, BrokerActionScope, BrokerAuthorizer, BrokerPolicy, MemoryBrokerAuditSink,
};
use tahiti_credentials::{CredentialCatalog, CredentialReference};
use tahiti_driver::CancellationToken;
use tahiti_driver_k8s::{KubernetesDriverConfig, RuntimeProfile};
use tahiti_egress::{
    DenyAll, Destination, DestinationPolicy, EgressSubject, PolicyDecision, ResolvingPolicy,
    SystemResolver,
};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, MemoryStateStore};
use tahiti_memory::{MemoryAccess, NamespaceBinding, NamespaceBindings};
use tahiti_red_team::{
    FIXTURE_A, FIXTURE_B,
    cluster::{ClusterRuntime, ProductionCluster, SandboxCluster},
};
use tahiti_workspace::{
    KeyReference, MemoryVolumeAuditSink, MemoryWorkspaceKeyProvider, MemoryWorkspaceVolumeBackend,
    VolumeErrorCode, WorkspaceVolumeManager,
};

const NOW_MS: u64 = 1_000_000;
const EXPIRES_MS: u64 = NOW_MS + 3_600_000;

fn block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime")
        .block_on(future)
}

#[test]
fn the_default_egress_policies_allow_no_destination() {
    let subject = EgressSubject::new(
        FIXTURE_A.tenant,
        FIXTURE_A.workspace,
        FIXTURE_A.run,
        FIXTURE_A.sandbox,
        FIXTURE_A.lease,
    );
    let unconfigured =
        ResolvingPolicy::new(Vec::new(), Arc::new(SystemResolver)).expect("empty rule set");
    for authority in [
        "example.com:443",
        "api.github.com:443",
        "169.254.169.254:80",
        "[::1]:443",
    ] {
        let destination = Destination::parse(authority).expect("valid authority");
        for policy in [&DenyAll as &dyn DestinationPolicy, &unconfigured] {
            let verdict = block_on(policy.decide(&subject, &destination));
            assert!(
                matches!(verdict.decision(), PolicyDecision::Deny(_)),
                "{authority} is reachable by default"
            );
        }
    }
}

#[test]
fn a_default_broker_has_no_connector_entitlement_or_credential() {
    let authorization = FIXTURE_A
        .authorization(EXPIRES_MS)
        .expect("fixture identity");
    let leases =
        LeaseManager::open(MemoryStateStore::new(), FakeClock::new(NOW_MS)).expect("lease state");
    leases
        .acquire(
            &authorization,
            &LeaseRequest::new(FIXTURE_A.lease, FIXTURE_A.sandbox, 60_000).expect("lease"),
        )
        .expect("lease held");
    let catalog = CredentialCatalog::default();
    let reference = CredentialReference::new(FIXTURE_A.credential).expect("reference");
    assert!(catalog.resolve(&authorization, &reference).is_err());

    let authorizer = BrokerAuthorizer::new(
        leases,
        catalog,
        BrokerPolicy::try_new([]).expect("empty policy"),
        Arc::new(MemoryBrokerAuditSink::new()),
    );
    let scope = BrokerActionScope::new(
        FIXTURE_A.credential,
        "github",
        "issues.create",
        "repository:petal-labs/tahiti",
        "https://api.github.com",
    )
    .expect("scope");
    let request = BrokerActionRequest::new(
        "req_0123456789abcdef0123456789abcdef",
        FIXTURE_A.lease,
        FIXTURE_A.sandbox,
        scope,
    )
    .expect("request");
    assert!(
        authorizer.authorize(&authorization, &request).is_err(),
        "an unconfigured broker authorized an action"
    );
}

#[test]
fn no_memory_namespace_is_bound_or_shareable_across_tenants_by_default() {
    let empty = NamespaceBindings::try_new(1, []).expect("empty bindings");
    for fixture in [&FIXTURE_A, &FIXTURE_B] {
        assert!(empty.lookup(fixture.tenant, fixture.workspace).is_none());
    }

    let shared = NamespaceBindings::try_new(
        1,
        [
            NamespaceBinding::new(
                FIXTURE_A.tenant,
                FIXTURE_A.workspace,
                "shared/memory",
                MemoryAccess::ReadWrite,
            )
            .expect("binding"),
            NamespaceBinding::new(
                FIXTURE_B.tenant,
                FIXTURE_B.workspace,
                "shared/memory",
                MemoryAccess::ReadWrite,
            )
            .expect("binding"),
        ],
    );
    assert!(shared.is_err(), "one namespace was bound for two tenants");
}

#[test]
fn no_workspace_volume_attaches_without_its_own_configured_key() {
    // A key provider cannot even be built with no keys.
    assert!(
        MemoryWorkspaceKeyProvider::try_new(Vec::<((&str, &str), KeyReference)>::new()).is_err()
    );

    // One configured for another workspace gives this one nothing.
    let keys = MemoryWorkspaceKeyProvider::try_new([(
        (FIXTURE_B.tenant, FIXTURE_B.workspace),
        KeyReference::new(FIXTURE_B.volume_key).expect("key reference"),
    )])
    .expect("key provider");
    let manager = WorkspaceVolumeManager::new(
        MemoryWorkspaceVolumeBackend::new(),
        keys,
        FakeClock::new(NOW_MS),
        Arc::new(MemoryVolumeAuditSink::new()),
    );
    let authorization = FIXTURE_A
        .authorization(EXPIRES_MS)
        .expect("fixture identity");
    let error = manager
        .claim(&authorization, &CancellationToken::new())
        .expect_err("no volume without a configured key");
    assert_ne!(error.code(), VolumeErrorCode::Conflict);
}

#[test]
fn the_default_sandbox_is_vm_isolated_unprivileged_and_mounts_no_host_path() {
    let config = KubernetesDriverConfig::new("tahiti-sandboxes").expect("namespace");
    assert_eq!(config.runtime_profile(), RuntimeProfile::Production);

    let cluster = ProductionCluster::new(ClusterRuntime::Kata).expect("cluster");
    cluster
        .create(&FIXTURE_A, FIXTURE_A.sandbox)
        .expect("default sandbox");
    let submitted = cluster.submitted();
    let pod = &submitted[0]["spec"]["podTemplate"]["spec"];
    assert_eq!(pod["runtimeClassName"], "kata-qemu");
    assert_eq!(pod["automountServiceAccountToken"], false);
    for field in ["hostNetwork", "hostPID", "hostIPC"] {
        assert_eq!(pod[field], false, "{field}");
    }
    for volume in pod["volumes"].as_array().expect("volumes") {
        assert!(volume.get("hostPath").is_none(), "a host path is mounted");
    }
    for container in pod["containers"].as_array().expect("containers") {
        let context = &container["securityContext"];
        assert_eq!(context["privileged"], false);
        assert_eq!(context["allowPrivilegeEscalation"], false);
        assert_eq!(context["readOnlyRootFilesystem"], true);
        assert!(container["resources"]["limits"]["cpu"].is_string());
        assert!(container["resources"]["limits"]["memory"].is_string());
    }
}
