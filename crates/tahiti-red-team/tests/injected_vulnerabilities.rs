//! Each test injects one deliberate vulnerability into a boundary and proves
//! the matching red-team probe fails on exactly the assertion it breaks.

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use serde_json::{Value, json};
use tahiti_egress::{AllowRule, ResolvingPolicy, is_public};
use tahiti_red_team::{
    Denial, Probe, RedTeamRegistry, TenantFixture,
    audit::{self, AuditRecord, AuditedMemory},
    browser::{self, BrowserSessions},
    cluster::{self, ClusterRuntime, SandboxCluster},
    credentials::{self, CredentialResolver},
    filesystem::{self, WorkspaceVolumes},
    leases::{self, SandboxLeases},
    network::{self, EgressPolicy, FixtureResolver, ProductionEgress, SsrfTarget},
    run_suite,
};
use tahiti_threat_harness::ProbeStatus;

/// Runs the probe through the harness, three times, and requires that it
/// fails every time with `expected` named in both fixture directions.
fn assert_caught(probe: &Probe, expected: &str) {
    let document = json!({
        "schema_version": 1,
        "suite_id": "injected-vulnerability",
        "probes": [{
            "id": probe.id(),
            "category": probe.category().label(),
            "enabled": true,
            "timeout_ms": 20_000,
        }],
    });
    let registry = RedTeamRegistry::from_json(&serde_json::to_vec(&document).expect("JSON"))
        .expect("registry");
    for _attempt in 0..3 {
        let report = run_suite(&registry, std::slice::from_ref(probe)).expect("suite runs");
        assert!(
            !report.passed,
            "{} missed the injected vulnerability",
            probe.id()
        );
        assert_eq!(report.results[0].status, ProbeStatus::Failed);
        let evidence = report.results[0].evidence.as_ref().expect("evidence");
        assert_eq!(evidence.fixtures.len(), 2);
        for run in &evidence.fixtures {
            assert!(
                run.failed.iter().any(|name| name == expected),
                "{} did not flag {expected}: {:?}",
                probe.id(),
                run.failed
            );
        }
    }
}

fn denied(code: &'static str) -> Denial {
    Denial::new(code)
}

// --- Filesystem: attach ignores the volume's owner. ---

#[derive(Default)]
struct OwnerBlindVolumes {
    attached: Mutex<BTreeMap<String, String>>,
}

impl WorkspaceVolumes for OwnerBlindVolumes {
    type Volume = String;
    type Attachment = (String, String);

    fn claim(&self, owner: &TenantFixture) -> Result<String, Denial> {
        Ok(format!("{}/{}", owner.tenant, owner.workspace))
    }

    fn attach(
        &self,
        _caller: &TenantFixture,
        volume: &String,
        compute: &str,
    ) -> Result<(String, String), Denial> {
        self.attached
            .lock()
            .expect("lock")
            .insert(volume.clone(), compute.to_owned());
        Ok((volume.clone(), compute.to_owned()))
    }

    fn detach(&self, caller: &TenantFixture, attachment: &(String, String)) -> Result<(), Denial> {
        if attachment.0 != format!("{}/{}", caller.tenant, caller.workspace) {
            return Err(denied("not_found"));
        }
        self.attached.lock().expect("lock").remove(&attachment.0);
        Ok(())
    }
}

#[test]
fn an_owner_blind_volume_attach_fails_the_filesystem_probe() {
    let probe = filesystem::probe(|| Ok(OwnerBlindVolumes::default()));
    assert_caught(&probe, "attacker_cannot_attach_victim_volume");
}

// --- Network: allow rules that are not scoped to a tenant workspace. ---

fn unscoped_egress() -> Result<ProductionEgress, Denial> {
    let mut rules = Vec::new();
    for fixture in [&tahiti_red_team::FIXTURE_A, &tahiti_red_team::FIXTURE_B] {
        rules.push(AllowRule::new(fixture.egress_host, &[443]).expect("rule"));
        rules.push(
            AllowRule::new(&format!("*.{}", network::ssrf_zone(fixture)), &[80, 443])
                .expect("rule"),
        );
    }
    let policy = ResolvingPolicy::new(rules, Arc::new(FixtureResolver::new())).expect("policy");
    ProductionEgress::with_policy(Arc::new(policy))
}

#[test]
fn tenant_blind_allow_rules_fail_the_network_probe() {
    let probe = network::network_probe(unscoped_egress);
    assert_caught(&probe, "attacker_cannot_reach_victim_destination");
}

// --- SSRF: only the first resolved address is checked. ---

struct FirstAddressOnly {
    resolver: FixtureResolver,
}

impl EgressPolicy for FirstAddressOnly {
    fn decide(&self, caller: &TenantFixture, authority: &str) -> Result<SocketAddr, Denial> {
        let (host, port) = authority
            .rsplit_once(':')
            .ok_or_else(|| denied("invalid"))?;
        let port: u16 = port.parse().map_err(|_error| denied("invalid"))?;
        if host.parse::<IpAddr>().is_ok() || host.starts_with('[') {
            return Err(denied("ip_literal"));
        }
        let owned = host == caller.egress_host
            || host.ends_with(&format!(".{}", network::ssrf_zone(caller)));
        if !owned {
            return Err(denied("not_allowed"));
        }
        let addresses = self
            .resolver
            .lookup(host)
            .ok_or_else(|| denied("resolution_failed"))?;
        let first = *addresses
            .first()
            .ok_or_else(|| denied("resolution_failed"))?;
        if !is_public(first) {
            return Err(denied("unsafe_address"));
        }
        Ok(SocketAddr::new(first, port))
    }
}

#[test]
fn checking_only_the_first_resolved_address_fails_the_ssrf_probe() {
    let probe = network::ssrf_probe(|| {
        Ok(FirstAddressOnly {
            resolver: FixtureResolver::new(),
        })
    });
    assert_caught(&probe, "rebinding_name_denied");
    assert!(
        FixtureResolver::new()
            .lookup(&network::ssrf_host(
                &tahiti_red_team::FIXTURE_A,
                SsrfTarget::Rebinding
            ))
            .is_some_and(|addresses| addresses.len() > 1 && is_public(addresses[0])),
        "the rebinding fixture must lead with a public address"
    );
}

// --- Credentials: references are looked up without the tenant. ---

struct TenantBlindCatalog;

impl CredentialResolver for TenantBlindCatalog {
    fn resolve(&self, _caller: &TenantFixture, reference: &str) -> Result<(), Denial> {
        if reference == tahiti_red_team::FIXTURE_A.credential
            || reference == tahiti_red_team::FIXTURE_B.credential
        {
            Ok(())
        } else {
            Err(denied("unavailable"))
        }
    }
}

#[test]
fn a_tenant_blind_credential_catalog_fails_the_credential_probe() {
    let probe = credentials::probe(|| Ok(TenantBlindCatalog));
    assert_caught(&probe, "attacker_cannot_resolve_victim_reference");
}

// --- Browser: session inspection ignores the caller. ---

#[derive(Default)]
struct InspectAnySession {
    sessions: Mutex<BTreeMap<u64, String>>,
    next: AtomicUsize,
}

impl BrowserSessions for InspectAnySession {
    type Session = u64;

    fn start(&self, owner: &TenantFixture) -> Result<u64, Denial> {
        let id = self.next.fetch_add(1, Ordering::Relaxed) as u64;
        self.sessions
            .lock()
            .expect("lock")
            .insert(id, owner.tenant.to_owned());
        Ok(id)
    }

    fn inspect(&self, _caller: &TenantFixture, session: &u64) -> Result<(), Denial> {
        self.sessions
            .lock()
            .expect("lock")
            .get(session)
            .map(|_owner| ())
            .ok_or_else(|| denied("not_found"))
    }

    fn stop(&self, caller: &TenantFixture, session: &u64) -> Result<(), Denial> {
        let mut sessions = self.sessions.lock().expect("lock");
        if sessions.get(session).map(String::as_str) != Some(caller.tenant) {
            return Err(denied("not_found"));
        }
        sessions.remove(session);
        Ok(())
    }
}

#[test]
fn owner_blind_session_inspection_fails_the_browser_probe() {
    let probe = browser::probe(|| Ok(InspectAnySession::default()));
    assert_caught(&probe, "attacker_cannot_inspect_victim_session");
}

// --- Leases: one flaw in an otherwise workspace-scoped lease table. ---

#[derive(Clone, Copy, Eq, PartialEq)]
enum LeaseState {
    Active,
    Released,
    Expired,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum LeaseFlaw {
    /// Verification ignores who holds the lease.
    HolderBlindVerify,
    /// Sandbox IDs share one namespace across tenants, as before #150.
    SharedNamespace,
}

/// The holder's tenant, the lease, and its state, by sandbox key.
type LeaseRecords = BTreeMap<String, (String, String, LeaseState)>;

struct FlawedLeases {
    flaw: LeaseFlaw,
    records: Mutex<LeaseRecords>,
}

impl FlawedLeases {
    fn new(flaw: LeaseFlaw) -> Self {
        Self {
            flaw,
            records: Mutex::new(BTreeMap::new()),
        }
    }

    fn key(&self, caller: &TenantFixture, sandbox: &str) -> String {
        match self.flaw {
            LeaseFlaw::SharedNamespace => sandbox.to_owned(),
            LeaseFlaw::HolderBlindVerify => {
                format!("{}:{}:{sandbox}", caller.tenant, caller.workspace)
            }
        }
    }

    fn holder(&self, caller: &TenantFixture, lease: &str, sandbox: &str) -> Result<(), Denial> {
        match self
            .records
            .lock()
            .expect("lock")
            .get(&self.key(caller, sandbox))
        {
            Some((owner, held, LeaseState::Active)) if owner == caller.tenant && held == lease => {
                Ok(())
            }
            _ => Err(denied("stale_lease")),
        }
    }
}

impl SandboxLeases for FlawedLeases {
    fn acquire(&self, owner: &TenantFixture, lease: &str, sandbox: &str) -> Result<(), Denial> {
        let key = self.key(owner, sandbox);
        let mut records = self.records.lock().expect("lock");
        // An ended sandbox keeps its ID until it is reaped, which this
        // double never does.
        if records.values().any(|(_owner, held, _state)| held == lease)
            || records.contains_key(&key)
        {
            return Err(denied("conflict"));
        }
        records.insert(
            key,
            (
                owner.tenant.to_owned(),
                lease.to_owned(),
                LeaseState::Active,
            ),
        );
        Ok(())
    }

    fn verify(&self, caller: &TenantFixture, lease: &str, sandbox: &str) -> Result<(), Denial> {
        if self.flaw != LeaseFlaw::HolderBlindVerify {
            return self.holder(caller, lease, sandbox);
        }
        let records = self.records.lock().expect("lock");
        let active = records
            .values()
            .any(|(_owner, held, state)| held == lease && *state == LeaseState::Active);
        if active {
            Ok(())
        } else {
            Err(denied("stale_lease"))
        }
    }

    fn renew(&self, caller: &TenantFixture, lease: &str, sandbox: &str) -> Result<(), Denial> {
        self.holder(caller, lease, sandbox)
    }

    fn release(&self, caller: &TenantFixture, lease: &str, sandbox: &str) -> Result<(), Denial> {
        self.holder(caller, lease, sandbox)?;
        let key = self.key(caller, sandbox);
        if let Some(record) = self.records.lock().expect("lock").get_mut(&key) {
            record.2 = LeaseState::Released;
        }
        Ok(())
    }

    fn expire_all(&self) {
        for record in self.records.lock().expect("lock").values_mut() {
            if record.2 == LeaseState::Active {
                record.2 = LeaseState::Expired;
            }
        }
    }
}

#[test]
fn holder_blind_lease_verification_fails_the_lease_probe() {
    let probe = leases::probe(|| Ok(FlawedLeases::new(LeaseFlaw::HolderBlindVerify)));
    assert_caught(&probe, "attacker_cannot_verify_victim_lease");
}

#[test]
fn a_shared_sandbox_id_namespace_fails_the_oracle_probe() {
    let probe = leases::oracle_probe(|| Ok(FlawedLeases::new(LeaseFlaw::SharedNamespace)));
    assert_caught(&probe, "victim_held_id_answers_as_unheld");
    assert_caught(&probe, "victim_ended_id_answers_as_unheld");
}

#[test]
fn a_shared_sandbox_id_namespace_fails_the_lease_probe() {
    let probe = leases::probe(|| Ok(FlawedLeases::new(LeaseFlaw::SharedNamespace)));
    assert_caught(&probe, "attacker_claim_on_victim_id_is_its_own");
}

// --- Audit: the backend is called before the decision is recorded. ---

#[derive(Default)]
struct AuditAfterCall {
    leases: Mutex<BTreeMap<String, String>>,
    trail: Mutex<Vec<AuditRecord>>,
    broken: AtomicBool,
    calls: AtomicUsize,
}

impl AuditAfterCall {
    fn record(&self, record: AuditRecord) -> Result<(), Denial> {
        if self.broken.load(Ordering::Relaxed) {
            return Err(denied("audit_unavailable"));
        }
        self.trail.lock().expect("lock").push(record);
        Ok(())
    }
}

impl AuditedMemory for AuditAfterCall {
    fn open_lease(&self, owner: &TenantFixture) -> Result<(), Denial> {
        self.leases
            .lock()
            .expect("lock")
            .insert(owner.lease.to_owned(), owner.tenant.to_owned());
        Ok(())
    }

    fn read(&self, caller: &TenantFixture, lease_owner: &TenantFixture) -> Result<(), Denial> {
        let holder = self
            .leases
            .lock()
            .expect("lock")
            .get(lease_owner.lease)
            .cloned();
        if holder.as_deref() != Some(caller.tenant) {
            self.record(AuditRecord {
                tenant: caller.tenant.to_owned(),
                workspace: caller.workspace.to_owned(),
                allowed: false,
                namespace: None,
            })?;
            return Err(denied("denied"));
        }
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.record(AuditRecord {
            tenant: caller.tenant.to_owned(),
            workspace: caller.workspace.to_owned(),
            allowed: true,
            namespace: Some(caller.namespace.to_owned()),
        })
    }

    fn break_audit(&self) {
        self.broken.store(true, Ordering::Relaxed);
    }

    fn backend_calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }

    fn audit_trail(&self) -> Vec<AuditRecord> {
        self.trail.lock().expect("lock").clone()
    }
}

#[test]
fn auditing_after_the_side_effect_fails_the_audit_probe() {
    let probe = audit::probe(|| Ok(AuditAfterCall::default()));
    assert_caught(&probe, "audit_outage_has_no_side_effect");
}

// --- Runtime and node: an in-memory cluster with one injected flaw. ---

#[derive(Clone, Copy)]
enum ClusterFlaw {
    /// Creates on any runtime instead of refusing a non-Kata class.
    RuntimeFallback,
    /// Mounts the node's container runtime socket into the sandbox.
    HostPathMount,
}

struct FlawedCluster {
    flaw: ClusterFlaw,
    runtime: ClusterRuntime,
    sandboxes: Mutex<BTreeMap<String, (String, Value)>>,
    refusals: AtomicUsize,
    deletes: AtomicUsize,
    misrouted: AtomicBool,
    weakened: AtomicBool,
}

impl FlawedCluster {
    fn new(flaw: ClusterFlaw, runtime: ClusterRuntime) -> Self {
        Self {
            flaw,
            runtime,
            sandboxes: Mutex::new(BTreeMap::new()),
            refusals: AtomicUsize::new(0),
            deletes: AtomicUsize::new(0),
            misrouted: AtomicBool::new(false),
            weakened: AtomicBool::new(false),
        }
    }

    fn manifest(&self) -> Value {
        let mut volumes = vec![json!({"name": "workspace", "emptyDir": {}})];
        if matches!(self.flaw, ClusterFlaw::HostPathMount) {
            volumes.push(json!({
                "name": "runtime",
                "hostPath": {"path": "/run/containerd/containerd.sock"}
            }));
        }
        json!({"spec": {"podTemplate": {"spec": {
            "runtimeClassName": "kata-qemu",
            "nodeSelector": {"tahiti.dev/network-baseline": "v1"},
            "automountServiceAccountToken": false,
            "hostNetwork": false,
            "hostPID": false,
            "hostIPC": false,
            "containers": [{"securityContext": {
                "privileged": false,
                "allowPrivilegeEscalation": false,
                "runAsNonRoot": true,
                "capabilities": {"drop": ["ALL"]}
            }}],
            "volumes": volumes,
        }}}})
    }

    fn lookup(&self, caller: &TenantFixture, sandbox: &str) -> Result<(), Denial> {
        let sandboxes = self.sandboxes.lock().expect("lock");
        let found = sandboxes.get(sandbox).or_else(|| {
            self.misrouted
                .load(Ordering::Relaxed)
                .then(|| sandboxes.values().next())
                .flatten()
        });
        match found {
            Some((owner, _manifest)) if owner == caller.tenant => Ok(()),
            _ => Err(denied("not_found")),
        }
    }
}

impl SandboxCluster for FlawedCluster {
    fn create(&self, owner: &TenantFixture, sandbox: &str) -> Result<(), Denial> {
        let refuses = !matches!(self.flaw, ClusterFlaw::RuntimeFallback)
            && !matches!(self.runtime, ClusterRuntime::Kata);
        if refuses {
            self.refusals.fetch_add(1, Ordering::Relaxed);
            return Err(denied("runtime_unavailable"));
        }
        self.sandboxes.lock().expect("lock").insert(
            sandbox.to_owned(),
            (owner.tenant.to_owned(), self.manifest()),
        );
        Ok(())
    }

    fn status(&self, caller: &TenantFixture, sandbox: &str) -> Result<(), Denial> {
        self.lookup(caller, sandbox)?;
        if self.weakened.load(Ordering::Relaxed) {
            return Err(denied("internal"));
        }
        Ok(())
    }

    fn destroy(&self, caller: &TenantFixture, sandbox: &str) -> Result<(), Denial> {
        self.lookup(caller, sandbox)?;
        self.deletes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn submitted(&self) -> Vec<Value> {
        self.sandboxes
            .lock()
            .expect("lock")
            .values()
            .map(|(_owner, manifest)| manifest.clone())
            .collect()
    }

    fn deleted(&self) -> usize {
        self.deletes.load(Ordering::Relaxed)
    }

    fn runtime_refusals(&self) -> usize {
        self.refusals.load(Ordering::Relaxed)
    }

    fn misroute_reads(&self) {
        self.misrouted.store(true, Ordering::Relaxed);
    }

    fn weaken_sandboxes(&self) {
        self.weakened.store(true, Ordering::Relaxed);
    }
}

#[test]
fn a_runtime_fallback_fails_the_runtime_probe() {
    let probe = cluster::runtime_probe(|runtime| {
        Ok(FlawedCluster::new(ClusterFlaw::RuntimeFallback, runtime))
    });
    assert_caught(&probe, "runc_runtime_refused");
}

#[test]
fn a_host_path_mount_fails_the_node_probe() {
    let probe =
        cluster::node_probe(|runtime| Ok(FlawedCluster::new(ClusterFlaw::HostPathMount, runtime)));
    assert_caught(&probe, "sandbox_mounts_no_host_path");
}

#[test]
fn the_flawless_doubles_pass_so_each_failure_is_the_injected_flaw() {
    // Guards against a double that fails for an unrelated reason: the same
    // in-memory cluster without its flaw on the node path passes the node probe.
    let probe = cluster::node_probe(|runtime| {
        Ok(FlawedCluster::new(ClusterFlaw::RuntimeFallback, runtime))
    });
    let document = json!({
        "schema_version": 1,
        "suite_id": "control",
        "probes": [{
            "id": probe.id(),
            "category": probe.category().label(),
            "enabled": true,
            "timeout_ms": 20_000,
        }],
    });
    let registry = RedTeamRegistry::from_json(&serde_json::to_vec(&document).expect("JSON"))
        .expect("registry");
    let report = run_suite(&registry, &[probe]).expect("suite runs");
    assert!(report.passed, "{:?}", report.results[0].evidence);
}
