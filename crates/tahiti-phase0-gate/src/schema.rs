use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    pub schema_version: u8,
    pub phase: String,
    pub work_items: Vec<WorkItem>,
    pub decisions: Vec<Decision>,
    pub runtime_policy: RuntimePolicy,
    pub threat_registry: String,
    pub runtime_evidence: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkItem {
    pub id: String,
    pub issue: u8,
    pub issue_state: String,
    pub issue_url: String,
    pub pr: u8,
    pub pr_state: String,
    pub pr_url: String,
    pub merge_commit: String,
    pub ci_run_url: String,
    pub required_checks: Vec<Check>,
    pub evidence_paths: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Check {
    pub name: String,
    pub conclusion: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Decision {
    pub id: String,
    pub path: String,
    pub status: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuntimePolicy {
    pub production_default: String,
    pub fallback: String,
    pub comparison_runtime: String,
    pub local_developer_mode: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProbeRegistry {
    pub schema_version: u8,
    pub suite_id: String,
    pub probes: Vec<Probe>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Probe {
    pub id: String,
    pub label: String,
    pub required: bool,
    pub enabled: bool,
    pub timeout_ms: u64,
    pub command: String,
    pub args: Vec<String>,
    pub expected_exit_code: i32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuntimeEvidence {
    pub schema_version: u8,
    pub captured_at: String,
    pub environment: RuntimeEnvironment,
    pub passed: bool,
    pub evidence: Vec<RuntimeResult>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuntimeEnvironment {
    pub provider: String,
    pub region: String,
    pub resource_group: String,
    pub vm_size: String,
    pub host_kernel: String,
    pub kata_guest_kernel: String,
    pub kubernetes: String,
    pub containerd: String,
    pub metrics_server: String,
    pub agent_sandbox: String,
    pub kata: String,
    pub gvisor: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuntimeResult {
    pub runtime_class: String,
    pub cold_start_p50_ms: u64,
    pub cold_start_p95_ms: u64,
    pub memory_mib: u64,
    pub ready_density: u64,
    pub exec_latency_ms: u64,
    pub filesystem_latency_ms: u64,
    pub browser_headless: bool,
    pub security_invariants: bool,
    pub operational_findings: Vec<String>,
}
