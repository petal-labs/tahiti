use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct RuntimeEvidence {
    pub runtime_class: String,
    pub cold_start_p50_ms: u64,
    pub cold_start_p95_ms: u64,
    pub memory_mib: u64,
    pub ready_density: u16,
    pub exec_latency_ms: u64,
    pub filesystem_latency_ms: u64,
    pub browser_headless: bool,
    pub security_invariants: bool,
    pub operational_findings: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ConformanceReport {
    pub schema_version: u16,
    pub passed: bool,
    pub evidence: Vec<RuntimeEvidence>,
}
