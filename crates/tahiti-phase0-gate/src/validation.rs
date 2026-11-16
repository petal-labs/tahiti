use std::{collections::HashSet, path::Path};

use crate::{
    GateError,
    schema::{Decision, Manifest, Probe, ProbeRegistry, RuntimeEvidence, RuntimeResult, WorkItem},
};

struct ExpectedWork {
    id: &'static str,
    issue: u8,
    pr: u8,
    merge_commit: &'static str,
    ci_run: &'static str,
    checks: &'static [&'static str],
}

const EXPECTED_WORK: [ExpectedWork; 5] = [
    ExpectedWork {
        id: "TH-00.1",
        issue: 2,
        pr: 59,
        merge_commit: "e830784dfe437cc219dccce75c93cc1235e66dc0",
        ci_run: "43807427483",
        checks: &[
            "Bootstrap contract and negative gates",
            "Unsafe code policy",
            "Dependency policy",
        ],
    },
    ExpectedWork {
        id: "TH-00.2",
        issue: 3,
        pr: 60,
        merge_commit: "a56002a5bd89ff2c505362990f45dc9666774735",
        ci_run: "43808721936",
        checks: &["Protocol interoperability"],
    },
    ExpectedWork {
        id: "TH-00.3",
        issue: 4,
        pr: 61,
        merge_commit: "2b5d76b31f2778b783cca4f92e647c1dd9db524a",
        ci_run: "43810569914",
        checks: &["Authenticated request identity"],
    },
    ExpectedWork {
        id: "TH-00.4",
        issue: 5,
        pr: 62,
        merge_commit: "5e92c8ee95e63b7dff5e2a7b3371f159a9e6e8a9",
        ci_run: "43812229493",
        checks: &["Threat probes (container-vm)"],
    },
    ExpectedWork {
        id: "TH-00.5",
        issue: 6,
        pr: 63,
        merge_commit: "b17682069d812398bfb9f3033c59fdb77a21636a",
        ci_run: "43818536419",
        checks: &["Runtime feasibility driver contract"],
    },
];

pub(crate) fn validate(manifest: &Manifest, root: &Path) -> Result<(), GateError> {
    if manifest.schema_version != 1 || manifest.phase != "phase-0" {
        return Err(GateError::invalid_manifest());
    }
    validate_runtime_policy(manifest)?;
    validate_work_items(&manifest.work_items, root)?;
    validate_decisions(&manifest.decisions, root)?;
    validate_probes(&manifest.threat_registry, root)?;
    validate_runtime_evidence(&manifest.runtime_evidence, root)
}

fn validate_runtime_policy(manifest: &Manifest) -> Result<(), GateError> {
    let policy = &manifest.runtime_policy;
    if policy.production_default != "kata-qemu"
        || policy.fallback != "deny"
        || policy.comparison_runtime != "gvisor"
        || policy.local_developer_mode != "credential-free-no-production-endpoints"
    {
        return Err(GateError::runtime_downgrade());
    }
    Ok(())
}

fn validate_work_items(items: &[WorkItem], root: &Path) -> Result<(), GateError> {
    if items.len() != EXPECTED_WORK.len() {
        return Err(GateError::invalid_manifest());
    }
    for expected in &EXPECTED_WORK {
        let item = items
            .iter()
            .find(|candidate| candidate.id == expected.id)
            .ok_or_else(GateError::invalid_manifest)?;
        validate_work_item(item, expected, root)?;
    }
    Ok(())
}

fn validate_work_item(
    item: &WorkItem,
    expected: &ExpectedWork,
    root: &Path,
) -> Result<(), GateError> {
    if item.issue != expected.issue
        || item.pr != expected.pr
        || item.issue_state != "closed"
        || item.pr_state != "merged"
        || item.issue_url
            != format!(
                "https://github.com/petal-labs/tahiti/issues/{}",
                expected.issue
            )
        || item.pr_url != format!("https://github.com/petal-labs/tahiti/pull/{}", expected.pr)
        || item.merge_commit != expected.merge_commit
        || item.ci_run_url
            != format!(
                "https://github.com/petal-labs/tahiti/actions/runs/{}",
                expected.ci_run
            )
    {
        return Err(GateError::invalid_manifest());
    }
    validate_checks(item, expected.checks)?;
    if item.evidence_paths.is_empty() || item.evidence_paths.len() > 16 {
        return Err(GateError::invalid_manifest());
    }
    for path in &item.evidence_paths {
        resolve_file(root, path)?;
    }
    Ok(())
}

fn validate_checks(item: &WorkItem, expected: &[&str]) -> Result<(), GateError> {
    if item.required_checks.len() != expected.len()
        || item
            .required_checks
            .iter()
            .any(|check| check.conclusion != "success")
    {
        return Err(GateError::evidence_failed());
    }
    let actual: HashSet<&str> = item
        .required_checks
        .iter()
        .map(|check| check.name.as_str())
        .collect();
    if actual.len() != expected.len() || expected.iter().any(|name| !actual.contains(name)) {
        return Err(GateError::evidence_failed());
    }
    Ok(())
}

fn validate_decisions(decisions: &[Decision], root: &Path) -> Result<(), GateError> {
    let expected = [
        ("ADR-005", "docs/adr/005-runtime-selection.md"),
        ("ADR-009", "docs/adr/009-control-protocol.md"),
    ];
    if decisions.len() != expected.len() {
        return Err(GateError::decision_not_accepted());
    }
    for (id, expected_path) in expected {
        let decision = decisions
            .iter()
            .find(|candidate| candidate.id == id)
            .ok_or_else(GateError::decision_not_accepted)?;
        validate_decision(decision, expected_path, root)?;
    }
    Ok(())
}

fn validate_decision(
    decision: &Decision,
    expected_path: &str,
    root: &Path,
) -> Result<(), GateError> {
    if decision.status != "accepted" || decision.path != expected_path {
        return Err(GateError::decision_not_accepted());
    }
    let contents = read_file(root, &decision.path, 65_536)?;
    let text = std::str::from_utf8(&contents).map_err(|_| GateError::decision_not_accepted())?;
    if !text.lines().any(|line| line.trim() == "- Status: Accepted") {
        return Err(GateError::decision_not_accepted());
    }
    Ok(())
}

fn validate_probes(path: &str, root: &Path) -> Result<(), GateError> {
    let bytes = read_file(root, path, 65_536)?;
    let registry: ProbeRegistry =
        serde_json::from_slice(&bytes).map_err(|_| GateError::invalid_manifest())?;
    if registry.schema_version != 1
        || registry.suite_id.is_empty()
        || registry.probes.is_empty()
        || registry.probes.iter().any(invalid_probe)
    {
        return Err(GateError::invalid_manifest());
    }
    if registry
        .probes
        .iter()
        .any(|probe| probe.required && !probe.enabled)
    {
        return Err(GateError::required_probe_skipped());
    }
    Ok(())
}

fn invalid_probe(probe: &Probe) -> bool {
    probe.id.is_empty()
        || probe.label.is_empty()
        || probe.timeout_ms == 0
        || probe.command.is_empty()
        || probe.args.len() > 32
        || !(-128..=127).contains(&probe.expected_exit_code)
}

fn validate_runtime_evidence(path: &str, root: &Path) -> Result<(), GateError> {
    let bytes = read_file(root, path, 131_072)?;
    let evidence: RuntimeEvidence =
        serde_json::from_slice(&bytes).map_err(|_| GateError::invalid_manifest())?;
    if evidence.schema_version != 1
        || evidence.captured_at.is_empty()
        || !valid_environment(&evidence)
        || !evidence.passed
        || evidence.evidence.len() != 2
    {
        return Err(GateError::evidence_failed());
    }
    for runtime in ["kata-qemu", "gvisor"] {
        let result = evidence
            .evidence
            .iter()
            .find(|candidate| candidate.runtime_class == runtime)
            .ok_or_else(GateError::evidence_failed)?;
        validate_runtime_result(result)?;
    }
    Ok(())
}

fn valid_environment(evidence: &RuntimeEvidence) -> bool {
    let environment = &evidence.environment;
    [
        &environment.provider,
        &environment.region,
        &environment.resource_group,
        &environment.vm_size,
        &environment.host_kernel,
        &environment.kata_guest_kernel,
        &environment.kubernetes,
        &environment.containerd,
        &environment.metrics_server,
        &environment.agent_sandbox,
        &environment.kata,
        &environment.gvisor,
    ]
    .iter()
    .all(|value| !value.is_empty())
}

fn validate_runtime_result(result: &RuntimeResult) -> Result<(), GateError> {
    if result.cold_start_p50_ms == 0
        || result.cold_start_p95_ms < result.cold_start_p50_ms
        || result.memory_mib == 0
        || result.ready_density == 0
        || result.exec_latency_ms == 0
        || result.filesystem_latency_ms == 0
        || !result.browser_headless
        || !result.security_invariants
        || result.operational_findings.len() > 32
    {
        return Err(GateError::evidence_failed());
    }
    Ok(())
}

fn read_file(root: &Path, relative: &str, max_bytes: u64) -> Result<Vec<u8>, GateError> {
    let path = resolve_file(root, relative)?;
    let metadata = std::fs::metadata(&path).map_err(|_| GateError::missing_evidence())?;
    if metadata.len() > max_bytes {
        return Err(GateError::invalid_manifest());
    }
    std::fs::read(path).map_err(|_| GateError::missing_evidence())
}

fn resolve_file(root: &Path, relative: &str) -> Result<std::path::PathBuf, GateError> {
    let candidate = Path::new(relative);
    if relative.is_empty()
        || relative.len() > 256
        || candidate.is_absolute()
        || candidate
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return Err(GateError::invalid_manifest());
    }
    let canonical_root = root
        .canonicalize()
        .map_err(|_| GateError::missing_evidence())?;
    let resolved = root
        .join(candidate)
        .canonicalize()
        .map_err(|_| GateError::missing_evidence())?;
    if !resolved.starts_with(canonical_root) || !resolved.is_file() {
        return Err(GateError::invalid_manifest());
    }
    Ok(resolved)
}
