use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::registry::executable_path;
use crate::{HarnessError, ProbeRegistry, ProbeResult, ProbeSpec, ProbeStatus, SuiteReport};

const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// Runs every registered probe and returns a redacted deterministic report.
///
/// # Errors
///
/// Returns a sanitized error when the bounded registry cannot be loaded or
/// validated. Probe failures are represented in the successful report value.
pub fn run_registry(path: &Path) -> Result<SuiteReport, HarnessError> {
    let (registry, base) = ProbeRegistry::load(path)?;
    let results = registry
        .probes
        .iter()
        .map(|probe| run_probe(&base, probe))
        .collect();
    Ok(SuiteReport::completed(registry.suite_id, results))
}

fn run_probe(base: &Path, probe: &ProbeSpec) -> ProbeResult {
    let status = if probe.enabled {
        execute_probe(base, probe)
    } else {
        ProbeStatus::Skipped
    };
    ProbeResult {
        id: probe.id.clone(),
        label: probe.label.clone(),
        required: probe.required,
        status,
        evidence: None,
    }
}

fn execute_probe(base: &Path, probe: &ProbeSpec) -> ProbeStatus {
    let child = Command::new(executable_path(base, probe))
        .args(&probe.args)
        .current_dir(base)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return ProbeStatus::Crashed;
    };
    let deadline = Instant::now() + Duration::from_millis(probe.timeout_ms);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return classify_exit(status.code(), probe.expected_exit_code),
            Ok(None) if Instant::now() < deadline => thread::sleep(POLL_INTERVAL),
            Ok(None) => {
                let _ignored = child.kill();
                let _ignored = child.wait();
                return ProbeStatus::TimedOut;
            }
            Err(_error) => return ProbeStatus::Crashed,
        }
    }
}

fn classify_exit(code: Option<i32>, expected: u8) -> ProbeStatus {
    match code {
        Some(actual) if actual == i32::from(expected) => ProbeStatus::Passed,
        Some(_actual) => ProbeStatus::Failed,
        None => ProbeStatus::Crashed,
    }
}

#[cfg(test)]
mod tests {
    use super::{ProbeStatus, classify_exit};

    #[test]
    fn exit_classification_is_explicit() {
        assert_eq!(classify_exit(Some(7), 7), ProbeStatus::Passed);
        assert_eq!(classify_exit(Some(1), 0), ProbeStatus::Failed);
        assert_eq!(classify_exit(None, 0), ProbeStatus::Crashed);
    }
}
