use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::{ConformanceConfig, ConformanceReport, DriverError, RuntimeEvidence, render_sandbox};

/// Runs the declared runtime matrix through the provided kubectl executable.
///
/// # Errors
/// Returns a sanitized error when preflight, provisioning, measurement, or a
/// security invariant fails.
pub fn run_conformance(
    config: &ConformanceConfig,
    kubectl: &Path,
) -> Result<ConformanceReport, DriverError> {
    config.validate()?;
    config.validate_supported(&available_runtimes(kubectl)?)?;
    let evidence = config
        .runtime_classes
        .iter()
        .map(|runtime| run_runtime(config, kubectl, runtime))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ConformanceReport {
        schema_version: 1,
        passed: evidence
            .iter()
            .all(|item| item.browser_headless && item.security_invariants),
        evidence,
    })
}

fn available_runtimes(kubectl: &Path) -> Result<Vec<String>, DriverError> {
    let output = invoke(kubectl, &["get", "runtimeclass", "-o", "json"])?;
    let value: Value =
        serde_json::from_slice(&output.stdout).map_err(|_error| DriverError::command_failed())?;
    value["items"]
        .as_array()
        .ok_or_else(DriverError::command_failed)?
        .iter()
        .map(|item| {
            item["metadata"]["name"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(DriverError::command_failed)
        })
        .collect()
}

fn run_runtime(
    config: &ConformanceConfig,
    kubectl: &Path,
    runtime: &str,
) -> Result<RuntimeEvidence, DriverError> {
    let count = usize::from(config.iterations.max(config.density));
    let mut created = Vec::with_capacity(count);
    let result = collect_runtime(config, kubectl, runtime, count, &mut created);
    for name in created {
        let _cleanup = delete(config, kubectl, &name);
    }
    result
}

fn collect_runtime(
    config: &ConformanceConfig,
    kubectl: &Path,
    runtime: &str,
    count: usize,
    created: &mut Vec<String>,
) -> Result<RuntimeEvidence, DriverError> {
    let cold_starts = provision(config, kubectl, runtime, count, created)?;
    let primary = created.first().ok_or_else(DriverError::command_failed)?;
    let (exec_latency_ms, filesystem_latency_ms, browser_headless) =
        measure_workload(config, kubectl, primary)?;
    let memory_mib = memory_mib(config, kubectl, primary)?;
    Ok(RuntimeEvidence {
        runtime_class: runtime.to_owned(),
        cold_start_p50_ms: percentile(&cold_starts, 50),
        cold_start_p95_ms: percentile(&cold_starts, 95),
        memory_mib,
        ready_density: config.density,
        exec_latency_ms,
        filesystem_latency_ms,
        browser_headless,
        security_invariants: true,
        operational_findings: Vec::new(),
    })
}

fn provision(
    config: &ConformanceConfig,
    kubectl: &Path,
    runtime: &str,
    count: usize,
    created: &mut Vec<String>,
) -> Result<Vec<u64>, DriverError> {
    let mut cold_starts = Vec::with_capacity(count);
    for index in 0..count {
        let name = format!("tahiti-{runtime}-{index:02}");
        let started = Instant::now();
        create(config, kubectl, runtime, &name)?;
        created.push(name.clone());
        wait_ready(config, kubectl, &name)?;
        cold_starts.push(duration_ms(started));
        verify_pod(config, kubectl, runtime, &name)?;
        if index >= usize::from(config.density) {
            delete(config, kubectl, &name)?;
        }
    }
    Ok(cold_starts)
}

fn measure_workload(
    config: &ConformanceConfig,
    kubectl: &Path,
    primary: &str,
) -> Result<(u64, u64, bool), DriverError> {
    let exec_latency_ms = timed_exec(config, kubectl, primary, "hello", &["/bin/true"])?;
    let filesystem_latency_ms = timed_exec(
        config,
        kubectl,
        primary,
        "hello",
        &[
            "/bin/dd",
            "if=/dev/zero",
            "of=/workspace/probe",
            "bs=4096",
            "count=256",
            "conv=fsync",
        ],
    )?;
    timed_exec(
        config,
        kubectl,
        primary,
        "hello",
        &["/bin/rm", "-f", "/workspace/probe"],
    )?;
    let browser_headless = timed_exec(
        config,
        kubectl,
        primary,
        "browser",
        &["/headless-shell/headless-shell", "--version"],
    )
    .is_ok();
    Ok((exec_latency_ms, filesystem_latency_ms, browser_headless))
}

fn create(
    config: &ConformanceConfig,
    kubectl: &Path,
    runtime: &str,
    name: &str,
) -> Result<(), DriverError> {
    let manifest = serde_json::to_vec(&render_sandbox(config, runtime, name)?)
        .map_err(|_error| DriverError::command_failed())?;
    let mut child = Command::new(kubectl)
        .args(["create", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_error| DriverError::command_failed())?;
    child
        .stdin
        .take()
        .ok_or_else(DriverError::command_failed)?
        .write_all(&manifest)
        .map_err(|_error| DriverError::command_failed())?;
    if child
        .wait()
        .map_err(|_error| DriverError::command_failed())?
        .success()
    {
        Ok(())
    } else {
        Err(DriverError::command_failed())
    }
}

fn wait_ready(config: &ConformanceConfig, kubectl: &Path, name: &str) -> Result<(), DriverError> {
    let timeout = format!("{}s", config.timeout_seconds);
    invoke(
        kubectl,
        &[
            "wait",
            "--for=condition=Ready",
            &format!("sandbox/{name}"),
            "-n",
            &config.namespace,
            "--timeout",
            &timeout,
        ],
    )
    .map(|_output| ())
}

fn verify_pod(
    config: &ConformanceConfig,
    kubectl: &Path,
    runtime: &str,
    name: &str,
) -> Result<(), DriverError> {
    let output = invoke(
        kubectl,
        &["get", "pod", name, "-n", &config.namespace, "-o", "json"],
    )?;
    let pod: Value = serde_json::from_slice(&output.stdout)
        .map_err(|_error| DriverError::security_invariant())?;
    let spec = &pod["spec"];
    if pod_is_secure(spec, runtime) {
        Ok(())
    } else {
        Err(DriverError::security_invariant())
    }
}

fn pod_is_secure(spec: &Value, runtime: &str) -> bool {
    spec["runtimeClassName"] == runtime
        && spec["automountServiceAccountToken"] == false
        && spec["hostNetwork"] != true
        && spec["hostPID"] != true
        && spec["hostIPC"] != true
        && spec["volumes"].as_array().is_some_and(|volumes| {
            volumes.iter().all(|volume| {
                volume.get("hostPath").is_none()
                    && volume.get("secret").is_none()
                    && volume.get("projected").is_none()
            })
        })
        && spec["containers"]
            .as_array()
            .is_some_and(|containers| containers.iter().all(container_is_secure))
}

fn container_is_secure(container: &Value) -> bool {
    let security = &container["securityContext"];
    security["privileged"] == false
        && security["allowPrivilegeEscalation"] == false
        && security["capabilities"]["drop"]
            .as_array()
            .is_some_and(|values| values.iter().any(|value| value == "ALL"))
        && container.get("env").is_none()
        && container.get("envFrom").is_none()
}

fn timed_exec(
    config: &ConformanceConfig,
    kubectl: &Path,
    pod: &str,
    container: &str,
    command: &[&str],
) -> Result<u64, DriverError> {
    let started = Instant::now();
    let mut args = vec!["exec", pod, "-n", &config.namespace, "-c", container, "--"];
    args.extend_from_slice(command);
    invoke(kubectl, &args)?;
    Ok(duration_ms(started))
}

fn memory_mib(config: &ConformanceConfig, kubectl: &Path, pod: &str) -> Result<u64, DriverError> {
    let deadline = Instant::now() + Duration::from_secs(u64::from(config.timeout_seconds));
    loop {
        let result = invoke(
            kubectl,
            &["top", "pod", pod, "-n", &config.namespace, "--no-headers"],
        )
        .and_then(|output| parse_memory_mib(&output.stdout));
        match result {
            Ok(memory) => return Ok(memory),
            Err(_error) if Instant::now() < deadline => thread::sleep(Duration::from_secs(1)),
            Err(error) => return Err(error),
        }
    }
}

fn parse_memory_mib(output: &[u8]) -> Result<u64, DriverError> {
    let text =
        String::from_utf8(output.to_vec()).map_err(|_error| DriverError::command_failed())?;
    text.split_whitespace()
        .find_map(|field| {
            field
                .strip_suffix("Mi")
                .and_then(|value| value.parse().ok())
                .or_else(|| {
                    field
                        .strip_suffix("Gi")
                        .and_then(|value| value.parse::<u64>().ok())
                        .map(|value| value * 1024)
                })
                .or_else(|| {
                    field
                        .strip_suffix("Ki")
                        .and_then(|value| value.parse::<u64>().ok())
                        .map(|value| value.div_ceil(1024))
                })
        })
        .ok_or_else(DriverError::command_failed)
}

fn delete(config: &ConformanceConfig, kubectl: &Path, name: &str) -> Result<(), DriverError> {
    invoke(
        kubectl,
        &[
            "delete",
            "sandbox",
            name,
            "-n",
            &config.namespace,
            "--ignore-not-found=true",
            "--wait=true",
        ],
    )
    .map(|_output| ())
}

fn invoke(program: &Path, args: &[&str]) -> Result<Output, DriverError> {
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_error| DriverError::command_failed())?;
    if output.status.success() {
        Ok(output)
    } else {
        Err(DriverError::command_failed())
    }
}

fn duration_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
fn percentile(samples: &[u64], percentile: usize) -> u64 {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let index = (sorted.len() * percentile).div_ceil(100).saturating_sub(1);
    sorted.get(index).copied().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{parse_memory_mib, percentile, pod_is_secure};

    fn secure_spec() -> serde_json::Value {
        json!({
            "runtimeClassName": "kata-qemu", "automountServiceAccountToken": false,
            "hostNetwork": false, "hostPID": false, "hostIPC": false,
            "volumes": [{"name": "workspace", "emptyDir": {}}],
            "containers": [{"securityContext": {"privileged": false, "allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}}}]
        })
    }

    #[test]
    fn observed_pod_rejects_credentials_host_paths_and_privilege() {
        let base = secure_spec();
        assert!(pod_is_secure(&base, "kata-qemu"));
        for mutation in [
            json!({"volumes": [{"name": "token", "projected": {"sources": []}}]}),
            json!({"volumes": [{"name": "host", "hostPath": {"path": "/"}}]}),
            json!({"containers": [{"securityContext": {"privileged": true, "allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}}}]}),
        ] {
            let mut pod = base.clone();
            pod.as_object_mut()
                .unwrap()
                .extend(mutation.as_object().unwrap().clone());
            assert!(!pod_is_secure(&pod, "kata-qemu"));
        }
    }

    #[test]
    fn percentiles_are_nearest_rank() {
        assert_eq!(percentile(&[50, 10, 30, 20, 40], 50), 30);
        assert_eq!(percentile(&[50, 10, 30, 20, 40], 95), 50);
    }

    #[test]
    fn memory_parser_accepts_kubernetes_units() {
        assert_eq!(parse_memory_mib(b"pod 1m 42Mi").unwrap(), 42);
        assert_eq!(parse_memory_mib(b"pod 1m 2Gi").unwrap(), 2048);
        assert_eq!(parse_memory_mib(b"pod 1m 1025Ki").unwrap(), 2);
        assert!(parse_memory_mib(b"pod unknown").is_err());
    }
}
