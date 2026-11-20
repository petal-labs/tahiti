use std::{
    io::Read as _,
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde::Serialize;
use serde_json::Value;

use crate::{BenchError, BenchErrorCode};

const POLL: Duration = Duration::from_millis(5);
/// Longer than two Metrics Server resolutions (15 seconds by default), so
/// the next sample reflects what is running now.
const METRICS_SETTLE: Duration = Duration::from_secs(45);
/// Bounds what a guest command may print; output is checked, never stored.
const MAX_OUTPUT_BYTES: usize = 1 << 20;

/// What a sandbox's pod is using, from the metrics API.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct Usage {
    pub cpu_millicores: u64,
    pub memory_mib: u64,
}

/// What the benchmark observes inside and about a running sandbox.
pub trait Guest {
    /// Runs `argv` in the sandbox's workload container and returns how long
    /// it took. A non-zero exit, a timeout, or missing `expect_stdout`
    /// output is an error.
    ///
    /// # Errors
    ///
    /// Returns `guest_command_failed`, `timed_out`, or `sandbox_not_found`.
    fn exec(
        &self,
        sandbox: &str,
        argv: &[&str],
        expect_stdout: Option<&str>,
    ) -> Result<Duration, BenchError>;

    /// The sandbox's live pod.
    ///
    /// # Errors
    ///
    /// Returns `sandbox_not_found` unless exactly one pod exists.
    fn pod(&self, sandbox: &str) -> Result<Value, BenchError>;

    /// The sandbox pod's current CPU and memory use, as seen by its
    /// container runtime. Under a VM runtime this is inside the guest.
    ///
    /// # Errors
    ///
    /// Returns `timed_out` when no metrics sample arrives in time.
    fn usage(&self, sandbox: &str) -> Result<Usage, BenchError>;

    /// The whole node's current CPU and memory use, including what a VM
    /// runtime adds outside its guests.
    ///
    /// # Errors
    ///
    /// Returns `timed_out` when no metrics sample arrives in time.
    fn node_usage(&self, node: &str) -> Result<Usage, BenchError>;

    /// Waits until the next metrics sample reflects what is running now.
    fn settle(&self);
}

/// The live guest: `kubectl` against the pinned context, in the benchmark
/// namespace. Command output is inspected, never reported.
#[derive(Clone, Debug)]
pub struct Kubectl {
    binary: PathBuf,
    namespace: String,
    timeout: Duration,
}

impl Kubectl {
    #[must_use]
    pub fn new(binary: PathBuf, namespace: &str, timeout: Duration) -> Self {
        Self {
            binary,
            namespace: namespace.to_owned(),
            timeout,
        }
    }

    fn run(&self, arguments: &[&str]) -> Result<(Duration, Vec<u8>), BenchError> {
        let started = Instant::now();
        let mut child = Command::new(&self.binary)
            .args(["--namespace", &self.namespace])
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_error| BenchError::new(BenchErrorCode::ClusterUnavailable))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| BenchError::new(BenchErrorCode::ClusterUnavailable))?;
        let reader = thread::spawn(move || {
            let mut output = Vec::new();
            let _ignored = (&mut stdout)
                .take(u64::try_from(MAX_OUTPUT_BYTES).unwrap_or(u64::MAX))
                .read_to_end(&mut output);
            output
        });
        let deadline = started + self.timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => thread::sleep(POLL),
                Ok(None) => {
                    let _ignored = child.kill();
                    let _ignored = child.wait();
                    return Err(BenchError::new(BenchErrorCode::TimedOut));
                }
                Err(_error) => return Err(BenchError::new(BenchErrorCode::ClusterUnavailable)),
            }
        };
        let elapsed = started.elapsed();
        let output = reader
            .join()
            .map_err(|_error| BenchError::new(BenchErrorCode::ClusterUnavailable))?;
        if status.success() {
            Ok((elapsed, output))
        } else {
            Err(BenchError::new(BenchErrorCode::GuestCommandFailed))
        }
    }

    fn pod_name(&self, sandbox: &str) -> Result<String, BenchError> {
        let pod = self.pod(sandbox)?;
        pod["metadata"]["name"]
            .as_str()
            .filter(|name| valid_name(name))
            .map(str::to_owned)
            .ok_or_else(|| BenchError::new(BenchErrorCode::SandboxNotFound))
    }
}

impl Guest for Kubectl {
    fn exec(
        &self,
        sandbox: &str,
        argv: &[&str],
        expect_stdout: Option<&str>,
    ) -> Result<Duration, BenchError> {
        let pod = self.pod_name(sandbox)?;
        let mut arguments = vec!["exec", pod.as_str(), "--container", "workload", "--"];
        arguments.extend_from_slice(argv);
        let (elapsed, output) = self.run(&arguments)?;
        match expect_stdout {
            Some(marker)
                if !output
                    .windows(marker.len())
                    .any(|window| window == marker.as_bytes()) =>
            {
                Err(BenchError::new(BenchErrorCode::GuestCommandFailed))
            }
            _ => Ok(elapsed),
        }
    }

    fn pod(&self, sandbox: &str) -> Result<Value, BenchError> {
        if !valid_name(sandbox) {
            return Err(BenchError::new(BenchErrorCode::SandboxNotFound));
        }
        let selector = format!("tahiti.dev/sandbox={sandbox}");
        let (_elapsed, output) =
            self.run(&["get", "pods", "--selector", &selector, "--output", "json"])?;
        let pods: Value = serde_json::from_slice(&output)
            .map_err(|_error| BenchError::new(BenchErrorCode::ClusterUnavailable))?;
        match pods["items"].as_array().map(Vec::as_slice) {
            Some([pod]) => Ok(pod.clone()),
            _ => Err(BenchError::new(BenchErrorCode::SandboxNotFound)),
        }
    }

    fn usage(&self, sandbox: &str) -> Result<Usage, BenchError> {
        let pod = self.pod_name(sandbox)?;
        let path = format!(
            "/apis/metrics.k8s.io/v1beta1/namespaces/{}/pods/{pod}",
            self.namespace
        );
        // Metrics Server publishes a pod's first sample some seconds after it
        // becomes ready.
        self.sample(&path, parse_usage)
    }

    fn node_usage(&self, node: &str) -> Result<Usage, BenchError> {
        if !valid_name(node) {
            return Err(BenchError::new(BenchErrorCode::SandboxNotFound));
        }
        self.sample(
            &format!("/apis/metrics.k8s.io/v1beta1/nodes/{node}"),
            parse_node_usage,
        )
    }

    fn settle(&self) {
        thread::sleep(METRICS_SETTLE);
    }
}

impl Kubectl {
    /// Polls a metrics path until it parses, within the timeout.
    fn sample(&self, path: &str, parse: fn(&[u8]) -> Option<Usage>) -> Result<Usage, BenchError> {
        let deadline = Instant::now() + self.timeout;
        loop {
            if let Ok((_elapsed, output)) = self.run(&["get", "--raw", path])
                && let Some(usage) = parse(&output)
            {
                return Ok(usage);
            }
            if Instant::now() >= deadline {
                return Err(BenchError::new(BenchErrorCode::TimedOut));
            }
            thread::sleep(Duration::from_secs(2));
        }
    }
}

/// A Kubernetes object name. It must start and end with a letter or digit,
/// so it can never be read as a `kubectl` flag.
fn valid_name(value: &str) -> bool {
    let alphanumeric = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    value.len() <= 253
        && value.as_bytes().first().is_some_and(alphanumeric)
        && value.as_bytes().last().is_some_and(alphanumeric)
        && value
            .bytes()
            .all(|byte| alphanumeric(&byte) || b"-.".contains(&byte))
}

/// Sums a `PodMetrics` document's containers.
pub(crate) fn parse_usage(document: &[u8]) -> Option<Usage> {
    let metrics: Value = serde_json::from_slice(document).ok()?;
    let containers = metrics["containers"].as_array()?;
    if containers.is_empty() {
        return None;
    }
    let mut usage = Usage::default();
    for container in containers {
        usage.cpu_millicores += cpu_millicores(container["usage"]["cpu"].as_str()?)?;
        usage.memory_mib += memory_mib(container["usage"]["memory"].as_str()?)?;
    }
    Some(usage)
}

/// Reads a `NodeMetrics` document.
pub(crate) fn parse_node_usage(document: &[u8]) -> Option<Usage> {
    let metrics: Value = serde_json::from_slice(document).ok()?;
    Some(Usage {
        cpu_millicores: cpu_millicores(metrics["usage"]["cpu"].as_str()?)?,
        memory_mib: memory_mib(metrics["usage"]["memory"].as_str()?)?,
    })
}

fn cpu_millicores(quantity: &str) -> Option<u64> {
    if let Some(nanos) = quantity.strip_suffix('n') {
        return nanos
            .parse::<u64>()
            .ok()
            .map(|value| value.div_ceil(1_000_000));
    }
    if let Some(micros) = quantity.strip_suffix('u') {
        return micros
            .parse::<u64>()
            .ok()
            .map(|value| value.div_ceil(1_000));
    }
    if let Some(millis) = quantity.strip_suffix('m') {
        return millis.parse().ok();
    }
    quantity.parse::<u64>().ok().map(|cores| cores * 1_000)
}

fn memory_mib(quantity: &str) -> Option<u64> {
    let (digits, bytes_per_unit) = [("Ki", 1u64 << 10), ("Mi", 1 << 20), ("Gi", 1 << 30)]
        .iter()
        .find_map(|(suffix, unit)| quantity.strip_suffix(suffix).map(|digits| (digits, *unit)))
        .unwrap_or((quantity, 1));
    let bytes = digits.parse::<u64>().ok()?.checked_mul(bytes_per_unit)?;
    Some(bytes.div_ceil(1 << 20))
}

#[cfg(test)]
mod tests {
    use super::{Usage, parse_node_usage, parse_usage, valid_name};

    #[test]
    fn metrics_quantities_are_summed_across_containers() {
        let document = br#"{"containers": [
            {"usage": {"cpu": "2500000n", "memory": "46080Ki"}},
            {"usage": {"cpu": "1m", "memory": "2Mi"}}
        ]}"#;
        assert_eq!(
            parse_usage(document),
            Some(Usage {
                cpu_millicores: 4,
                memory_mib: 47
            })
        );
        assert_eq!(parse_usage(br#"{"containers": []}"#), None);
        assert_eq!(
            parse_usage(br#"{"containers": [{"usage": {"cpu": "x"}}]}"#),
            None
        );
        assert_eq!(parse_usage(b"not json"), None);
        assert_eq!(
            parse_node_usage(br#"{"usage": {"cpu": "1250m", "memory": "2Gi"}}"#),
            Some(Usage {
                cpu_millicores: 1_250,
                memory_mib: 2_048
            })
        );
        assert_eq!(parse_node_usage(br#"{"usage": {}}"#), None);
    }

    #[test]
    fn only_kubernetes_names_reach_kubectl() {
        assert!(valid_name("tahiti-0123abcd"));
        assert!(!valid_name("bench; rm -rf /"));
        assert!(!valid_name("--all-namespaces"));
        assert!(!valid_name(""));
    }
}
