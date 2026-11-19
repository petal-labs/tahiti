use std::{
    cell::RefCell,
    thread,
    time::{Duration, Instant},
};

use serde::Serialize;
use tahiti_protocol::SandboxState;

use crate::{
    Backend, BenchConfig, BenchError, BenchErrorCode, Distribution, Guest, Usage, verify_controls,
};

const POLL: Duration = Duration::from_millis(100);

/// Launches a fresh headless browser and waits until its `DevTools` endpoint
/// answers on loopback, which is when a broker can drive it. It needs no
/// network, uses a new profile in `/tmp` each time, and removes it.
const BROWSER_SCRIPT: &str = r#"profile="$(mktemp -d /tmp/tahiti-bench-browser.XXXXXX)"
HOME=/tmp /headless-shell/headless-shell --no-sandbox --use-gl=angle --use-angle=swiftshader \
  --disable-dev-shm-usage --user-data-dir="${profile}" --remote-debugging-address=127.0.0.1 \
  --remote-debugging-port=9223 about:blank >/dev/null 2>&1 &
browser=$!
for _attempt in $(seq 1 1200); do
  if exec 3<>/dev/tcp/127.0.0.1/9223; then
    printf 'GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' >&3
    if grep -q '"Browser"' <&3; then
      exec 3>&-
      kill "${browser}"; wait "${browser}"; rm -rf "${profile}"
      echo tahiti-bench-ready
      exit 0
    fi
    exec 3>&-
  fi 2>/dev/null
  sleep 0.025
done
kill "${browser}"; wait "${browser}"; rm -rf "${profile}"
exit 1"#;
const BROWSER_ARGV: &[&str] = &["/usr/bin/bash", "-c", BROWSER_SCRIPT];
const BROWSER_MARKER: &str = "tahiti-bench-ready";

/// How many sandboxes reached `Ready` together, and how fast.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct Density {
    pub requested: u16,
    pub ready: u16,
    /// From the first create until all `ready` sandboxes were ready.
    pub ready_after_ms: f64,
    pub sandboxes_per_minute: f64,
    /// What the ready sandboxes' runtimes report, summed. Under a VM
    /// runtime this excludes the VMs themselves.
    pub total: Usage,
    /// How much the node's own use grew with the ready sandboxes running.
    pub node_increase: Usage,
    pub node_memory_mib_per_sandbox: f64,
    pub node_cpu_millicores_per_sandbox: f64,
}

/// One runtime profile's measurements. Every sandbox they came from passed
/// [`verify_controls`].
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ProfileReport {
    pub profile: String,
    pub runtime_class: String,
    pub isolation: String,
    pub production: bool,
    /// Create until `Ready`, with no other benchmark sandbox running.
    pub cold_start_ms: Distribution,
    /// Create until `Ready`, beside an already running sandbox.
    pub warm_start_ms: Distribution,
    /// `/bin/true` through the Kubernetes exec API.
    pub exec_ms: Distribution,
    /// A synced write of `filesystem_mib` to the workspace volume.
    pub filesystem_ms: Distribution,
    pub filesystem_mib_per_s: Distribution,
    /// A fresh headless browser launched until its `DevTools` endpoint answers.
    pub browser_ms: Distribution,
    /// One idle workload sandbox.
    pub idle: Usage,
    pub density: Density,
    pub controls_verified: u32,
}

/// Measures one profile, creating sandboxes only through `backend`.
///
/// Every sandbox is checked with [`verify_controls`] before it is measured.
/// Every sandbox created is destroyed, on success and on every failure.
///
/// # Errors
///
/// Returns the first stable error; nothing partial is reported.
pub fn run_profile(
    config: &BenchConfig,
    backend: &dyn Backend,
    guest: &dyn Guest,
) -> Result<ProfileReport, BenchError> {
    let run = Run {
        config,
        backend,
        guest,
        timeout: Duration::from_secs(u64::from(config.timeout_seconds)),
        prefix: format!("bench-{}", backend.profile().label()),
        live: RefCell::new(Vec::new()),
        verified: RefCell::new(0),
        node: RefCell::new(None),
    };
    let report = run.measure();
    run.destroy_all();
    report
}

struct Run<'a> {
    config: &'a BenchConfig,
    backend: &'a dyn Backend,
    guest: &'a dyn Guest,
    timeout: Duration,
    prefix: String,
    live: RefCell<Vec<String>>,
    verified: RefCell<u32>,
    node: RefCell<Option<String>>,
}

impl Run<'_> {
    fn measure(&self) -> Result<ProfileReport, BenchError> {
        let config = self.config;
        let mut cold = Vec::with_capacity(usize::from(config.cold_starts));
        for index in 0..config.cold_starts {
            let sandbox = format!("{}-cold-{index:02}", self.prefix);
            cold.push(self.start(&sandbox, &config.workload_image)?);
            self.stop(&sandbox)?;
        }

        let resident = format!("{}-resident", self.prefix);
        self.start(&resident, &config.workload_image)?;
        let mut warm = Vec::with_capacity(usize::from(config.warm_starts));
        for index in 0..config.warm_starts {
            let sandbox = format!("{}-warm-{index:02}", self.prefix);
            warm.push(self.start(&sandbox, &config.workload_image)?);
            self.stop(&sandbox)?;
        }

        let exec = samples(config.exec_samples, || {
            self.guest.exec(&resident, &["/bin/true"], None)
        })?;
        let count = format!("count={}", config.filesystem_mib);
        let filesystem = samples(config.filesystem_samples, || {
            self.guest.exec(
                &resident,
                &[
                    "/bin/dd",
                    "if=/dev/zero",
                    "of=/workspace/tahiti-bench.bin",
                    "bs=1M",
                    &count,
                    "conv=fsync",
                ],
                None,
            )
        })?;
        self.guest.exec(
            &resident,
            &["/bin/rm", "-f", "/workspace/tahiti-bench.bin"],
            None,
        )?;
        let idle = self.guest.usage(&resident)?;
        self.stop(&resident)?;

        let browser = format!("{}-browser", self.prefix);
        self.start(&browser, &config.browser_image)?;
        let rendering = samples(config.browser_samples, || {
            self.guest
                .exec(&browser, BROWSER_ARGV, Some(BROWSER_MARKER))
        })?;
        self.stop(&browser)?;

        let density = self.density()?;
        let throughput: Vec<f64> = filesystem
            .iter()
            .map(|milliseconds| f64::from(config.filesystem_mib) * 1_000.0 / milliseconds.max(1.0))
            .collect();
        let profile = self.backend.profile();
        Ok(ProfileReport {
            profile: profile.label().to_owned(),
            runtime_class: profile.runtime_class().to_owned(),
            isolation: profile.isolation().to_owned(),
            production: profile.is_production(),
            cold_start_ms: Distribution::of(&cold),
            warm_start_ms: Distribution::of(&warm),
            exec_ms: Distribution::of(&exec),
            filesystem_ms: Distribution::of(&filesystem),
            filesystem_mib_per_s: Distribution::of(&throughput),
            browser_ms: Distribution::of(&rendering),
            idle,
            density,
            controls_verified: *self.verified.borrow(),
        })
    }

    /// Creates a sandbox, waits for `Ready`, checks its controls, and
    /// returns the milliseconds from create to `Ready`.
    fn start(&self, sandbox: &str, image: &str) -> Result<f64, BenchError> {
        let started = Instant::now();
        self.create(sandbox, image)?;
        self.wait_ready(sandbox, started + self.timeout)?;
        let elapsed = milliseconds(started.elapsed());
        self.verify(sandbox)?;
        Ok(elapsed)
    }

    fn create(&self, sandbox: &str, image: &str) -> Result<(), BenchError> {
        // Recorded first, so a create that fails after the resource exists
        // is still cleaned up.
        self.live.borrow_mut().push(sandbox.to_owned());
        self.backend.create(sandbox, image)
    }

    fn wait_ready(&self, sandbox: &str, deadline: Instant) -> Result<(), BenchError> {
        loop {
            match self.backend.state(sandbox)? {
                SandboxState::Ready => return Ok(()),
                SandboxState::Failed | SandboxState::Stopped => {
                    return Err(BenchError::new(BenchErrorCode::SandboxFailed));
                }
                SandboxState::Pending if Instant::now() < deadline => thread::sleep(POLL),
                SandboxState::Pending => return Err(BenchError::new(BenchErrorCode::TimedOut)),
            }
        }
    }

    fn verify(&self, sandbox: &str) -> Result<(), BenchError> {
        let pod = self.guest.pod(sandbox)?;
        verify_controls(&pod, self.backend.profile())?;
        *self.verified.borrow_mut() += 1;
        // The attested baseline node is the only one sandboxes schedule on.
        let node = pod["spec"]["nodeName"].as_str().unwrap_or_default();
        self.node
            .borrow_mut()
            .get_or_insert_with(|| node.to_owned());
        Ok(())
    }

    fn node_usage(&self) -> Result<Usage, BenchError> {
        let node = self
            .node
            .borrow()
            .clone()
            .ok_or_else(|| BenchError::new(BenchErrorCode::SandboxNotFound))?;
        self.guest.settle();
        self.guest.node_usage(&node)
    }

    fn stop(&self, sandbox: &str) -> Result<(), BenchError> {
        self.backend.destroy(sandbox)?;
        self.live.borrow_mut().retain(|live| live != sandbox);
        Ok(())
    }

    /// Creates `max_density` sandboxes at once and counts how many become
    /// ready together within the timeout. Those that stay pending mark the
    /// node's capacity; a failed one is an error.
    fn density(&self) -> Result<Density, BenchError> {
        let config = self.config;
        let sandboxes: Vec<String> = (0..config.max_density)
            .map(|index| format!("{}-density-{index:02}", self.prefix))
            .collect();
        let baseline = self.node_usage()?;
        let started = Instant::now();
        for sandbox in &sandboxes {
            self.create(sandbox, &config.workload_image)?;
        }
        let deadline = started + self.timeout;
        let mut ready = vec![false; sandboxes.len()];
        let mut ready_after = Duration::ZERO;
        while ready.iter().any(|ready| !ready) && Instant::now() < deadline {
            for (sandbox, ready) in sandboxes
                .iter()
                .zip(ready.iter_mut())
                .filter(|(_, ready)| !**ready)
            {
                match self.backend.state(sandbox)? {
                    SandboxState::Ready => {
                        *ready = true;
                        ready_after = started.elapsed();
                    }
                    SandboxState::Failed | SandboxState::Stopped => {
                        return Err(BenchError::new(BenchErrorCode::SandboxFailed));
                    }
                    SandboxState::Pending => {}
                }
            }
            if ready.iter().any(|ready| !ready) {
                thread::sleep(POLL);
            }
        }
        let mut total = Usage::default();
        let mut count: u16 = 0;
        for (sandbox, _ready) in sandboxes.iter().zip(&ready).filter(|(_, ready)| **ready) {
            self.verify(sandbox)?;
            let usage = self.guest.usage(sandbox)?;
            total.cpu_millicores += usage.cpu_millicores;
            total.memory_mib += usage.memory_mib;
            count += 1;
        }
        let loaded = self.node_usage()?;
        for sandbox in &sandboxes {
            self.stop(sandbox)?;
        }
        let ready_after_ms = milliseconds(ready_after);
        let node_increase = Usage {
            cpu_millicores: loaded
                .cpu_millicores
                .saturating_sub(baseline.cpu_millicores),
            memory_mib: loaded.memory_mib.saturating_sub(baseline.memory_mib),
        };
        let per_sandbox = |total: u64| {
            if count == 0 {
                0.0
            } else {
                f64::from(u32::try_from(total).unwrap_or(u32::MAX)) / f64::from(count)
            }
        };
        Ok(Density {
            requested: config.max_density,
            ready: count,
            ready_after_ms,
            sandboxes_per_minute: f64::from(count) * 60_000.0 / ready_after_ms.max(1.0),
            total,
            node_increase,
            node_memory_mib_per_sandbox: per_sandbox(node_increase.memory_mib),
            node_cpu_millicores_per_sandbox: per_sandbox(node_increase.cpu_millicores),
        })
    }

    fn destroy_all(&self) {
        let remaining: Vec<String> = self.live.borrow_mut().drain(..).collect();
        for sandbox in remaining {
            let _ignored = self.backend.destroy(&sandbox);
        }
    }
}

/// Takes `count` timed samples, stopping at the first failure.
fn samples(
    count: u16,
    mut sample: impl FnMut() -> Result<Duration, BenchError>,
) -> Result<Vec<f64>, BenchError> {
    (0..count)
        .map(|_index| sample().map(milliseconds))
        .collect()
}

fn milliseconds(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000.0
}
