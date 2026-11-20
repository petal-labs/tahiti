use std::{
    cell::Cell,
    sync::Arc,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tahiti_bench::{
    BenchConfig, BenchError, BenchErrorCode, DriverBackend, Guest, ProfileReport, Usage,
    run_profile,
};
use tahiti_driver_k8s::{
    Adr005LocalDevelopment, InMemoryRuntimeAuditSink, KubernetesDriverConfig,
    KubernetesSandboxDriver, RuntimeProfile,
};
use tahiti_red_team::cluster::{ClusterRuntime, FakeKubernetes};
use tokio::runtime::{Builder, Runtime};

const WORKLOAD: &str = "registry.test/bench-workload@sha256:1111111111111111111111111111111111111111111111111111111111111111";
const BROWSER: &str = "registry.test/bench-browser@sha256:2222222222222222222222222222222222222222222222222222222222222222";

fn document(overrides: &Value) -> Value {
    let mut config = json!({
        "schema_version": 1,
        "namespace": "tahiti-bench",
        "profiles": [{"profile": "production"}],
        "workload_image": WORKLOAD,
        "browser_image": BROWSER,
        "cold_starts": 3,
        "warm_starts": 3,
        "exec_samples": 5,
        "filesystem_samples": 4,
        "filesystem_mib": 1,
        "browser_samples": 2,
        "max_density": 4,
        "timeout_seconds": 1,
    });
    for (key, value) in overrides.as_object().expect("overrides") {
        config[key] = value.clone();
    }
    config
}

fn config(overrides: &Value) -> BenchConfig {
    BenchConfig::from_json(&serde_json::to_vec(&document(overrides)).expect("JSON"))
        .expect("valid config")
}

fn runtime() -> Runtime {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

fn backend(api: &FakeKubernetes, profile: RuntimeProfile) -> DriverBackend {
    let runtime = runtime();
    let client = api.client(&runtime);
    let config = match profile {
        RuntimeProfile::Production => KubernetesDriverConfig::new(FakeKubernetes::namespace()),
        RuntimeProfile::LocalDevelopmentGvisor => KubernetesDriverConfig::local_development_gvisor(
            FakeKubernetes::namespace(),
            Adr005LocalDevelopment::acknowledge_not_production(),
        ),
    }
    .expect("driver config");
    let driver =
        KubernetesSandboxDriver::new(client, &config, Arc::new(InMemoryRuntimeAuditSink::new()));
    DriverBackend::new(driver, runtime).expect("backend")
}

/// A guest that answers from the manifests the real driver submitted, so
/// control checks run against what production would deploy.
struct FakeGuest {
    api: FakeKubernetes,
    weaken: Option<fn(&mut Value)>,
    fail_exec_after: Option<usize>,
    execs: Cell<usize>,
    node_samples: Cell<u64>,
}

impl FakeGuest {
    fn new(api: &FakeKubernetes) -> Self {
        Self {
            api: api.clone(),
            weaken: None,
            fail_exec_after: None,
            execs: Cell::new(0),
            node_samples: Cell::new(0),
        }
    }
}

impl Guest for FakeGuest {
    fn exec(
        &self,
        _sandbox: &str,
        _argv: &[&str],
        _expect_stdout: Option<&str>,
    ) -> Result<Duration, BenchError> {
        let count = self.execs.get() + 1;
        self.execs.set(count);
        if self.fail_exec_after.is_some_and(|limit| count > limit) {
            return Err(BenchError::new(BenchErrorCode::GuestCommandFailed));
        }
        Ok(Duration::from_millis(
            10 + u64::try_from(count % 7).expect("small"),
        ))
    }

    fn pod(&self, sandbox: &str) -> Result<Value, BenchError> {
        let mut pod = self
            .api
            .submitted()
            .into_iter()
            .find(|manifest| manifest["metadata"]["labels"]["tahiti.dev/sandbox"] == sandbox)
            .map(|manifest| json!({"spec": manifest["spec"]["podTemplate"]["spec"]}))
            .ok_or_else(|| BenchError::new(BenchErrorCode::SandboxNotFound))?;
        if let Some(weaken) = self.weaken {
            weaken(&mut pod);
        }
        Ok(pod)
    }

    fn usage(&self, _sandbox: &str) -> Result<Usage, BenchError> {
        Ok(Usage {
            cpu_millicores: 3,
            memory_mib: 42,
        })
    }

    /// The node uses 500 MiB more on the second sample than the first.
    fn node_usage(&self, node: &str) -> Result<Usage, BenchError> {
        assert_eq!(node, "", "the fake API schedules pods on no named node");
        let sample = self.node_samples.get();
        self.node_samples.set(sample + 1);
        Ok(Usage {
            cpu_millicores: 100 + 40 * sample,
            memory_mib: 1_000 + 500 * sample,
        })
    }

    fn settle(&self) {}
}

fn kata() -> FakeKubernetes {
    let api = FakeKubernetes::new(ClusterRuntime::Kata);
    api.ready_on_create(true);
    api
}

fn measured(report: &ProfileReport, config: &BenchConfig) {
    assert_eq!(report.cold_start_ms.samples, u32::from(config.cold_starts));
    assert_eq!(report.warm_start_ms.samples, u32::from(config.warm_starts));
    assert_eq!(report.exec_ms.samples, u32::from(config.exec_samples));
    assert_eq!(
        report.filesystem_ms.samples,
        u32::from(config.filesystem_samples)
    );
    assert_eq!(
        report.filesystem_mib_per_s.samples,
        u32::from(config.filesystem_samples)
    );
    assert_eq!(report.browser_ms.samples, u32::from(config.browser_samples));
    for distribution in [
        &report.cold_start_ms,
        &report.warm_start_ms,
        &report.exec_ms,
        &report.filesystem_ms,
        &report.browser_ms,
    ] {
        assert!(distribution.p50 <= distribution.p95);
        assert!(distribution.p95 <= distribution.p99);
        assert!(distribution.p99 <= distribution.max);
    }
}

#[test]
fn a_production_run_measures_every_metric_with_every_control_verified() {
    let api = kata();
    let config = config(&json!({}));
    let report = run_profile(
        &config,
        &backend(&api, RuntimeProfile::Production),
        &FakeGuest::new(&api),
    )
    .expect("benchmark runs");

    measured(&report, &config);
    assert_eq!(report.profile, "production");
    assert_eq!(report.runtime_class, "kata-qemu");
    assert!(report.production);
    assert_eq!(report.density.requested, config.max_density);
    assert_eq!(report.density.ready, config.max_density);
    assert!(report.density.sandboxes_per_minute > 0.0);
    // The node-level cost of each co-resident sandbox, including what a VM
    // runtime adds outside the guest: (1500 - 1000) MiB over 4 sandboxes.
    assert_eq!(report.density.node_increase.memory_mib, 500);
    assert_eq!(report.density.node_increase.cpu_millicores, 40);
    assert!((report.density.node_memory_mib_per_sandbox - 125.0).abs() < f64::EPSILON);
    assert!((report.density.node_cpu_millicores_per_sandbox - 10.0).abs() < f64::EPSILON);
    assert_eq!(report.idle.memory_mib, 42);

    // Every sandbox the benchmark created went through the production
    // driver, was checked, and is gone.
    let submitted = api.submitted();
    let expected = usize::from(config.cold_starts)
        + usize::from(config.warm_starts)
        + 2
        + usize::from(config.max_density);
    assert_eq!(submitted.len(), expected);
    assert_eq!(
        report.controls_verified,
        u32::try_from(expected).expect("small")
    );
    for manifest in &submitted {
        assert_eq!(
            manifest["spec"]["podTemplate"]["spec"]["runtimeClassName"],
            "kata-qemu"
        );
    }
    assert_eq!(
        api.sandboxes(),
        0,
        "the benchmark must leave nothing running"
    );
}

#[test]
fn a_downgraded_runtime_refuses_the_benchmark_before_anything_is_created() {
    for hostile in ClusterRuntime::HOSTILE {
        let api = FakeKubernetes::new(hostile);
        api.ready_on_create(true);
        let error = run_profile(
            &config(&json!({})),
            &backend(&api, RuntimeProfile::Production),
            &FakeGuest::new(&api),
        )
        .expect_err("no fallback runtime is benchmarked");
        assert_eq!(error.code(), BenchErrorCode::RuntimeUnavailable);
        assert_eq!(api.submitted(), Vec::<Value>::new());
    }
}

#[test]
fn a_sandbox_with_any_control_weakened_aborts_the_run_and_is_cleaned_up() {
    let weakenings: [fn(&mut Value); 8] = [
        |pod| pod["spec"]["containers"][0]["resources"]["limits"] = json!({}),
        |pod| pod["spec"]["containers"][0]["resources"] = json!({}),
        |pod| pod["spec"]["runtimeClassName"] = json!("runc"),
        |pod| pod["spec"]["hostNetwork"] = json!(true),
        |pod| pod["spec"]["containers"][0]["securityContext"]["privileged"] = json!(true),
        |pod| pod["spec"]["automountServiceAccountToken"] = json!(true),
        |pod| {
            pod["spec"]["volumes"]
                .as_array_mut()
                .expect("volumes")
                .push(json!({"name": "host", "hostPath": {"path": "/"}}));
        },
        |pod| {
            pod["spec"]["containers"][0]["securityContext"]["readOnlyRootFilesystem"] =
                json!(false);
        },
    ];
    for weaken in weakenings {
        let api = kata();
        let mut guest = FakeGuest::new(&api);
        guest.weaken = Some(weaken);
        let error = run_profile(
            &config(&json!({})),
            &backend(&api, RuntimeProfile::Production),
            &guest,
        )
        .expect_err("weakened sandbox is never measured");
        assert_eq!(error.code(), BenchErrorCode::ControlDisabled);
        assert_eq!(api.sandboxes(), 0);
    }
}

#[test]
fn a_failure_mid_run_destroys_every_sandbox_it_created() {
    let api = kata();
    let mut guest = FakeGuest::new(&api);
    guest.fail_exec_after = Some(2);
    let error = run_profile(
        &config(&json!({})),
        &backend(&api, RuntimeProfile::Production),
        &guest,
    )
    .expect_err("guest failure is reported");
    assert_eq!(error.code(), BenchErrorCode::GuestCommandFailed);
    assert_ne!(api.submitted(), Vec::<Value>::new());
    assert_eq!(api.sandboxes(), 0);
}

#[test]
fn a_sandbox_that_never_becomes_ready_times_out_and_is_cleaned_up() {
    let api = FakeKubernetes::new(ClusterRuntime::Kata);
    let started = Instant::now();
    let error = run_profile(
        &config(&json!({})),
        &backend(&api, RuntimeProfile::Production),
        &FakeGuest::new(&api),
    )
    .expect_err("never ready");
    assert_eq!(error.code(), BenchErrorCode::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(api.sandboxes(), 0);
}

#[test]
fn gvisor_is_benchmarked_only_with_the_adr005_acknowledgment_and_is_labeled() {
    for profile in [
        json!({"profile": "local-development-gvisor"}),
        json!({"profile": "local-development-gvisor", "acknowledge_not_production": false}),
    ] {
        let error = BenchConfig::from_json(
            &serde_json::to_vec(&document(&json!({"profiles": [profile]}))).expect("JSON"),
        )
        .expect_err("gVisor needs the acknowledgment");
        assert_eq!(error.code(), BenchErrorCode::InvalidConfig);
    }

    let config = config(&json!({"profiles": [
        {"profile": "production"},
        {"profile": "local-development-gvisor", "acknowledge_not_production": true},
    ]}));
    assert_eq!(
        config.runtime_profiles(),
        [
            RuntimeProfile::Production,
            RuntimeProfile::LocalDevelopmentGvisor
        ]
    );

    let api = FakeKubernetes::new(ClusterRuntime::Gvisor);
    api.ready_on_create(true);
    let report = run_profile(
        &config,
        &backend(&api, RuntimeProfile::LocalDevelopmentGvisor),
        &FakeGuest::new(&api),
    )
    .expect("gVisor runs under its own profile");
    assert_eq!(report.profile, "local-development");
    assert_eq!(report.runtime_class, "gvisor");
    assert!(!report.production);
}

#[test]
fn the_config_schema_is_closed_and_every_workload_is_bounded() {
    let invalid = [
        json!({"schema_version": 2}),
        json!({"namespace": "Not A Label"}),
        json!({"profiles": []}),
        json!({"profiles": [{"profile": "production"}, {"profile": "production"}]}),
        json!({"profiles": [{"profile": "runc"}]}),
        json!({"workload_image": "registry.test/bench-workload:latest"}),
        json!({"browser_image": "registry.test/bench-browser"}),
        json!({"cold_starts": 0}),
        json!({"cold_starts": 51}),
        json!({"warm_starts": 51}),
        json!({"exec_samples": 501}),
        json!({"filesystem_samples": 201}),
        json!({"filesystem_mib": 0}),
        json!({"filesystem_mib": 65}),
        json!({"browser_samples": 51}),
        json!({"max_density": 0}),
        json!({"max_density": 33}),
        json!({"timeout_seconds": 0}),
        json!({"timeout_seconds": 601}),
        json!({"disable_controls": true}),
        json!({"resources": {"limits": {}}}),
    ];
    for overrides in invalid {
        let error =
            BenchConfig::from_json(&serde_json::to_vec(&document(&overrides)).expect("JSON"))
                .expect_err("invalid config rejected");
        assert_eq!(error.code(), BenchErrorCode::InvalidConfig, "{overrides}");
    }
    let oversized = vec![b' '; 65_537];
    assert_eq!(
        BenchConfig::from_json(&oversized)
            .expect_err("oversized")
            .code(),
        BenchErrorCode::InvalidConfig
    );
    // Read at run time, so the workspace still compiles where only crates/
    // is copied, as the unsafe-code gate does.
    let checked_in =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../runtime/benchmark.json");
    assert!(BenchConfig::load(&checked_in).is_ok());
}
