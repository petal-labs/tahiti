//! `tahiti-bench <config.json>`: measures every configured profile on the
//! cluster in the current Kubernetes context and prints one JSON report.
//! Run it through `scripts/benchmark-capacity.sh`, which pins the context
//! and records the environment and price.

use std::{io::Write as _, path::Path, process::ExitCode, sync::Arc, time::Duration};

use serde::Serialize;
use tahiti_bench::{
    BenchConfig, BenchError, BenchErrorCode, DriverBackend, Kubectl, ProfileReport, run_profile,
};
use tahiti_driver_k8s::{InMemoryRuntimeAuditSink, KubernetesSandboxDriver};
use tokio::runtime::Builder;

#[derive(Serialize)]
struct Report {
    schema_version: u16,
    passed: bool,
    profiles: Vec<ProfileReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<BenchErrorCode>,
}

fn main() -> ExitCode {
    let mut arguments = std::env::args_os().skip(1);
    let (Some(path), None) = (arguments.next(), arguments.next()) else {
        return emit(&failure(BenchErrorCode::InvalidConfig));
    };
    let report = match BenchConfig::load(Path::new(&path)).and_then(|config| measure(&config)) {
        Ok(profiles) => Report {
            schema_version: 1,
            passed: true,
            profiles,
            error: None,
        },
        Err(error) => failure(error.code()),
    };
    emit(&report)
}

fn measure(config: &BenchConfig) -> Result<Vec<ProfileReport>, BenchError> {
    let guest = Kubectl::new(
        "kubectl".into(),
        &config.namespace,
        Duration::from_secs(u64::from(config.timeout_seconds)),
    );
    let mut reports = Vec::with_capacity(config.profiles.len());
    for profile in config.runtime_profiles() {
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_error| BenchError::new(BenchErrorCode::ClusterUnavailable))?;
        let driver_config = config.driver_config(profile)?;
        let driver = runtime
            .block_on(KubernetesSandboxDriver::try_default(
                &driver_config,
                Arc::new(InMemoryRuntimeAuditSink::new()),
            ))
            .map_err(|_error| BenchError::new(BenchErrorCode::ClusterUnavailable))?;
        let backend = DriverBackend::new(driver, runtime)?;
        reports.push(run_profile(config, &backend, &guest)?);
    }
    Ok(reports)
}

fn failure(code: BenchErrorCode) -> Report {
    Report {
        schema_version: 1,
        passed: false,
        profiles: Vec::new(),
        error: Some(code),
    }
}

fn emit(report: &Report) -> ExitCode {
    let mut stdout = std::io::stdout().lock();
    let written = serde_json::to_writer(&mut stdout, report).is_ok() && writeln!(stdout).is_ok();
    match (written, report.passed, report.error) {
        (true, true, _) => ExitCode::SUCCESS,
        (true, false, Some(BenchErrorCode::InvalidConfig)) | (false, _, _) => ExitCode::from(2),
        (true, false, _) => ExitCode::from(1),
    }
}
