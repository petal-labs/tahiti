use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;

use serde_json::json;
use tahiti_driver_k8s_spike::{ConformanceConfig, DriverError, run_conformance};

const MAX_CONFIG_BYTES: u64 = 65_536;

fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if arguments.is_empty() || arguments.len() > 2 {
        return emit_error(&DriverError::invalid_for_cli());
    }
    let config_path = Path::new(&arguments[0]);
    let kubectl = arguments
        .get(1)
        .map_or_else(|| Path::new("kubectl"), |value| Path::new(value));
    match load_config(config_path).and_then(|config| run_conformance(&config, kubectl)) {
        Ok(report) => emit(&report).map_or(ExitCode::from(2), |()| {
            if report.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }),
        Err(error) => emit_error(&error),
    }
}

fn load_config(path: &Path) -> Result<ConformanceConfig, DriverError> {
    let metadata = fs::metadata(path).map_err(|_error| DriverError::invalid_for_cli())?;
    if !metadata.is_file() || metadata.len() > MAX_CONFIG_BYTES {
        return Err(DriverError::invalid_for_cli());
    }
    let bytes = fs::read(path).map_err(|_error| DriverError::invalid_for_cli())?;
    serde_json::from_slice(&bytes).map_err(|_error| DriverError::invalid_for_cli())
}

fn emit_error(error: &DriverError) -> ExitCode {
    let report = json!({"schema_version": 1, "passed": false, "error": {"code": error.code(), "message": error.message()}});
    let _ignored = emit(&report);
    ExitCode::from(2)
}

fn emit(value: &impl serde::Serialize) -> Result<(), ()> {
    let mut output = std::io::stdout().lock();
    serde_json::to_writer(&mut output, value).map_err(|_error| ())?;
    writeln!(output).map_err(|_error| ())
}
