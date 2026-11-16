use std::{path::Path, process::ExitCode};

use serde::Serialize;
use tahiti_phase0_gate::{GateErrorCode, verify_gate};

#[derive(Serialize)]
struct ErrorReport {
    phase: &'static str,
    status: &'static str,
    code: GateErrorCode,
    message: &'static str,
}

fn main() -> ExitCode {
    let mut arguments = std::env::args_os().skip(1);
    let Some(manifest) = arguments.next() else {
        return invalid_invocation();
    };
    let Some(root) = arguments.next() else {
        return invalid_invocation();
    };
    if arguments.next().is_some() {
        return invalid_invocation();
    }
    match verify_gate(Path::new(&manifest), Path::new(&root)) {
        Ok(report) => {
            let _ = serde_json::to_writer(std::io::stdout(), &report);
            ExitCode::SUCCESS
        }
        Err(error) => {
            write_error(error.code(), error.message());
            ExitCode::FAILURE
        }
    }
}

fn invalid_invocation() -> ExitCode {
    write_error(
        GateErrorCode::InvalidManifest,
        "usage: phase0-gate <manifest> <repository-root>",
    );
    ExitCode::FAILURE
}

fn write_error(code: GateErrorCode, message: &'static str) {
    let report = ErrorReport {
        phase: "phase-0",
        status: "failed",
        code,
        message,
    };
    let _ = serde_json::to_writer(std::io::stderr(), &report);
}
