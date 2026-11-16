use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;

use tahiti_threat_harness::{SuiteReport, run_registry};

fn main() -> ExitCode {
    let mut arguments = std::env::args_os();
    let _binary = arguments.next();
    let Some(registry) = arguments.next() else {
        return emit_error(&tahiti_threat_harness::HarnessError::invalid_registry());
    };
    if arguments.next().is_some() {
        return emit_error(&tahiti_threat_harness::HarnessError::invalid_registry());
    }

    match run_registry(Path::new(&registry)) {
        Ok(report) => {
            let passed = report.passed;
            if emit_report(&report).is_err() {
                return ExitCode::from(2);
            }
            if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(error) => emit_error(&error),
    }
}

fn emit_error(error: &tahiti_threat_harness::HarnessError) -> ExitCode {
    let _ignored = emit_report(&SuiteReport::from_error(error));
    ExitCode::from(2)
}

fn emit_report(report: &SuiteReport) -> Result<(), ()> {
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer(&mut stdout, report).map_err(|_error| ())?;
    writeln!(stdout).map_err(|_error| ())
}
