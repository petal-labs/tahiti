use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;

use tahiti_recovery::{RecoveryRegistry, catalog};
use tahiti_red_team::run_suite;
use tahiti_threat_harness::{HarnessError, SuiteReport};

fn main() -> ExitCode {
    // A panicking scenario is reported as `crashed`; its message must not reach
    // the logs, where it could carry fixture data.
    std::panic::set_hook(Box::new(|_info| {}));

    let mut arguments = std::env::args_os();
    let _binary = arguments.next();
    let Some(registry) = arguments.next() else {
        return emit_error(&HarnessError::invalid_registry());
    };
    if arguments.next().is_some() {
        return emit_error(&HarnessError::invalid_registry());
    }

    let report = RecoveryRegistry::load(Path::new(&registry))
        .and_then(|registry| run_suite(&registry, &catalog()));
    match report {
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

fn emit_error(error: &HarnessError) -> ExitCode {
    let _ignored = emit_report(&SuiteReport::from_error(error));
    ExitCode::from(2)
}

fn emit_report(report: &SuiteReport) -> Result<(), ()> {
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer(&mut stdout, report).map_err(|_error| ())?;
    writeln!(stdout).map_err(|_error| ())
}
