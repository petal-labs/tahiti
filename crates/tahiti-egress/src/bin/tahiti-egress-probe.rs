use std::{io::Write as _, process::ExitCode};

use tahiti_egress::probe::{Plan, execute};

/// Exit code 0: every attempt matched `--expect`. 1: at least one did not.
/// 2: invalid usage.
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let plan = match Plan::parse(&arguments) {
        Ok(plan) => plan,
        Err(error) => {
            let _ignored = writeln!(std::io::stderr(), "tahiti-egress-probe: {error}");
            return ExitCode::from(2);
        }
    };
    match execute(&plan, &mut std::io::stdout().lock()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) | Err(_) => ExitCode::from(1),
    }
}
