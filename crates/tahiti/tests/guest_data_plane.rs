//! Exec through the real service into a real in-process guest helper.
//!
//! This binary is also the guest's exec shim: the guest runs every command
//! through `<this executable> --exec-shim`, so it has its own `main` instead
//! of the test harness.

mod support;

use std::{ffi::OsString, future::Future, pin::Pin, process::ExitCode, time::Duration};

use support::client::{Client, ClientErrorKind};
use support::{MARKER, TestService, WORKLOAD_A, eventually, key, spec};
use tahiti_guest_channel::{
    EXEC_SCOPE, ExecAuditEvent, ExecAuditOutcome, FS_READ_SCOPE, SHIM_FLAG, exec_shim_main,
};
use tahiti_protocol::{
    ErrorCode, ExecRequest, ExecTerminationKind, FileReadRequest, MAX_EXEC_STREAM_BYTES,
    ProtocolVersion,
};

type Test = fn() -> Pin<Box<dyn Future<Output = ()>>>;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|flag| flag == SHIM_FLAG) {
        return exec_shim_main(&args);
    }
    let tests: [(&str, Test); 4] = [
        ("a_command_runs_in_the_leases_own_guest", || {
            Box::pin(a_command_runs_in_the_leases_own_guest())
        }),
        ("ending_the_lease_stops_a_running_command", || {
            Box::pin(ending_the_lease_stops_a_running_command())
        }),
        ("v1_9_returns_bounded_stdout_stderr_and_exit_code", || {
            Box::pin(v1_9_returns_bounded_stdout_stderr_and_exit_code())
        }),
        ("v1_8_exec_preserves_accepted_empty_response", || {
            Box::pin(v1_8_exec_preserves_accepted_empty_response())
        }),
    ];
    if args.iter().any(|arg| arg == "--list") {
        for (name, _test) in &tests {
            println!("{name}: test");
        }
        return ExitCode::SUCCESS;
    }
    let filter = args
        .iter()
        .filter_map(|arg| arg.to_str())
        .find(|arg| !arg.starts_with('-'));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let mut ran = 0;
    for (name, test) in tests {
        if filter.is_some_and(|filter| !name.contains(filter)) {
            continue;
        }
        runtime.block_on(test());
        println!("test {name} ... ok");
        ran += 1;
    }
    println!("test result: ok. {ran} passed; 0 failed");
    ExitCode::SUCCESS
}

fn exec(sandbox: &str, argv: &[&str], scopes: &[&str]) -> ExecRequest {
    exec_with_timeout(sandbox, argv, scopes, 30_000)
}

fn exec_with_timeout(
    sandbox: &str,
    argv: &[&str],
    scopes: &[&str],
    timeout_ms: u32,
) -> ExecRequest {
    ExecRequest {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox.to_owned(),
        argv: argv.iter().map(|arg| (*arg).to_owned()).collect(),
        cwd: None,
        timeout_ms,
        scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
    }
}

async fn read(client: &Client, lease: &str, sandbox: &str, path: &str) -> Option<Vec<u8>> {
    let request = FileReadRequest {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox.to_owned(),
        path: path.to_owned(),
        offset: 0,
        max_bytes: 1_024,
        scopes: vec![FS_READ_SCOPE.to_owned()],
    };
    let result = client.read_file(lease, &request).await.ok()?;
    result.decoded_data().ok()
}

async fn a_command_runs_in_the_leases_own_guest() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_A);
    let claim = client
        .create_sandbox(
            &key("exec"),
            &spec("sbx-exec", &[EXEC_SCOPE, FS_READ_SCOPE]),
        )
        .await
        .expect("create");

    let result = client
        .exec(
            &claim.lease_id,
            &exec(
                "sbx-exec",
                &["/bin/sh", "-c", "printf done > out.txt && printf ok"],
                &[EXEC_SCOPE],
            ),
        )
        .await
        .expect("completed");
    assert_eq!(result.termination, ExecTerminationKind::Exited);
    assert_eq!(result.exit_code, Some(0));
    assert_eq!(result.decoded_stdout().expect("stdout"), b"ok");
    assert_eq!(result.decoded_stderr().expect("stderr"), b"");
    assert!(!result.stdout_truncated);
    assert!(!result.stderr_truncated);

    let output = read(&client, &claim.lease_id, "sbx-exec", "out.txt").await;
    assert_eq!(output.as_deref(), Some(b"done".as_slice()));
    assert_eq!(outcomes(&service)[0], ExecAuditOutcome::Started);
    assert!(
        outcomes(&service).contains(&ExecAuditOutcome::Exited),
        "the command's start and exit are audited"
    );

    let unscoped = client
        .exec(
            &claim.lease_id,
            &exec("sbx-exec", &["/bin/true"], &[FS_READ_SCOPE]),
        )
        .await
        .expect_err("no exec scope");
    assert_eq!(unscoped.kind(), ClientErrorKind::Server);
    assert_eq!(unscoped.code(), Some(ErrorCode::Forbidden));
}

async fn ending_the_lease_stops_a_running_command() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_A);
    let claim = client
        .create_sandbox(&key("long"), &spec("sbx-long", &[EXEC_SCOPE]))
        .await
        .expect("create");
    let running_client = service.client(WORKLOAD_A);
    let lease_id = claim.lease_id.clone();
    let running = tokio::spawn(async move {
        running_client
            .exec(
                &lease_id,
                &exec("sbx-long", &["/bin/sleep", "30"], &[EXEC_SCOPE]),
            )
            .await
    });
    assert!(
        eventually(Duration::from_secs(5), || outcomes(&service)
            .contains(&ExecAuditOutcome::Started))
        .await
    );

    client
        .release_sandbox(&key("long"), "sbx-long")
        .await
        .expect("release");
    let cancelled = running
        .await
        .expect("join")
        .expect("cancelled exec still returns bounded result");
    assert_eq!(cancelled.termination, ExecTerminationKind::Cancelled);
    assert_eq!(cancelled.exit_code, None);
    assert_eq!(cancelled.signal, None);
    assert!(
        outcomes(&service).contains(&ExecAuditOutcome::Cancelled),
        "a released lease cancels its running command"
    );
    let stale = client
        .exec(
            &claim.lease_id,
            &exec("sbx-long", &["/bin/true"], &[EXEC_SCOPE]),
        )
        .await
        .expect_err("a released lease cannot exec");
    assert_eq!(stale.code(), Some(ErrorCode::StaleLease));
}

async fn v1_9_returns_bounded_stdout_stderr_and_exit_code() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_A);
    let claim = client
        .create_sandbox(&key("v19"), &spec("sbx-v19", &[EXEC_SCOPE]))
        .await
        .expect("create");

    // Non-zero exit code + both streams + planted marker must never leak to audits.
    let cmd = format!("printf 'out-{MARKER}'; printf 'err-{MARKER}' >&2; exit 42");
    let nonzero = client
        .exec(
            &claim.lease_id,
            &exec("sbx-v19", &["/bin/sh", "-c", &cmd], &[EXEC_SCOPE]),
        )
        .await
        .expect("nonzero exit");
    assert_eq!(nonzero.termination, ExecTerminationKind::Exited);
    assert_eq!(nonzero.exit_code, Some(42));
    assert_eq!(
        nonzero.decoded_stdout().expect("stdout"),
        format!("out-{MARKER}").as_bytes()
    );
    assert_eq!(
        nonzero.decoded_stderr().expect("stderr"),
        format!("err-{MARKER}").as_bytes()
    );
    assert!(!nonzero.stdout_truncated);
    assert!(!nonzero.stderr_truncated);

    // Stdout overflow (> 16 KiB) truncates stdout cleanly while preserving stderr.
    let overflow = client
        .exec(
            &claim.lease_id,
            &exec(
                "sbx-v19",
                &[
                    "/bin/sh",
                    "-c",
                    "head -c 20000 /dev/zero | tr '\\0' a; printf keep-stderr >&2",
                ],
                &[EXEC_SCOPE],
            ),
        )
        .await
        .expect("truncated output");
    assert_eq!(overflow.termination, ExecTerminationKind::Exited);
    assert_eq!(overflow.exit_code, Some(0));
    assert_eq!(
        overflow.decoded_stdout().expect("stdout").len(),
        MAX_EXEC_STREAM_BYTES
    );
    assert!(overflow.stdout_truncated);
    assert_eq!(overflow.decoded_stderr().expect("stderr"), b"keep-stderr");
    assert!(!overflow.stderr_truncated);

    // Timeout returns TimedOut with no exit_code.
    let timed_out = client
        .exec(
            &claim.lease_id,
            &exec_with_timeout("sbx-v19", &["/bin/sleep", "5"], &[EXEC_SCOPE], 150),
        )
        .await
        .expect("timed out");
    assert_eq!(timed_out.termination, ExecTerminationKind::TimedOut);
    assert_eq!(timed_out.exit_code, None);
    assert_eq!(timed_out.signal, None);

    // Output bytes never leak into exec or control audit streams.
    for event in service.exec_audit.events() {
        let json = serde_json::to_string(&event).expect("exec audit json");
        assert!(!json.contains(MARKER), "exec audit leaked command output");
    }
    for event in service
        .control_audit
        .events()
        .expect("control audit events")
    {
        let json = serde_json::to_string(&event).expect("control audit json");
        assert!(
            !json.contains(MARKER),
            "control audit leaked command output"
        );
    }
}

async fn v1_8_exec_preserves_accepted_empty_response() {
    let service = TestService::start().await;
    let client = service.client(WORKLOAD_A);
    let claim = client
        .create_sandbox(&key("v18"), &spec("sbx-v18", &[EXEC_SCOPE, FS_READ_SCOPE]))
        .await
        .expect("create");

    client
        .exec_v1_8(
            &claim.lease_id,
            &exec(
                "sbx-v18",
                &["/bin/sh", "-c", "printf compat > v18.txt"],
                &[EXEC_SCOPE],
            ),
        )
        .await
        .expect("v1.8 returns 202 Accepted with empty body");

    let mut output = None;
    for _attempt in 0..250 {
        output = read(&client, &claim.lease_id, "sbx-v18", "v18.txt").await;
        if output.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(output.as_deref(), Some(b"compat".as_slice()));
}

fn outcomes(service: &TestService) -> Vec<ExecAuditOutcome> {
    service
        .exec_audit
        .events()
        .iter()
        .map(ExecAuditEvent::outcome)
        .collect()
}
