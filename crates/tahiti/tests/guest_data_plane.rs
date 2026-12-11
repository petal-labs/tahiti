//! Exec through the real service into a real in-process guest helper.
//!
//! This binary is also the guest's exec shim: the guest runs every command
//! through `<this executable> --exec-shim`, so it has its own `main` instead
//! of the test harness.

mod support;

use std::{ffi::OsString, future::Future, pin::Pin, process::ExitCode, time::Duration};

use support::client::{Client, ClientErrorKind};
use support::{TestService, WORKLOAD_A, eventually, key, spec};
use tahiti_guest_channel::{
    EXEC_SCOPE, ExecAuditEvent, ExecAuditOutcome, FS_READ_SCOPE, SHIM_FLAG, exec_shim_main,
};
use tahiti_protocol::{ErrorCode, ExecRequest, FileReadRequest, ProtocolVersion};

type Test = fn() -> Pin<Box<dyn Future<Output = ()>>>;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|flag| flag == SHIM_FLAG) {
        return exec_shim_main(&args);
    }
    let tests: [(&str, Test); 2] = [
        ("a_command_runs_in_the_leases_own_guest", || {
            Box::pin(a_command_runs_in_the_leases_own_guest())
        }),
        ("ending_the_lease_stops_a_running_command", || {
            Box::pin(ending_the_lease_stops_a_running_command())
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
    ExecRequest {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox.to_owned(),
        argv: argv.iter().map(|arg| (*arg).to_owned()).collect(),
        cwd: None,
        timeout_ms: 30_000,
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

    client
        .exec(
            &claim.lease_id,
            &exec(
                "sbx-exec",
                &["/bin/sh", "-c", "printf done > out.txt"],
                &[EXEC_SCOPE],
            ),
        )
        .await
        .expect("accepted");

    let mut output = None;
    for _attempt in 0..250 {
        output = read(&client, &claim.lease_id, "sbx-exec", "out.txt").await;
        if output.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(output.as_deref(), Some(b"done".as_slice()));
    assert!(
        eventually(Duration::from_secs(5), || outcomes(&service)
            .contains(&ExecAuditOutcome::Exited))
        .await,
        "the command's start and exit are audited"
    );
    assert_eq!(outcomes(&service)[0], ExecAuditOutcome::Started);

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
    client
        .exec(
            &claim.lease_id,
            &exec("sbx-long", &["/bin/sleep", "30"], &[EXEC_SCOPE]),
        )
        .await
        .expect("accepted");
    assert!(
        eventually(Duration::from_secs(5), || outcomes(&service)
            .contains(&ExecAuditOutcome::Started))
        .await
    );

    client
        .release_sandbox(&key("long"), "sbx-long")
        .await
        .expect("release");
    assert!(
        eventually(Duration::from_secs(10), || outcomes(&service)
            .contains(&ExecAuditOutcome::Cancelled))
        .await,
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

fn outcomes(service: &TestService) -> Vec<ExecAuditOutcome> {
    service
        .exec_audit
        .events()
        .iter()
        .map(ExecAuditEvent::outcome)
        .collect()
}
