mod support;

use std::time::{Duration, Instant};

use support::{Fixture, Workspace, after, assert_no_survivors, request, shell};
use tahiti_guest_channel::{
    CancelReason, ExecAuditError, ExecAuditEvent, ExecAuditOutcome, ExecAuditSink, ExecLimits,
    ExecTermination, FileExecAuditSink, GuestChannelErrorCode, MAX_OUTPUT_BYTES,
};
#[tokio::test]
async fn id_fixture_streams_non_root_identity_and_exit_status() {
    let fixture = Fixture::new().await;

    let (termination, output) = fixture
        .run(&request(&["/usr/bin/id"], None))
        .await
        .expect("run id");
    assert_eq!(termination, ExecTermination::Exited { code: 0 });
    assert!(output.stdout().starts_with("uid="), "{}", output.stdout());

    let (termination, output) = fixture
        .run(&request(&["/usr/bin/id", "-u"], None))
        .await
        .expect("run id -u");
    assert_eq!(termination, ExecTermination::Exited { code: 0 });
    let uid: u32 = output.stdout().trim().parse().expect("numeric uid");
    assert_ne!(uid, 0, "guest commands must not run as root");
}

#[tokio::test]
async fn small_command_streams_stdout_stderr_and_exit_status() {
    let fixture = Fixture::new().await;

    let (termination, output) = fixture
        .run(&request(&["/bin/echo", "hello", "world"], None))
        .await
        .expect("run echo");
    assert_eq!(termination, ExecTermination::Exited { code: 0 });
    assert_eq!(output.stdout(), "hello world\n");
    assert_eq!(output.stderr, b"");

    let (termination, _output) = fixture
        .run(&request(&["/usr/bin/false"], None))
        .await
        .expect("run false");
    assert_eq!(termination, ExecTermination::Exited { code: 1 });

    let (termination, output) = fixture
        .run(&request(&["/bin/ls", "/nonexistent-tahiti-path"], None))
        .await
        .expect("run failing ls");
    assert!(
        matches!(termination, ExecTermination::Exited { code } if code != 0),
        "{termination:?}"
    );
    assert!(!output.stderr.is_empty(), "stderr must be streamed");
    assert_eq!(output.stdout, b"");
}

#[tokio::test]
async fn shell_injection_string_is_a_literal_argument() {
    let fixture = Fixture::new().await;
    let payload = "hello; touch pwned && echo $(id) `id` | tee leak > /dev/null";

    let (termination, output) = fixture
        .run(&request(&["/bin/echo", payload], None))
        .await
        .expect("run echo");
    assert_eq!(termination, ExecTermination::Exited { code: 0 });
    assert_eq!(output.stdout(), format!("{payload}\n"));
    assert!(!fixture.workspace.path.join("pwned").exists());
    assert!(!fixture.workspace.path.join("leak").exists());
}

#[tokio::test]
async fn cwd_is_canonicalized_inside_the_workspace() {
    let fixture = Fixture::new().await;
    std::fs::create_dir_all(fixture.workspace.path.join("nested/dir")).expect("nested dir");
    let root = fixture
        .workspace
        .path
        .canonicalize()
        .expect("canonical root");

    let (termination, output) = fixture
        .run(&request(&["/bin/pwd"], Some("nested/dir")))
        .await
        .expect("run pwd in nested dir");
    assert_eq!(termination, ExecTermination::Exited { code: 0 });
    assert_eq!(
        output.stdout(),
        format!("{}\n", root.join("nested/dir").display())
    );

    let (_termination, output) = fixture
        .run(&request(&["/bin/pwd"], None))
        .await
        .expect("run pwd at root");
    assert_eq!(output.stdout(), format!("{}\n", root.display()));
}

#[cfg(unix)]
#[tokio::test]
async fn unauthorized_cwd_is_rejected() {
    let fixture = Fixture::new().await;
    let outside = Workspace::new();
    std::os::unix::fs::symlink(&outside.path, fixture.workspace.path.join("escape"))
        .expect("symlink");
    std::fs::write(fixture.workspace.path.join("file"), b"not a dir").expect("file");

    for cwd in ["..", "../escape", "nested/../.."] {
        let error = fixture
            .run(&request(&["/bin/pwd"], Some(cwd)))
            .await
            .expect_err("syntactically unsafe cwd must be rejected");
        assert_eq!(error.code(), GuestChannelErrorCode::InvalidRequest, "{cwd}");
    }
    for cwd in ["escape", "missing", "file"] {
        let error = fixture
            .run(&request(&["/bin/pwd"], Some(cwd)))
            .await
            .expect_err("cwd outside the canonical workspace must be rejected");
        assert_eq!(error.code(), GuestChannelErrorCode::Rejected, "{cwd}");
    }
}

#[tokio::test]
async fn environment_is_cleared_for_commands() {
    let fixture = Fixture::new().await;

    let (termination, output) = fixture
        .run(&request(&["/usr/bin/env"], None))
        .await
        .expect("run env");
    assert_eq!(termination, ExecTermination::Exited { code: 0 });
    let mut names: Vec<_> = output
        .stdout()
        .lines()
        .filter_map(|line| line.split_once('=').map(|(name, _value)| name))
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["HOME", "PATH"]);
}

/// The sorted `NAME=value` lines a command sees.
async fn environment(fixture: &Fixture) -> Vec<String> {
    let (termination, output) = fixture
        .run(&request(&["/usr/bin/env"], None))
        .await
        .expect("run env");
    assert_eq!(termination, ExecTermination::Exited { code: 0 });
    let mut lines: Vec<String> = output.stdout().lines().map(str::to_owned).collect();
    lines.sort_unstable();
    lines
}

#[tokio::test]
async fn commands_of_a_guest_granted_egress_find_the_forwarder_and_its_authority() {
    let trust = std::path::Path::new("/run/tahiti/guest/interception-ca.pem");
    let fixture = Fixture::with_egress("10.244.0.20:8444".parse().expect("proxy"), trust).await;
    let lines = environment(&fixture).await;
    let workspace = fixture.workspace.path.canonicalize().expect("workspace");
    let mut expected = vec![
        "CURL_CA_BUNDLE=/run/tahiti/guest/interception-ca.pem".to_owned(),
        "HOME=".to_owned() + workspace.to_str().expect("utf-8"),
        "HTTPS_PROXY=http://127.0.0.1:3128".to_owned(),
        "NODE_EXTRA_CA_CERTS=/run/tahiti/guest/interception-ca.pem".to_owned(),
        "PATH=/usr/local/bin:/usr/bin:/bin".to_owned(),
        "REQUESTS_CA_BUNDLE=/run/tahiti/guest/interception-ca.pem".to_owned(),
        "SSL_CERT_FILE=/run/tahiti/guest/interception-ca.pem".to_owned(),
        "https_proxy=http://127.0.0.1:3128".to_owned(),
    ];
    expected.sort_unstable();
    assert_eq!(lines, expected);

    // A rotated bundle without egress withdraws the variables with it.
    let (plain, _credential) = fixture
        .issuer
        .issue(&fixture.manager, &fixture.owner, &fixture.target)
        .expect("issue")
        .into_parts();
    fixture.server.rotate(&plain).expect("rotate");
    let names: Vec<String> = environment(&fixture)
        .await
        .iter()
        .filter_map(|line| line.split_once('=').map(|(name, _value)| name.to_owned()))
        .collect();
    assert_eq!(names, ["HOME", "PATH"]);
}

#[tokio::test]
async fn malformed_argv_is_rejected() {
    let fixture = Fixture::new().await;
    let too_many: Vec<&str> = std::iter::once("/bin/echo")
        .chain(std::iter::repeat_n("x", 128))
        .collect();

    for argv in [
        Vec::new(),
        vec!["echo", "relative"],
        vec!["/bin/echo", "nul\0byte"],
        too_many,
    ] {
        let error = fixture
            .run(&request(&argv, None))
            .await
            .expect_err("malformed argv must be rejected");
        assert_eq!(error.code(), GuestChannelErrorCode::InvalidRequest);
    }

    let error = fixture
        .run(&request(&["/nonexistent/tahiti-binary"], None))
        .await
        .expect_err("missing program must be rejected");
    assert_eq!(error.code(), GuestChannelErrorCode::Rejected);
}

#[tokio::test]
async fn oversized_output_is_bounded_deterministically() {
    let fixture = Fixture::new().await;

    let (termination, output) = fixture
        .run(&request(&["/usr/bin/yes"], None))
        .await
        .expect("run yes");
    assert_eq!(termination, ExecTermination::OutputLimitExceeded);
    assert_eq!(output.stdout.len() + output.stderr.len(), MAX_OUTPUT_BYTES);
}

#[tokio::test]
async fn deadline_stops_long_running_command() {
    let fixture = Fixture::new().await;
    let mut sleeper = request(&["/bin/sleep", "30"], None);
    sleeper.timeout_ms = 200;

    let started = Instant::now();
    let (termination, _output) = fixture.run(&sleeper).await.expect("run sleep");
    assert_eq!(termination, ExecTermination::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn exec_requires_scope_matching_sandbox_and_active_lease() {
    let fixture = Fixture::new().await;

    let mut unscoped = request(&["/bin/echo", "x"], None);
    unscoped.scopes = vec!["fs.read".to_owned()];
    let error = fixture
        .run(&unscoped)
        .await
        .expect_err("missing exec scope");
    assert_eq!(error.code(), GuestChannelErrorCode::Forbidden);

    let mut other = request(&["/bin/echo", "x"], None);
    other.sandbox_id = "sandbox-2".to_owned();
    let error = fixture.run(&other).await.expect_err("other sandbox");
    assert_eq!(error.code(), GuestChannelErrorCode::Forbidden);

    fixture
        .manager
        .release(&fixture.owner, &fixture.target)
        .expect("release");
    let error = fixture
        .run(&request(&["/bin/echo", "x"], None))
        .await
        .expect_err("released lease");
    assert_eq!(error.code(), GuestChannelErrorCode::Forbidden);
}

#[tokio::test]
async fn guest_without_workspace_rejects_exec() {
    let fixture = Fixture::start(None).await;

    let error = fixture
        .run(&request(&["/bin/echo", "x"], None))
        .await
        .expect_err("guest without a workspace must not execute");
    assert_eq!(error.code(), GuestChannelErrorCode::Rejected);
}

#[tokio::test]
async fn cancellation_stops_the_process_tree_with_a_stable_result() {
    let fixture = Fixture::new().await;
    let started = Instant::now();

    let (termination, _output) = fixture
        .run_until(
            &shell("/bin/sleep 3600.101 & /bin/sleep 3600.102 & wait"),
            after(300),
        )
        .await
        .expect("cancelled exec");
    assert_eq!(termination, ExecTermination::Cancelled);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_no_survivors("3600.10").await;

    let events = fixture.audit.events();
    assert_eq!(
        fixture.outcomes(),
        [ExecAuditOutcome::Started, ExecAuditOutcome::Cancelled]
    );
    assert_eq!(events[1].cancel_reason(), Some(CancelReason::Requested));
}

#[tokio::test]
async fn timeout_stops_the_process_tree() {
    let fixture = Fixture::new().await;
    let mut sleeper = shell("/bin/sleep 3600.111 & /bin/sleep 3600.112 & wait");
    sleeper.timeout_ms = 300;

    let (termination, _output) = fixture.run(&sleeper).await.expect("timed out exec");
    assert_eq!(termination, ExecTermination::TimedOut);
    assert_no_survivors("3600.11").await;
    assert_eq!(
        fixture.outcomes(),
        [ExecAuditOutcome::Started, ExecAuditOutcome::TimedOut]
    );
}

#[tokio::test]
async fn children_cannot_outlive_a_command_that_exits() {
    let fixture = Fixture::new().await;

    let (termination, _output) = fixture
        .run(&shell("/bin/sleep 3600.201 & exit 0"))
        .await
        .expect("exec");
    assert_eq!(termination, ExecTermination::Exited { code: 0 });
    assert_no_survivors("3600.201").await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn detached_descendants_cannot_escape_the_command() {
    let fixture = Fixture::new().await;

    let (termination, _output) = fixture
        .run(&shell(
            "/usr/bin/setsid /bin/sleep 3600.301 & ( /bin/sleep 3600.302 & ) ; exit 0",
        ))
        .await
        .expect("exec");
    assert_eq!(termination, ExecTermination::Exited { code: 0 });
    assert_no_survivors("3600.30").await;
}

#[tokio::test]
async fn dropped_session_terminates_the_process_tree() {
    let fixture = Fixture::new().await;
    let script = shell("/bin/sleep 3600.401 & wait");

    let outcome = tokio::time::timeout(Duration::from_millis(500), fixture.run(&script)).await;
    assert!(
        outcome.is_err(),
        "exec should still be running when dropped"
    );
    assert_no_survivors("3600.401").await;
}

#[tokio::test]
async fn lease_end_cancels_a_running_command() {
    let fixture = Fixture::new().await;
    let script = shell("/bin/sleep 3600.501 & wait");

    let (result, released) = tokio::join!(fixture.run(&script), async {
        after(300).await;
        fixture.manager.release(&fixture.owner, &fixture.target)
    });
    released.expect("release lease");
    let (termination, _output) = result.expect("exec ends when the lease ends");
    assert_eq!(termination, ExecTermination::Cancelled);
    assert_no_survivors("3600.501").await;
    let events = fixture.audit.events();
    assert_eq!(
        events.last().map(ExecAuditEvent::cancel_reason),
        Some(Some(CancelReason::LeaseEnded))
    );
}

#[tokio::test]
async fn cancellation_races_never_report_silent_success() {
    let fixture = Fixture::new().await;

    for _attempt in 0..20 {
        let result = fixture
            .run_until(
                &shell("/bin/sleep 3600.601 & exit 0"),
                std::future::ready(()),
            )
            .await
            .expect("a raced cancellation still ends with a stable result");
        let (termination, _output) = result;
        let last = *fixture.outcomes().last().expect("audited");
        match termination {
            ExecTermination::Cancelled => assert_eq!(last, ExecAuditOutcome::Cancelled),
            ExecTermination::Exited { code: 0 } => assert_eq!(last, ExecAuditOutcome::Exited),
            other => panic!("unexpected raced termination {other:?}"),
        }
    }
    assert_no_survivors("3600.601").await;
}

#[tokio::test]
async fn file_size_budget_is_enforced() {
    let fixture = Fixture::start(Some(ExecLimits {
        max_file_bytes: 1_048_576,
        ..ExecLimits::default()
    }))
    .await;

    let (termination, _output) = fixture
        .run(&request(
            &["/bin/dd", "if=/dev/zero", "of=big", "bs=1024", "count=4096"],
            None,
        ))
        .await
        .expect("dd exec");
    assert_eq!(termination, ExecTermination::Signaled { signal: 25 });
    let written = std::fs::metadata(fixture.workspace.path.join("big"))
        .expect("partial file")
        .len();
    assert!(written <= 1_048_576, "wrote {written} bytes");
}

#[tokio::test]
async fn budget_exhaustion_is_observable_and_audited() {
    let fixture = Fixture::new().await;

    let (termination, _output) = fixture
        .run(&request(&["/usr/bin/yes"], None))
        .await
        .expect("yes exec");
    assert_eq!(termination, ExecTermination::OutputLimitExceeded);
    let events = fixture.audit.events();
    assert_eq!(
        fixture.outcomes(),
        [
            ExecAuditOutcome::Started,
            ExecAuditOutcome::OutputLimitExceeded
        ]
    );
    assert_eq!(events[1].output_bytes(), MAX_OUTPUT_BYTES as u64);
}

struct FailingAudit;

impl ExecAuditSink for FailingAudit {
    fn record(&self, _event: &ExecAuditEvent) -> Result<(), ExecAuditError> {
        Err(ExecAuditError)
    }
}

#[tokio::test]
async fn exec_fails_closed_when_audit_is_unavailable() {
    let fixture = Fixture::new().await;
    let marker = fixture.workspace.path.join("marker");
    let marker_arg = marker.to_str().expect("utf8 path").to_owned();

    let error = fixture
        .client
        .exec(
            &fixture.session(&FailingAudit),
            &request(&["/usr/bin/touch", &marker_arg], None),
            std::future::pending(),
            |_stream, _chunk| {},
        )
        .await
        .expect_err("unaudited exec must not run");
    assert_eq!(error.code(), GuestChannelErrorCode::Audit);
    assert!(!marker.exists(), "command ran without an audit record");
}

#[cfg(unix)]
#[tokio::test]
async fn file_audit_sink_is_owner_only_and_redacted() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::new().await;
    let path = fixture.workspace.path.join("exec-audit.jsonl");
    let sink = FileExecAuditSink::new(&path);
    fixture
        .client
        .exec(
            &fixture.session(&sink),
            &request(&["/bin/echo", "secret-argument-value"], None),
            std::future::pending(),
            |_stream, _chunk| {},
        )
        .await
        .expect("exec");

    let contents = std::fs::read_to_string(&path).expect("audit file");
    assert_eq!(contents.lines().count(), 2);
    assert!(!contents.contains("secret-argument-value"));
    let mode = std::fs::metadata(&path)
        .expect("metadata")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(!format!("{:?}", fixture.audit.events()).contains("sandbox-1"));
}
