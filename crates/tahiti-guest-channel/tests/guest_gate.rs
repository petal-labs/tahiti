//! Phase 2 exit gate: one lease-bound guest runs commands and confined file
//! operations end to end.
mod support;

use sha2::{Digest, Sha256};
use support::{Fixture, SANDBOX, after, request};
use tahiti_guest_channel::{
    ExecTermination, FS_READ_SCOPE, FS_WRITE_SCOPE, FileSession, GuestChannelErrorCode,
};
use tahiti_manager::{MemoryStateStore, SystemClock};
use tahiti_protocol::{
    DirectoryCreateRequest, FileListRequest, FileReadRequest, FileWriteRequest, MAX_READ_BYTES,
    ProtocolVersion,
};

fn session(fixture: &Fixture) -> FileSession<'_, MemoryStateStore, SystemClock> {
    FileSession {
        manager: &fixture.manager,
        authorization: &fixture.owner,
        target: &fixture.target,
        credential: &fixture.credential,
        address: fixture.address,
    }
}

fn read_request(path: &str, max_bytes: u32) -> FileReadRequest {
    FileReadRequest {
        version: ProtocolVersion::current(),
        sandbox_id: SANDBOX.to_owned(),
        path: path.to_owned(),
        offset: 0,
        max_bytes,
        scopes: vec![FS_READ_SCOPE.to_owned()],
    }
}

fn sha256_hex(content: &[u8]) -> String {
    Sha256::digest(content)
        .iter()
        .fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"))
}

#[tokio::test]
async fn phase_two_gate_runs_commands_and_confined_file_operations() {
    let fixture = Fixture::new().await;
    let root = fixture.workspace.path.clone();
    let health = fixture.client.health_check(
        &fixture.manager,
        &fixture.owner,
        &fixture.target,
        &fixture.credential,
        fixture.address,
    );
    assert!(health.await.expect("health").is_ok());

    // The manager creates a directory and writes an input file.
    let created = fixture
        .client
        .create_directory(
            &session(&fixture),
            &fixture.file_audit(),
            &mkdir_request("src/data"),
        )
        .await
        .expect("mkdir");
    assert!(created.created);
    let input = b"phase two input\n";
    let written = fixture
        .client
        .write_file(
            &session(&fixture),
            &fixture.file_audit(),
            &FileWriteRequest {
                version: ProtocolVersion::current(),
                sandbox_id: SANDBOX.to_owned(),
                path: "src/data/input.txt".to_owned(),
                size: input.len() as u64,
                sha256: sha256_hex(input),
                overwrite: false,
                scopes: vec![FS_WRITE_SCOPE.to_owned()],
            },
            input,
        )
        .await
        .expect("write");
    assert_eq!(written.sha256, sha256_hex(input));

    // A command sees the written file and produces an output file.
    let (termination, output) = fixture
        .run(&request(
            &["/bin/cp", "input.txt", "output.txt"],
            Some("src/data"),
        ))
        .await
        .expect("cp");
    assert_eq!(termination, ExecTermination::Exited { code: 0 });
    assert_eq!(output.stdout, b"");

    // The manager reads the command's output and lists the directory.
    let read = fixture
        .client
        .read_file(
            &session(&fixture),
            &read_request("src/data/output.txt", MAX_READ_BYTES),
        )
        .await
        .expect("read");
    assert_eq!(read.decoded_data().expect("data"), input);
    let listing = fixture
        .client
        .list_files(
            &session(&fixture),
            &FileListRequest {
                version: ProtocolVersion::current(),
                sandbox_id: SANDBOX.to_owned(),
                path: Some("src/data".to_owned()),
                scopes: vec![FS_READ_SCOPE.to_owned()],
            },
        )
        .await
        .expect("list");
    let names: Vec<&str> = listing
        .entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(names, ["input.txt", "output.txt"]);

    // Shell metacharacters stay literal arguments.
    let payload = "x; touch pwned && $(id)";
    let (termination, output) = fixture
        .run(&request(&["/bin/echo", payload], None))
        .await
        .expect("echo");
    assert_eq!(termination, ExecTermination::Exited { code: 0 });
    assert_eq!(output.stdout(), format!("{payload}\n"));
    assert!(!root.join("pwned").exists());

    // Cancellation stops a long-running command with a stable result.
    let (termination, _output) = fixture
        .run_until(&request(&["/bin/sleep", "30"], None), after(200))
        .await
        .expect("cancel");
    assert_eq!(termination, ExecTermination::Cancelled);

    // The same session cannot leave the workspace.
    let error = fixture
        .client
        .read_file(&session(&fixture), &read_request("../outside", 1))
        .await
        .expect_err("escape");
    assert_eq!(error.code(), GuestChannelErrorCode::InvalidRequest);
}

fn mkdir_request(path: &str) -> DirectoryCreateRequest {
    DirectoryCreateRequest {
        version: ProtocolVersion::current(),
        sandbox_id: SANDBOX.to_owned(),
        path: path.to_owned(),
        parents: true,
        scopes: vec![FS_WRITE_SCOPE.to_owned()],
    }
}
