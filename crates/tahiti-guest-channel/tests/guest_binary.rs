use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use tahiti_auth::IdentityBinding;
use tahiti_guest_channel::{
    EXEC_SCOPE, ExecSession, ExecTermination, GuestChannelClient, GuestCredentialIssuer,
    MemoryExecAuditSink, OutputStream,
};
use tahiti_manager::{LeaseManager, LeaseRequest, LeaseTarget, MemoryStateStore, SystemClock};
use tahiti_protocol::{ExecRequest, ProtocolVersion};

const BINARY: &str = env!("CARGO_BIN_EXE_tahiti-guest");

struct Guest(Child);

impl Drop for Guest {
    fn drop(&mut self) {
        let _ignored = self.0.kill();
        let _ignored = self.0.wait();
    }
}

fn guest_command(bundle: &Path, workspace: &Path, address: SocketAddr) -> Command {
    let mut command = Command::new(BINARY);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .arg("--bundle")
        .arg(bundle)
        .arg("--workspace")
        .arg(workspace)
        .arg("--listen")
        .arg(address.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

fn free_address() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("reserve port")
        .local_addr()
        .expect("reserved address")
}

#[cfg(unix)]
#[tokio::test]
async fn guest_binary_serves_only_its_authorized_manager() {
    use std::os::unix::fs::PermissionsExt;

    let manager = LeaseManager::open(MemoryStateStore::new(), SystemClock).expect("manager");
    let issuer = GuestCredentialIssuer::new(SystemClock).expect("issuer");
    let client = GuestChannelClient::new(SystemClock);
    let owner = IdentityBinding::new(
        "spiffe://tahiti.test/workload/manager",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("binding")
    .bind_verified_credential(u64::MAX)
    .expect("authorization");
    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-1", "sandbox-1", 600_000).expect("request"),
        )
        .expect("acquire");
    let target = LeaseTarget::new("lease-1", "sandbox-1").expect("target");
    let (bundle, credential) = issuer
        .issue(&manager, &owner, &target)
        .expect("issue")
        .into_parts();

    let root = TempRoot::new();
    let bundle_path = root.path.join("bundle.json");
    std::fs::write(&bundle_path, bundle.to_json().expect("encode")).expect("write bundle");
    std::fs::set_permissions(&bundle_path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod bundle");

    let address = free_address();
    let workspace = root.path.join("workspace");
    std::fs::create_dir(&workspace).expect("workspace");
    let _guest = Guest(
        guest_command(&bundle_path, &workspace, address)
            .spawn()
            .expect("spawn guest"),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let health = loop {
        match client
            .health_check(&manager, &owner, &target, &credential, address)
            .await
        {
            Ok(health) => break health,
            Err(_starting) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(error) => panic!("guest binary never became healthy: {error}"),
        }
    };
    assert!(health.is_ok());

    let request = ExecRequest {
        version: ProtocolVersion::current(),
        sandbox_id: "sandbox-1".to_owned(),
        argv: vec!["/bin/echo".to_owned(), "from guest".to_owned()],
        cwd: None,
        timeout_ms: 5_000,
        scopes: vec![EXEC_SCOPE.to_owned()],
    };
    let mut stdout = Vec::new();
    let audit = MemoryExecAuditSink::new();
    let session = ExecSession {
        manager: &manager,
        authorization: &owner,
        target: &target,
        credential: &credential,
        address,
        audit: &audit,
    };
    let termination = client
        .exec(
            &session,
            &request,
            std::future::pending(),
            |stream, chunk| {
                if stream == OutputStream::Stdout {
                    stdout.extend_from_slice(chunk);
                }
            },
        )
        .await
        .expect("exec through guest binary");
    assert_eq!(termination, ExecTermination::Exited { code: 0 });
    assert_eq!(stdout, b"from guest\n");
}

#[cfg(unix)]
#[test]
fn guest_binary_refuses_ambient_credentials_and_bad_arguments() {
    let root = TempRoot::new();
    let bundle_path = root.path.join("missing.json");

    let output = guest_command(&bundle_path, &root.path, free_address())
        .env("AWS_SECRET_ACCESS_KEY", "fixture-secret")
        .output()
        .expect("run guest");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert_eq!(
        stderr,
        "tahiti-guest: guest helper environment is privileged\n"
    );

    let output = guest_command(&bundle_path, &root.path, free_address())
        .output()
        .expect("run guest");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert_eq!(stderr, "tahiti-guest: guest credential bundle is invalid\n");
    assert!(!stderr.contains("missing.json"));

    let output = Command::new(BINARY)
        .env_clear()
        .arg("--listen")
        .output()
        .expect("run guest");
    assert_eq!(output.status.code(), Some(2));
}

/// Kills the helper while a write streams and proves the workspace gains no
/// entry: the content streams into an anonymous inode that a crash frees.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn killing_the_helper_mid_write_leaves_no_entry() {
    use std::os::unix::fs::PermissionsExt;

    use tahiti_guest_channel::Pseudonymizer;
    use tahiti_guest_channel::{FileAudit, FileSession, MemoryFileAuditSink};

    let manager = LeaseManager::open(MemoryStateStore::new(), SystemClock).expect("manager");
    let issuer = GuestCredentialIssuer::new(SystemClock).expect("issuer");
    let client = GuestChannelClient::new(SystemClock);
    let owner = IdentityBinding::new(
        "spiffe://tahiti.test/workload/manager",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("binding")
    .bind_verified_credential(u64::MAX)
    .expect("authorization");
    manager
        .acquire(
            &owner,
            &LeaseRequest::new("lease-1", "sandbox-1", 600_000).expect("request"),
        )
        .expect("acquire");
    let target = LeaseTarget::new("lease-1", "sandbox-1").expect("target");
    let (bundle, credential) = issuer
        .issue(&manager, &owner, &target)
        .expect("issue")
        .into_parts();

    let root = TempRoot::new();
    let bundle_path = root.path.join("bundle.json");
    std::fs::write(&bundle_path, bundle.to_json().expect("encode")).expect("write bundle");
    std::fs::set_permissions(&bundle_path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod bundle");
    let address = free_address();
    let workspace = root.path.join("workspace");
    std::fs::create_dir(&workspace).expect("workspace");
    std::fs::write(workspace.join("existing.txt"), b"kept").expect("existing");
    let before = listing(&workspace);

    let mut guest = Guest(
        guest_command(&bundle_path, &workspace, address)
            .spawn()
            .expect("spawn guest"),
    );
    let pid = guest.0.id();
    let deadline = Instant::now() + Duration::from_secs(10);
    while client
        .health_check(&manager, &owner, &target, &credential, address)
        .await
        .is_err()
    {
        assert!(
            Instant::now() < deadline,
            "guest binary never became healthy"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let content = vec![b'x'; 16 * 1024 * 1024];
    let request = create_request("large.bin", &content);
    let session = FileSession {
        manager: &manager,
        authorization: &owner,
        target: &target,
        credential: &credential,
        address,
    };
    let sink = MemoryFileAuditSink::new();
    let references = Pseudonymizer::new(&[7; 32]).expect("reference key");
    let audit = FileAudit {
        sink: &sink,
        references: &references,
        workspace_binding: "workspace-binding-a",
    };
    let writing = client.write_file(&session, &audit, &request, &content);
    tokio::pin!(writing);

    // Kill the helper once it holds a file open in the workspace, which
    // proves the write is mid-stream.
    let deadline = Instant::now() + Duration::from_secs(10);
    let killed = loop {
        tokio::select! {
            result = &mut writing => panic!("the write finished before the kill: {result:?}"),
            () = tokio::time::sleep(Duration::from_millis(1)) => {}
        }
        if holds_workspace_file(pid, &workspace) {
            guest.0.kill().expect("kill");
            guest.0.wait().expect("reap");
            break true;
        }
        assert!(Instant::now() < deadline, "the write never started");
    };
    assert!(killed);
    let _failed = writing.await;
    assert_eq!(listing(&workspace), before, "a crash leaves no new entry");
    assert_eq!(
        std::fs::read(workspace.join("existing.txt")).expect("existing"),
        b"kept"
    );
}

#[cfg(target_os = "linux")]
fn create_request(path: &str, content: &[u8]) -> tahiti_protocol::FileWriteRequest {
    tahiti_protocol::FileWriteRequest {
        version: ProtocolVersion::current(),
        sandbox_id: "sandbox-1".to_owned(),
        path: path.to_owned(),
        size: content.len() as u64,
        sha256: sha256_hex(content),
        overwrite: false,
        scopes: vec![tahiti_guest_channel::FS_WRITE_SCOPE.to_owned()],
    }
}

#[cfg(target_os = "linux")]
fn holds_workspace_file(pid: u32, workspace: &Path) -> bool {
    let Ok(descriptors) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    descriptors.flatten().any(|descriptor| {
        std::fs::read_link(descriptor.path()).is_ok_and(|target| {
            target.starts_with(workspace) && target != workspace && !target.is_dir()
        })
    })
}

#[cfg(target_os = "linux")]
fn listing(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .expect("list")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("utf8")
        })
        .collect();
    names.sort();
    names
}

#[cfg(target_os = "linux")]
fn sha256_hex(content: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;

    Sha256::digest(content)
        .iter()
        .fold(String::new(), |mut hex, byte| {
            let _infallible = write!(hex, "{byte:02x}");
            hex
        })
}

/// Disambiguates temp dirs created in the same microsecond by parallel tests.
static NEXT_TEMP_DIR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-guest-binary-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos(),
            NEXT_TEMP_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("temp root");
        Self { path }
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ignored = std::fs::remove_dir_all(&self.path);
    }
}
