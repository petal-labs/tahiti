//! Shared guest exec fixture for the exec integration test binaries.
#![allow(dead_code)]

use std::{
    future::Future,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_guest_channel::Pseudonymizer;
use tahiti_guest_channel::{
    EXEC_SCOPE, ExecAuditEvent, ExecAuditOutcome, ExecAuditSink, ExecConfig, ExecLimits,
    ExecSession, ExecTermination, FileAudit, GuestChannelClient, GuestChannelError,
    GuestCredentialIssuer, GuestServer, ManagerCredential, MemoryExecAuditSink,
    MemoryFileAuditSink, OutputStream,
};
use tahiti_manager::{LeaseManager, LeaseRequest, LeaseTarget, MemoryStateStore, SystemClock};
use tahiti_protocol::{ExecRequest, ProtocolVersion};
use tokio::net::TcpListener;

pub const SANDBOX: &str = "sandbox-1";
pub const SHIM: &str = env!("CARGO_BIN_EXE_tahiti-guest");
/// The workspace binding the fixture scopes path references by.
pub const WORKSPACE_BINDING: &str = "workspace-binding-a";
/// The fixture's deployment reference key.
pub const REFERENCE_KEY: [u8; 32] = [7; 32];

pub struct Fixture {
    pub manager: LeaseManager<MemoryStateStore, SystemClock>,
    pub issuer: GuestCredentialIssuer<SystemClock>,
    pub server: GuestServer,
    pub client: GuestChannelClient<SystemClock>,
    pub owner: AuthorizationContext,
    pub target: LeaseTarget,
    pub credential: ManagerCredential,
    pub address: SocketAddr,
    pub audit: MemoryExecAuditSink,
    pub file_audit: MemoryFileAuditSink,
    pub references: Pseudonymizer,
    pub workspace: Workspace,
}

#[derive(Debug, Default)]
pub struct Output {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    pub fn stdout(&self) -> &str {
        std::str::from_utf8(&self.stdout).expect("utf8 stdout")
    }
}

impl Fixture {
    pub async fn new() -> Self {
        Self::start(Some(ExecLimits::default())).await
    }

    pub async fn start(limits: Option<ExecLimits>) -> Self {
        Self::start_in(limits, Workspace::new()).await
    }

    pub async fn start_in(limits: Option<ExecLimits>, workspace: Workspace) -> Self {
        Self::build(limits, workspace, None).await
    }

    /// A guest granted egress through `proxy`, whose helper names `trust` as
    /// its interception authority's file.
    pub async fn with_egress(proxy: SocketAddr, trust: &Path) -> Self {
        Self::build(
            Some(ExecLimits::default()),
            Workspace::new(),
            Some((proxy, trust.to_owned())),
        )
        .await
    }

    async fn build(
        limits: Option<ExecLimits>,
        workspace: Workspace,
        egress: Option<(SocketAddr, PathBuf)>,
    ) -> Self {
        let manager = LeaseManager::open(MemoryStateStore::new(), SystemClock).expect("manager");
        let issuer = GuestCredentialIssuer::new(SystemClock).expect("issuer");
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
                &LeaseRequest::new("lease-1", SANDBOX, 600_000).expect("request"),
            )
            .expect("acquire");
        let target = LeaseTarget::new("lease-1", SANDBOX).expect("target");
        let credentials = match &egress {
            Some((proxy, _trust)) => issuer.issue_egress(&manager, &owner, &target, *proxy, None),
            None => issuer.issue(&manager, &owner, &target),
        };
        let (bundle, credential) = credentials.expect("issue").into_parts();
        let server = match limits {
            Some(limits) => {
                let mut config = ExecConfig::new(&workspace.path, Path::new(SHIM))
                    .expect("exec config")
                    .with_limits(limits)
                    .expect("exec limits");
                if let Some((_proxy, trust)) = &egress {
                    config = config.with_egress_trust(trust);
                }
                GuestServer::with_exec(&bundle, config, SystemClock)
            }
            None => GuestServer::new(&bundle, SystemClock),
        }
        .expect("guest server");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let serving = server.clone();
        tokio::spawn(async move { serving.serve(listener).await });
        Self {
            manager,
            issuer,
            server,
            client: GuestChannelClient::new(SystemClock),
            owner,
            target,
            credential,
            address,
            audit: MemoryExecAuditSink::new(),
            file_audit: MemoryFileAuditSink::new(),
            references: Pseudonymizer::new(&REFERENCE_KEY).expect("reference key"),
            workspace,
        }
    }

    /// File operation audit into the fixture's sink.
    pub fn file_audit(&self) -> FileAudit<'_> {
        self.file_audit_into(&self.file_audit)
    }

    /// File operation audit into another sink.
    pub fn file_audit_into<'a>(
        &'a self,
        sink: &'a dyn tahiti_guest_channel::FileAuditSink,
    ) -> FileAudit<'a> {
        FileAudit {
            sink,
            references: &self.references,
            workspace_binding: WORKSPACE_BINDING,
        }
    }

    pub fn session<'a>(
        &'a self,
        audit: &'a dyn ExecAuditSink,
    ) -> ExecSession<'a, MemoryStateStore, SystemClock> {
        ExecSession {
            manager: &self.manager,
            authorization: &self.owner,
            target: &self.target,
            credential: &self.credential,
            address: self.address,
            audit,
        }
    }

    pub async fn run(
        &self,
        request: &ExecRequest,
    ) -> Result<(ExecTermination, Output), GuestChannelError> {
        self.run_until(request, std::future::pending()).await
    }

    pub async fn run_until(
        &self,
        request: &ExecRequest,
        cancel: impl Future<Output = ()>,
    ) -> Result<(ExecTermination, Output), GuestChannelError> {
        let mut output = Output::default();
        let termination = self
            .client
            .exec(
                &self.session(&self.audit),
                request,
                cancel,
                |stream, chunk| match stream {
                    OutputStream::Stdout => output.stdout.extend_from_slice(chunk),
                    OutputStream::Stderr => output.stderr.extend_from_slice(chunk),
                },
            )
            .await?;
        Ok((termination, output))
    }

    pub fn outcomes(&self) -> Vec<ExecAuditOutcome> {
        self.audit
            .events()
            .iter()
            .map(ExecAuditEvent::outcome)
            .collect()
    }
}

/// Counts live processes whose arguments contain `token` (zombies excluded).
pub fn running_with(token: &str) -> usize {
    let output = std::process::Command::new("/bin/ps")
        .args(["-A", "-o", "stat=,args="])
        .output()
        .expect("run ps");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.contains(token) && !line.contains("/bin/ps"))
        .filter(|line| !line.trim_start().starts_with('Z'))
        .count()
}

/// Waits up to five seconds for every process carrying `token` to disappear.
pub async fn assert_no_survivors(token: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while running_with(token) > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        running_with(token),
        0,
        "processes tagged {token} outlived the command"
    );
}

pub fn after(milliseconds: u64) -> impl Future<Output = ()> {
    tokio::time::sleep(Duration::from_millis(milliseconds))
}

pub fn shell(script: &str) -> ExecRequest {
    request(&["/bin/sh", "-c", script], None)
}

pub fn request(argv: &[&str], cwd: Option<&str>) -> ExecRequest {
    ExecRequest {
        version: ProtocolVersion::current(),
        sandbox_id: SANDBOX.to_owned(),
        argv: argv.iter().map(|argument| (*argument).to_owned()).collect(),
        cwd: cwd.map(str::to_owned),
        timeout_ms: 10_000,
        scopes: vec![EXEC_SCOPE.to_owned()],
    }
}

/// Disambiguates temp dirs created in the same microsecond by parallel tests.
static NEXT_TEMP_DIR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub struct Workspace {
    pub path: PathBuf,
}

impl Workspace {
    pub fn new() -> Self {
        Self::new_in(&std::env::temp_dir())
    }

    pub fn new_in(base: &Path) -> Self {
        let path = base.join(format!(
            "tahiti-exec-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos(),
            NEXT_TEMP_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("workspace");
        Self { path }
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ignored = std::fs::remove_dir_all(&self.path);
    }
}
