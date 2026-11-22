use std::{
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    sync::Arc,
    time::Duration,
};

use tahiti_protocol::{ExecRequest, ProtocolVersion, Validate};
use tokio::{
    io::{AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    process::{Child, ChildStdin, Command},
};

use crate::{
    GuestChannelError,
    shim::shim_args,
    wire::{ExecFrame, MAX_FRAME_BYTES, MAX_REQUEST_FRAME_BYTES, encode_frame, read_frame},
};

/// Scope a request must declare before the channel executes it.
pub const EXEC_SCOPE: &str = "process.exec";
/// Combined stdout and stderr bytes delivered for one execution.
pub const MAX_OUTPUT_BYTES: usize = 1_048_576;

const OUTPUT_CHUNK_BYTES: usize = 2_048;
const CHILD_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
/// Time the shim has to kill and reap the process tree after being stopped.
const CONTAINMENT_GRACE: Duration = Duration::from_secs(2);

/// Output stream that produced a chunk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputStream {
    Stdout,
    Stderr,
}

/// Terminal status of one execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecTermination {
    Exited { code: i32 },
    Signaled { signal: i32 },
    TimedOut,
    OutputLimitExceeded,
    Cancelled,
}

/// In-guest limits applied to every command and its descendants. Runtime
/// CPU, memory, and storage limits outside the guest remain authoritative.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecLimits {
    /// `RLIMIT_NPROC` for the command (Linux): processes of the guest user.
    pub max_processes: u64,
    /// `RLIMIT_FSIZE` for the command: largest file it may write.
    pub max_file_bytes: u64,
}

impl Default for ExecLimits {
    fn default() -> Self {
        Self {
            max_processes: 512,
            max_file_bytes: 1_073_741_824,
        }
    }
}

/// Guest exec configuration: canonical workspace, shim binary, and limits.
#[derive(Clone, Debug)]
pub struct ExecConfig {
    workspace: PathBuf,
    /// Directory handle opened once; file operations resolve beneath it so a
    /// later rename or symlink at the workspace path cannot redirect them.
    root: Arc<OwnedFd>,
    shim: PathBuf,
    limits: ExecLimits,
    /// The interception authority's file, named to commands while the
    /// guest's bundle grants egress (ADR-059).
    egress_trust: Option<PathBuf>,
}

impl ExecConfig {
    /// Validates the workspace directory and the shim binary.
    ///
    /// The shim is the `tahiti-guest` binary itself; the helper passes its own
    /// executable path.
    ///
    /// # Errors
    ///
    /// Returns `InvalidConfiguration` unless `workspace` canonicalizes to a
    /// directory and `shim` to a regular file.
    pub fn new(workspace: &Path, shim: &Path) -> Result<Self, GuestChannelError> {
        let workspace = std::fs::canonicalize(workspace)
            .ok()
            .filter(|path| path.is_dir())
            .ok_or_else(GuestChannelError::invalid_configuration)?;
        let shim = std::fs::canonicalize(shim)
            .ok()
            .filter(|path| path.is_file())
            .ok_or_else(GuestChannelError::invalid_configuration)?;
        let root = crate::files::open_root(&workspace)?;
        Ok(Self {
            workspace,
            root: Arc::new(root),
            shim,
            limits: ExecLimits::default(),
            egress_trust: None,
        })
    }

    /// While the bundle grants egress, commands get `HTTPS_PROXY` naming the
    /// loopback forwarder and every common trust-store variable naming
    /// `trust`, the interception authority's certificate file.
    #[must_use]
    pub fn with_egress_trust(mut self, trust: &Path) -> Self {
        self.egress_trust = Some(trust.to_owned());
        self
    }

    pub(crate) fn shared_root(&self) -> Arc<OwnedFd> {
        Arc::clone(&self.root)
    }

    /// Replaces the default limits.
    ///
    /// # Errors
    ///
    /// Returns `InvalidConfiguration` for a zero limit.
    pub fn with_limits(mut self, limits: ExecLimits) -> Result<Self, GuestChannelError> {
        if limits.max_processes == 0 || limits.max_file_bytes == 0 {
            return Err(GuestChannelError::invalid_configuration());
        }
        self.limits = limits;
        Ok(self)
    }
}

/// Checks argv and protocol limits shared by manager and guest.
pub(crate) fn validate_exec_request(request: &ExecRequest) -> Result<(), GuestChannelError> {
    request
        .validate()
        .map_err(|_error| GuestChannelError::invalid_request())?;
    // No PATH search: the program must be named explicitly.
    if !request.argv[0].starts_with('/') {
        return Err(GuestChannelError::invalid_request());
    }
    Ok(())
}

pub(crate) fn has_exec_scope(request: &ExecRequest) -> bool {
    request.scopes.iter().any(|scope| scope == EXEC_SCOPE)
}

/// Resolves `cwd` against the canonical workspace root, following symlinks,
/// and accepts only an existing directory that remains inside the root.
fn resolve_cwd(workspace: &Path, cwd: Option<&str>) -> Option<PathBuf> {
    let candidate = cwd.map_or_else(|| workspace.to_path_buf(), |cwd| workspace.join(cwd));
    let canonical = std::fs::canonicalize(candidate).ok()?;
    (canonical.starts_with(workspace) && canonical.is_dir()).then_some(canonical)
}

/// The shim cannot report a spawn failure distinctly from an exit status, so
/// a program that is not an executable regular file is rejected up front.
fn is_executable(program: &str) -> bool {
    std::fs::metadata(program).is_ok_and(|metadata| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        {
            metadata.is_file()
        }
    })
}

/// Runs one request and streams its frames. Any refusal is a single
/// `rejected` frame that does not say which check failed.
///
/// Anything further read from the manager after the request, including a
/// cancel frame, end of stream, or an error, cancels the command.
pub(crate) async fn run<R, W>(
    mut reader: R,
    mut writer: W,
    config: Option<&ExecConfig>,
    request: &ExecRequest,
    version: ProtocolVersion,
    deadline: Duration,
    egress: bool,
) -> Option<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let Some(mut child) = spawn(config, request, egress) else {
        write_frame(&mut writer, &ExecFrame::rejected(version)).await?;
        return writer.shutdown().await.ok();
    };
    let cancelled = async move {
        let _ignored = read_frame(&mut reader, MAX_REQUEST_FRAME_BYTES).await;
    };
    let termination = stream_child(&mut writer, &mut child, deadline, cancelled, version).await?;
    write_frame(&mut writer, &ExecFrame::exit(version, termination)).await?;
    writer.shutdown().await.ok()
}

fn spawn(config: Option<&ExecConfig>, request: &ExecRequest, egress: bool) -> Option<Child> {
    let config = config?;
    validate_exec_request(request).ok()?;
    if !has_exec_scope(request) || !is_executable(&request.argv[0]) {
        return None;
    }
    let cwd = resolve_cwd(&config.workspace, request.cwd.as_deref())?;
    // No `kill_on_drop`: dropping the session closes the shim's stdin, which
    // makes the shim kill the whole tree. A SIGKILLed shim could not.
    let mut command = Command::new(&config.shim);
    command
        .args(shim_args(config.limits, &request.argv))
        .current_dir(cwd)
        .env_clear()
        .env("PATH", CHILD_PATH)
        .env("HOME", &config.workspace);
    if egress && let Some(trust) = &config.egress_trust {
        command.envs(egress_environment(trust));
    }
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()
}

/// What a command needs to use the guest's egress forwarder: the proxy
/// variables most tools read, in both cases, and the trust-store variables
/// of OpenSSL, curl, Python requests, and Node.
fn egress_environment(trust: &Path) -> [(&'static str, std::ffi::OsString); 6] {
    let proxy = std::ffi::OsString::from(format!(
        "http://127.0.0.1:{}",
        crate::forwarder::FORWARDER_PORT
    ));
    let trust = trust.as_os_str().to_owned();
    [
        ("HTTPS_PROXY", proxy.clone()),
        ("https_proxy", proxy),
        ("SSL_CERT_FILE", trust.clone()),
        ("CURL_CA_BUNDLE", trust.clone()),
        ("REQUESTS_CA_BUNDLE", trust.clone()),
        ("NODE_EXTRA_CA_CERTS", trust),
    ]
}

async fn stream_child<W: AsyncWrite + Unpin>(
    writer: &mut W,
    child: &mut Child,
    timeout: Duration,
    cancelled: impl Future<Output = ()>,
    version: ProtocolVersion,
) -> Option<ExecTermination> {
    let mut control = child.stdin.take();
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let mut stdout_buffer = vec![0_u8; OUTPUT_CHUNK_BYTES];
    let mut stderr_buffer = vec![0_u8; OUTPUT_CHUNK_BYTES];
    let mut remaining = MAX_OUTPUT_BYTES;
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);
    tokio::pin!(cancelled);

    loop {
        if stdout.is_none() && stderr.is_none() {
            let termination = tokio::select! {
                status = child.wait() => status.ok().map(termination),
                () = &mut deadline => Some(ExecTermination::TimedOut),
                () = &mut cancelled => Some(ExecTermination::Cancelled),
            };
            stop(child, &mut control).await;
            return termination;
        }
        let chunk = tokio::select! {
            () = &mut deadline => {
                stop(child, &mut control).await;
                return Some(ExecTermination::TimedOut);
            }
            () = &mut cancelled => {
                stop(child, &mut control).await;
                return Some(ExecTermination::Cancelled);
            }
            read = read_chunk(&mut stdout, &mut stdout_buffer), if stdout.is_some() => {
                match read {
                    Some(length) if length > 0 => Some((OutputStream::Stdout, length)),
                    _ => {
                        stdout = None;
                        None
                    }
                }
            }
            read = read_chunk(&mut stderr, &mut stderr_buffer), if stderr.is_some() => {
                match read {
                    Some(length) if length > 0 => Some((OutputStream::Stderr, length)),
                    _ => {
                        stderr = None;
                        None
                    }
                }
            }
        };
        let Some((stream, length)) = chunk else {
            continue;
        };
        let buffer = match stream {
            OutputStream::Stdout => &stdout_buffer,
            OutputStream::Stderr => &stderr_buffer,
        };
        let allowed = length.min(remaining);
        if allowed > 0 {
            write_frame(
                writer,
                &ExecFrame::output(version, stream, &buffer[..allowed]),
            )
            .await?;
            remaining -= allowed;
        }
        if allowed < length {
            stop(child, &mut control).await;
            return Some(ExecTermination::OutputLimitExceeded);
        }
    }
}

async fn read_chunk<R: AsyncRead + Unpin>(
    pipe: &mut Option<R>,
    buffer: &mut [u8],
) -> Option<usize> {
    pipe.as_mut()?.read(buffer).await.ok()
}

/// Closes the shim's control pipe so it kills the process tree, then waits
/// for the shim; a shim that does not finish in time is killed directly.
async fn stop(child: &mut Child, control: &mut Option<ChildStdin>) {
    drop(control.take());
    if tokio::time::timeout(CONTAINMENT_GRACE, child.wait())
        .await
        .is_err()
    {
        let _reaped = child.kill().await;
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &ExecFrame) -> Option<()> {
    let encoded = encode_frame(frame, MAX_FRAME_BYTES).ok()?;
    writer.write_all(&encoded).await.ok()
}

fn termination(status: ExitStatus) -> ExecTermination {
    status.code().map_or_else(
        || ExecTermination::Signaled {
            signal: signal(status),
        },
        |code| ExecTermination::Exited { code },
    )
}

#[cfg(unix)]
fn signal(status: ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status.signal().unwrap_or(0)
}

#[cfg(not(unix))]
fn signal(_status: ExitStatus) -> i32 {
    0
}
