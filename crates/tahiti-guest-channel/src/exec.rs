use std::{
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    time::Duration,
};

use tahiti_protocol::{ExecRequest, ProtocolVersion, Validate};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    process::{Child, Command},
};

use crate::{
    GuestChannelError,
    wire::{ExecFrame, MAX_FRAME_BYTES, encode_frame},
};

/// Scope a request must declare before the channel executes it.
pub const EXEC_SCOPE: &str = "process.exec";
/// Combined stdout and stderr bytes delivered for one execution.
pub const MAX_OUTPUT_BYTES: usize = 1_048_576;

const OUTPUT_CHUNK_BYTES: usize = 2_048;
const CHILD_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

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

/// Runs one request and streams its frames. Any refusal is a single
/// `rejected` frame that does not say which check failed.
pub(crate) async fn run<W: AsyncWrite + Unpin>(
    writer: &mut W,
    workspace: Option<&Path>,
    request: &ExecRequest,
    version: ProtocolVersion,
) -> Option<()> {
    let Some(mut child) = spawn(workspace, request) else {
        write_frame(writer, &ExecFrame::rejected(version)).await?;
        return writer.shutdown().await.ok();
    };
    let timeout = Duration::from_millis(u64::from(request.timeout_ms));
    let termination = stream_child(writer, &mut child, timeout, version).await?;
    write_frame(writer, &ExecFrame::exit(version, termination)).await?;
    writer.shutdown().await.ok()
}

fn spawn(workspace: Option<&Path>, request: &ExecRequest) -> Option<Child> {
    let workspace = workspace?;
    validate_exec_request(request).ok()?;
    if !has_exec_scope(request) {
        return None;
    }
    let cwd = resolve_cwd(workspace, request.cwd.as_deref())?;
    Command::new(&request.argv[0])
        .args(&request.argv[1..])
        .current_dir(cwd)
        .env_clear()
        .env("PATH", CHILD_PATH)
        .env("HOME", workspace)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .ok()
}

async fn stream_child<W: AsyncWrite + Unpin>(
    writer: &mut W,
    child: &mut Child,
    timeout: Duration,
    version: ProtocolVersion,
) -> Option<ExecTermination> {
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let mut stdout_buffer = vec![0_u8; OUTPUT_CHUNK_BYTES];
    let mut stderr_buffer = vec![0_u8; OUTPUT_CHUNK_BYTES];
    let mut remaining = MAX_OUTPUT_BYTES;
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);

    loop {
        if stdout.is_none() && stderr.is_none() {
            return tokio::select! {
                status = child.wait() => status.ok().map(termination),
                () = &mut deadline => {
                    stop(child).await;
                    Some(ExecTermination::TimedOut)
                }
            };
        }
        let chunk = tokio::select! {
            () = &mut deadline => {
                stop(child).await;
                return Some(ExecTermination::TimedOut);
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
            stop(child).await;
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

async fn stop(child: &mut Child) {
    // Kills the direct child and reaps it; process-tree cleanup is TH-02.3.
    let _reaped = child.kill().await;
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
