use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use tahiti_protocol::{ExecRequest, ProtocolVersion, Validate, negotiate};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

use crate::{ExecTermination, GuestChannelError, OutputStream};

/// Maximum newline-terminated guest-to-manager frame, including the newline.
pub const MAX_FRAME_BYTES: usize = 4_096;
/// Maximum newline-terminated manager-to-guest request frame, including the newline.
pub const MAX_REQUEST_FRAME_BYTES: usize = 65_536;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GuestOperation {
    Health,
    Exec,
    /// Sent after an exec request to stop it; never valid as a first frame.
    Cancel,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GuestRequest {
    pub version: ProtocolVersion,
    pub operation: GuestOperation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec: Option<ExecRequest>,
}

impl GuestRequest {
    pub(crate) const fn health() -> Self {
        Self {
            version: ProtocolVersion::current(),
            operation: GuestOperation::Health,
            exec: None,
        }
    }

    pub(crate) fn exec(request: ExecRequest) -> Self {
        Self {
            version: ProtocolVersion::current(),
            operation: GuestOperation::Exec,
            exec: Some(request),
        }
    }

    pub(crate) const fn cancel() -> Self {
        Self {
            version: ProtocolVersion::current(),
            operation: GuestOperation::Cancel,
            exec: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum HealthStatus {
    Ok,
}

/// Guest liveness reply. It intentionally carries no identifiers.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GuestHealth {
    version: ProtocolVersion,
    status: HealthStatus,
}

impl GuestHealth {
    pub(crate) const fn ok(version: ProtocolVersion) -> Self {
        Self {
            version,
            status: HealthStatus::Ok,
        }
    }

    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.status == HealthStatus::Ok
    }

    #[must_use]
    pub const fn version(&self) -> ProtocolVersion {
        self.version
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ExecFrameKind {
    Stdout,
    Stderr,
    Exit,
    Rejected,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum TerminationStatus {
    Exited,
    Signaled,
    TimedOut,
    OutputLimitExceeded,
    Cancelled,
}

/// One streamed exec event. Output data is base64 so frames stay line-delimited.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExecFrame {
    version: ProtocolVersion,
    kind: ExecFrameKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    status: Option<TerminationStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signal: Option<i32>,
}

/// A validated exec event decoded by the manager.
pub(crate) enum ExecEvent {
    Output(OutputStream, Vec<u8>),
    Exit(ExecTermination),
    Rejected,
}

impl ExecFrame {
    pub(crate) fn output(version: ProtocolVersion, stream: OutputStream, data: &[u8]) -> Self {
        Self {
            kind: match stream {
                OutputStream::Stdout => ExecFrameKind::Stdout,
                OutputStream::Stderr => ExecFrameKind::Stderr,
            },
            data: Some(STANDARD.encode(data)),
            ..Self::empty(version, ExecFrameKind::Stdout)
        }
    }

    pub(crate) fn exit(version: ProtocolVersion, termination: ExecTermination) -> Self {
        let (status, code, signal) = match termination {
            ExecTermination::Exited { code } => (TerminationStatus::Exited, Some(code), None),
            ExecTermination::Signaled { signal } => {
                (TerminationStatus::Signaled, None, Some(signal))
            }
            ExecTermination::TimedOut => (TerminationStatus::TimedOut, None, None),
            ExecTermination::OutputLimitExceeded => {
                (TerminationStatus::OutputLimitExceeded, None, None)
            }
            ExecTermination::Cancelled => (TerminationStatus::Cancelled, None, None),
        };
        Self {
            status: Some(status),
            code,
            signal,
            ..Self::empty(version, ExecFrameKind::Exit)
        }
    }

    pub(crate) const fn rejected(version: ProtocolVersion) -> Self {
        Self::empty(version, ExecFrameKind::Rejected)
    }

    const fn empty(version: ProtocolVersion, kind: ExecFrameKind) -> Self {
        Self {
            version,
            kind,
            data: None,
            status: None,
            code: None,
            signal: None,
        }
    }

    fn into_event(self) -> Option<ExecEvent> {
        self.version.validate().ok()?;
        match (self.kind, self.data, self.status, self.code, self.signal) {
            (ExecFrameKind::Stdout, Some(data), None, None, None) => Some(ExecEvent::Output(
                OutputStream::Stdout,
                STANDARD.decode(data).ok()?,
            )),
            (ExecFrameKind::Stderr, Some(data), None, None, None) => Some(ExecEvent::Output(
                OutputStream::Stderr,
                STANDARD.decode(data).ok()?,
            )),
            (ExecFrameKind::Exit, None, Some(status), code, signal) => {
                let termination = match (status, code, signal) {
                    (TerminationStatus::Exited, Some(code), None) => {
                        ExecTermination::Exited { code }
                    }
                    (TerminationStatus::Signaled, None, Some(signal)) => {
                        ExecTermination::Signaled { signal }
                    }
                    (TerminationStatus::TimedOut, None, None) => ExecTermination::TimedOut,
                    (TerminationStatus::OutputLimitExceeded, None, None) => {
                        ExecTermination::OutputLimitExceeded
                    }
                    (TerminationStatus::Cancelled, None, None) => ExecTermination::Cancelled,
                    _ => return None,
                };
                Some(ExecEvent::Exit(termination))
            }
            (ExecFrameKind::Rejected, None, None, None, None) => Some(ExecEvent::Rejected),
            _ => None,
        }
    }
}

/// Encodes one frame terminated by a newline, bounded by `limit`.
pub(crate) fn encode_frame(
    value: &impl Serialize,
    limit: usize,
) -> Result<Vec<u8>, GuestChannelError> {
    let mut frame = serde_json::to_vec(value).map_err(|_error| GuestChannelError::internal())?;
    frame.push(b'\n');
    if frame.len() > limit {
        return Err(GuestChannelError::internal());
    }
    Ok(frame)
}

/// Strictly decodes a request, checks its operation shape, and negotiates its version.
pub(crate) fn decode_request(frame: &[u8]) -> Option<(GuestRequest, ProtocolVersion)> {
    let body = complete_frame(frame, MAX_REQUEST_FRAME_BYTES)?;
    let request: GuestRequest = serde_json::from_slice(body).ok()?;
    let well_formed = match request.operation {
        GuestOperation::Health => request.exec.is_none(),
        GuestOperation::Exec => request.exec.is_some(),
        GuestOperation::Cancel => false,
    };
    if !well_formed {
        return None;
    }
    let version = negotiate(request.version).ok()?;
    Some((request, version))
}

/// Strictly decodes a health response from a guest.
pub(crate) fn decode_health(frame: &[u8]) -> Result<GuestHealth, GuestChannelError> {
    let body =
        complete_frame(frame, MAX_FRAME_BYTES).ok_or_else(GuestChannelError::invalid_response)?;
    let health: GuestHealth =
        serde_json::from_slice(body).map_err(|_error| GuestChannelError::invalid_response())?;
    health
        .version
        .validate()
        .map_err(|_error| GuestChannelError::invalid_response())?;
    Ok(health)
}

/// Strictly decodes one exec event from a guest.
pub(crate) fn decode_exec_event(frame: &[u8]) -> Result<ExecEvent, GuestChannelError> {
    complete_frame(frame, MAX_FRAME_BYTES)
        .and_then(|body| serde_json::from_slice::<ExecFrame>(body).ok())
        .and_then(ExecFrame::into_event)
        .ok_or_else(GuestChannelError::invalid_response)
}

/// Reads at most `limit` bytes up to and including the next newline.
///
/// The reader must persist across calls so bytes buffered after one frame
/// remain available for the next.
pub(crate) async fn read_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    let mut frame = Vec::new();
    reader
        .take(limit as u64)
        .read_until(b'\n', &mut frame)
        .await?;
    Ok(frame)
}

fn complete_frame(frame: &[u8], limit: usize) -> Option<&[u8]> {
    if frame.len() > limit {
        return None;
    }
    let body = frame.strip_suffix(b"\n")?;
    (!body.contains(&b'\n')).then_some(body)
}
