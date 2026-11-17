use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use tahiti_protocol::{
    DirectoryCreateRequest, ExecRequest, FileEntry, FileListRequest, FileReadRequest,
    FileWriteRequest, ProtocolVersion, Validate, negotiate,
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

use crate::{ExecTermination, GuestChannelError, OutputStream, files::FileError};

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
    Read,
    List,
    /// Followed by [`WriteChunk`] frames once the guest answers `ready`.
    Write,
    Mkdir,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GuestRequest {
    pub version: ProtocolVersion,
    pub operation: GuestOperation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec: Option<ExecRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<FileReadRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list: Option<FileListRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write: Option<FileWriteRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mkdir: Option<DirectoryCreateRequest>,
}

impl GuestRequest {
    const fn bare(operation: GuestOperation) -> Self {
        Self {
            version: ProtocolVersion::current(),
            operation,
            exec: None,
            read: None,
            list: None,
            write: None,
            mkdir: None,
        }
    }

    pub(crate) const fn health() -> Self {
        Self::bare(GuestOperation::Health)
    }

    pub(crate) fn exec(request: ExecRequest) -> Self {
        Self {
            exec: Some(request),
            ..Self::bare(GuestOperation::Exec)
        }
    }

    pub(crate) const fn cancel() -> Self {
        Self::bare(GuestOperation::Cancel)
    }

    pub(crate) fn read(request: FileReadRequest) -> Self {
        Self {
            read: Some(request),
            ..Self::bare(GuestOperation::Read)
        }
    }

    pub(crate) fn list(request: FileListRequest) -> Self {
        Self {
            list: Some(request),
            ..Self::bare(GuestOperation::List)
        }
    }

    pub(crate) fn write(request: FileWriteRequest) -> Self {
        Self {
            write: Some(request),
            ..Self::bare(GuestOperation::Write)
        }
    }

    pub(crate) fn mkdir(request: DirectoryCreateRequest) -> Self {
        Self {
            mkdir: Some(request),
            ..Self::bare(GuestOperation::Mkdir)
        }
    }
}

/// Largest content chunk in one [`WriteChunk`] frame; its base64 form fits
/// within [`MAX_REQUEST_FRAME_BYTES`].
pub(crate) const MAX_WRITE_CHUNK_BYTES: usize = 32_768;

/// One manager-to-guest frame of write content.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WriteChunk {
    version: ProtocolVersion,
    data: String,
}

impl WriteChunk {
    pub(crate) fn new(version: ProtocolVersion, data: &[u8]) -> Self {
        Self {
            version,
            data: STANDARD.encode(data),
        }
    }
}

/// Strictly decodes one content chunk. An empty or oversized chunk decodes,
/// so the guest can answer it with an error instead of dropping the stream.
pub(crate) fn decode_write_chunk(frame: &[u8]) -> Option<Vec<u8>> {
    let body = complete_frame(frame, MAX_REQUEST_FRAME_BYTES)?;
    let chunk: WriteChunk = serde_json::from_slice(body).ok()?;
    chunk.version.validate().ok()?;
    STANDARD.decode(chunk.data).ok()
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
    // Exactly the body belonging to the operation, and no other.
    let bodies = [
        request.exec.is_some(),
        request.read.is_some(),
        request.list.is_some(),
        request.write.is_some(),
        request.mkdir.is_some(),
    ];
    let only = |index: Option<usize>| {
        bodies
            .iter()
            .enumerate()
            .all(|(position, present)| *present == (Some(position) == index))
    };
    let well_formed = match request.operation {
        GuestOperation::Health => only(None),
        GuestOperation::Exec => only(Some(0)),
        GuestOperation::Read => only(Some(1)),
        GuestOperation::List => only(Some(2)),
        GuestOperation::Write => only(Some(3)),
        GuestOperation::Mkdir => only(Some(4)),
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

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FileFrameKind {
    Data,
    Entry,
    End,
    Error,
    /// The guest accepted a write request and awaits its content.
    Ready,
    Written,
    Created,
}

/// One guest-to-manager frame of a read or list reply.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileFrame {
    version: ProtocolVersion,
    kind: FileFrameKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entry: Option<FileEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    modified_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    omitted: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<FileError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created: Option<bool>,
}

/// A validated file reply event decoded by the manager.
pub(crate) enum FileEvent {
    Data(Vec<u8>),
    Entry(FileEntry),
    ReadEnd {
        size: u64,
        modified_unix_ms: u64,
    },
    ListEnd {
        omitted: u32,
    },
    Error(FileError),
    Ready,
    Written {
        size: u64,
        sha256: String,
        modified_unix_ms: u64,
    },
    Created {
        created: bool,
    },
}

impl FileFrame {
    const fn empty(version: ProtocolVersion, kind: FileFrameKind) -> Self {
        Self {
            version,
            kind,
            data: None,
            entry: None,
            size: None,
            modified_unix_ms: None,
            omitted: None,
            error: None,
            sha256: None,
            created: None,
        }
    }

    pub(crate) fn data(version: ProtocolVersion, data: &[u8]) -> Self {
        Self {
            data: Some(STANDARD.encode(data)),
            ..Self::empty(version, FileFrameKind::Data)
        }
    }

    pub(crate) fn entry(version: ProtocolVersion, entry: FileEntry) -> Self {
        Self {
            entry: Some(entry),
            ..Self::empty(version, FileFrameKind::Entry)
        }
    }

    pub(crate) fn read_end(version: ProtocolVersion, size: u64, modified_unix_ms: u64) -> Self {
        Self {
            size: Some(size),
            modified_unix_ms: Some(modified_unix_ms),
            ..Self::empty(version, FileFrameKind::End)
        }
    }

    pub(crate) fn list_end(version: ProtocolVersion, omitted: u32) -> Self {
        Self {
            omitted: Some(omitted),
            ..Self::empty(version, FileFrameKind::End)
        }
    }

    pub(crate) fn error(version: ProtocolVersion, error: FileError) -> Self {
        Self {
            error: Some(error),
            ..Self::empty(version, FileFrameKind::Error)
        }
    }

    pub(crate) const fn ready(version: ProtocolVersion) -> Self {
        Self::empty(version, FileFrameKind::Ready)
    }

    pub(crate) fn written(
        version: ProtocolVersion,
        size: u64,
        sha256: String,
        modified_unix_ms: u64,
    ) -> Self {
        Self {
            size: Some(size),
            sha256: Some(sha256),
            modified_unix_ms: Some(modified_unix_ms),
            ..Self::empty(version, FileFrameKind::Written)
        }
    }

    pub(crate) fn created(version: ProtocolVersion, created: bool) -> Self {
        Self {
            created: Some(created),
            ..Self::empty(version, FileFrameKind::Created)
        }
    }

    fn into_event(self) -> Option<FileEvent> {
        const DATA: usize = 0;
        const ENTRY: usize = 1;
        const SIZE: usize = 2;
        const MODIFIED: usize = 3;
        const OMITTED: usize = 4;
        const ERROR: usize = 5;
        const SHA256: usize = 6;
        const CREATED: usize = 7;
        self.version.validate().ok()?;
        let present = [
            self.data.is_some(),
            self.entry.is_some(),
            self.size.is_some(),
            self.modified_unix_ms.is_some(),
            self.omitted.is_some(),
            self.error.is_some(),
            self.sha256.is_some(),
            self.created.is_some(),
        ];
        // Each kind carries exactly its own fields and no others.
        let exactly = |fields: &[usize]| {
            present
                .iter()
                .enumerate()
                .all(|(field, set)| *set == fields.contains(&field))
        };
        match self.kind {
            FileFrameKind::Data if exactly(&[DATA]) => {
                Some(FileEvent::Data(STANDARD.decode(self.data?).ok()?))
            }
            FileFrameKind::Entry if exactly(&[ENTRY]) => {
                let entry = self.entry?;
                entry.validate().ok()?;
                Some(FileEvent::Entry(entry))
            }
            FileFrameKind::End if exactly(&[SIZE, MODIFIED]) => Some(FileEvent::ReadEnd {
                size: self.size?,
                modified_unix_ms: self.modified_unix_ms?,
            }),
            FileFrameKind::End if exactly(&[OMITTED]) => Some(FileEvent::ListEnd {
                omitted: self.omitted?,
            }),
            FileFrameKind::Error if exactly(&[ERROR]) => Some(FileEvent::Error(self.error?)),
            FileFrameKind::Ready if exactly(&[]) => Some(FileEvent::Ready),
            FileFrameKind::Written if exactly(&[SIZE, SHA256, MODIFIED]) => {
                Some(FileEvent::Written {
                    size: self.size?,
                    sha256: self.sha256?,
                    modified_unix_ms: self.modified_unix_ms?,
                })
            }
            FileFrameKind::Created if exactly(&[CREATED]) => Some(FileEvent::Created {
                created: self.created?,
            }),
            _ => None,
        }
    }
}

/// Strictly decodes one file reply event from a guest.
pub(crate) fn decode_file_event(frame: &[u8]) -> Result<FileEvent, GuestChannelError> {
    complete_frame(frame, MAX_FRAME_BYTES)
        .and_then(|body| serde_json::from_slice::<FileFrame>(body).ok())
        .and_then(FileFrame::into_event)
        .ok_or_else(GuestChannelError::invalid_response)
}
