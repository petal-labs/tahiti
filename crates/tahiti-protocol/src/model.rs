use serde::{Deserialize, Serialize};

use base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::validation::{
    is_entry_name, validate_argv, validate_identifier, validate_image, validate_scopes,
    validate_sha256, validate_workspace_path,
};
use crate::{ProtocolError, ProtocolVersion, Validate};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxSpec {
    pub version: ProtocolVersion,
    pub sandbox_id: String,
    pub image: String,
    pub scopes: Vec<String>,
}

impl Validate for SandboxSpec {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        validate_identifier(&self.sandbox_id)?;
        validate_image(&self.image)?;
        validate_scopes(&self.scopes)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxState {
    Pending,
    Ready,
    Stopped,
    Failed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxStatus {
    pub version: ProtocolVersion,
    pub sandbox_id: String,
    pub state: SandboxState,
}

impl Validate for SandboxStatus {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        validate_identifier(&self.sandbox_id)
    }
}

/// The answer to `createSandbox`: the sandbox status and the lease that the
/// data-plane operations name in `Tahiti-Lease-Id`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxClaim {
    pub version: ProtocolVersion,
    pub sandbox_id: String,
    pub state: SandboxState,
    pub lease_id: String,
    pub expires_at_unix_ms: u64,
}

impl Validate for SandboxClaim {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        validate_identifier(&self.sandbox_id)?;
        validate_identifier(&self.lease_id)?;
        if self.expires_at_unix_ms == 0 {
            return Err(ProtocolError::invalid_request());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub version: ProtocolVersion,
    pub lease_id: String,
    pub sandbox_id: String,
    pub expires_at_unix_ms: u64,
}

impl Validate for Lease {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        validate_identifier(&self.lease_id)?;
        validate_identifier(&self.sandbox_id)?;
        if self.expires_at_unix_ms == 0 {
            return Err(ProtocolError::invalid_request());
        }
        Ok(())
    }
}

/// The body of `renewLease` (protocol 1.7). The server extends the lease by
/// its configured duration, so the request names no duration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRenewRequest {
    pub version: ProtocolVersion,
    pub sandbox_id: String,
}

impl Validate for LeaseRenewRequest {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        validate_identifier(&self.sandbox_id)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecRequest {
    pub version: ProtocolVersion,
    pub sandbox_id: String,
    pub argv: Vec<String>,
    /// Workspace-relative working directory; the workspace root when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    pub timeout_ms: u32,
    pub scopes: Vec<String>,
}

impl Validate for ExecRequest {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        validate_identifier(&self.sandbox_id)?;
        validate_argv(&self.argv)?;
        if let Some(cwd) = &self.cwd {
            validate_workspace_path(cwd)?;
        }
        if !(1..=300_000).contains(&self.timeout_ms) {
            return Err(ProtocolError::invalid_request());
        }
        validate_scopes(&self.scopes)
    }
}

/// Largest raw byte count returned inline per output stream (`stdout` or
/// `stderr`) in an [`ExecResult`]. Both streams encoded in base64 stay well
/// inside [`crate::MAX_MESSAGE_BYTES`].
pub const MAX_EXEC_STREAM_BYTES: usize = 16_384;

/// How one command execution ended (protocol 1.9).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecTerminationKind {
    Exited,
    Signaled,
    TimedOut,
    OutputLimitExceeded,
    Cancelled,
}

/// Bounded command execution result returned by `execSandbox` from protocol 1.9.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecResult {
    pub version: ProtocolVersion,
    pub termination: ExecTerminationKind,
    /// Process exit code; present iff `termination` is `exited`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Terminating POSIX signal; present iff `termination` is `signaled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    /// Base64-encoded stdout bytes, capped at [`MAX_EXEC_STREAM_BYTES`].
    pub stdout: String,
    /// Base64-encoded stderr bytes, capped at [`MAX_EXEC_STREAM_BYTES`].
    pub stderr: String,
    /// True when stdout exceeded [`MAX_EXEC_STREAM_BYTES`] or the guest output budget.
    pub stdout_truncated: bool,
    /// True when stderr exceeded [`MAX_EXEC_STREAM_BYTES`] or the guest output budget.
    pub stderr_truncated: bool,
    /// Observed wall-clock duration in milliseconds.
    pub duration_ms: u64,
}

impl ExecResult {
    /// Encodes one bounded output stream into standard base64.
    ///
    /// # Errors
    ///
    /// Returns an invalid-request error when `bytes` exceeds [`MAX_EXEC_STREAM_BYTES`].
    pub fn encode_stream(bytes: &[u8]) -> Result<String, ProtocolError> {
        if bytes.len() > MAX_EXEC_STREAM_BYTES {
            return Err(ProtocolError::invalid_request());
        }
        Ok(STANDARD.encode(bytes))
    }

    /// Decodes the returned stdout bytes.
    ///
    /// # Errors
    ///
    /// Returns an invalid-request error for malformed or oversized data.
    pub fn decoded_stdout(&self) -> Result<Vec<u8>, ProtocolError> {
        decode_exec_stream(&self.stdout)
    }

    /// Decodes the returned stderr bytes.
    ///
    /// # Errors
    ///
    /// Returns an invalid-request error for malformed or oversized data.
    pub fn decoded_stderr(&self) -> Result<Vec<u8>, ProtocolError> {
        decode_exec_stream(&self.stderr)
    }
}

fn decode_exec_stream(encoded: &str) -> Result<Vec<u8>, ProtocolError> {
    let data = STANDARD
        .decode(encoded)
        .map_err(|_error| ProtocolError::invalid_request())?;
    if data.len() > MAX_EXEC_STREAM_BYTES {
        return Err(ProtocolError::invalid_request());
    }
    Ok(data)
}

impl Validate for ExecResult {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        let _stdout = self.decoded_stdout()?;
        let _stderr = self.decoded_stderr()?;
        let consistent = match self.termination {
            ExecTerminationKind::Exited => self.exit_code.is_some() && self.signal.is_none(),
            ExecTerminationKind::Signaled => {
                self.exit_code.is_none() && self.signal.is_some_and(|signal| signal > 0)
            }
            ExecTerminationKind::TimedOut
            | ExecTerminationKind::OutputLimitExceeded
            | ExecTerminationKind::Cancelled => self.exit_code.is_none() && self.signal.is_none(),
        };
        if !consistent {
            return Err(ProtocolError::invalid_request());
        }
        Ok(())
    }
}

/// Largest byte range one read returns; larger files are paged with `offset`.
pub const MAX_READ_BYTES: u32 = 32_768;
/// Most entries one listing returns; the rest are counted in `omitted`.
pub const MAX_LIST_ENTRIES: usize = 1_000;
const MAX_OFFSET: u64 = i64::MAX as u64;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileReadRequest {
    pub version: ProtocolVersion,
    pub sandbox_id: String,
    /// Workspace-relative path of a regular file.
    pub path: String,
    #[serde(default)]
    pub offset: u64,
    pub max_bytes: u32,
    pub scopes: Vec<String>,
}

impl Validate for FileReadRequest {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        validate_identifier(&self.sandbox_id)?;
        validate_workspace_path(&self.path)?;
        if self.offset > MAX_OFFSET || !(1..=MAX_READ_BYTES).contains(&self.max_bytes) {
            return Err(ProtocolError::invalid_request());
        }
        validate_scopes(&self.scopes)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileListRequest {
    pub version: ProtocolVersion,
    pub sandbox_id: String,
    /// Workspace-relative directory; the workspace root when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub scopes: Vec<String>,
}

impl Validate for FileListRequest {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        validate_identifier(&self.sandbox_id)?;
        if let Some(path) = &self.path {
            validate_workspace_path(path)?;
        }
        validate_scopes(&self.scopes)
    }
}

/// Entry type as observed without following symlinks.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    File,
    Directory,
    Symlink,
    Other,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub name: String,
    pub kind: FileKind,
    /// Size in bytes for regular files; zero for every other kind.
    pub size: u64,
    pub modified_unix_ms: u64,
}

impl Validate for FileEntry {
    fn validate(&self) -> Result<(), ProtocolError> {
        if !is_entry_name(&self.name) || (self.kind != FileKind::File && self.size != 0) {
            return Err(ProtocolError::invalid_request());
        }
        Ok(())
    }
}

/// Directory entries in strictly ascending byte order of name.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileListing {
    pub version: ProtocolVersion,
    pub entries: Vec<FileEntry>,
    /// Entries not returned: beyond [`MAX_LIST_ENTRIES`], or names that are
    /// not valid UTF-8.
    pub omitted: u32,
}

impl Validate for FileListing {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        if self.entries.len() > MAX_LIST_ENTRIES {
            return Err(ProtocolError::invalid_request());
        }
        for entry in &self.entries {
            entry.validate()?;
        }
        let sorted = self
            .entries
            .windows(2)
            .all(|pair| pair[0].name.as_bytes() < pair[1].name.as_bytes());
        if !sorted {
            return Err(ProtocolError::invalid_request());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileReadResult {
    pub version: ProtocolVersion,
    pub offset: u64,
    /// Total file size at the time of the read.
    pub size: u64,
    pub modified_unix_ms: u64,
    /// True when this range reaches the end of the file.
    pub eof: bool,
    /// Base64-encoded bytes starting at `offset`.
    pub data: String,
}

impl FileReadResult {
    /// Decodes the returned bytes.
    ///
    /// # Errors
    ///
    /// Returns an invalid-request error for malformed or oversized data.
    pub fn decoded_data(&self) -> Result<Vec<u8>, ProtocolError> {
        let data = STANDARD
            .decode(&self.data)
            .map_err(|_error| ProtocolError::invalid_request())?;
        if data.len() > MAX_READ_BYTES as usize {
            return Err(ProtocolError::invalid_request());
        }
        Ok(data)
    }
}

impl Validate for FileReadResult {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        let length = self.decoded_data()?.len() as u64;
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(ProtocolError::invalid_request)?;
        // An offset at or past the end returns no data and reports `eof`.
        let overrun = length > 0 && end > self.size;
        if self.offset > MAX_OFFSET || overrun || self.eof != (end >= self.size) {
            return Err(ProtocolError::invalid_request());
        }
        Ok(())
    }
}

/// Largest file one write creates or replaces.
pub const MAX_WRITE_BYTES: u64 = 16_777_216;

/// Creates or, when `overwrite` is set, atomically replaces one regular file.
/// The content is streamed separately and must match `size` and `sha256`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileWriteRequest {
    pub version: ProtocolVersion,
    pub sandbox_id: String,
    /// Workspace-relative path of the file; its parent directory must exist.
    pub path: String,
    pub size: u64,
    /// Lowercase hex SHA-256 of the complete content.
    pub sha256: String,
    /// Replace an existing regular file; otherwise an existing entry fails.
    #[serde(default)]
    pub overwrite: bool,
    pub scopes: Vec<String>,
}

impl Validate for FileWriteRequest {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        validate_identifier(&self.sandbox_id)?;
        validate_workspace_path(&self.path)?;
        if self.size > MAX_WRITE_BYTES {
            return Err(ProtocolError::invalid_request());
        }
        validate_sha256(&self.sha256)?;
        validate_scopes(&self.scopes)
    }
}

/// A committed write: the content is durable under the requested path.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileWriteResult {
    pub version: ProtocolVersion,
    pub size: u64,
    pub sha256: String,
    pub modified_unix_ms: u64,
}

impl Validate for FileWriteResult {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        if self.size > MAX_WRITE_BYTES {
            return Err(ProtocolError::invalid_request());
        }
        validate_sha256(&self.sha256)
    }
}

/// Creates one workspace directory, and its missing parents when `parents`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryCreateRequest {
    pub version: ProtocolVersion,
    pub sandbox_id: String,
    pub path: String,
    /// Create missing parents and accept an existing directory.
    #[serde(default)]
    pub parents: bool,
    pub scopes: Vec<String>,
}

impl Validate for DirectoryCreateRequest {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()?;
        validate_identifier(&self.sandbox_id)?;
        validate_workspace_path(&self.path)?;
        validate_scopes(&self.scopes)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryCreateResult {
    pub version: ProtocolVersion,
    /// False when `parents` was set and the directory already existed.
    pub created: bool,
}

impl Validate for DirectoryCreateResult {
    fn validate(&self) -> Result<(), ProtocolError> {
        self.version.validate()
    }
}
