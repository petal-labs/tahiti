//! Versioned Tahiti protocol models with bounded, fail-closed JSON decoding.

mod codec;
mod error;
mod model;
mod validation;
mod version;

pub use codec::{MAX_MESSAGE_BYTES, decode, encode};
pub use error::{ErrorCode, ErrorEnvelope, ProtocolError};
pub use model::{
    DirectoryCreateRequest, DirectoryCreateResult, ExecRequest, ExecResult, ExecTerminationKind,
    FileEntry, FileKind, FileListRequest, FileListing, FileReadRequest, FileReadResult,
    FileWriteRequest, FileWriteResult, Lease, LeaseRenewRequest, MAX_EXEC_STREAM_BYTES,
    MAX_LIST_ENTRIES, MAX_READ_BYTES, MAX_WRITE_BYTES, SandboxClaim, SandboxSpec, SandboxState,
    SandboxStatus,
};
pub use validation::{Validate, validate_identifier};
pub use version::{PROTOCOL_MAJOR, PROTOCOL_MINOR, ProtocolVersion, negotiate};
