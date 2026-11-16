//! Versioned Tahiti protocol models with bounded, fail-closed JSON decoding.

mod codec;
mod error;
mod model;
mod validation;
mod version;

pub use codec::{MAX_MESSAGE_BYTES, decode, encode};
pub use error::{ErrorCode, ErrorEnvelope, ProtocolError};
pub use model::{
    ExecRequest, FileEntry, FileKind, FileListRequest, FileListing, FileReadRequest,
    FileReadResult, Lease, MAX_LIST_ENTRIES, MAX_READ_BYTES, SandboxSpec, SandboxState,
    SandboxStatus,
};
pub use validation::Validate;
pub use version::{PROTOCOL_MAJOR, PROTOCOL_MINOR, ProtocolVersion, negotiate};
