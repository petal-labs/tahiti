//! Identity- and lease-bound Cortex namespace authorization.
//!
//! Cortex stores workflow memory but authorizes nothing per request, so it
//! stays outside the guest trust boundary: only this trusted broker reaches
//! it, and only in the namespace bound to the caller's authenticated
//! workspace.

mod audit;
mod binding;
mod broker;
mod error;
mod request;
mod result;
mod telemetry;
mod transport;
mod validation;

pub use audit::{
    InMemoryAuditSink, MEMORY_AUDIT_VERSION, MemoryAuditDecision, MemoryAuditError,
    MemoryAuditEvent, MemoryAuditSink, MemoryDenialReason,
};
pub use binding::{
    MAX_NAMESPACE_BINDINGS, MAX_NAMESPACE_BYTES, MemoryAccess, NAMESPACE_BINDINGS_VERSION,
    NamespaceBinding, NamespaceBindings,
};
pub use broker::CortexNamespaceBroker;
pub use error::{MEMORY_ERROR_VERSION, MemoryError, MemoryErrorCode, MemoryErrorEnvelope};
pub use request::{
    ContextScope, DEFAULT_CONTEXT_LIST_LIMIT, MAX_CONTEXT_CURSOR_BYTES, MAX_CONTEXT_KEY_BYTES,
    MAX_CONTEXT_LIST_LIMIT, MAX_CONTEXT_TTL_SECONDS, MAX_CONTEXT_VALUE_BYTES,
    MAX_MEMORY_REQUEST_BYTES, MemoryOperation, MemoryRequest,
};
pub use result::MemoryResult;
pub use transport::{
    CortexCall, CortexError, CortexErrorCode, CortexTransport, MAX_CORTEX_REPLY_BYTES,
};
