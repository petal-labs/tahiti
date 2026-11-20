//! A production [`CortexTransport`](tahiti_memory::CortexTransport) for the
//! Tahiti memory broker.
//!
//! [`CortexSseTransport`] speaks MCP over Cortex's SSE transport, through an
//! authenticating TLS 1.3 proxy, with a bearer credential from a
//! [`TokenSource`](tahiti_azure::TokenSource) such as
//! [`CortexCredentialFile`] (ADR-053). Every failure is a code that says
//! whether the call may have taken effect; no error, `Debug` output, or log
//! carries the credential or anything Cortex said.

mod credential;
mod sse;
#[cfg(feature = "testing")]
pub mod testing;
mod transport;

pub use credential::CortexCredentialFile;
pub use transport::{
    CORTEX_TIMEOUT, CortexSseTransport, MAX_CORTEX_EVENT_BYTES, MAX_CORTEX_STREAM_BYTES,
    MCP_PROTOCOL_VERSION,
};
