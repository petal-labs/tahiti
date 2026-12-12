//! Mutual TLS SPIFFE identity binding and immutable [`AuthorizationContext`].

mod context;
mod error;
mod validation;

pub use context::{AuthorizationContext, IdentityBinding};
pub use error::AuthError;
pub use tahiti_protocol::{ErrorCode as AuthErrorCode, ErrorEnvelope as AuthErrorEnvelope};
