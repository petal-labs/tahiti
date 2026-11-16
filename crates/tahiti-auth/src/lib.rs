//! Authenticated workload identity middleware.

mod authenticator;
mod context;
mod error;
mod middleware;
mod validation;

pub use authenticator::{Ed25519Authenticator, MAX_TOKEN_BYTES};
pub use context::{AuthorizationContext, IdentityBinding};
pub use error::AuthError;
pub use middleware::{AuthMiddleware, RequestMetadata};
pub use tahiti_protocol::{ErrorCode as AuthErrorCode, ErrorEnvelope as AuthErrorEnvelope};
