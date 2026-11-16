//! Authenticated, lease-bound manager-to-guest channel and unprivileged guest helper.

use std::sync::Arc;

mod binding;
mod bundle;
mod client;
mod clock;
mod error;
mod exec;
mod issuer;
mod server;
mod startup;
mod wire;

#[cfg(test)]
mod tests;

pub use binding::GuestBinding;
pub use bundle::{GuestBundle, MAX_BUNDLE_BYTES};
pub use client::GuestChannelClient;
pub use error::{GuestChannelError, GuestChannelErrorCode};
pub use exec::{EXEC_SCOPE, ExecTermination, MAX_OUTPUT_BYTES, OutputStream};
pub use issuer::{
    GuestCredentialIssuer, IssuedCredentials, MAX_AUTHORITY_LIFETIME_MS,
    MAX_CREDENTIAL_LIFETIME_MS, ManagerCredential,
};
pub use server::{CONNECTION_TIMEOUT, GuestServer, MAX_CONCURRENT_CONNECTIONS};
pub use startup::StartupEnvironment;
pub use wire::{GuestHealth, MAX_FRAME_BYTES, MAX_REQUEST_FRAME_BYTES};

fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
