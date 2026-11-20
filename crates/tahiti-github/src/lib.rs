//! GitHub adapters for the Tahiti broker (ADR-052).
//!
//! - [`GitHubAppTokenResolver`]: an [`tahiti_broker::OAuthTokenResolver`]
//!   that signs a GitHub App JWT with a Key Vault key and exchanges it for an
//!   installation token narrowed to the credential's repositories and
//!   permissions.
//! - [`GitHubConnector`]: a [`tahiti_broker::BrokerConnector`] that creates
//!   an issue with exactly the approved input, at most once.
//!
//! No error, `Debug` output, or log carries a token, a JWT, or approved
//! input.

mod catalog;
mod connector;
mod error;
mod resolver;
#[cfg(feature = "testing")]
pub mod testing;
mod time;

pub use catalog::{
    AppCredential, GitHubCatalog, MAX_GITHUB_CATALOG_BYTES, MAX_GITHUB_CREDENTIALS,
    MAX_TOKEN_REPOSITORIES,
};
pub use connector::{GitHubConnector, ISSUES_CREATE, MAX_LABEL_BYTES, MAX_LABELS, MAX_TITLE_BYTES};
pub use error::GitHubError;
pub use resolver::{GITHUB_API_VERSION, GITHUB_CONNECTOR, GITHUB_TIMEOUT, GitHubAppTokenResolver};
