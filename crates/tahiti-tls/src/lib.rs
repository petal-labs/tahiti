//! Centralized TLS 1.3 and cryptographic policy configuration for Tahiti.
//!
//! Every rustls configuration and `rcgen` key pair in Tahiti is built through
//! this crate so that the active crypto provider, protocol version (TLS 1.3
//! only), cipher-suite policy, key-exchange policy, and generated key
//! algorithm are decided in one reviewed place.

use std::sync::Arc;

use rustls::{
    CipherSuite, ClientConfig, ConfigBuilder, NamedGroup, ServerConfig, SupportedCipherSuite,
    WantsVerifier,
    crypto::{CryptoProvider, SupportedKxGroup},
    time_provider::TimeProvider,
};

/// The key and signature algorithm used for every Tahiti-minted key pair.
///
/// Pinning `PKCS_ECDSA_P384_SHA384` explicitly prevents `rcgen` upgrades or
/// provider swaps from silently changing generated keys and aligns ephemeral
/// certificates with NSA/CNSA interim guidance and `rustls`'s P-384
/// prioritization. Note that this provides crypto-agility rather than
/// post-quantum signature security; ML-DSA readiness is tracked separately.
pub static KEY_ALGORITHM: &rcgen::SignatureAlgorithm = &rcgen::PKCS_ECDSA_P384_SHA384;

/// Maximum encoded guest credential bundle size (64 KiB).
///
/// Sized for post-quantum ML-DSA-65/87 readiness (4 PEM certificates + 2 PEM
/// private keys ≈ 31–42 KiB) while staying well below Kubernetes' 1 MiB Secret
/// limit (#220). Shared by `tahiti-guest-channel` and `tahiti-driver-k8s` so
/// producer and consumer bounds can never drift.
pub const MAX_GUEST_BUNDLE_BYTES: usize = 65_536;

/// Maximum encoded per-lease egress interception CA certificate size (16 KiB).
///
/// Sized for post-quantum ML-DSA-87 CA certificates (~10 KiB PEM) while
/// staying strictly bounded before parsing (#220).
pub const MAX_INTERCEPTION_AUTHORITY_BYTES: usize = 16_384;

/// Ordered 256-bit TLS 1.3 cipher suites permitted on internal and mTLS links.
const INTERNAL_CIPHER_SUITES: [CipherSuite; 2] = [
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
];

/// Ordered TLS 1.3 cipher suites permitted on the internet egress upstream leg
/// (256-bit preferred first, with AES-128-GCM retained as compatibility
/// fallback).
const UPSTREAM_COMPAT_CIPHER_SUITES: [CipherSuite; 3] = [
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    CipherSuite::TLS13_AES_128_GCM_SHA256,
];

/// Classical key-exchange groups permitted under [`KeyExchangePolicy::Classical`].
const CLASSICAL_KX_GROUPS: [NamedGroup; 3] = [
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
];

/// Key-exchange group policy applied to a [`CryptoProvider`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum KeyExchangePolicy {
    /// Prefer hybrid post-quantum key exchange (`X25519MLKEM768`) whenever
    /// supported by the active crypto provider, falling back to classical
    /// groups.
    #[default]
    Hybrid,
    /// Restrict key exchange to classical groups only (never offers
    /// `X25519MLKEM768` or other post-quantum groups).
    Classical,
}

/// TLS 1.3 cipher-suite policy applied to a [`CryptoProvider`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CipherPolicy {
    /// Internal and mTLS endpoints: 256-bit TLS 1.3 cipher suites only
    /// (`TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`),
    /// excluding `TLS13_AES_128_GCM_SHA256`.
    #[default]
    Internal256,
    /// Internet egress upstream leg: TLS 1.3 cipher suites with 256-bit
    /// suites preferred first and `TLS13_AES_128_GCM_SHA256` retained as
    /// fallback for public servers that only negotiate AES-128-GCM.
    UpstreamCompat,
}

/// Combined cipher-suite and key-exchange policy for building a rustls
/// [`CryptoProvider`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TlsPolicy {
    pub cipher: CipherPolicy,
    pub key_exchange: KeyExchangePolicy,
}

impl TlsPolicy {
    /// Policy for all internal and mTLS Tahiti endpoints: 256-bit TLS 1.3
    /// cipher suites only and hybrid key exchange when available.
    pub const INTERNAL: Self = Self {
        cipher: CipherPolicy::Internal256,
        key_exchange: KeyExchangePolicy::Hybrid,
    };

    /// Policy for the egress proxy's upstream leg to public internet
    /// destinations: TLS 1.3 with 256-bit cipher suites preferred and
    /// AES-128-GCM fallback, using the requested key-exchange policy.
    #[must_use]
    pub const fn upstream(key_exchange: KeyExchangePolicy) -> Self {
        Self {
            cipher: CipherPolicy::UpstreamCompat,
            key_exchange,
        }
    }
}

/// Generates a fresh [`rcgen::KeyPair`] using [`KEY_ALGORITHM`].
///
/// # Errors
///
/// Returns an [`rcgen::Error`] if key generation fails.
pub fn generate_key_pair() -> Result<rcgen::KeyPair, rcgen::Error> {
    rcgen::KeyPair::generate_for(KEY_ALGORITHM)
}

/// Filters and orders key-exchange groups according to `policy`.
///
/// Under [`KeyExchangePolicy::Hybrid`], `X25519MLKEM768` is placed first
/// whenever supported by the provider, followed by the remaining groups in
/// provider order. Under [`KeyExchangePolicy::Classical`], only classical
/// groups are retained and `X25519MLKEM768` is never offered.
#[must_use]
pub fn select_kx_groups(
    policy: KeyExchangePolicy,
    groups: Vec<&'static dyn SupportedKxGroup>,
) -> Vec<&'static dyn SupportedKxGroup> {
    match policy {
        KeyExchangePolicy::Hybrid => {
            let mut hybrid = Vec::with_capacity(groups.len());
            let mut rest = Vec::with_capacity(groups.len());
            for group in groups {
                if group.name() == NamedGroup::X25519MLKEM768 {
                    hybrid.push(group);
                } else {
                    rest.push(group);
                }
            }
            hybrid.extend(rest);
            hybrid
        }
        KeyExchangePolicy::Classical => groups
            .into_iter()
            .filter(|group| CLASSICAL_KX_GROUPS.contains(&group.name()))
            .collect(),
    }
}

fn select_cipher_suites(
    policy: CipherPolicy,
    available: &[SupportedCipherSuite],
) -> Vec<SupportedCipherSuite> {
    let desired: &[CipherSuite] = match policy {
        CipherPolicy::Internal256 => &INTERNAL_CIPHER_SUITES,
        CipherPolicy::UpstreamCompat => &UPSTREAM_COMPAT_CIPHER_SUITES,
    };
    desired
        .iter()
        .filter_map(|target| {
            available
                .iter()
                .find(|candidate| candidate.suite() == *target)
                .copied()
        })
        .collect()
}

/// Returns the workspace's default TLS 1.3 [`CryptoProvider`] using
/// [`TlsPolicy::INTERNAL`].
#[must_use]
pub fn crypto_provider() -> Arc<CryptoProvider> {
    crypto_provider_with(TlsPolicy::INTERNAL)
}

/// Returns a TLS 1.3 [`CryptoProvider`] configured for `policy`.
#[must_use]
pub fn crypto_provider_with(policy: TlsPolicy) -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites = select_cipher_suites(policy.cipher, &provider.cipher_suites);
    provider.kx_groups = select_kx_groups(policy.key_exchange, provider.kx_groups);
    Arc::new(provider)
}

/// Installs the `aws-lc-rs` crypto provider as the process default for crates
/// (such as `kube-client`) that build rustls configurations without an
/// explicit provider. Idempotent when called more than once.
pub fn install_default_provider() {
    let _already_installed = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Fills `dest` with cryptographically secure random bytes from the active
/// crypto provider.
///
/// # Errors
///
/// Returns [`rustls::crypto::GetRandomFailed`] if the OS/provider CSPRNG fails.
pub fn fill_random(dest: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(dest)
}

/// Starts a TLS 1.3 [`ServerConfig`] builder using [`crypto_provider`].
///
/// # Errors
///
/// Returns a [`rustls::Error`] if the protocol version cannot be configured.
pub fn server_config_builder() -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, rustls::Error>
{
    server_config_builder_with_provider(crypto_provider())
}

/// Starts a TLS 1.3 [`ServerConfig`] builder using `provider`.
///
/// # Errors
///
/// Returns a [`rustls::Error`] if the protocol version cannot be configured.
pub fn server_config_builder_with_provider(
    provider: Arc<CryptoProvider>,
) -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, rustls::Error> {
    ServerConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13])
}

/// Starts a TLS 1.3 [`ServerConfig`] builder using `provider` and a custom
/// [`TimeProvider`].
///
/// # Errors
///
/// Returns a [`rustls::Error`] if the protocol version cannot be configured.
pub fn server_config_builder_with_details(
    provider: Arc<CryptoProvider>,
    time_provider: Arc<dyn TimeProvider>,
) -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, rustls::Error> {
    ServerConfig::builder_with_details(provider, time_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
}

/// Starts a TLS 1.3 [`ClientConfig`] builder using [`crypto_provider`].
///
/// # Errors
///
/// Returns a [`rustls::Error`] if the protocol version cannot be configured.
pub fn client_config_builder() -> Result<ConfigBuilder<ClientConfig, WantsVerifier>, rustls::Error>
{
    client_config_builder_with_provider(crypto_provider())
}

/// Starts a TLS 1.3 [`ClientConfig`] builder using `provider`.
///
/// # Errors
///
/// Returns a [`rustls::Error`] if the protocol version cannot be configured.
pub fn client_config_builder_with_provider(
    provider: Arc<CryptoProvider>,
) -> Result<ConfigBuilder<ClientConfig, WantsVerifier>, rustls::Error> {
    ClientConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13])
}

/// Starts a TLS 1.3 [`ClientConfig`] builder using `provider` and a custom
/// [`TimeProvider`].
///
/// # Errors
///
/// Returns a [`rustls::Error`] if the protocol version cannot be configured.
pub fn client_config_builder_with_details(
    provider: Arc<CryptoProvider>,
    time_provider: Arc<dyn TimeProvider>,
) -> Result<ConfigBuilder<ClientConfig, WantsVerifier>, rustls::Error> {
    ClientConfig::builder_with_details(provider, time_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
}
