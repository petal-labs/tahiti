use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;

use crate::validation::validate_principal;
use crate::{AuthError, AuthErrorCode};

pub const MAX_TOKEN_BYTES: usize = 4_096;
const MAX_PAYLOAD_BYTES: usize = 2_048;
const EXPECTED_AUDIENCE: &str = "tahiti-control";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenClaims {
    principal: String,
    expires_at_unix_seconds: u64,
    audience: String,
}

pub(crate) struct VerifiedIdentity {
    principal: String,
    expires_at_unix_ms: u64,
}

impl VerifiedIdentity {
    pub fn principal(&self) -> &str {
        &self.principal
    }

    pub const fn expires_at_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms
    }
}

pub struct Ed25519Authenticator {
    verifying_key: VerifyingKey,
}

impl Ed25519Authenticator {
    /// Creates a verifier from a raw Ed25519 public key.
    ///
    /// # Errors
    ///
    /// Returns a sanitized configuration error when the public key is invalid.
    pub fn new(public_key: [u8; 32]) -> Result<Self, AuthError> {
        let verifying_key =
            VerifyingKey::from_bytes(&public_key).map_err(|_error| AuthError::configuration())?;
        Ok(Self { verifying_key })
    }

    pub(crate) fn authenticate(
        &self,
        authorization: Option<&str>,
        now_unix_seconds: u64,
    ) -> Result<VerifiedIdentity, AuthError> {
        let header = authorization.ok_or_else(AuthError::missing_credential)?;
        let token = parse_bearer(header)?;
        let (payload, signed_message, signature) = parse_token(token)?;
        self.verifying_key
            .verify_strict(signed_message.as_bytes(), &signature)
            .map_err(|_error| AuthError::invalid_identity())?;
        let claims: TokenClaims =
            serde_json::from_slice(&payload).map_err(|_error| AuthError::invalid_identity())?;
        validate_claims(&claims, now_unix_seconds)?;
        let expires_at_unix_ms = claims
            .expires_at_unix_seconds
            .checked_mul(1_000)
            .ok_or_else(AuthError::invalid_identity)?;
        Ok(VerifiedIdentity {
            principal: claims.principal,
            expires_at_unix_ms,
        })
    }
}

fn parse_bearer(header: &str) -> Result<&str, AuthError> {
    if header.len() > MAX_TOKEN_BYTES + 7 {
        return Err(AuthError::invalid_identity());
    }
    let token = header
        .strip_prefix("Bearer ")
        .filter(|token| !token.is_empty() && !token.bytes().any(|byte| byte.is_ascii_whitespace()))
        .ok_or_else(AuthError::invalid_identity)?;
    if token.len() > MAX_TOKEN_BYTES {
        return Err(AuthError::invalid_identity());
    }
    Ok(token)
}

fn parse_token(token: &str) -> Result<(Vec<u8>, String, Signature), AuthError> {
    let mut parts = token.split('.');
    let version = parts.next().ok_or_else(AuthError::invalid_identity)?;
    let encoded_payload = parts.next().ok_or_else(AuthError::invalid_identity)?;
    let encoded_signature = parts.next().ok_or_else(AuthError::invalid_identity)?;
    if version != "v1" || parts.next().is_some() {
        return Err(AuthError::invalid_identity());
    }

    let payload = URL_SAFE_NO_PAD
        .decode(encoded_payload)
        .map_err(|_error| AuthError::invalid_identity())?;
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(AuthError::invalid_identity());
    }
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(encoded_signature)
        .map_err(|_error| AuthError::invalid_identity())?;
    let signature = Signature::try_from(signature_bytes.as_slice())
        .map_err(|_error| AuthError::invalid_identity())?;
    Ok((payload, format!("{version}.{encoded_payload}"), signature))
}

fn validate_claims(claims: &TokenClaims, now_unix_seconds: u64) -> Result<(), AuthError> {
    if claims.audience != EXPECTED_AUDIENCE {
        return Err(AuthError::invalid_identity());
    }
    validate_principal(&claims.principal)
        .map_err(|_error| AuthError::new(AuthErrorCode::InvalidIdentity))?;
    if claims.expires_at_unix_seconds <= now_unix_seconds {
        return Err(AuthError::expired_identity());
    }
    Ok(())
}
