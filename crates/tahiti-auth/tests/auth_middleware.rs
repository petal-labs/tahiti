use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer as _, SigningKey};
use serde::Serialize;
use tahiti_auth::{
    AuthErrorCode, AuthMiddleware, Ed25519Authenticator, IdentityBinding, MAX_TOKEN_BYTES,
    RequestMetadata,
};
use tahiti_protocol::{ExecRequest, PROTOCOL_MAJOR, PROTOCOL_MINOR, decode};

const NOW: u64 = 1_800_000_000;

#[derive(Serialize)]
struct TokenClaims<'a> {
    principal: &'a str,
    expires_at_unix_seconds: u64,
    audience: &'a str,
}

/// A fixed test key: the tests need a valid key, not a secret one.
fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn sign_payload(signing_key: &SigningKey, payload: &[u8]) -> String {
    let encoded_payload = URL_SAFE_NO_PAD.encode(payload);
    let signed_message = format!("v1.{encoded_payload}");
    let signature = signing_key.sign(signed_message.as_bytes());
    format!(
        "{signed_message}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

fn sign_token(signing_key: &SigningKey, principal: &str, expires_at: u64) -> String {
    let payload = serde_json::to_vec(&TokenClaims {
        principal,
        expires_at_unix_seconds: expires_at,
        audience: "tahiti-control",
    })
    .expect("claims should serialize");
    sign_payload(signing_key, &payload)
}

fn middleware(signing_key: &SigningKey) -> AuthMiddleware {
    let authenticator = Ed25519Authenticator::new(signing_key.verifying_key().to_bytes())
        .expect("test public key should be valid");
    let binding = IdentityBinding::new(
        "spiffe://tahiti.test/workload/runner-a",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("fixture binding should be valid");
    AuthMiddleware::new(authenticator, [binding]).expect("fixture policy should be valid")
}

#[test]
fn valid_principal_accesses_only_its_bound_workspace() {
    let signing_key = signing_key(1);
    let middleware = middleware(&signing_key);
    let token = sign_token(
        &signing_key,
        "spiffe://tahiti.test/workload/runner-a",
        NOW + 60,
    );
    let authorization = format!("Bearer {token}");

    let context = middleware
        .authorize(
            &RequestMetadata::new(Some(&authorization), "workspace-a"),
            NOW,
        )
        .expect("matching workspace should be authorized");
    assert_eq!(
        context.principal(),
        "spiffe://tahiti.test/workload/runner-a"
    );
    assert_eq!(context.tenant(), "tenant-a");
    assert_eq!(context.workspace(), "workspace-a");
    assert_eq!(context.run(), "run-a");
    assert_eq!(
        context.credential_expires_at_unix_ms(),
        Some((NOW + 60) * 1_000)
    );

    let error = middleware
        .authorize(
            &RequestMetadata::new(Some(&authorization), "workspace-b"),
            NOW,
        )
        .expect_err("mismatched workspace must fail closed");
    assert_eq!(error.envelope().code, AuthErrorCode::Forbidden);
    assert_eq!(error.envelope().version.major, PROTOCOL_MAJOR);
    assert_eq!(error.envelope().version.minor, PROTOCOL_MINOR);
}

#[test]
fn expired_and_invalid_tokens_return_stable_errors() {
    let signing_key = signing_key(2);
    let middleware = middleware(&signing_key);
    let expired = sign_token(&signing_key, "spiffe://tahiti.test/workload/runner-a", NOW);
    let expired_header = format!("Bearer {expired}");
    let error = middleware
        .authorize(
            &RequestMetadata::new(Some(&expired_header), "workspace-a"),
            NOW,
        )
        .expect_err("expired token must fail");
    assert_eq!(error.envelope().code, AuthErrorCode::ExpiredIdentity);

    let mut invalid = sign_token(
        &signing_key,
        "spiffe://tahiti.test/workload/runner-a",
        NOW + 60,
    );
    invalid.push('x');
    let invalid_header = format!("Bearer {invalid}");
    let error = middleware
        .authorize(
            &RequestMetadata::new(Some(&invalid_header), "workspace-a"),
            NOW,
        )
        .expect_err("invalid signature must fail");
    assert_eq!(error.envelope().code, AuthErrorCode::InvalidIdentity);

    let rendered = format!("{error:?} {error}");
    assert!(!rendered.contains(&invalid));
    assert!(!rendered.contains("runner-a"));

    let overflowing = sign_token(
        &signing_key,
        "spiffe://tahiti.test/workload/runner-a",
        u64::MAX,
    );
    let overflowing_header = format!("Bearer {overflowing}");
    let error = middleware
        .authorize(
            &RequestMetadata::new(Some(&overflowing_header), "workspace-a"),
            NOW,
        )
        .expect_err("unrepresentable expiry must fail");
    assert_eq!(error.envelope().code, AuthErrorCode::InvalidIdentity);
}

#[test]
fn oversized_authorization_value_is_rejected_without_echo() {
    let signing_key = signing_key(3);
    let middleware = middleware(&signing_key);
    let oversized = format!("Bearer {}", "sensitive".repeat(MAX_TOKEN_BYTES));
    let error = middleware
        .authorize(&RequestMetadata::new(Some(&oversized), "workspace-a"), NOW)
        .expect_err("oversized credential must fail before parsing");
    assert_eq!(error.envelope().code, AuthErrorCode::InvalidIdentity);
    assert!(!format!("{error:?} {error}").contains("sensitive"));
}

#[test]
fn missing_unknown_and_wrong_audience_identities_fail_closed() {
    let signing_key = signing_key(4);
    let middleware = middleware(&signing_key);

    let error = middleware
        .authorize(&RequestMetadata::new(None, "workspace-a"), NOW)
        .expect_err("missing credential must fail");
    assert_eq!(error.envelope().code, AuthErrorCode::MissingCredential);

    let unknown = sign_token(
        &signing_key,
        "spiffe://tahiti.test/workload/unknown",
        NOW + 60,
    );
    let unknown_header = format!("Bearer {unknown}");
    let error = middleware
        .authorize(
            &RequestMetadata::new(Some(&unknown_header), "workspace-a"),
            NOW,
        )
        .expect_err("unknown verified principal must fail");
    assert_eq!(error.envelope().code, AuthErrorCode::InvalidIdentity);

    let payload = serde_json::to_vec(&serde_json::json!({
        "principal": "spiffe://tahiti.test/workload/runner-a",
        "expires_at_unix_seconds": NOW + 60,
        "audience": "another-service"
    }))
    .expect("claims should serialize");
    let wrong_audience = sign_payload(&signing_key, &payload);
    let wrong_audience_header = format!("Bearer {wrong_audience}");
    let error = middleware
        .authorize(
            &RequestMetadata::new(Some(&wrong_audience_header), "workspace-a"),
            NOW,
        )
        .expect_err("wrong audience must fail");
    assert_eq!(error.envelope().code, AuthErrorCode::InvalidIdentity);
}

#[test]
fn rejects_spoofed_identity_headers_and_signed_claims() {
    let signing_key = signing_key(5);
    let middleware = middleware(&signing_key);
    let token = sign_token(
        &signing_key,
        "spiffe://tahiti.test/workload/runner-a",
        NOW + 60,
    );
    let authorization = format!("Bearer {token}");

    for request in [
        RequestMetadata::new(Some(&authorization), "workspace-a").with_tenant_header("tenant-a"),
        RequestMetadata::new(Some(&authorization), "workspace-a")
            .with_workspace_header("workspace-a"),
        RequestMetadata::new(Some(&authorization), "workspace-a").with_run_header("run-a"),
    ] {
        let error = middleware
            .authorize(&request, NOW)
            .expect_err("untrusted identity header must be rejected");
        assert_eq!(error.envelope().code, AuthErrorCode::UntrustedIdentity);
    }

    let payload = serde_json::to_vec(&serde_json::json!({
        "principal": "spiffe://tahiti.test/workload/runner-a",
        "expires_at_unix_seconds": NOW + 60,
        "audience": "tahiti-control",
        "tenant_id": "tenant-a"
    }))
    .expect("claims should serialize");
    let token = sign_payload(&signing_key, &payload);
    let authorization = format!("Bearer {token}");
    let error = middleware
        .authorize(
            &RequestMetadata::new(Some(&authorization), "workspace-a"),
            NOW,
        )
        .expect_err("identity claims outside the signed schema must be rejected");
    assert_eq!(error.envelope().code, AuthErrorCode::InvalidIdentity);
}

#[test]
fn protocol_body_cannot_assert_tenant_identity() {
    let payload = br#"{
        "version":{"major":1,"minor":0},
        "sandbox_id":"sbx_01",
        "argv":["true"],
        "timeout_ms":1000,
        "scopes":[],
        "tenant_id":"tenant-a"
    }"#;
    assert!(decode::<ExecRequest>(payload).is_err());
}
