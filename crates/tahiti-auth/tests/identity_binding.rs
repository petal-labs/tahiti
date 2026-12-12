use tahiti_auth::{AuthErrorCode, IdentityBinding};
use tahiti_protocol::{ExecRequest, PROTOCOL_MAJOR, PROTOCOL_MINOR, decode};

#[test]
fn valid_binding_produces_immutable_redacted_context_with_verified_expiry() {
    let binding = IdentityBinding::new(
        "spiffe://tahiti.test/workload/runner-a",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("valid SPIFFE binding");
    assert_eq!(binding.context().credential_expires_at_unix_ms(), None);

    let context = binding
        .bind_verified_credential(1_800_000_060_000)
        .expect("verified expiry binds context");
    assert_eq!(
        context.principal(),
        "spiffe://tahiti.test/workload/runner-a"
    );
    assert_eq!(context.tenant(), "tenant-a");
    assert_eq!(context.workspace(), "workspace-a");
    assert_eq!(context.run(), "run-a");
    assert_eq!(
        context.credential_expires_at_unix_ms(),
        Some(1_800_000_060_000)
    );
    assert_eq!(
        format!("{context:?}"),
        "AuthorizationContext { redacted: true }"
    );
    assert_eq!(format!("{binding:?}"), "IdentityBinding { redacted: true }");
}

#[test]
fn malformed_principals_and_identifiers_fail_closed_without_echo() {
    for (principal, tenant, workspace, run) in [
        ("https://example.com/workload", "tenant-a", "ws-a", "run-a"),
        ("spiffe://", "tenant-a", "ws-a", "run-a"),
        (
            "spiffe://tahiti.test/workload/a?query=1",
            "tenant-a",
            "ws-a",
            "run-a",
        ),
        (
            "spiffe://tahiti.test/workload/runner-a",
            "UpperTenant",
            "ws-a",
            "run-a",
        ),
        (
            "spiffe://tahiti.test/workload/runner-a",
            "tenant-a",
            "",
            "run-a",
        ),
        (
            "spiffe://tahiti.test/workload/runner-a",
            "tenant-a",
            "ws-a",
            "run with space",
        ),
    ] {
        let error = IdentityBinding::new(principal, tenant, workspace, run)
            .expect_err("malformed binding must fail closed");
        assert_eq!(error.envelope().code, AuthErrorCode::Configuration);
        assert_eq!(error.envelope().version.major, PROTOCOL_MAJOR);
        assert_eq!(error.envelope().version.minor, PROTOCOL_MINOR);
        let rendered = format!("{error:?} {error}");
        assert!(!rendered.contains("UpperTenant"));
        assert!(!rendered.contains("query=1"));
        assert!(!rendered.contains("run with space"));
    }

    let binding = IdentityBinding::new(
        "spiffe://tahiti.test/workload/runner-a",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("valid binding");
    let error = binding
        .bind_verified_credential(0)
        .expect_err("zero expiry must fail closed");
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
