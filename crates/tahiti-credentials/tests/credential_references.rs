use serde_json::{Value, json};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_credentials::{
    ApprovedCredential, CredentialCatalog, CredentialErrorCode, CredentialLookupRequest,
    CredentialReference,
};

const CONNECTION_A: &str = "conn_0123456789abcdef0123456789abcdef";
const CONNECTION_B: &str = "conn_fedcba9876543210fedcba9876543210";
const PLAINTEXT_SECRET: &str = "fixture-oauth-secret-must-never-escape";

fn owner(tenant: &str) -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/credential-test",
        tenant,
        "workspace-a",
        "run-a",
    )
    .expect("valid identity")
    .bind_verified_credential(u64::MAX)
    .expect("valid credential expiry")
}

fn catalog() -> CredentialCatalog {
    CredentialCatalog::try_new([
        ApprovedCredential::new("tenant-a", CONNECTION_A, "github", "Test GitHub")
            .expect("valid approved credential"),
        ApprovedCredential::new("tenant-b", CONNECTION_B, "github", "Other GitHub")
            .expect("valid approved credential"),
    ])
    .expect("valid catalog")
}

#[test]
fn approved_connection_is_resolved_by_opaque_id_to_metadata_only() {
    let request: CredentialLookupRequest = serde_json::from_value(json!({
        "credential_id": CONNECTION_A
    }))
    .expect("valid lookup request");

    let metadata = catalog()
        .resolve(&owner("tenant-a"), request.reference())
        .expect("approved reference");
    assert_eq!(metadata.reference().as_str(), CONNECTION_A);
    assert_eq!(metadata.connector(), "github");
    assert_eq!(metadata.display_name(), "Test GitHub");

    let value = serde_json::to_value(&metadata).expect("metadata JSON");
    assert_eq!(
        value,
        json!({
            "credential_id": CONNECTION_A,
            "connector": "github",
            "display_name": "Test GitHub"
        })
    );
}

#[test]
fn malformed_references_and_schema_extensions_are_rejected_without_echoing_input() {
    for malformed in [
        "",
        "github-production",
        "conn_short",
        "conn_0123456789ABCDEF0123456789ABCDEF",
        "conn_0123456789abcdef0123456789abcdeg",
    ] {
        let error = CredentialReference::new(malformed).expect_err("malformed reference");
        assert_eq!(error.code(), CredentialErrorCode::InvalidReference);
        if !malformed.is_empty() {
            assert!(!error.to_string().contains(malformed));
            assert!(!format!("{error:?}").contains(malformed));
        }
    }

    let injected = json!({
        "credential_id": CONNECTION_A,
        "secret": PLAINTEXT_SECRET
    });
    let error = serde_json::from_value::<CredentialLookupRequest>(injected)
        .expect_err("secret-bearing schema extension must be rejected");
    assert!(!error.to_string().contains(PLAINTEXT_SECRET));
}

#[test]
fn unknown_and_cross_tenant_references_share_a_stable_denial() {
    let owner = owner("tenant-a");
    let unknown = CredentialReference::new("conn_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        .expect("well-formed unknown reference");
    let foreign = CredentialReference::new(CONNECTION_B).expect("well-formed foreign reference");

    let unknown_error = catalog()
        .resolve(&owner, &unknown)
        .expect_err("unknown reference must fail");
    let foreign_error = catalog()
        .resolve(&owner, &foreign)
        .expect_err("cross-tenant reference must fail");
    assert_eq!(unknown_error.code(), CredentialErrorCode::Unavailable);
    assert_eq!(foreign_error.code(), CredentialErrorCode::Unavailable);
    assert_eq!(unknown_error.to_string(), foreign_error.to_string());
    assert!(!unknown_error.to_string().contains(unknown.as_str()));
    assert!(!foreign_error.to_string().contains(foreign.as_str()));
}

#[test]
fn serialization_debug_errors_and_environment_contain_no_plaintext_secret() {
    let variable = "TAHITI_ISSUE_26_FIXTURE_SECRET";
    // SAFETY: This test only reads the process environment and the library has
    // no API that accepts or installs credential material in it.
    assert!(std::env::var_os(variable).is_none());

    let request = CredentialLookupRequest::new(CONNECTION_A).expect("valid request");
    let metadata = catalog()
        .resolve(&owner("tenant-a"), request.reference())
        .expect("approved reference");
    let surfaces = [
        serde_json::to_string(&request).expect("request JSON"),
        serde_json::to_string(&metadata).expect("metadata JSON"),
        format!("{request:?}"),
        format!("{metadata:?}"),
    ];
    for surface in surfaces {
        assert!(!surface.contains(PLAINTEXT_SECRET));
        assert!(!surface.to_ascii_lowercase().contains("token"));
        assert!(!surface.to_ascii_lowercase().contains("secret"));
    }
    assert!(std::env::var_os(variable).is_none());

    let value: Value = serde_json::to_value(metadata).expect("metadata JSON");
    assert!(value.get("token").is_none());
    assert!(value.get("secret").is_none());
    assert!(value.get("credentials").is_none());
}

#[test]
fn approved_metadata_fields_are_bounded_validated_and_redacted() {
    for (tenant, connector, display_name) in [
        ("Tenant-A", "github", "Test GitHub"),
        ("tenant-a", "GitHub", "Test GitHub"),
        ("tenant-a", "github", ""),
        ("tenant-a", "github", &"x".repeat(129)),
    ] {
        let error = ApprovedCredential::new(tenant, CONNECTION_A, connector, display_name)
            .expect_err("invalid metadata must fail");
        assert_eq!(error.code(), CredentialErrorCode::InvalidMetadata);
        if !display_name.is_empty() {
            assert!(!error.to_string().contains(display_name));
        }
    }

    let approved = ApprovedCredential::new("tenant-a", CONNECTION_A, "github", "Test GitHub")
        .expect("valid approved credential");
    assert_eq!(
        format!("{approved:?}"),
        "ApprovedCredential { redacted: true }"
    );
}

#[test]
fn duplicate_tenant_reference_is_rejected_without_overwrite() {
    let first = ApprovedCredential::new("tenant-a", CONNECTION_A, "github", "First")
        .expect("valid approved credential");
    let duplicate = ApprovedCredential::new("tenant-a", CONNECTION_A, "gitlab", "Second")
        .expect("valid duplicate credential");
    let error = CredentialCatalog::try_new([first, duplicate])
        .expect_err("duplicate reference must fail closed");
    assert_eq!(error.code(), CredentialErrorCode::Configuration);
    assert_eq!(format!("{error:?}"), "CredentialError { redacted: true }");
}
