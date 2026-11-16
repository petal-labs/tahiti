use tahiti_auth::{AuthorizationContext, IdentityBinding};

#[allow(dead_code)]
pub fn authorization(tenant: &str, workspace: &str, run: &str) -> AuthorizationContext {
    authorization_until(tenant, workspace, run, u64::MAX)
}

#[allow(dead_code)]
pub fn authorization_until(
    tenant: &str,
    workspace: &str,
    run: &str,
    expires_at_unix_ms: u64,
) -> AuthorizationContext {
    IdentityBinding::new("spiffe://tahiti.test/workload/unit", tenant, workspace, run)
        .expect("authorization fixture")
        .bind_verified_credential(expires_at_unix_ms)
        .expect("credential expiry fixture")
}
