use tahiti_auth::{AuthorizationContext, IdentityBinding};

pub fn authorization(tenant: &str, workspace: &str, run: &str) -> AuthorizationContext {
    IdentityBinding::new("spiffe://tahiti.test/workload/unit", tenant, workspace, run)
        .expect("authorization fixture")
        .context()
        .clone()
}
