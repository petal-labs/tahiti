use std::fmt;

use crate::AuthError;
use crate::validation::{validate_identifier, validate_principal};

#[derive(Clone, Eq, PartialEq)]
pub struct AuthorizationContext {
    principal: String,
    tenant: String,
    workspace: String,
    run: String,
    credential_expires_at_unix_ms: Option<u64>,
}

impl AuthorizationContext {
    #[must_use]
    pub fn principal(&self) -> &str {
        &self.principal
    }

    #[must_use]
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    #[must_use]
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    #[must_use]
    pub fn run(&self) -> &str {
        &self.run
    }

    #[must_use]
    pub const fn credential_expires_at_unix_ms(&self) -> Option<u64> {
        self.credential_expires_at_unix_ms
    }
}

impl fmt::Debug for AuthorizationContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthorizationContext { redacted: true }")
    }
}

pub struct IdentityBinding {
    context: AuthorizationContext,
}

impl fmt::Debug for IdentityBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("IdentityBinding { redacted: true }")
    }
}

impl IdentityBinding {
    /// Creates a trusted principal-to-authorization binding.
    ///
    /// # Errors
    ///
    /// Returns a sanitized configuration error when any value is malformed.
    pub fn new(
        principal: &str,
        tenant: &str,
        workspace: &str,
        run: &str,
    ) -> Result<Self, AuthError> {
        validate_principal(principal)?;
        validate_identifier(tenant)?;
        validate_identifier(workspace)?;
        validate_identifier(run)?;
        Ok(Self {
            context: AuthorizationContext {
                principal: principal.to_owned(),
                tenant: tenant.to_owned(),
                workspace: workspace.to_owned(),
                run: run.to_owned(),
                credential_expires_at_unix_ms: None,
            },
        })
    }

    /// Borrows the validated authorization context carried by this binding.
    #[must_use]
    pub const fn context(&self) -> &AuthorizationContext {
        &self.context
    }

    /// Binds trusted policy identity to a verified credential expiry.
    ///
    /// This is the integration point for authenticated transports other than
    /// `AuthMiddleware`; callers must only pass expiry from a verified credential.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when expiry cannot represent a credential.
    pub fn bind_verified_credential(
        &self,
        expires_at_unix_ms: u64,
    ) -> Result<AuthorizationContext, AuthError> {
        if expires_at_unix_ms == 0 {
            return Err(AuthError::invalid_identity());
        }
        Ok(self
            .context
            .clone()
            .with_credential_expiry(expires_at_unix_ms))
    }

    pub(crate) fn into_context(self) -> AuthorizationContext {
        self.context
    }
}

impl AuthorizationContext {
    pub(crate) fn with_credential_expiry(mut self, expires_at_unix_ms: u64) -> Self {
        self.credential_expires_at_unix_ms = Some(expires_at_unix_ms);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::IdentityBinding;
    use crate::AuthErrorCode;

    #[test]
    fn context_debug_output_redacts_all_identity_values() {
        let binding = IdentityBinding::new(
            "spiffe://tahiti.test/workload/unit",
            "tenant-unit",
            "workspace-unit",
            "run-unit",
        )
        .expect("fixture binding should be valid");
        assert_eq!(format!("{binding:?}"), "IdentityBinding { redacted: true }");
        let context = binding.into_context();

        let rendered = format!("{context:?}");
        assert_eq!(rendered, "AuthorizationContext { redacted: true }");
        assert!(!rendered.contains("tenant-unit"));
    }

    #[test]
    fn binding_validation_returns_sanitized_configuration_error() {
        let error = IdentityBinding::new("not-a-principal", "Tenant", "workspace", "run")
            .expect_err("malformed binding must fail");
        assert_eq!(error.envelope().code, AuthErrorCode::Configuration);
        assert!(!error.to_string().contains("not-a-principal"));
    }

    #[test]
    fn verified_credential_binding_rejects_zero_expiry() {
        let binding = IdentityBinding::new(
            "spiffe://tahiti.test/workload/unit",
            "tenant-unit",
            "workspace-unit",
            "run-unit",
        )
        .expect("fixture binding should be valid");
        let error = binding
            .bind_verified_credential(0)
            .expect_err("zero cannot represent a verified credential expiry");
        assert_eq!(error.envelope().code, AuthErrorCode::InvalidIdentity);
    }
}
