use std::collections::HashMap;

use crate::validation::validate_identifier;
use crate::{AuthError, AuthorizationContext, Ed25519Authenticator, IdentityBinding};

const MAX_BINDINGS: usize = 10_000;

pub struct RequestMetadata<'a> {
    authorization: Option<&'a str>,
    requested_workspace: &'a str,
    tenant_header: Option<&'a str>,
    workspace_header: Option<&'a str>,
    run_header: Option<&'a str>,
}

impl<'a> RequestMetadata<'a> {
    #[must_use]
    pub const fn new(authorization: Option<&'a str>, requested_workspace: &'a str) -> Self {
        Self {
            authorization,
            requested_workspace,
            tenant_header: None,
            workspace_header: None,
            run_header: None,
        }
    }

    #[must_use]
    pub const fn with_tenant_header(mut self, value: &'a str) -> Self {
        self.tenant_header = Some(value);
        self
    }

    #[must_use]
    pub const fn with_workspace_header(mut self, value: &'a str) -> Self {
        self.workspace_header = Some(value);
        self
    }

    #[must_use]
    pub const fn with_run_header(mut self, value: &'a str) -> Self {
        self.run_header = Some(value);
        self
    }

    fn has_untrusted_identity(&self) -> bool {
        self.tenant_header.is_some() || self.workspace_header.is_some() || self.run_header.is_some()
    }
}

pub struct AuthMiddleware {
    authenticator: Ed25519Authenticator,
    bindings: HashMap<String, AuthorizationContext>,
}

impl AuthMiddleware {
    /// Creates immutable authorization middleware from trusted bindings.
    ///
    /// # Errors
    ///
    /// Returns a sanitized configuration error for an empty, oversized, or
    /// duplicate principal policy.
    pub fn new(
        authenticator: Ed25519Authenticator,
        bindings: impl IntoIterator<Item = IdentityBinding>,
    ) -> Result<Self, AuthError> {
        let mut contexts = HashMap::new();
        for binding in bindings {
            if contexts.len() >= MAX_BINDINGS {
                return Err(AuthError::configuration());
            }
            let context = binding.into_context();
            let principal = context.principal().to_owned();
            if contexts.insert(principal, context).is_some() {
                return Err(AuthError::configuration());
            }
        }
        if contexts.is_empty() {
            return Err(AuthError::configuration());
        }
        Ok(Self {
            authenticator,
            bindings: contexts,
        })
    }

    /// Authenticates a request and derives its immutable authorization context.
    ///
    /// # Errors
    ///
    /// Returns a stable, sanitized error for missing, invalid, expired,
    /// untrusted, unknown, or unauthorized identity inputs.
    pub fn authorize(
        &self,
        request: &RequestMetadata<'_>,
        now_unix_seconds: u64,
    ) -> Result<AuthorizationContext, AuthError> {
        if request.has_untrusted_identity() {
            return Err(AuthError::untrusted_identity());
        }
        if validate_identifier(request.requested_workspace).is_err() {
            return Err(AuthError::forbidden());
        }
        let identity = self
            .authenticator
            .authenticate(request.authorization, now_unix_seconds)?;
        let context = self
            .bindings
            .get(identity.principal())
            .ok_or_else(AuthError::invalid_identity)?;
        if context.workspace() != request.requested_workspace {
            return Err(AuthError::forbidden());
        }
        Ok(context
            .clone()
            .with_credential_expiry(identity.expires_at_unix_ms()))
    }
}
