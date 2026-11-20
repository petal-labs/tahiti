use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser::SerializeStruct};
use tahiti_credentials::CredentialReference;
use tahiti_manager::LeaseTarget;

use crate::BrokerError;
use crate::validation::{
    normalize_destination, validate_action, validate_identifier, validate_request_id,
    validate_resource,
};

#[derive(Clone, Eq, PartialEq)]
pub struct BrokerActionScope {
    credential: CredentialReference,
    connector: String,
    action: String,
    resource: String,
    destination: String,
}

impl BrokerActionScope {
    /// Creates one exact connector action scope.
    ///
    /// # Errors
    ///
    /// Rejects malformed, oversized, non-canonical, or unsafe fields.
    pub fn new(
        credential: &str,
        connector: &str,
        action: &str,
        resource: &str,
        destination: &str,
    ) -> Result<Self, BrokerError> {
        validate_identifier(connector)?;
        validate_action(action)?;
        validate_resource(resource)?;
        Ok(Self {
            credential: CredentialReference::new(credential)
                .map_err(|_error| BrokerError::invalid_request())?,
            connector: connector.to_owned(),
            action: action.to_owned(),
            resource: resource.to_owned(),
            destination: normalize_destination(destination)?,
        })
    }

    #[must_use]
    pub const fn credential(&self) -> &CredentialReference {
        &self.credential
    }

    #[must_use]
    pub fn connector(&self) -> &str {
        &self.connector
    }

    #[must_use]
    pub fn action(&self) -> &str {
        &self.action
    }

    #[must_use]
    pub fn resource(&self) -> &str {
        &self.resource
    }

    #[must_use]
    pub fn destination(&self) -> &str {
        &self.destination
    }
}

impl fmt::Debug for BrokerActionScope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrokerActionScope { redacted: true }")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct BrokerIdentityScope {
    tenant: String,
    workspace: String,
    run: String,
}

impl BrokerIdentityScope {
    /// Creates an exact trusted identity scope for one policy rule.
    ///
    /// # Errors
    ///
    /// Rejects malformed or oversized identity fields.
    pub fn new(tenant: &str, workspace: &str, run: &str) -> Result<Self, BrokerError> {
        validate_identifier(tenant)?;
        validate_identifier(workspace)?;
        validate_identifier(run)?;
        Ok(Self {
            tenant: tenant.to_owned(),
            workspace: workspace.to_owned(),
            run: run.to_owned(),
        })
    }

    pub(crate) fn matches(&self, subject: &BrokerSubject) -> bool {
        self.tenant == subject.tenant
            && self.workspace == subject.workspace
            && self.run == subject.run
    }
}

impl fmt::Debug for BrokerIdentityScope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrokerIdentityScope { redacted: true }")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct BrokerActionRequest {
    request_id: String,
    target: LeaseTarget,
    scope: BrokerActionScope,
}

impl BrokerActionRequest {
    /// Creates a strict, lease-bound broker action request.
    ///
    /// # Errors
    ///
    /// Rejects malformed identifiers, targets, or action scope.
    pub fn new(
        request_id: &str,
        lease_id: &str,
        sandbox_id: &str,
        scope: BrokerActionScope,
    ) -> Result<Self, BrokerError> {
        validate_request_id(request_id)?;
        let target = LeaseTarget::new(lease_id, sandbox_id)
            .map_err(|_error| BrokerError::invalid_request())?;
        Ok(Self {
            request_id: request_id.to_owned(),
            target,
            scope,
        })
    }

    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    #[must_use]
    pub const fn target(&self) -> &LeaseTarget {
        &self.target
    }

    #[must_use]
    pub const fn scope(&self) -> &BrokerActionScope {
        &self.scope
    }
}

impl fmt::Debug for BrokerActionRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrokerActionRequest { redacted: true }")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestWire {
    request_id: String,
    lease_id: String,
    sandbox_id: String,
    credential_id: String,
    connector: String,
    action: String,
    resource: String,
    destination: String,
}

impl<'de> Deserialize<'de> for BrokerActionRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = RequestWire::deserialize(deserializer)?;
        let scope = BrokerActionScope::new(
            &wire.credential_id,
            &wire.connector,
            &wire.action,
            &wire.resource,
            &wire.destination,
        )
        .map_err(de::Error::custom)?;
        Self::new(&wire.request_id, &wire.lease_id, &wire.sandbox_id, scope)
            .map_err(de::Error::custom)
    }
}

impl Serialize for BrokerActionRequest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("BrokerActionRequest", 8)?;
        state.serialize_field("request_id", self.request_id())?;
        state.serialize_field("lease_id", self.target.lease_id())?;
        state.serialize_field("sandbox_id", self.target.sandbox_id())?;
        state.serialize_field("credential_id", self.scope.credential().as_str())?;
        state.serialize_field("connector", self.scope.connector())?;
        state.serialize_field("action", self.scope.action())?;
        state.serialize_field("resource", self.scope.resource())?;
        state.serialize_field("destination", self.scope.destination())?;
        state.end()
    }
}

#[derive(Clone, Eq, PartialEq, serde::Serialize)]
pub struct BrokerSubject {
    tenant: String,
    workspace: String,
    run: String,
    lease_id: String,
    sandbox_id: String,
}

impl BrokerSubject {
    pub(crate) fn new(
        authorization: &tahiti_auth::AuthorizationContext,
        target: &LeaseTarget,
    ) -> Self {
        Self {
            tenant: authorization.tenant().to_owned(),
            workspace: authorization.workspace().to_owned(),
            run: authorization.run().to_owned(),
            lease_id: target.lease_id().to_owned(),
            sandbox_id: target.sandbox_id().to_owned(),
        }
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
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    #[must_use]
    pub fn sandbox_id(&self) -> &str {
        &self.sandbox_id
    }
}

impl fmt::Debug for BrokerSubject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrokerSubject { redacted: true }")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct AuthorizedBrokerAction {
    subject: BrokerSubject,
    scope: BrokerActionScope,
    lease_expires_at_unix_ms: u64,
}

impl AuthorizedBrokerAction {
    pub(crate) const fn new(
        subject: BrokerSubject,
        scope: BrokerActionScope,
        lease_expires_at_unix_ms: u64,
    ) -> Self {
        Self {
            subject,
            scope,
            lease_expires_at_unix_ms,
        }
    }

    #[must_use]
    pub const fn subject(&self) -> &BrokerSubject {
        &self.subject
    }

    #[must_use]
    pub const fn scope(&self) -> &BrokerActionScope {
        &self.scope
    }

    #[must_use]
    pub const fn lease_expires_at_unix_ms(&self) -> u64 {
        self.lease_expires_at_unix_ms
    }
}

impl fmt::Debug for AuthorizedBrokerAction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthorizedBrokerAction { redacted: true }")
    }
}
