//! Identity, lease, and exact-scope authorization for trusted connector brokers.

mod audit;
mod authorizer;
mod cancellation;
mod connector;
mod error;
mod execution_error;
mod executor;
mod model;
mod oauth;
mod policy;
mod validation;

pub use audit::{
    AuditError, BrokerAuditDecision, BrokerAuditEvent, BrokerAuditSink, BrokerDenialReason,
    MemoryBrokerAuditSink,
};
pub use authorizer::BrokerAuthorizer;
pub use cancellation::BrokerCancellationToken;
pub use connector::{
    BrokerConnector, BrokerToolResult, ConnectorError, ConnectorErrorCode, ConnectorInvocation,
    ConnectorOutput, ResponseProjection,
};
pub use error::{BrokerError, BrokerErrorCode};
pub use execution_error::{BrokerExecutionError, BrokerExecutionErrorCode, BrokerRetrySafety};
pub use executor::BrokerExecutor;
pub use model::{
    AuthorizedBrokerAction, BrokerActionRequest, BrokerActionScope, BrokerIdentityScope,
    BrokerSubject,
};
pub use oauth::{
    MAX_OAUTH_TOKEN_LIFETIME_MS, OAuthAccessToken, OAuthTokenError, OAuthTokenErrorCode,
    OAuthTokenLifecycle, OAuthTokenResolver,
};
pub use policy::{BrokerPolicy, BrokerRule, MAX_BROKER_RULES};
pub use validation::{
    MAX_ACTION_BYTES, MAX_DESTINATION_BYTES, MAX_IDENTIFIER_BYTES, MAX_RESOURCE_BYTES,
    OPAQUE_REQUEST_ID_BYTES,
};
