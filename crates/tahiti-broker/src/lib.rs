//! Identity, lease, and exact-scope authorization for trusted connector brokers.

mod approval;
mod approval_audit;
mod approval_error;
mod approval_store;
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
mod revocation;
mod revocation_audit;
mod revocation_error;
mod revocation_store;
mod telemetry;
mod validation;

pub use approval::{
    ApprovalGrant, ApprovalInput, ApprovalLedger, ApprovedBrokerAction, MAX_APPROVAL_ARGUMENTS,
    MAX_APPROVAL_BODY_BYTES, MAX_APPROVAL_GRANTS, MAX_APPROVAL_STATE_BYTES, MAX_APPROVAL_USES,
};
pub use approval_audit::{
    ApprovalAuditDecision, ApprovalAuditError, ApprovalAuditEvent, ApprovalAuditSink,
    ApprovalDenialReason, MemoryApprovalAuditSink,
};
pub use approval_error::{ApprovalError, ApprovalErrorCode};
pub use approval_store::{ApprovalStateStore, ApprovalStoreError, MemoryApprovalStateStore};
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
pub use policy::{
    BrokerPolicy, BrokerPolicyError, BrokerPolicyEvaluator, BrokerRule, MAX_BROKER_RULES,
};
pub use revocation::{
    MAX_REVOCATION_STATE_BYTES, MAX_REVOKED_CONNECTORS, MAX_REVOKED_GRANTS, RevocationChecker,
    RevocationRegistry,
};
pub use revocation_audit::{
    MemoryRevocationAuditSink, RevocationAuditDecision, RevocationAuditError, RevocationAuditEvent,
    RevocationAuditSink, RevocationTargetKind,
};
pub use revocation_error::{RevocationError, RevocationErrorCode};
pub use revocation_store::{
    MemoryRevocationStateStore, RevocationStateStore, RevocationStoreError,
};
pub use validation::{
    MAX_ACTION_BYTES, MAX_DESTINATION_BYTES, MAX_IDENTIFIER_BYTES, MAX_RESOURCE_BYTES,
    OPAQUE_REQUEST_ID_BYTES,
};
