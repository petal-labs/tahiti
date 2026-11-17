//! Identity, lease, and exact-scope authorization for trusted connector brokers.

mod audit;
mod authorizer;
mod error;
mod model;
mod policy;
mod validation;

pub use audit::{
    AuditError, BrokerAuditDecision, BrokerAuditEvent, BrokerAuditSink, BrokerDenialReason,
    MemoryBrokerAuditSink,
};
pub use authorizer::BrokerAuthorizer;
pub use error::{BrokerError, BrokerErrorCode};
pub use model::{
    AuthorizedBrokerAction, BrokerActionRequest, BrokerActionScope, BrokerIdentityScope,
    BrokerSubject,
};
pub use policy::{BrokerPolicy, BrokerRule, MAX_BROKER_RULES};
pub use validation::{
    MAX_ACTION_BYTES, MAX_DESTINATION_BYTES, MAX_IDENTIFIER_BYTES, MAX_RESOURCE_BYTES,
    OPAQUE_REQUEST_ID_BYTES,
};
