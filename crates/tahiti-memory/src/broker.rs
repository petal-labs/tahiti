use std::{fmt, sync::Arc};

use serde_json::{Map, Value};
use tahiti_auth::AuthorizationContext;
use tahiti_broker::{BrokerCancellationToken, BrokerRetrySafety};
use tahiti_manager::{Clock, LeaseManager, ManagerErrorCode, StateStore};

use crate::result::parse;
use crate::{
    ContextScope, CortexCall, CortexErrorCode, CortexTransport, MemoryAccess, MemoryAuditEvent,
    MemoryAuditSink, MemoryDenialReason, MemoryError, MemoryOperation, MemoryRequest, MemoryResult,
    NamespaceBindings,
};

/// Authorizes workflow memory by workload identity and lease, maps the
/// workspace to its bound Cortex namespace, and calls Cortex on its behalf.
///
/// A request never names its namespace: the broker derives it from the
/// authenticated tenant and workspace, so a workload can reach no namespace
/// but its own, whatever its payload says.
pub struct CortexNamespaceBroker<S, C, T> {
    manager: Arc<LeaseManager<S, C>>,
    bindings: Arc<NamespaceBindings>,
    audit: Arc<dyn MemoryAuditSink>,
    transport: Arc<T>,
}

impl<S, C, T> CortexNamespaceBroker<S, C, T> {
    /// Uses a lease manager shared with Tahiti's other trusted brokers, so a
    /// released, expired, or superseded lease is refused here too.
    #[must_use]
    pub fn new(
        manager: Arc<LeaseManager<S, C>>,
        bindings: NamespaceBindings,
        audit: Arc<dyn MemoryAuditSink>,
        transport: Arc<T>,
    ) -> Self {
        Self {
            manager,
            bindings: Arc::new(bindings),
            audit,
            transport,
        }
    }

    /// Returns a broker with the same mapping and transport and a replacement
    /// audit sink.
    #[must_use]
    pub fn with_audit(&self, audit: Arc<dyn MemoryAuditSink>) -> Self {
        Self {
            manager: self.manager.clone(),
            bindings: self.bindings.clone(),
            audit,
            transport: self.transport.clone(),
        }
    }
}

impl<S: StateStore, C: Clock, T: CortexTransport> CortexNamespaceBroker<S, C, T> {
    /// Authorizes and performs one memory operation.
    ///
    /// The decision is recorded before Cortex is called, so an audit failure
    /// leaves Cortex untouched. The broker never retries: an error's retry
    /// safety says whether a write may already have happened.
    ///
    /// # Errors
    ///
    /// Returns stable, redacted denial, audit, cancellation, Cortex, or reply
    /// errors.
    pub fn execute(
        &self,
        authorization: &AuthorizationContext,
        request: &MemoryRequest,
        cancellation: &BrokerCancellationToken,
    ) -> Result<MemoryResult, MemoryError> {
        let now = self
            .manager
            .now_unix_ms()
            .map_err(|_error| MemoryError::internal())?;
        let namespace = self.authorize(authorization, request, now)?;
        if cancellation.is_cancelled() {
            return Err(MemoryError::cancelled());
        }
        let operation = request.operation();
        let call = CortexCall::new(
            operation.name(),
            &namespace,
            arguments(operation, authorization.run()),
        );
        let reply = self
            .transport
            .call(&call, cancellation)
            .map_err(|error| map_cortex_error(error.code(), operation))?;
        parse(operation, &reply)
    }

    fn authorize(
        &self,
        authorization: &AuthorizationContext,
        request: &MemoryRequest,
        now: u64,
    ) -> Result<String, MemoryError> {
        if authorization
            .credential_expires_at_unix_ms()
            .is_none_or(|expiry| expiry <= now)
        {
            return self.deny(
                MemoryDenialReason::ExpiredIdentity,
                authorization,
                request,
                now,
            );
        }
        if let Err(error) = self.manager.active_lease(authorization, request.target()) {
            let reason = match error.code() {
                ManagerErrorCode::NotFound
                | ManagerErrorCode::StaleLease
                | ManagerErrorCode::ExpiredAuthorization => MemoryDenialReason::InactiveLease,
                _ => MemoryDenialReason::LeaseUnavailable,
            };
            return self.deny(reason, authorization, request, now);
        }
        let Some(binding) = self
            .bindings
            .lookup(authorization.tenant(), authorization.workspace())
        else {
            return self.deny(MemoryDenialReason::NoBinding, authorization, request, now);
        };
        if request.operation().is_write() && binding.access() != MemoryAccess::ReadWrite {
            return self.deny(MemoryDenialReason::ReadOnly, authorization, request, now);
        }
        self.audit
            .record(&MemoryAuditEvent::allowed(
                authorization,
                request,
                binding.namespace(),
                self.bindings.revision(),
                now,
            ))
            .map_err(|_error| MemoryError::audit_unavailable())?;
        Ok(binding.namespace().to_owned())
    }

    fn deny(
        &self,
        reason: MemoryDenialReason,
        authorization: &AuthorizationContext,
        request: &MemoryRequest,
        now: u64,
    ) -> Result<String, MemoryError> {
        self.audit
            .record(&MemoryAuditEvent::denied(
                reason,
                authorization,
                request,
                self.bindings.revision(),
                now,
            ))
            .map_err(|_error| MemoryError::audit_unavailable())?;
        Err(MemoryError::denied())
    }
}

/// Builds the Cortex arguments for one operation. The run comes from the
/// authenticated identity; the namespace is added by [`CortexCall`].
fn arguments(operation: &MemoryOperation, run: &str) -> Map<String, Value> {
    let mut arguments = Map::new();
    match operation {
        MemoryOperation::ContextGet { key, .. } => {
            arguments.insert("key".to_owned(), Value::from(key.as_str()));
        }
        MemoryOperation::ContextList {
            prefix,
            cursor,
            limit,
            ..
        } => {
            if let Some(prefix) = prefix {
                arguments.insert("prefix".to_owned(), Value::from(prefix.as_str()));
            }
            if let Some(cursor) = cursor {
                arguments.insert("cursor".to_owned(), Value::from(cursor.as_str()));
            }
            arguments.insert("limit".to_owned(), Value::from(*limit));
        }
        MemoryOperation::ContextSet {
            key,
            value,
            ttl_seconds,
            expected_version,
            ..
        } => {
            arguments.insert("key".to_owned(), Value::from(key.as_str()));
            arguments.insert("value".to_owned(), value.clone());
            if let Some(ttl) = ttl_seconds {
                arguments.insert("ttl_seconds".to_owned(), Value::from(*ttl));
            }
            if let Some(expected) = expected_version {
                arguments.insert("expected_version".to_owned(), Value::from(*expected));
            }
        }
    }
    if operation.scope() == ContextScope::Run {
        arguments.insert("run_id".to_owned(), Value::from(run));
    }
    arguments
}

fn map_cortex_error(code: CortexErrorCode, operation: &MemoryOperation) -> MemoryError {
    let unknown = if operation.is_write() {
        BrokerRetrySafety::Unsafe
    } else {
        BrokerRetrySafety::Safe
    };
    match code {
        CortexErrorCode::Unavailable => MemoryError::cortex_unavailable(),
        CortexErrorCode::Rejected => MemoryError::cortex_rejected(),
        CortexErrorCode::Conflict => MemoryError::version_conflict(),
        CortexErrorCode::OutcomeUnknown | CortexErrorCode::Cancelled => {
            MemoryError::outcome_unknown(unknown)
        }
    }
}

impl<S, C, T> fmt::Debug for CortexNamespaceBroker<S, C, T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CortexNamespaceBroker { redacted: true }")
    }
}
