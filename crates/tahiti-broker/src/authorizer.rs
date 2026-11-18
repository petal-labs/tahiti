use std::{fmt, sync::Arc};

use tahiti_auth::AuthorizationContext;
use tahiti_credentials::CredentialCatalog;
use tahiti_manager::{Clock, LeaseManager, ManagerErrorCode, StateStore};

use crate::{
    AuthorizedBrokerAction, BrokerActionRequest, BrokerAuditEvent, BrokerAuditSink,
    BrokerDenialReason, BrokerError, BrokerPolicy, BrokerPolicyEvaluator, BrokerSubject,
};

pub struct BrokerAuthorizer<S, C> {
    manager: Arc<LeaseManager<S, C>>,
    credentials: CredentialCatalog,
    policy: Arc<dyn BrokerPolicyEvaluator>,
    audit: Arc<dyn BrokerAuditSink>,
}

impl<S, C> BrokerAuthorizer<S, C> {
    #[must_use]
    pub fn new(
        manager: LeaseManager<S, C>,
        credentials: CredentialCatalog,
        policy: BrokerPolicy,
        audit: Arc<dyn BrokerAuditSink>,
    ) -> Self {
        Self {
            manager: Arc::new(manager),
            credentials,
            policy: Arc::new(policy),
            audit,
        }
    }

    /// Uses a lease manager shared with other trusted brokers, so every
    /// broker observes the same live leases, releases, and expiries.
    #[must_use]
    pub fn with_shared_manager(
        manager: Arc<LeaseManager<S, C>>,
        credentials: CredentialCatalog,
        policy: BrokerPolicy,
        audit: Arc<dyn BrokerAuditSink>,
    ) -> Self {
        Self {
            manager,
            credentials,
            policy: Arc::new(policy),
            audit,
        }
    }

    #[must_use]
    pub fn new_with_policy_evaluator(
        manager: LeaseManager<S, C>,
        credentials: CredentialCatalog,
        policy: Arc<dyn BrokerPolicyEvaluator>,
        audit: Arc<dyn BrokerAuditSink>,
    ) -> Self {
        Self {
            manager: Arc::new(manager),
            credentials,
            policy,
            audit,
        }
    }

    /// Returns an authorizer with the same immutable policy and a replacement sink.
    #[must_use]
    pub fn with_audit(&self, audit: Arc<dyn BrokerAuditSink>) -> Self {
        Self {
            manager: self.manager.clone(),
            credentials: self.credentials.clone(),
            policy: self.policy.clone(),
            audit,
        }
    }
}

impl<S: StateStore, C: Clock> BrokerAuthorizer<S, C> {
    /// Authorizes one exact action against trusted identity and a live lease.
    ///
    /// Every allow or deny is recorded before returning. No connector call or
    /// other privileged side effect occurs at this boundary, so retry after an
    /// audit failure is safe.
    ///
    /// # Errors
    ///
    /// Returns stable, redacted denial, audit, or internal errors.
    pub fn authorize(
        &self,
        authorization: &AuthorizationContext,
        request: &BrokerActionRequest,
    ) -> Result<AuthorizedBrokerAction, BrokerError> {
        let now = self
            .manager
            .now_unix_ms()
            .map_err(|_error| BrokerError::internal())?;
        let subject = BrokerSubject::new(authorization, request.target());
        self.authorize_at(authorization, request, subject, now)
    }

    fn authorize_at(
        &self,
        authorization: &AuthorizationContext,
        request: &BrokerActionRequest,
        subject: BrokerSubject,
        now: u64,
    ) -> Result<AuthorizedBrokerAction, BrokerError> {
        if authorization
            .credential_expires_at_unix_ms()
            .is_none_or(|expiry| expiry <= now)
        {
            return self.deny(subject, request, BrokerDenialReason::ExpiredIdentity, now);
        }
        let lease_expiry = match self.lease_expiry(authorization, request) {
            Ok(expiry) => expiry,
            Err(reason) => return self.deny(subject, request, reason, now),
        };
        if let Err(reason) = self.credential_scope(authorization, request) {
            return self.deny(subject, request, reason, now);
        }
        match self.policy.allows(authorization, &subject, request) {
            Ok(true) => {}
            Ok(false) => return self.deny(subject, request, BrokerDenialReason::Scope, now),
            Err(_error) => return self.policy_unavailable(subject, request, now),
        }
        self.audit
            .record(&BrokerAuditEvent::allowed(subject.clone(), request, now))
            .map_err(|_error| BrokerError::audit_unavailable())?;
        Ok(AuthorizedBrokerAction::new(
            subject,
            request.scope().clone(),
            lease_expiry,
        ))
    }

    fn lease_expiry(
        &self,
        authorization: &AuthorizationContext,
        request: &BrokerActionRequest,
    ) -> Result<u64, BrokerDenialReason> {
        self.manager
            .active_lease(authorization, request.target())
            .map(|lease| lease.expires_at_unix_ms)
            .map_err(|error| match error.code() {
                ManagerErrorCode::NotFound
                | ManagerErrorCode::StaleLease
                | ManagerErrorCode::ExpiredAuthorization => BrokerDenialReason::InactiveLease,
                _ => BrokerDenialReason::LeaseUnavailable,
            })
    }

    fn credential_scope(
        &self,
        authorization: &AuthorizationContext,
        request: &BrokerActionRequest,
    ) -> Result<(), BrokerDenialReason> {
        let metadata = self
            .credentials
            .resolve(authorization, request.scope().credential())
            .map_err(|_error| BrokerDenialReason::CredentialUnavailable)?;
        if metadata.connector() != request.scope().connector() {
            return Err(BrokerDenialReason::ConnectorMismatch);
        }
        Ok(())
    }

    fn deny(
        &self,
        subject: BrokerSubject,
        request: &BrokerActionRequest,
        reason: BrokerDenialReason,
        now: u64,
    ) -> Result<AuthorizedBrokerAction, BrokerError> {
        self.audit
            .record(&BrokerAuditEvent::denied(reason, subject, request, now))
            .map_err(|_error| BrokerError::audit_unavailable())?;
        Err(BrokerError::denied())
    }

    fn policy_unavailable(
        &self,
        subject: BrokerSubject,
        request: &BrokerActionRequest,
        now: u64,
    ) -> Result<AuthorizedBrokerAction, BrokerError> {
        self.audit
            .record(&BrokerAuditEvent::denied(
                BrokerDenialReason::PolicyUnavailable,
                subject,
                request,
                now,
            ))
            .map_err(|_error| BrokerError::audit_unavailable())?;
        Err(BrokerError::internal())
    }
}

impl<S, C> fmt::Debug for BrokerAuthorizer<S, C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrokerAuthorizer { redacted: true }")
    }
}
