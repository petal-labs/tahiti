use std::{fmt, sync::Arc};

use tahiti_manager::Clock;

use crate::{
    ApprovedBrokerAction, AuthorizedBrokerAction, BrokerCancellationToken, BrokerConnector,
    BrokerExecutionError, BrokerExecutionErrorCode, BrokerRetrySafety, BrokerToolResult,
    ConnectorErrorCode, ConnectorInvocation, MAX_OAUTH_TOKEN_LIFETIME_MS, OAuthTokenErrorCode,
    OAuthTokenResolver, ResponseProjection, RevocationChecker, RevocationErrorCode,
};

pub struct BrokerExecutor<R, C, K> {
    resolver: Arc<R>,
    connector: Arc<C>,
    projection: ResponseProjection,
    clock: K,
}

impl<R, C, K> BrokerExecutor<R, C, K>
where
    C: BrokerConnector,
{
    /// Creates a broker executor for one connector and fixed response projection.
    ///
    /// # Errors
    ///
    /// Rejects a malformed connector identity.
    pub fn new(
        resolver: Arc<R>,
        connector: Arc<C>,
        projection: ResponseProjection,
        clock: K,
    ) -> Result<Self, BrokerExecutionError> {
        if !valid_connector_name(connector.name()) {
            return Err(BrokerExecutionError::configuration());
        }
        Ok(Self {
            resolver,
            connector,
            projection,
            clock,
        })
    }
}

impl<R, C, K> BrokerExecutor<R, C, K>
where
    R: OAuthTokenResolver,
    C: BrokerConnector,
    K: Clock,
{
    /// Resolves a short-lived token and executes one authorized action.
    ///
    /// The broker never retries automatically. Error retry classifications state
    /// whether the connector may already have performed a privileged side effect.
    ///
    /// # Errors
    ///
    /// Returns stable, redacted lifecycle, cancellation, connector, or projection errors.
    pub fn execute(
        &self,
        approval: ApprovedBrokerAction,
        cancellation: &BrokerCancellationToken,
    ) -> Result<BrokerToolResult, BrokerExecutionError> {
        let (action, grant_id, input, revocations) = approval.into_parts();
        require_not_cancelled(cancellation)?;
        check_revocation(revocations.as_ref(), &grant_id, action.scope().connector())?;
        let now = self
            .clock
            .now_unix_ms()
            .map_err(|_error| clock_unavailable())?;
        validate_authorization(&action, now)?;
        if self.connector.name() != action.scope().connector() {
            return Err(connector_unavailable());
        }
        let token = self
            .resolver
            .resolve(
                action.scope().credential(),
                action.scope().connector(),
                cancellation,
            )
            .map_err(map_token_error)?;
        validate_token_lifetime(&token, now, action.lease_expires_at_unix_ms())?;
        require_not_cancelled(cancellation)?;
        check_revocation(revocations.as_ref(), &grant_id, action.scope().connector())?;
        let invocation = ConnectorInvocation::new(
            action.scope().action(),
            action.scope().resource(),
            action.scope().destination(),
            input,
        );
        let output = self
            .connector
            .execute(&invocation, &token, cancellation)
            .map_err(map_connector_error)?;
        self.projection.project(&output, &token)
    }
}

fn check_revocation(
    revocations: &dyn RevocationChecker,
    grant_id: &str,
    connector: &str,
) -> Result<(), BrokerExecutionError> {
    revocations
        .check(grant_id, connector)
        .map_err(|error| match error.code() {
            RevocationErrorCode::Revoked => BrokerExecutionError::new(
                BrokerExecutionErrorCode::Revoked,
                BrokerRetrySafety::Never,
                "broker authority is revoked",
            ),
            _ => BrokerExecutionError::new(
                BrokerExecutionErrorCode::RevocationUnavailable,
                BrokerRetrySafety::Safe,
                "broker revocation state is unavailable",
            ),
        })
}

fn valid_connector_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
        })
}

fn require_not_cancelled(
    cancellation: &BrokerCancellationToken,
) -> Result<(), BrokerExecutionError> {
    if cancellation.is_cancelled() {
        return Err(cancelled());
    }
    Ok(())
}

fn validate_authorization(
    action: &AuthorizedBrokerAction,
    now: u64,
) -> Result<(), BrokerExecutionError> {
    if action.lease_expires_at_unix_ms() <= now {
        return Err(BrokerExecutionError::new(
            BrokerExecutionErrorCode::AuthorizationExpired,
            BrokerRetrySafety::Safe,
            "broker authorization expired",
        ));
    }
    Ok(())
}

fn validate_token_lifetime(
    token: &crate::OAuthAccessToken,
    now: u64,
    authorization_expires_at: u64,
) -> Result<(), BrokerExecutionError> {
    let maximum = now
        .saturating_add(MAX_OAUTH_TOKEN_LIFETIME_MS)
        .min(authorization_expires_at);
    if token.expires_at_unix_ms() <= now || token.expires_at_unix_ms() > maximum {
        return Err(BrokerExecutionError::new(
            BrokerExecutionErrorCode::TokenInvalid,
            BrokerRetrySafety::Safe,
            "OAuth token lifetime is invalid",
        ));
    }
    Ok(())
}

fn map_token_error(error: crate::OAuthTokenError) -> BrokerExecutionError {
    let (code, message) = match error.code() {
        OAuthTokenErrorCode::Invalid => (
            BrokerExecutionErrorCode::TokenInvalid,
            "OAuth token is invalid",
        ),
        OAuthTokenErrorCode::Unavailable => (
            BrokerExecutionErrorCode::CredentialUnavailable,
            "OAuth credential is unavailable",
        ),
        OAuthTokenErrorCode::RefreshFailed => (
            BrokerExecutionErrorCode::CredentialRefreshFailed,
            "OAuth credential refresh failed",
        ),
    };
    BrokerExecutionError::new(code, BrokerRetrySafety::Safe, message)
}

fn map_connector_error(error: crate::ConnectorError) -> BrokerExecutionError {
    match error.code() {
        ConnectorErrorCode::Unavailable => connector_unavailable(),
        ConnectorErrorCode::Rejected => BrokerExecutionError::new(
            BrokerExecutionErrorCode::ConnectorRejected,
            BrokerRetrySafety::Never,
            "connector rejected the action",
        ),
        ConnectorErrorCode::InvalidResponse => BrokerExecutionError::new(
            BrokerExecutionErrorCode::ResponseRejected,
            BrokerRetrySafety::Unsafe,
            "connector response was rejected",
        ),
        ConnectorErrorCode::OutcomeUnknown | ConnectorErrorCode::Cancelled => {
            BrokerExecutionError::new(
                BrokerExecutionErrorCode::ConnectorOutcomeUnknown,
                BrokerRetrySafety::Unsafe,
                "connector outcome is unknown",
            )
        }
    }
}

fn cancelled() -> BrokerExecutionError {
    BrokerExecutionError::new(
        BrokerExecutionErrorCode::Cancelled,
        BrokerRetrySafety::Safe,
        "broker execution was cancelled before dispatch",
    )
}

fn clock_unavailable() -> BrokerExecutionError {
    BrokerExecutionError::new(
        BrokerExecutionErrorCode::ClockUnavailable,
        BrokerRetrySafety::Safe,
        "trusted broker time is unavailable",
    )
}

fn connector_unavailable() -> BrokerExecutionError {
    BrokerExecutionError::new(
        BrokerExecutionErrorCode::ConnectorUnavailable,
        BrokerRetrySafety::Safe,
        "connector is unavailable",
    )
}

impl<R, C, K> fmt::Debug for BrokerExecutor<R, C, K> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrokerExecutor { redacted: true }")
    }
}
