use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
};

use serde::Serialize;
use zeroize::Zeroizing;

use crate::{
    ApprovalInput, BrokerCancellationToken, BrokerExecutionError, BrokerExecutionErrorCode,
    BrokerRetrySafety, OAuthAccessToken,
};

const MAX_RESPONSE_FIELDS: usize = 32;
const MAX_FIELD_NAME_BYTES: usize = 64;
const MAX_FIELD_VALUE_BYTES: usize = 4_096;
const MAX_RESPONSE_BYTES: usize = 16_384;

pub struct ConnectorInvocation {
    action: String,
    resource: String,
    destination: String,
    input: ApprovalInput,
}

impl ConnectorInvocation {
    pub(crate) fn new(
        action: &str,
        resource: &str,
        destination: &str,
        input: ApprovalInput,
    ) -> Self {
        Self {
            action: action.to_owned(),
            resource: resource.to_owned(),
            destination: destination.to_owned(),
            input,
        }
    }

    /// One approved argument, exactly as the approval bound it.
    #[must_use]
    pub fn argument(&self, name: &str) -> Option<&str> {
        self.input.argument(name)
    }

    /// The names of every approved argument, in order.
    pub fn argument_names(&self) -> impl Iterator<Item = &str> {
        self.input.argument_names()
    }

    /// The approved body, exactly as the approval bound it.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        self.input.body()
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

impl fmt::Debug for ConnectorInvocation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ConnectorInvocation { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectorErrorCode {
    InvalidResponse,
    Unavailable,
    Rejected,
    OutcomeUnknown,
    Cancelled,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ConnectorError {
    code: ConnectorErrorCode,
}

impl ConnectorError {
    const fn new(code: ConnectorErrorCode) -> Self {
        Self { code }
    }
    #[must_use]
    pub const fn invalid_response() -> Self {
        Self::new(ConnectorErrorCode::InvalidResponse)
    }
    #[must_use]
    pub const fn unavailable() -> Self {
        Self::new(ConnectorErrorCode::Unavailable)
    }
    #[must_use]
    pub const fn rejected() -> Self {
        Self::new(ConnectorErrorCode::Rejected)
    }
    #[must_use]
    pub const fn outcome_unknown() -> Self {
        Self::new(ConnectorErrorCode::OutcomeUnknown)
    }
    #[must_use]
    pub const fn cancelled() -> Self {
        Self::new(ConnectorErrorCode::Cancelled)
    }
    #[must_use]
    pub const fn code(&self) -> ConnectorErrorCode {
        self.code
    }
}

impl fmt::Debug for ConnectorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ConnectorError { redacted: true }")
    }
}

impl fmt::Display for ConnectorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("connector operation failed")
    }
}

impl Error for ConnectorError {}

pub struct ConnectorOutput {
    fields: BTreeMap<String, Zeroizing<String>>,
}

impl ConnectorOutput {
    /// Creates bounded connector output that remains inside the broker.
    ///
    /// # Errors
    ///
    /// Rejects duplicate, malformed, oversized, or control-bearing fields.
    pub fn try_new<K, V>(fields: impl IntoIterator<Item = (K, V)>) -> Result<Self, ConnectorError>
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut output = BTreeMap::new();
        let mut total = 0usize;
        for (key, value) in fields {
            let key = key.as_ref();
            let value = value.as_ref();
            validate_field(key, value)?;
            total = total.saturating_add(key.len()).saturating_add(value.len());
            if total > MAX_RESPONSE_BYTES
                || output
                    .insert(key.to_owned(), Zeroizing::new(value.to_owned()))
                    .is_some()
            {
                return Err(ConnectorError::invalid_response());
            }
        }
        if output.len() > MAX_RESPONSE_FIELDS {
            return Err(ConnectorError::invalid_response());
        }
        Ok(Self { fields: output })
    }
}

fn validate_field(key: &str, value: &str) -> Result<(), ConnectorError> {
    let valid_key = !key.is_empty()
        && key.len() <= MAX_FIELD_NAME_BYTES
        && key
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    let valid_value = value.len() <= MAX_FIELD_VALUE_BYTES && !value.chars().any(char::is_control);
    if !valid_key || !valid_value {
        return Err(ConnectorError::invalid_response());
    }
    Ok(())
}

impl fmt::Debug for ConnectorOutput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ConnectorOutput { redacted: true }")
    }
}

pub trait BrokerConnector: Send + Sync {
    fn name(&self) -> &str;

    /// Executes exactly one already-authorized connector action.
    ///
    /// # Errors
    ///
    /// Returns a sanitized outcome that states whether retry is safe.
    fn execute(
        &self,
        invocation: &ConnectorInvocation,
        token: &OAuthAccessToken,
        cancellation: &BrokerCancellationToken,
    ) -> Result<ConnectorOutput, ConnectorError>;
}

#[derive(Clone)]
pub struct ResponseProjection {
    fields: BTreeSet<String>,
}

impl ResponseProjection {
    /// Creates a fixed allowlist for guest-visible connector fields.
    ///
    /// # Errors
    ///
    /// Rejects empty, duplicate, malformed, or oversized projections.
    pub fn try_new<S: AsRef<str>>(
        fields: impl IntoIterator<Item = S>,
    ) -> Result<Self, BrokerExecutionError> {
        let mut projection = BTreeSet::new();
        for field in fields {
            let field = field.as_ref();
            if !valid_projection_field(field) || !projection.insert(field.to_owned()) {
                return Err(BrokerExecutionError::configuration());
            }
        }
        if projection.is_empty() || projection.len() > MAX_RESPONSE_FIELDS {
            return Err(BrokerExecutionError::configuration());
        }
        Ok(Self { fields: projection })
    }

    pub(crate) fn project(
        &self,
        output: &ConnectorOutput,
        token: &OAuthAccessToken,
    ) -> Result<BrokerToolResult, BrokerExecutionError> {
        let mut fields = BTreeMap::new();
        for field in &self.fields {
            if let Some(value) = output.fields.get(field) {
                if value.contains(token.expose_to_connector()) {
                    return Err(response_rejected());
                }
                fields.insert(field.clone(), value.as_str().to_owned());
            }
        }
        Ok(BrokerToolResult { fields })
    }
}

fn valid_projection_field(field: &str) -> bool {
    !field.is_empty()
        && field.len() <= MAX_FIELD_NAME_BYTES
        && field
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn response_rejected() -> BrokerExecutionError {
    BrokerExecutionError::new(
        BrokerExecutionErrorCode::ResponseRejected,
        BrokerRetrySafety::Unsafe,
        "connector response was rejected",
    )
}

impl fmt::Debug for ResponseProjection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ResponseProjection { redacted: true }")
    }
}

#[derive(Eq, PartialEq, Serialize)]
pub struct BrokerToolResult {
    fields: BTreeMap<String, String>,
}

impl BrokerToolResult {
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields.get(name).map(String::as_str)
    }
}

impl fmt::Debug for BrokerToolResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrokerToolResult { redacted: true }")
    }
}
