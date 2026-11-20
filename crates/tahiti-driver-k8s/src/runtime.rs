use std::{
    error::Error,
    fmt,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::Value;

use crate::RuntimeProfile;
use crate::api::{ApiError, RuntimeClassApi};

/// The schema version of [`RuntimeAuditEvent`].
pub const RUNTIME_AUDIT_VERSION: u16 = 1;
const MAX_HANDLER_BYTES: usize = 63;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeAuditDecision {
    Admitted,
    Refused,
}

/// Why a create was refused before any sandbox existed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeRefusal {
    /// The profile's `RuntimeClass` does not exist.
    Missing,
    /// The `RuntimeClass` exists but names another handler, such as `runc`.
    HandlerMismatch,
    /// The `RuntimeClass` could not be read, so the runtime is unproven.
    Unverified,
}

/// Which runtime a sandbox create was admitted to, or why it was refused,
/// recorded before the sandbox is created.
#[derive(Clone, Eq, PartialEq, serde::Serialize)]
pub struct RuntimeAuditEvent {
    decision: RuntimeAuditDecision,
    refusal: Option<RuntimeRefusal>,
    profile: RuntimeProfile,
    observed_handler: Option<String>,
    resource_name: String,
}

impl RuntimeAuditEvent {
    #[must_use]
    pub const fn version(&self) -> u16 {
        RUNTIME_AUDIT_VERSION
    }

    #[must_use]
    pub const fn decision(&self) -> RuntimeAuditDecision {
        self.decision
    }

    #[must_use]
    pub const fn refusal(&self) -> Option<RuntimeRefusal> {
        self.refusal
    }

    #[must_use]
    pub const fn profile(&self) -> RuntimeProfile {
        self.profile
    }

    #[must_use]
    pub const fn runtime_class(&self) -> &'static str {
        self.profile.runtime_class()
    }

    #[must_use]
    pub const fn expected_handler(&self) -> &'static str {
        self.profile.handler()
    }

    /// Returns the handler the cluster's `RuntimeClass` named, when it could
    /// be read and was a well-formed handler name.
    #[must_use]
    pub fn observed_handler(&self) -> Option<&str> {
        self.observed_handler.as_deref()
    }

    #[must_use]
    pub const fn isolation(&self) -> &'static str {
        self.profile.isolation()
    }

    #[must_use]
    pub const fn production(&self) -> bool {
        self.profile.is_production()
    }

    /// Returns the hashed Sandbox resource name, which carries no tenant
    /// identifier.
    #[must_use]
    pub fn resource_name(&self) -> &str {
        &self.resource_name
    }
}

impl fmt::Debug for RuntimeAuditEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RuntimeAuditEvent { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeAuditError;

impl fmt::Display for RuntimeAuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("runtime audit storage failed")
    }
}

impl Error for RuntimeAuditError {}

pub trait RuntimeAuditSink: Send + Sync {
    /// Records one runtime decision outside the guest.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when durable audit storage is unavailable.
    fn record(&self, event: &RuntimeAuditEvent) -> Result<(), RuntimeAuditError>;
}

#[derive(Default)]
pub struct InMemoryRuntimeAuditSink {
    events: Mutex<Vec<RuntimeAuditEvent>>,
    failing: AtomicBool,
}

impl InMemoryRuntimeAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes later records fail, to simulate an audit outage.
    pub fn fail(&self) {
        self.failing.store(true, Ordering::SeqCst);
    }

    /// Returns a stable copy of recorded decisions.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the audit buffer is unavailable.
    pub fn events(&self) -> Result<Vec<RuntimeAuditEvent>, RuntimeAuditError> {
        self.events
            .lock()
            .map(|events| events.clone())
            .map_err(|_error| RuntimeAuditError)
    }
}

impl RuntimeAuditSink for InMemoryRuntimeAuditSink {
    fn record(&self, event: &RuntimeAuditEvent) -> Result<(), RuntimeAuditError> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(RuntimeAuditError);
        }
        self.events
            .lock()
            .map_err(|_error| RuntimeAuditError)?
            .push(event.clone());
        Ok(())
    }
}

impl fmt::Debug for InMemoryRuntimeAuditSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("InMemoryRuntimeAuditSink { redacted: true }")
    }
}

/// Reads the profile's `RuntimeClass` and decides whether it is backed by the
/// profile's handler. Nothing falls back to another class.
pub(crate) async fn check(
    runtimes: &dyn RuntimeClassApi,
    profile: RuntimeProfile,
    resource_name: &str,
) -> RuntimeAuditEvent {
    let (refusal, observed) = match runtimes.get(profile.runtime_class()).await {
        Err(ApiError::NotFound) => (Some(RuntimeRefusal::Missing), None),
        Err(_error) => (Some(RuntimeRefusal::Unverified), None),
        Ok(class) => {
            let handler = handler(&class);
            if handler.as_deref() == Some(profile.handler()) {
                (None, handler)
            } else {
                (Some(RuntimeRefusal::HandlerMismatch), handler)
            }
        }
    };
    RuntimeAuditEvent {
        decision: if refusal.is_some() {
            RuntimeAuditDecision::Refused
        } else {
            RuntimeAuditDecision::Admitted
        },
        refusal,
        profile,
        observed_handler: observed,
        resource_name: resource_name.to_owned(),
    }
}

/// Returns a `RuntimeClass`'s handler when it is a DNS label, as Kubernetes
/// requires; anything else is recorded as no handler.
fn handler(class: &Value) -> Option<String> {
    let handler = class.get("handler")?.as_str()?;
    let valid = !handler.is_empty()
        && handler.len() <= MAX_HANDLER_BYTES
        && handler
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    valid.then(|| handler.to_owned())
}

#[cfg(test)]
mod audit_schema_tests {
    use super::*;

    /// The external audit record schema (ADR-049).
    #[test]
    fn the_audit_record_schema_is_stable() {
        let event = RuntimeAuditEvent {
            decision: RuntimeAuditDecision::Refused,
            refusal: Some(RuntimeRefusal::HandlerMismatch),
            profile: RuntimeProfile::Production,
            observed_handler: Some("unexpected-handler".to_owned()),
            resource_name: "tahiti-0123".to_owned(),
        };
        assert_eq!(
            serde_json::to_value(&event).expect("json"),
            serde_json::json!({
                "decision": "refused",
                "refusal": "handler_mismatch",
                "profile": "production",
                "observed_handler": "unexpected-handler",
                "resource_name": "tahiti-0123"
            })
        );
    }
}
