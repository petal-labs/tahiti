use std::fmt;

use serde::{Serialize, Serializer, ser::SerializeMap};

use crate::{Pseudonymizer, ReferenceKind, TelemetryError};

/// The schema version of a Tahiti telemetry event, shared by the Go and Rust
/// implementations.
pub const TELEMETRY_SCHEMA_VERSION: u16 = 1;
const MAX_CODE_BYTES: usize = 64;

/// The kind of activity an event describes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TelemetryCategory {
    Sandbox,
    Command,
    Policy,
    Broker,
    Browser,
    Artifact,
    Memory,
}

impl TelemetryCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::Command => "command",
            Self::Policy => "policy",
            Self::Broker => "broker",
            Self::Browser => "browser",
            Self::Artifact => "artifact",
            Self::Memory => "memory",
        }
    }

    /// The closed v1 vocabulary of fully qualified event names.
    const fn names(self) -> &'static [&'static str] {
        match self {
            Self::Sandbox => &[
                "sandbox.acquired",
                "sandbox.acquire_failed",
                "sandbox.released",
                "sandbox.release_failed",
            ],
            Self::Command => &["command.completed", "command.failed"],
            Self::Policy => &["policy.denied"],
            Self::Broker => &["broker.allowed", "broker.denied"],
            Self::Memory => &["memory.allowed", "memory.denied"],
            Self::Artifact => &["artifact.published", "artifact.denied"],
            Self::Browser => &[
                "browser.start_authorized",
                "browser.metadata_authorized",
                "browser.stop_authorized",
                "browser.snapshot_authorized",
                "browser.element_authorized",
                "browser.navigate_authorized",
                "browser.click_authorized",
                "browser.type_authorized",
                "browser.select_authorized",
                "browser.autofill_authorized",
                "browser.control_taken",
                "browser.control_renewed",
                "browser.control_released",
                "browser.control_expired",
                "browser.download_started",
                "browser.download_blocked",
                "browser.download_quarantined",
                "browser.download_published",
                "browser.denied",
            ],
        }
    }
}

/// How the activity ended. It follows from the event name: `denied` and
/// `blocked` names are denials, `failed` names are failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryOutcome {
    Success,
    Denied,
    Failure,
}

impl TelemetryOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Failure => "failure",
        }
    }

    fn of(name: &str) -> Self {
        if name.ends_with("denied") || name.ends_with("blocked") {
            Self::Denied
        } else if name.ends_with("failed") {
            Self::Failure
        } else {
            Self::Success
        }
    }
}

/// One attribute value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TelemetryValue {
    String(String),
    Int(i64),
}

impl Serialize for TelemetryValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::String(value) => serializer.serialize_str(value),
            Self::Int(value) => serializer.serialize_i64(*value),
        }
    }
}

/// One Tahiti telemetry event in schema v1.
///
/// It holds only a closed name, keyed references, and stable codes. It has
/// no field for a tenant, workspace, lease, raw identifier, credential,
/// argument, path, URL, namespace, value, or error text.
#[derive(Clone, Eq, PartialEq)]
pub struct TelemetryEvent {
    id: String,
    category: TelemetryCategory,
    name: &'static str,
    outcome: TelemetryOutcome,
    at_unix_ms: u64,
    run_ref: Option<String>,
    sandbox_ref: Option<String>,
    request_ref: Option<String>,
    approval_ref: Option<String>,
    artifact_ref: Option<String>,
    reason: Option<String>,
    action: Option<String>,
    connector: Option<String>,
}

impl TelemetryEvent {
    /// Creates an event with a fresh random ID.
    ///
    /// # Errors
    ///
    /// Rejects a name outside the category's v1 vocabulary, and fails when no
    /// randomness is available for the event ID.
    pub fn new(
        category: TelemetryCategory,
        name: &str,
        at_unix_ms: u64,
    ) -> Result<Self, TelemetryError> {
        let qualified = category
            .names()
            .iter()
            .copied()
            .find(|candidate| {
                candidate
                    .strip_prefix(category.as_str())
                    .and_then(|rest| rest.strip_prefix('.'))
                    == Some(name)
            })
            .ok_or_else(TelemetryError::invalid_event)?;
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random)
            .map_err(|_error| TelemetryError::randomness_unavailable())?;
        Ok(Self {
            id: format!("evt_{}", crate::reference::hex(&random)),
            category,
            name: qualified,
            outcome: TelemetryOutcome::of(qualified),
            at_unix_ms,
            run_ref: None,
            sandbox_ref: None,
            request_ref: None,
            approval_ref: None,
            artifact_ref: None,
            reason: None,
            action: None,
            connector: None,
        })
    }

    /// References the run. Run IDs are unique per deployment.
    #[must_use]
    pub fn with_run(mut self, pseudonyms: &Pseudonymizer, run: &str) -> Self {
        self.run_ref = Some(pseudonyms.reference(ReferenceKind::Run, "", run));
        self
    }

    /// References a sandbox within its run.
    #[must_use]
    pub fn with_sandbox(mut self, pseudonyms: &Pseudonymizer, run: &str, sandbox: &str) -> Self {
        self.sandbox_ref = Some(pseudonyms.reference(ReferenceKind::Sandbox, run, sandbox));
        self
    }

    /// References a request within its run.
    #[must_use]
    pub fn with_request(mut self, pseudonyms: &Pseudonymizer, run: &str, request: &str) -> Self {
        self.request_ref = Some(pseudonyms.reference(ReferenceKind::Request, run, request));
        self
    }

    /// References an approval within its run.
    #[must_use]
    pub fn with_approval(mut self, pseudonyms: &Pseudonymizer, run: &str, approval: &str) -> Self {
        self.approval_ref = Some(pseudonyms.reference(ReferenceKind::Approval, run, approval));
        self
    }

    /// References an artifact within its workspace binding, so identical
    /// content published by two tenants never shares a reference.
    #[must_use]
    pub fn with_artifact(
        mut self,
        pseudonyms: &Pseudonymizer,
        workspace_binding: &str,
        artifact: &str,
    ) -> Self {
        self.artifact_ref =
            Some(pseudonyms.reference(ReferenceKind::Artifact, workspace_binding, artifact));
        self
    }

    /// Adds a stable reason code, such as a denial reason.
    ///
    /// # Errors
    ///
    /// Rejects anything but a short lowercase code.
    pub fn with_reason(mut self, reason: &str) -> Result<Self, TelemetryError> {
        self.reason = Some(code(reason)?);
        Ok(self)
    }

    /// Adds the stable name of the action, such as `exec`.
    ///
    /// # Errors
    ///
    /// Rejects anything but a short lowercase code.
    pub fn with_action(mut self, action: &str) -> Result<Self, TelemetryError> {
        self.action = Some(code(action)?);
        Ok(self)
    }

    /// Adds the connector name of a broker action.
    ///
    /// # Errors
    ///
    /// Rejects anything but a short lowercase code.
    pub fn with_connector(mut self, connector: &str) -> Result<Self, TelemetryError> {
        self.connector = Some(code(connector)?);
        Ok(self)
    }

    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    #[must_use]
    pub const fn category(&self) -> TelemetryCategory {
        self.category
    }

    /// Returns the fully qualified name, such as `broker.denied`.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    #[must_use]
    pub const fn outcome(&self) -> TelemetryOutcome {
        self.outcome
    }

    #[must_use]
    pub const fn at_unix_ms(&self) -> u64 {
        self.at_unix_ms
    }

    /// Returns the OpenTelemetry attributes of the event, in schema order.
    #[must_use]
    pub fn attributes(&self) -> Vec<(&'static str, TelemetryValue)> {
        let mut attributes = vec![
            (
                "tahiti.schema_version",
                TelemetryValue::Int(i64::from(TELEMETRY_SCHEMA_VERSION)),
            ),
            ("tahiti.event.id", TelemetryValue::String(self.id.clone())),
            (
                "tahiti.event.category",
                TelemetryValue::String(self.category.as_str().to_owned()),
            ),
            (
                "tahiti.event.name",
                TelemetryValue::String(self.name.to_owned()),
            ),
            (
                "tahiti.event.outcome",
                TelemetryValue::String(self.outcome.as_str().to_owned()),
            ),
        ];
        for (key, value) in [
            ("tahiti.run.ref", &self.run_ref),
            ("tahiti.sandbox.ref", &self.sandbox_ref),
            ("tahiti.request.ref", &self.request_ref),
            ("tahiti.approval.ref", &self.approval_ref),
            ("tahiti.artifact.ref", &self.artifact_ref),
            ("tahiti.reason", &self.reason),
            ("tahiti.action", &self.action),
            ("tahiti.connector", &self.connector),
        ] {
            if let Some(value) = value {
                attributes.push((key, TelemetryValue::String(value.clone())));
            }
        }
        attributes
    }
}

impl fmt::Debug for TelemetryEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TelemetryEvent { redacted: true }")
    }
}

/// Encodes `{"time_unix_ms": ..., "attributes": {...}}`.
impl Serialize for TelemetryEvent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        struct Attributes<'a>(&'a TelemetryEvent);
        impl Serialize for Attributes<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let attributes = self.0.attributes();
                let mut map = serializer.serialize_map(Some(attributes.len()))?;
                for (key, value) in &attributes {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
        }
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("time_unix_ms", &self.at_unix_ms)?;
        map.serialize_entry("attributes", &Attributes(self))?;
        map.end()
    }
}

/// Accepts a stable code: 1 to 64 bytes of lowercase letters, digits, and
/// `_ . : -`. Free text, URLs, and identifiers with other characters fail.
fn code(value: &str) -> Result<String, TelemetryError> {
    let valid = !value.is_empty()
        && value.len() <= MAX_CODE_BYTES
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_.:-".contains(&byte)
        });
    valid
        .then(|| value.to_owned())
        .ok_or_else(TelemetryError::invalid_event)
}
