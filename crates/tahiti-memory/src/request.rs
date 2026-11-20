use std::fmt;

use serde::{Deserialize, Deserializer, de};
use serde_json::Value;
use tahiti_manager::LeaseTarget;

use crate::MemoryError;
use crate::validation::valid_text;

pub const MAX_CONTEXT_KEY_BYTES: usize = 256;
pub const MAX_CONTEXT_VALUE_BYTES: usize = 65_536;
pub const MAX_CONTEXT_CURSOR_BYTES: usize = 512;
pub const MAX_CONTEXT_LIST_LIMIT: u32 = 100;
pub const DEFAULT_CONTEXT_LIST_LIMIT: u32 = 50;
pub const MAX_CONTEXT_TTL_SECONDS: u32 = 2_592_000;
pub const MAX_MEMORY_REQUEST_BYTES: usize = MAX_CONTEXT_VALUE_BYTES + 4_096;
const REQUEST_PREFIX: &str = "req_";
const REQUEST_HEX_BYTES: usize = 32;

/// Whether context belongs to the whole namespace or only to the caller's
/// run. The run is always the authenticated one, never a request field.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ContextScope {
    Persistent,
    Run,
}

/// One workflow context operation. The namespace is not part of it: the
/// broker derives it from the caller's authenticated workspace.
#[derive(Clone, Eq, PartialEq)]
pub enum MemoryOperation {
    ContextGet {
        key: String,
        scope: ContextScope,
    },
    ContextList {
        prefix: Option<String>,
        cursor: Option<String>,
        limit: u32,
        scope: ContextScope,
    },
    ContextSet {
        key: String,
        value: Value,
        ttl_seconds: Option<u32>,
        expected_version: Option<u64>,
        scope: ContextScope,
    },
}

impl MemoryOperation {
    /// Reads one key.
    ///
    /// # Errors
    ///
    /// Rejects an empty, oversized, or control-bearing key.
    pub fn context_get(key: &str, scope: ContextScope) -> Result<Self, MemoryError> {
        Ok(Self::ContextGet {
            key: validated_key(key)?,
            scope,
        })
    }

    /// Lists keys, optionally under a prefix, at most `limit` per page.
    ///
    /// # Errors
    ///
    /// Rejects an invalid prefix or cursor and a limit outside
    /// `1..=MAX_CONTEXT_LIST_LIMIT`.
    pub fn context_list(
        prefix: Option<&str>,
        cursor: Option<&str>,
        limit: Option<u32>,
        scope: ContextScope,
    ) -> Result<Self, MemoryError> {
        let limit = limit.unwrap_or(DEFAULT_CONTEXT_LIST_LIMIT);
        if limit == 0 || limit > MAX_CONTEXT_LIST_LIMIT {
            return Err(MemoryError::invalid_request());
        }
        let cursor = cursor
            .map(|cursor| {
                valid_text(cursor, MAX_CONTEXT_CURSOR_BYTES)
                    .then(|| cursor.to_owned())
                    .ok_or_else(MemoryError::invalid_request)
            })
            .transpose()?;
        Ok(Self::ContextList {
            prefix: prefix.map(validated_key).transpose()?,
            cursor,
            limit,
            scope,
        })
    }

    /// Writes one key, optionally expiring and optionally conditional on the
    /// stored version.
    ///
    /// # Errors
    ///
    /// Rejects an invalid key, a null or oversized value, a TTL outside
    /// `1..=MAX_CONTEXT_TTL_SECONDS`, and an expected version of 0, which
    /// Cortex would treat as no condition at all.
    pub fn context_set(
        key: &str,
        value: Value,
        ttl_seconds: Option<u32>,
        expected_version: Option<u64>,
        scope: ContextScope,
    ) -> Result<Self, MemoryError> {
        let encoded =
            serde_json::to_vec(&value).map_err(|_error| MemoryError::invalid_request())?;
        if value.is_null() || encoded.len() > MAX_CONTEXT_VALUE_BYTES {
            return Err(MemoryError::invalid_request());
        }
        if ttl_seconds.is_some_and(|ttl| ttl == 0 || ttl > MAX_CONTEXT_TTL_SECONDS) {
            return Err(MemoryError::invalid_request());
        }
        if expected_version == Some(0) {
            return Err(MemoryError::invalid_request());
        }
        Ok(Self::ContextSet {
            key: validated_key(key)?,
            value,
            ttl_seconds,
            expected_version,
            scope,
        })
    }

    /// Returns the Cortex tool this operation calls, which is also its audit
    /// name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::ContextGet { .. } => "context_get",
            Self::ContextList { .. } => "context_list",
            Self::ContextSet { .. } => "context_set",
        }
    }

    /// Reports whether the operation changes stored memory.
    #[must_use]
    pub const fn is_write(&self) -> bool {
        matches!(self, Self::ContextSet { .. })
    }

    pub(crate) const fn scope(&self) -> ContextScope {
        match self {
            Self::ContextGet { scope, .. }
            | Self::ContextList { scope, .. }
            | Self::ContextSet { scope, .. } => *scope,
        }
    }
}

impl fmt::Debug for MemoryOperation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "MemoryOperation {{ name: {:?}, redacted: true }}",
            self.name()
        )
    }
}

fn validated_key(key: &str) -> Result<String, MemoryError> {
    valid_text(key, MAX_CONTEXT_KEY_BYTES)
        .then(|| key.to_owned())
        .ok_or_else(MemoryError::invalid_request)
}

/// A lease-bound memory request from a workload. It names no namespace,
/// tenant, workspace, run, or credential, and its wire form refuses them.
#[derive(Clone, Eq, PartialEq)]
pub struct MemoryRequest {
    request_id: String,
    target: LeaseTarget,
    operation: MemoryOperation,
}

impl MemoryRequest {
    /// Creates a request for one operation under one lease.
    ///
    /// # Errors
    ///
    /// Rejects a malformed request ID, lease, or sandbox.
    pub fn new(
        request_id: &str,
        lease_id: &str,
        sandbox_id: &str,
        operation: MemoryOperation,
    ) -> Result<Self, MemoryError> {
        if !valid_request_id(request_id) {
            return Err(MemoryError::invalid_request());
        }
        let target = LeaseTarget::new(lease_id, sandbox_id)
            .map_err(|_error| MemoryError::invalid_request())?;
        Ok(Self {
            request_id: request_id.to_owned(),
            target,
            operation,
        })
    }

    /// Decodes one request, refusing input over
    /// [`MAX_MEMORY_REQUEST_BYTES`] before parsing it.
    ///
    /// # Errors
    ///
    /// Returns an invalid-request error for oversized or invalid input.
    pub fn from_json(encoded: &[u8]) -> Result<Self, MemoryError> {
        if encoded.len() > MAX_MEMORY_REQUEST_BYTES {
            return Err(MemoryError::invalid_request());
        }
        serde_json::from_slice(encoded).map_err(|_error| MemoryError::invalid_request())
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
    pub const fn operation(&self) -> &MemoryOperation {
        &self.operation
    }
}

impl fmt::Debug for MemoryRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryRequest { redacted: true }")
    }
}

fn valid_request_id(value: &str) -> bool {
    value.strip_prefix(REQUEST_PREFIX).is_some_and(|hex| {
        hex.len() == REQUEST_HEX_BYTES
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

#[derive(Deserialize)]
enum OperationName {
    #[serde(rename = "context_get")]
    Get,
    #[serde(rename = "context_list")]
    List,
    #[serde(rename = "context_set")]
    Set,
}

/// Every field any operation accepts. Unknown fields fail, and a field that
/// belongs to another operation is refused when the operation is built.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestWire {
    request_id: String,
    lease_id: String,
    sandbox_id: String,
    operation: OperationName,
    scope: ContextScope,
    key: Option<String>,
    value: Option<Value>,
    ttl_seconds: Option<u32>,
    expected_version: Option<u64>,
    prefix: Option<String>,
    cursor: Option<String>,
    limit: Option<u32>,
}

impl RequestWire {
    fn operation(self) -> Result<(String, String, String, MemoryOperation), MemoryError> {
        let set_fields =
            self.value.is_some() || self.ttl_seconds.is_some() || self.expected_version.is_some();
        let list_fields = self.prefix.is_some() || self.cursor.is_some() || self.limit.is_some();
        let operation = match self.operation {
            OperationName::Get if !set_fields && !list_fields => {
                MemoryOperation::context_get(&required(self.key)?, self.scope)?
            }
            OperationName::List if !set_fields && self.key.is_none() => {
                MemoryOperation::context_list(
                    self.prefix.as_deref(),
                    self.cursor.as_deref(),
                    self.limit,
                    self.scope,
                )?
            }
            OperationName::Set if !list_fields => MemoryOperation::context_set(
                &required(self.key)?,
                self.value.ok_or_else(MemoryError::invalid_request)?,
                self.ttl_seconds,
                self.expected_version,
                self.scope,
            )?,
            _ => return Err(MemoryError::invalid_request()),
        };
        Ok((self.request_id, self.lease_id, self.sandbox_id, operation))
    }
}

fn required(value: Option<String>) -> Result<String, MemoryError> {
    value.ok_or_else(MemoryError::invalid_request)
}

impl<'de> Deserialize<'de> for MemoryRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let (request_id, lease_id, sandbox_id, operation) = RequestWire::deserialize(deserializer)?
            .operation()
            .map_err(de::Error::custom)?;
        Self::new(&request_id, &lease_id, &sandbox_id, operation).map_err(de::Error::custom)
    }
}
