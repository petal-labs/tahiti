use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tahiti_broker::BrokerRetrySafety;

use crate::validation::valid_text;
use crate::{MAX_CONTEXT_KEY_BYTES, MAX_CORTEX_REPLY_BYTES, MemoryError, MemoryOperation};

/// The Cortex response contract version the broker understands.
const CORTEX_SCHEMA_VERSION: u32 = 1;
const MAX_CURSOR_BYTES: usize = 512;

/// A memory result for the workload, rebuilt from the reply fields the broker
/// knows. It never names the namespace and never forwards other fields.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum MemoryResult {
    ContextValue {
        key: String,
        exists: bool,
        value: Value,
        version: u64,
    },
    ContextKeys {
        keys: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        next_cursor: Option<String>,
    },
    ContextWritten {
        key: String,
        version: u64,
        previous_version: u64,
    },
}

impl fmt::Debug for MemoryResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryResult { redacted: true }")
    }
}

// Cortex adds fields without bumping `schema_version`, so replies are not
// closed; unknown fields are dropped rather than forwarded.
#[derive(Deserialize)]
struct GetReply {
    schema_version: u32,
    key: String,
    #[serde(default)]
    value: Value,
    version: u64,
    exists: bool,
}

#[derive(Deserialize)]
struct ListReply {
    schema_version: u32,
    keys: Vec<String>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct SetReply {
    schema_version: u32,
    key: String,
    version: u64,
    previous_version: u64,
}

/// Parses and checks one Cortex reply against the operation that asked.
pub(crate) fn parse(
    operation: &MemoryOperation,
    reply: &[u8],
) -> Result<MemoryResult, MemoryError> {
    let rejected = || {
        MemoryError::response_rejected(if operation.is_write() {
            BrokerRetrySafety::Unsafe
        } else {
            BrokerRetrySafety::Safe
        })
    };
    if reply.len() > MAX_CORTEX_REPLY_BYTES {
        return Err(rejected());
    }
    match operation {
        MemoryOperation::ContextGet { key, .. } => {
            let reply: GetReply = serde_json::from_slice(reply).map_err(|_error| rejected())?;
            if reply.schema_version != CORTEX_SCHEMA_VERSION || reply.key != *key {
                return Err(rejected());
            }
            Ok(MemoryResult::ContextValue {
                key: reply.key,
                exists: reply.exists,
                value: if reply.exists {
                    reply.value
                } else {
                    Value::Null
                },
                version: reply.version,
            })
        }
        MemoryOperation::ContextList { prefix, limit, .. } => {
            let reply: ListReply = serde_json::from_slice(reply).map_err(|_error| rejected())?;
            let prefix = prefix.as_deref().unwrap_or_default();
            let valid = reply.schema_version == CORTEX_SCHEMA_VERSION
                && reply.keys.len() <= usize::try_from(*limit).unwrap_or(usize::MAX)
                && reply
                    .keys
                    .iter()
                    .all(|key| valid_text(key, MAX_CONTEXT_KEY_BYTES) && key.starts_with(prefix))
                && reply
                    .next_cursor
                    .as_deref()
                    .is_none_or(|cursor| valid_text(cursor, MAX_CURSOR_BYTES));
            if !valid {
                return Err(rejected());
            }
            Ok(MemoryResult::ContextKeys {
                keys: reply.keys,
                next_cursor: reply.next_cursor,
            })
        }
        MemoryOperation::ContextSet { key, .. } => {
            let reply: SetReply = serde_json::from_slice(reply).map_err(|_error| rejected())?;
            if reply.schema_version != CORTEX_SCHEMA_VERSION
                || reply.key != *key
                || reply.version <= reply.previous_version
            {
                return Err(rejected());
            }
            Ok(MemoryResult::ContextWritten {
                key: reply.key,
                version: reply.version,
                previous_version: reply.previous_version,
            })
        }
    }
}
