use serde::{Serialize, de::DeserializeOwned};

use crate::{ProtocolError, Validate};

pub const MAX_MESSAGE_BYTES: usize = 65_536;

/// Decodes and validates one bounded JSON protocol message.
///
/// # Errors
///
/// Returns a sanitized protocol error when the message is oversized, malformed,
/// incompatible, or violates a stable model limit.
pub fn decode<T>(payload: &[u8]) -> Result<T, ProtocolError>
where
    T: DeserializeOwned + Validate,
{
    if payload.len() > MAX_MESSAGE_BYTES {
        return Err(ProtocolError::message_too_large());
    }

    let value =
        serde_json::from_slice::<T>(payload).map_err(|_error| ProtocolError::invalid_request())?;
    value.validate()?;
    Ok(value)
}

/// Validates and encodes one bounded JSON protocol message.
///
/// # Errors
///
/// Returns a sanitized protocol error when validation or serialization fails,
/// or when the encoded message exceeds the stable size limit.
pub fn encode<T>(value: &T) -> Result<Vec<u8>, ProtocolError>
where
    T: Serialize + Validate,
{
    value.validate()?;
    let encoded = serde_json::to_vec(value).map_err(|_error| ProtocolError::internal())?;
    if encoded.len() > MAX_MESSAGE_BYTES {
        return Err(ProtocolError::message_too_large());
    }
    Ok(encoded)
}
