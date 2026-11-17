use std::net::IpAddr;

use crate::BrokerError;

pub const MAX_IDENTIFIER_BYTES: usize = 64;
pub const MAX_ACTION_BYTES: usize = 64;
pub const MAX_RESOURCE_BYTES: usize = 256;
pub const MAX_DESTINATION_BYTES: usize = 256;
const REQUEST_PREFIX: &str = "req_";
const REQUEST_HEX_BYTES: usize = 32;
pub const OPAQUE_REQUEST_ID_BYTES: usize = REQUEST_PREFIX.len() + REQUEST_HEX_BYTES;

pub(crate) fn validate_request_id(value: &str) -> Result<(), BrokerError> {
    let payload = value.strip_prefix(REQUEST_PREFIX);
    let valid = value.len() == OPAQUE_REQUEST_ID_BYTES
        && payload.is_some_and(|hex| {
            hex.len() == REQUEST_HEX_BYTES
                && hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
    valid.then_some(()).ok_or_else(BrokerError::invalid_request)
}

pub(crate) fn validate_identifier(value: &str) -> Result<(), BrokerError> {
    let valid_length = !value.is_empty() && value.len() <= MAX_IDENTIFIER_BYTES;
    let valid_chars = value
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte));
    (valid_length && valid_chars)
        .then_some(())
        .ok_or_else(BrokerError::invalid_request)
}

pub(crate) fn validate_action(value: &str) -> Result<(), BrokerError> {
    if value.len() > MAX_ACTION_BYTES {
        return Err(BrokerError::invalid_request());
    }
    validate_identifier(value)
}

pub(crate) fn validate_resource(value: &str) -> Result<(), BrokerError> {
    let valid_length = !value.is_empty() && value.len() <= MAX_RESOURCE_BYTES;
    let valid_chars = value
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b":/._-".contains(&byte));
    let valid_structure = !value.starts_with('/')
        && !value.ends_with('/')
        && !value.contains("//")
        && !value
            .split('/')
            .any(|component| matches!(component, "." | ".."));
    (valid_length && valid_chars && valid_structure)
        .then_some(())
        .ok_or_else(BrokerError::invalid_request)
}

pub(crate) fn normalize_destination(value: &str) -> Result<String, BrokerError> {
    if value.len() > MAX_DESTINATION_BYTES || !value.starts_with("https://") {
        return Err(BrokerError::invalid_request());
    }
    let authority = value
        .strip_prefix("https://")
        .and_then(|rest| rest.strip_suffix('/').or(Some(rest)))
        .ok_or_else(BrokerError::invalid_request)?;
    if authority.is_empty()
        || authority
            .bytes()
            .any(|byte| b"/@?#\\%".contains(&byte) || byte.is_ascii_whitespace())
    {
        return Err(BrokerError::invalid_request());
    }
    let (host, port) = split_authority(authority)?;
    validate_host(host)?;
    Ok(match port {
        None | Some(443) => format!("https://{host}"),
        Some(port) => format!("https://{host}:{port}"),
    })
}

fn split_authority(authority: &str) -> Result<(&str, Option<u16>), BrokerError> {
    let Some((host, raw_port)) = authority.rsplit_once(':') else {
        return Ok((authority, None));
    };
    if host.contains(':')
        || raw_port.is_empty()
        || !raw_port.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(BrokerError::invalid_request());
    }
    let port = raw_port
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(BrokerError::invalid_request)?;
    Ok((host, Some(port)))
}

fn validate_host(host: &str) -> Result<(), BrokerError> {
    let valid_length = host.len() >= 3 && host.len() <= 253;
    let labels: Vec<_> = host.split('.').collect();
    let valid_labels = labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        });
    let not_ip = host.parse::<IpAddr>().is_err();
    (valid_length && valid_labels && not_ip)
        .then_some(())
        .ok_or_else(BrokerError::invalid_request)
}
