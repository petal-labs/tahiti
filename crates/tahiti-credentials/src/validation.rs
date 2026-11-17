use crate::CredentialError;

pub const MAX_TENANT_BYTES: usize = 64;
pub const MAX_CONNECTOR_BYTES: usize = 64;
pub const MAX_DISPLAY_NAME_BYTES: usize = 128;

pub(crate) fn validate_tenant(value: &str) -> Result<(), CredentialError> {
    validate_identifier(value, MAX_TENANT_BYTES)
}

pub(crate) fn validate_connector(value: &str) -> Result<(), CredentialError> {
    validate_identifier(value, MAX_CONNECTOR_BYTES)
}

fn validate_identifier(value: &str, maximum: usize) -> Result<(), CredentialError> {
    let valid_length = !value.is_empty() && value.len() <= maximum;
    let valid_chars = value
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte));
    if !valid_length || !valid_chars {
        return Err(CredentialError::invalid_metadata());
    }
    Ok(())
}

pub(crate) fn validate_display_name(value: &str) -> Result<(), CredentialError> {
    let valid_length = !value.is_empty() && value.len() <= MAX_DISPLAY_NAME_BYTES;
    let valid_chars = value.chars().all(|character| !character.is_control());
    let canonical_whitespace = value.trim() == value;
    if !valid_length || !valid_chars || !canonical_whitespace {
        return Err(CredentialError::invalid_metadata());
    }
    Ok(())
}
