use crate::AuthError;

pub(crate) fn validate_principal(value: &str) -> Result<(), AuthError> {
    let valid_length = value.len() >= 10 && value.len() <= 256;
    let valid_prefix = value.starts_with("spiffe://");
    let valid_chars = value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b":/._-".contains(&byte));
    if !valid_length || !valid_prefix || !valid_chars {
        return Err(AuthError::configuration());
    }
    Ok(())
}

pub(crate) fn validate_identifier(value: &str) -> Result<(), AuthError> {
    let valid_length = !value.is_empty() && value.len() <= 64;
    let valid_chars = value
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte));
    if !valid_length || !valid_chars {
        return Err(AuthError::configuration());
    }
    Ok(())
}
