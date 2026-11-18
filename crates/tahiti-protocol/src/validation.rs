use std::collections::HashSet;

use crate::ProtocolError;

pub trait Validate {
    /// Checks stable semantic limits after structural deserialization.
    ///
    /// # Errors
    ///
    /// Returns a sanitized protocol error when the value violates its schema.
    fn validate(&self) -> Result<(), ProtocolError>;
}

/// Accepts a protocol identifier: 1 to 64 lowercase letters, digits, `_`,
/// or `-`.
///
/// # Errors
///
/// Returns an invalid-request error for any other value.
pub fn validate_identifier(value: &str) -> Result<(), ProtocolError> {
    let valid_length = !value.is_empty() && value.len() <= 64;
    let valid_chars = value
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_-".contains(&byte));
    if !valid_length || !valid_chars {
        return Err(ProtocolError::invalid_request());
    }
    Ok(())
}

pub(crate) fn validate_image(value: &str) -> Result<(), ProtocolError> {
    if value.is_empty() || value.len() > 512 || value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(ProtocolError::invalid_request());
    }
    Ok(())
}

pub(crate) fn validate_argv(argv: &[String]) -> Result<(), ProtocolError> {
    if argv.is_empty() || argv.len() > 128 {
        return Err(ProtocolError::invalid_request());
    }
    if argv
        .iter()
        .any(|argument| argument.len() > 4_096 || argument.contains('\0'))
    {
        return Err(ProtocolError::invalid_request());
    }
    Ok(())
}

/// Accepts only a relative path of normal components; confinement to the
/// workspace is enforced where the path is resolved.
pub(crate) fn validate_workspace_path(path: &str) -> Result<(), ProtocolError> {
    let valid = !path.is_empty()
        && path.len() <= 1_024
        && !path.contains('\0')
        && path.split('/').all(is_entry_name);
    if !valid {
        return Err(ProtocolError::invalid_request());
    }
    Ok(())
}

/// A single directory entry name: non-empty, at most 255 bytes, and neither
/// `.`, `..`, nor containing `/` or NUL.
pub(crate) fn is_entry_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.contains(['/', '\0'])
}

/// Exactly 64 lowercase hexadecimal digits.
pub(crate) fn validate_sha256(value: &str) -> Result<(), ProtocolError> {
    let valid = value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !valid {
        return Err(ProtocolError::invalid_request());
    }
    Ok(())
}

pub(crate) fn validate_scopes(scopes: &[String]) -> Result<(), ProtocolError> {
    if scopes.len() > 32 {
        return Err(ProtocolError::invalid_request());
    }
    let mut unique = HashSet::with_capacity(scopes.len());
    for scope in scopes {
        if !validate_scope(scope) || !unique.insert(scope) {
            return Err(ProtocolError::invalid_request());
        }
    }
    Ok(())
}

fn validate_scope(scope: &str) -> bool {
    if scope.is_empty() || scope.len() > 64 {
        return false;
    }
    let mut previous_was_separator = true;
    for byte in scope.bytes() {
        let is_separator = b"._:-".contains(&byte);
        let is_value = byte.is_ascii_lowercase() || byte.is_ascii_digit();
        if !is_value && !is_separator || is_separator && previous_was_separator {
            return false;
        }
        previous_was_separator = is_separator;
    }
    !previous_was_separator && scope.as_bytes()[0].is_ascii_lowercase()
}
