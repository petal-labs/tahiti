use std::fmt;

const MAX_CODE_BYTES: usize = 64;

/// A boundary's refusal, reduced to a bounded `snake_case` code. It never
/// carries a message, identifier, or payload, so it is safe in evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Denial(String);

impl Denial {
    #[must_use]
    pub fn new(code: &'static str) -> Self {
        Self::from_name(code)
    }

    /// Derives the code from an error-code enum's variant name, such as
    /// `NotFound` to `not_found`. Pass only data-free code enums.
    #[must_use]
    pub fn from_code(code: impl fmt::Debug) -> Self {
        Self::from_name(&format!("{code:?}"))
    }

    fn from_name(name: &str) -> Self {
        let mut code = String::new();
        for character in name.chars() {
            if code.len() >= MAX_CODE_BYTES {
                break;
            }
            if character.is_ascii_uppercase() {
                if !code.is_empty() && !code.ends_with('_') {
                    code.push('_');
                }
                code.push(character.to_ascii_lowercase());
            } else if character.is_ascii_lowercase() || character.is_ascii_digit() {
                code.push(character);
            } else if !code.is_empty() && !code.ends_with('_') {
                code.push('_');
            }
        }
        let code = code.trim_end_matches('_');
        if code.is_empty() {
            Self("unknown".to_owned())
        } else {
            Self(code.to_owned())
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::Denial;

    #[derive(Debug)]
    enum Code {
        NotFound,
        Deny(Reason),
    }

    #[derive(Debug)]
    enum Reason {
        IpLiteral,
    }

    #[test]
    fn codes_are_bounded_snake_case() {
        assert_eq!(Denial::from_code(Code::NotFound).as_str(), "not_found");
        assert_eq!(
            Denial::from_code(Code::Deny(Reason::IpLiteral)).as_str(),
            "deny_ip_literal"
        );
        assert_eq!(
            Denial::new("audit_unavailable").as_str(),
            "audit_unavailable"
        );
        assert_eq!(Denial::new("").as_str(), "unknown");
        assert_eq!(Denial::new("@@").as_str(), "unknown");
        assert!(Denial::from_name(&"A".repeat(200)).as_str().len() <= super::MAX_CODE_BYTES + 1);
    }
}
