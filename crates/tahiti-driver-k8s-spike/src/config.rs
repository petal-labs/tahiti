use std::collections::HashSet;

use serde::Deserialize;

use crate::DriverError;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConformanceConfig {
    pub schema_version: u16,
    pub namespace: String,
    pub runtime_classes: Vec<String>,
    pub iterations: u16,
    pub density: u16,
    pub timeout_seconds: u16,
    pub hello_image: String,
    pub browser_image: String,
}

impl ConformanceConfig {
    pub(crate) fn validate(&self) -> Result<(), DriverError> {
        let runtimes: HashSet<_> = self.runtime_classes.iter().collect();
        let valid = self.schema_version == 1
            && valid_dns_label(&self.namespace)
            && !self.runtime_classes.is_empty()
            && self.runtime_classes.len() <= 8
            && runtimes.len() == self.runtime_classes.len()
            && self
                .runtime_classes
                .iter()
                .all(|name| valid_dns_label(name))
            && (1..=20).contains(&self.iterations)
            && (1..=20).contains(&self.density)
            && (10..=900).contains(&self.timeout_seconds)
            && digest_pinned(&self.hello_image)
            && digest_pinned(&self.browser_image);
        if valid {
            Ok(())
        } else {
            Err(DriverError::invalid_config())
        }
    }

    /// Verifies that every declared `RuntimeClass` exists before provisioning.
    ///
    /// # Errors
    /// Returns a sanitized validation or unsupported-runtime error.
    pub fn validate_supported(&self, available: &[String]) -> Result<(), DriverError> {
        self.validate()?;
        if self
            .runtime_classes
            .iter()
            .all(|runtime| available.contains(runtime))
        {
            Ok(())
        } else {
            Err(DriverError::unsupported_runtime())
        }
    }
}

fn valid_dns_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && value.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && value
            .as_bytes()
            .last()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

fn digest_pinned(value: &str) -> bool {
    let Some((_name, digest)) = value.rsplit_once("@sha256:") else {
        return false;
    };
    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
}
