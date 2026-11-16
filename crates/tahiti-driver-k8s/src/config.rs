use tahiti_driver::DriverError;

pub(crate) const RUNTIME_CLASS: &str = "kata-qemu";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KubernetesDriverConfig {
    namespace: String,
}

impl KubernetesDriverConfig {
    /// Creates configuration for a single, namespaced Agent Sandbox API.
    ///
    /// The production runtime is fixed to the accepted `kata-qemu` class and
    /// cannot be overridden through configuration.
    ///
    /// # Errors
    ///
    /// Returns a sanitized invalid-request error for an invalid namespace.
    pub fn new(namespace: impl Into<String>) -> Result<Self, DriverError> {
        let namespace = namespace.into();
        if !is_dns_label(&namespace) {
            return Err(DriverError::invalid_request());
        }
        Ok(Self { namespace })
    }

    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }
}

fn is_dns_label(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_lowercase()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}
