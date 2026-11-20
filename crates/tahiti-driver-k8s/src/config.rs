use tahiti_driver::DriverError;

/// How a sandbox is isolated. ADR-005 accepts exactly two profiles; any
/// other runtime needs a code change and a new ADR, never configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeProfile {
    /// Kata Containers: a separate guest kernel behind a hardware VM
    /// boundary. The only production profile.
    Production,
    /// gVisor, approved by ADR-005 only for credential-free local
    /// development and comparative conformance. Never production.
    LocalDevelopmentGvisor,
}

impl RuntimeProfile {
    /// Returns the Kubernetes `RuntimeClass` the profile schedules onto.
    #[must_use]
    pub const fn runtime_class(self) -> &'static str {
        match self {
            Self::Production => "kata-qemu",
            Self::LocalDevelopmentGvisor => "gvisor",
        }
    }

    /// Returns the containerd handler the `RuntimeClass` must name. A class
    /// with the right name but another handler, such as `runc`, is refused.
    #[must_use]
    pub const fn handler(self) -> &'static str {
        match self {
            Self::Production => "kata-qemu",
            Self::LocalDevelopmentGvisor => "runsc",
        }
    }

    /// Returns the isolation boundary the profile provides.
    #[must_use]
    pub const fn isolation(self) -> &'static str {
        match self {
            Self::Production => "vm",
            Self::LocalDevelopmentGvisor => "user-space-kernel",
        }
    }

    /// Returns the value of the `tahiti.dev/runtime-profile` label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::LocalDevelopmentGvisor => "local-development",
        }
    }

    #[must_use]
    pub const fn is_production(self) -> bool {
        matches!(self, Self::Production)
    }
}

/// The explicit acknowledgement ADR-005 requires before gVisor may be used:
/// the deployment is local, credential-free, and not production.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Adr005LocalDevelopment {
    _acknowledged: (),
}

impl Adr005LocalDevelopment {
    /// Acknowledges that the driver serves only credential-free local
    /// development, under ADR-005, and must never reach production.
    #[must_use]
    pub const fn acknowledge_not_production() -> Self {
        Self { _acknowledged: () }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KubernetesDriverConfig {
    namespace: String,
    profile: RuntimeProfile,
}

impl KubernetesDriverConfig {
    /// Creates production configuration for a single, namespaced Agent
    /// Sandbox API. Production always runs on the `kata-qemu` `RuntimeClass`.
    ///
    /// # Errors
    ///
    /// Returns a sanitized invalid-request error for an invalid namespace.
    pub fn new(namespace: impl Into<String>) -> Result<Self, DriverError> {
        Self::with_profile(namespace.into(), RuntimeProfile::Production)
    }

    /// Creates ADR-005 local development configuration on gVisor. It needs
    /// the typed acknowledgement, so no string or flag can select it.
    ///
    /// # Errors
    ///
    /// Returns a sanitized invalid-request error for an invalid namespace.
    pub fn local_development_gvisor(
        namespace: impl Into<String>,
        _approval: Adr005LocalDevelopment,
    ) -> Result<Self, DriverError> {
        Self::with_profile(namespace.into(), RuntimeProfile::LocalDevelopmentGvisor)
    }

    fn with_profile(namespace: String, profile: RuntimeProfile) -> Result<Self, DriverError> {
        if !is_dns_label(&namespace) {
            return Err(DriverError::invalid_request());
        }
        Ok(Self { namespace, profile })
    }

    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    #[must_use]
    pub const fn runtime_profile(&self) -> RuntimeProfile {
        self.profile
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
