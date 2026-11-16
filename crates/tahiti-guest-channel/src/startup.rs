use std::{fmt, io::ErrorKind, path::PathBuf};

use crate::GuestChannelError;

/// Service-account token mounts that would give the guest a control-plane credential.
const SERVICE_ACCOUNT_TOKEN_PATHS: [&str; 2] = [
    "var/run/secrets/kubernetes.io/serviceaccount/token",
    "run/secrets/kubernetes.io/serviceaccount/token",
];

/// Variables that carry cloud or control-plane credentials or metadata endpoints.
const AMBIENT_CREDENTIAL_VARIABLES: [&str; 17] = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "ECS_CONTAINER_METADATA_URI",
    "ECS_CONTAINER_METADATA_URI_V4",
    "AZURE_CLIENT_SECRET",
    "AZURE_FEDERATED_TOKEN_FILE",
    "IDENTITY_ENDPOINT",
    "IDENTITY_HEADER",
    "MSI_ENDPOINT",
    "MSI_SECRET",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GCE_METADATA_HOST",
];

/// Tahiti control-plane configuration must never be injected into a guest.
const RESERVED_PREFIX: &str = "TAHITI_";

/// Process facts checked before the guest helper serves anything.
pub struct StartupEnvironment {
    effective_uid: u32,
    variable_names: Vec<String>,
    filesystem_root: PathBuf,
}

impl StartupEnvironment {
    #[must_use]
    pub fn new(
        effective_uid: u32,
        variable_names: impl IntoIterator<Item = String>,
        filesystem_root: PathBuf,
    ) -> Self {
        Self {
            effective_uid,
            variable_names: variable_names.into_iter().collect(),
            filesystem_root,
        }
    }

    /// Captures the running process's effective user and environment names.
    #[must_use]
    pub fn current() -> Self {
        Self::new(
            rustix::process::geteuid().as_raw(),
            std::env::vars_os().map(|(name, _value)| name.to_string_lossy().into_owned()),
            PathBuf::from("/"),
        )
    }

    /// Refuses root, mounted service-account tokens, and ambient credentials.
    ///
    /// A token path that cannot be inspected is treated as present.
    ///
    /// # Errors
    ///
    /// Returns a sanitized `Privileged` error naming no variable or path.
    pub fn verify_unprivileged(&self) -> Result<(), GuestChannelError> {
        if self.effective_uid == 0 {
            return Err(GuestChannelError::privileged());
        }
        if self.variable_names.iter().any(|name| {
            name.starts_with(RESERVED_PREFIX)
                || AMBIENT_CREDENTIAL_VARIABLES.contains(&name.as_str())
        }) {
            return Err(GuestChannelError::privileged());
        }
        for path in SERVICE_ACCOUNT_TOKEN_PATHS {
            match std::fs::symlink_metadata(self.filesystem_root.join(path)) {
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Ok(_) | Err(_) => return Err(GuestChannelError::privileged()),
            }
        }
        Ok(())
    }
}

impl fmt::Debug for StartupEnvironment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("StartupEnvironment { redacted: true }")
    }
}
