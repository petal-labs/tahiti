use std::{error::Error, fmt};

/// Why a disk backend could not be set up. Every kind is safe to log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiskErrorKind {
    /// The catalog, record key, or a setting is invalid.
    Configuration,
    /// The backend's runtime or Kubernetes client could not start.
    Unavailable,
}

/// A sanitized disk backend setup error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiskError {
    kind: DiskErrorKind,
}

impl DiskError {
    pub(crate) const fn configuration() -> Self {
        Self {
            kind: DiskErrorKind::Configuration,
        }
    }

    pub(crate) const fn unavailable() -> Self {
        Self {
            kind: DiskErrorKind::Unavailable,
        }
    }

    #[must_use]
    pub const fn kind(self) -> DiskErrorKind {
        self.kind
    }
}

impl fmt::Display for DiskError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.kind {
            DiskErrorKind::Configuration => "azure disk backend configuration is invalid",
            DiskErrorKind::Unavailable => "azure disk backend could not start",
        })
    }
}

impl Error for DiskError {}
