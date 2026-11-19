use std::fmt;

/// The area a suite's probes are grouped by: a registry names it by label,
/// and the runner requires every probe's area to match its registry entry.
pub trait SuiteArea: Copy + Eq + fmt::Debug + Send + Sync + 'static {
    /// The registry and report label.
    fn label(self) -> &'static str;

    /// The area a registry label names, if any.
    fn from_label(label: &str) -> Option<Self>;
}

/// The threat area a red-team probe attacks.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Category {
    Filesystem,
    Network,
    Ssrf,
    Credentials,
    Browser,
    Leases,
    Audit,
    Runtime,
    Node,
}

impl Category {
    /// Every threat area the suite must cover.
    pub const ALL: [Self; 9] = [
        Self::Filesystem,
        Self::Network,
        Self::Ssrf,
        Self::Credentials,
        Self::Browser,
        Self::Leases,
        Self::Audit,
        Self::Runtime,
        Self::Node,
    ];

    /// The registry and report label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
            Self::Network => "network",
            Self::Ssrf => "ssrf",
            Self::Credentials => "credentials",
            Self::Browser => "browser",
            Self::Leases => "leases",
            Self::Audit => "audit",
            Self::Runtime => "runtime",
            Self::Node => "node",
        }
    }
}

impl SuiteArea for Category {
    fn label(self) -> &'static str {
        Self::label(self)
    }

    fn from_label(label: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|category| category.label() == label)
    }
}
