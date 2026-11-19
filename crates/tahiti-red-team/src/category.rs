/// The threat area a probe attacks.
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

    pub(crate) fn from_label(label: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|category| category.label() == label)
    }
}
