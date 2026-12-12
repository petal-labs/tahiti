//! Upstream TLS key-exchange policy and per-destination overrides (#214).
//!
//! Applies [`KeyExchangePolicy`] strictly to the egress proxy's upstream leg
//! (public internet destinations) without relaxing TLS 1.3 or affecting
//! cluster-internal mTLS endpoints.

use tahiti_tls::KeyExchangePolicy;

use crate::{Destination, DestinationHost, InvalidRule, MAX_RULE_PORTS, MAX_RULES};

/// Maximum per-destination upstream TLS overrides one policy holds.
pub const MAX_UPSTREAM_TLS_OVERRIDES: usize = MAX_RULES;

#[derive(Clone, Debug, Eq, PartialEq)]
enum HostPattern {
    Exact(String),
    /// Stored with its leading dot; matches subdomains only, not the apex.
    Suffix(String),
}

impl HostPattern {
    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Exact(exact) => host.eq_ignore_ascii_case(exact),
            Self::Suffix(suffix) => {
                host.len() > suffix.len()
                    && host
                        .get(host.len() - suffix.len()..)
                        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
            }
        }
    }

    /// Specificity rank for deterministic precedence: exact host beats any
    /// suffix, and a longer suffix beats a shorter suffix.
    fn specificity(&self) -> (u8, usize) {
        match self {
            Self::Exact(name) => (2, name.len()),
            Self::Suffix(suffix) => (1, suffix.len()),
        }
    }
}

/// One per-destination key-exchange override for the egress upstream leg.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpstreamTlsOverride {
    pattern: HostPattern,
    ports: Option<Vec<u16>>,
    key_exchange: KeyExchangePolicy,
}

impl UpstreamTlsOverride {
    /// Creates an override matching `pattern` (an exact DNS name or `*.suffix`)
    /// on optional `ports` (`None` matches any port).
    ///
    /// # Errors
    ///
    /// Returns [`InvalidRule`] for invalid host patterns, IP literals, or
    /// empty/zero/oversized port lists.
    pub fn new(
        pattern: &str,
        ports: Option<&[u16]>,
        key_exchange: KeyExchangePolicy,
    ) -> Result<Self, InvalidRule> {
        let (suffix, name) = match pattern.strip_prefix("*.") {
            Some(name) => (true, name),
            None => (false, pattern),
        };
        let parsed = Destination::parse(&format!("{name}:1")).map_err(|_error| InvalidRule)?;
        let DestinationHost::Name(name) = parsed.host() else {
            return Err(InvalidRule);
        };
        let ports = match ports {
            Some(list) => {
                if list.is_empty() || list.len() > MAX_RULE_PORTS || list.contains(&0) {
                    return Err(InvalidRule);
                }
                let mut sorted = list.to_vec();
                sorted.sort_unstable();
                sorted.dedup();
                Some(sorted)
            }
            None => None,
        };
        Ok(Self {
            pattern: if suffix {
                HostPattern::Suffix(format!(".{name}"))
            } else {
                HostPattern::Exact(name.clone())
            },
            ports,
            key_exchange,
        })
    }

    #[must_use]
    pub const fn key_exchange(&self) -> KeyExchangePolicy {
        self.key_exchange
    }

    fn matches(&self, host: &str, port: u16) -> bool {
        self.pattern.matches(host)
            && self
                .ports
                .as_ref()
                .is_none_or(|ports| ports.contains(&port))
    }

    /// Precedence key: `(host_kind, host_len, port_specific)`.
    fn rank(&self) -> (u8, usize, u8) {
        let (kind, len) = self.pattern.specificity();
        let port_specific = u8::from(self.ports.is_some());
        (kind, len, port_specific)
    }

    fn conflicts_with(&self, other: &Self) -> bool {
        if self.pattern != other.pattern {
            return false;
        }
        match (&self.ports, &other.ports) {
            (None, None) => true,
            (Some(a), Some(b)) => a.iter().any(|port| b.contains(port)),
            (Some(_), None) | (None, Some(_)) => false,
        }
    }
}

/// The resolved key-exchange policy for one upstream destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResolvedUpstreamTls {
    pub key_exchange: KeyExchangePolicy,
    pub override_applied: bool,
}

/// Default key-exchange policy and per-destination overrides for the egress
/// proxy's upstream TLS leg.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UpstreamTlsPolicy {
    default_kx: KeyExchangePolicy,
    overrides: Vec<UpstreamTlsOverride>,
}

impl UpstreamTlsPolicy {
    /// Builds a validated upstream TLS policy.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidRule`] when `overrides` exceeds
    /// [`MAX_UPSTREAM_TLS_OVERRIDES`] or contains ambiguous overlapping entries
    /// for the same host pattern and port set.
    pub fn new(
        default_kx: KeyExchangePolicy,
        overrides: Vec<UpstreamTlsOverride>,
    ) -> Result<Self, InvalidRule> {
        if overrides.len() > MAX_UPSTREAM_TLS_OVERRIDES {
            return Err(InvalidRule);
        }
        for (index, entry) in overrides.iter().enumerate() {
            if overrides[index + 1..]
                .iter()
                .any(|other| entry.conflicts_with(other))
            {
                return Err(InvalidRule);
            }
        }
        Ok(Self {
            default_kx,
            overrides,
        })
    }

    #[must_use]
    pub const fn default_kx(&self) -> KeyExchangePolicy {
        self.default_kx
    }

    #[must_use]
    pub fn overrides(&self) -> &[UpstreamTlsOverride] {
        &self.overrides
    }

    /// Resolves the effective key-exchange policy for `(host, port)`.
    ///
    /// Precedence: exact host + port > exact host (any port) > longest
    /// wildcard suffix + port > longest wildcard suffix (any port) > default.
    #[must_use]
    pub fn resolve(&self, host: &str, port: u16) -> ResolvedUpstreamTls {
        let matched = self
            .overrides
            .iter()
            .filter(|entry| entry.matches(host, port))
            .max_by_key(|entry| entry.rank());
        match matched {
            Some(entry) => ResolvedUpstreamTls {
                key_exchange: entry.key_exchange,
                override_applied: true,
            },
            None => ResolvedUpstreamTls {
                key_exchange: self.default_kx,
                override_applied: false,
            },
        }
    }
}

/// Stable lowercase string label for a [`KeyExchangePolicy`] in audit telemetry.
#[must_use]
pub const fn kx_policy_name(policy: KeyExchangePolicy) -> &'static str {
    match policy {
        KeyExchangePolicy::Hybrid => "hybrid",
        KeyExchangePolicy::Classical => "classical",
    }
}
