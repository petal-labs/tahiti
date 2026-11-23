use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use crate::{Destination, DestinationHost, EgressSubject, Resolver, address::is_public};

/// Most allow rules one policy holds.
pub const MAX_RULES: usize = 256;
/// Most ports one rule allows.
pub const MAX_RULE_PORTS: usize = 16;
/// Most addresses one answer may carry; a larger answer is refused.
pub const MAX_RESOLVED_ADDRESSES: usize = 32;
/// Default bound on one resolution.
pub const DEFAULT_RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_SCOPE_BYTES: usize = 128;

/// Why a destination was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DenyReason {
    /// No allow rule matches the subject, name, and port.
    NotAllowed,
    /// The guest asked for an IP address rather than an allowlisted name.
    IpLiteral,
    /// The answer contained a private, link-local, metadata, or other
    /// non-public address.
    UnsafeAddress,
    /// The name did not resolve in time, or the answer was empty or too large.
    ResolutionFailed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyDecision {
    /// Connect to exactly this address. The policy pins it, so the proxy
    /// never resolves a name again for this request.
    Allow(SocketAddr),
    Deny(DenyReason),
}

/// A decision and the addresses the proxy resolved to reach it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyVerdict {
    decision: PolicyDecision,
    resolved: Vec<IpAddr>,
}

impl PolicyVerdict {
    #[must_use]
    pub const fn allow(address: SocketAddr, resolved: Vec<IpAddr>) -> Self {
        Self {
            decision: PolicyDecision::Allow(address),
            resolved,
        }
    }

    #[must_use]
    pub const fn deny(reason: DenyReason, resolved: Vec<IpAddr>) -> Self {
        Self {
            decision: PolicyDecision::Deny(reason),
            resolved,
        }
    }

    #[must_use]
    pub const fn decision(&self) -> PolicyDecision {
        self.decision
    }

    #[must_use]
    pub fn resolved(&self) -> &[IpAddr] {
        &self.resolved
    }

    pub(crate) fn into_resolved(self) -> Vec<IpAddr> {
        self.resolved
    }
}

pub type PolicyFuture<'a> = Pin<Box<dyn Future<Output = PolicyVerdict> + Send + 'a>>;

/// Decides each request only after its subject has been authenticated and
/// bound to a live lease.
pub trait DestinationPolicy: Send + Sync {
    fn decide<'a>(
        &'a self,
        subject: &'a EgressSubject,
        destination: &'a Destination,
    ) -> PolicyFuture<'a>;
}

/// The default policy: every destination is denied.
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAll;

impl DestinationPolicy for DenyAll {
    fn decide<'a>(
        &'a self,
        _subject: &'a EgressSubject,
        _destination: &'a Destination,
    ) -> PolicyFuture<'a> {
        Box::pin(async { PolicyVerdict::deny(DenyReason::NotAllowed, Vec::new()) })
    }
}

/// An allow rule or policy that failed validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidRule;

#[derive(Clone, Debug, Eq, PartialEq)]
enum HostPattern {
    Exact(String),
    /// Stored with its leading dot; matches subdomains only, not the apex.
    Suffix(String),
}

/// One allowlisted destination: an exact host or `*.suffix`, explicit
/// ports, and optionally a tenant, a tenant and workspace, or a tenant,
/// workspace, and run scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AllowRule {
    pattern: HostPattern,
    ports: Vec<u16>,
    tenant: Option<String>,
    workspace: Option<String>,
    run: Option<String>,
}

impl AllowRule {
    /// Creates a rule for every tenant and workspace.
    ///
    /// # Errors
    ///
    /// Rejects patterns that are not a valid multi-label DNS name (optionally
    /// prefixed with `*.`), IP-like names, and port lists that are empty,
    /// contain 0, or exceed [`MAX_RULE_PORTS`].
    pub fn new(pattern: &str, ports: &[u16]) -> Result<Self, InvalidRule> {
        let (suffix, name) = match pattern.strip_prefix("*.") {
            Some(name) => (true, name),
            None => (false, pattern),
        };
        let parsed = Destination::parse(&format!("{name}:1")).map_err(|_error| InvalidRule)?;
        let DestinationHost::Name(name) = parsed.host() else {
            return Err(InvalidRule);
        };
        if ports.is_empty() || ports.len() > MAX_RULE_PORTS || ports.contains(&0) {
            return Err(InvalidRule);
        }
        Ok(Self {
            pattern: if suffix {
                HostPattern::Suffix(format!(".{name}"))
            } else {
                HostPattern::Exact(name.clone())
            },
            ports: ports.to_vec(),
            tenant: None,
            workspace: None,
            run: None,
        })
    }

    /// Restricts the rule to one tenant.
    ///
    /// # Errors
    ///
    /// Rejects an empty or oversized tenant.
    pub fn for_tenant(mut self, tenant: &str) -> Result<Self, InvalidRule> {
        self.tenant = Some(scope(tenant)?);
        Ok(self)
    }

    /// Restricts the rule to one workspace of one tenant.
    ///
    /// # Errors
    ///
    /// Rejects an empty or oversized tenant or workspace.
    pub fn for_workspace(mut self, tenant: &str, workspace: &str) -> Result<Self, InvalidRule> {
        self.tenant = Some(scope(tenant)?);
        self.workspace = Some(scope(workspace)?);
        Ok(self)
    }

    /// Restricts the rule to one run of one workspace, the scope of one
    /// workload identity binding (ADR-059).
    ///
    /// # Errors
    ///
    /// Rejects an empty or oversized tenant, workspace, or run.
    pub fn for_run(
        mut self,
        tenant: &str,
        workspace: &str,
        run: &str,
    ) -> Result<Self, InvalidRule> {
        self.tenant = Some(scope(tenant)?);
        self.workspace = Some(scope(workspace)?);
        self.run = Some(scope(run)?);
        Ok(self)
    }

    fn matches(&self, subject: &EgressSubject, name: &str, port: u16) -> bool {
        let host = match &self.pattern {
            HostPattern::Exact(exact) => exact == name,
            HostPattern::Suffix(suffix) => name.ends_with(suffix.as_str()),
        };
        host && self.ports.contains(&port)
            && self
                .tenant
                .as_deref()
                .is_none_or(|tenant| tenant == subject.tenant())
            && self
                .workspace
                .as_deref()
                .is_none_or(|workspace| workspace == subject.workspace())
            && self.run.as_deref().is_none_or(|run| run == subject.run())
    }
}

fn scope(value: &str) -> Result<String, InvalidRule> {
    if value.is_empty() || value.len() > MAX_SCOPE_BYTES {
        return Err(InvalidRule);
    }
    Ok(value.to_owned())
}

/// Authorizes names against allow rules, resolves them on the proxy, and
/// pins the first address of an all-public answer (ADR-020).
pub struct ResolvingPolicy {
    rules: Vec<AllowRule>,
    resolver: Arc<dyn Resolver>,
    timeout: Duration,
}

impl ResolvingPolicy {
    /// # Errors
    ///
    /// Rejects more than [`MAX_RULES`] rules.
    pub fn new(rules: Vec<AllowRule>, resolver: Arc<dyn Resolver>) -> Result<Self, InvalidRule> {
        if rules.len() > MAX_RULES {
            return Err(InvalidRule);
        }
        Ok(Self {
            rules,
            resolver,
            timeout: DEFAULT_RESOLVE_TIMEOUT,
        })
    }

    /// Replaces the bound on one resolution.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    async fn verdict(&self, subject: &EgressSubject, destination: &Destination) -> PolicyVerdict {
        // Literal addresses are never allowlisted: only names are.
        let DestinationHost::Name(name) = destination.host() else {
            return PolicyVerdict::deny(DenyReason::IpLiteral, Vec::new());
        };
        let port = destination.port();
        // Unauthorized names are refused before any lookup, so the proxy
        // cannot be used to query arbitrary names.
        if !self
            .rules
            .iter()
            .any(|rule| rule.matches(subject, name, port))
        {
            return PolicyVerdict::deny(DenyReason::NotAllowed, Vec::new());
        }
        let Ok(Ok(resolved)) =
            tokio::time::timeout(self.timeout, self.resolver.resolve(name)).await
        else {
            return PolicyVerdict::deny(DenyReason::ResolutionFailed, Vec::new());
        };
        if resolved.len() > MAX_RESOLVED_ADDRESSES {
            return PolicyVerdict::deny(DenyReason::ResolutionFailed, Vec::new());
        }
        let Some(first) = resolved.first().copied() else {
            return PolicyVerdict::deny(DenyReason::ResolutionFailed, resolved);
        };
        // One unsafe address denies the whole answer, so mixing records
        // cannot rebind an allowed name to an internal address.
        if !resolved.iter().copied().all(is_public) {
            return PolicyVerdict::deny(DenyReason::UnsafeAddress, resolved);
        }
        PolicyVerdict::allow(SocketAddr::new(first, port), resolved)
    }
}

impl DestinationPolicy for ResolvingPolicy {
    fn decide<'a>(
        &'a self,
        subject: &'a EgressSubject,
        destination: &'a Destination,
    ) -> PolicyFuture<'a> {
        Box::pin(self.verdict(subject, destination))
    }
}
