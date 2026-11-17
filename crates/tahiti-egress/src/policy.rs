use std::net::SocketAddr;

use crate::{Destination, EgressSubject};

/// What the proxy does with an authenticated request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyDecision {
    /// Connect to exactly this address. The policy pins the address, so the
    /// proxy never resolves a name on its own.
    Allow(SocketAddr),
    Deny,
}

/// Decides each request only after its subject has been authenticated and
/// bound to a live lease.
pub trait DestinationPolicy: Send + Sync {
    fn decide(&self, subject: &EgressSubject, destination: &Destination) -> PolicyDecision;
}

/// The default policy: every destination is denied.
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAll;

impl DestinationPolicy for DenyAll {
    fn decide(&self, _subject: &EgressSubject, _destination: &Destination) -> PolicyDecision {
        PolicyDecision::Deny
    }
}
