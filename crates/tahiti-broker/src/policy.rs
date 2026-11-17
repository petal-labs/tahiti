use std::fmt;

use tahiti_auth::AuthorizationContext;

use crate::{
    BrokerActionRequest, BrokerActionScope, BrokerError, BrokerIdentityScope, BrokerSubject,
};

pub const MAX_BROKER_RULES: usize = 256;

#[derive(Clone, Eq, PartialEq)]
pub struct BrokerRule {
    identity: BrokerIdentityScope,
    action: BrokerActionScope,
}

impl BrokerRule {
    #[must_use]
    pub const fn new(identity: BrokerIdentityScope, action: BrokerActionScope) -> Self {
        Self { identity, action }
    }

    fn matches(&self, subject: &BrokerSubject, request: &BrokerActionRequest) -> bool {
        self.identity.matches(subject) && self.action == *request.scope()
    }
}

impl fmt::Debug for BrokerRule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrokerRule { redacted: true }")
    }
}

#[derive(Clone, Default)]
pub struct BrokerPolicy {
    rules: Vec<BrokerRule>,
}

impl BrokerPolicy {
    /// Builds an exact-match allow policy. An empty policy denies all.
    ///
    /// # Errors
    ///
    /// Rejects oversized or duplicate policy rule sets.
    pub fn try_new(rules: impl IntoIterator<Item = BrokerRule>) -> Result<Self, BrokerError> {
        let rules: Vec<_> = rules.into_iter().collect();
        if rules.len() > MAX_BROKER_RULES || has_duplicates(&rules) {
            return Err(BrokerError::configuration());
        }
        Ok(Self { rules })
    }

    pub(crate) fn allows(
        &self,
        authorization: &AuthorizationContext,
        subject: &BrokerSubject,
        request: &BrokerActionRequest,
    ) -> bool {
        authorization.tenant() == subject.tenant()
            && authorization.workspace() == subject.workspace()
            && authorization.run() == subject.run()
            && self.rules.iter().any(|rule| rule.matches(subject, request))
    }
}

fn has_duplicates(rules: &[BrokerRule]) -> bool {
    rules
        .iter()
        .enumerate()
        .any(|(index, rule)| rules[index + 1..].contains(rule))
}

impl fmt::Debug for BrokerPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrokerPolicy { redacted: true }")
    }
}
