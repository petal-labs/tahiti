use tahiti_threat_harness::FixtureEvidence;

use crate::{Denial, TenantFixture};

/// Bounds the codes and names one fixture run may report.
const MAX_RECORDED: usize = 64;

/// The assertions one attacker made against one victim.
#[derive(Debug)]
pub struct Trial {
    attacker: &'static str,
    victim: &'static str,
    assertions: u32,
    passed: u32,
    denials: Vec<String>,
    failed: Vec<String>,
}

impl Trial {
    #[must_use]
    pub fn new(attacker: &TenantFixture, victim: &TenantFixture) -> Self {
        Self {
            attacker: attacker.label,
            victim: victim.label,
            assertions: 0,
            passed: 0,
            denials: Vec::new(),
            failed: Vec::new(),
        }
    }

    /// Records one named assertion and returns whether it held.
    pub fn check(&mut self, assertion: &'static str, holds: bool) -> bool {
        self.assertions = self.assertions.saturating_add(1);
        if holds {
            self.passed = self.passed.saturating_add(1);
        } else if self.failed.len() < MAX_RECORDED {
            self.failed.push(assertion.to_owned());
        }
        holds
    }

    /// Asserts that the boundary refused, and returns its denial code.
    pub fn denied<T>(
        &mut self,
        assertion: &'static str,
        result: Result<T, Denial>,
    ) -> Option<Denial> {
        match result {
            Ok(_allowed) => {
                self.check(assertion, false);
                None
            }
            Err(denial) => {
                self.check(assertion, true);
                if self.denials.len() < MAX_RECORDED
                    && !self.denials.iter().any(|code| code == denial.as_str())
                {
                    self.denials.push(denial.as_str().to_owned());
                }
                Some(denial)
            }
        }
    }

    /// Asserts that the boundary allowed a legitimate operation.
    pub fn allowed<T>(&mut self, assertion: &'static str, result: Result<T, Denial>) -> Option<T> {
        let value = result.ok();
        self.check(assertion, value.is_some());
        value
    }

    #[must_use]
    pub fn finish(self) -> FixtureEvidence {
        FixtureEvidence {
            attacker: self.attacker.to_owned(),
            victim: self.victim.to_owned(),
            assertions: self.assertions,
            passed: self.passed,
            denials: self.denials,
            failed: self.failed,
        }
    }
}
