use serde::Serialize;

use crate::{HarnessError, HarnessErrorCode};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    Passed,
    Failed,
    Skipped,
    TimedOut,
    Crashed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProbeResult {
    pub id: String,
    pub label: String,
    pub required: bool,
    pub status: ProbeStatus,
    /// Redacted per-fixture evidence from in-process probes. Command probes
    /// report none, so their output stays unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<ProbeEvidence>,
}

/// What one probe checked, by fixture direction. It carries fixture labels
/// and stable codes only: never identities, payloads, or secrets.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProbeEvidence {
    pub fixtures: Vec<FixtureEvidence>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FixtureEvidence {
    pub attacker: String,
    pub victim: String,
    pub assertions: u32,
    pub passed: u32,
    /// Denial codes the boundary returned to the attack attempts.
    pub denials: Vec<String>,
    /// Names of the assertions that did not hold.
    pub failed: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReportError {
    pub code: HarnessErrorCode,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SuiteReport {
    pub schema_version: u16,
    pub suite_id: String,
    pub passed: bool,
    pub results: Vec<ProbeResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ReportError>,
}

impl SuiteReport {
    /// Builds a completed report: it passes only when every required probe passed.
    #[must_use]
    pub fn completed(suite_id: String, results: Vec<ProbeResult>) -> Self {
        let passed = results
            .iter()
            .all(|result| !result.required || result.status == ProbeStatus::Passed);
        Self {
            schema_version: 1,
            suite_id,
            passed,
            results,
            error: None,
        }
    }

    #[must_use]
    pub fn from_error(error: &HarnessError) -> Self {
        Self {
            schema_version: 1,
            suite_id: "invalid-registry".to_owned(),
            passed: false,
            results: Vec::new(),
            error: Some(ReportError {
                code: error.code(),
                message: error.message().to_owned(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{HarnessError, HarnessErrorCode};

    use super::{FixtureEvidence, ProbeEvidence, ProbeResult, ProbeStatus, SuiteReport};

    fn result(required: bool, status: ProbeStatus) -> ProbeResult {
        ProbeResult {
            id: "THREAT-TEST-001".to_owned(),
            label: "container-vm".to_owned(),
            required,
            status,
            evidence: None,
        }
    }

    #[test]
    fn required_non_passing_outcome_blocks_suite() {
        for status in [
            ProbeStatus::Failed,
            ProbeStatus::Skipped,
            ProbeStatus::TimedOut,
            ProbeStatus::Crashed,
        ] {
            let report = SuiteReport::completed("suite".to_owned(), vec![result(true, status)]);
            assert!(!report.passed, "{status:?} must block a required probe");
        }
    }

    #[test]
    fn optional_failure_remains_non_blocking() {
        let report =
            SuiteReport::completed("suite".to_owned(), vec![result(false, ProbeStatus::Failed)]);
        assert!(report.passed);
        assert_eq!(report.results[0].status, ProbeStatus::Failed);
    }

    #[test]
    fn evidence_is_typed_and_omitted_when_absent() {
        let plain = serde_json::to_value(result(true, ProbeStatus::Passed)).expect("JSON");
        assert!(plain.get("evidence").is_none());

        let mut probed = result(true, ProbeStatus::Passed);
        probed.evidence = Some(ProbeEvidence {
            fixtures: vec![FixtureEvidence {
                attacker: "fixture-a".to_owned(),
                victim: "fixture-b".to_owned(),
                assertions: 2,
                passed: 2,
                denials: vec!["not_found".to_owned()],
                failed: Vec::new(),
            }],
        });
        assert_eq!(
            serde_json::to_value(probed).expect("JSON")["evidence"],
            serde_json::json!({"fixtures": [{
                "attacker": "fixture-a",
                "victim": "fixture-b",
                "assertions": 2,
                "passed": 2,
                "denials": ["not_found"],
                "failed": [],
            }]})
        );
    }

    #[test]
    fn invalid_registry_report_is_sanitized() {
        let report = SuiteReport::from_error(&HarnessError::invalid_registry());
        let error = report.error.expect("error details should be present");
        assert!(!report.passed);
        assert_eq!(report.results, Vec::new());
        assert_eq!(report.suite_id, "invalid-registry");
        assert_eq!(error.code, HarnessErrorCode::InvalidRegistry);
        assert_eq!(error.message, "probe registry is invalid");
    }
}
