use tahiti_telemetry::{
    ObservedAudit, Pseudonymizer, TelemetryCategory, TelemetryError, TelemetryEvent, ToTelemetry,
};

use crate::{ArtifactAuditDecision, ArtifactAuditError, ArtifactAuditEvent, ArtifactAuditSink};

/// Maps an artifact decision into schema v1. The workspace binding and
/// receipt are never copied; the checksum-addressed artifact becomes a keyed
/// reference, which joins the browser download that produced it.
impl ToTelemetry for ArtifactAuditEvent {
    fn to_telemetry(&self, pseudonyms: &Pseudonymizer) -> Result<TelemetryEvent, TelemetryError> {
        let name = match self.decision() {
            ArtifactAuditDecision::PublishAuthorized => "published",
            ArtifactAuditDecision::Denied => "denied",
        };
        Ok(
            TelemetryEvent::new(TelemetryCategory::Artifact, name, self.at_unix_ms())?
                .with_artifact(pseudonyms, self.workspace_binding(), self.artifact_id()),
        )
    }
}

/// Records each decision in the authoritative sink, then emits telemetry.
impl<S: ArtifactAuditSink> ArtifactAuditSink for ObservedAudit<S> {
    fn record(&self, event: &ArtifactAuditEvent) -> Result<(), ArtifactAuditError> {
        self.observe(event, |audit| audit.record(event))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tahiti_telemetry::{
        InMemoryTelemetrySink, MIN_REFERENCE_KEY_BYTES, ObservedAudit, Pseudonymizer,
        ReferenceKind, TelemetryOutcome, TelemetryValue, ToTelemetry,
    };

    use crate::{
        ArtifactAuditDecision, ArtifactAuditEvent, ArtifactAuditSink, MemoryArtifactAuditSink,
    };

    const BINDING: &str = "workspace-binding-private";
    const RECEIPT: &str = "receipt-private-0001";
    const KEY: &[u8] = &[9; MIN_REFERENCE_KEY_BYTES];

    fn artifact() -> String {
        format!("sha256:{}", "ab".repeat(32))
    }

    fn event(decision: ArtifactAuditDecision) -> ArtifactAuditEvent {
        ArtifactAuditEvent::new(decision, BINDING.to_owned(), &artifact(), RECEIPT, 1_000)
    }

    #[test]
    fn artifact_decisions_map_to_redacted_correlated_telemetry() {
        let pseudonyms = Pseudonymizer::new(KEY).expect("key");
        for (decision, name, outcome) in [
            (
                ArtifactAuditDecision::PublishAuthorized,
                "artifact.published",
                TelemetryOutcome::Success,
            ),
            (
                ArtifactAuditDecision::Denied,
                "artifact.denied",
                TelemetryOutcome::Denied,
            ),
        ] {
            let telemetry = event(decision).to_telemetry(&pseudonyms).expect("mapped");
            assert_eq!(telemetry.name(), name);
            assert_eq!(telemetry.outcome(), outcome);
            assert!(telemetry.attributes().contains(&(
                "tahiti.artifact.ref",
                TelemetryValue::String(pseudonyms.reference(
                    ReferenceKind::Artifact,
                    BINDING,
                    &artifact()
                ))
            )));
            let encoded = serde_json::to_string(&telemetry).expect("encode");
            for raw in [BINDING, RECEIPT, &artifact()] {
                assert!(!encoded.contains(raw), "{raw} leaked into telemetry");
            }
        }
    }

    #[test]
    fn artifact_references_use_the_shared_workspace_scope() {
        // The cross-language vectors scope the artifact reference by this
        // binding; the browser download mapping derives the same one.
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../protocol/fixtures/telemetry/references-v1.json"
        ))
        .expect("fixture");
        let vector = fixture["vectors"]
            .as_array()
            .expect("vectors")
            .iter()
            .find(|vector| vector["kind"] == "artifact")
            .expect("artifact vector");
        assert_eq!(
            vector["scope"],
            crate::ArtifactScope::new("tenant-a", "workspace-a")
                .expect("scope")
                .workspace_binding()
        );
    }

    #[test]
    fn an_observed_artifact_audit_records_before_emitting() {
        let telemetry = Arc::new(InMemoryTelemetrySink::new());
        let observed = ObservedAudit::new(
            MemoryArtifactAuditSink::new(),
            telemetry.clone(),
            Arc::new(Pseudonymizer::new(KEY).expect("key")),
        );
        observed
            .record(&event(ArtifactAuditDecision::PublishAuthorized))
            .expect("recorded");
        assert_eq!(observed.audit().events().expect("audit").len(), 1);
        assert_eq!(telemetry.events().expect("telemetry").len(), 1);
    }
}
