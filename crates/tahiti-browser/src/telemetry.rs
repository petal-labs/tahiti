use tahiti_telemetry::{
    ObservedAudit, Pseudonymizer, TelemetryCategory, TelemetryError, TelemetryEvent, ToTelemetry,
};

use tahiti_artifacts::ArtifactScope;

use crate::{BrowserAuditDecision, BrowserAuditError, BrowserAuditEvent, BrowserAuditSink};

/// Maps a browser decision into schema v1. Tenant, workspace, profile, and
/// download IDs are never copied; the run and a published download's
/// artifact become keyed references, so the download joins its artifact
/// publication.
impl ToTelemetry for BrowserAuditEvent {
    fn to_telemetry(&self, pseudonyms: &Pseudonymizer) -> Result<TelemetryEvent, TelemetryError> {
        let mut event = TelemetryEvent::new(
            TelemetryCategory::Browser,
            name(self.decision()),
            self.at_unix_ms(),
        )?
        .with_run(pseudonyms, self.run());
        if let Some(artifact) = self.artifact_id() {
            // The same workspace binding the artifact audit records, so the
            // download joins its publication.
            let scope = ArtifactScope::new(self.tenant(), self.workspace())
                .map_err(|_error| TelemetryError::invalid_event())?;
            event = event.with_artifact(pseudonyms, &scope.workspace_binding(), artifact);
        }
        Ok(event)
    }
}

const fn name(decision: BrowserAuditDecision) -> &'static str {
    match decision {
        BrowserAuditDecision::StartAuthorized => "start_authorized",
        BrowserAuditDecision::MetadataAuthorized => "metadata_authorized",
        BrowserAuditDecision::StopAuthorized => "stop_authorized",
        BrowserAuditDecision::SnapshotAuthorized => "snapshot_authorized",
        BrowserAuditDecision::ElementAuthorized => "element_authorized",
        BrowserAuditDecision::NavigateAuthorized => "navigate_authorized",
        BrowserAuditDecision::ClickAuthorized => "click_authorized",
        BrowserAuditDecision::TypeAuthorized => "type_authorized",
        BrowserAuditDecision::SelectAuthorized => "select_authorized",
        BrowserAuditDecision::AutofillAuthorized => "autofill_authorized",
        BrowserAuditDecision::ControlTaken => "control_taken",
        BrowserAuditDecision::ControlRenewed => "control_renewed",
        BrowserAuditDecision::ControlReleased => "control_released",
        BrowserAuditDecision::ControlExpired => "control_expired",
        BrowserAuditDecision::DownloadStarted => "download_started",
        BrowserAuditDecision::DownloadBlocked => "download_blocked",
        BrowserAuditDecision::DownloadQuarantined => "download_quarantined",
        BrowserAuditDecision::DownloadPublished => "download_published",
        BrowserAuditDecision::Denied => "denied",
    }
}

/// Records each decision in the authoritative sink, then emits telemetry.
impl<S: BrowserAuditSink> BrowserAuditSink for ObservedAudit<S> {
    fn record(&self, event: &BrowserAuditEvent) -> Result<(), BrowserAuditError> {
        self.observe(event, |audit| audit.record(event))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tahiti_auth::IdentityBinding;
    use tahiti_telemetry::{
        InMemoryTelemetrySink, MIN_REFERENCE_KEY_BYTES, ObservedAudit, Pseudonymizer,
        ReferenceKind, TelemetryOutcome, TelemetryValue, ToTelemetry,
    };

    use tahiti_artifacts::ArtifactScope;

    use crate::model::SessionOwner;
    use crate::{
        BrowserAuditDecision, BrowserAuditEvent, BrowserAuditSink, MemoryBrowserAuditSink,
    };

    const PROFILE: &str = "profile-private-0001";
    const DOWNLOAD: &str = "download-private-0001";
    const KEY: &[u8] = &[9; MIN_REFERENCE_KEY_BYTES];

    fn artifact() -> String {
        format!("sha256:{}", "ab".repeat(32))
    }

    fn event(decision: BrowserAuditDecision) -> BrowserAuditEvent {
        let authorization = IdentityBinding::new(
            "spiffe://tahiti.test/workload/telemetry",
            "tenant-a",
            "workspace-a",
            "run-a",
        )
        .expect("binding")
        .bind_verified_credential(u64::MAX)
        .expect("credential");
        BrowserAuditEvent::new(
            decision,
            &SessionOwner::from_authorization(&authorization),
            PROFILE,
            1_000,
        )
    }

    #[test]
    fn every_browser_decision_maps_to_a_v1_event() {
        let pseudonyms = Pseudonymizer::new(KEY).expect("key");
        let denials = ["browser.download_blocked", "browser.denied"];
        for (decision, name) in [
            (
                BrowserAuditDecision::StartAuthorized,
                "browser.start_authorized",
            ),
            (
                BrowserAuditDecision::MetadataAuthorized,
                "browser.metadata_authorized",
            ),
            (
                BrowserAuditDecision::StopAuthorized,
                "browser.stop_authorized",
            ),
            (
                BrowserAuditDecision::SnapshotAuthorized,
                "browser.snapshot_authorized",
            ),
            (
                BrowserAuditDecision::ElementAuthorized,
                "browser.element_authorized",
            ),
            (
                BrowserAuditDecision::NavigateAuthorized,
                "browser.navigate_authorized",
            ),
            (
                BrowserAuditDecision::ClickAuthorized,
                "browser.click_authorized",
            ),
            (
                BrowserAuditDecision::TypeAuthorized,
                "browser.type_authorized",
            ),
            (
                BrowserAuditDecision::SelectAuthorized,
                "browser.select_authorized",
            ),
            (
                BrowserAuditDecision::AutofillAuthorized,
                "browser.autofill_authorized",
            ),
            (BrowserAuditDecision::ControlTaken, "browser.control_taken"),
            (
                BrowserAuditDecision::ControlRenewed,
                "browser.control_renewed",
            ),
            (
                BrowserAuditDecision::ControlReleased,
                "browser.control_released",
            ),
            (
                BrowserAuditDecision::ControlExpired,
                "browser.control_expired",
            ),
            (
                BrowserAuditDecision::DownloadStarted,
                "browser.download_started",
            ),
            (
                BrowserAuditDecision::DownloadBlocked,
                "browser.download_blocked",
            ),
            (
                BrowserAuditDecision::DownloadQuarantined,
                "browser.download_quarantined",
            ),
            (
                BrowserAuditDecision::DownloadPublished,
                "browser.download_published",
            ),
            (BrowserAuditDecision::Denied, "browser.denied"),
        ] {
            let telemetry = event(decision).to_telemetry(&pseudonyms).expect("mapped");
            assert_eq!(telemetry.name(), name);
            let outcome = if denials.contains(&name) {
                TelemetryOutcome::Denied
            } else {
                TelemetryOutcome::Success
            };
            assert_eq!(telemetry.outcome(), outcome, "{name}");
            assert!(telemetry.attributes().contains(&(
                "tahiti.run.ref",
                TelemetryValue::String(pseudonyms.reference(ReferenceKind::Run, "", "run-a"))
            )));
        }
    }

    #[test]
    fn a_published_download_correlates_with_its_artifact_and_leaks_nothing() {
        let pseudonyms = Pseudonymizer::new(KEY).expect("key");
        let published = event(BrowserAuditDecision::DownloadPublished)
            .with_download(DOWNLOAD, Some(&artifact()))
            .to_telemetry(&pseudonyms)
            .expect("mapped");
        assert!(
            published.attributes().contains(&(
                "tahiti.artifact.ref",
                TelemetryValue::String(
                    pseudonyms.reference(
                        ReferenceKind::Artifact,
                        &ArtifactScope::new("tenant-a", "workspace-a")
                            .expect("scope")
                            .workspace_binding(),
                        &artifact()
                    )
                )
            ))
        );
        let encoded = serde_json::to_string(&published).expect("encode");
        for raw in [
            "tenant-a",
            "workspace-a",
            "run-a",
            PROFILE,
            DOWNLOAD,
            &artifact(),
            "spiffe",
        ] {
            assert!(!encoded.contains(raw), "{raw} leaked into telemetry");
        }
    }

    #[test]
    fn an_observed_browser_audit_records_before_emitting() {
        let telemetry = Arc::new(InMemoryTelemetrySink::new());
        let observed = ObservedAudit::new(
            MemoryBrowserAuditSink::new(),
            telemetry.clone(),
            Arc::new(Pseudonymizer::new(KEY).expect("key")),
        );
        observed
            .record(&event(BrowserAuditDecision::StartAuthorized))
            .expect("recorded");
        assert_eq!(observed.audit().events().expect("audit").len(), 1);
        assert_eq!(telemetry.events().expect("telemetry").len(), 1);

        // A failing authoritative audit emits nothing.
        observed.audit().fail();
        assert!(
            observed
                .record(&event(BrowserAuditDecision::Denied))
                .is_err()
        );
        assert_eq!(telemetry.events().expect("telemetry").len(), 1);
    }
}
