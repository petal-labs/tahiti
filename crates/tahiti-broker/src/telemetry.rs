use tahiti_telemetry::{
    ObservedAudit, Pseudonymizer, TelemetryCategory, TelemetryError, TelemetryEvent, ToTelemetry,
};

use crate::{
    AuditError, BrokerAuditDecision, BrokerAuditEvent, BrokerAuditSink, BrokerDenialReason,
};

/// Maps a broker decision into schema v1. Tenant, workspace, lease,
/// credential, resource, and destination are never copied; run, sandbox, and
/// request become keyed references.
impl ToTelemetry for BrokerAuditEvent {
    fn to_telemetry(&self, pseudonyms: &Pseudonymizer) -> Result<TelemetryEvent, TelemetryError> {
        let name = match self.decision() {
            BrokerAuditDecision::Allowed => "allowed",
            BrokerAuditDecision::Denied => "denied",
        };
        let mut event = TelemetryEvent::new(TelemetryCategory::Broker, name, self.at_unix_ms())?
            .with_run(pseudonyms, self.subject().run())
            .with_sandbox(
                pseudonyms,
                self.subject().run(),
                self.subject().sandbox_id(),
            )
            .with_request(pseudonyms, self.subject().run(), self.request_id())
            .with_action(self.action())?
            .with_connector(self.connector())?;
        if let Some(reason) = self.denial_reason() {
            event = event.with_reason(reason_code(reason))?;
        }
        Ok(event)
    }
}

const fn reason_code(reason: BrokerDenialReason) -> &'static str {
    match reason {
        BrokerDenialReason::ExpiredIdentity => "expired_identity",
        BrokerDenialReason::InactiveLease => "inactive_lease",
        BrokerDenialReason::LeaseUnavailable => "lease_unavailable",
        BrokerDenialReason::CredentialUnavailable => "credential_unavailable",
        BrokerDenialReason::ConnectorMismatch => "connector_mismatch",
        BrokerDenialReason::PolicyUnavailable => "policy_unavailable",
        BrokerDenialReason::Scope => "scope",
    }
}

/// Records each decision in the authoritative sink, then emits telemetry.
impl<S: BrokerAuditSink> BrokerAuditSink for ObservedAudit<S> {
    fn record(&self, event: &BrokerAuditEvent) -> Result<(), AuditError> {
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

    use crate::{
        BrokerActionRequest, BrokerActionScope, BrokerAuditEvent, BrokerAuditSink,
        BrokerDenialReason, BrokerSubject, MemoryBrokerAuditSink,
    };

    const REQUEST: &str = "req_0123456789abcdef0123456789abcdef";
    const CREDENTIAL: &str = "conn_0123456789abcdef0123456789abcdef";
    const KEY: &[u8] = &[9; MIN_REFERENCE_KEY_BYTES];

    fn event(reason: Option<BrokerDenialReason>) -> BrokerAuditEvent {
        let authorization = IdentityBinding::new(
            "spiffe://tahiti.test/workload/telemetry",
            "tenant-a",
            "workspace-a",
            "run-a",
        )
        .expect("binding")
        .bind_verified_credential(u64::MAX)
        .expect("credential");
        let scope = BrokerActionScope::new(
            CREDENTIAL,
            "github",
            "repositories.read",
            "repository:petal-labs/private-repo",
            "https://api.github.test",
        )
        .expect("scope");
        let request =
            BrokerActionRequest::new(REQUEST, "lease-a", "sandbox-a", scope).expect("request");
        let subject = BrokerSubject::new(&authorization, request.target());
        match reason {
            None => BrokerAuditEvent::allowed(subject, &request, 1_000),
            Some(reason) => BrokerAuditEvent::denied(reason, subject, &request, 1_000),
        }
    }

    fn string(value: &str) -> TelemetryValue {
        TelemetryValue::String(value.to_owned())
    }

    #[test]
    fn broker_decisions_map_to_redacted_correlated_telemetry() {
        let pseudonyms = Pseudonymizer::new(KEY).expect("key");
        let allowed = event(None).to_telemetry(&pseudonyms).expect("allowed");
        assert_eq!(allowed.name(), "broker.allowed");
        assert_eq!(allowed.outcome(), TelemetryOutcome::Success);
        assert_eq!(allowed.at_unix_ms(), 1_000);
        let attributes = allowed.attributes();
        for (key, value) in [
            (
                "tahiti.run.ref",
                string(&pseudonyms.reference(ReferenceKind::Run, "", "run-a")),
            ),
            (
                "tahiti.sandbox.ref",
                string(&pseudonyms.reference(ReferenceKind::Sandbox, "run-a", "sandbox-a")),
            ),
            (
                "tahiti.request.ref",
                string(&pseudonyms.reference(ReferenceKind::Request, "run-a", REQUEST)),
            ),
            ("tahiti.action", string("repositories.read")),
            ("tahiti.connector", string("github")),
        ] {
            assert!(attributes.contains(&(key, value)), "{key}");
        }

        for (reason, code) in [
            (BrokerDenialReason::ExpiredIdentity, "expired_identity"),
            (BrokerDenialReason::InactiveLease, "inactive_lease"),
            (BrokerDenialReason::LeaseUnavailable, "lease_unavailable"),
            (
                BrokerDenialReason::CredentialUnavailable,
                "credential_unavailable",
            ),
            (BrokerDenialReason::ConnectorMismatch, "connector_mismatch"),
            (BrokerDenialReason::PolicyUnavailable, "policy_unavailable"),
            (BrokerDenialReason::Scope, "scope"),
        ] {
            let denied = event(Some(reason))
                .to_telemetry(&pseudonyms)
                .expect("denied");
            assert_eq!(denied.name(), "broker.denied");
            assert_eq!(denied.outcome(), TelemetryOutcome::Denied);
            assert!(
                denied
                    .attributes()
                    .contains(&("tahiti.reason", string(code)))
            );
            let encoded = serde_json::to_string(&denied).expect("encode");
            for raw in [
                "tenant-a",
                "workspace-a",
                "run-a",
                "lease-a",
                "sandbox-a",
                REQUEST,
                CREDENTIAL,
                "private-repo",
                "api.github.test",
                "spiffe",
            ] {
                assert!(!encoded.contains(raw), "{raw} leaked into telemetry");
            }
        }
    }

    #[test]
    fn an_observed_broker_audit_records_before_emitting() {
        let telemetry = Arc::new(InMemoryTelemetrySink::new());
        let observed = ObservedAudit::new(
            MemoryBrokerAuditSink::new(),
            telemetry.clone(),
            Arc::new(Pseudonymizer::new(KEY).expect("key")),
        );
        observed.record(&event(None)).expect("recorded");
        assert_eq!(observed.audit().events().expect("audit").len(), 1);
        assert_eq!(telemetry.events().expect("telemetry").len(), 1);
    }
}
