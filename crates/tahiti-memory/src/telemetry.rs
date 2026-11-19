use tahiti_telemetry::{
    ObservedAudit, Pseudonymizer, TelemetryCategory, TelemetryError, TelemetryEvent, ToTelemetry,
};

use crate::{
    MemoryAuditDecision, MemoryAuditError, MemoryAuditEvent, MemoryAuditSink, MemoryDenialReason,
};

/// Maps a memory decision into schema v1. The namespace, tenant, workspace,
/// and lease are never copied, and the audit holds no key or value to copy;
/// run, sandbox, and request become keyed references.
impl ToTelemetry for MemoryAuditEvent {
    fn to_telemetry(&self, pseudonyms: &Pseudonymizer) -> Result<TelemetryEvent, TelemetryError> {
        let name = match self.decision() {
            MemoryAuditDecision::Allowed => "allowed",
            MemoryAuditDecision::Denied => "denied",
        };
        let mut event = TelemetryEvent::new(TelemetryCategory::Memory, name, self.at_unix_ms())?
            .with_run(pseudonyms, self.run())
            .with_sandbox(pseudonyms, self.run(), self.sandbox_id())
            .with_request(pseudonyms, self.run(), self.request_id())
            .with_action(self.operation())?;
        if let Some(reason) = self.denial_reason() {
            event = event.with_reason(reason_code(reason))?;
        }
        Ok(event)
    }
}

const fn reason_code(reason: MemoryDenialReason) -> &'static str {
    match reason {
        MemoryDenialReason::ExpiredIdentity => "expired_identity",
        MemoryDenialReason::InactiveLease => "inactive_lease",
        MemoryDenialReason::LeaseUnavailable => "lease_unavailable",
        MemoryDenialReason::NoBinding => "no_binding",
        MemoryDenialReason::ReadOnly => "read_only",
    }
}

/// Records each decision in the authoritative sink, then emits telemetry.
impl<S: MemoryAuditSink> MemoryAuditSink for ObservedAudit<S> {
    fn record(&self, event: &MemoryAuditEvent) -> Result<(), MemoryAuditError> {
        self.observe(event, |audit| audit.record(event))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;
    use tahiti_auth::IdentityBinding;
    use tahiti_telemetry::{
        InMemoryTelemetrySink, MIN_REFERENCE_KEY_BYTES, ObservedAudit, Pseudonymizer,
        ReferenceKind, TelemetryOutcome, TelemetryValue, ToTelemetry,
    };

    use crate::{
        ContextScope, InMemoryAuditSink, MemoryAuditEvent, MemoryAuditSink, MemoryDenialReason,
        MemoryOperation, MemoryRequest,
    };

    const REQUEST: &str = "req_0123456789abcdef0123456789abcdef";
    const NAMESPACE: &str = "tenant-a/private-research";
    const KEY: &[u8] = &[9; MIN_REFERENCE_KEY_BYTES];

    fn event(reason: Option<MemoryDenialReason>) -> MemoryAuditEvent {
        let authorization = IdentityBinding::new(
            "spiffe://tahiti.test/workload/telemetry",
            "tenant-a",
            "workspace-a",
            "run-a",
        )
        .expect("binding")
        .bind_verified_credential(u64::MAX)
        .expect("credential");
        let operation = MemoryOperation::context_set(
            "secret-plan",
            json!("private value"),
            None,
            None,
            ContextScope::Persistent,
        )
        .expect("operation");
        let request =
            MemoryRequest::new(REQUEST, "lease-a", "sandbox-a", operation).expect("request");
        match reason {
            None => MemoryAuditEvent::allowed(&authorization, &request, NAMESPACE, 7, 1_000),
            Some(reason) => MemoryAuditEvent::denied(reason, &authorization, &request, 7, 1_000),
        }
    }

    fn string(value: &str) -> TelemetryValue {
        TelemetryValue::String(value.to_owned())
    }

    #[test]
    fn memory_decisions_map_to_redacted_correlated_telemetry() {
        let pseudonyms = Pseudonymizer::new(KEY).expect("key");
        let allowed = event(None).to_telemetry(&pseudonyms).expect("allowed");
        assert_eq!(allowed.name(), "memory.allowed");
        assert_eq!(allowed.outcome(), TelemetryOutcome::Success);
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
            ("tahiti.action", string("context_set")),
        ] {
            assert!(attributes.contains(&(key, value)), "{key}");
        }

        for (reason, code) in [
            (MemoryDenialReason::ExpiredIdentity, "expired_identity"),
            (MemoryDenialReason::InactiveLease, "inactive_lease"),
            (MemoryDenialReason::LeaseUnavailable, "lease_unavailable"),
            (MemoryDenialReason::NoBinding, "no_binding"),
            (MemoryDenialReason::ReadOnly, "read_only"),
        ] {
            let denied = event(Some(reason))
                .to_telemetry(&pseudonyms)
                .expect("denied");
            assert_eq!(denied.name(), "memory.denied");
            assert_eq!(denied.outcome(), TelemetryOutcome::Denied);
            assert!(
                denied
                    .attributes()
                    .contains(&("tahiti.reason", string(code)))
            );
        }
        let encoded = serde_json::to_string(&allowed).expect("encode");
        for raw in [
            "tenant-a",
            "workspace-a",
            "run-a",
            "lease-a",
            "sandbox-a",
            REQUEST,
            NAMESPACE,
            "secret-plan",
            "private value",
        ] {
            assert!(!encoded.contains(raw), "{raw} leaked into telemetry");
        }
    }

    #[test]
    fn an_observed_memory_audit_records_before_emitting() {
        let telemetry = Arc::new(InMemoryTelemetrySink::new());
        let observed = ObservedAudit::new(
            InMemoryAuditSink::new(),
            telemetry.clone(),
            Arc::new(Pseudonymizer::new(KEY).expect("key")),
        );
        observed.record(&event(None)).expect("recorded");
        assert_eq!(observed.audit().events().expect("audit").len(), 1);
        assert_eq!(telemetry.events().expect("telemetry").len(), 1);
    }
}
