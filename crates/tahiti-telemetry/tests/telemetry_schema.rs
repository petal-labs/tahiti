use std::{
    collections::BTreeSet,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use serde::Deserialize;
use serde_json::{Value, json};
use tahiti_telemetry::{
    InMemoryTelemetrySink, MIN_REFERENCE_KEY_BYTES, ObservedAudit, Pseudonymizer, ReferenceKind,
    TELEMETRY_SCHEMA_VERSION, TelemetryCategory, TelemetryError, TelemetryEvent, TelemetryOutcome,
    TelemetrySink, TelemetryValue, ToTelemetry,
};

const FIXTURE: &str = include_str!("../../../protocol/fixtures/telemetry/references-v1.json");

#[derive(Deserialize)]
struct Fixture {
    version: u16,
    key_hex: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    kind: String,
    scope: String,
    value: String,
    reference: String,
}

fn fixture() -> Fixture {
    serde_json::from_str(FIXTURE).expect("reference fixture")
}

fn decode_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("hex"))
        .collect()
}

fn test_key() -> Pseudonymizer {
    Pseudonymizer::new(&decode_hex(&fixture().key_hex)).expect("test key")
}

fn kind(name: &str) -> ReferenceKind {
    match name {
        "run" => ReferenceKind::Run,
        "sandbox" => ReferenceKind::Sandbox,
        "request" => ReferenceKind::Request,
        "approval" => ReferenceKind::Approval,
        "artifact" => ReferenceKind::Artifact,
        other => panic!("unknown reference kind {other}"),
    }
}

fn attribute_keys(event: &TelemetryEvent) -> BTreeSet<&'static str> {
    event.attributes().into_iter().map(|(key, _)| key).collect()
}

#[test]
fn references_match_the_shared_cross_language_vectors() {
    let fixture = fixture();
    assert_eq!(fixture.version, TELEMETRY_SCHEMA_VERSION);
    let pseudonyms = test_key();
    for vector in &fixture.vectors {
        assert_eq!(
            pseudonyms.reference(kind(&vector.kind), &vector.scope, &vector.value),
            vector.reference,
            "{} {}",
            vector.kind,
            vector.value
        );
    }
}

#[test]
fn references_are_keyed_domain_separated_and_reveal_nothing() {
    let pseudonyms = test_key();
    let other = Pseudonymizer::new(&[7; MIN_REFERENCE_KEY_BYTES]).expect("other key");
    let run = pseudonyms.reference(ReferenceKind::Run, "run-a", "sandbox-a");
    let sandbox = pseudonyms.reference(ReferenceKind::Sandbox, "run-a", "sandbox-a");
    assert_ne!(run, sandbox, "kinds are domain separated");
    assert_ne!(
        sandbox,
        pseudonyms.reference(ReferenceKind::Sandbox, "run-b", "sandbox-a"),
        "equal IDs in different scopes, such as two tenants' runs, never correlate"
    );
    assert_ne!(
        pseudonyms.reference(ReferenceKind::Sandbox, "run-a", "b\0c"),
        pseudonyms.reference(ReferenceKind::Sandbox, "run-a\0b", "c"),
        "scope and value are separated"
    );
    assert_ne!(
        sandbox,
        other.reference(ReferenceKind::Sandbox, "run-a", "sandbox-a"),
        "references depend on the deployment key"
    );
    assert!(sandbox.starts_with("ref:sandbox:") && sandbox.len() == "ref:sandbox:".len() + 32);
    assert!(!sandbox.contains("sandbox-a"));

    for short in [0, 1, MIN_REFERENCE_KEY_BYTES - 1] {
        assert_eq!(
            Pseudonymizer::new(&vec![1; short]).expect_err("short key"),
            TelemetryError::invalid_key()
        );
    }
    assert_eq!(
        format!("{pseudonyms:?}"),
        "Pseudonymizer { redacted: true }"
    );
}

#[test]
fn path_references_are_scoped_by_workspace_binding() {
    let pseudonyms = test_key();
    let path = pseudonyms.reference(ReferenceKind::Path, "binding-a", "notes/plan.txt");
    assert!(path.starts_with("ref:path:"));
    let digest = &path["ref:path:".len()..];
    assert_eq!(digest.len(), 32);
    assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(!path.contains("plan"));
    assert_eq!(
        path,
        pseudonyms.reference(ReferenceKind::Path, "binding-a", "notes/plan.txt"),
        "the same workspace and path always correlate"
    );
    assert_ne!(
        path,
        pseudonyms.reference(ReferenceKind::Path, "binding-b", "notes/plan.txt"),
        "the same path in another workspace never correlates"
    );
    assert_ne!(
        path["ref:path:".len()..],
        pseudonyms.reference(ReferenceKind::Artifact, "binding-a", "notes/plan.txt")
            ["ref:artifact:".len()..],
        "paths are domain separated from artifacts"
    );
}

#[test]
fn events_follow_the_closed_v1_schema() {
    let pseudonyms = test_key();
    let event = TelemetryEvent::new(TelemetryCategory::Broker, "denied", 1_000)
        .expect("broker denial")
        .with_run(&pseudonyms, "run-a")
        .with_sandbox(&pseudonyms, "run-a", "sandbox-a")
        .with_request(&pseudonyms, "run-a", "req_0123456789abcdef0123456789abcdef")
        .with_reason("inactive_lease")
        .expect("reason")
        .with_action("repositories.read")
        .expect("action")
        .with_connector("github")
        .expect("connector");
    assert_eq!(event.name(), "broker.denied");
    assert_eq!(event.outcome(), TelemetryOutcome::Denied);
    assert_eq!(event.at_unix_ms(), 1_000);
    assert_eq!(
        attribute_keys(&event),
        BTreeSet::from([
            "tahiti.schema_version",
            "tahiti.event.id",
            "tahiti.event.category",
            "tahiti.event.name",
            "tahiti.event.outcome",
            "tahiti.run.ref",
            "tahiti.sandbox.ref",
            "tahiti.request.ref",
            "tahiti.reason",
            "tahiti.action",
            "tahiti.connector",
        ])
    );
    let attributes = event.attributes();
    let value = |key: &str| {
        attributes
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| value.clone())
            .expect("attribute")
    };
    assert_eq!(value("tahiti.schema_version"), TelemetryValue::Int(1));
    assert_eq!(
        value("tahiti.run.ref"),
        TelemetryValue::String(fixture().vectors[0].reference.clone())
    );
    let TelemetryValue::String(id) = value("tahiti.event.id") else {
        panic!("event IDs are strings");
    };
    assert!(id.starts_with("evt_") && id.len() == 36);
    assert!(id[4..].bytes().all(|byte| byte.is_ascii_hexdigit()));

    assert_eq!(
        serde_json::to_value(&event).expect("encode"),
        json!({
            "time_unix_ms": 1_000,
            "attributes": {
                "tahiti.schema_version": 1,
                "tahiti.event.id": id,
                "tahiti.event.category": "broker",
                "tahiti.event.name": "broker.denied",
                "tahiti.event.outcome": "denied",
                "tahiti.run.ref": fixture().vectors[0].reference,
                "tahiti.sandbox.ref": fixture().vectors[1].reference,
                "tahiti.request.ref": fixture().vectors[4].reference,
                "tahiti.reason": "inactive_lease",
                "tahiti.action": "repositories.read",
                "tahiti.connector": "github",
            },
        })
    );
}

#[test]
fn outcomes_follow_names_and_names_are_closed() {
    // Outcomes follow from names, the same way on both sides.
    for (category, name, outcome) in [
        (
            TelemetryCategory::Sandbox,
            "acquired",
            TelemetryOutcome::Success,
        ),
        (
            TelemetryCategory::Sandbox,
            "release_failed",
            TelemetryOutcome::Failure,
        ),
        (
            TelemetryCategory::Command,
            "failed",
            TelemetryOutcome::Failure,
        ),
        (
            TelemetryCategory::Policy,
            "denied",
            TelemetryOutcome::Denied,
        ),
        (
            TelemetryCategory::Browser,
            "download_blocked",
            TelemetryOutcome::Denied,
        ),
        (
            TelemetryCategory::Browser,
            "navigate_authorized",
            TelemetryOutcome::Success,
        ),
        (
            TelemetryCategory::Artifact,
            "published",
            TelemetryOutcome::Success,
        ),
        (
            TelemetryCategory::Memory,
            "allowed",
            TelemetryOutcome::Success,
        ),
    ] {
        let event = TelemetryEvent::new(category, name, 0).expect("known event");
        assert_eq!(event.outcome(), outcome, "{name}");
        assert_eq!(event.name(), format!("{}.{name}", category.as_str()));
    }

    // Names are a closed vocabulary per category.
    for (category, name) in [
        (TelemetryCategory::Broker, "acquired"),
        (TelemetryCategory::Sandbox, "denied"),
        (TelemetryCategory::Memory, "context_set"),
        (TelemetryCategory::Artifact, ""),
    ] {
        assert_eq!(
            TelemetryEvent::new(category, name, 0).expect_err("unknown name"),
            TelemetryError::invalid_event()
        );
    }
}

#[test]
fn codes_refuse_free_text_and_ids_are_unique() {
    // Free text never fits a code.
    let base = || TelemetryEvent::new(TelemetryCategory::Command, "failed", 0).expect("event");
    for code in [
        "",
        "Has Upper",
        "with space",
        "line\nbreak",
        "postgres://user:pw@db",
        &"x".repeat(65),
    ] {
        assert!(base().with_reason(code).is_err(), "{code:?}");
        assert!(base().with_action(code).is_err(), "{code:?}");
        assert!(base().with_connector(code).is_err(), "{code:?}");
    }
    assert!(base().with_reason("server:stale_lease").is_ok());

    let ids: BTreeSet<_> = (0..64).map(|_| base().id().to_owned()).collect();
    assert_eq!(ids.len(), 64, "event IDs are unique");
    assert_eq!(format!("{:?}", base()), "TelemetryEvent { redacted: true }");
}

/// A stand-in for an authoritative audit record that carries raw IDs.
struct Record {
    run: &'static str,
    mappable: bool,
}

impl ToTelemetry for Record {
    fn to_telemetry(&self, pseudonyms: &Pseudonymizer) -> Result<TelemetryEvent, TelemetryError> {
        if !self.mappable {
            return Err(TelemetryError::invalid_event());
        }
        Ok(
            TelemetryEvent::new(TelemetryCategory::Memory, "allowed", 5)?
                .with_run(pseudonyms, self.run),
        )
    }
}

#[derive(Default)]
struct Audit {
    records: Mutex<Vec<&'static str>>,
    failing: AtomicBool,
}

impl Audit {
    fn record(&self, record: &Record) -> Result<(), &'static str> {
        if self.failing.load(Ordering::SeqCst) {
            return Err("audit unavailable");
        }
        self.records.lock().expect("records").push(record.run);
        Ok(())
    }
}

#[test]
fn telemetry_follows_the_authoritative_audit_and_never_blocks_it() {
    let telemetry = Arc::new(InMemoryTelemetrySink::new());
    let observed = ObservedAudit::new(Audit::default(), telemetry.clone(), Arc::new(test_key()));
    let record = Record {
        run: "run-a",
        mappable: true,
    };

    observed
        .observe(&record, |audit| audit.record(&record))
        .expect("audited");
    assert_eq!(observed.audit().records.lock().expect("records").len(), 1);
    let events = telemetry.events().expect("events");
    assert_eq!(events.len(), 1);
    let encoded = serde_json::to_string(&events[0]).expect("encode");
    assert!(!encoded.contains("run-a"), "raw IDs never reach telemetry");

    // No audit, no telemetry: telemetry never reports what audit did not keep.
    observed.audit().failing.store(true, Ordering::SeqCst);
    assert_eq!(
        observed.observe(&record, |audit| audit.record(&record)),
        Err("audit unavailable")
    );
    assert_eq!(telemetry.events().expect("events").len(), 1);
    observed.audit().failing.store(false, Ordering::SeqCst);

    // A telemetry outage or an unmappable record never fails the audit.
    telemetry.fail();
    observed
        .observe(&record, |audit| audit.record(&record))
        .expect("audit still succeeds");
    telemetry.recover();
    let unmappable = Record {
        run: "run-a",
        mappable: false,
    };
    observed
        .observe(&unmappable, |audit| audit.record(&unmappable))
        .expect("audit still succeeds");
    assert_eq!(observed.audit().records.lock().expect("records").len(), 3);
    assert_eq!(observed.dropped(), 2);
    assert_eq!(telemetry.events().expect("events").len(), 1);
}

#[test]
fn concurrent_observation_records_every_event_once() {
    let telemetry = Arc::new(InMemoryTelemetrySink::new());
    let observed = Arc::new(ObservedAudit::new(
        Audit::default(),
        telemetry.clone(),
        Arc::new(test_key()),
    ));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let observed = observed.clone();
            thread::spawn(move || {
                for _ in 0..25 {
                    let record = Record {
                        run: "run-a",
                        mappable: true,
                    };
                    observed
                        .observe(&record, |audit| audit.record(&record))
                        .expect("audited");
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("observer");
    }
    let events = telemetry.events().expect("events");
    assert_eq!(events.len(), 200);
    let ids: BTreeSet<_> = events.iter().map(|event| event.id().to_owned()).collect();
    assert_eq!(ids.len(), 200);
    assert_eq!(observed.dropped(), 0);
}

#[test]
fn sinks_are_redacted() {
    struct Silent;
    impl TelemetrySink for Silent {
        fn emit(&self, _event: &TelemetryEvent) -> Result<(), TelemetryError> {
            Ok(())
        }
    }
    let observed = ObservedAudit::new(Audit::default(), Arc::new(Silent), Arc::new(test_key()));
    assert_eq!(format!("{observed:?}"), "ObservedAudit { redacted: true }");
    let value: Value = serde_json::to_value(TelemetryOutcome::Failure).expect("encode");
    assert_eq!(value, json!("failure"));
}
