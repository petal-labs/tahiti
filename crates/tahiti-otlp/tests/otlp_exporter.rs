//! `OtlpLogExporter` against an in-process OTLP/HTTP collector over TLS.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tahiti_azure::{
    AzureErrorKind,
    testing::{FailingToken, FixedToken},
};
use tahiti_otlp::{
    MAX_OTLP_QUEUE, OtlpConfig, OtlpLogExporter, OtlpStats,
    testing::{CollectorFault, FakeCollector},
};
use tahiti_telemetry::{
    MIN_REFERENCE_KEY_BYTES, Pseudonymizer, TelemetryCategory, TelemetryEvent, TelemetrySink,
};

const TOKEN: &str = "collector-bearer-do-not-leak";
const RUN: &str = "run-raw-identifier-7f3a";
const SANDBOX: &str = "sandbox-raw-identifier-91c2";
const AT_MS: u64 = 1_763_600_000_123;
const FLUSH: Duration = Duration::from_secs(5);

fn pseudonyms() -> Pseudonymizer {
    Pseudonymizer::new(&[7; MIN_REFERENCE_KEY_BYTES]).expect("key")
}

fn event(name: &str) -> TelemetryEvent {
    let pseudonyms = pseudonyms();
    let (category, short) = name.split_once('.').expect("qualified name");
    let category = match category {
        "broker" => TelemetryCategory::Broker,
        "sandbox" => TelemetryCategory::Sandbox,
        "command" => TelemetryCategory::Command,
        other => panic!("unexpected category {other}"),
    };
    TelemetryEvent::new(category, short, AT_MS)
        .expect("event")
        .with_run(&pseudonyms, RUN)
        .with_sandbox(&pseudonyms, RUN, SANDBOX)
}

fn config(collector: &FakeCollector) -> OtlpConfig {
    OtlpConfig::new(&collector.url(), "tahiti-broker")
        .expect("config")
        .with_address(collector.address())
        .with_bearer(Arc::new(FixedToken::new(TOKEN)))
        .with_retry_delay(Duration::from_millis(20))
        .with_timeout(Duration::from_secs(1))
}

fn start(collector: &FakeCollector) -> OtlpLogExporter {
    OtlpLogExporter::start(config(collector), &[collector.root()]).expect("exporter")
}

fn emit_all(exporter: &OtlpLogExporter, names: &[&str]) {
    for name in names {
        exporter.emit(&event(name)).expect("queued");
    }
}

fn stats(exported: u64, failed: u64, rejected: u64, queue_full: u64) -> OtlpStats {
    OtlpStats {
        exported,
        failed,
        rejected,
        queue_full,
    }
}

#[test]
fn events_are_exported_as_otlp_json_log_records() {
    let collector = FakeCollector::start(TOKEN);
    let exporter = start(&collector);
    let events = [
        event("broker.allowed"),
        event("broker.denied"),
        event("sandbox.release_failed"),
    ];
    for event in &events {
        exporter.emit(event).expect("queued");
    }
    assert!(exporter.flush(FLUSH), "flushed");
    assert_eq!(exporter.stats(), stats(3, 0, 0, 0));

    let requests = collector.requests();
    assert_eq!(requests.len(), 1, "one batch");
    let request = &requests[0];
    assert_eq!(request.path, "/v1/logs");
    assert_eq!(request.content_type.as_deref(), Some("application/json"));
    let resource = &request.body["resourceLogs"][0];
    assert_eq!(
        resource["resource"]["attributes"],
        json!([{"key": "service.name", "value": {"stringValue": "tahiti-broker"}}])
    );
    let scope = &resource["scopeLogs"][0];
    assert_eq!(
        scope["scope"],
        json!({"name": "tahiti.telemetry", "version": "1"})
    );
    let records = scope["logRecords"].as_array().expect("records");
    assert_eq!(records.len(), 3);
    for ((record, event), (severity, text)) in
        records
            .iter()
            .zip(&events)
            .zip([(9, "INFO"), (13, "WARN"), (17, "ERROR")])
    {
        assert_eq!(record["timeUnixNano"], json!("1763600000123000000"));
        assert_eq!(record["severityNumber"], json!(severity));
        assert_eq!(record["severityText"], json!(text));
        assert_eq!(record["body"], json!({"stringValue": event.name()}));
        let expected: Vec<Value> = event
            .attributes()
            .into_iter()
            .map(|(key, value)| {
                let value = match value {
                    tahiti_telemetry::TelemetryValue::String(text) => {
                        json!({"stringValue": text})
                    }
                    tahiti_telemetry::TelemetryValue::Int(number) => {
                        json!({"intValue": number.to_string()})
                    }
                };
                json!({"key": key, "value": value})
            })
            .collect();
        assert_eq!(record["attributes"], Value::Array(expected));
        let mut fields: Vec<_> = record
            .as_object()
            .expect("record")
            .keys()
            .cloned()
            .collect();
        fields.sort();
        assert_eq!(
            fields,
            [
                "attributes",
                "body",
                "observedTimeUnixNano",
                "severityNumber",
                "severityText",
                "timeUnixNano"
            ]
        );
    }
    let raw = request.body.to_string();
    for secret in [RUN, SANDBOX, TOKEN] {
        assert!(!raw.contains(secret), "{secret} left the process");
    }
}

#[test]
fn every_request_carries_the_bearer_and_a_wrong_one_is_dropped_once() {
    let collector = FakeCollector::start(TOKEN);
    let exporter = start(&collector);
    emit_all(&exporter, &["broker.allowed"]);
    assert!(exporter.flush(FLUSH));
    assert_eq!(collector.unauthorized(), 0);

    let wrong = OtlpLogExporter::start(
        config(&collector).with_bearer(Arc::new(FixedToken::new("not-the-collector-bearer"))),
        &[collector.root()],
    )
    .expect("exporter");
    emit_all(&wrong, &["broker.allowed", "broker.denied"]);
    assert!(wrong.flush(FLUSH));
    assert_eq!(wrong.stats(), stats(0, 2, 0, 0));
    assert_eq!(
        collector.unauthorized(),
        1,
        "a refused credential is never retried"
    );
}

#[test]
fn emit_never_blocks_and_a_full_queue_is_counted() {
    let collector = FakeCollector::start(TOKEN);
    collector.fail(CollectorFault::Stall);
    let exporter = OtlpLogExporter::start(
        config(&collector)
            .with_queue_capacity(4)
            .expect("capacity")
            .with_batch_records(1)
            .expect("batch")
            .with_timeout(Duration::from_secs(10)),
        &[collector.root()],
    )
    .expect("exporter");
    let event = event("broker.allowed");
    let started = Instant::now();
    let refused = (0..200)
        .filter(|_attempt| exporter.emit(&event).is_err())
        .count();
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "emit waits for nothing: {:?}",
        started.elapsed()
    );
    // One event is in the stalled export and four are queued.
    assert!((194..=199).contains(&refused), "{refused}");
    assert_eq!(
        exporter.stats().queue_full,
        u64::try_from(refused).expect("count")
    );
}

#[test]
fn a_retryable_failure_is_retried_with_backoff_then_dropped() {
    let collector = FakeCollector::start(TOKEN);
    collector.fail(CollectorFault::FailTimes(503, 1));
    let exporter = start(&collector);
    emit_all(&exporter, &["broker.allowed", "broker.denied"]);
    assert!(exporter.flush(FLUSH));
    assert_eq!(exporter.stats(), stats(2, 0, 0, 0), "the retry exported");
    assert_eq!(collector.requests().len(), 2);

    for status in [429, 502, 503, 504] {
        let collector = FakeCollector::start(TOKEN);
        collector.fail(CollectorFault::Status(status));
        let exporter = start(&collector);
        emit_all(&exporter, &["broker.allowed"]);
        assert!(exporter.flush(FLUSH));
        assert_eq!(exporter.stats(), stats(0, 1, 0, 0), "{status}");
        assert_eq!(collector.requests().len(), 3, "{status}: three attempts");
    }
}

#[test]
fn retry_after_is_honoured_within_its_cap() {
    let collector = FakeCollector::start(TOKEN);
    collector.fail(CollectorFault::Throttle(1));
    let exporter = start(&collector);
    let started = Instant::now();
    emit_all(&exporter, &["broker.allowed"]);
    assert!(exporter.flush(FLUSH));
    assert!(started.elapsed() >= Duration::from_millis(900));
    assert_eq!(exporter.stats(), stats(1, 0, 0, 0));

    // A server asking for longer than the cap is not waited for.
    let collector = FakeCollector::start(TOKEN);
    collector.fail(CollectorFault::Throttle(3_600));
    let exporter = start(&collector);
    let started = Instant::now();
    emit_all(&exporter, &["broker.allowed"]);
    assert!(exporter.flush(Duration::from_secs(20)));
    assert!(started.elapsed() < Duration::from_secs(15));
    assert_eq!(exporter.stats(), stats(0, 1, 0, 0));
}

#[test]
fn a_refused_or_redirected_export_is_dropped_without_a_retry() {
    for status in [307, 400, 401, 403, 404, 413, 500] {
        let collector = FakeCollector::start(TOKEN);
        collector.fail(CollectorFault::Status(status));
        let exporter = start(&collector);
        emit_all(&exporter, &["broker.allowed", "broker.denied"]);
        assert!(exporter.flush(FLUSH));
        assert_eq!(exporter.stats(), stats(0, 2, 0, 0), "{status}");
        assert_eq!(collector.requests().len(), 1, "{status}: never retried");
    }
}

#[test]
fn partial_success_malformed_and_oversized_answers_are_counted() {
    for (fault, expected) in [
        (CollectorFault::PartialSuccess(2), stats(1, 0, 2, 0)),
        (CollectorFault::PartialSuccess(99), stats(0, 0, 3, 0)),
        (
            CollectorFault::Body(b"{not json".to_vec()),
            stats(0, 3, 0, 0),
        ),
        (
            CollectorFault::Body(br#"{"partialSuccess":{"rejectedLogRecords":"-1"}}"#.to_vec()),
            stats(0, 3, 0, 0),
        ),
        (CollectorFault::Body(vec![b' '; 70_000]), stats(0, 3, 0, 0)),
        (CollectorFault::Body(Vec::new()), stats(3, 0, 0, 0)),
    ] {
        let collector = FakeCollector::start(TOKEN);
        collector.fail(fault.clone());
        let exporter = start(&collector);
        emit_all(
            &exporter,
            &["broker.allowed", "broker.denied", "sandbox.acquired"],
        );
        assert!(exporter.flush(FLUSH));
        assert_eq!(exporter.stats(), expected, "{fault:?}");
        assert_eq!(
            collector.requests().len(),
            1,
            "{fault:?}: an answered batch is never sent again"
        );
    }
}

#[test]
fn an_unreachable_collector_or_credential_drops_the_batch() {
    let collector = FakeCollector::start(TOKEN);
    let config = config(&collector);
    let root = collector.root();
    drop(collector);
    let exporter = OtlpLogExporter::start(config, &[root]).expect("exporter");
    emit_all(&exporter, &["broker.allowed"]);
    assert!(exporter.flush(FLUSH));
    assert_eq!(exporter.stats(), stats(0, 1, 0, 0));

    let collector = FakeCollector::start(TOKEN);
    let exporter = OtlpLogExporter::start(
        config_without_bearer(&collector).with_bearer(Arc::new(FailingToken(
            tahiti_azure::AzureError::of(AzureErrorKind::Unavailable),
        ))),
        &[collector.root()],
    )
    .expect("exporter");
    emit_all(&exporter, &["broker.allowed"]);
    assert!(exporter.flush(FLUSH));
    assert_eq!(exporter.stats(), stats(0, 1, 0, 0));
    assert!(
        collector.requests().is_empty() && collector.unauthorized() == 0,
        "nothing is sent without a credential"
    );
}

fn config_without_bearer(collector: &FakeCollector) -> OtlpConfig {
    OtlpConfig::new(&collector.url(), "tahiti-broker")
        .expect("config")
        .with_address(collector.address())
        .with_retry_delay(Duration::from_millis(20))
        .with_timeout(Duration::from_secs(1))
}

#[test]
fn a_stalled_collector_times_out_and_later_batches_still_export() {
    let collector = FakeCollector::start(TOKEN);
    collector.fail(CollectorFault::Stall);
    let exporter = OtlpLogExporter::start(
        config(&collector).with_timeout(Duration::from_millis(300)),
        &[collector.root()],
    )
    .expect("exporter");
    emit_all(&exporter, &["broker.allowed"]);
    assert!(exporter.flush(FLUSH));
    assert_eq!(exporter.stats(), stats(0, 1, 0, 0));

    collector.recover();
    emit_all(&exporter, &["broker.denied"]);
    assert!(exporter.flush(FLUSH));
    assert_eq!(exporter.stats(), stats(1, 1, 0, 0));
}

#[test]
fn batches_are_bounded_and_shutdown_drains_the_queue() {
    let collector = FakeCollector::start(TOKEN);
    let exporter = OtlpLogExporter::start(
        config(&collector)
            .with_batch_records(10)
            .expect("batch")
            .with_flush_interval(Duration::from_secs(60))
            .expect("interval"),
        &[collector.root()],
    )
    .expect("exporter");
    let names = vec!["broker.allowed"; 25];
    emit_all(&exporter, &names);
    let final_stats = exporter.shutdown(FLUSH).expect("drained");
    assert_eq!(final_stats, stats(25, 0, 0, 0));
    let sizes: Vec<_> = collector
        .requests()
        .iter()
        .map(|request| {
            request.body["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
                .as_array()
                .map_or(0, Vec::len)
        })
        .collect();
    assert_eq!(sizes, [10, 10, 5]);
}

#[test]
fn unsafe_configuration_is_refused() {
    for endpoint in [
        "http://collector.test:4318",
        "https://collector.test:4318/v1/logs",
        "https://user:pass@collector.test",
        "https://collector.test?x=1",
    ] {
        assert!(
            OtlpConfig::new(endpoint, "tahiti-broker").is_err(),
            "{endpoint}"
        );
    }
    for service in ["", "Tahiti Broker", "tahiti/broker", &"a".repeat(65)] {
        assert!(
            OtlpConfig::new("https://collector.test", service).is_err(),
            "{service}"
        );
    }
    let valid = || OtlpConfig::new("https://collector.test", "tahiti-broker").expect("config");
    assert!(valid().with_queue_capacity(0).is_err());
    assert!(valid().with_queue_capacity(MAX_OTLP_QUEUE + 1).is_err());
    assert!(valid().with_batch_records(0).is_err());
    assert!(valid().with_batch_records(10_000).is_err());
    assert!(valid().with_flush_interval(Duration::ZERO).is_err());
    assert!(OtlpLogExporter::start(valid(), &[]).is_err(), "no root");
}

#[test]
fn the_bearer_never_appears_in_debug_output() {
    let collector = FakeCollector::start(TOKEN);
    let config = config(&collector);
    let shown = format!("{config:?}");
    let exporter = OtlpLogExporter::start(config, &[collector.root()]).expect("exporter");
    let shown = format!("{shown} {exporter:?} {:?}", exporter.stats());
    assert!(!shown.contains(TOKEN), "{shown}");
}
