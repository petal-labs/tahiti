//! `OtlpLogExporter` against a real OpenTelemetry Collector with TLS 1.3
//! and bearer authentication.
//!
//! Ignored by default. Run it with `--ignored` and these variables:
//! - `TAHITI_LIVE_OTLP_ENDPOINT`: the collector's OTLP/HTTP origin, such as
//!   `https://otel.live.test:4318`;
//! - `TAHITI_LIVE_OTLP_ADDRESS`: optionally, the address to connect to
//!   instead of resolving the endpoint's host;
//! - `TAHITI_LIVE_OTLP_ROOTS`: a PEM bundle holding the collector's root CA;
//! - `TAHITI_LIVE_OTLP_BEARER_FILE`: the collector's bearer token;
//! - `TAHITI_LIVE_OTLP_RECORDS`: the JSON lines file the collector's file
//!   exporter writes.
//!
//! It exports one event of each outcome, reads them back from the
//! collector's output, and checks that a wrong token is refused.

use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use serde_json::Value;
use tahiti_azure::testing::FixedToken;
use tahiti_otlp::{OtlpConfig, OtlpLogExporter, OtlpStats};
use tahiti_telemetry::{
    MIN_REFERENCE_KEY_BYTES, Pseudonymizer, TelemetryCategory, TelemetryEvent, TelemetrySink,
    TelemetryValue,
};

const RUN: &str = "run-live-raw-identifier";
const SANDBOX: &str = "sandbox-live-raw-identifier";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_missing| panic!("{name} is required"))
}

fn start_exporter(token: &str) -> OtlpLogExporter {
    let roots: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(env("TAHITI_LIVE_OTLP_ROOTS"))
            .expect("roots")
            .map(|root| root.expect("root"))
            .collect();
    let mut config = OtlpConfig::new(&env("TAHITI_LIVE_OTLP_ENDPOINT"), "tahiti-live")
        .expect("config")
        .with_bearer(Arc::new(FixedToken::new(token)));
    if let Ok(address) = std::env::var("TAHITI_LIVE_OTLP_ADDRESS") {
        config = config.with_address(address.parse::<SocketAddr>().expect("address"));
    }
    OtlpLogExporter::start(config, &roots).expect("exporter")
}

fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("ms")
}

/// Every log record in the collector's file output.
fn collected() -> Vec<Value> {
    let output = std::fs::read_to_string(env("TAHITI_LIVE_OTLP_RECORDS")).unwrap_or_default();
    output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .flat_map(|line| {
            line["resourceLogs"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .flat_map(|resource| {
                    resource["scopeLogs"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .flat_map(|scope| {
                            scope["logRecords"].as_array().cloned().unwrap_or_default()
                        })
                })
        })
        .collect()
}

fn attribute(record: &Value, key: &str) -> Option<Value> {
    record["attributes"]
        .as_array()?
        .iter()
        .find(|attribute| attribute["key"] == key)
        .map(|attribute| attribute["value"].clone())
}

#[test]
#[ignore = "needs an OpenTelemetry Collector with TLS and bearer authentication; see the module documentation"]
fn events_reach_a_real_collector() {
    let pseudonyms = Pseudonymizer::new(&[42; MIN_REFERENCE_KEY_BYTES]).expect("key");
    let at = now_ms();
    let events: Vec<TelemetryEvent> = [
        (TelemetryCategory::Broker, "allowed"),
        (TelemetryCategory::Broker, "denied"),
        (TelemetryCategory::Sandbox, "release_failed"),
    ]
    .into_iter()
    .map(|(category, name)| {
        TelemetryEvent::new(category, name, at)
            .expect("event")
            .with_run(&pseudonyms, RUN)
            .with_sandbox(&pseudonyms, RUN, SANDBOX)
    })
    .collect();

    let bearer = std::fs::read_to_string(env("TAHITI_LIVE_OTLP_BEARER_FILE")).expect("bearer");
    let exporter = start_exporter(bearer.trim());
    let started = Instant::now();
    for event in &events {
        exporter.emit(event).expect("queued");
    }
    let stats = exporter.shutdown(Duration::from_secs(30)).expect("drained");
    println!("export: {stats:?} in {:?}", started.elapsed());
    assert_eq!(
        stats,
        OtlpStats {
            exported: 3,
            ..OtlpStats::default()
        }
    );

    // The collector's file exporter flushes on its own schedule.
    let deadline = Instant::now() + Duration::from_secs(30);
    let records = loop {
        let records: Vec<Value> = collected()
            .into_iter()
            .filter(|record| {
                events.iter().any(|event| {
                    attribute(record, "tahiti.event.id")
                        == Some(serde_json::json!({"stringValue": event.id()}))
                })
            })
            .collect();
        if records.len() == events.len() || Instant::now() > deadline {
            break records;
        }
        std::thread::sleep(Duration::from_millis(250));
    };
    assert_eq!(
        records.len(),
        events.len(),
        "every event reached the collector"
    );
    for event in &events {
        let record = records
            .iter()
            .find(|record| {
                attribute(record, "tahiti.event.id")
                    == Some(serde_json::json!({"stringValue": event.id()}))
            })
            .expect("record");
        assert_eq!(record["body"]["stringValue"], event.name());
        for (key, value) in event.attributes() {
            let expected = match value {
                TelemetryValue::String(text) => serde_json::json!({"stringValue": text}),
                TelemetryValue::Int(number) => serde_json::json!({"intValue": number.to_string()}),
            };
            assert_eq!(attribute(record, key), Some(expected), "{key}");
        }
        let raw = record.to_string();
        assert!(
            !raw.contains(RUN) && !raw.contains(SANDBOX),
            "no raw identifier"
        );
        println!(
            "collected: {} severity {} with {} attributes",
            event.name(),
            record["severityText"],
            record["attributes"].as_array().map_or(0, Vec::len)
        );
    }

    let wrong = start_exporter("not-the-collector-token");
    wrong.emit(&events[0]).expect("queued");
    let refused = wrong.shutdown(Duration::from_secs(30)).expect("drained");
    println!("wrong token: {refused:?}");
    assert_eq!(
        refused,
        OtlpStats {
            failed: 1,
            ..OtlpStats::default()
        }
    );
}
