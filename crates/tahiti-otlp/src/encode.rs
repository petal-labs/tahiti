use serde_json::{Value, json};
use tahiti_telemetry::{
    TELEMETRY_SCHEMA_VERSION, TelemetryEvent, TelemetryOutcome, TelemetryValue,
};

/// The instrumentation scope every record is exported under.
pub(crate) const SCOPE_NAME: &str = "tahiti.telemetry";

/// Encodes one OTLP/HTTP JSON `ExportLogsServiceRequest`. A record carries
/// only the event's schema attributes, its name as the body, its time, and a
/// severity from its outcome; the resource carries only `service.name`.
pub(crate) fn logs_request(
    service_name: &str,
    events: &[TelemetryEvent],
    observed_unix_nanos: u128,
) -> Vec<u8> {
    let records: Vec<Value> = events
        .iter()
        .map(|event| record(event, observed_unix_nanos))
        .collect();
    let request = json!({
        "resourceLogs": [{
            "resource": {"attributes": [attribute("service.name", &TelemetryValue::String(service_name.to_owned()))]},
            "scopeLogs": [{
                "scope": {"name": SCOPE_NAME, "version": TELEMETRY_SCHEMA_VERSION.to_string()},
                "logRecords": records,
            }],
        }],
    });
    // Encoding a `Value` built from strings and integers cannot fail.
    serde_json::to_vec(&request).unwrap_or_default()
}

fn record(event: &TelemetryEvent, observed_unix_nanos: u128) -> Value {
    let (severity, text) = match event.outcome() {
        TelemetryOutcome::Success => (9, "INFO"),
        TelemetryOutcome::Denied => (13, "WARN"),
        TelemetryOutcome::Failure => (17, "ERROR"),
    };
    let attributes: Vec<Value> = event
        .attributes()
        .iter()
        .map(|(key, value)| attribute(key, value))
        .collect();
    json!({
        // OTLP's JSON encoding writes 64-bit integers as strings.
        "timeUnixNano": (u128::from(event.at_unix_ms()) * 1_000_000).to_string(),
        "observedTimeUnixNano": observed_unix_nanos.to_string(),
        "severityNumber": severity,
        "severityText": text,
        "body": {"stringValue": event.name()},
        "attributes": attributes,
    })
}

fn attribute(key: &str, value: &TelemetryValue) -> Value {
    let value = match value {
        TelemetryValue::String(text) => json!({"stringValue": text}),
        TelemetryValue::Int(number) => json!({"intValue": number.to_string()}),
    };
    json!({"key": key, "value": value})
}
