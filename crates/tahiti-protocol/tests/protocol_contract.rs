use serde::{Deserialize, Serialize};
use tahiti_protocol::{
    ErrorCode, ErrorEnvelope, ExecRequest, FileListRequest, FileListing, FileReadRequest,
    FileReadResult, Lease, MAX_LIST_ENTRIES, MAX_MESSAGE_BYTES, MAX_READ_BYTES, PROTOCOL_MAJOR,
    PROTOCOL_MINOR, ProtocolVersion, SandboxSpec, SandboxStatus, Validate, decode, encode,
    negotiate,
};

const SPEC_FIXTURE: &[u8] = include_bytes!("../../../protocol/fixtures/sandbox-spec.json");
const STATUS_FIXTURE: &[u8] = include_bytes!("../../../protocol/fixtures/sandbox-status.json");
const LEASE_FIXTURE: &[u8] = include_bytes!("../../../protocol/fixtures/lease.json");
const EXEC_FIXTURE: &[u8] = include_bytes!("../../../protocol/fixtures/exec-request.json");
const ERROR_FIXTURE: &[u8] = include_bytes!("../../../protocol/fixtures/error-envelope.json");
const READ_FIXTURE: &[u8] = include_bytes!("../../../protocol/fixtures/file-read-request.json");
const LIST_FIXTURE: &[u8] = include_bytes!("../../../protocol/fixtures/file-list-request.json");
const LISTING_FIXTURE: &[u8] = include_bytes!("../../../protocol/fixtures/file-listing.json");
const RESULT_FIXTURE: &[u8] = include_bytes!("../../../protocol/fixtures/file-read-result.json");

fn assert_round_trip<T>(fixture: &[u8])
where
    T: for<'de> Deserialize<'de> + Serialize + Validate + PartialEq + std::fmt::Debug,
{
    let decoded: T = decode(fixture).expect("golden fixture should decode");
    let encoded = encode(&decoded).expect("model should encode");
    let round_tripped: T = decode(&encoded).expect("encoded model should decode");
    assert_eq!(round_tripped, decoded);

    let original_json: serde_json::Value =
        serde_json::from_slice(fixture).expect("fixture should be JSON");
    let encoded_json: serde_json::Value =
        serde_json::from_slice(&encoded).expect("encoding should be JSON");
    assert_eq!(encoded_json, original_json);
}

#[test]
fn golden_fixtures_round_trip_without_information_loss() {
    assert_round_trip::<SandboxSpec>(SPEC_FIXTURE);
    assert_round_trip::<SandboxStatus>(STATUS_FIXTURE);
    assert_round_trip::<Lease>(LEASE_FIXTURE);
    assert_round_trip::<ExecRequest>(EXEC_FIXTURE);
    assert_round_trip::<ErrorEnvelope>(ERROR_FIXTURE);
    assert_round_trip::<FileReadRequest>(READ_FIXTURE);
    assert_round_trip::<FileListRequest>(LIST_FIXTURE);
    assert_round_trip::<FileListing>(LISTING_FIXTURE);
    assert_round_trip::<FileReadResult>(RESULT_FIXTURE);
}

#[test]
fn negotiates_compatible_minor_and_rejects_incompatible_major() {
    let negotiated =
        negotiate(ProtocolVersion { major: 1, minor: 7 }).expect("same major should negotiate");
    assert_eq!(
        negotiated,
        ProtocolVersion {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
        }
    );

    let error = negotiate(ProtocolVersion { major: 2, minor: 0 })
        .expect_err("different major must fail closed");
    assert_eq!(error.envelope().code, ErrorCode::IncompatibleVersion);

    let payload = String::from_utf8(EXEC_FIXTURE.to_vec())
        .expect("fixture should be UTF-8")
        .replace("\"major\": 1", "\"major\": 2");
    let error = decode::<ExecRequest>(payload.as_bytes())
        .expect_err("model with a different major must fail closed");
    assert_eq!(error.envelope().code, ErrorCode::IncompatibleVersion);
}

#[test]
fn rejects_malformed_scopes() {
    let malformed_scopes = [
        "Admin".to_owned(),
        "fs..read".to_owned(),
        "network/egress".to_owned(),
        String::new(),
        "a.".repeat(33),
    ];
    for scope in malformed_scopes {
        let payload = String::from_utf8(EXEC_FIXTURE.to_vec())
            .expect("fixture should be UTF-8")
            .replace("fs.read", &scope);
        let error = decode::<ExecRequest>(payload.as_bytes())
            .expect_err("malformed scope must be rejected");
        assert_eq!(error.envelope().code, ErrorCode::InvalidRequest);
    }
}

#[test]
fn rejects_duplicate_scopes_and_invalid_exec_limits() {
    let duplicate_scope = String::from_utf8(EXEC_FIXTURE.to_vec())
        .expect("fixture should be UTF-8")
        .replace("[\"fs.read\"]", "[\"fs.read\", \"fs.read\"]");
    assert!(decode::<ExecRequest>(duplicate_scope.as_bytes()).is_err());

    for replacement in ["\"argv\": []", "\"timeout_ms\": 0"] {
        let needle = if replacement.starts_with("\"argv") {
            "\"argv\": [\"echo\", \"hello\"]"
        } else {
            "\"timeout_ms\": 5000"
        };
        let payload = String::from_utf8(EXEC_FIXTURE.to_vec())
            .expect("fixture should be UTF-8")
            .replace(needle, replacement);
        let error = decode::<ExecRequest>(payload.as_bytes())
            .expect_err("invalid exec limit must be rejected");
        assert_eq!(error.envelope().code, ErrorCode::InvalidRequest);
    }
}

#[test]
fn rejects_oversized_messages_before_parsing() {
    let payload = vec![b' '; MAX_MESSAGE_BYTES + 1];
    let error = decode::<ExecRequest>(&payload).expect_err("oversized message must fail");
    assert_eq!(error.envelope().code, ErrorCode::MessageTooLarge);
}

#[test]
fn rejects_unknown_privileged_fields() {
    let payload = String::from_utf8(EXEC_FIXTURE.to_vec())
        .expect("fixture should be UTF-8")
        .replace(
            "\"timeout_ms\": 5000",
            "\"timeout_ms\": 5000, \"privileged\": true",
        );
    let error =
        decode::<ExecRequest>(payload.as_bytes()).expect_err("unknown privileged field must fail");
    assert_eq!(error.envelope().code, ErrorCode::InvalidRequest);
}

#[test]
fn tenant_identity_cannot_be_asserted_by_request() {
    let payload = String::from_utf8(EXEC_FIXTURE.to_vec())
        .expect("fixture should be UTF-8")
        .replace(
            "\"timeout_ms\": 5000",
            "\"timeout_ms\": 5000, \"tenant_id\": \"attacker\"",
        );
    let error = decode::<ExecRequest>(payload.as_bytes())
        .expect_err("tenant identity must come from authenticated transport context");
    assert_eq!(error.envelope().code, ErrorCode::InvalidRequest);
}

#[test]
fn stable_error_envelope_does_not_echo_untrusted_input() {
    let payload = br#"{"version":{"major":1,"minor":0},"sandbox_id":"secret-value","argv":[],"timeout_ms":0,"scopes":["INVALID"]}"#;
    let error = decode::<ExecRequest>(payload).expect_err("invalid request must fail");
    let envelope = error.envelope();
    assert_eq!(envelope.code, ErrorCode::InvalidRequest);
    assert!(!envelope.message.contains("secret-value"));
    assert!(!envelope.message.contains("INVALID"));
}

#[test]
fn exec_cwd_is_optional_workspace_relative_and_bounded() {
    let request: ExecRequest = decode(EXEC_FIXTURE).expect("fixture should decode");
    assert_eq!(request.cwd.as_deref(), Some("src"));

    let without_cwd = String::from_utf8(EXEC_FIXTURE.to_vec())
        .expect("fixture should be UTF-8")
        .replace("\"cwd\": \"src\",", "");
    let request: ExecRequest = decode(without_cwd.as_bytes()).expect("cwd should be optional");
    assert_eq!(request.cwd, None);
    let encoded = String::from_utf8(encode(&request).expect("encode")).expect("utf8");
    assert!(
        !encoded.contains("cwd"),
        "absent cwd must not be serialized"
    );

    let oversized = "a/".repeat(512) + "a";
    for cwd in [
        "",
        "/etc",
        "..",
        "../escape",
        "nested/../../escape",
        "./nested",
        "nested/.",
        "nested//dir",
        "nested/",
        "nested\\u0000dir",
        oversized.as_str(),
    ] {
        let payload = String::from_utf8(EXEC_FIXTURE.to_vec())
            .expect("fixture should be UTF-8")
            .replace("\"cwd\": \"src\"", &format!("\"cwd\": \"{cwd}\""));
        let error =
            decode::<ExecRequest>(payload.as_bytes()).expect_err("unsafe cwd must be rejected");
        assert_eq!(error.envelope().code, ErrorCode::InvalidRequest, "{cwd}");
    }
}

#[test]
fn exec_environment_cannot_be_injected() {
    for field in [
        "\"env\": {\"LD_PRELOAD\": \"/tmp/evil.so\"}",
        "\"environment\": [\"PATH=/tmp\"]",
        "\"shell\": true",
    ] {
        let payload = String::from_utf8(EXEC_FIXTURE.to_vec())
            .expect("fixture should be UTF-8")
            .replace(
                "\"timeout_ms\": 5000",
                &format!("\"timeout_ms\": 5000, {field}"),
            );
        let error = decode::<ExecRequest>(payload.as_bytes())
            .expect_err("environment and shell fields must be rejected");
        assert_eq!(error.envelope().code, ErrorCode::InvalidRequest);
    }
}

fn fixture_with(fixture: &[u8], needle: &str, replacement: &str) -> String {
    let text = String::from_utf8(fixture.to_vec()).expect("fixture should be UTF-8");
    assert!(text.contains(needle), "fixture lacks {needle}");
    text.replace(needle, replacement)
}

#[test]
fn file_paths_are_workspace_relative() {
    for path in [
        "",
        "/etc/passwd",
        "..",
        "../escape",
        "src/../../x",
        "./src",
        "src//x",
        "src/",
        "a\\u0000b",
    ] {
        let read = fixture_with(READ_FIXTURE, "\"src/main.rs\"", &format!("\"{path}\""));
        let error = decode::<FileReadRequest>(read.as_bytes()).expect_err("unsafe read path");
        assert_eq!(error.envelope().code, ErrorCode::InvalidRequest, "{path}");
        let list = fixture_with(LIST_FIXTURE, "\"src\"", &format!("\"{path}\""));
        let error = decode::<FileListRequest>(list.as_bytes()).expect_err("unsafe list path");
        assert_eq!(error.envelope().code, ErrorCode::InvalidRequest, "{path}");
    }
    let root = fixture_with(LIST_FIXTURE, "\"path\": \"src\",", "");
    let request: FileListRequest = decode(root.as_bytes()).expect("absent list path is the root");
    assert_eq!(request.path, None);
}

#[test]
fn file_read_limits_are_bounded() {
    let limit = format!("\"max_bytes\": {}", MAX_READ_BYTES + 1);
    for (needle, replacement) in [
        ("\"max_bytes\": 32768", "\"max_bytes\": 0"),
        ("\"max_bytes\": 32768", limit.as_str()),
        ("\"offset\": 0", "\"offset\": 9223372036854775808"),
    ] {
        let payload = fixture_with(READ_FIXTURE, needle, replacement);
        let error = decode::<FileReadRequest>(payload.as_bytes()).expect_err("unbounded read");
        assert_eq!(
            error.envelope().code,
            ErrorCode::InvalidRequest,
            "{replacement}"
        );
    }
    for field in ["\"follow_symlinks\": true", "\"absolute\": true"] {
        let payload = fixture_with(
            READ_FIXTURE,
            "\"offset\": 0",
            &format!("\"offset\": 0, {field}"),
        );
        assert!(
            decode::<FileReadRequest>(payload.as_bytes()).is_err(),
            "{field}"
        );
    }
}

#[test]
fn file_listing_is_sorted_unique_and_bounded() {
    for (needle, replacement) in [
        ("\"name\": \"lib\"", "\"name\": \"zzz\""),
        ("\"name\": \"link\"", "\"name\": \"lib\""),
        ("\"name\": \"lib\"", "\"name\": \"a/b\""),
        ("\"name\": \"lib\"", "\"name\": \"..\""),
        ("\"name\": \"lib\"", "\"name\": \"\""),
    ] {
        let payload = fixture_with(LISTING_FIXTURE, needle, replacement);
        let error = decode::<FileListing>(payload.as_bytes()).expect_err("invalid listing");
        assert_eq!(
            error.envelope().code,
            ErrorCode::InvalidRequest,
            "{replacement}"
        );
    }
    let mut listing: FileListing = decode(LISTING_FIXTURE).expect("listing");
    let template = listing.entries[0].clone();
    listing.entries = (0..=MAX_LIST_ENTRIES)
        .map(|index| {
            let mut entry = template.clone();
            entry.name = format!("{index:05}");
            entry
        })
        .collect();
    assert!(listing.validate().is_err(), "listing over the entry bound");
}

#[test]
fn file_read_result_is_consistent() {
    for (needle, replacement) in [
        ("\"eof\": true", "\"eof\": false"),
        ("\"size\": 5", "\"size\": 3"),
        ("\"aGVsbG8=\"", "\"not base64!\""),
    ] {
        let payload = fixture_with(RESULT_FIXTURE, needle, replacement);
        let error = decode::<FileReadResult>(payload.as_bytes()).expect_err("inconsistent result");
        assert_eq!(
            error.envelope().code,
            ErrorCode::InvalidRequest,
            "{replacement}"
        );
    }
    let result: FileReadResult = decode(RESULT_FIXTURE).expect("result");
    assert_eq!(result.decoded_data().expect("data"), b"hello");
}
