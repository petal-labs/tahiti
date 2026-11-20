mod support;

use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use support::{
    ALLOWED_REQUEST_HEADERS, FakeServer, IDENTITY_KEYS, Received, SECRET, Tls, fixtures, hang_once,
};
use tahiti_client::{Client, ClientError, ClientErrorKind, IdempotencyKey, OPERATIONS};
use tahiti_protocol::{
    DirectoryCreateRequest, ExecRequest, FileListRequest, FileReadRequest, FileWriteRequest,
    LeaseRenewRequest, SandboxSpec,
};

/// Runs one fixture's operation. Inputs decode through the closed request
/// models, so a field the model lacks, such as a tenant, never reaches the
/// client.
async fn call(client: &Client, operation: &str, input: &Value) -> Result<Value, ClientError> {
    fn typed<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T, ClientError> {
        serde_json::from_value(value.clone()).map_err(|_error| ClientError::invalid_request())
    }
    fn json<T: Serialize>(value: &T) -> Value {
        serde_json::to_value(value).expect("result JSON")
    }
    let request = &input["request"];
    let lease = input["lease_id"].as_str().unwrap_or_default();
    match operation {
        "create_sandbox" => {
            let key = IdempotencyKey::new(input["idempotency_key"].as_str().expect("key"))?;
            let spec: SandboxSpec = typed(request)?;
            client
                .create_sandbox(&key, &spec)
                .await
                .map(|value| json(&value))
        }
        "release_sandbox" => {
            let key = IdempotencyKey::new(input["idempotency_key"].as_str().expect("key"))?;
            let sandbox_id = input["sandbox_id"].as_str().expect("sandbox id");
            client
                .release_sandbox(&key, sandbox_id)
                .await
                .map(|value| json(&value))
        }
        "exec" => {
            let exec: ExecRequest = typed(request)?;
            client.exec(lease, &exec).await.map(|()| Value::Null)
        }
        "read_file" => {
            let read: FileReadRequest = typed(request)?;
            client
                .read_file(lease, &read)
                .await
                .map(|value| json(&value))
        }
        "list_files" => {
            let list: FileListRequest = typed(request)?;
            client
                .list_files(lease, &list)
                .await
                .map(|value| json(&value))
        }
        "write_file" => {
            let write: FileWriteRequest = typed(request)?;
            let content = input["content"].as_str().expect("content").as_bytes();
            client
                .write_file(lease, &write, content)
                .await
                .map(|value| json(&value))
        }
        "create_directory" => {
            let mkdir: DirectoryCreateRequest = typed(request)?;
            client
                .create_directory(lease, &mkdir)
                .await
                .map(|value| json(&value))
        }
        "get_lease" => client.get_lease(lease).await.map(|value| json(&value)),
        "renew_lease" => {
            let renew: LeaseRenewRequest = typed(request)?;
            client
                .renew_lease(lease, &renew)
                .await
                .map(|value| json(&value))
        }
        other => panic!("unknown operation {other}"),
    }
}

/// The request must match the fixture exactly and carry no identity.
fn assert_request(name: &str, expected: &Value, received: &Received) {
    assert_eq!(received.method, expected["method"], "{name}: method");
    assert_eq!(received.path, expected["path"], "{name}: path");
    for (header, value) in expected["headers"].as_object().expect("headers") {
        assert_eq!(
            received.header(header),
            value.as_str(),
            "{name}: header {header}"
        );
    }
    for (header, value) in expected["header_json"].as_object().into_iter().flatten() {
        let sent: Value =
            serde_json::from_str(received.header(header).expect("JSON header")).expect("JSON");
        assert_eq!(&sent, value, "{name}: header {header}");
    }
    for (header, _value) in &received.headers {
        assert!(
            ALLOWED_REQUEST_HEADERS.contains(&header.as_str()),
            "{name}: unexpected header {header}"
        );
    }
    if let Some(content) = expected["content"].as_str() {
        assert_eq!(
            received.body.as_ref(),
            content.as_bytes(),
            "{name}: content"
        );
    } else if expected["json"].is_null() {
        assert!(received.body.is_empty(), "{name}: no body");
    } else {
        let body: Value = serde_json::from_slice(&received.body).expect("JSON body");
        assert_eq!(body, expected["json"], "{name}: body");
        let object = body.as_object().expect("object body");
        for key in IDENTITY_KEYS {
            assert!(!object.contains_key(key), "{name}: body names {key}");
        }
    }
}

fn assert_outcome(name: &str, expect: &Value, outcome: Result<Value, ClientError>) {
    match (&expect["error"], outcome) {
        (Value::Null, Ok(result)) => assert_eq!(result, expect["result"], "{name}: result"),
        (Value::Null, Err(error)) => panic!("{name}: unexpected error {error}"),
        (expected, Ok(result)) => panic!("{name}: expected {expected}, got {result}"),
        (expected, Err(error)) => {
            assert_eq!(error.kind().as_str(), expected["kind"], "{name}: kind");
            assert_eq!(
                error.status().map(u64::from),
                expected["status"].as_u64(),
                "{name}: status"
            );
            assert_eq!(
                error
                    .code()
                    .map(|code| serde_json::to_value(code).expect("code")),
                expected.get("code").cloned(),
                "{name}: code"
            );
            let text = format!("{error} {error:?}");
            assert!(!text.contains(SECRET), "{name}: error echoes the response");
            assert!(
                !text.contains("attacker"),
                "{name}: error echoes the request"
            );
        }
    }
}

#[tokio::test]
async fn rust_client_passes_the_shared_golden_exchanges() {
    let server = FakeServer::start(Tls::bind(false).await);
    let client =
        Client::new(&server.url, std::slice::from_ref(&server.root), None).expect("client");
    let fixtures = fixtures();
    assert!(fixtures.len() >= 30, "golden exchanges are missing");
    for (name, fixture) in &fixtures {
        server.set_fixture(fixture);
        let operation = fixture["operation"].as_str().expect("operation");
        let outcome = call(&client, operation, &fixture["input"]).await;
        let received = server.take_received();
        if fixture["request"].is_null() {
            assert!(received.is_empty(), "{name}: an invalid request was sent");
        } else {
            assert_eq!(received.len(), 1, "{name}: exactly one request");
            assert_request(name, &fixture["request"], &received[0]);
        }
        assert_outcome(name, &fixture["expect"], outcome);
    }
}

#[test]
fn operations_match_the_published_contract_and_fixtures() {
    let contract = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../protocol/openapi.yaml"),
    )
    .expect("published contract");
    let published: Vec<&str> = contract
        .lines()
        .filter_map(|line| line.trim().strip_prefix("operationId: "))
        .collect();
    let mut sorted_published = published.clone();
    sorted_published.sort_unstable();
    let mut implemented: Vec<&str> = OPERATIONS.iter().map(|(id, _name)| *id).collect();
    implemented.sort_unstable();
    assert_eq!(implemented, sorted_published, "client and contract drifted");
    for (_id, name) in OPERATIONS {
        let succeeds = fixtures().iter().any(|(_file, fixture)| {
            fixture["operation"] == name && fixture["expect"]["error"].is_null()
        });
        assert!(succeeds, "{name} has no golden success exchange");
    }
}

#[test]
fn only_https_endpoints_without_credentials_or_paths_are_accepted() {
    for url in [
        "http://localhost:8443",
        "https://user:pass@localhost:8443",
        "https://localhost:8443/prefix",
        "https://localhost:8443?tenant=attacker",
        "https://",
        "localhost:8443",
    ] {
        let error = Client::new(url, &[], None).expect_err(url);
        assert_eq!(error.kind(), ClientErrorKind::InvalidRequest, "{url}");
        assert!(!error.to_string().contains("attacker"), "{url}");
    }
}

#[tokio::test]
async fn mutual_tls_identity_is_presented_and_required() {
    let tls = Tls::bind(true).await;
    let identity = tls.client_identity();
    let server = FakeServer::start(tls);
    let lease = fixtures()
        .into_iter()
        .find(|(name, _fixture)| name == "get-lease")
        .expect("lease fixture")
        .1;
    server.set_fixture(&lease);

    let anonymous =
        Client::new(&server.url, std::slice::from_ref(&server.root), None).expect("client");
    let error = anonymous
        .get_lease("lease_01")
        .await
        .expect_err("no identity");
    assert_eq!(error.kind(), ClientErrorKind::Transport);

    let authenticated = Client::new(
        &server.url,
        std::slice::from_ref(&server.root),
        Some(identity),
    )
    .expect("client");
    authenticated
        .get_lease("lease_01")
        .await
        .expect("mutual TLS succeeds");
}

#[tokio::test]
async fn an_untrusted_server_certificate_is_refused() {
    let server = FakeServer::start(Tls::bind(false).await);
    let other = Tls::bind(false).await;
    let client = Client::new(&server.url, std::slice::from_ref(&other.root), None).expect("client");
    let error = client.get_lease("lease_01").await.expect_err("untrusted");
    assert_eq!(error.kind(), ClientErrorKind::Transport);
    assert!(server.take_received().is_empty());
}

#[tokio::test]
async fn dropping_a_call_cancels_the_request_on_the_wire() {
    let tls = Tls::bind(false).await;
    let client = Client::new(&tls.url(), std::slice::from_ref(&tls.root), None).expect("client");
    let (seen, closed) = hang_once(tls).await;
    let call = tokio::spawn(async move { client.get_lease("lease_01").await });
    seen.await.expect("request reached the server");
    call.abort();
    tokio::time::timeout(Duration::from_secs(5), closed)
        .await
        .expect("cancellation closes the connection")
        .expect("closed");
}

#[tokio::test]
async fn a_call_past_its_deadline_fails_with_timeout() {
    let tls = Tls::bind(false).await;
    let client = Client::new(&tls.url(), std::slice::from_ref(&tls.root), None)
        .expect("client")
        .with_timeout(Duration::from_millis(200));
    let (_seen, closed) = hang_once(tls).await;
    let error = client.get_lease("lease_01").await.expect_err("deadline");
    assert_eq!(error.kind(), ClientErrorKind::Timeout);
    tokio::time::timeout(Duration::from_secs(5), closed)
        .await
        .expect("the timed-out connection is closed")
        .expect("closed");
}
