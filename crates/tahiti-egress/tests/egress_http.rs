mod support;

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, StatusCode};
use support::{Fixture, inner_tls};
use tahiti_egress::{
    EgressAuditEvent, EgressClientErrorCode, EgressDecision, MAX_REDIRECTS, ProtocolDenial,
    RedirectDenial,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The latest redirect, protocol, or upstream decision; per-request start
/// and completion records are skipped.
fn last(fixture: &Fixture) -> EgressAuditEvent {
    fixture
        .audit
        .events()
        .into_iter()
        .rfind(|event| {
            !matches!(
                event.decision(),
                EgressDecision::UpstreamConnected
                    | EgressDecision::RequestStarted
                    | EgressDecision::RequestCompleted
            )
        })
        .expect("event")
}

/// The proxy records a refused handshake just after the guest sees it fail,
/// so wait briefly for the record.
async fn eventual_protocol_denial(fixture: &Fixture) -> Option<ProtocolDenial> {
    for _attempt in 0..50 {
        if let Some(denial) = last(fixture).protocol_denial() {
            return Some(denial);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    None
}

#[tokio::test]
async fn approved_https_redirects_between_approved_destinations_pass() {
    let fixture = Fixture::new().await;
    let identity = fixture.scoped_guest();
    let mut session = fixture.https(&identity, "mirror.example.com").await;

    assert_eq!(session.get("/ok").await.expect("get").body, "ok");
    for (case, location) in [
        ("public", "https://mirror2.example.com/ok"),
        ("relative", "/ok"),
        ("network-path", "//mirror2.example.com/ok"),
    ] {
        let reply = session
            .get(&format!("/redirect/{case}"))
            .await
            .expect("get");
        assert_eq!(reply.status, StatusCode::FOUND, "{case}");
        assert_eq!(reply.location.as_deref(), Some(location), "{case}");
        let event = last(&fixture);
        assert_eq!(event.decision(), EgressDecision::RedirectAllowed, "{case}");
        let target = if case == "relative" {
            "mirror.example.com:443"
        } else {
            "mirror2.example.com:443"
        };
        assert_eq!(event.destination(), Some(target), "{case}");
    }

    // The guest follows the redirect itself, through a new, checked tunnel.
    let mut followed = fixture.https(&identity, "mirror2.example.com").await;
    assert_eq!(followed.get("/ok").await.expect("follow").body, "ok");
}

#[tokio::test]
async fn unsafe_redirects_are_replaced_and_never_reach_the_guest() {
    let fixture = Fixture::new().await;
    let identity = fixture.scoped_guest();

    // Every redirect counts toward the per-tunnel limit, so each case gets a
    // fresh tunnel.
    for (case, reason) in [
        ("private", RedirectDenial::UnsafeAddress),
        ("downgrade", RedirectDenial::Downgrade),
        ("credentials", RedirectDenial::Credentials),
        ("ftp", RedirectDenial::UnsupportedScheme),
        ("javascript", RedirectDenial::UnsupportedScheme),
        ("literal", RedirectDenial::IpLiteral),
        ("mapped", RedirectDenial::IpLiteral),
        ("decimal", RedirectDenial::Malformed),
        ("unlisted", RedirectDenial::NotAllowed),
        ("backslash", RedirectDenial::Malformed),
        ("wrong-port", RedirectDenial::NotAllowed),
        ("unresolvable", RedirectDenial::ResolutionFailed),
    ] {
        let mut session = fixture.https(&identity, "mirror.example.com").await;
        let reply = session
            .get(&format!("/redirect/{case}"))
            .await
            .expect("get");
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{case}");
        assert_eq!(
            reply.location, None,
            "{case}: the target never reaches the guest"
        );
        assert_eq!(reply.body, "", "{case}");
        let event = last(&fixture);
        assert_eq!(event.decision(), EgressDecision::RedirectDenied, "{case}");
        assert_eq!(event.redirect_denial(), Some(reason), "{case}");
        assert_eq!(
            session.get("/ok").await.expect("get").body,
            "ok",
            "{case}: the tunnel survives a withheld redirect"
        );
    }
}

#[tokio::test]
async fn redirects_are_limited_per_tunnel() {
    let fixture = Fixture::new().await;
    let identity = fixture.scoped_guest();
    let mut session = fixture.https(&identity, "mirror.example.com").await;
    for _hop in 0..MAX_REDIRECTS {
        let reply = session.get("/redirect/relative").await.expect("get");
        assert_eq!(reply.status, StatusCode::FOUND);
    }
    let reply = session.get("/redirect/relative").await.expect("get");
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(
        last(&fixture).redirect_denial(),
        Some(RedirectDenial::LimitExceeded)
    );
}

#[tokio::test]
async fn nested_connect_upgrades_and_foreign_hosts_are_refused() {
    let fixture = Fixture::new().await;
    let identity = fixture.scoped_guest();
    let mut session = fixture.https(&identity, "mirror.example.com").await;

    let request = |method: &str, uri: &str, headers: &[(&str, &str)]| {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(Full::new(Bytes::new())).expect("request")
    };
    for (request, status, denial) in [
        (
            request(
                "CONNECT",
                "evil.example.net:443",
                &[("host", "evil.example.net:443")],
            ),
            StatusCode::METHOD_NOT_ALLOWED,
            ProtocolDenial::NestedConnect,
        ),
        (
            request(
                "GET",
                "/socket",
                &[
                    ("host", "mirror.example.com"),
                    ("connection", "Upgrade"),
                    ("upgrade", "websocket"),
                    ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
                    ("sec-websocket-version", "13"),
                ],
            ),
            StatusCode::FORBIDDEN,
            ProtocolDenial::Upgrade,
        ),
        (
            request(
                "GET",
                "/",
                &[("host", "mirror.example.com"), ("upgrade", "h2c")],
            ),
            StatusCode::FORBIDDEN,
            ProtocolDenial::Upgrade,
        ),
        (
            request("GET", "/ok", &[("host", "evil.example.net")]),
            StatusCode::FORBIDDEN,
            ProtocolDenial::HostMismatch,
        ),
        (
            request("GET", "/ok", &[("host", "mirror.example.com:8443")]),
            StatusCode::FORBIDDEN,
            ProtocolDenial::HostMismatch,
        ),
        (
            request(
                "GET",
                "https://evil.example.net/ok",
                &[("host", "mirror.example.com")],
            ),
            StatusCode::FORBIDDEN,
            ProtocolDenial::HostMismatch,
        ),
        (
            request(
                "GET",
                "http://mirror.example.com/ok",
                &[("host", "mirror.example.com")],
            ),
            StatusCode::FORBIDDEN,
            ProtocolDenial::HostMismatch,
        ),
    ] {
        let reply = session.send(request).await.expect("reply");
        assert_eq!(reply.status, status, "{denial:?}");
        let event = last(&fixture);
        assert_eq!(
            event.decision(),
            EgressDecision::ProtocolDenied,
            "{denial:?}"
        );
        assert_eq!(event.protocol_denial(), Some(denial));
    }
    fixture.assert_upstream_untouched();
    assert_eq!(
        session.get("/host").await.expect("get").body,
        "mirror.example.com"
    );
}

#[tokio::test]
async fn credential_urls_are_refused() {
    let fixture = Fixture::new().await;
    let identity = fixture.scoped_guest();
    let tunnel = fixture
        .client(&identity)
        .connect(fixture.address, "mirror.example.com:443")
        .await
        .expect("tunnel");
    let mut tls = inner_tls(
        tunnel,
        &identity,
        "mirror.example.com",
        &fixture.clock,
        &[b"http/1.1"],
    )
    .await
    .expect("tls");
    tls.write_all(
        b"GET https://user:secret@mirror.example.com/ok HTTP/1.1\r\nHost: mirror.example.com\r\n\r\n",
    )
    .await
    .expect("write");
    let mut response = Vec::new();
    let _read = tokio::time::timeout(Duration::from_secs(2), tls.read_to_end(&mut response)).await;
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.starts_with("HTTP/1.1 4"),
        "a credential-bearing URL is refused: {response:.60}"
    );
    fixture.assert_upstream_untouched();
}

#[tokio::test]
async fn hop_by_hop_and_proxy_credentials_never_reach_the_upstream() {
    let fixture = Fixture::new().await;
    let identity = fixture.scoped_guest();
    let mut session = fixture.https(&identity, "mirror.example.com").await;
    let request = Request::get("/ok")
        .header("host", "mirror.example.com")
        .header("proxy-authorization", "Basic c2VjcmV0")
        .header("proxy-connection", "keep-alive")
        .header("connection", "x-hop")
        .header("x-hop", "hop-only")
        .header("te", "trailers")
        .header("x-kept", "1")
        .body(Full::new(Bytes::new()))
        .expect("request");
    assert_eq!(session.send(request).await.expect("reply").body, "ok");
    let seen = fixture.upstream.last_headers.lock().expect("lock").clone();
    let names: Vec<&str> = seen.iter().map(|(name, _)| name.as_str()).collect();
    assert!(names.contains(&"x-kept"), "{names:?}");
    for removed in ["proxy-authorization", "proxy-connection", "x-hop", "te"] {
        assert!(
            !names.contains(&removed),
            "{removed} reached the upstream: {names:?}"
        );
    }
}

#[tokio::test]
async fn non_tls_and_non_http_inside_the_tunnel_are_refused() {
    let fixture = Fixture::new().await;
    let identity = fixture.scoped_guest();

    // Plain HTTP where TLS is required.
    let mut tunnel = fixture
        .client(&identity)
        .connect(fixture.address, "mirror.example.com:443")
        .await
        .expect("tunnel");
    tunnel
        .write_all(b"GET /ok HTTP/1.1\r\nHost: mirror.example.com\r\n\r\n")
        .await
        .expect("write");
    let mut response = Vec::new();
    let _read =
        tokio::time::timeout(Duration::from_secs(2), tunnel.read_to_end(&mut response)).await;
    assert!(!String::from_utf8_lossy(&response).contains("ok"));
    assert_eq!(
        eventual_protocol_denial(&fixture).await,
        Some(ProtocolDenial::TlsHandshake)
    );

    // TLS offering only HTTP/2.
    let tunnel = fixture
        .client(&identity)
        .connect(fixture.address, "mirror.example.com:443")
        .await
        .expect("tunnel");
    assert!(
        inner_tls(
            tunnel,
            &identity,
            "mirror.example.com",
            &fixture.clock,
            &[b"h2"]
        )
        .await
        .is_err(),
        "only http/1.1 is negotiated"
    );
    assert_eq!(
        eventual_protocol_denial(&fixture).await,
        Some(ProtocolDenial::TlsHandshake)
    );

    // TLS, then bytes that are not HTTP.
    let tunnel = fixture
        .client(&identity)
        .connect(fixture.address, "mirror.example.com:443")
        .await
        .expect("tunnel");
    let mut tls = inner_tls(
        tunnel,
        &identity,
        "mirror.example.com",
        &fixture.clock,
        &[b"http/1.1"],
    )
    .await
    .expect("tls");
    tls.write_all(b"SSH-2.0-OpenSSH_9.6\r\n\r\n")
        .await
        .expect("write");
    let mut response = Vec::new();
    let _read = tokio::time::timeout(Duration::from_secs(2), tls.read_to_end(&mut response)).await;
    assert!(!String::from_utf8_lossy(&response).contains("SSH"));
    fixture.assert_upstream_untouched();
}

#[tokio::test]
async fn the_upstream_certificate_is_verified_for_the_destination() {
    let fixture = Fixture::new().await;
    let identity = fixture.scoped_guest();
    // Allowlisted and public, but the upstream's certificate does not cover
    // this name.
    let error = fixture
        .client(&identity)
        .connect(fixture.address, "unverified.example.com:443")
        .await
        .expect_err("unverifiable upstream");
    assert_eq!(error.code(), EgressClientErrorCode::Unavailable);
    let event = last(&fixture);
    assert_eq!(event.decision(), EgressDecision::UpstreamFailed);
    assert_eq!(
        event
            .upstream_tls()
            .and_then(tahiti_egress::UpstreamTlsTelemetry::failure_reason),
        Some(tahiti_egress::UpstreamFailureReason::TlsHandshakeFailed),
        "certificate verification errors must not be misclassified as hybrid handshake failures"
    );
}

/// Stores every record except redirect decisions, which fail.
#[derive(Default)]
struct FailOnRedirect {
    inner: tahiti_egress::MemoryEgressAuditSink,
}

impl tahiti_egress::EgressAuditSink for FailOnRedirect {
    fn record(&self, event: &EgressAuditEvent) -> Result<(), tahiti_egress::EgressAuditError> {
        if matches!(
            event.decision(),
            EgressDecision::RedirectAllowed | EgressDecision::RedirectDenied
        ) {
            return Err(tahiti_egress::EgressAuditError);
        }
        self.inner.record(event)
    }
}

#[tokio::test]
async fn audit_failure_on_a_redirect_fails_closed() {
    let fixture = Fixture::build(
        Arc::new(support::resolving_policy()),
        Some(Arc::new(FailOnRedirect::default())),
    )
    .await;
    let identity = fixture.scoped_guest();
    let mut session = fixture.https(&identity, "mirror.example.com").await;
    let reply = session.get("/redirect/public").await.expect("get");
    assert_eq!(
        reply.status,
        StatusCode::FORBIDDEN,
        "an unrecorded redirect is refused"
    );
    assert_eq!(reply.location, None);
}

fn tls12_only_client_hello() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x42; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x04, 0xc0, 0x2c, 0xc0, 0x30]);
    body.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
    let mut handshake = vec![0x01];
    let body_len = u32::try_from(body.len()).expect("len");
    handshake.extend_from_slice(&body_len.to_be_bytes()[1..4]);
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x03];
    let rec_len = u16::try_from(handshake.len()).expect("len");
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[tokio::test]
async fn egress_endpoints_reject_tls12_only_client_hello() {
    let fixture = Fixture::new().await;
    let hello = tls12_only_client_hello();

    // 1. Outer guest-facing mTLS listener rejects TLS 1.2.
    let mut outer = tokio::net::TcpStream::connect(fixture.address)
        .await
        .expect("connect");
    outer.write_all(&hello).await.expect("write");
    let mut reply = Vec::new();
    let _read = tokio::time::timeout(Duration::from_secs(2), outer.read_to_end(&mut reply)).await;
    assert!(
        reply.is_empty() || reply[0] == 0x15,
        "egress mTLS listener must reject TLS 1.2 ClientHello, got {:?}",
        reply.first()
    );

    // 2. Inner TLS interception server rejects TLS 1.2 and records TlsHandshake denial.
    let identity = fixture.scoped_guest();
    let mut tunnel = fixture
        .client(&identity)
        .connect(fixture.address, "mirror.example.com:443")
        .await
        .expect("tunnel");
    tunnel.write_all(&hello).await.expect("write");
    let mut inner_reply = Vec::new();
    let _read =
        tokio::time::timeout(Duration::from_secs(2), tunnel.read_to_end(&mut inner_reply)).await;
    assert!(
        inner_reply.is_empty() || inner_reply[0] == 0x15,
        "egress interception server must reject TLS 1.2 ClientHello, got {:?}",
        inner_reply.first()
    );
    assert_eq!(
        eventual_protocol_denial(&fixture).await,
        Some(ProtocolDenial::TlsHandshake)
    );
    fixture.assert_upstream_untouched();
}

#[tokio::test]
async fn egress_client_server_interception_and_upstream_negotiate_x25519_mlkem768() {
    let fixture = Fixture::new().await;
    let identity = fixture.scoped_guest();

    // 1. Outer egress client <-> proxy mTLS link negotiates X25519MLKEM768.
    let tunnel = fixture
        .client(&identity)
        .connect(fixture.address, "mirror.example.com:443")
        .await
        .expect("tunnel");
    assert_eq!(
        tunnel
            .get_ref()
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(rustls::crypto::SupportedKxGroup::name),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "outer egress client/server mTLS must negotiate X25519MLKEM768"
    );

    // 2. Inner guest <-> proxy interception TLS link negotiates X25519MLKEM768.
    let tls = inner_tls(
        tunnel,
        &identity,
        "mirror.example.com",
        &fixture.clock,
        &[b"http/1.1"],
    )
    .await
    .expect("inner tls");
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(rustls::crypto::SupportedKxGroup::name),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "egress interception TLS must negotiate X25519MLKEM768"
    );

    // 3. Egress proxy upstream leg <-> upstream server negotiates X25519MLKEM768.
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await
            .expect("http1 handshake");
    tokio::spawn(connection);
    let request = Request::get("/ok")
        .header("host", "mirror.example.com")
        .body(Full::new(Bytes::new()))
        .expect("request");
    let response = sender.send_request(request).await.expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        *fixture.upstream.last_kx_group.lock().expect("lock"),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "egress upstream leg must negotiate X25519MLKEM768"
    );
}
