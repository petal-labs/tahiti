//! The guest's loopback forwarder (ADR-059): ordinary tools send `CONNECT`
//! to it, and it reaches the real proxy with the bundle's egress identity.

mod support;

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, ServerName, pem::PemObject as _};
use support::{Fixture, LEASE_MS, NOW_MS};
use tahiti_egress::EgressDecision;
use tahiti_guest_channel::{
    ClockTimeProvider, EgressForwarder, EgressGrant, GuestBundle, MAX_FORWARDED_HEAD_BYTES,
};
use tahiti_manager::{FakeClock, LeaseTarget};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsConnector;

/// Issues a lease's egress bundle naming `proxy`, and registers its grant,
/// as the service does.
fn bundle(
    fixture: &Fixture,
    target: &LeaseTarget,
    proxy: SocketAddr,
    previous: Option<&EgressGrant>,
) -> (GuestBundle, EgressGrant) {
    let issued = fixture
        .issuer
        .issue_egress(&fixture.manager, &fixture.owner, target, proxy, previous)
        .expect("issue");
    let grant = issued.egress_grant().expect("grant").clone();
    fixture.proxy.register(grant.clone()).expect("register");
    (issued.into_parts().0, grant)
}

async fn forwarder(bundle: &GuestBundle, clock: &FakeClock) -> (EgressForwarder, SocketAddr) {
    let forwarder = EgressForwarder::new(bundle, clock.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let serving = forwarder.clone();
    tokio::spawn(async move { serving.serve(listener).await });
    (forwarder, address)
}

/// Sends `head` to the forwarder and reads the response head, as a tool
/// honouring `HTTPS_PROXY` would.
async fn request(forwarder: SocketAddr, head: &[u8]) -> (String, BufReader<TcpStream>) {
    let mut stream = TcpStream::connect(forwarder).await.expect("connect");
    stream.write_all(head).await.expect("head");
    let mut reader = BufReader::new(stream);
    let mut status = String::new();
    let _read = reader.read_line(&mut status).await;
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line).await {
            Ok(0) | Err(_) => break,
            Ok(_) if line == "\r\n" => break,
            Ok(_) => {}
        }
    }
    (status.trim_end().to_owned(), reader)
}

async fn connect(forwarder: SocketAddr, host: &str) -> (String, BufReader<TcpStream>) {
    let head = format!(
        "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\n\r\n"
    );
    request(forwarder, head.as_bytes()).await
}

/// GETs `path` on `host` inside an established tunnel, trusting only the
/// bundle's interception authority.
async fn get(
    tunnel: BufReader<TcpStream>,
    bundle: &GuestBundle,
    host: &str,
    path: &str,
    clock: &FakeClock,
) -> String {
    let authority = CertificateDer::from_pem_slice(
        bundle
            .egress_interception_authority_pem()
            .expect("authority")
            .as_bytes(),
    )
    .expect("pem");
    let mut roots = RootCertStore::empty();
    roots.add(authority).expect("root");
    let mut config = ClientConfig::builder_with_details(
        Arc::new(rustls::crypto::ring::default_provider()),
        Arc::new(ClockTimeProvider::new(Arc::new(clock.clone()))),
    )
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from(host.to_owned()).expect("name"),
            tunnel.into_inner(),
        )
        .await
        .expect("the tool trusts the destination certificate");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("http handshake");
    tokio::spawn(connection);
    let response = sender
        .send_request(
            Request::get(path)
                .header("host", host)
                .body(Full::new(Bytes::new()))
                .expect("request"),
        )
        .await
        .expect("response");
    let body = response.into_body().collect().await.expect("body");
    String::from_utf8_lossy(&body.to_bytes()).into_owned()
}

#[tokio::test]
async fn a_tool_reaches_an_allowed_destination_through_the_forwarder() {
    let fixture = Fixture::new().await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let (bundle, _grant) = bundle(&fixture, &target, fixture.address, None);
    let (_forwarder, address) = forwarder(&bundle, &fixture.clock).await;

    let (status, tunnel) = connect(address, "mirror.example.com").await;
    assert_eq!(status, "HTTP/1.1 200 Connection Established");
    let body = get(tunnel, &bundle, "mirror.example.com", "/ok", &fixture.clock).await;
    assert_eq!(body, "ok");
    assert!(fixture.decisions().contains(&EgressDecision::Allowed));
}

#[tokio::test]
async fn a_destination_the_policy_denies_gets_the_proxys_refusal() {
    let fixture = Fixture::new().await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let (bundle, _grant) = bundle(&fixture, &target, fixture.address, None);
    let (_forwarder, address) = forwarder(&bundle, &fixture.clock).await;

    let (status, _tunnel) = connect(address, "evil.example.net").await;
    assert_eq!(status, "HTTP/1.1 403 Forbidden");
    fixture.assert_nothing_dialed();
}

#[tokio::test]
async fn without_egress_the_forwarder_refuses_and_reaches_nothing() {
    let fixture = Fixture::new().await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let (plain, _credential) = fixture
        .issuer
        .issue(&fixture.manager, &fixture.owner, &target)
        .expect("issue")
        .into_parts();
    let (forwarder, address) = forwarder(&plain, &fixture.clock).await;
    assert!(!forwarder.is_active());

    let (status, _tunnel) = connect(address, "mirror.example.com").await;
    assert_eq!(status, "HTTP/1.1 503 Service Unavailable");
    assert!(fixture.audit.events().is_empty(), "the proxy saw nothing");
}

#[tokio::test]
async fn only_bounded_connect_requests_are_forwarded() {
    let fixture = Fixture::new().await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let (bundle, _grant) = bundle(&fixture, &target, fixture.address, None);
    let (_forwarder, address) = forwarder(&bundle, &fixture.clock).await;

    let (status, _stream) = request(
        address,
        b"GET http://mirror.example.com/ok HTTP/1.1\r\nHost: mirror.example.com\r\n\r\n",
    )
    .await;
    assert_eq!(status, "HTTP/1.1 405 Method Not Allowed");
    for head in [
        &b"CONNECT mirror.example.com HTTP/1.1\r\n\r\n"[..],
        b"CONNECT mirror.example.com:0 HTTP/1.1\r\n\r\n",
        b"CONNECT mirror.example.com:443 HTTP/2\r\n\r\n",
        b"CONNECT user@mirror.example.com:443 HTTP/1.1\r\n\r\n",
        b"CONNECT mirror.example.com:443\r\nHTTP/1.1\r\n\r\n",
        b"CONNECT mirror.example.com:443 HTTP/1.1\n\n",
        b"\x16\x03\x01\x02\x00\r\n\r\n",
    ] {
        let (status, _stream) = request(address, head).await;
        assert_eq!(
            status,
            "HTTP/1.1 400 Bad Request",
            "{:?}",
            String::from_utf8_lossy(head)
        );
    }
    let mut oversized = b"CONNECT mirror.example.com:443 HTTP/1.1\r\n".to_vec();
    while oversized.len() <= MAX_FORWARDED_HEAD_BYTES {
        oversized.extend_from_slice(b"X-Padding: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
    }
    oversized.extend_from_slice(b"\r\n");
    let (status, _stream) = request(address, &oversized).await;
    assert_eq!(status, "HTTP/1.1 400 Bad Request");
    assert!(fixture.audit.events().is_empty(), "the proxy saw nothing");
}

#[tokio::test]
async fn a_rotated_bundle_keeps_the_forwarder_working_past_the_first_expiry() {
    let fixture = Fixture::new().await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let (first, first_grant) = bundle(&fixture, &target, fixture.address, None);
    let (rotated, rotated_address) = forwarder(&first, &fixture.clock).await;
    let (_stale, stale_address) = forwarder(&first, &fixture.clock).await;

    // Halfway through, the lease is renewed and its bundle reissued.
    fixture.clock.set(NOW_MS + LEASE_MS / 2);
    fixture
        .manager
        .renew(&fixture.owner, &target, LEASE_MS)
        .expect("renew");
    let (second, _grant) = bundle(&fixture, &target, fixture.address, Some(&first_grant));
    rotated.rotate(&second).expect("rotate");

    // Another lease's bundle never replaces this one.
    let other_target = fixture.lease(&fixture.owner, "lease-2", "sandbox-2");
    let (other, _grant) = bundle(&fixture, &other_target, fixture.address, None);
    assert!(rotated.rotate(&other).is_err());

    // Past the first bundle's expiry, only the rotated forwarder works, and
    // the tool still trusts the authority it read from the first bundle.
    fixture
        .clock
        .set(first.not_after_unix_seconds() * 1_000 + 60_000);
    let (status, tunnel) = connect(rotated_address, "mirror.example.com").await;
    assert_eq!(status, "HTTP/1.1 200 Connection Established");
    let body = get(tunnel, &first, "mirror.example.com", "/ok", &fixture.clock).await;
    assert_eq!(body, "ok");
    let (status, _tunnel) = connect(stale_address, "mirror.example.com").await;
    assert_eq!(status, "HTTP/1.1 503 Service Unavailable");
}

#[tokio::test]
async fn a_released_lease_is_refused_through_the_forwarder() {
    let fixture = Fixture::new().await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let (bundle, _grant) = bundle(&fixture, &target, fixture.address, None);
    let (_forwarder, address) = forwarder(&bundle, &fixture.clock).await;
    fixture
        .manager
        .release(&fixture.owner, &target)
        .expect("release");

    let (status, _tunnel) = connect(address, "mirror.example.com").await;
    assert_eq!(status, "HTTP/1.1 403 Forbidden");
    fixture.assert_nothing_dialed();
}

/// Relays to the proxy, or drops every connection while `down` is set.
async fn flaky_relay(proxy: SocketAddr, down: Arc<AtomicBool>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((mut inbound, _peer)) = listener.accept().await {
            if down.load(Ordering::SeqCst) {
                drop(inbound);
                continue;
            }
            tokio::spawn(async move {
                if let Ok(mut outbound) = TcpStream::connect(proxy).await {
                    let _copied = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });
    address
}

#[tokio::test]
async fn a_proxy_outage_fails_each_request_and_the_forwarder_recovers() {
    let fixture = Fixture::new().await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let down = Arc::new(AtomicBool::new(true));
    let relay = flaky_relay(fixture.address, Arc::clone(&down)).await;
    let (bundle, _grant) = bundle(&fixture, &target, relay, None);
    let (_forwarder, address) = forwarder(&bundle, &fixture.clock).await;

    let (status, _tunnel) = connect(address, "mirror.example.com").await;
    assert_eq!(status, "HTTP/1.1 502 Bad Gateway");

    down.store(false, Ordering::SeqCst);
    let (status, tunnel) = connect(address, "mirror.example.com").await;
    assert_eq!(status, "HTTP/1.1 200 Connection Established");
    let body = get(tunnel, &bundle, "mirror.example.com", "/ok", &fixture.clock).await;
    assert_eq!(body, "ok");
}

#[tokio::test]
async fn the_forwarder_serves_only_loopback() {
    let fixture = Fixture::new().await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let (bundle, _grant) = bundle(&fixture, &target, fixture.address, None);
    let forwarder = EgressForwarder::new(&bundle, fixture.clock.clone());
    let listener = TcpListener::bind("0.0.0.0:0").await.expect("bind");
    let served = tokio::time::timeout(std::time::Duration::from_secs(1), forwarder.serve(listener))
        .await
        .expect("refused at once rather than serving");
    assert!(served.is_err());
}

/// A stand-in proxy with the real proxy's server identity that records the
/// request head it receives and refuses.
async fn recording_proxy(
    fixture: &Fixture,
) -> (SocketAddr, tokio::sync::oneshot::Receiver<Vec<u8>>) {
    let identity = fixture
        .issuer
        .issue_proxy_identity()
        .expect("proxy identity");
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("versions")
    .with_no_client_auth()
    .with_single_cert(
        vec![identity.certificate().clone()],
        identity.private_key().clone_key(),
    )
    .expect("config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let (sender, receiver) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (stream, _peer) = listener.accept().await.expect("accept");
        let mut tls = BufReader::new(acceptor.accept(stream).await.expect("tls"));
        let mut head = Vec::new();
        loop {
            let mut line = Vec::new();
            tls.read_until(b'\n', &mut line).await.expect("line");
            head.extend_from_slice(&line);
            if line == b"\r\n" || line.is_empty() {
                break;
            }
        }
        let _sent = sender.send(head);
        let _refused = tls
            .get_mut()
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await;
    });
    (address, receiver)
}

#[tokio::test]
async fn only_the_destination_crosses_to_the_proxy() {
    let fixture = Fixture::new().await;
    let target = fixture.lease(&fixture.owner, "lease-1", "sandbox-1");
    let (proxy, head) = recording_proxy(&fixture).await;
    let (bundle, _grant) = bundle(&fixture, &target, proxy, None);
    let (_forwarder, address) = forwarder(&bundle, &fixture.clock).await;

    let (status, _tunnel) = connect(address, "mirror.example.com").await;
    assert_eq!(
        status, "HTTP/1.1 403 Forbidden",
        "the proxy's answer is relayed"
    );
    assert_eq!(
        String::from_utf8(head.await.expect("head")).expect("utf-8"),
        "CONNECT mirror.example.com:443 HTTP/1.1\r\nHost: mirror.example.com:443\r\n\r\n",
        "the tool's proxy credentials and other headers stay in the guest"
    );
}
