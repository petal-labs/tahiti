//! Guest egress through the forwarder and the service's proxy, from a Kata
//! sandbox, with an ordinary tool (#177, ADR-059).
//!
//! Ignored by default. Run it with `--ignored` and these variables:
//! - `TAHITI_LIVE_URL`, `TAHITI_LIVE_ROOT`, and `TAHITI_LIVE_{A,B}_{CERT,KEY}`,
//!   as for `live_service.rs`. A's binding has exactly one egress rule,
//!   `api.github.com` on port 443; B's has none;
//! - `TAHITI_LIVE_GUEST_IMAGE`: the digest-pinned
//!   `deploy/images/guest-conformance` image, which carries curl;
//! - `TAHITI_LIVE_RUN`: a lowercase suffix that makes this run's keys and
//!   sandbox IDs unique;
//! - `TAHITI_LIVE_PROXY`: a local address forwarded to the service pod's
//!   proxy port, 8444, where the test replays a lease's egress identity;
//! - `KUBECONFIG`: a kubeconfig for the cluster, which the test uses only to
//!   observe the sandbox pods, their bundle Secrets, and the egress policy.
//!
//! Exec output is not returned (ADR-009), so every command writes what it
//! saw into the workspace, and the test reads it back through the guest.

use std::{process::Command, sync::Arc, time::Duration};

use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject as _};
use serde_json::Value;
use tahiti_client::{Client, ClientError, ClientErrorKind, ClientIdentity, IdempotencyKey};
use tahiti_protocol::{
    DirectoryCreateRequest, ErrorCode, ExecRequest, FileListRequest, FileReadRequest,
    LeaseRenewRequest, MAX_READ_BYTES, ProtocolVersion, SandboxClaim, SandboxSpec, SandboxState,
};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

const NAMESPACE: &str = "tahiti-sandboxes";
const EXEC: &str = "process.exec";
const READ: &str = "fs.read";
const WRITE: &str = "fs.write";
const EGRESS: &str = "network.egress";
/// A shell prologue: commands run with only `PATH` and `HOME`, and the
/// egress variables while the bundle grants egress.
const PATH: &str = "PATH=/usr/bin:/bin; export PATH; ";
/// The one destination A's binding allows.
const ALLOWED: &str = "https://api.github.com/zen";
/// A destination no rule names.
const DENIED: &str = "https://example.com/";
const FORWARDER: &str = "http://127.0.0.1:3128";
const AUTHORITY: &str = "/run/tahiti/guest/interception-ca.pem";
/// The name the proxy's server certificate carries (ADR-059).
const PROXY_NAME: &str = "proxy.egress.guest.tahiti.internal";
const INTERCEPTION_ISSUER: &str = "issuer: CN=Tahiti egress interception authority";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_missing| panic!("{name} is required"))
}

fn client(who: &str) -> Client {
    let chain = CertificateDer::pem_file_iter(env(&format!("TAHITI_LIVE_{who}_CERT")))
        .expect("certificate file")
        .collect::<Result<Vec<_>, _>>()
        .expect("certificates");
    let key = PrivateKeyDer::from_pem_file(env(&format!("TAHITI_LIVE_{who}_KEY"))).expect("key");
    let root = CertificateDer::from_pem_file(env("TAHITI_LIVE_ROOT")).expect("root");
    Client::new(
        &env("TAHITI_LIVE_URL"),
        &[root],
        Some(ClientIdentity::new(chain, key)),
    )
    .expect("client")
    .with_timeout(Duration::from_secs(60))
}

fn scopes(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn spec(sandbox: &str, names: &[&str]) -> SandboxSpec {
    SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox.to_owned(),
        image: env("TAHITI_LIVE_GUEST_IMAGE"),
        scopes: scopes(names),
    }
}

fn kubectl(args: &[&str]) -> String {
    let output = Command::new("kubectl")
        .args(args)
        .output()
        .expect("kubectl runs");
    assert!(
        output.status.success(),
        "kubectl {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn refused(error: &ClientError) -> (u16, ErrorCode) {
    assert_eq!(error.kind(), ClientErrorKind::Server, "{error:?}");
    (error.status().expect("status"), error.code().expect("code"))
}

fn report(step: &str, detail: &str) {
    println!("{}", serde_json::json!({"step": step, "detail": detail}));
}

/// One sandbox, through one lease.
struct Guest {
    client: Client,
    sandbox: String,
    lease: String,
}

impl Guest {
    /// Runs `script` under `/bin/sh -c`.
    async fn shell(&self, script: &str, timeout_ms: u32) {
        self.client
            .exec(
                &self.lease,
                &ExecRequest {
                    version: ProtocolVersion::current(),
                    sandbox_id: self.sandbox.clone(),
                    argv: vec![
                        "/bin/sh".to_owned(),
                        "-c".to_owned(),
                        format!("{PATH}{script}"),
                    ],
                    cwd: None,
                    timeout_ms,
                    scopes: scopes(&[EXEC]),
                },
            )
            .await
            .expect("exec accepted");
    }

    async fn read(&self, path: &str) -> Result<Vec<u8>, ClientError> {
        self.client
            .read_file(
                &self.lease,
                &FileReadRequest {
                    version: ProtocolVersion::current(),
                    sandbox_id: self.sandbox.clone(),
                    path: path.to_owned(),
                    offset: 0,
                    max_bytes: MAX_READ_BYTES,
                    scopes: scopes(&[READ]),
                },
            )
            .await
            .map(|result| result.decoded_data().expect("decoded"))
    }

    /// Polls for a file a command writes when it finishes.
    async fn wait_for(&self, path: &str) -> String {
        for _attempt in 0..120 {
            match self.read(path).await {
                Ok(bytes) => return String::from_utf8_lossy(&bytes).into_owned(),
                Err(error) if refused(&error) == (400, ErrorCode::InvalidRequest) => {}
                Err(error) => panic!("reading {path}: {error:?}"),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        panic!("{path} never appeared");
    }

    /// Waits until the guest answers its first file operation.
    async fn healthy(&self) {
        for _attempt in 0..60 {
            match self
                .client
                .list_files(
                    &self.lease,
                    &FileListRequest {
                        version: ProtocolVersion::current(),
                        sandbox_id: self.sandbox.clone(),
                        path: None,
                        scopes: scopes(&[READ]),
                    },
                )
                .await
            {
                Ok(_listing) => return,
                Err(error) if refused(&error) == (500, ErrorCode::Internal) => {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                Err(error) => panic!("health: {error:?}"),
            }
        }
        panic!("the guest never answered");
    }

    /// Fetches `url` with curl as an ordinary tool would, through whatever
    /// proxy the environment names, and returns curl's exit status, the
    /// proxy's answer to `CONNECT`, and the response status.
    async fn fetch(&self, dir: &str, name: &str, url: &str, extra: &str) -> (String, String) {
        self.shell(
            &format!(
                "curl -sS -v --max-time 30 {extra} -o {dir}/{name}.body \
                 -w '%{{http_connect}} %{{http_code}}' {url} > {dir}/{name}.txt 2> {dir}/{name}.err; \
                 echo $? > {dir}/{name}.status"
            ),
            60_000,
        )
        .await;
        let status = self.wait_for(&format!("{dir}/{name}.status")).await;
        let codes = self.wait_for(&format!("{dir}/{name}.txt")).await;
        (status.trim().to_owned(), codes.trim().to_owned())
    }
}

/// Creates a sandbox, retrying while the workspace's previous lease is
/// still being reaped, and replays the create until it is ready. A refused
/// create keeps nothing, its key included, so each attempt uses a fresh key.
async fn ready(
    client: &Client,
    sandbox: &str,
    spec: &SandboxSpec,
) -> (IdempotencyKey, SandboxClaim) {
    let started = std::time::Instant::now();
    let mut attempt = 0;
    let (key, mut claim) = loop {
        attempt += 1;
        let key = IdempotencyKey::new(&format!("{sandbox}-{attempt}")).expect("key");
        match client.create_sandbox(&key, spec).await {
            Ok(claim) => break (key, claim),
            Err(error) if refused(&error) == (409, ErrorCode::LeaseConflict) => {
                assert!(
                    started.elapsed() < Duration::from_secs(600),
                    "the workspace was never released"
                );
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(error) => panic!("create {sandbox}: {error:?}"),
        }
    };
    for _attempt in 0..300 {
        if claim.state != SandboxState::Pending {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        claim = client.create_sandbox(&key, spec).await.expect("replay");
    }
    assert_eq!(claim.state, SandboxState::Ready);
    (key, claim)
}

fn sandbox_pod(sandbox: &str) -> Value {
    let pods: Value = serde_json::from_str(&kubectl(&[
        "-n",
        NAMESPACE,
        "get",
        "pods",
        "-l",
        &format!("tahiti.dev/sandbox={sandbox}"),
        "-o",
        "json",
    ]))
    .expect("pod list");
    pods["items"][0].clone()
}

fn sandbox_resources(sandbox: &str) -> String {
    kubectl(&[
        "-n",
        NAMESPACE,
        "get",
        "sandboxes,pods",
        "-l",
        &format!("tahiti.dev/sandbox={sandbox}"),
        "-o",
        "name",
    ])
}

fn bundle_secrets(lease: &str) -> Vec<Value> {
    let secrets: Value = serde_json::from_str(&kubectl(&[
        "-n",
        NAMESPACE,
        "get",
        "secrets",
        "-l",
        &format!("tahiti.dev/lease={lease}"),
        "-o",
        "json",
    ]))
    .expect("secret list");
    secrets["items"].as_array().cloned().unwrap_or_default()
}

/// The base64 interception authority in a lease's one bundle Secret, and
/// the Secret's resource version.
fn bundle_authority(lease: &str) -> (String, String) {
    let secrets = bundle_secrets(lease);
    assert_eq!(secrets.len(), 1, "exactly one bundle Secret");
    let data = &secrets[0]["data"];
    assert!(data["bundle.json"].is_string(), "{data}");
    (
        data["interception-ca.pem"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        secrets[0]["metadata"]["resourceVersion"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    )
}

/// A lease's decoded bundle.
fn bundle_json(lease: &str) -> Value {
    let secrets = bundle_secrets(lease);
    assert_eq!(secrets.len(), 1, "exactly one bundle Secret");
    let name = secrets[0]["metadata"]["name"].as_str().expect("name");
    serde_json::from_str(&kubectl(&[
        "-n",
        NAMESPACE,
        "get",
        "secret",
        name,
        "-o",
        "go-template={{index .data \"bundle.json\" | base64decode}}",
    ]))
    .expect("bundle")
}

/// Opens mutual TLS 1.3 to the proxy at `address` with `bundle`'s egress
/// identity, exactly as the guest's forwarder does, sends `CONNECT
/// destination`, and returns the proxy's status line, or how it refused.
async fn replay(address: &str, bundle: &Value, destination: &str) -> String {
    let pem = |field: &str| bundle[field].as_str().expect(field).as_bytes().to_vec();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(&pem("ca_certificate_pem")).expect("authority"))
        .expect("root");
    let chain = CertificateDer::pem_slice_iter(&pem("egress_certificate_pem"))
        .collect::<Result<Vec<_>, _>>()
        .expect("egress certificate");
    let key = PrivateKeyDer::from_pem_slice(&pem("egress_private_key_pem")).expect("egress key");
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("TLS 1.3")
    .with_root_certificates(roots)
    .with_client_auth_cert(chain, key)
    .expect("client identity");
    let name = ServerName::try_from(PROXY_NAME).expect("proxy name");
    let attempt = async {
        let stream = tokio::net::TcpStream::connect(address)
            .await
            .map_err(|error| format!("connect: {error}"))?;
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, stream)
            .await
            .map_err(|error| format!("handshake: {error}"))?;
        tls.write_all(
            format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\n").as_bytes(),
        )
        .await
        .map_err(|error| format!("write: {error}"))?;
        let mut line = String::new();
        BufReader::new(tls)
            .read_line(&mut line)
            .await
            .map_err(|error| format!("read: {error}"))?;
        Ok::<String, String>(if line.is_empty() {
            "closed without an answer".to_owned()
        } else {
            line.trim_end().to_owned()
        })
    };
    match tokio::time::timeout(Duration::from_secs(20), attempt).await {
        Ok(Ok(line) | Err(line)) => line,
        Err(_elapsed) => "timed out".to_owned(),
    }
}

/// Releases the lease and waits until its bundle and pod are gone.
async fn release(guest: &Guest, key: &IdempotencyKey) {
    guest
        .client
        .release_sandbox(key, &guest.sandbox)
        .await
        .expect("release");
    for _attempt in 0..150 {
        if bundle_secrets(&guest.lease).is_empty() && sandbox_resources(&guest.sandbox).is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    panic!("{} outlived its lease", guest.sandbox);
}

/// The environment a command of `guest` sees, as `NAME=value` lines.
async fn environment(guest: &Guest, dir: &str, name: &str) -> String {
    guest
        .shell(&format!("env | sort > {dir}/{name}"), 30_000)
        .await;
    guest.wait_for(&format!("{dir}/{name}")).await
}

#[tokio::test]
#[ignore = "needs a deployed tahiti service with the egress proxy and guest delivery on Kata; see the module documentation"]
#[allow(clippy::too_many_lines)] // one ordered egress run across two sandboxes of one workspace
async fn a_kata_guest_reaches_only_its_allowed_destination_through_the_proxy() {
    let run = env("TAHITI_LIVE_RUN");
    let owner = client("A");

    // An identity without egress rules is refused before anything exists.
    let outsider = format!("egress-b-{run}");
    let error = client("B")
        .create_sandbox(
            &IdempotencyKey::new(&outsider).expect("key"),
            &spec(&outsider, &[EXEC, EGRESS]),
        )
        .await
        .expect_err("no rules, no egress");
    assert_eq!(refused(&error), (403, ErrorCode::Forbidden));
    assert_eq!(sandbox_resources(&outsider), "");
    report(
        "refused",
        "an identity without egress rules: 403 forbidden, nothing created",
    );

    // A's sandbox asks for egress: its bundle carries the interception
    // authority, and the egress policy admits it to the proxy.
    let sandbox = format!("egress-{run}");
    let started = std::time::Instant::now();
    let (key, claim) = ready(
        &owner,
        &sandbox,
        &spec(&sandbox, &[EXEC, READ, WRITE, EGRESS]),
    )
    .await;
    let pod = sandbox_pod(&sandbox);
    assert_eq!(pod["spec"]["runtimeClassName"], "kata-qemu");
    let guest = Guest {
        client: owner,
        sandbox: sandbox.clone(),
        lease: claim.lease_id.clone(),
    };
    let (authority, version) = bundle_authority(&guest.lease);
    assert!(!authority.is_empty(), "the egress bundle has no authority");
    let policy: Value = serde_json::from_str(&kubectl(&[
        "-n",
        NAMESPACE,
        "get",
        "networkpolicy",
        "tahiti-guest-egress",
        "-o",
        "json",
    ]))
    .expect("policy");
    let port = &policy["spec"]["egress"][0]["ports"][0];
    assert_eq!(
        (port["protocol"].as_str(), port["port"].as_u64()),
        (Some("TCP"), Some(8444))
    );
    guest.healthy().await;
    report(
        "ready",
        &format!(
            "{:?} on {} (kata-qemu); bundle carries the interception authority; tahiti-guest-egress admits TCP 8444",
            started.elapsed(),
            pod["spec"]["nodeName"].as_str().unwrap_or_default()
        ),
    );

    // The workspace outlives sandboxes, so this attempt writes into its own
    // directory: no result file can be an earlier attempt's.
    let attempt = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis();
    let dir = format!("egress-{run}-{attempt}");
    guest
        .client
        .create_directory(
            &guest.lease,
            &DirectoryCreateRequest {
                version: ProtocolVersion::current(),
                sandbox_id: sandbox.clone(),
                path: dir.clone(),
                parents: true,
                scopes: scopes(&[WRITE]),
            },
        )
        .await
        .expect("mkdir");

    // Commands learn where the forwarder and the authority are.
    let seen = environment(&guest, &dir, "env.txt").await;
    for line in [
        format!("HTTPS_PROXY={FORWARDER}"),
        format!("https_proxy={FORWARDER}"),
        format!("SSL_CERT_FILE={AUTHORITY}"),
        format!("CURL_CA_BUNDLE={AUTHORITY}"),
        format!("REQUESTS_CA_BUNDLE={AUTHORITY}"),
        format!("NODE_EXTRA_CA_CERTS={AUTHORITY}"),
    ] {
        assert!(
            seen.lines().any(|seen| seen == line),
            "{line} missing: {seen}"
        );
    }
    report(
        "environment",
        "HTTPS_PROXY names the forwarder; the trust variables name the authority",
    );

    // The allowed destination answers, through the forwarder, under a leaf
    // of this lease's interception authority.
    let (status, codes) = guest.fetch(&dir, "allowed", ALLOWED, "").await;
    let verbose = guest.wait_for(&format!("{dir}/allowed.err")).await;
    let body = guest
        .read(&format!("{dir}/allowed.body"))
        .await
        .expect("body");
    assert_eq!(
        (status.as_str(), codes.as_str()),
        ("0", "200 200"),
        "{verbose}"
    );
    assert!(verbose.contains("127.0.0.1:3128"), "{verbose}");
    assert!(verbose.contains(INTERCEPTION_ISSUER), "{verbose}");
    assert_ne!(body, Vec::<u8>::new());
    report(
        "allowed",
        &format!(
            "curl {ALLOWED}: CONNECT 200, HTTP 200, {} body bytes, certificate issued by the interception authority",
            body.len()
        ),
    );

    // A destination no rule names gets the proxy's refusal.
    let (status, codes) = guest.fetch(&dir, "denied", DENIED, "").await;
    assert_ne!(status, "0");
    assert!(codes.starts_with("403 "), "{codes}");
    report(
        "denied",
        &format!("curl {DENIED}: CONNECT 403, curl exit {status}"),
    );

    // Around the forwarder, nothing is reached: not by address, not by
    // name, and not the proxy itself without the guest's egress identity.
    let manager = kubectl(&[
        "-n",
        "tahiti-system",
        "get",
        "pods",
        "-l",
        "app.kubernetes.io/name=tahiti",
        "-o",
        "jsonpath={.items[0].status.podIP}",
    ]);
    for (name, url, extra) in [
        ("direct-address", "https://1.1.1.1/", "--noproxy '*'"),
        ("direct-name", ALLOWED, "--noproxy '*'"),
        (
            "proxy-without-identity",
            ALLOWED,
            &format!("--proxy https://{manager}:8444 --proxy-insecure") as &str,
        ),
    ] {
        let (status, codes) = guest.fetch(&dir, name, url, extra).await;
        assert_ne!(status, "0", "{name} reached {url}");
        assert_eq!(codes, "000 000", "{name}");
        report(
            "bypass",
            &format!("{name} ({url}): curl exit {status}, nothing reached"),
        );
    }

    // Renewal rewrites the bundle but keeps its authority, so the guest's
    // trust still holds once the rotated bundle has reached it.
    guest
        .client
        .renew_lease(
            &guest.lease,
            &LeaseRenewRequest {
                version: ProtocolVersion::current(),
                sandbox_id: sandbox.clone(),
            },
        )
        .await
        .expect("renew");
    let (renewed, renewed_version) = bundle_authority(&guest.lease);
    assert_ne!(version, renewed_version, "renewal rewrote the bundle");
    assert_eq!(
        authority, renewed,
        "renewal kept the interception authority"
    );
    tokio::time::sleep(Duration::from_secs(120)).await;
    let (status, codes) = guest.fetch(&dir, "renewed", ALLOWED, "").await;
    assert_eq!((status.as_str(), codes.as_str()), ("0", "200 200"));
    report(
        "rotation",
        "bundle rewritten, authority kept; allowed destination still answers 120 s later",
    );

    // Release: this lease's own egress identity, taken from its bundle and
    // replayed to the proxy as the forwarder speaks, is admitted while the
    // lease lives and refused the moment it ends. The replay reaches the
    // proxy through a port-forward, past the network policy, so only the
    // proxy's own check decides.
    let bundle = bundle_json(&guest.lease);
    let proxy = env("TAHITI_LIVE_PROXY");
    let destination = "api.github.com:443";
    let admitted = replay(&proxy, &bundle, destination).await;
    assert!(admitted.starts_with("HTTP/1.1 200"), "{admitted}");
    release(&guest, &key).await;
    report("release", "released; bundle Secret and pod gone");
    let refused_after = replay(&proxy, &bundle, destination).await;
    assert!(
        !refused_after.starts_with("HTTP/1.1 200"),
        "{refused_after}"
    );
    report(
        "after_release",
        &format!(
            "the lease's egress identity, replayed: before release {admitted:?}; after release {refused_after:?}"
        ),
    );

    // A sandbox without egress in the same workspace: no variables, and a
    // forwarder that refuses.
    let bare = format!("egress-none-{run}");
    let (bare_key, bare_claim) =
        ready(&guest.client, &bare, &spec(&bare, &[EXEC, READ, WRITE])).await;
    let without = Guest {
        client: guest.client,
        sandbox: bare.clone(),
        lease: bare_claim.lease_id.clone(),
    };
    let (empty, _version) = bundle_authority(&without.lease);
    assert!(
        empty.is_empty(),
        "a bundle without egress carries an authority"
    );
    without.healthy().await;
    let seen = environment(&without, &dir, "env-none.txt").await;
    for name in [
        "HTTPS_PROXY",
        "https_proxy",
        "SSL_CERT_FILE",
        "CURL_CA_BUNDLE",
    ] {
        assert!(!seen.contains(name), "{name} without egress: {seen}");
    }
    let (status, codes) = without
        .fetch(&dir, "ungranted", ALLOWED, &format!("--proxy {FORWARDER}"))
        .await;
    assert_ne!(status, "0");
    assert!(codes.starts_with("503 "), "{codes}");
    report(
        "ungranted",
        &format!("no egress variables; the forwarder answers CONNECT 503, curl exit {status}"),
    );

    release(&without, &bare_key).await;
}
