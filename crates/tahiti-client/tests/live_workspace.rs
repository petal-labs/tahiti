//! A workspace's persistent volume through the deployed service, across
//! Kata sandboxes on different nodes (ADR-057).
//!
//! Ignored by default. Run it with `--ignored` and these variables:
//! - `TAHITI_LIVE_URL`, `TAHITI_LIVE_ROOT`, and `TAHITI_LIVE_A_{CERT,KEY}`,
//!   as for `live_service.rs`;
//! - `TAHITI_LIVE_PROBE_IMAGE`: the digest-pinned
//!   `deploy/images/workspace-probe` image;
//! - `TAHITI_LIVE_RUN`: a lowercase suffix that makes this run's keys and
//!   sandbox IDs unique;
//! - `KUBECONFIG`: a kubeconfig for the cluster, which the test uses only to
//!   observe sandbox pods and to cordon the first sandbox's node.
//!
//! Each sandbox runs the probe through its guest helper's exec (ADR-058),
//! so the tree and its digest are what the guest itself sees in
//! `/workspace`. The first sandbox writes the probe's tree into its
//! workspace, or finds it there from an earlier run, since the volume
//! outlives sandboxes. A second sandbox in the same workspace is refused
//! while the first holds the volume. Once the first is released and reaped,
//! a replacement, kept off the first node, must find exactly the same tree.

use std::{process::Command, time::Duration};

use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use serde_json::Value;
use tahiti_client::{Client, ClientError, ClientErrorKind, ClientIdentity, IdempotencyKey};
use tahiti_protocol::{
    ErrorCode, ExecRequest, FileReadRequest, MAX_READ_BYTES, ProtocolVersion, SandboxClaim,
    SandboxSpec, SandboxState,
};

const NAMESPACE: &str = "tahiti-sandboxes";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_missing| panic!("{name} is required"))
}

fn client() -> Client {
    let chain = CertificateDer::pem_file_iter(env("TAHITI_LIVE_A_CERT"))
        .expect("certificate file")
        .collect::<Result<Vec<_>, _>>()
        .expect("certificates");
    let key = PrivateKeyDer::from_pem_file(env("TAHITI_LIVE_A_KEY")).expect("key");
    let root = CertificateDer::from_pem_file(env("TAHITI_LIVE_ROOT")).expect("root");
    Client::new(
        &env("TAHITI_LIVE_URL"),
        &[root],
        Some(ClientIdentity::new(chain, key)),
    )
    .expect("client")
    .with_timeout(Duration::from_secs(60))
}

fn spec(sandbox: &str) -> SandboxSpec {
    SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox.to_owned(),
        image: env("TAHITI_LIVE_PROBE_IMAGE"),
        scopes: vec!["process.exec".to_owned(), "fs.read".to_owned()],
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

/// Uncordons the node when dropped, however the test ends.
struct Cordoned(String);

impl Drop for Cordoned {
    fn drop(&mut self) {
        let _uncordoned = Command::new("kubectl").args(["uncordon", &self.0]).output();
    }
}

/// Replays the create until the sandbox is ready.
async fn ready(client: &Client, key: &IdempotencyKey, sandbox: &str) -> SandboxClaim {
    let mut claim = client
        .create_sandbox(key, &spec(sandbox))
        .await
        .expect("create");
    for _attempt in 0..300 {
        if claim.state != SandboxState::Pending {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        let replay = client
            .create_sandbox(key, &spec(sandbox))
            .await
            .expect("replay");
        assert_eq!(replay.lease_id, claim.lease_id);
        claim = replay;
    }
    assert_eq!(claim.state, SandboxState::Ready, "{sandbox} became ready");
    claim
}

/// The sandbox pod's node and runtime class, and the probe's report, which
/// the probe writes into the workspace when the guest runs it.
async fn observed(client: &Client, claim: &SandboxClaim) -> (String, String, String) {
    let pods: Value = serde_json::from_str(&kubectl(&[
        "-n",
        NAMESPACE,
        "get",
        "pods",
        "-l",
        &format!("tahiti.dev/sandbox={}", claim.sandbox_id),
        "-o",
        "json",
    ]))
    .expect("pod list");
    let pod = &pods["items"][0];
    let report = format!(".tahiti-probe-report-{}", claim.lease_id);
    let probe = ExecRequest {
        version: ProtocolVersion::current(),
        sandbox_id: claim.sandbox_id.clone(),
        argv: vec![
            "/bin/bash".to_owned(),
            "/usr/local/bin/tahiti-workspace-probe".to_owned(),
            report.clone(),
        ],
        cwd: None,
        timeout_ms: 120_000,
        scopes: vec!["process.exec".to_owned()],
    };
    // The guest may take a moment to answer once the sandbox is ready.
    let mut started = false;
    for _attempt in 0..60 {
        match client.exec(&claim.lease_id, &probe).await {
            Ok(()) => {
                started = true;
                break;
            }
            Err(error) if refused(&error) == (500, ErrorCode::Internal) => {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(error) => panic!("probe exec: {error:?}"),
        }
    }
    assert!(started, "{} never ran the probe", claim.sandbox_id);
    let read = FileReadRequest {
        version: ProtocolVersion::current(),
        sandbox_id: claim.sandbox_id.clone(),
        path: report,
        offset: 0,
        max_bytes: MAX_READ_BYTES,
        scopes: vec!["fs.read".to_owned()],
    };
    for _attempt in 0..120 {
        match client.read_file(&claim.lease_id, &read).await {
            Ok(result) => {
                let text = String::from_utf8(result.decoded_data().expect("decoded"))
                    .expect("utf-8 report");
                return (
                    pod["spec"]["nodeName"].as_str().expect("node").to_owned(),
                    pod["spec"]["runtimeClassName"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    text.trim().to_owned(),
                );
            }
            Err(error) if refused(&error) == (400, ErrorCode::InvalidRequest) => {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(error) => panic!("probe report: {error:?}"),
        }
    }
    panic!("{} never reported", claim.sandbox_id);
}

fn field<'a>(report: &'a str, name: &str) -> &'a str {
    report
        .split_whitespace()
        .find_map(|part| part.strip_prefix(&format!("{name}=")))
        .unwrap_or_else(|| panic!("{name} in {report}"))
}

fn refused(error: &ClientError) -> (u16, ErrorCode) {
    assert_eq!(error.kind(), ClientErrorKind::Server, "{error:?}");
    (error.status().expect("status"), error.code().expect("code"))
}

#[tokio::test]
#[ignore = "needs a deployed tahiti service with workspace volumes on Kata; see the module documentation"]
async fn a_workspace_survives_replacement_on_another_kata_node() {
    let run = env("TAHITI_LIVE_RUN");
    let owner = client();
    let (first, second) = (format!("ws-first-{run}"), format!("ws-second-{run}"));
    let first_key = IdempotencyKey::new(&format!("ws-first-{run}")).expect("key");

    let started = std::time::Instant::now();
    let claim = ready(&owner, &first_key, &first).await;
    let (node, runtime, report) = observed(&owner, &claim).await;
    println!(
        "first sandbox ready in {:?} on {node} ({runtime}): {report}",
        started.elapsed()
    );
    assert_eq!(runtime, "kata-qemu");
    // The workspace's volume outlives every sandbox, so an earlier run's
    // tree may already be there: the probe then finds rather than writes it.
    assert!(
        matches!(field(&report, "state"), "written" | "found"),
        "{report}"
    );
    let written = field(&report, "digest").to_owned();

    // The workspace's volume is held: a second sandbox there is refused.
    let blocked = IdempotencyKey::new(&format!("ws-blocked-{run}")).expect("key");
    let error = owner
        .create_sandbox(&blocked, &spec(&format!("ws-blocked-{run}")))
        .await
        .expect_err("the workspace volume is held");
    assert_eq!(refused(&error), (409, ErrorCode::LeaseConflict));
    println!("a second sandbox in the workspace: lease_conflict");

    // Release and keep the replacement off the first node.
    owner
        .release_sandbox(&first_key, &first)
        .await
        .expect("release");
    let _cordoned = Cordoned(node.clone());
    kubectl(&["cordon", &node]);

    // Reconciliation reaps the first sandbox and releases the volume; until
    // then the workspace refuses the replacement. A refused create keeps
    // nothing, its key included, so each attempt uses a fresh key.
    let started = std::time::Instant::now();
    let mut attempt = 0;
    let (replacement, second_key) = loop {
        attempt += 1;
        let key = IdempotencyKey::new(&format!("ws-second-{run}-{attempt}")).expect("key");
        match owner.create_sandbox(&key, &spec(&second)).await {
            Ok(claim) => break (claim, key),
            Err(error) if refused(&error) == (409, ErrorCode::LeaseConflict) => {
                assert!(
                    started.elapsed() < Duration::from_secs(600),
                    "the volume was never released"
                );
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(error) => panic!("replacement: {error:?}"),
        }
    };
    println!("replacement admitted after {attempt} attempts");
    assert_ne!(replacement.lease_id, claim.lease_id);
    let ready_replacement = ready(&owner, &second_key, &second).await;
    assert_eq!(ready_replacement.lease_id, replacement.lease_id);
    let (moved_to, runtime, report) = observed(&owner, &ready_replacement).await;
    println!(
        "replacement ready in {:?} on {moved_to} ({runtime}): {report}",
        started.elapsed()
    );
    assert_ne!(moved_to, node, "the replacement ran on another node");
    assert_eq!(runtime, "kata-qemu");
    assert_eq!(field(&report, "state"), "found");
    assert_eq!(
        field(&report, "digest"),
        written,
        "the workspace is identical after replacement"
    );

    owner
        .release_sandbox(&second_key, &second)
        .await
        .expect("release the replacement");
}
