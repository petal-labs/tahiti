//! The Rust client against a deployed tahiti service (docs/install.md).
//!
//! Ignored by default. Run it with `--ignored` and these variables:
//! - `TAHITI_LIVE_URL`: the service origin, such as `https://localhost:8443`;
//! - `TAHITI_LIVE_ROOT`: the PEM CA that issued the server certificate;
//! - `TAHITI_LIVE_{A,B,UNBOUND}_{CERT,KEY}`: PEM workload identities. A and
//!   B are bound to different tenants; UNBOUND is issued by the client CA but
//!   bound to nothing;
//! - `TAHITI_LIVE_IMAGE`: a digest-pinned sandbox image;
//! - `TAHITI_LIVE_RUN`: a lowercase suffix that makes this run's keys and
//!   sandbox IDs unique.
//!
//! No guest helper runs in a Kubernetes sandbox yet (B3, #79), so every
//! data-plane operation must refuse with `internal`.

use std::time::Duration;

use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use sha2::{Digest as _, Sha256};
use tahiti_client::{Client, ClientError, ClientErrorKind, ClientIdentity, IdempotencyKey};
use tahiti_protocol::{
    DirectoryCreateRequest, ErrorCode, ExecRequest, FileListRequest, FileReadRequest,
    FileWriteRequest, LeaseRenewRequest, ProtocolVersion, SandboxSpec, SandboxState,
};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_missing| panic!("{name} is required"))
}

fn identity(prefix: &str) -> ClientIdentity {
    let chain = CertificateDer::pem_file_iter(env(&format!("{prefix}_CERT")))
        .expect("certificate file")
        .collect::<Result<Vec<_>, _>>()
        .expect("certificates");
    let key = PrivateKeyDer::from_pem_file(env(&format!("{prefix}_KEY"))).expect("key");
    ClientIdentity::new(chain, key)
}

fn client(prefix: &str) -> Client {
    let root = CertificateDer::from_pem_file(env("TAHITI_LIVE_ROOT")).expect("root");
    Client::new(&env("TAHITI_LIVE_URL"), &[root], Some(identity(prefix)))
        .expect("client")
        .with_timeout(Duration::from_secs(60))
}

fn refused(error: &ClientError) -> (u16, ErrorCode) {
    assert_eq!(error.kind(), ClientErrorKind::Server, "{error:?}");
    (error.status().expect("status"), error.code().expect("code"))
}

#[tokio::test]
#[ignore = "needs a deployed tahiti service; see docs/install.md"]
async fn every_operation_against_the_deployed_service() {
    let run = env("TAHITI_LIVE_RUN");
    let sandbox = format!("rust-{run}");
    let key = IdempotencyKey::new(&format!("rust-claim-{run}")).expect("key");
    let owner = client("TAHITI_LIVE_A");
    let other = client("TAHITI_LIVE_B");
    let spec = SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox.clone(),
        image: env("TAHITI_LIVE_IMAGE"),
        scopes: vec!["fs.read".to_owned(), "fs.write".to_owned()],
    };

    // createSandbox: a replay returns the same lease until the Kata sandbox
    // is ready.
    let mut claim = owner.create_sandbox(&key, &spec).await.expect("create");
    for _attempt in 0..90 {
        if claim.state != SandboxState::Pending {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        let replay = owner.create_sandbox(&key, &spec).await.expect("replay");
        assert_eq!(replay.lease_id, claim.lease_id);
        claim = replay;
    }
    assert_eq!(claim.state, SandboxState::Ready);
    let lease = &claim.lease_id;

    // getLease and renewLease.
    assert_eq!(owner.get_lease(lease).await.expect("get").lease_id, *lease);
    let renewal = LeaseRenewRequest {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox.clone(),
    };
    let renewed = owner.renew_lease(lease, &renewal).await.expect("renew");
    assert!(renewed.expires_at_unix_ms >= claim.expires_at_unix_ms);

    // The data plane refuses: no guest helper is delivered on Kubernetes.
    let refusals = data_plane(&owner, lease, &sandbox).await;
    for error in &refusals {
        assert_eq!(refused(error), (500, ErrorCode::Internal));
    }

    // Another tenant sees nothing and changes nothing.
    assert_eq!(
        refused(&other.get_lease(lease).await.expect_err("foreign get")),
        (403, ErrorCode::Forbidden)
    );
    assert_eq!(
        refused(
            &other
                .renew_lease(lease, &renewal)
                .await
                .expect_err("foreign renew")
        ),
        (409, ErrorCode::StaleLease)
    );
    let foreign = other
        .release_sandbox(&key, &sandbox)
        .await
        .expect("release is idempotent");
    assert_eq!(foreign.state, SandboxState::Stopped);
    owner.get_lease(lease).await.expect("still held");

    // One writer per sandbox, and only bound identities.
    let second = IdempotencyKey::new(&format!("rust-second-{run}")).expect("key");
    assert_eq!(
        refused(
            &owner
                .create_sandbox(&second, &spec)
                .await
                .expect_err("conflict")
        ),
        (409, ErrorCode::LeaseConflict)
    );
    assert_eq!(
        refused(
            &client("TAHITI_LIVE_UNBOUND")
                .get_lease(lease)
                .await
                .expect_err("unbound")
        ),
        (401, ErrorCode::InvalidIdentity)
    );

    // releaseSandbox ends the lease.
    let released = owner
        .release_sandbox(&key, &sandbox)
        .await
        .expect("release");
    assert_eq!(released.state, SandboxState::Stopped);
    assert_eq!(
        refused(&owner.get_lease(lease).await.expect_err("released")),
        (409, ErrorCode::StaleLease)
    );
}

/// Every data-plane operation under `lease`, each expected to be refused.
async fn data_plane(owner: &Client, lease: &str, sandbox: &str) -> [ClientError; 5] {
    let content = b"live";
    let digest = Sha256::digest(content);
    let sha256 = digest.iter().fold(String::new(), |mut text, byte| {
        use std::fmt::Write as _;
        let _written = write!(text, "{byte:02x}");
        text
    });
    let version = ProtocolVersion::current();
    let scopes = |scope: &str| vec![scope.to_owned()];
    [
        owner
            .exec(
                lease,
                &ExecRequest {
                    version,
                    sandbox_id: sandbox.to_owned(),
                    argv: vec!["/bin/true".to_owned()],
                    cwd: None,
                    timeout_ms: 1_000,
                    scopes: scopes("process.exec"),
                },
            )
            .await
            .expect_err("exec"),
        owner
            .read_file(
                lease,
                &FileReadRequest {
                    version,
                    sandbox_id: sandbox.to_owned(),
                    path: "a".to_owned(),
                    offset: 0,
                    max_bytes: 16,
                    scopes: scopes("fs.read"),
                },
            )
            .await
            .expect_err("read"),
        owner
            .list_files(
                lease,
                &FileListRequest {
                    version,
                    sandbox_id: sandbox.to_owned(),
                    path: None,
                    scopes: scopes("fs.read"),
                },
            )
            .await
            .expect_err("list"),
        owner
            .write_file(
                lease,
                &FileWriteRequest {
                    version,
                    sandbox_id: sandbox.to_owned(),
                    path: "a".to_owned(),
                    size: content.len() as u64,
                    sha256,
                    overwrite: false,
                    scopes: scopes("fs.write"),
                },
                content,
            )
            .await
            .expect_err("write"),
        owner
            .create_directory(
                lease,
                &DirectoryCreateRequest {
                    version,
                    sandbox_id: sandbox.to_owned(),
                    path: "d".to_owned(),
                    parents: false,
                    scopes: scopes("fs.write"),
                },
            )
            .await
            .expect_err("mkdir"),
    ]
}
