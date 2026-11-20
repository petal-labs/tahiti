//! Artifact publication against a real storage account with Defender for
//! Storage on-upload malware scanning.
//!
//! Ignored by default. It needs the variables of `live_blob.rs`, with
//! `TAHITI_LIVE_QUARANTINE_CONTAINER` and `TAHITI_LIVE_ARTIFACT_CONTAINER`
//! naming the two containers. It prints how long each verdict took.

use std::{
    fs,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use sha2::{Digest as _, Sha256};
use tahiti_artifacts::{
    ArtifactErrorCode, ArtifactPublishRequest, ArtifactPublisher, ArtifactScope,
    MemoryArtifactAuditSink,
};
use tahiti_auth::IdentityBinding;
use tahiti_azure::{
    AccessToken, BlobArtifactQuarantine, BlobArtifactStore, BlobContainer, DefenderScanner,
    TokenFuture, TokenSource,
};
use tahiti_driver::CancellationToken;
use tahiti_manager::FakeClock;

const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_missing| panic!("{name} is required"))
}

struct FileToken(AccessToken);

impl TokenSource for FileToken {
    fn token(&self) -> TokenFuture<'_> {
        let token = self.0.clone();
        Box::pin(async move { Ok(token) })
    }
}

fn container(name: &str) -> BlobContainer {
    let roots: Vec<_> = CertificateDer::pem_file_iter(env("TAHITI_LIVE_BLOB_ROOTS"))
        .expect("roots")
        .filter_map(Result::ok)
        .filter(|root| rustls::RootCertStore::empty().add(root.clone()).is_ok())
        .collect();
    let token = std::fs::read_to_string(env("TAHITI_LIVE_BLOB_TOKEN_FILE")).expect("token");
    BlobContainer::new(
        &env("TAHITI_LIVE_BLOB_URL"),
        name,
        &roots,
        Arc::new(FileToken(AccessToken::new(token.trim()).expect("token"))),
    )
    .expect("container")
    .with_timeout(Duration::from_secs(30))
}

#[test]
#[ignore = "needs a storage account with Defender for Storage; see the module documentation"]
fn defender_clears_clean_output_and_quarantines_malware() {
    let workspace =
        std::env::temp_dir().join(format!("tahiti-live-artifacts-{}", env("TAHITI_LIVE_RUN")));
    fs::create_dir_all(&workspace).expect("workspace");
    let quarantine = env("TAHITI_LIVE_QUARANTINE_CONTAINER");
    let publisher = ArtifactPublisher::open(
        &workspace,
        ArtifactScope::new("tenant-live", "workspace-live").expect("scope"),
        "policy-v1",
        BlobArtifactQuarantine::new(container(&quarantine)).expect("quarantine"),
        DefenderScanner::new(container(&quarantine), Duration::from_mins(10)).expect("scanner"),
        BlobArtifactStore::new(container(&env("TAHITI_LIVE_ARTIFACT_CONTAINER"))).expect("store"),
        FakeClock::new(1_000),
        Arc::new(MemoryArtifactAuditSink::new()),
    )
    .expect("publisher");
    let owner = IdentityBinding::new(
        "spiffe://tahiti.test/workload/live-artifacts",
        "tenant-live",
        "workspace-live",
        "run-live",
    )
    .expect("identity")
    .bind_verified_credential(u64::MAX)
    .expect("credential");
    let publish = |path: &str, bytes: &[u8], key: &str| {
        fs::write(workspace.join(path), bytes).expect("fixture");
        let request = ArtifactPublishRequest::new(
            path,
            format!("sha256:{:x}", Sha256::digest(bytes)),
            format!("{key}-{}", env("TAHITI_LIVE_RUN")),
        )
        .expect("request");
        let started = Instant::now();
        let result = publisher.publish(&owner, &request, &CancellationToken::new());
        println!(
            "{key}: {:?} after {:?}",
            result
                .as_ref()
                .map(|_a| "published")
                .map_err(tahiti_artifacts::ArtifactError::code),
            started.elapsed()
        );
        result
    };

    let clean = format!("clean output {}", env("TAHITI_LIVE_RUN")).into_bytes();
    let artifact = publish("clean.txt", &clean, "clean").expect("clean output publishes");
    assert_eq!(artifact.scanner(), "defender-for-storage");
    assert_eq!(
        publish("clean.txt", &clean, "clean").expect("retry"),
        artifact
    );
    let store =
        BlobArtifactStore::new(container(&env("TAHITI_LIVE_ARTIFACT_CONTAINER"))).expect("store");
    assert_eq!(store.read(artifact.artifact_id()).expect("read"), clean);

    let error = publish("eicar.com", EICAR, "eicar").expect_err("malware is refused");
    assert_eq!(error.code(), ArtifactErrorCode::MalwareDetected);
    let _cleaned = fs::remove_dir_all(PathBuf::from(&workspace));
}
