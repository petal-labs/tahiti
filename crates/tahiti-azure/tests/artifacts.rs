//! Artifact publication through Azure: the real publisher stages into a
//! write-once quarantine blob, waits for Defender for Storage's verdict on
//! those exact bytes, and publishes a content-addressed object with a
//! write-once receipt. Every uncertain answer leaves the artifact in
//! quarantine and publishes nothing.

use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use sha2::{Digest as _, Sha256};
use tahiti_artifacts::{
    ArtifactErrorCode, ArtifactPublishRequest, ArtifactPublisher, ArtifactRetrySafety,
    ArtifactScanner, ArtifactScope, MemoryArtifactAuditSink, PublishedArtifact,
    QuarantinedArtifact,
};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_azure::{
    BlobArtifactQuarantine, BlobArtifactStore, BlobContainer, DEFENDER_RESULT_TAG, DefenderScanner,
    MAX_SCAN_DEADLINE, MIN_SCAN_DEADLINE,
    testing::{BlobFault, Defender, FAKE_TOKEN, FakeBlobService, FixedToken},
};
use tahiti_driver::CancellationToken;
use tahiti_manager::FakeClock;

const QUARANTINE: &str = "tahiti-quarantine";
const ARTIFACTS: &str = "tahiti-artifacts";
const NOW_MS: u64 = 100_000;
const CLEAN: &[u8] = b"verified workspace output";
const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-azure-artifacts-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(path.join("workspace")).expect("workspace");
        Self(path)
    }

    fn workspace(&self) -> PathBuf {
        self.0.join("workspace")
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.0);
    }
}

fn container(service: &FakeBlobService, name: &str) -> BlobContainer {
    BlobContainer::new(
        &service.url(),
        name,
        &[service.root()],
        Arc::new(FixedToken::new(FAKE_TOKEN)),
    )
    .expect("container")
    .with_timeout(Duration::from_secs(2))
}

fn defender(delay_ms: u64) -> Defender {
    Defender {
        signatures: vec![EICAR.to_vec()],
        delay: Duration::from_millis(delay_ms),
        verdict: None,
    }
}

type AzurePublisher =
    ArtifactPublisher<BlobArtifactQuarantine, DefenderScanner, BlobArtifactStore, FakeClock>;

struct Fixture {
    directory: TestDirectory,
    service: FakeBlobService,
    clock: FakeClock,
    publisher: AzurePublisher,
    store: BlobArtifactStore,
}

impl Fixture {
    fn new() -> Self {
        let service = FakeBlobService::start(&[QUARANTINE, ARTIFACTS]);
        service.set_defender(Some(defender(200)));
        let directory = TestDirectory::new();
        let clock = FakeClock::new(NOW_MS);
        let publisher = ArtifactPublisher::open(
            &directory.workspace(),
            ArtifactScope::new("tenant-a", "workspace-a").expect("scope"),
            "policy-v1",
            BlobArtifactQuarantine::new(container(&service, QUARANTINE)).expect("quarantine"),
            DefenderScanner::new(container(&service, QUARANTINE), Duration::from_secs(2))
                .expect("scanner"),
            BlobArtifactStore::new(container(&service, ARTIFACTS)).expect("store"),
            clock.clone(),
            Arc::new(MemoryArtifactAuditSink::new()),
        )
        .expect("publisher");
        let store = BlobArtifactStore::new(container(&service, ARTIFACTS)).expect("store");
        Self {
            directory,
            service,
            clock,
            publisher,
            store,
        }
    }

    fn write(&self, path: &str, bytes: &[u8]) {
        fs::write(self.directory.workspace().join(path), bytes).expect("fixture");
    }

    fn publish(
        &self,
        path: &str,
        bytes: &[u8],
        key: &str,
    ) -> Result<PublishedArtifact, tahiti_artifacts::ArtifactError> {
        let request = ArtifactPublishRequest::new(path, digest(bytes), key).expect("request");
        self.publisher
            .publish(&owner(), &request, &CancellationToken::new())
    }

    fn published(&self) -> usize {
        self.service.names(ARTIFACTS, "objects/").len()
    }

    fn quarantined(&self) -> Vec<String> {
        self.service.names(QUARANTINE, "quarantine/")
    }
}

fn owner() -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/artifacts",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("identity")
    .bind_verified_credential(NOW_MS + 600_000)
    .expect("credential")
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

/// The receipt ID the publisher derives for `key` (ADR-031).
fn receipt_id(key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"tahiti-artifact-receipt-v1");
    for field in ["tenant-a", "workspace-a", key] {
        hasher.update([0]);
        hasher.update(field.as_bytes());
    }
    format!("{:x}", hasher.finalize())
}

#[test]
fn a_clean_file_publishes_once_after_defender_clears_it() {
    let fixture = Fixture::new();
    fixture.write("result.txt", CLEAN);
    let first = fixture
        .publish("result.txt", CLEAN, "publish-001")
        .expect("publish");
    assert_eq!(first.scanner(), "defender-for-storage");
    assert_eq!(first.scanner_version(), "malware-scanning");
    assert_eq!(first.published_at_unix_ms(), NOW_MS);
    assert!(first.verify(CLEAN));

    // A retry returns the original receipt, timestamp included.
    fixture.clock.set(NOW_MS + 5_000);
    let second = fixture
        .publish("result.txt", CLEAN, "publish-001")
        .expect("retry");
    assert_eq!(first, second);
    assert_eq!(fixture.published(), 1);
    assert_eq!(
        fixture.store.read(first.artifact_id()).expect("read"),
        CLEAN
    );
    assert_eq!(
        fixture
            .service
            .names(
                ARTIFACTS,
                &format!("receipts/{}", receipt_id("publish-001"))
            )
            .len(),
        1
    );
    assert_eq!(fixture.quarantined().len(), 1);
}

#[test]
fn malware_stays_in_quarantine_and_nothing_is_published() {
    let fixture = Fixture::new();
    fixture.write("eicar.com", EICAR);
    let error = fixture
        .publish("eicar.com", EICAR, "malware-001")
        .expect_err("malware");
    assert_eq!(error.code(), ArtifactErrorCode::MalwareDetected);
    assert_eq!(error.retry_safety(), ArtifactRetrySafety::Never);
    assert_eq!(fixture.published(), 0);
    assert_eq!(fixture.quarantined().len(), 1);
}

#[test]
fn no_verdict_leaves_the_artifact_in_quarantine_until_one_arrives() {
    let fixture = Fixture::new();
    fixture.service.set_defender(None);
    fixture.write("result.txt", CLEAN);
    let error = fixture
        .publish("result.txt", CLEAN, "pending-001")
        .expect_err("no verdict");
    assert_eq!(error.code(), ArtifactErrorCode::ScannerUnavailable);
    assert_eq!(error.retry_safety(), ArtifactRetrySafety::Safe);
    assert_eq!(fixture.published(), 0);

    // Defender's verdict arrives later; the retry scans the same blob.
    let [blob] = fixture.quarantined().try_into().expect("one entry");
    fixture
        .service
        .set_tag(QUARANTINE, &blob, DEFENDER_RESULT_TAG, "No threats found");
    fixture
        .publish("result.txt", CLEAN, "pending-001")
        .expect("published after the verdict");
    assert_eq!(fixture.published(), 1);
}

#[test]
fn an_inconclusive_verdict_is_no_verdict() {
    for verdict in [
        "Not scanned",
        "Scan aborted",
        "Scan timed out",
        "no threats found",
        "",
    ] {
        let fixture = Fixture::new();
        fixture.service.set_defender(Some(Defender {
            signatures: Vec::new(),
            delay: Duration::ZERO,
            verdict: Some(verdict.to_owned()),
        }));
        fixture.write("result.txt", CLEAN);
        let error = fixture
            .publish("result.txt", CLEAN, "inconclusive")
            .expect_err("inconclusive");
        assert_eq!(
            error.code(),
            ArtifactErrorCode::ScannerUnavailable,
            "{verdict:?}"
        );
        assert_eq!(fixture.published(), 0, "{verdict:?}");
    }
}

#[test]
fn a_verdict_about_other_bytes_is_never_trusted() {
    let service = FakeBlobService::start(&[QUARANTINE]);
    service.set_defender(Some(defender(0)));
    let quarantine = BlobArtifactQuarantine::new(container(&service, QUARANTINE)).expect("q");
    let scanner =
        DefenderScanner::new(container(&service, QUARANTINE), Duration::from_secs(1)).expect("s");
    let id = "a".repeat(64);
    let staged = tahiti_artifacts::ArtifactQuarantine::stage(&quarantine, &id, CLEAN.to_vec())
        .expect("staged");
    // The quarantine blob now holds other bytes than the artifact claims.
    service.put_raw(QUARANTINE, &format!("quarantine/{id}"), b"replaced");
    assert!(scanner.scan(&staged, &CancellationToken::new()).is_err());
    // A forged artifact for the same ID is refused too.
    let forged = QuarantinedArtifact::new(&id, b"never staged".to_vec());
    assert!(scanner.scan(&forged, &CancellationToken::new()).is_err());

    // Cancellation stops the wait at once, long before the deadline.
    service.set_defender(None);
    let patient =
        DefenderScanner::new(container(&service, QUARANTINE), Duration::from_secs(30)).expect("s");
    let other = "b".repeat(64);
    let pending = tahiti_artifacts::ArtifactQuarantine::stage(&quarantine, &other, CLEAN.to_vec())
        .expect("staged");
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let started = std::time::Instant::now();
    assert!(patient.scan(&pending, &cancelled).is_err());
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn a_blob_replaced_while_the_scanner_waits_is_refused() {
    let service = Arc::new(FakeBlobService::start(&[QUARANTINE]));
    let quarantine = BlobArtifactQuarantine::new(container(&service, QUARANTINE)).expect("q");
    let scanner =
        DefenderScanner::new(container(&service, QUARANTINE), Duration::from_secs(5)).expect("s");
    let id = "e".repeat(64);
    let staged = tahiti_artifacts::ArtifactQuarantine::stage(&quarantine, &id, CLEAN.to_vec())
        .expect("staged");
    // While the scanner waits, the blob is replaced and the replacement is
    // tagged clean: the verdict is not about the bytes that were read.
    let replacer = {
        let service = Arc::clone(&service);
        let name = format!("quarantine/{id}");
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(700));
            service.put_raw(QUARANTINE, &name, EICAR);
            service.set_tag(QUARANTINE, &name, DEFENDER_RESULT_TAG, "No threats found");
        })
    };
    assert!(scanner.scan(&staged, &CancellationToken::new()).is_err());
    replacer.join().expect("replacer");
}

#[test]
fn quarantine_entries_are_write_once() {
    let service = FakeBlobService::start(&[QUARANTINE]);
    let quarantine = BlobArtifactQuarantine::new(container(&service, QUARANTINE)).expect("q");
    let id = "c".repeat(64);
    let stage = |bytes: &[u8]| {
        tahiti_artifacts::ArtifactQuarantine::stage(&quarantine, &id, bytes.to_vec())
    };
    stage(CLEAN).expect("staged");
    stage(CLEAN).expect("idempotent");
    assert_eq!(
        stage(b"different").expect_err("conflict"),
        tahiti_artifacts::ArtifactQuarantineError::Conflict
    );
    assert_eq!(
        service
            .get_raw(QUARANTINE, &format!("quarantine/{id}"))
            .expect("blob"),
        CLEAN
    );
    for bad in ["short", &"A".repeat(64), "../etc/passwd"] {
        assert!(
            tahiti_artifacts::ArtifactQuarantine::stage(&quarantine, bad, CLEAN.to_vec()).is_err()
        );
    }
}

#[test]
fn a_receipt_or_object_written_by_another_party_is_never_trusted() {
    // A receipt for the key that binds other content: a conflict.
    let fixture = Fixture::new();
    fixture.write("result.txt", CLEAN);
    fixture.service.put_raw(
        ARTIFACTS,
        &format!("receipts/{}.json", receipt_id("taken")),
        serde_json::json!({
            "version": 1,
            "request_binding": "f".repeat(64),
            "artifact": {
                "artifact_id": digest(b"other"),
                "size": 5,
                "workspace_binding": "a".repeat(64),
                "source_binding": "b".repeat(64),
                "policy_version": "policy-v1",
                "scanner": "defender-for-storage",
                "scanner_version": "malware-scanning",
                "published_at_unix_ms": 1
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(
        fixture
            .publish("result.txt", CLEAN, "taken")
            .expect_err("conflict")
            .code(),
        ArtifactErrorCode::Conflict
    );

    // A malformed receipt fails closed.
    fixture.service.put_raw(
        ARTIFACTS,
        &format!("receipts/{}.json", receipt_id("garbled")),
        b"{\"version\":1}",
    );
    assert_eq!(
        fixture
            .publish("result.txt", CLEAN, "garbled")
            .expect_err("malformed")
            .code(),
        ArtifactErrorCode::StoreUnavailable
    );

    // An object at the content address that is not that content.
    let hex = digest(CLEAN).trim_start_matches("sha256:").to_owned();
    fixture.service.put_raw(
        ARTIFACTS,
        &format!("objects/sha256/{hex}"),
        b"not the content",
    );
    assert_eq!(
        fixture
            .publish("result.txt", CLEAN, "fresh")
            .expect_err("integrity")
            .code(),
        ArtifactErrorCode::Conflict
    );
    assert!(fixture.store.read(&digest(CLEAN)).is_err());
}

#[test]
fn every_store_fault_publishes_nothing_and_a_retry_publishes_once() {
    let fixture = Fixture::new();
    fixture.write("result.txt", CLEAN);
    for fault in [
        BlobFault::Unavailable,
        BlobFault::Unauthenticated,
        BlobFault::ContainerMissing,
        BlobFault::Stall,
    ] {
        fixture.service.set_fault(fault.clone());
        let error = fixture
            .publish("result.txt", CLEAN, "retry-001")
            .expect_err("fault");
        assert_eq!(error.retry_safety(), ArtifactRetrySafety::Safe, "{fault:?}");
        assert_eq!(fixture.published(), 0, "{fault:?}");
    }
    fixture.service.set_fault(BlobFault::None);
    let published = fixture
        .publish("result.txt", CLEAN, "retry-001")
        .expect("recovered");
    assert_eq!(fixture.published(), 1);
    assert_eq!(
        fixture
            .publish("result.txt", CLEAN, "retry-001")
            .expect("retry"),
        published
    );
}

#[test]
fn configuration_and_debug_are_bounded_and_redacted() {
    let service = FakeBlobService::start(&[QUARANTINE]);
    assert_eq!(MIN_SCAN_DEADLINE, Duration::from_secs(1));
    for deadline in [
        Duration::from_millis(999),
        MAX_SCAN_DEADLINE + Duration::from_secs(1),
    ] {
        assert!(DefenderScanner::new(container(&service, QUARANTINE), deadline).is_err());
    }
    let scanner =
        DefenderScanner::new(container(&service, QUARANTINE), Duration::from_secs(5)).expect("s");
    let store = BlobArtifactStore::new(container(&service, QUARANTINE)).expect("store");
    for shown in [format!("{scanner:?}"), format!("{store:?}")] {
        assert!(!shown.contains(FAKE_TOKEN), "{shown}");
    }
    assert!(store.read("sha256:short").is_err());
}
