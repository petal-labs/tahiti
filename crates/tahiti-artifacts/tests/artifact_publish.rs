use std::{
    fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
};

use sha2::{Digest, Sha256};
use tahiti_artifacts::{
    ArtifactAuditDecision, ArtifactErrorCode, ArtifactPublishRequest, ArtifactPublisher,
    ArtifactRetrySafety, ArtifactScanner, ArtifactScannerError, ArtifactScope, MAX_ARTIFACT_BYTES,
    MemoryArtifactAuditSink, MemoryArtifactScanner, MemoryArtifactStore, MemoryQuarantineStore,
    QuarantinedArtifact, ScanReport,
};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_driver::CancellationToken;
use tahiti_manager::FakeClock;

const NOW_MS: u64 = 100_000;
const CLEAN: &[u8] = b"verified workspace output";
const MALWARE: &[u8] = b"EICAR-test-malware-fixture";
const OUTSIDE_SECRET: &[u8] = b"outside-workspace-secret";

#[test]
fn clean_file_publishes_once_with_checksum_provenance_and_audit() {
    let fixture = Fixture::new();
    fixture.write("output/result.txt", CLEAN);
    let request = request("output/result.txt", CLEAN, "publish-001");

    let first = fixture.publish(&request).expect("publish clean file");
    fixture.clock.set(NOW_MS + 1_000);
    let second = fixture.publish(&request).expect("idempotent retry");

    assert_eq!(first, second);
    assert_eq!(first.artifact_id(), digest(CLEAN));
    assert_eq!(first.size(), CLEAN.len() as u64);
    assert_eq!(first.policy_version(), "policy-v1");
    assert_eq!(first.scanner(), "fixture-scanner");
    assert_eq!(first.scanner_version(), "1.0");
    assert_eq!(first.workspace_binding().len(), 64);
    assert_eq!(first.source_binding().len(), 64);
    assert_eq!(first.published_at_unix_ms(), NOW_MS);
    assert!(first.verify(CLEAN));
    assert!(!first.verify(b"tampered consumer bytes"));
    assert_eq!(
        fixture
            .artifacts
            .read(first.artifact_id())
            .expect("published bytes"),
        CLEAN
    );
    assert_eq!(fixture.artifacts.object_count().expect("object count"), 1);
    assert_eq!(fixture.artifacts.receipt_count().expect("receipt count"), 1);
    assert_eq!(fixture.quarantine.count().expect("quarantine count"), 1);
    assert_eq!(fixture.scanner.scan_calls(), 2);

    let events = fixture.audit.events().expect("audit events");
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|event| {
        event.decision() == ArtifactAuditDecision::PublishAuthorized
            && event.artifact_id() == first.artifact_id()
            && event.at_unix_ms() >= NOW_MS
            && format!("{event:?}") == "ArtifactAuditEvent { redacted: true }"
    }));
}

#[test]
fn links_malware_oversize_and_cross_workspace_access_remain_quarantined_or_blocked() {
    let fixture = Fixture::new();
    let outside = fixture.temp.path().join("outside-secret");
    fs::write(&outside, OUTSIDE_SECRET).expect("outside fixture");
    symlink(&outside, fixture.workspace().join("symlink-output")).expect("symlink fixture");
    fs::hard_link(&outside, fixture.workspace().join("hardlink-output")).expect("hardlink fixture");
    fixture.write("malware.bin", MALWARE);
    fixture.write("oversized.bin", &vec![b'x'; MAX_ARTIFACT_BYTES + 1]);

    for (path, bytes, code) in [
        (
            "symlink-output",
            OUTSIDE_SECRET,
            ArtifactErrorCode::UnsupportedFile,
        ),
        (
            "hardlink-output",
            OUTSIDE_SECRET,
            ArtifactErrorCode::UnsupportedFile,
        ),
        (
            "oversized.bin",
            &vec![b'x'; MAX_ARTIFACT_BYTES + 1],
            ArtifactErrorCode::TooLarge,
        ),
    ] {
        let error = fixture
            .publish(&request(path, bytes, &format!("blocked-{path}")))
            .expect_err("unsafe file blocked");
        assert_eq!(error.code(), code);
        assert!(!format!("{error:?} {error}").contains("outside-workspace-secret"));
    }

    let error = fixture
        .publish(&request("malware.bin", MALWARE, "blocked-malware"))
        .expect_err("malware blocked");
    assert_eq!(error.code(), ArtifactErrorCode::MalwareDetected);
    assert_eq!(error.retry_safety(), ArtifactRetrySafety::Never);
    assert_eq!(fixture.quarantine.count().expect("quarantine count"), 1);
    assert_eq!(fixture.artifacts.object_count().expect("object count"), 0);

    let error = fixture
        .publisher
        .publish(
            &owner("workspace-b", NOW_MS + 60_000),
            &request("malware.bin", MALWARE, "cross-workspace"),
            &CancellationToken::new(),
        )
        .expect_err("cross-workspace denied");
    assert_eq!(error.code(), ArtifactErrorCode::NotFound);
}

#[test]
fn source_replacement_and_concurrent_retries_cannot_change_published_bytes() {
    let temp = TestDirectory::new();
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).expect("workspace");
    fs::write(workspace.join("race.txt"), CLEAN).expect("clean fixture");
    let outside = temp.path().join("outside");
    fs::write(&outside, OUTSIDE_SECRET).expect("outside fixture");
    let quarantine = MemoryQuarantineStore::new();
    let artifacts = MemoryArtifactStore::new();
    let audit = Arc::new(MemoryArtifactAuditSink::new());
    let publisher = ArtifactPublisher::open(
        &workspace,
        scope("workspace-a"),
        "policy-v1",
        quarantine,
        ReplacingScanner {
            source: workspace.join("race.txt"),
            outside,
        },
        artifacts.clone(),
        FakeClock::new(NOW_MS),
        audit,
    )
    .expect("publisher");
    let race_request = request("race.txt", CLEAN, "race-publish");
    let artifact = publisher
        .publish(
            &owner("workspace-a", NOW_MS + 60_000),
            &race_request,
            &CancellationToken::new(),
        )
        .expect("publish copied quarantine bytes");
    assert_eq!(
        artifacts.read(artifact.artifact_id()).expect("bytes"),
        CLEAN
    );

    let concurrent = Fixture::new();
    concurrent.write("result.bin", CLEAN);
    let publisher = Arc::new(concurrent.publisher);
    let request = request("result.bin", CLEAN, "concurrent-publish");
    let mut workers = Vec::new();
    for _ in 0..8 {
        let publisher = publisher.clone();
        let request = request.clone();
        workers.push(thread::spawn(move || {
            publisher.publish(
                &owner("workspace-a", NOW_MS + 60_000),
                &request,
                &CancellationToken::new(),
            )
        }));
    }
    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().expect("worker").expect("publish"))
        .collect();
    assert!(results.windows(2).all(|pair| pair[0] == pair[1]));
    assert_eq!(concurrent.artifacts.object_count().expect("objects"), 1);
    assert_eq!(concurrent.artifacts.receipt_count().expect("receipts"), 1);
}

#[test]
fn cancellation_expiry_and_dependency_failures_never_publish_and_retain_quarantine() {
    let fixture = Fixture::new();
    fixture.write("output.bin", CLEAN);
    let request = request("output.bin", CLEAN, "fault-publish");

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let error = fixture
        .publisher
        .publish(&owner("workspace-a", NOW_MS + 60_000), &request, &cancelled)
        .expect_err("cancelled");
    assert_eq!(error.code(), ArtifactErrorCode::Cancelled);
    assert_eq!(error.retry_safety(), ArtifactRetrySafety::Safe);

    let error = fixture
        .publisher
        .publish(
            &owner("workspace-a", NOW_MS),
            &request,
            &CancellationToken::new(),
        )
        .expect_err("expired");
    assert_eq!(error.code(), ArtifactErrorCode::IdentityExpired);

    fixture.scanner.fail();
    let error = fixture.publish(&request).expect_err("scanner unavailable");
    assert_eq!(error.code(), ArtifactErrorCode::ScannerUnavailable);
    assert_eq!(error.retry_safety(), ArtifactRetrySafety::Safe);
    assert_eq!(fixture.quarantine.count().expect("quarantine count"), 1);
    assert_eq!(fixture.artifacts.object_count().expect("objects"), 0);
    fixture.scanner.recover();

    fixture.quarantine.fail();
    let error = fixture
        .publish(&request)
        .expect_err("quarantine unavailable");
    assert_eq!(error.code(), ArtifactErrorCode::QuarantineUnavailable);
    assert_eq!(error.retry_safety(), ArtifactRetrySafety::Safe);
    fixture.quarantine.recover();

    fixture.audit.fail();
    let error = fixture.publish(&request).expect_err("audit unavailable");
    assert_eq!(error.code(), ArtifactErrorCode::AuditUnavailable);
    assert_eq!(fixture.artifacts.object_count().expect("objects"), 0);
    fixture.audit.recover();

    fixture.artifacts.fail();
    let error = fixture.publish(&request).expect_err("store unavailable");
    assert_eq!(error.code(), ArtifactErrorCode::StoreUnavailable);
    assert_eq!(error.retry_safety(), ArtifactRetrySafety::Safe);
    assert_eq!(fixture.quarantine.count().expect("quarantine count"), 1);
    fixture.artifacts.recover();

    let artifact = fixture.publish(&request).expect("retry succeeds");
    assert!(artifact.verify(CLEAN));
}

#[test]
fn request_and_observable_surfaces_are_strict_bounded_and_redacted() {
    let checksum = digest(CLEAN);
    for path in ["", "/absolute", "../outside", "a//b", "a/./b"] {
        assert!(ArtifactPublishRequest::new(path, &checksum, "publish-1").is_err());
    }
    assert!(ArtifactPublishRequest::new("valid", "sha256:bad", "publish-1").is_err());
    assert!(ArtifactPublishRequest::new("valid", &checksum, "").is_err());
    assert!(ArtifactPublishRequest::new("valid", &checksum, "x".repeat(129)).is_err());
    assert!(ArtifactScope::new("Tenant", "workspace-a").is_err());
    let request = request("valid", CLEAN, "publish-1");
    assert_eq!(
        format!("{request:?}"),
        "ArtifactPublishRequest { redacted: true }"
    );
    assert_eq!(
        format!("{:?}", scope("workspace-a")),
        "ArtifactScope { redacted: true }"
    );
}

#[derive(Clone)]
struct ReplacingScanner {
    source: PathBuf,
    outside: PathBuf,
}

impl ArtifactScanner for ReplacingScanner {
    fn scan(
        &self,
        _artifact: &QuarantinedArtifact,
        _cancellation: &CancellationToken,
    ) -> Result<ScanReport, ArtifactScannerError> {
        fs::remove_file(&self.source).expect("remove source");
        symlink(&self.outside, &self.source).expect("replace source with symlink");
        ScanReport::clean("replacing-scanner", "1.0")
    }
}

struct Fixture {
    temp: TestDirectory,
    quarantine: MemoryQuarantineStore,
    scanner: MemoryArtifactScanner,
    artifacts: MemoryArtifactStore,
    audit: Arc<MemoryArtifactAuditSink>,
    clock: FakeClock,
    publisher: ArtifactPublisher<
        MemoryQuarantineStore,
        MemoryArtifactScanner,
        MemoryArtifactStore,
        FakeClock,
    >,
}

impl Fixture {
    fn new() -> Self {
        let temp = TestDirectory::new();
        let workspace = temp.path().join("workspace");
        fs::create_dir(&workspace).expect("workspace");
        let quarantine = MemoryQuarantineStore::new();
        let scanner = MemoryArtifactScanner::try_new("fixture-scanner", "1.0", [MALWARE.to_vec()])
            .expect("scanner");
        let artifacts = MemoryArtifactStore::new();
        let audit = Arc::new(MemoryArtifactAuditSink::new());
        let clock = FakeClock::new(NOW_MS);
        let publisher = ArtifactPublisher::open(
            &workspace,
            scope("workspace-a"),
            "policy-v1",
            quarantine.clone(),
            scanner.clone(),
            artifacts.clone(),
            clock.clone(),
            audit.clone(),
        )
        .expect("publisher");
        Self {
            temp,
            quarantine,
            scanner,
            artifacts,
            audit,
            clock,
            publisher,
        }
    }

    fn workspace(&self) -> PathBuf {
        self.temp.path().join("workspace")
    }

    fn write(&self, path: &str, bytes: &[u8]) {
        let target = self.workspace().join(path);
        fs::create_dir_all(target.parent().expect("parent")).expect("parents");
        fs::write(target, bytes).expect("fixture");
    }

    fn publish(
        &self,
        request: &ArtifactPublishRequest,
    ) -> Result<tahiti_artifacts::PublishedArtifact, tahiti_artifacts::ArtifactError> {
        self.publisher.publish(
            &owner("workspace-a", NOW_MS + 60_000),
            request,
            &CancellationToken::new(),
        )
    }
}

fn request(path: &str, bytes: &[u8], idempotency_key: &str) -> ArtifactPublishRequest {
    ArtifactPublishRequest::new(path, digest(bytes), idempotency_key).expect("request")
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

fn scope(workspace: &str) -> ArtifactScope {
    ArtifactScope::new("tenant-a", workspace).expect("scope")
}

fn owner(workspace: &str, expires_at_unix_ms: u64) -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/artifact-publisher",
        "tenant-a",
        workspace,
        "run-a",
    )
    .expect("identity")
    .bind_verified_credential(expires_at_unix_ms)
    .expect("credential")
}

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-artifact-test-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&path).expect("test directory");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.0);
    }
}

static NEXT_DIRECTORY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
