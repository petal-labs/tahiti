use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tahiti_artifacts::{
    ArtifactAuditDecision, MemoryArtifactAuditSink, MemoryArtifactScanner, MemoryArtifactStore,
    MemoryQuarantineStore,
};
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_browser::{
    ArtifactDownloadPublisher, BrowserAuditDecision, BrowserBroker, BrowserDownloads,
    BrowserEgressProvider, BrowserEgressRoute, BrowserElementId, BrowserError, BrowserLimits,
    BrowserProfileKeyReference, BrowserRequest, BrowserResponse, BrowserSessionId, DownloadPolicy,
    DownloadState, DownloadSummary, EgressRouteError, FakeBrowserLauncher, FakeClickEffect,
    LocalBrowserProfileStore, MemoryBrowserAuditSink, MemoryBrowserProfileKeyProvider,
    SnapshotNode,
};
use tahiti_driver::CancellationToken;
use tahiti_guest_channel::{GuestCredentialIssuer, IssueOptions};
use tahiti_manager::{FakeClock, LeaseManager, LeaseRequest, LeaseTarget, MemoryStateStore};

const NOW_MS: u64 = 1_800_000_000_000;
const LEASE_MS: u64 = 600_000;
const MAX_DOWNLOAD: u64 = 4_096;
const MALWARE: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!";
const REPORT: &[u8] = b"quarter,revenue\nq1,100\nq2,140\n";

static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-download-test-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).expect("test directory");
        Self(path.canonicalize().expect("canonical test directory"))
    }

    fn child(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir(&path).expect("child directory");
        path
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.0);
    }
}

fn agent() -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/agent",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("identity")
    .bind_verified_credential(u64::MAX / 2)
    .expect("credential")
}

struct TestEgress {
    manager: Arc<LeaseManager<MemoryStateStore, FakeClock>>,
    issuer: GuestCredentialIssuer<FakeClock>,
}

impl BrowserEgressProvider for TestEgress {
    fn route(
        &self,
        authorization: &AuthorizationContext,
        lease: &LeaseTarget,
    ) -> Result<BrowserEgressRoute, EgressRouteError> {
        let issued = self
            .issuer
            .issue_with(
                &self.manager,
                authorization,
                lease,
                IssueOptions { egress: true },
            )
            .map_err(|_error| EgressRouteError)?;
        let (bundle, _credential) = issued.into_parts();
        let identity = bundle.egress_identity().ok_or(EgressRouteError)?;
        BrowserEgressRoute::new(
            "127.0.0.1:1".parse().expect("address"),
            identity,
            u64::MAX / 4,
        )
    }
}

fn tree() -> Value {
    let node = |id: u32, role: &str, name: &str, children: &[u32]| {
        json!({
            "nodeId": id.to_string(),
            "role": {"type": "role", "value": role},
            "name": {"type": "computedString", "value": name},
            "childIds": children.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "backendDOMNodeId": id,
        })
    };
    json!([
        node(1, "RootWebArea", "Reports", &[2, 3, 4, 5, 6, 7]),
        node(2, "link", "Report", &[]),
        node(3, "link", "Malware", &[]),
        node(4, "link", "Huge", &[]),
        node(5, "link", "Elsewhere", &[]),
        node(6, "link", "Escape", &[]),
        node(7, "link", "Flaky", &[]),
    ])
}

type Broker = BrowserBroker<
    FakeBrowserLauncher,
    LocalBrowserProfileStore,
    MemoryBrowserProfileKeyProvider,
    FakeClock,
>;

struct Fixture {
    broker: Broker,
    launcher: FakeBrowserLauncher,
    scanner: MemoryArtifactScanner,
    store: MemoryArtifactStore,
    artifact_audit: Arc<MemoryArtifactAuditSink>,
    audit: Arc<MemoryBrowserAuditSink>,
    agent: AuthorizationContext,
    session_id: BrowserSessionId,
    lease: LeaseTarget,
    downloads_root: PathBuf,
    workspace: PathBuf,
    directory: TestDirectory,
}

fn fixture() -> Fixture {
    let directory = TestDirectory::new();
    let profiles = directory.child("profiles");
    let downloads_root = directory.child("downloads");
    let workspace = directory.child("workspace");
    let clock = FakeClock::new(NOW_MS);
    let leases =
        Arc::new(LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("leases"));
    let launcher = FakeBrowserLauncher::new();
    launcher.set_accessibility_tree(tree());
    let scanner = MemoryArtifactScanner::try_new("fixture-scanner", "1.0", [MALWARE.to_vec()])
        .expect("scanner");
    let store = MemoryArtifactStore::new();
    let artifact_audit = Arc::new(MemoryArtifactAuditSink::new());
    let publisher = ArtifactDownloadPublisher::new(
        "downloads-v1",
        MemoryQuarantineStore::new(),
        scanner.clone(),
        store.clone(),
        clock.clone(),
        artifact_audit.clone(),
    );
    let audit = Arc::new(MemoryBrowserAuditSink::new());
    let broker = BrowserBroker::new(
        launcher.clone(),
        LocalBrowserProfileStore::new(&profiles).expect("store"),
        MemoryBrowserProfileKeyProvider::try_new([(
            ("tenant-a", "workspace-a"),
            BrowserProfileKeyReference::new("keyref_browser_a_0123456789abcdef").expect("key"),
        )])
        .expect("keys"),
        clock.clone(),
        audit.clone(),
        leases.clone(),
        BrowserLimits::default(),
    )
    .with_egress(Arc::new(TestEgress {
        manager: leases.clone(),
        issuer: GuestCredentialIssuer::new(clock).expect("issuer"),
    }))
    .with_downloads(
        BrowserDownloads::new(
            &downloads_root,
            DownloadPolicy::try_new([("tenant-a", "workspace-a", "https://reports.example.com")])
                .expect("policy"),
            Arc::new(publisher),
            MAX_DOWNLOAD,
        )
        .expect("downloads"),
    );
    let agent = agent();
    leases
        .acquire(
            &agent,
            &LeaseRequest::new("lease-a", "sandbox-a", LEASE_MS).expect("lease request"),
        )
        .expect("lease");
    let (session_id, _page) = broker
        .start_blank_page(&agent, &CancellationToken::new())
        .expect("start");
    launcher.set_page_url("https://reports.example.com/");
    Fixture {
        broker,
        launcher,
        scanner,
        store,
        artifact_audit,
        audit,
        agent,
        session_id,
        lease: LeaseTarget::new("lease-a", "sandbox-a").expect("target"),
        downloads_root,
        workspace,
        directory,
    }
}

fn sha256(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

fn find<'a>(node: &'a SnapshotNode, role: &str, name: &str) -> Option<&'a SnapshotNode> {
    if node.role() == role && node.name() == name {
        return Some(node);
    }
    node.children()
        .iter()
        .find_map(|child| find(child, role, name))
}

/// Every regular file below `root`.
fn files(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).into_iter().flatten().flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => pending.push(path),
                Ok(_kind) => found.push(path),
                Err(_error) => {}
            }
        }
    }
    found
}

impl Fixture {
    fn element(&self, name: &str) -> BrowserElementId {
        let snapshot = self
            .broker
            .accessibility_snapshot(
                &self.agent,
                &self.session_id,
                &self.lease,
                &CancellationToken::new(),
            )
            .expect("snapshot");
        find(snapshot.root(), "link", name)
            .and_then(SnapshotNode::element_id)
            .expect("element")
            .clone()
    }

    fn click(&self, name: &str) -> Result<BrowserResponse, BrowserError> {
        let element = self.element(name);
        self.broker.handle(
            &self.agent,
            &BrowserRequest::from_json(
                json!({
                    "operation": "click",
                    "session_id": self.session_id.as_str(),
                    "lease_id": "lease-a",
                    "sandbox_id": "sandbox-a",
                    "element_id": element.as_str(),
                })
                .to_string()
                .as_bytes(),
            )
            .expect("request"),
            &CancellationToken::new(),
        )
    }

    fn list(&self) -> Vec<DownloadSummary> {
        match self
            .broker
            .handle(
                &self.agent,
                &BrowserRequest::from_json(
                    json!({
                        "operation": "list_downloads",
                        "session_id": self.session_id.as_str(),
                        "lease_id": "lease-a",
                        "sandbox_id": "sandbox-a",
                    })
                    .to_string()
                    .as_bytes(),
                )
                .expect("request"),
                &CancellationToken::new(),
            )
            .expect("list downloads")
        {
            BrowserResponse::Downloads { downloads } => downloads,
            other => panic!("unexpected response {other:?}"),
        }
    }

    fn only(&self) -> DownloadSummary {
        let downloads = self.list();
        assert_eq!(downloads.len(), 1, "one download");
        downloads.into_iter().next().expect("download")
    }

    fn download_link(&self, link: u32, guid: &str, url: &str, bytes: &[u8]) {
        self.launcher.on_click(
            i64::from(link),
            FakeClickEffect::Download {
                guid: guid.to_owned(),
                url: url.to_owned(),
                bytes: bytes.to_vec(),
            },
        );
    }

    /// No raw download, partial file, or symlink remains in the browser's
    /// download area, and nothing reached the workspace.
    fn assert_nothing_left_behind(&self) {
        assert_eq!(files(&self.downloads_root), Vec::<PathBuf>::new());
        assert_eq!(files(&self.workspace), Vec::<PathBuf>::new());
    }
}

#[test]
fn a_clean_download_is_scanned_and_published_with_checksum_and_provenance() {
    let fixture = fixture();
    fixture.download_link(
        2,
        "8a1f3c2e-1111-4222-8333-944455556666",
        "https://reports.example.com/q.csv",
        REPORT,
    );
    let response = fixture.click("Report").expect("click download link");
    let BrowserResponse::ActionCompleted { downloads, .. } = &response else {
        panic!("action result expected");
    };
    assert_eq!(
        downloads.len(),
        1,
        "the triggering action reports the download"
    );

    let download = fixture.only();
    assert!(download.download_id().starts_with("bdl_"));
    assert_eq!(download.origin(), "https://reports.example.com");
    let DownloadState::Published(artifact) = download.state() else {
        panic!("published expected, got {:?}", download.state());
    };
    assert_eq!(artifact.artifact_id(), sha256(REPORT));
    assert_eq!(artifact.size(), REPORT.len() as u64);
    assert_eq!(artifact.scanner(), "fixture-scanner");
    assert_eq!(artifact.policy_version(), "downloads-v1");
    assert!(artifact.verify(REPORT));
    assert_eq!(
        fixture
            .store
            .read(artifact.artifact_id())
            .expect("immutable object"),
        REPORT
    );
    fixture.assert_nothing_left_behind();

    let rendered = serde_json::to_string(&response).expect("serialize");
    assert!(
        !rendered.contains("quarter,revenue"),
        "contents are never returned"
    );
    assert!(
        !rendered.contains("8a1f3c2e"),
        "browser GUIDs stay internal"
    );

    let browser = fixture.audit.events().expect("events");
    let published = browser
        .iter()
        .find(|event| event.decision() == BrowserAuditDecision::DownloadPublished)
        .expect("browser publish record");
    assert_eq!(published.download_id(), Some(download.download_id()));
    assert_eq!(published.artifact_id(), Some(artifact.artifact_id()));
    assert!(browser.iter().any(
        |event| event.decision() == BrowserAuditDecision::DownloadStarted
            && event.download_id() == Some(download.download_id())
    ));
    let artifact_events = fixture.artifact_audit.events().expect("artifact events");
    assert!(
        artifact_events.iter().any(|event| event.decision()
            == ArtifactAuditDecision::PublishAuthorized
            && event.artifact_id() == artifact.artifact_id()),
        "browser and artifact audit correlate on the artifact id"
    );
}

#[test]
fn malware_stays_quarantined_and_is_never_published() {
    let fixture = fixture();
    let mut bytes = b"invoice ".to_vec();
    bytes.extend_from_slice(MALWARE);
    fixture.download_link(
        3,
        "11111111-2222-4333-8444-555555555555",
        "https://reports.example.com/i.pdf",
        &bytes,
    );
    fixture.click("Malware").expect("click");
    let download = fixture.only();
    assert_eq!(
        download.state(),
        &DownloadState::Quarantined {
            reason: "malware".to_owned()
        }
    );
    assert_eq!(fixture.store.object_count().expect("objects"), 0);
    fixture.assert_nothing_left_behind();
    assert!(fixture.audit.events().expect("events").iter().any(|event| {
        event.decision() == BrowserAuditDecision::DownloadQuarantined
            && event.download_id() == Some(download.download_id())
    }));
}

#[test]
fn oversized_unapproved_and_interrupted_downloads_are_blocked_without_residue() {
    let fixture = fixture();
    fixture.download_link(
        4,
        "22222222-3333-4444-8555-666666666666",
        "https://reports.example.com/huge.bin",
        &vec![b'x'; usize::try_from(MAX_DOWNLOAD).expect("size") + 1],
    );
    fixture.click("Huge").expect("click");
    fixture.download_link(
        5,
        "33333333-4444-4555-8666-777777777777",
        "https://cdn.example.net/x.zip",
        REPORT,
    );
    fixture.click("Elsewhere").expect("click");
    fixture.launcher.on_click(
        7,
        FakeClickEffect::InterruptedDownload {
            guid: "44444444-5555-4666-8777-888888888888".to_owned(),
            url: "https://reports.example.com/flaky.csv".to_owned(),
            bytes: REPORT[..10].to_vec(),
        },
    );
    fixture.click("Flaky").expect("click");

    let states: Vec<DownloadState> = fixture
        .list()
        .into_iter()
        .map(|download| download.state().clone())
        .collect();
    assert_eq!(
        states,
        [
            DownloadState::Blocked {
                reason: "too_large".to_owned()
            },
            DownloadState::Blocked {
                reason: "unapproved_origin".to_owned()
            },
            DownloadState::Blocked {
                reason: "interrupted".to_owned()
            },
        ]
    );
    assert_eq!(
        fixture.scanner.scan_calls(),
        0,
        "nothing incomplete was scanned"
    );
    assert_eq!(fixture.store.object_count().expect("objects"), 0);
    fixture.assert_nothing_left_behind();
}

#[test]
fn a_symlinked_download_is_refused_by_the_descriptor_relative_publisher() {
    let fixture = fixture();
    let secret = fixture.directory.0.join("broker-secret.txt");
    fs::write(&secret, b"broker-only configuration").expect("secret");
    fixture.launcher.on_click(
        6,
        FakeClickEffect::SymlinkDownload {
            guid: "55555555-6666-4777-8888-999999999999".to_owned(),
            url: "https://reports.example.com/escape.txt".to_owned(),
            target: secret.clone(),
        },
    );
    fixture.click("Escape").expect("click");
    assert_eq!(
        fixture.only().state(),
        &DownloadState::Blocked {
            reason: "invalid_file".to_owned()
        }
    );
    assert_eq!(fixture.store.object_count().expect("objects"), 0);
    assert_eq!(fixture.scanner.scan_calls(), 0);
    assert!(secret.exists(), "the link target is untouched");
    fixture.assert_nothing_left_behind();
}

#[test]
fn scan_outages_stay_quarantined_and_retry_until_clean() {
    let fixture = fixture();
    fixture.scanner.fail();
    fixture.download_link(
        2,
        "66666666-7777-4888-8999-aaaaaaaaaaaa",
        "https://reports.example.com/q.csv",
        REPORT,
    );
    fixture.click("Report").expect("click");
    assert_eq!(
        fixture.only().state(),
        &DownloadState::Quarantined {
            reason: "scan_unavailable".to_owned()
        }
    );
    assert_eq!(fixture.store.object_count().expect("objects"), 0);
    assert_eq!(
        fixture.list().len(),
        1,
        "still quarantined while the scanner is down"
    );

    fixture.scanner.recover();
    let DownloadState::Published(artifact) = fixture.only().state().clone() else {
        panic!("published after the scanner recovered");
    };
    assert_eq!(artifact.artifact_id(), sha256(REPORT));
    assert_eq!(fixture.store.object_count().expect("objects"), 1);
    assert_eq!(
        fixture.only().download_id(),
        fixture.only().download_id(),
        "retries are idempotent"
    );
    assert_eq!(fixture.store.receipt_count().expect("receipts"), 1);
    fixture.assert_nothing_left_behind();
}

#[test]
fn brokers_without_downloads_deny_them_in_the_browser() {
    let directory = TestDirectory::new();
    let clock = FakeClock::new(NOW_MS);
    let leases =
        Arc::new(LeaseManager::open(MemoryStateStore::new(), clock.clone()).expect("leases"));
    let launcher = FakeBrowserLauncher::new();
    let broker = BrowserBroker::new(
        launcher.clone(),
        LocalBrowserProfileStore::new(&directory.0).expect("store"),
        MemoryBrowserProfileKeyProvider::try_new([(
            ("tenant-a", "workspace-a"),
            BrowserProfileKeyReference::new("keyref_browser_a_0123456789abcdef").expect("key"),
        )])
        .expect("keys"),
        clock,
        Arc::new(MemoryBrowserAuditSink::new()),
        leases,
        BrowserLimits::default(),
    );
    broker
        .start_blank_page(&agent(), &CancellationToken::new())
        .expect("start");
    assert_eq!(
        launcher.download_configurations(),
        [None],
        "downloads are denied outright, never written to the profile's default folder"
    );
}

#[test]
fn download_policy_and_configuration_are_validated() {
    assert!(
        DownloadPolicy::try_new([("tenant-a", "workspace-a", "http://reports.example.com")])
            .is_err()
    );
    assert!(
        DownloadPolicy::try_new([(
            "tenant-a",
            "workspace-a",
            "https://reports.example.com/path"
        )])
        .is_err()
    );
    assert!(DownloadPolicy::try_new([("tenant-a", "workspace-a", "https://10.0.0.1")]).is_err());
    assert!(
        DownloadPolicy::try_new([("Tenant A", "workspace-a", "https://reports.example.com")])
            .is_err()
    );
    let policy = || {
        DownloadPolicy::try_new([("tenant-a", "workspace-a", "https://reports.example.com")])
            .expect("policy")
    };
    let directory = TestDirectory::new();
    let publisher = || -> Arc<dyn tahiti_browser::BrowserDownloadPublisher> {
        Arc::new(ArtifactDownloadPublisher::new(
            "downloads-v1",
            MemoryQuarantineStore::new(),
            MemoryArtifactScanner::try_new("s", "1", [MALWARE.to_vec()]).expect("scanner"),
            MemoryArtifactStore::new(),
            FakeClock::new(NOW_MS),
            Arc::new(MemoryArtifactAuditSink::new()),
        ))
    };
    assert!(BrowserDownloads::new(Path::new("relative"), policy(), publisher(), 1).is_err());
    assert!(BrowserDownloads::new(&directory.0, policy(), publisher(), 0).is_err());
    assert!(BrowserDownloads::new(&directory.0, policy(), publisher(), 2 * 1_048_576).is_err());
    assert!(BrowserDownloads::new(&directory.0, policy(), publisher(), 1_024).is_ok());
}
