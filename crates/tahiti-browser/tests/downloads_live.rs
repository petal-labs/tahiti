//! Real Chromium downloads through the lease-bound egress proxy into the
//! broker's quarantine, scanned and published by the artifact boundary. Set
//! `TAHITI_CHROMIUM` (and `TAHITI_REQUIRE_CHROMIUM=1` in CI).

mod support;

use std::{fs, path::Path, sync::Arc};

use rustls::RootCertStore;
use serde_json::json;
use sha2::{Digest, Sha256};
use tahiti_artifacts::ArtifactAuditDecision;
use tahiti_browser::{BrowserAuditDecision, DownloadState};
use tahiti_egress::ProxyOptions;
use tokio::runtime::Runtime;

use support::{
    Live, LocalConnector, REPORT_CSV, Site, chromium, local_site_policy, malware_fixture,
};

/// Every entry below `root`, following no links.
fn entries(root: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).into_iter().flatten().flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                pending.push(path.clone());
            }
            found.push(path);
        }
    }
    found
}

fn start_live(runtime: &Runtime, executable: std::path::PathBuf) -> (Site, Live) {
    let site = runtime.block_on(Site::start());
    let mut roots = RootCertStore::empty();
    roots.add(site.root.clone()).expect("root");
    let live = Live::start(
        runtime,
        executable,
        local_site_policy(),
        ProxyOptions::new(Arc::new(LocalConnector(site.address)), roots),
    );
    (site, live)
}

#[test]
fn real_chromium_downloads_are_quarantined_scanned_and_published() {
    let Some(executable) = chromium() else {
        return;
    };
    let runtime = Runtime::new().expect("runtime");
    let (_site, live) = start_live(&runtime, executable);
    live.navigate("https://forms.example.com/downloads")
        .expect("open downloads page");

    for name in ["Quarterly report", "Invoice", "Archive"] {
        let link = live.element("link", name);
        live.act("click", &link, json!({})).expect("click download");
    }
    let downloads = live.settled_downloads();
    assert_eq!(downloads.len(), 3, "every download is tracked");
    for download in &downloads {
        assert_eq!(download.origin(), "https://forms.example.com");
    }

    let published: Vec<_> = downloads
        .iter()
        .filter_map(|download| match download.state() {
            DownloadState::Published(artifact) => Some((download, artifact)),
            _ => None,
        })
        .collect();
    assert_eq!(published.len(), 1, "only the clean file is published");
    let (download, artifact) = published[0];
    let checksum = format!("sha256:{:x}", Sha256::digest(REPORT_CSV));
    assert_eq!(artifact.artifact_id(), checksum);
    assert_eq!(artifact.size(), REPORT_CSV.len() as u64);
    assert_eq!(artifact.scanner(), "live-scanner");
    assert_eq!(artifact.policy_version(), "downloads-live");
    let stored = live
        .artifacts
        .read(artifact.artifact_id())
        .expect("immutable object");
    assert_eq!(stored, REPORT_CSV);
    assert!(artifact.verify(&stored));

    let states: Vec<&DownloadState> = downloads
        .iter()
        .map(tahiti_browser::DownloadSummary::state)
        .collect();
    assert!(states.contains(&&DownloadState::Quarantined {
        reason: "malware".to_owned()
    }));
    assert!(states.contains(&&DownloadState::Blocked {
        reason: "too_large".to_owned()
    }));
    assert_eq!(live.artifacts.object_count().expect("objects"), 1);
    assert!(
        !live
            .artifacts
            .read(&format!("sha256:{:x}", Sha256::digest(malware_fixture())))
            .is_ok_and(|bytes| !bytes.is_empty()),
        "the malware fixture was never published"
    );

    let leftovers = entries(live.downloads_root());
    assert!(
        leftovers.iter().all(|path| path.is_dir()),
        "no raw, partial, or renamed download remains: {leftovers:?}"
    );
    for path in entries(live.profile_root()) {
        assert!(
            !path.ends_with(".bashrc"),
            "the hostile suggested file name was never used"
        );
    }

    let browser = live.browser_audit.events().expect("events");
    let record = browser
        .iter()
        .find(|event| event.decision() == BrowserAuditDecision::DownloadPublished)
        .expect("browser publication record");
    assert_eq!(record.download_id(), Some(download.download_id()));
    assert_eq!(record.artifact_id(), Some(checksum.as_str()));
    assert!(
        live.artifact_audit
            .events()
            .expect("artifact events")
            .iter()
            .any(
                |event| event.decision() == ArtifactAuditDecision::PublishAuthorized
                    && event.artifact_id() == checksum
            ),
        "browser and artifact audits correlate on the checksum"
    );
}

#[test]
fn real_chromium_blocks_downloads_from_unapproved_origins() {
    let Some(executable) = chromium() else {
        return;
    };
    let runtime = Runtime::new().expect("runtime");
    let (_site, live) = start_live(&runtime, executable);
    // Reachable through egress, but not an approved download origin.
    live.navigate("https://other.example.com/downloads")
        .expect("open other origin");
    let link = live.element("link", "Quarterly report");
    live.act("click", &link, json!({})).expect("click download");
    let downloads = live.settled_downloads();
    assert_eq!(downloads.len(), 1);
    assert_eq!(downloads[0].origin(), "https://other.example.com");
    assert_eq!(
        downloads[0].state(),
        &DownloadState::Blocked {
            reason: "unapproved_origin".to_owned()
        }
    );
    assert_eq!(live.artifacts.object_count().expect("objects"), 0);
    assert_eq!(live.scanner.scan_calls(), 0);
    assert!(
        entries(live.downloads_root())
            .iter()
            .all(|path| path.is_dir()),
        "nothing from the unapproved origin remains"
    );
}

#[test]
fn real_chromium_cancels_oversized_downloads_while_the_broker_is_idle() {
    let Some(executable) = chromium() else {
        return;
    };
    let runtime = Runtime::new().expect("runtime");
    let (_site, live) = start_live(&runtime, executable);
    live.navigate("https://forms.example.com/downloads")
        .expect("open downloads page");
    let stream = live.element("link", "Stream");
    live.act("click", &stream, json!({}))
        .expect("start a slow, unbounded download");
    // The action has returned; no broker call runs while the body streams.
    std::thread::sleep(std::time::Duration::from_secs(5));
    let on_disk: u64 = entries(live.downloads_root())
        .iter()
        .filter_map(|path| fs::symlink_metadata(path).ok())
        .filter(std::fs::Metadata::is_file)
        .map(|metadata| metadata.len())
        .sum();
    // The stream is 4 MiB; enforcement must stop it near the 64 KiB cap
    // even though no broker call is running.
    assert!(
        on_disk < 1024 * 1024,
        "an idle session let a download grow to {on_disk} bytes"
    );
    let downloads = live.settled_downloads();
    assert_eq!(
        downloads[0].state(),
        &DownloadState::Blocked {
            reason: "too_large".to_owned()
        }
    );
}
