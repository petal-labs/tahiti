//! Disk-quota exhaustion on a real, small filesystem.
//!
//! `TAHITI_QUOTA_DIR` names a writable directory on a filesystem of at most a
//! few MiB, such as `mount -t tmpfs -o size=2m,mode=1777 tmpfs <dir>`. CI sets
//! `TAHITI_REQUIRE_QUOTA_TEST=1`, which makes a missing directory a failure
//! rather than a skipped probe.
mod support;

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use support::{Fixture, SANDBOX, Workspace};
use tahiti_guest_channel::{ExecLimits, FS_WRITE_SCOPE, FileSession, GuestChannelErrorCode};
use tahiti_protocol::{FileWriteRequest, ProtocolVersion};

/// Larger than the whole quota filesystem.
const OVERSIZED: usize = 4 * 1_048_576;

fn quota_dir() -> Option<PathBuf> {
    let required = std::env::var_os("TAHITI_REQUIRE_QUOTA_TEST").is_some();
    match std::env::var_os("TAHITI_QUOTA_DIR") {
        Some(directory) => Some(PathBuf::from(directory)),
        None if required => panic!("TAHITI_QUOTA_DIR is required for the quota probe"),
        None => None,
    }
}

fn request(path: &str, content: &[u8], overwrite: bool) -> FileWriteRequest {
    FileWriteRequest {
        version: ProtocolVersion::current(),
        sandbox_id: SANDBOX.to_owned(),
        path: path.to_owned(),
        size: content.len() as u64,
        sha256: Sha256::digest(content)
            .iter()
            .fold(String::new(), |hex, byte| hex + &format!("{byte:02x}")),
        overwrite,
        scopes: vec![FS_WRITE_SCOPE.to_owned()],
    }
}

fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .expect("read dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn disk_quota_exhaustion_fails_safely_and_leaves_targets_intact() {
    let Some(base) = quota_dir() else {
        return;
    };
    let fixture = Fixture::start_in(Some(ExecLimits::default()), Workspace::new_in(&base)).await;
    let root = fixture.workspace.path.clone();
    let session = FileSession {
        manager: &fixture.manager,
        authorization: &fixture.owner,
        target: &fixture.target,
        credential: &fixture.credential,
        address: fixture.address,
    };
    let audit = fixture.file_audit();
    let write = |path: &'static str, content: Vec<u8>, overwrite: bool| {
        let session = &session;
        let audit = &audit;
        let client = &fixture.client;
        async move {
            client
                .write_file(
                    session,
                    audit,
                    &request(path, &content, overwrite),
                    &content,
                )
                .await
        }
    };

    write("keep.txt", b"original".to_vec(), false)
        .await
        .expect("small write fits");
    let oversized = vec![0x5a_u8; OVERSIZED];

    let error = write("big.bin", oversized.clone(), false)
        .await
        .expect_err("a write larger than the filesystem");
    assert_eq!(error.code(), GuestChannelErrorCode::QuotaExceeded);
    let error = write("keep.txt", oversized, true)
        .await
        .expect_err("an oversized replacement");
    assert_eq!(error.code(), GuestChannelErrorCode::QuotaExceeded);

    assert_eq!(names(&root), ["keep.txt"], "no partial or temporary file");
    assert_eq!(
        std::fs::read(root.join("keep.txt")).expect("keep"),
        b"original"
    );
    write("after.txt", b"space was released".to_vec(), false)
        .await
        .expect("the failed writes released their space");
}
