mod support;

use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, UNIX_EPOCH},
};

use support::{Fixture, SANDBOX, Workspace};
use tahiti_guest_channel::{FS_READ_SCOPE, FileSession, GuestChannelError, GuestChannelErrorCode};
use tahiti_manager::{MemoryStateStore, SystemClock};
use tahiti_protocol::{
    FileKind, FileListRequest, FileListing, FileReadRequest, FileReadResult, MAX_LIST_ENTRIES,
    MAX_READ_BYTES, ProtocolVersion,
};

const OUTSIDE_SECRET: &[u8] = b"OUTSIDE-SECRET";

fn session(fixture: &Fixture) -> FileSession<'_, MemoryStateStore, SystemClock> {
    FileSession {
        manager: &fixture.manager,
        authorization: &fixture.owner,
        target: &fixture.target,
        credential: &fixture.credential,
        address: fixture.address,
    }
}

fn read_request(path: &str) -> FileReadRequest {
    FileReadRequest {
        version: ProtocolVersion::current(),
        sandbox_id: SANDBOX.to_owned(),
        path: path.to_owned(),
        offset: 0,
        max_bytes: MAX_READ_BYTES,
        scopes: vec![FS_READ_SCOPE.to_owned()],
    }
}

fn list_request(path: Option<&str>) -> FileListRequest {
    FileListRequest {
        version: ProtocolVersion::current(),
        sandbox_id: SANDBOX.to_owned(),
        path: path.map(str::to_owned),
        scopes: vec![FS_READ_SCOPE.to_owned()],
    }
}

async fn read(fixture: &Fixture, path: &str) -> Result<FileReadResult, GuestChannelError> {
    fixture
        .client
        .read_file(&session(fixture), &read_request(path))
        .await
}

async fn list(fixture: &Fixture, path: Option<&str>) -> Result<FileListing, GuestChannelError> {
    fixture
        .client
        .list_files(&session(fixture), &list_request(path))
        .await
}

fn bytes(result: &FileReadResult) -> Vec<u8> {
    result.decoded_data().expect("valid data")
}

fn outside_with_secret() -> Workspace {
    let outside = Workspace::new();
    std::fs::write(outside.path.join("secret.txt"), OUTSIDE_SECRET).expect("outside secret");
    outside
}

#[tokio::test]
async fn reads_files_and_lists_nested_directories_within_limits() {
    let fixture = Fixture::new().await;
    let root = &fixture.workspace.path;
    std::fs::write(root.join("a.txt"), b"hello").expect("a.txt");
    std::fs::create_dir_all(root.join("nested/dir")).expect("nested");
    let large: Vec<u8> = (0..40_000_u32).map(|value| (value % 251) as u8).collect();
    std::fs::write(root.join("nested/dir/large.bin"), &large).expect("large");

    let small = read(&fixture, "a.txt").await.expect("read a.txt");
    assert_eq!(bytes(&small), b"hello");
    assert_eq!((small.size, small.offset, small.eof), (5, 0, true));

    let first = read(&fixture, "nested/dir/large.bin")
        .await
        .expect("first page");
    assert_eq!(bytes(&first).len(), MAX_READ_BYTES as usize);
    assert!(!first.eof);
    let mut second_request = read_request("nested/dir/large.bin");
    second_request.offset = u64::from(MAX_READ_BYTES);
    let second = fixture
        .client
        .read_file(&session(&fixture), &second_request)
        .await
        .expect("second page");
    assert!(second.eof);
    assert_eq!([bytes(&first), bytes(&second)].concat(), large);

    let listing = list(&fixture, None).await.expect("list root");
    let names: Vec<_> = listing
        .entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(names, ["a.txt", "nested"]);
    assert_eq!(listing.entries[0].kind, FileKind::File);
    assert_eq!(listing.entries[0].size, 5);
    assert_eq!(listing.entries[1].kind, FileKind::Directory);

    let nested = list(&fixture, Some("nested/dir"))
        .await
        .expect("list nested");
    assert_eq!(nested.entries.len(), 1);
    assert_eq!(nested.entries[0].name, "large.bin");
    assert_eq!(nested.entries[0].size, 40_000);
}

#[tokio::test]
async fn results_are_deterministic_and_preserve_metadata() {
    let fixture = Fixture::new().await;
    let root = &fixture.workspace.path;
    for name in ["zeta", "alpha", "Mid", "beta"] {
        std::fs::write(root.join(name), name.as_bytes()).expect("file");
    }

    let first = list(&fixture, None).await.expect("list");
    let second = list(&fixture, None).await.expect("list again");
    assert_eq!(first, second);
    let names: Vec<_> = first
        .entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(names, ["Mid", "alpha", "beta", "zeta"]);

    let modified = std::fs::metadata(root.join("alpha"))
        .and_then(|metadata| metadata.modified())
        .expect("mtime")
        .duration_since(UNIX_EPOCH)
        .expect("epoch")
        .as_millis();
    let alpha = first
        .entries
        .iter()
        .find(|entry| entry.name == "alpha")
        .expect("alpha");
    assert_eq!(u128::from(alpha.modified_unix_ms), modified);
    let read_alpha = read(&fixture, "alpha").await.expect("read alpha");
    assert_eq!(read_alpha.modified_unix_ms, alpha.modified_unix_ms);
}

#[tokio::test]
async fn listing_is_bounded_deterministically() {
    let fixture = Fixture::new().await;
    let root = &fixture.workspace.path;
    for index in 0..MAX_LIST_ENTRIES + 5 {
        std::fs::write(root.join(format!("f{index:05}")), b"").expect("file");
    }

    let listing = list(&fixture, None).await.expect("list");
    assert_eq!(listing.entries.len(), MAX_LIST_ENTRIES);
    assert_eq!(listing.omitted, 5);
    assert_eq!(listing.entries[0].name, "f00000");
    assert_eq!(
        listing.entries[MAX_LIST_ENTRIES - 1].name,
        format!("f{:05}", MAX_LIST_ENTRIES - 1)
    );
}

#[tokio::test]
async fn traversal_and_absolute_paths_are_rejected() {
    let fixture = Fixture::new().await;

    for path in ["../secret", "/etc/passwd", "a/../../b", "./a", "", "a//b"] {
        let error = read(&fixture, path).await.expect_err("unsafe read path");
        assert_eq!(
            error.code(),
            GuestChannelErrorCode::InvalidRequest,
            "{path}"
        );
        let error = list(&fixture, Some(path))
            .await
            .expect_err("unsafe list path");
        assert_eq!(
            error.code(),
            GuestChannelErrorCode::InvalidRequest,
            "{path}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn symlinks_cannot_escape_the_workspace() {
    let fixture = Fixture::new().await;
    let outside = outside_with_secret();
    let root = &fixture.workspace.path;
    std::os::unix::fs::symlink(outside.path.join("secret.txt"), root.join("file-link"))
        .expect("file symlink");
    std::os::unix::fs::symlink(&outside.path, root.join("dir-link")).expect("dir symlink");
    std::os::unix::fs::symlink("/dev/zero", root.join("device-link")).expect("device symlink");

    for path in ["file-link", "dir-link/secret.txt", "device-link"] {
        let error = read(&fixture, path).await.expect_err("symlink read");
        assert_eq!(
            error.code(),
            GuestChannelErrorCode::UnsupportedFileType,
            "{path}"
        );
    }
    let error = list(&fixture, Some("dir-link"))
        .await
        .expect_err("symlink list");
    assert_eq!(error.code(), GuestChannelErrorCode::UnsupportedFileType);

    let listing = list(&fixture, None).await.expect("list root");
    assert!(
        listing
            .entries
            .iter()
            .all(|entry| entry.kind == FileKind::Symlink && entry.size == 0),
        "symlinks are listed without following them"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn hardlinks_cannot_expose_outside_files() {
    let fixture = Fixture::new().await;
    let outside = outside_with_secret();
    let linked = fixture.workspace.path.join("hardlink");
    std::fs::hard_link(outside.path.join("secret.txt"), &linked)
        .expect("test requires the workspace and temp dir on one filesystem");

    let error = read(&fixture, "hardlink")
        .await
        .expect_err("hardlinked read");
    assert_eq!(error.code(), GuestChannelErrorCode::UnsupportedFileType);
}

#[cfg(unix)]
#[tokio::test]
async fn special_files_are_rejected_without_blocking() {
    let fixture = Fixture::new().await;
    let root = &fixture.workspace.path;
    let status = std::process::Command::new("/usr/bin/mkfifo")
        .arg(root.join("fifo"))
        .status()
        .expect("mkfifo");
    assert!(status.success());
    let _socket = std::os::unix::net::UnixListener::bind(root.join("socket")).expect("unix socket");

    let started = Instant::now();
    for path in ["fifo", "socket"] {
        let error = read(&fixture, path).await.expect_err("special file read");
        assert_eq!(
            error.code(),
            GuestChannelErrorCode::UnsupportedFileType,
            "{path}"
        );
    }
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "special files must not block"
    );

    let listing = list(&fixture, None).await.expect("list");
    assert!(
        listing
            .entries
            .iter()
            .all(|entry| entry.kind == FileKind::Other)
    );
}

#[tokio::test]
async fn wrong_kinds_and_missing_paths_have_stable_errors() {
    let fixture = Fixture::new().await;
    std::fs::create_dir(fixture.workspace.path.join("dir")).expect("dir");
    std::fs::write(fixture.workspace.path.join("file"), b"x").expect("file");

    let cases = [
        (
            read(&fixture, "dir").await,
            GuestChannelErrorCode::IsADirectory,
        ),
        (
            read(&fixture, "missing").await,
            GuestChannelErrorCode::NotFound,
        ),
        (
            read(&fixture, "file/child").await,
            GuestChannelErrorCode::NotADirectory,
        ),
    ];
    for (result, code) in cases {
        assert_eq!(result.expect_err("error").code(), code);
    }
    let error = list(&fixture, Some("file")).await.expect_err("list file");
    assert_eq!(error.code(), GuestChannelErrorCode::NotADirectory);
    let error = list(&fixture, Some("missing"))
        .await
        .expect_err("list missing");
    assert_eq!(error.code(), GuestChannelErrorCode::NotFound);
}

#[cfg(unix)]
#[tokio::test]
async fn toctou_swaps_cannot_escape_the_workspace() {
    let fixture = Fixture::new().await;
    let outside = outside_with_secret();
    let root = fixture.workspace.path.clone();
    std::fs::create_dir(root.join("race.real")).expect("real dir");
    std::fs::write(root.join("race.real/secret.txt"), b"inside").expect("inside");
    std::fs::write(root.join("racefile.real"), b"inside").expect("inside file");

    let stop = Arc::new(AtomicBool::new(false));
    let swapper = {
        let stop = Arc::clone(&stop);
        let outside = outside.path.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                swap_in(&root, "race", &root.join("race.real"), &outside);
                swap_in(
                    &root,
                    "racefile",
                    &root.join("racefile.real"),
                    &outside.join("secret.txt"),
                );
            }
        })
    };

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut served = 0;
    while Instant::now() < deadline {
        for path in ["race/secret.txt", "racefile"] {
            if let Ok(result) = read(&fixture, path).await {
                assert_eq!(bytes(&result), b"inside", "{path} escaped the workspace");
                served += 1;
            }
        }
        if let Ok(listing) = list(&fixture, Some("race")).await {
            assert!(
                listing
                    .entries
                    .iter()
                    .all(|entry| entry.name == "secret.txt")
            );
        }
    }
    stop.store(true, Ordering::Relaxed);
    swapper.join().expect("swapper");
    assert!(
        served > 0,
        "the race should sometimes resolve to the real file"
    );
}

/// Alternates `name` between a hardlinked-free real entry and a symlink to an
/// outside target, creating windows for check-then-use races.
#[cfg(unix)]
fn swap_in(root: &Path, name: &str, real: &Path, outside: &Path) {
    let link = root.join(name);
    let _removed = std::fs::remove_file(&link);
    let _linked = std::os::unix::fs::symlink(outside, &link);
    let _removed = std::fs::remove_file(&link);
    let _linked = std::os::unix::fs::symlink(real, &link);
    let _removed = std::fs::remove_file(&link);
    if real.is_dir() {
        let _renamed = std::fs::rename(real, &link);
        let _renamed = std::fs::rename(&link, real);
    } else {
        let _renamed = std::fs::hard_link(real, &link);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn errors_do_not_disclose_host_paths() {
    let fixture = Fixture::new().await;
    let outside = outside_with_secret();
    let root = &fixture.workspace.path;
    std::os::unix::fs::symlink(outside.path.join("secret.txt"), root.join("link")).expect("link");
    let host_paths = [
        root.display().to_string(),
        outside.path.display().to_string(),
        std::env::temp_dir().display().to_string(),
    ];

    for path in ["link", "missing", "../escape", "/etc/passwd"] {
        let error = read(&fixture, path).await.expect_err("error");
        let rendered = format!("{error} {error:?}");
        for host in &host_paths {
            assert!(!rendered.contains(host.as_str()), "{path} disclosed {host}");
        }
        assert!(!rendered.contains("secret.txt") && !rendered.contains("passwd"));
    }
}

#[tokio::test]
async fn file_access_requires_scope_matching_sandbox_and_active_lease() {
    let fixture = Fixture::new().await;
    std::fs::write(fixture.workspace.path.join("a.txt"), b"hello").expect("file");

    let mut unscoped = read_request("a.txt");
    unscoped.scopes = vec!["process.exec".to_owned()];
    let error = fixture
        .client
        .read_file(&session(&fixture), &unscoped)
        .await
        .expect_err("missing fs.read scope");
    assert_eq!(error.code(), GuestChannelErrorCode::Forbidden);

    let mut other = list_request(None);
    other.sandbox_id = "sandbox-2".to_owned();
    let error = fixture
        .client
        .list_files(&session(&fixture), &other)
        .await
        .expect_err("other sandbox");
    assert_eq!(error.code(), GuestChannelErrorCode::Forbidden);

    fixture
        .manager
        .release(&fixture.owner, &fixture.target)
        .expect("release");
    let error = read(&fixture, "a.txt").await.expect_err("released lease");
    assert_eq!(error.code(), GuestChannelErrorCode::Forbidden);
}

#[tokio::test]
async fn guest_without_workspace_rejects_file_access() {
    let fixture = Fixture::start(None).await;

    let error = read(&fixture, "a.txt").await.expect_err("no workspace");
    assert_eq!(error.code(), GuestChannelErrorCode::Rejected);
}
