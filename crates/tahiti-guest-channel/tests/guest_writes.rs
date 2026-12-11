mod support;

use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use support::{Fixture, SANDBOX, WORKSPACE_BINDING, Workspace};
use tahiti_guest_channel::ReferenceKind;
use tahiti_guest_channel::{
    FS_READ_SCOPE, FS_WRITE_SCOPE, FileAuditError, FileAuditEvent, FileAuditOperation,
    FileAuditOutcome, FileAuditSink, FileSession, GuestChannelError, GuestChannelErrorCode,
    MemoryFileAuditSink,
};
use tahiti_manager::{MemoryStateStore, SystemClock};
use tahiti_protocol::{
    DirectoryCreateRequest, DirectoryCreateResult, FileReadRequest, FileWriteRequest,
    FileWriteResult, MAX_READ_BYTES, MAX_WRITE_BYTES, ProtocolVersion,
};

const OUTSIDE_SECRET: &[u8] = b"OUTSIDE-SECRET";
/// The fewest write attempts that race the symlink swapper.
const MIN_RACE_ATTEMPTS: u32 = 64;
/// The shortest race, so a fast runner still overlaps many swaps.
const MIN_RACE_TIME: Duration = Duration::from_secs(2);
/// The longest race, so a stalled runner fails instead of hanging.
const MAX_RACE_TIME: Duration = Duration::from_mins(2);

fn session(fixture: &Fixture) -> FileSession<'_, MemoryStateStore, SystemClock> {
    FileSession {
        manager: &fixture.manager,
        authorization: &fixture.owner,
        target: &fixture.target,
        credential: &fixture.credential,
        address: fixture.address,
    }
}

fn sha256_hex(content: &[u8]) -> String {
    Sha256::digest(content)
        .iter()
        .fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"))
}

fn write_request(path: &str, content: &[u8], overwrite: bool) -> FileWriteRequest {
    FileWriteRequest {
        version: ProtocolVersion::current(),
        sandbox_id: SANDBOX.to_owned(),
        path: path.to_owned(),
        size: content.len() as u64,
        sha256: sha256_hex(content),
        overwrite,
        scopes: vec![FS_WRITE_SCOPE.to_owned()],
    }
}

fn mkdir_request(path: &str, parents: bool) -> DirectoryCreateRequest {
    DirectoryCreateRequest {
        version: ProtocolVersion::current(),
        sandbox_id: SANDBOX.to_owned(),
        path: path.to_owned(),
        parents,
        scopes: vec![FS_WRITE_SCOPE.to_owned()],
    }
}

async fn write(
    fixture: &Fixture,
    path: &str,
    content: &[u8],
    overwrite: bool,
) -> Result<FileWriteResult, GuestChannelError> {
    fixture
        .client
        .write_file(
            &session(fixture),
            &fixture.file_audit(),
            &write_request(path, content, overwrite),
            content,
        )
        .await
}

async fn mkdir(
    fixture: &Fixture,
    path: &str,
    parents: bool,
) -> Result<DirectoryCreateResult, GuestChannelError> {
    fixture
        .client
        .create_directory(
            &session(fixture),
            &fixture.file_audit(),
            &mkdir_request(path, parents),
        )
        .await
}

fn code(result: Result<impl std::fmt::Debug, GuestChannelError>) -> GuestChannelErrorCode {
    result.expect_err("operation must fail").code()
}

/// Reads a file back through the channel, page by page.
async fn read_back(fixture: &Fixture, path: &str) -> Vec<u8> {
    let mut content = Vec::new();
    loop {
        let request = FileReadRequest {
            version: ProtocolVersion::current(),
            sandbox_id: SANDBOX.to_owned(),
            path: path.to_owned(),
            offset: content.len() as u64,
            max_bytes: MAX_READ_BYTES,
            scopes: vec![FS_READ_SCOPE.to_owned()],
        };
        let page = fixture
            .client
            .read_file(&session(fixture), &request)
            .await
            .expect("read back");
        content.extend(page.decoded_data().expect("data"));
        if page.eof {
            return content;
        }
    }
}

/// Every entry name beneath `directory`, recursively, relative to it.
fn tree(directory: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(current) = pending.pop() {
        for entry in std::fs::read_dir(&current).expect("read dir") {
            let entry = entry.expect("entry");
            let path = entry.path();
            names.push(
                path.strip_prefix(directory)
                    .expect("relative")
                    .to_string_lossy()
                    .into_owned(),
            );
            if entry.file_type().expect("type").is_dir() {
                pending.push(path);
            }
        }
    }
    names.sort();
    names
}

fn pattern(length: usize, seed: usize) -> Vec<u8> {
    (0..length)
        .map(|index| u8::try_from((index.wrapping_mul(31) + seed) % 251).expect("below 251"))
        .collect()
}

fn outside_with_secret() -> Workspace {
    let outside = Workspace::new();
    std::fs::write(outside.path.join("secret.txt"), OUTSIDE_SECRET).expect("outside secret");
    outside
}

#[tokio::test]
async fn writes_round_trip_with_matching_checksums_in_nested_directories() {
    let fixture = Fixture::new().await;
    let root = &fixture.workspace.path;

    let created = mkdir(&fixture, "src/nested/deep", true)
        .await
        .expect("mkdir -p");
    assert!(created.created);
    assert!(root.join("src/nested/deep").is_dir());

    let cases = [
        ("empty.txt", Vec::new()),
        ("src/one.txt", b"x".to_vec()),
        ("src/nested/page.bin", pattern(100_003, 7)),
        ("src/nested/deep/large.bin", pattern(3 * 1_048_576 + 17, 11)),
    ];
    for (path, content) in &cases {
        let result = write(&fixture, path, content, false).await.expect(path);
        assert_eq!(result.size, content.len() as u64, "{path}");
        assert_eq!(result.sha256, sha256_hex(content), "{path}");
        let on_disk = std::fs::read(root.join(path)).expect("on disk");
        assert_eq!(sha256_hex(&on_disk), result.sha256, "{path}");
    }
    let paged = read_back(&fixture, "src/nested/page.bin").await;
    assert_eq!(sha256_hex(&paged), sha256_hex(&cases[2].1));

    let limit = pattern(usize::try_from(MAX_WRITE_BYTES).expect("limit"), 3);
    let result = write(&fixture, "limit.bin", &limit, false)
        .await
        .expect("a write at the size limit");
    assert_eq!(result.sha256, sha256_hex(&limit));

    assert_eq!(
        tree(root),
        [
            "empty.txt",
            "limit.bin",
            "src",
            "src/nested",
            "src/nested/deep",
            "src/nested/deep/large.bin",
            "src/nested/page.bin",
            "src/one.txt",
        ],
        "writes leave no temporary files behind"
    );
}

#[tokio::test]
async fn existing_entries_are_replaced_only_with_overwrite() {
    let fixture = Fixture::new().await;
    let root = &fixture.workspace.path;
    let outside = outside_with_secret();
    std::fs::write(root.join("keep.txt"), b"original").expect("keep");

    assert_eq!(
        code(write(&fixture, "keep.txt", b"new", false).await),
        GuestChannelErrorCode::AlreadyExists
    );
    assert_eq!(
        std::fs::read(root.join("keep.txt")).expect("keep"),
        b"original"
    );

    let replaced = write(&fixture, "keep.txt", b"replacement", true)
        .await
        .expect("overwrite");
    assert_eq!(replaced.size, 11);
    assert_eq!(
        std::fs::read(root.join("keep.txt")).expect("keep"),
        b"replacement"
    );
    let created = write(&fixture, "fresh.txt", b"fresh", true)
        .await
        .expect("overwrite creates a missing file");
    assert_eq!(created.size, 5);

    std::fs::create_dir(root.join("dir")).expect("dir");
    assert_eq!(
        code(write(&fixture, "dir", b"x", true).await),
        GuestChannelErrorCode::IsADirectory
    );
    assert!(root.join("dir").is_dir());

    std::os::unix::fs::symlink(outside.path.join("secret.txt"), root.join("link"))
        .expect("symlink");
    for overwrite in [false, true] {
        let error = code(write(&fixture, "link", b"pwned", overwrite).await);
        assert!(
            matches!(
                error,
                GuestChannelErrorCode::UnsupportedFileType | GuestChannelErrorCode::AlreadyExists
            ),
            "{error:?}"
        );
    }
    assert!(
        std::fs::symlink_metadata(root.join("link"))
            .expect("link")
            .file_type()
            .is_symlink()
    );

    let fifo = std::process::Command::new("mkfifo")
        .arg(root.join("fifo"))
        .status()
        .expect("mkfifo");
    assert!(fifo.success());
    assert_eq!(
        code(write(&fixture, "fifo", b"x", true).await),
        GuestChannelErrorCode::UnsupportedFileType
    );

    // Replacing a hard-linked name swaps only that name; the outside file
    // that shares its inode is never written through.
    std::fs::hard_link(outside.path.join("secret.txt"), root.join("hard")).expect("hard link");
    write(&fixture, "hard", b"replaced", true)
        .await
        .expect("replace a hard-linked name");
    assert_eq!(std::fs::read(root.join("hard")).expect("hard"), b"replaced");
    assert_eq!(
        std::fs::read(outside.path.join("secret.txt")).expect("outside"),
        OUTSIDE_SECRET
    );
    assert_eq!(tree(&outside.path), ["secret.txt"]);
}

#[tokio::test]
async fn writes_and_directories_cannot_escape_the_workspace() {
    let fixture = Fixture::new().await;
    let root = &fixture.workspace.path;
    let outside = outside_with_secret();
    std::os::unix::fs::symlink(&outside.path, root.join("escape")).expect("dir symlink");
    std::fs::write(root.join("plain.txt"), b"plain").expect("plain");

    for path in ["escape/new.txt", "escape/secret.txt"] {
        for overwrite in [false, true] {
            assert_eq!(
                code(write(&fixture, path, b"pwned", overwrite).await),
                GuestChannelErrorCode::UnsupportedFileType,
                "{path}"
            );
        }
    }
    for (path, parents) in [
        ("escape/made", false),
        ("escape/made", true),
        ("escape/a/b", true),
    ] {
        assert_eq!(
            code(mkdir(&fixture, path, parents).await),
            GuestChannelErrorCode::UnsupportedFileType,
            "{path}"
        );
    }
    assert_eq!(tree(&outside.path), ["secret.txt"]);
    assert_eq!(
        std::fs::read(outside.path.join("secret.txt")).expect("outside"),
        OUTSIDE_SECRET
    );

    assert_eq!(
        code(write(&fixture, "missing/new.txt", b"x", false).await),
        GuestChannelErrorCode::NotFound
    );
    assert_eq!(
        code(write(&fixture, "plain.txt/new.txt", b"x", false).await),
        GuestChannelErrorCode::NotADirectory
    );
    assert_eq!(
        code(mkdir(&fixture, "missing/child", false).await),
        GuestChannelErrorCode::NotFound
    );
    assert_eq!(
        code(mkdir(&fixture, "plain.txt/child", true).await),
        GuestChannelErrorCode::NotADirectory
    );
    for path in ["../escape.txt", "/etc/passwd", "a/../../b"] {
        assert_eq!(
            code(write(&fixture, path, b"x", true).await),
            GuestChannelErrorCode::InvalidRequest,
            "{path}"
        );
        assert_eq!(
            code(mkdir(&fixture, path, true).await),
            GuestChannelErrorCode::InvalidRequest,
            "{path}"
        );
    }
    assert_eq!(tree(root), ["escape", "plain.txt"]);
}

#[tokio::test]
async fn directory_creation_reports_existing_entries() {
    let fixture = Fixture::new().await;
    let root = &fixture.workspace.path;

    assert!(mkdir(&fixture, "made", false).await.expect("mkdir").created);
    assert_eq!(
        code(mkdir(&fixture, "made", false).await),
        GuestChannelErrorCode::AlreadyExists
    );
    let again = mkdir(&fixture, "made", true)
        .await
        .expect("mkdir -p existing");
    assert!(!again.created);
    assert!(
        mkdir(&fixture, "made/child", false)
            .await
            .expect("child")
            .created
    );

    std::fs::write(root.join("file.txt"), b"x").expect("file");
    assert_eq!(
        code(mkdir(&fixture, "file.txt", false).await),
        GuestChannelErrorCode::AlreadyExists
    );
    assert_eq!(
        code(mkdir(&fixture, "file.txt", true).await),
        GuestChannelErrorCode::NotADirectory
    );
    assert_eq!(tree(root), ["file.txt", "made", "made/child"]);
}

#[tokio::test]
async fn client_refuses_unscoped_mismatched_or_oversized_writes() {
    let fixture = Fixture::new().await;
    let root = &fixture.workspace.path;

    let mut unscoped = write_request("a.txt", b"hello", false);
    unscoped.scopes = vec![FS_READ_SCOPE.to_owned()];
    let error = fixture
        .client
        .write_file(
            &session(&fixture),
            &fixture.file_audit(),
            &unscoped,
            b"hello",
        )
        .await
        .expect_err("fs.read cannot write");
    assert_eq!(error.code(), GuestChannelErrorCode::Forbidden);
    let mut unscoped_mkdir = mkdir_request("dir", false);
    unscoped_mkdir.scopes = vec![FS_READ_SCOPE.to_owned()];
    let error = fixture
        .client
        .create_directory(&session(&fixture), &fixture.file_audit(), &unscoped_mkdir)
        .await
        .expect_err("fs.read cannot create directories");
    assert_eq!(error.code(), GuestChannelErrorCode::Forbidden);

    let mut other_sandbox = write_request("a.txt", b"hello", false);
    other_sandbox.sandbox_id = "sandbox-2".to_owned();
    let error = fixture
        .client
        .write_file(
            &session(&fixture),
            &fixture.file_audit(),
            &other_sandbox,
            b"hello",
        )
        .await
        .expect_err("another sandbox");
    assert_eq!(error.code(), GuestChannelErrorCode::Forbidden);

    for content in [&b"hellx"[..], b"hell", b"hello!"] {
        let error = fixture
            .client
            .write_file(
                &session(&fixture),
                &fixture.file_audit(),
                &write_request("a.txt", b"hello", false),
                content,
            )
            .await
            .expect_err("content must match the declared size and checksum");
        assert_eq!(error.code(), GuestChannelErrorCode::InvalidRequest);
    }

    let mut oversized = write_request("a.txt", b"", false);
    oversized.size = MAX_WRITE_BYTES + 1;
    let error = fixture
        .client
        .write_file(&session(&fixture), &fixture.file_audit(), &oversized, b"")
        .await
        .expect_err("oversized");
    assert_eq!(error.code(), GuestChannelErrorCode::InvalidRequest);
    assert_eq!(tree(root), Vec::<String>::new());
}

#[tokio::test]
async fn write_errors_do_not_disclose_paths() {
    let fixture = Fixture::new().await;
    let root = &fixture.workspace.path;
    std::fs::write(root.join("taken-secret-name.txt"), b"x").expect("file");
    let workspace = root.to_string_lossy().into_owned();
    for error in [
        write(&fixture, "taken-secret-name.txt", b"y", false)
            .await
            .expect_err("exists"),
        write(&fixture, "missing-secret-dir/x", b"y", false)
            .await
            .expect_err("missing"),
        mkdir(&fixture, "taken-secret-name.txt", false)
            .await
            .expect_err("exists"),
    ] {
        let rendered = format!("{error} {error:?} {}", error.envelope().message);
        assert!(!rendered.contains("secret"), "{rendered}");
        assert!(!rendered.contains(&workspace), "{rendered}");
    }
}

#[tokio::test]
async fn toctou_swaps_cannot_redirect_writes_outside_the_workspace() {
    let fixture = Fixture::new().await;
    let root = fixture.workspace.path.clone();
    let outside = outside_with_secret();
    let secret = outside.path.join("secret.txt");
    std::fs::create_dir(root.join("target-dir")).expect("target dir");
    std::fs::write(root.join("target-dir/file.txt"), b"inside").expect("target file");

    // Swap a parent directory and a target file for symlinks pointing outside.
    let stop = Arc::new(AtomicBool::new(false));
    let swapper = {
        let stop = Arc::clone(&stop);
        let root = root.clone();
        let outside = outside.path.clone();
        let secret = secret.clone();
        std::thread::spawn(move || {
            let staged = root.join("staged-dir");
            std::fs::create_dir(&staged).expect("staged dir");
            let link_dir = root.join("link-dir");
            std::os::unix::fs::symlink(&outside, &link_dir).expect("dir link");
            let file_link = root.join("target-dir/file-link");
            while !stop.load(Ordering::Relaxed) {
                let _ = std::fs::rename(root.join("swap"), &staged);
                let _ = std::fs::rename(&link_dir, root.join("swap"));
                std::thread::yield_now();
                let _ = std::fs::rename(root.join("swap"), &link_dir);
                let _ = std::fs::rename(&staged, root.join("swap"));
                let _ = std::os::unix::fs::symlink(&secret, &file_link);
                let _ = std::fs::rename(&file_link, root.join("target-dir/file.txt"));
                std::thread::yield_now();
            }
        })
    };

    // Race until enough attempts have run however slow the runner is, and
    // for at least the minimum time however fast it is. A runner too slow
    // even for the cap still stops the swapper and checks the outside tree.
    let started = Instant::now();
    let mut attempts = 0_u32;
    while (attempts < MIN_RACE_ATTEMPTS || started.elapsed() < MIN_RACE_TIME)
        && started.elapsed() < MAX_RACE_TIME
    {
        attempts += 1;
        let _ = write(
            &fixture,
            &format!("swap/new-{attempts}.txt"),
            b"pwned",
            false,
        )
        .await;
        let _ = write(&fixture, "swap/secret.txt", b"pwned", true).await;
        let _ = mkdir(&fixture, &format!("swap/dir-{attempts}"), true).await;
        let _ = write(&fixture, "target-dir/file.txt", b"pwned", true).await;
    }
    stop.store(true, Ordering::Relaxed);
    swapper.join().expect("swapper");

    // Nothing escaped, however the race resolved.
    assert_eq!(tree(&outside.path), ["secret.txt"]);
    assert_eq!(std::fs::read(&secret).expect("outside"), OUTSIDE_SECRET);
    assert!(
        attempts >= MIN_RACE_ATTEMPTS,
        "only {attempts} attempts ran within {MAX_RACE_TIME:?}"
    );
}

#[tokio::test]
async fn concurrent_creates_of_one_name_have_exactly_one_winner() {
    let fixture = Fixture::new().await;
    let contents: Vec<Vec<u8>> = (0..8).map(|seed| pattern(200_000, seed)).collect();
    let outcomes = futures_join_all(
        contents
            .iter()
            .map(|content| write(&fixture, "contended.bin", content, false)),
    )
    .await;

    let winners: Vec<&FileWriteResult> = outcomes
        .iter()
        .filter_map(|outcome| outcome.as_ref().ok())
        .collect();
    assert_eq!(
        winners.len(),
        1,
        "a create must never replace another create"
    );
    for outcome in &outcomes {
        if let Err(error) = outcome {
            assert_eq!(error.code(), GuestChannelErrorCode::AlreadyExists);
        }
    }
    let on_disk = std::fs::read(fixture.workspace.path.join("contended.bin")).expect("winner");
    assert_eq!(sha256_hex(&on_disk), winners[0].sha256);
    assert_eq!(tree(&fixture.workspace.path), ["contended.bin"]);
}

/// Polls every future to completion concurrently on the current task.
async fn futures_join_all<F: std::future::Future>(
    futures: impl Iterator<Item = F>,
) -> Vec<F::Output> {
    let mut pending: Vec<_> = futures.map(Box::pin).map(Some).collect();
    let mut outputs: Vec<Option<F::Output>> = pending.iter().map(|_| None).collect();
    std::future::poll_fn(|context| {
        let mut done = true;
        for (slot, output) in pending.iter_mut().zip(outputs.iter_mut()) {
            if let Some(future) = slot {
                match future.as_mut().poll(context) {
                    std::task::Poll::Ready(value) => {
                        *output = Some(value);
                        *slot = None;
                    }
                    std::task::Poll::Pending => done = false,
                }
            }
        }
        if done {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    outputs
        .into_iter()
        .map(|output| output.expect("completed"))
        .collect()
}

/// Fails every record after the first `accepted`.
struct FailingSink {
    accepted: usize,
    inner: MemoryFileAuditSink,
}

impl FailingSink {
    fn new(accepted: usize) -> Self {
        Self {
            accepted,
            inner: MemoryFileAuditSink::new(),
        }
    }
}

impl FileAuditSink for FailingSink {
    fn record(&self, event: &FileAuditEvent) -> Result<(), FileAuditError> {
        if self.inner.events().len() >= self.accepted {
            return Err(FileAuditError);
        }
        self.inner.record(event)
    }
}

fn path_ref(fixture: &Fixture, path: &str) -> String {
    fixture
        .references
        .reference(ReferenceKind::Path, WORKSPACE_BINDING, path)
}

fn outcomes(sink: &MemoryFileAuditSink) -> Vec<FileAuditOutcome> {
    sink.events().iter().map(FileAuditEvent::outcome).collect()
}

#[tokio::test]
async fn file_audit_is_recorded_before_the_guest_is_contacted() {
    let fixture = Fixture::new().await;
    let sink = FailingSink::new(0);
    let content = b"never written";
    let result = fixture
        .client
        .write_file(
            &session(&fixture),
            &fixture.file_audit_into(&sink),
            &write_request("blocked.txt", content, false),
            content,
        )
        .await;
    assert_eq!(code(result), GuestChannelErrorCode::Audit);
    assert!(!fixture.workspace.path.join("blocked.txt").exists());

    let result = fixture
        .client
        .create_directory(
            &session(&fixture),
            &fixture.file_audit_into(&sink),
            &mkdir_request("blocked", false),
        )
        .await;
    assert_eq!(code(result), GuestChannelErrorCode::Audit);
    assert!(!fixture.workspace.path.join("blocked").exists());
    assert_eq!(sink.inner.events(), Vec::new());
}

#[tokio::test]
async fn each_file_operation_records_started_then_one_terminal_outcome() {
    let fixture = Fixture::new().await;
    std::fs::write(fixture.workspace.path.join("existing.txt"), b"old").expect("existing");
    std::fs::create_dir(fixture.workspace.path.join("present")).expect("present");
    std::os::unix::fs::symlink("/tmp", fixture.workspace.path.join("linked")).expect("link");

    let cases: Vec<(
        &str,
        FileAuditOperation,
        FileAuditOutcome,
        Option<GuestChannelErrorCode>,
    )> = vec![
        (
            "new.txt",
            FileAuditOperation::Write,
            FileAuditOutcome::Written,
            None,
        ),
        (
            "existing.txt",
            FileAuditOperation::Write,
            FileAuditOutcome::Rejected,
            Some(GuestChannelErrorCode::AlreadyExists),
        ),
        (
            "fresh",
            FileAuditOperation::Mkdir,
            FileAuditOutcome::Created,
            None,
        ),
        (
            "present",
            FileAuditOperation::Mkdir,
            FileAuditOutcome::AlreadyPresent,
            None,
        ),
        (
            "linked/escape.txt",
            FileAuditOperation::Write,
            FileAuditOutcome::Rejected,
            Some(GuestChannelErrorCode::UnsupportedFileType),
        ),
    ];
    let content = b"content";
    for (path, operation, terminal, error_code) in cases {
        let sink = MemoryFileAuditSink::new();
        let audit = fixture.file_audit_into(&sink);
        let result = match operation {
            FileAuditOperation::Write => fixture
                .client
                .write_file(
                    &session(&fixture),
                    &audit,
                    &write_request(path, content, false),
                    content,
                )
                .await
                .map(|_written| ()),
            FileAuditOperation::Mkdir => fixture
                .client
                .create_directory(&session(&fixture), &audit, &mkdir_request(path, true))
                .await
                .map(|_created| ()),
        };
        assert_eq!(
            result.as_ref().err().map(GuestChannelError::code),
            error_code,
            "{path}"
        );
        let events = sink.events();
        assert_eq!(
            outcomes(&sink),
            vec![FileAuditOutcome::Started, terminal],
            "{path}"
        );
        let expected_ref = path_ref(&fixture, path);
        for event in &events {
            assert_eq!(event.operation(), operation, "{path}");
            assert_eq!(event.path_ref(), expected_ref, "{path}");
            if operation == FileAuditOperation::Write {
                assert_eq!(event.size(), Some(content.len() as u64), "{path}");
                assert_eq!(event.sha256(), Some(sha256_hex(content).as_str()), "{path}");
            } else {
                assert_eq!(event.size(), None, "{path}");
            }
        }
        assert_eq!(events[1].error_code(), error_code, "{path}");
    }
}

#[tokio::test]
async fn terminal_audit_failure_after_success_returns_the_audit_error() {
    let fixture = Fixture::new().await;
    let sink = FailingSink::new(1);
    let content = b"written anyway";
    let result = fixture
        .client
        .write_file(
            &session(&fixture),
            &fixture.file_audit_into(&sink),
            &write_request("done.txt", content, false),
            content,
        )
        .await;
    assert_eq!(code(result), GuestChannelErrorCode::Audit);
    assert_eq!(
        std::fs::read(fixture.workspace.path.join("done.txt")).expect("written"),
        content
    );
    assert_eq!(outcomes(&sink.inner), vec![FileAuditOutcome::Started]);
}

#[tokio::test]
async fn terminal_audit_failure_after_a_failure_keeps_the_original_error() {
    let fixture = Fixture::new().await;
    std::fs::write(fixture.workspace.path.join("taken.txt"), b"old").expect("taken");
    let sink = FailingSink::new(1);
    let content = b"refused";
    let result = fixture
        .client
        .write_file(
            &session(&fixture),
            &fixture.file_audit_into(&sink),
            &write_request("taken.txt", content, false),
            content,
        )
        .await;
    assert_eq!(code(result), GuestChannelErrorCode::AlreadyExists);
    assert_eq!(outcomes(&sink.inner), vec![FileAuditOutcome::Started]);
}

/// Forwards a connection to `guest`, but once the client has sent at least
/// `threshold` bytes, drops whatever the guest answers and closes the
/// client's side: the guest has the whole upload, the client gets no reply.
async fn reply_dropping_proxy(
    guest: std::net::SocketAddr,
    threshold: usize,
) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let (client, _peer) = listener.accept().await.expect("accept");
        let upstream = tokio::net::TcpStream::connect(guest)
            .await
            .expect("connect");
        let (mut client_read, mut client_write) = client.into_split();
        let (mut upstream_read, mut upstream_write) = upstream.into_split();
        let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&sent);
        tokio::spawn(async move {
            let mut buffer = vec![0; 64 * 1024];
            while let Ok(read) = client_read.read(&mut buffer).await {
                if read == 0 || upstream_write.write_all(&buffer[..read]).await.is_err() {
                    break;
                }
                counted.fetch_add(read, Ordering::SeqCst);
            }
        });
        let mut buffer = vec![0; 64 * 1024];
        while let Ok(read) = upstream_read.read(&mut buffer).await {
            if read == 0 || sent.load(Ordering::SeqCst) >= threshold {
                break;
            }
            if client_write.write_all(&buffer[..read]).await.is_err() {
                break;
            }
        }
        let _closed = client_write.shutdown().await;
        // Keep reading the guest so it can finish its reply.
        while upstream_read
            .read(&mut buffer)
            .await
            .is_ok_and(|read| read > 0)
        {}
    });
    address
}

#[tokio::test]
async fn lost_reply_after_full_upload_is_unconfirmed() {
    let fixture = Fixture::new().await;
    let content = pattern(1024 * 1024, 3);
    let proxy = reply_dropping_proxy(fixture.address, content.len()).await;
    let mut session = session(&fixture);
    session.address = proxy;
    let result = fixture
        .client
        .write_file(
            &session,
            &fixture.file_audit(),
            &write_request("uncertain.bin", &content, false),
            &content,
        )
        .await;
    assert_eq!(code(result), GuestChannelErrorCode::Unconfirmed);
    assert_eq!(
        outcomes(&fixture.file_audit),
        vec![FileAuditOutcome::Started, FileAuditOutcome::Unconfirmed]
    );
    assert_eq!(
        fixture.file_audit.events()[1].error_code(),
        Some(GuestChannelErrorCode::Unconfirmed)
    );

    // Unreachable before anything is sent: an ordinary failure.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("reserve")
        .local_addr()
        .expect("address");
    let sink = MemoryFileAuditSink::new();
    let mut session = self::session(&fixture);
    session.address = closed;
    let result = fixture
        .client
        .write_file(
            &session,
            &fixture.file_audit_into(&sink),
            &write_request("unsent.bin", &content, false),
            &content,
        )
        .await;
    assert_eq!(code(result), GuestChannelErrorCode::Unavailable);
    assert_eq!(
        outcomes(&sink),
        vec![FileAuditOutcome::Started, FileAuditOutcome::Failed]
    );
}

#[tokio::test]
async fn file_audit_never_contains_the_path() {
    let fixture = Fixture::new().await;
    std::fs::create_dir(fixture.workspace.path.join("secret-dir")).expect("dir");
    write(&fixture, "secret-dir/payroll-2027.txt", b"salaries", false)
        .await
        .expect("write");
    mkdir(&fixture, "secret-dir/payroll-archive", false)
        .await
        .expect("mkdir");
    let events = fixture.file_audit.events();
    assert_eq!(events.len(), 4);
    for event in &events {
        let json = serde_json::to_string(event).expect("json");
        let debug = format!("{event:?}");
        for text in [&json, &debug] {
            assert!(!text.contains("secret-dir"), "{text}");
            assert!(!text.contains("payroll"), "{text}");
        }
        assert!(event.path_ref().starts_with("ref:path:"));
        assert!(
            !debug.contains(event.path_ref()),
            "Debug redacts the reference"
        );
    }
}
