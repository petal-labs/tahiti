//! Unit tests for confined writes, kept apart from `files.rs`, whose
//! production code must never resolve workspace paths as strings.

use std::path::PathBuf;

use super::*;

static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

#[cfg(target_os = "linux")]
type Probe = Box<dyn FnOnce()>;

/// A failure injected after the new content is published.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PostPublishFault {
    DirectoryFsync,
    IdentityCheck,
}

thread_local! {
    pub(super) static POST_PUBLISH_FAULT: std::cell::Cell<Option<PostPublishFault>> = const { std::cell::Cell::new(None) };
    /// Forces the named fallback for writes begun on this thread.
    pub(super) static FORCE_NAMED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Runs inside a replace's window, then fails the write there.
    #[cfg(target_os = "linux")]
    pub(super) static STAGE_PROBE: std::cell::RefCell<Option<Probe>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn post_publish_fault(fault: PostPublishFault) -> bool {
    POST_PUBLISH_FAULT.with(std::cell::Cell::get) == Some(fault)
}

#[cfg(target_os = "linux")]
pub(super) fn force_named() -> bool {
    FORCE_NAMED.with(std::cell::Cell::get)
}

#[cfg(target_os = "linux")]
pub(super) fn run_stage_probe() -> bool {
    STAGE_PROBE
        .with(|probe| probe.borrow_mut().take())
        .is_some_and(|probe| {
            probe();
            true
        })
}

struct Workspace {
    path: PathBuf,
    root: Arc<OwnedFd>,
}

impl Workspace {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-files-unit-{}-{}",
            std::process::id(),
            NEXT_ROOT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("workspace");
        let root = Arc::new(open_root(&path).expect("root"));
        Self { path, root }
    }

    fn staged(&self) -> Vec<String> {
        staged_in(&self.path)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.path);
    }
}

fn staged_in(path: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(path)
        .expect("list")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("utf8")
        })
        .filter(|name| name.starts_with(TEMPORARY_PREFIX))
        .collect()
}

fn request(path: &str, content: &[u8], overwrite: bool) -> FileWriteRequest {
    FileWriteRequest {
        version: tahiti_protocol::ProtocolVersion::current(),
        sandbox_id: "sandbox-1".to_owned(),
        path: path.to_owned(),
        size: content.len() as u64,
        sha256: sha256_hex(content),
        overwrite,
        scopes: vec![FS_WRITE_SCOPE.to_owned()],
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_write_leaves_no_named_entry_while_streaming() {
    let workspace = Workspace::new();
    let content = vec![b'a'; 64 * 1024];
    let mut pending = begin_write(
        Some(Arc::clone(&workspace.root)),
        &request("target.txt", &content, false),
    )
    .expect("begin");
    pending.append(&content[..32 * 1024]).expect("append");
    assert_eq!(workspace.staged(), Vec::<String>::new());
    pending.append(&content[32 * 1024..]).expect("append");
    pending.finish().expect("finish");
    assert_eq!(
        std::fs::read(workspace.path.join("target.txt")).expect("read"),
        content
    );
    assert_eq!(workspace.staged(), Vec::<String>::new());
}

#[cfg(target_os = "linux")]
#[test]
fn linux_replace_window_leaves_only_a_complete_temporary() {
    let workspace = Workspace::new();
    std::fs::write(workspace.path.join("target.txt"), b"old").expect("old");
    let content = b"new content".to_vec();
    let mut pending = begin_write(
        Some(Arc::clone(&workspace.root)),
        &request("target.txt", &content, true),
    )
    .expect("begin");
    pending.append(&content).expect("append");
    let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let (path, sink) = (workspace.path.clone(), std::rc::Rc::clone(&seen));
    // The probe runs after the staging link and before the rename, then
    // fails the write there.
    STAGE_PROBE.with(|probe| {
        *probe.borrow_mut() = Some(Box::new(move || {
            *sink.borrow_mut() = staged_in(&path)
                .into_iter()
                .map(|name| std::fs::read(path.join(&name)).expect("staged"))
                .collect();
        }));
    });
    assert_eq!(pending.finish().err(), Some(FileError::Rejected));
    let staged_before_drop = seen.borrow().clone();
    assert_eq!(
        std::fs::read(workspace.path.join("target.txt")).expect("read"),
        b"old"
    );
    assert_eq!(staged_before_drop.len(), 1, "only the staged name exists");
    assert_eq!(
        staged_before_drop[0], content,
        "the staged file is complete"
    );
    assert_eq!(workspace.staged(), Vec::<String>::new(), "drop removes it");
}

#[test]
fn named_fallback_keeps_adr016_guarantees() {
    FORCE_NAMED.with(|force| force.set(true));
    let workspace = Workspace::new();
    let content = b"fallback".to_vec();
    let mut pending = begin_write(
        Some(Arc::clone(&workspace.root)),
        &request("target.txt", &content, false),
    )
    .expect("begin");
    pending.append(&content).expect("append");
    assert_eq!(workspace.staged().len(), 1, "the fallback stages by name");
    pending.finish().expect("finish");
    assert_eq!(
        std::fs::read(workspace.path.join("target.txt")).expect("read"),
        content
    );

    // A create never replaces an existing name.
    let mut pending = begin_write(
        Some(Arc::clone(&workspace.root)),
        &request("late.txt", &content, false),
    )
    .expect("begin");
    std::fs::write(workspace.path.join("late.txt"), b"raced").expect("race");
    pending.append(&content).expect("append");
    assert_eq!(pending.finish().err(), Some(FileError::AlreadyExists));
    assert_eq!(
        std::fs::read(workspace.path.join("late.txt")).expect("read"),
        b"raced"
    );

    // A symlink swapped in before publication is refused, never followed.
    let outside = workspace.path.join("outside.txt");
    std::fs::write(&outside, b"outside").expect("outside");
    let mut pending = begin_write(
        Some(Arc::clone(&workspace.root)),
        &request("target.txt", &content, true),
    )
    .expect("begin");
    std::fs::remove_file(workspace.path.join("target.txt")).expect("remove");
    std::os::unix::fs::symlink(&outside, workspace.path.join("target.txt")).expect("swap");
    pending.append(&content).expect("append");
    assert_eq!(pending.finish().err(), Some(FileError::UnsupportedFileType));
    assert_eq!(std::fs::read(&outside).expect("outside"), b"outside");
    assert_eq!(workspace.staged(), Vec::<String>::new());
    FORCE_NAMED.with(|force| force.set(false));
}

#[test]
fn splits_parent_components_from_the_final_name() {
    assert_eq!(split_last("a/b/c.txt"), (vec!["a", "b"], "c.txt"));
    assert_eq!(split_last("c.txt"), (Vec::<&str>::new(), "c.txt"));
}

fn post_publish_failure_is_unconfirmed(fault: PostPublishFault) {
    for overwrite in [false, true] {
        let workspace = Workspace::new();
        if overwrite {
            std::fs::write(workspace.path.join("target.txt"), b"old").expect("old");
        }
        let content = b"new content".to_vec();
        let mut pending = begin_write(
            Some(Arc::clone(&workspace.root)),
            &request("target.txt", &content, overwrite),
        )
        .expect("begin");
        pending.append(&content).expect("append");
        POST_PUBLISH_FAULT.with(|cell| cell.set(Some(fault)));
        let result = pending.finish();
        POST_PUBLISH_FAULT.with(|cell| cell.set(None));
        assert_eq!(result.err(), Some(FileError::Unconfirmed), "{fault:?}");
        assert_eq!(
            std::fs::read(workspace.path.join("target.txt")).expect("read"),
            content,
            "the new content is visible"
        );
        assert_eq!(workspace.staged(), Vec::<String>::new());
    }
}

#[test]
fn directory_fsync_failure_after_publish_is_unconfirmed() {
    post_publish_failure_is_unconfirmed(PostPublishFault::DirectoryFsync);
}

#[test]
fn identity_check_failure_after_publish_is_unconfirmed() {
    post_publish_failure_is_unconfirmed(PostPublishFault::IdentityCheck);
}

#[test]
fn checksum_failure_is_not_unconfirmed() {
    let workspace = Workspace::new();
    std::fs::write(workspace.path.join("target.txt"), b"old").expect("old");
    let mut wrong = request("target.txt", b"declared", true);
    wrong.sha256 = sha256_hex(b"something else");
    let mut pending = begin_write(Some(Arc::clone(&workspace.root)), &wrong).expect("begin");
    pending.append(b"declared").expect("append");
    assert_eq!(pending.finish().err(), Some(FileError::ChecksumMismatch));
    assert_eq!(
        std::fs::read(workspace.path.join("target.txt")).expect("read"),
        b"old"
    );
    assert_eq!(workspace.staged(), Vec::<String>::new());
}
