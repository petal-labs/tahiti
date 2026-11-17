//! Confined workspace reads and listings.
//!
//! Paths are never resolved as strings. Each component is opened relative to
//! the already-open parent directory with `O_NOFOLLOW`, starting from a
//! workspace handle opened once at startup. A symlink, device, FIFO, or socket
//! is refused atomically at the moment it is opened, so swapping a component
//! between a check and a use cannot redirect the operation. Regular files with
//! more than one hard link are refused because a hard link can name a file
//! outside the workspace. The opened file is re-checked against the entry
//! that was inspected before opening.
//!
//! Writes stream into a new temporary file created exclusively in the target's
//! parent directory, verify size and SHA-256, fsync the file, and only then
//! publish it with a single `renameat` (replace) or `linkat` (create, which
//! fails if the name exists). The parent directory is fsynced before success
//! is reported. Any failure before publication removes the temporary file and
//! leaves the target untouched.

use std::{
    fmt::Write as _,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use rustix::{
    fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat},
    io::Errno,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tahiti_protocol::{
    DirectoryCreateRequest, FileEntry, FileKind, FileListRequest, FileReadRequest,
    FileWriteRequest, MAX_LIST_ENTRIES, MAX_READ_BYTES, Validate,
};

use crate::GuestChannelError;

/// Scope a request must declare before the channel reads or lists files.
pub const FS_READ_SCOPE: &str = "fs.read";

/// Scope a request must declare before the channel writes files or creates
/// directories.
pub const FS_WRITE_SCOPE: &str = "fs.write";

/// Prefix of in-progress write files; they never outlive a live helper.
const TEMPORARY_PREFIX: &str = ".tahiti-write-";
const TEMPORARY_ATTEMPTS: usize = 8;
const TEMPORARY_FLAGS: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const FILE_MODE: Mode = Mode::from_raw_mode(0o644);
const DIRECTORY_MODE: Mode = Mode::from_raw_mode(0o755);
static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);

/// Upper bound on names gathered from one directory before sorting.
const MAX_SCANNED_ENTRIES: usize = 100_000;

const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
/// `NONBLOCK` keeps a FIFO swapped in at the last moment from blocking the open.
const FILE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);

/// Stable refusal reported to the manager; never includes a path.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FileError {
    InvalidRequest,
    Rejected,
    NotFound,
    NotADirectory,
    IsADirectory,
    UnsupportedFileType,
    AlreadyExists,
    QuotaExceeded,
    ChecksumMismatch,
}

impl FileError {
    pub(crate) fn into_channel_error(self) -> GuestChannelError {
        match self {
            Self::InvalidRequest => GuestChannelError::invalid_request(),
            Self::Rejected => GuestChannelError::rejected(),
            Self::NotFound => GuestChannelError::not_found(),
            Self::NotADirectory => GuestChannelError::not_a_directory(),
            Self::IsADirectory => GuestChannelError::is_a_directory(),
            Self::UnsupportedFileType => GuestChannelError::unsupported_file_type(),
            Self::AlreadyExists => GuestChannelError::already_exists(),
            Self::QuotaExceeded => GuestChannelError::quota_exceeded(),
            Self::ChecksumMismatch => GuestChannelError::checksum_mismatch(),
        }
    }
}

pub(crate) struct FileContent {
    pub data: Vec<u8>,
    pub size: u64,
    pub modified_unix_ms: u64,
}

pub(crate) struct DirectoryContent {
    pub entries: Vec<FileEntry>,
    pub omitted: u32,
}

pub(crate) fn has_read_scope(scopes: &[String]) -> bool {
    scopes.iter().any(|scope| scope == FS_READ_SCOPE)
}

pub(crate) fn has_write_scope(scopes: &[String]) -> bool {
    scopes.iter().any(|scope| scope == FS_WRITE_SCOPE)
}

pub(crate) struct WrittenFile {
    pub size: u64,
    pub sha256: String,
    pub modified_unix_ms: u64,
}

/// Opens the canonical workspace directory without following a final symlink.
pub(crate) fn open_root(workspace: &Path) -> Result<OwnedFd, GuestChannelError> {
    rustix::fs::open(workspace, DIRECTORY_FLAGS, Mode::empty())
        .map_err(|_error| GuestChannelError::invalid_configuration())
}

/// Validates and performs one bounded read beneath `root`.
pub(crate) fn read(
    root: Option<Arc<OwnedFd>>,
    request: &FileReadRequest,
) -> Result<FileContent, FileError> {
    let root = root.ok_or(FileError::Rejected)?;
    request
        .validate()
        .map_err(|_error| FileError::InvalidRequest)?;
    if !has_read_scope(&request.scopes) {
        return Err(FileError::Rejected);
    }
    let (parents, name) = split_last(&request.path);
    let directory = walk(root.as_fd(), &parents)?;
    let inspected = rustix::fs::statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|errno| missing_or(errno, FileError::UnsupportedFileType))?;
    match FileType::from_raw_mode(inspected.st_mode) {
        FileType::RegularFile => {}
        FileType::Directory => return Err(FileError::IsADirectory),
        _ => return Err(FileError::UnsupportedFileType),
    }
    if inspected.st_nlink != 1 {
        return Err(FileError::UnsupportedFileType);
    }
    let file = rustix::fs::openat(&directory, name, FILE_FLAGS, Mode::empty())
        .map_err(|errno| missing_or(errno, FileError::UnsupportedFileType))?;
    let opened = rustix::fs::fstat(&file).map_err(|_error| FileError::Rejected)?;
    if !same_regular_file(&inspected, &opened) {
        return Err(FileError::UnsupportedFileType);
    }

    let limit = usize::try_from(request.max_bytes)
        .map_err(|_error| FileError::InvalidRequest)?
        .min(MAX_READ_BYTES as usize);
    let mut data = vec![0_u8; limit];
    let mut filled = 0;
    while filled < limit {
        let position = request
            .offset
            .checked_add(filled as u64)
            .ok_or(FileError::InvalidRequest)?;
        match rustix::io::pread(&file, &mut data[filled..], position) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(Errno::INTR) => {}
            Err(_errno) => return Err(FileError::Rejected),
        }
    }
    data.truncate(filled);
    // Size after reading, so a file that grew or shrank meanwhile still yields
    // a consistent result.
    let current = rustix::fs::fstat(&file).map_err(|_error| FileError::Rejected)?;
    let end = request.offset.saturating_add(filled as u64);
    let size = file_size(&current).max(if filled > 0 { end } else { 0 });
    Ok(FileContent {
        data,
        size,
        modified_unix_ms: modified_unix_ms(&current),
    })
}

/// Validates and performs one bounded listing beneath `root`.
pub(crate) fn list(
    root: Option<Arc<OwnedFd>>,
    request: &FileListRequest,
) -> Result<DirectoryContent, FileError> {
    let root = root.ok_or(FileError::Rejected)?;
    request
        .validate()
        .map_err(|_error| FileError::InvalidRequest)?;
    if !has_read_scope(&request.scopes) {
        return Err(FileError::Rejected);
    }
    let components: Vec<&str> = request
        .path
        .as_deref()
        .map_or_else(Vec::new, |path| path.split('/').collect());
    let directory = walk(root.as_fd(), &components)?;

    let mut omitted: u32 = 0;
    let mut names = Vec::new();
    let stream = Dir::read_from(&directory).map_err(|_error| FileError::Rejected)?;
    for entry in stream {
        let entry = entry.map_err(|_error| FileError::Rejected)?;
        let raw = entry.file_name().to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        match std::str::from_utf8(raw) {
            Ok(name) if names.len() < MAX_SCANNED_ENTRIES && entry_name(name) => {
                names.push(name.to_owned());
            }
            _ => omitted = omitted.saturating_add(1),
        }
    }
    names.sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    if names.len() > MAX_LIST_ENTRIES {
        let excess = u32::try_from(names.len() - MAX_LIST_ENTRIES).unwrap_or(u32::MAX);
        omitted = omitted.saturating_add(excess);
        names.truncate(MAX_LIST_ENTRIES);
    }

    let mut entries = Vec::with_capacity(names.len());
    for name in names {
        // An entry removed since it was listed is simply absent.
        let Ok(stat) = rustix::fs::statat(&directory, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
        else {
            continue;
        };
        let kind = match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => FileKind::File,
            FileType::Directory => FileKind::Directory,
            FileType::Symlink => FileKind::Symlink,
            _ => FileKind::Other,
        };
        entries.push(FileEntry {
            name,
            kind,
            size: if kind == FileKind::File {
                file_size(&stat)
            } else {
                0
            },
            modified_unix_ms: modified_unix_ms(&stat),
        });
    }
    Ok(DirectoryContent { entries, omitted })
}

/// A write in progress: content streams into an exclusive temporary file next
/// to the target. Dropping it before [`PendingWrite::finish`] removes that file.
pub(crate) struct PendingWrite {
    directory: OwnedFd,
    name: String,
    temporary: Option<String>,
    file: OwnedFd,
    overwrite: bool,
    size: u64,
    sha256: String,
    received: u64,
    hasher: Sha256,
    failure: Option<FileError>,
}

/// Validates a write request, resolves its parent directory, checks the
/// target, and creates the temporary file.
pub(crate) fn begin_write(
    root: Option<Arc<OwnedFd>>,
    request: &FileWriteRequest,
) -> Result<PendingWrite, FileError> {
    let root = root.ok_or(FileError::Rejected)?;
    request
        .validate()
        .map_err(|_error| FileError::InvalidRequest)?;
    if !has_write_scope(&request.scopes) {
        return Err(FileError::Rejected);
    }
    let (parents, name) = split_last(&request.path);
    let directory = walk(root.as_fd(), &parents)?;
    check_target(&directory, name, request.overwrite)?;
    let (temporary, file) = create_temporary(&directory)?;
    Ok(PendingWrite {
        directory,
        name: name.to_owned(),
        temporary: Some(temporary),
        file,
        overwrite: request.overwrite,
        size: request.size,
        sha256: request.sha256.clone(),
        received: 0,
        hasher: Sha256::new(),
        failure: None,
    })
}

impl PendingWrite {
    /// Bytes still expected before the write can finish.
    pub(crate) const fn remaining(&self) -> u64 {
        self.size - self.received
    }

    /// Appends one chunk. An empty chunk or one beyond the declared size is a
    /// protocol violation. A storage failure is remembered and the rest of
    /// the content is drained, so the reply still follows the whole stream.
    pub(crate) fn append(&mut self, chunk: &[u8]) -> Result<(), FileError> {
        let length = chunk.len() as u64;
        if chunk.is_empty() || length > self.remaining() {
            return Err(FileError::InvalidRequest);
        }
        self.received += length;
        if self.failure.is_some() {
            return Ok(());
        }
        self.hasher.update(chunk);
        if let Err(errno) = write_all(&self.file, chunk) {
            self.failure = Some(storage_error(errno));
            // Release the space now rather than after draining.
            let _truncated = rustix::fs::ftruncate(&self.file, 0);
            self.remove_temporary();
        }
        Ok(())
    }

    /// Verifies the content and publishes it atomically under the target name.
    pub(crate) fn finish(mut self) -> Result<WrittenFile, FileError> {
        if self.remaining() != 0 {
            return Err(FileError::InvalidRequest);
        }
        if let Some(failure) = self.failure {
            return Err(failure);
        }
        let sha256 = hex(&std::mem::take(&mut self.hasher).finalize());
        if sha256 != self.sha256 {
            return Err(FileError::ChecksumMismatch);
        }
        rustix::fs::fchmod(&self.file, FILE_MODE).map_err(|_error| FileError::Rejected)?;
        rustix::fs::fsync(&self.file).map_err(storage_error)?;
        let temporary = self.temporary.clone().ok_or(FileError::Rejected)?;
        if self.overwrite {
            check_target(&self.directory, &self.name, true)?;
            rustix::fs::renameat(&self.directory, &temporary, &self.directory, &self.name)
                .map_err(|errno| match errno {
                    Errno::ISDIR => FileError::IsADirectory,
                    errno => storage_error(errno),
                })?;
        } else {
            // Unlike a rename, a link never replaces an existing name.
            rustix::fs::linkat(
                &self.directory,
                &temporary,
                &self.directory,
                &self.name,
                AtFlags::empty(),
            )
            .map_err(|errno| match errno {
                Errno::EXIST => FileError::AlreadyExists,
                errno => storage_error(errno),
            })?;
            rustix::fs::unlinkat(&self.directory, &temporary, AtFlags::empty())
                .map_err(|_error| FileError::Rejected)?;
        }
        self.temporary = None;
        rustix::fs::fsync(&self.directory).map_err(storage_error)?;

        // The published entry must be the file this helper wrote.
        let written = rustix::fs::fstat(&self.file).map_err(|_error| FileError::Rejected)?;
        let published = rustix::fs::statat(
            &self.directory,
            self.name.as_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|_error| FileError::Rejected)?;
        if !same_regular_file(&written, &published) {
            return Err(FileError::Rejected);
        }
        Ok(WrittenFile {
            size: self.size,
            sha256,
            modified_unix_ms: modified_unix_ms(&written),
        })
    }

    fn remove_temporary(&mut self) {
        if let Some(temporary) = self.temporary.take() {
            let _removed = rustix::fs::unlinkat(&self.directory, &temporary, AtFlags::empty());
        }
    }
}

impl Drop for PendingWrite {
    fn drop(&mut self) {
        self.remove_temporary();
    }
}

/// Refuses a target that the write may not create or replace.
fn check_target(directory: &OwnedFd, name: &str, overwrite: bool) -> Result<(), FileError> {
    match rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => Ok(()),
        Err(_errno) => Err(FileError::Rejected),
        Ok(stat) => match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => Err(FileError::IsADirectory),
            FileType::RegularFile if overwrite => Ok(()),
            FileType::RegularFile => Err(FileError::AlreadyExists),
            _ => Err(FileError::UnsupportedFileType),
        },
    }
}

fn create_temporary(directory: &OwnedFd) -> Result<(String, OwnedFd), FileError> {
    for _attempt in 0..TEMPORARY_ATTEMPTS {
        let name = temporary_name();
        match rustix::fs::openat(
            directory,
            name.as_str(),
            TEMPORARY_FLAGS,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(file) => return Ok((name, file)),
            Err(Errno::EXIST) => {}
            Err(errno) => return Err(storage_error(errno)),
        }
    }
    Err(FileError::Rejected)
}

/// Exclusive creation makes the name's predictability harmless: a planted
/// entry only forces another attempt.
fn temporary_name() -> String {
    let nanoseconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let sequence = NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed);
    let mut digest = Sha256::new();
    digest.update(std::process::id().to_le_bytes());
    digest.update(sequence.to_le_bytes());
    digest.update(nanoseconds.to_le_bytes());
    format!("{TEMPORARY_PREFIX}{}", &hex(&digest.finalize())[..16])
}

fn write_all(file: &OwnedFd, mut chunk: &[u8]) -> Result<(), Errno> {
    while !chunk.is_empty() {
        match rustix::io::write(file, chunk) {
            Ok(0) => return Err(Errno::IO),
            Ok(written) => chunk = &chunk[written..],
            Err(Errno::INTR) => {}
            Err(errno) => return Err(errno),
        }
    }
    Ok(())
}

/// Distinguishes exhausted space from other storage failures.
fn storage_error(errno: Errno) -> FileError {
    match errno {
        Errno::NOSPC | Errno::DQUOT | Errno::FBIG => FileError::QuotaExceeded,
        _ => FileError::Rejected,
    }
}

pub(crate) fn sha256_hex(content: &[u8]) -> String {
    hex(&Sha256::digest(content))
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
            let _infallible = write!(text, "{byte:02x}");
            text
        })
}

/// Creates a directory beneath `root`, and with `parents` its missing parents.
/// Returns whether the final directory was created by this call.
pub(crate) fn create_directory(
    root: Option<Arc<OwnedFd>>,
    request: &DirectoryCreateRequest,
) -> Result<bool, FileError> {
    let root = root.ok_or(FileError::Rejected)?;
    request
        .validate()
        .map_err(|_error| FileError::InvalidRequest)?;
    if !has_write_scope(&request.scopes) {
        return Err(FileError::Rejected);
    }
    let components: Vec<&str> = request.path.split('/').collect();
    let last = components.len() - 1;
    let mut current = rustix::fs::openat(root.as_fd(), ".", DIRECTORY_FLAGS, Mode::empty())
        .map_err(|_error| FileError::Rejected)?;
    let mut created = false;
    for (index, component) in components.iter().enumerate() {
        let is_final = index == last;
        current = match rustix::fs::openat(&current, *component, DIRECTORY_FLAGS, Mode::empty()) {
            Ok(_existing) if is_final && !request.parents => {
                return Err(FileError::AlreadyExists);
            }
            Ok(existing) => existing,
            Err(Errno::NOENT) if is_final || request.parents => {
                let made = match rustix::fs::mkdirat(&current, *component, DIRECTORY_MODE) {
                    Ok(()) => {
                        rustix::fs::fsync(&current).map_err(storage_error)?;
                        true
                    }
                    // Created concurrently; the no-follow open below still applies.
                    Err(Errno::EXIST) => false,
                    Err(errno) => return Err(storage_error(errno)),
                };
                created = is_final && made;
                rustix::fs::openat(&current, *component, DIRECTORY_FLAGS, Mode::empty())
                    .map_err(|errno| classify_component(&current, component, errno))?
            }
            Err(_errno) if is_final && !request.parents => {
                return Err(FileError::AlreadyExists);
            }
            Err(errno) => return Err(classify_component(&current, component, errno)),
        };
    }
    Ok(created)
}

/// Opens each directory component beneath `root` without following symlinks.
fn walk(root: BorrowedFd<'_>, components: &[&str]) -> Result<OwnedFd, FileError> {
    let mut current = rustix::fs::openat(root, ".", DIRECTORY_FLAGS, Mode::empty())
        .map_err(|_error| FileError::Rejected)?;
    for component in components {
        current = match rustix::fs::openat(&current, *component, DIRECTORY_FLAGS, Mode::empty()) {
            Ok(next) => next,
            Err(errno) => return Err(classify_component(&current, component, errno)),
        };
    }
    Ok(current)
}

/// Explains why a directory component could not be opened, without
/// following anything.
fn classify_component(parent: &OwnedFd, name: &str, errno: Errno) -> FileError {
    if errno == Errno::NOENT {
        return FileError::NotFound;
    }
    match rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => {
            FileError::NotADirectory
        }
        Ok(_) => FileError::UnsupportedFileType,
        Err(errno) => missing_or(errno, FileError::UnsupportedFileType),
    }
}

fn missing_or(errno: Errno, otherwise: FileError) -> FileError {
    if errno == Errno::NOENT {
        FileError::NotFound
    } else {
        otherwise
    }
}

fn same_regular_file(inspected: &Stat, opened: &Stat) -> bool {
    FileType::from_raw_mode(opened.st_mode) == FileType::RegularFile
        && opened.st_dev == inspected.st_dev
        && opened.st_ino == inspected.st_ino
        && opened.st_nlink == 1
}

fn split_last(path: &str) -> (Vec<&str>, &str) {
    let mut components: Vec<&str> = path.split('/').collect();
    let name = components.pop().unwrap_or_default();
    (components, name)
}

fn entry_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 255 && !name.contains('\0')
}

fn file_size(stat: &Stat) -> u64 {
    u64::try_from(stat.st_size).unwrap_or(0)
}

// `st_mtime` and `st_mtime_nsec` have different integer types per platform.
#[allow(clippy::useless_conversion)]
fn modified_unix_ms(stat: &Stat) -> u64 {
    let seconds = i64::try_from(stat.st_mtime).unwrap_or(0);
    let nanoseconds = i64::try_from(stat.st_mtime_nsec).unwrap_or(0);
    let milliseconds = seconds
        .saturating_mul(1_000)
        .saturating_add(nanoseconds / 1_000_000);
    u64::try_from(milliseconds).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::split_last;

    #[test]
    fn splits_parent_components_from_the_final_name() {
        assert_eq!(split_last("a/b/c.txt"), (vec!["a", "b"], "c.txt"));
        assert_eq!(split_last("c.txt"), (Vec::<&str>::new(), "c.txt"));
    }
}
