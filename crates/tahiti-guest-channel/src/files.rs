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

use std::{
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::Path,
    sync::Arc,
};

use rustix::{
    fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat},
    io::Errno,
};
use serde::{Deserialize, Serialize};
use tahiti_protocol::{
    FileEntry, FileKind, FileListRequest, FileReadRequest, MAX_LIST_ENTRIES, MAX_READ_BYTES,
    Validate,
};

use crate::GuestChannelError;

/// Scope a request must declare before the channel reads or lists files.
pub const FS_READ_SCOPE: &str = "fs.read";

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
