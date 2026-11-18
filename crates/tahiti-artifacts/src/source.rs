use std::{
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::Path,
};

use rustix::{
    fs::{AtFlags, FileType, Mode, OFlags, Stat},
    io::Errno,
};
use tahiti_driver::CancellationToken;

use crate::{ArtifactPublishRequest, MAX_ARTIFACT_BYTES};

const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const FILE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);
const COPY_CHUNK_BYTES: usize = 16_384;

pub(crate) struct WorkspaceSource {
    root: OwnedFd,
}

impl WorkspaceSource {
    pub(crate) fn open(path: &Path) -> Result<Self, SourceError> {
        let root = rustix::fs::open(path, DIRECTORY_FLAGS, Mode::empty())
            .map_err(|_error| SourceError::Configuration)?;
        Ok(Self { root })
    }

    pub(crate) fn copy(
        &self,
        request: &ArtifactPublishRequest,
        cancellation: &CancellationToken,
    ) -> Result<Vec<u8>, SourceError> {
        require_not_cancelled(cancellation)?;
        let (parents, name) = split_last(request.path());
        let directory = walk(self.root.as_fd(), &parents)?;
        let inspected = rustix::fs::statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|errno| missing_or(errno, SourceError::Unsupported))?;
        validate_regular(&inspected)?;
        let expected_size = file_size(&inspected)?;
        if expected_size > MAX_ARTIFACT_BYTES {
            return Err(SourceError::TooLarge);
        }
        let file = rustix::fs::openat(&directory, name, FILE_FLAGS, Mode::empty())
            .map_err(|errno| missing_or(errno, SourceError::Unsupported))?;
        let opened = rustix::fs::fstat(&file).map_err(|_error| SourceError::Rejected)?;
        if !same_regular_file(&inspected, &opened) {
            return Err(SourceError::Unsupported);
        }
        let bytes = read_bounded(&file, cancellation)?;
        let finished = rustix::fs::fstat(&file).map_err(|_error| SourceError::Rejected)?;
        if !same_regular_file(&inspected, &finished)
            || file_size(&finished)? != expected_size
            || bytes.len() != expected_size
        {
            return Err(SourceError::Rejected);
        }
        Ok(bytes)
    }
}

fn read_bounded(file: &OwnedFd, cancellation: &CancellationToken) -> Result<Vec<u8>, SourceError> {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; COPY_CHUNK_BYTES];
    loop {
        require_not_cancelled(cancellation)?;
        match rustix::io::read(file, &mut chunk) {
            Ok(0) => return Ok(bytes),
            Ok(read) => {
                if bytes.len().saturating_add(read) > MAX_ARTIFACT_BYTES {
                    return Err(SourceError::TooLarge);
                }
                bytes.extend_from_slice(&chunk[..read]);
            }
            Err(Errno::INTR) => {}
            Err(_error) => return Err(SourceError::Rejected),
        }
    }
}

fn walk(root: BorrowedFd<'_>, components: &[&str]) -> Result<OwnedFd, SourceError> {
    let mut current = rustix::fs::openat(root, ".", DIRECTORY_FLAGS, Mode::empty())
        .map_err(|_error| SourceError::Rejected)?;
    for component in components {
        current = rustix::fs::openat(&current, *component, DIRECTORY_FLAGS, Mode::empty())
            .map_err(|errno| classify_component(&current, component, errno))?;
    }
    Ok(current)
}

fn classify_component(parent: &OwnedFd, name: &str, errno: Errno) -> SourceError {
    if errno == Errno::NOENT {
        return SourceError::NotFound;
    }
    match rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => SourceError::Unsupported,
        Err(errno) => missing_or(errno, SourceError::Unsupported),
    }
}

fn validate_regular(stat: &Stat) -> Result<(), SourceError> {
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1 {
        return Err(SourceError::Unsupported);
    }
    Ok(())
}

fn same_regular_file(inspected: &Stat, opened: &Stat) -> bool {
    FileType::from_raw_mode(opened.st_mode) == FileType::RegularFile
        && opened.st_dev == inspected.st_dev
        && opened.st_ino == inspected.st_ino
        && opened.st_nlink == 1
}

fn file_size(stat: &Stat) -> Result<usize, SourceError> {
    usize::try_from(stat.st_size).map_err(|_error| SourceError::Unsupported)
}

fn split_last(path: &str) -> (Vec<&str>, &str) {
    let mut components: Vec<&str> = path.split('/').collect();
    let name = components.pop().unwrap_or_default();
    (components, name)
}

fn missing_or(errno: Errno, otherwise: SourceError) -> SourceError {
    if errno == Errno::NOENT {
        SourceError::NotFound
    } else {
        otherwise
    }
}

fn require_not_cancelled(cancellation: &CancellationToken) -> Result<(), SourceError> {
    if cancellation.is_cancelled() {
        return Err(SourceError::Cancelled);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SourceError {
    Configuration,
    NotFound,
    Unsupported,
    TooLarge,
    Rejected,
    Cancelled,
}
