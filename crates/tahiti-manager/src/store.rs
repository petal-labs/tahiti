use std::{
    fmt,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use crate::ManagerError;

pub const MAX_STATE_BYTES: usize = 1_048_576;

pub trait StateStore: Send + Sync {
    /// Loads the last committed manager state.
    ///
    /// # Errors
    ///
    /// Returns a sanitized persistence error on I/O or size failures.
    fn load(&self) -> Result<Option<Vec<u8>>, ManagerError>;

    /// Atomically saves a complete manager state snapshot.
    ///
    /// # Errors
    ///
    /// Returns a sanitized persistence error on I/O or size failures.
    fn save(&self, state: &[u8]) -> Result<(), ManagerError>;
}

#[derive(Clone, Default)]
pub struct MemoryStateStore {
    state: Arc<Mutex<Option<Vec<u8>>>>,
}

impl MemoryStateStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl StateStore for MemoryStateStore {
    fn load(&self) -> Result<Option<Vec<u8>>, ManagerError> {
        self.state
            .lock()
            .map(|state| state.clone())
            .map_err(|_error| ManagerError::persistence())
    }

    fn save(&self, state: &[u8]) -> Result<(), ManagerError> {
        check_size(state.len())?;
        *self
            .state
            .lock()
            .map_err(|_error| ManagerError::persistence())? = Some(state.to_vec());
        Ok(())
    }
}

struct StateLock(File);

impl Drop for StateLock {
    fn drop(&mut self) {
        let _ignored = rustix::fs::flock(&self.0, rustix::fs::FlockOperation::Unlock);
    }
}

/// The manager's state in one file, held exclusively (#146).
///
/// Opening takes an exclusive advisory lock on a sibling `.lock` file and
/// keeps it while any clone of the store lives. A second manager, in this
/// process or another on the same host, cannot open the same state. The
/// lock is the kernel's, so it ends with the process, even on a crash. It
/// is reliable on local file systems only, which is where the state lives.
#[derive(Clone)]
pub struct FileStateStore {
    path: PathBuf,
    _lock: Arc<StateLock>,
}

impl FileStateStore {
    /// Opens the state at `path` and locks it for this store's lifetime.
    ///
    /// # Errors
    ///
    /// Returns `StateHeld` while another store holds the lock, and a
    /// persistence error when the lock file cannot be opened.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ManagerError> {
        let path = path.as_ref().to_owned();
        let mut options = OpenOptions::new();
        options.create(true).truncate(false).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options
            .open(path.with_extension("lock"))
            .map_err(|_error| ManagerError::persistence())?;
        match rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(rustix::io::Errno::WOULDBLOCK) => return Err(ManagerError::state_held()),
            Err(_error) => return Err(ManagerError::persistence()),
        }
        Ok(Self {
            path,
            _lock: Arc::new(StateLock(lock)),
        })
    }

    fn temporary_path(&self) -> PathBuf {
        self.path.with_extension("tmp")
    }
}

impl StateStore for FileStateStore {
    fn load(&self) -> Result<Option<Vec<u8>>, ManagerError> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_error) => return Err(ManagerError::persistence()),
        };
        let mut state = Vec::new();
        file.take((MAX_STATE_BYTES + 1) as u64)
            .read_to_end(&mut state)
            .map_err(|_error| ManagerError::persistence())?;
        check_size(state.len())?;
        Ok(Some(state))
    }

    fn save(&self, state: &[u8]) -> Result<(), ManagerError> {
        check_size(state.len())?;
        let temporary_path = self.temporary_path();
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary_path)
            .map_err(|_error| ManagerError::persistence())?;
        file.write_all(state)
            .map_err(|_error| ManagerError::persistence())?;
        file.sync_all()
            .map_err(|_error| ManagerError::persistence())?;
        fs::rename(&temporary_path, &self.path).map_err(|_error| ManagerError::persistence())?;
        sync_parent(&self.path)
    }
}

impl fmt::Debug for FileStateStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FileStateStore { path: redacted }")
    }
}

fn check_size(size: usize) -> Result<(), ManagerError> {
    if size > MAX_STATE_BYTES {
        Err(ManagerError::persistence())
    } else {
        Ok(())
    }
}

fn sync_parent(path: &Path) -> Result<(), ManagerError> {
    let parent = path.parent().ok_or_else(ManagerError::persistence)?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_error| ManagerError::persistence())
}
