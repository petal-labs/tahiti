use std::{
    collections::BTreeMap,
    error::Error,
    fmt, fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::{
    BrowserError, BrowserProfileKeyReference,
    model::{ProfileScope, valid_digest, valid_profile_id, valid_session_id},
};

const PROFILE_MODE: u32 = 0o700;
const MAX_KEY_BINDINGS: usize = 10_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProfileKeyError;

impl fmt::Display for ProfileKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("browser profile key reference is unavailable")
    }
}

impl Error for ProfileKeyError {}

pub trait BrowserProfileKeyProvider: Send + Sync {
    /// Resolves the opaque key-manager reference for one workspace's profile.
    ///
    /// This mapping is independent of the workspace volume key mapping.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the mapping is missing or unavailable.
    fn resolve(
        &self,
        tenant: &str,
        workspace: &str,
    ) -> Result<BrowserProfileKeyReference, ProfileKeyError>;
}

#[derive(Clone)]
pub struct MemoryBrowserProfileKeyProvider {
    bindings: Arc<BTreeMap<(String, String), BrowserProfileKeyReference>>,
    failing: Arc<AtomicBool>,
}

impl MemoryBrowserProfileKeyProvider {
    /// Creates a bounded, immutable workspace-to-profile-key catalog.
    ///
    /// # Errors
    ///
    /// Rejects empty, duplicate, malformed, or excessive bindings.
    pub fn try_new<T, W>(
        bindings: impl IntoIterator<Item = ((T, W), BrowserProfileKeyReference)>,
    ) -> Result<Self, ProfileKeyError>
    where
        T: AsRef<str>,
        W: AsRef<str>,
    {
        let mut catalog = BTreeMap::new();
        for ((tenant, workspace), key) in bindings {
            let scope = ProfileScope::from_parts(tenant.as_ref(), workspace.as_ref())
                .map_err(|()| ProfileKeyError)?;
            if catalog
                .insert(
                    (scope.tenant().to_owned(), scope.workspace().to_owned()),
                    key,
                )
                .is_some()
                || catalog.len() > MAX_KEY_BINDINGS
            {
                return Err(ProfileKeyError);
            }
        }
        if catalog.is_empty() {
            return Err(ProfileKeyError);
        }
        Ok(Self {
            bindings: Arc::new(catalog),
            failing: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn fail(&self) {
        self.failing.store(true, Ordering::Release);
    }

    pub fn recover(&self) {
        self.failing.store(false, Ordering::Release);
    }
}

impl BrowserProfileKeyProvider for MemoryBrowserProfileKeyProvider {
    fn resolve(
        &self,
        tenant: &str,
        workspace: &str,
    ) -> Result<BrowserProfileKeyReference, ProfileKeyError> {
        if self.failing.load(Ordering::Acquire) {
            return Err(ProfileKeyError);
        }
        self.bindings
            .get(&(tenant.to_owned(), workspace.to_owned()))
            .cloned()
            .ok_or(ProfileKeyError)
    }
}

impl fmt::Debug for MemoryBrowserProfileKeyProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryBrowserProfileKeyProvider { redacted: true }")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct BrowserProfileRecord {
    profile_id: String,
    owner_binding: String,
    key_reference: BrowserProfileKeyReference,
    encrypted_at_rest: bool,
    abandoned: bool,
}

impl BrowserProfileRecord {
    pub(crate) fn desired(scope: &ProfileScope, key_reference: BrowserProfileKeyReference) -> Self {
        Self {
            profile_id: scope.profile_id(),
            owner_binding: scope.owner_binding(),
            key_reference,
            encrypted_at_rest: true,
            abandoned: false,
        }
    }

    /// Reconstructs validated metadata returned by a durable profile store.
    ///
    /// # Errors
    ///
    /// Rejects malformed opaque identifiers before broker integrity checks.
    pub fn from_metadata(
        profile_id: impl Into<String>,
        owner_binding: impl Into<String>,
        key_reference: BrowserProfileKeyReference,
        encrypted_at_rest: bool,
        abandoned: bool,
    ) -> Result<Self, BrowserError> {
        let profile_id = profile_id.into();
        let owner_binding = owner_binding.into();
        if !valid_profile_id(&profile_id) || !valid_digest(&owner_binding) {
            return Err(BrowserError::invalid_request());
        }
        Ok(Self {
            profile_id,
            owner_binding,
            key_reference,
            encrypted_at_rest,
            abandoned,
        })
    }

    #[must_use]
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    #[must_use]
    pub fn owner_binding(&self) -> &str {
        &self.owner_binding
    }

    #[must_use]
    pub const fn key_reference(&self) -> &BrowserProfileKeyReference {
        &self.key_reference
    }

    #[must_use]
    pub const fn encrypted_at_rest(&self) -> bool {
        self.encrypted_at_rest
    }

    #[must_use]
    pub const fn abandoned(&self) -> bool {
        self.abandoned
    }
}

impl fmt::Debug for BrowserProfileRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrowserProfileRecord { redacted: true }")
    }
}

/// Broker-private location of a mounted, exclusively held profile.
#[derive(Clone, Eq, PartialEq)]
pub struct ProfileMount {
    path: PathBuf,
}

impl ProfileMount {
    /// Wraps a store-chosen absolute profile directory.
    ///
    /// # Errors
    ///
    /// Rejects relative paths and directories not named by a profile ID.
    pub fn new(path: PathBuf) -> Result<Self, ProfileStoreError> {
        let named = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(valid_profile_id);
        if !path.is_absolute() || !named {
            return Err(ProfileStoreError::unavailable());
        }
        Ok(Self { path })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl fmt::Debug for ProfileMount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProfileMount { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileStoreErrorCode {
    NotFound,
    Conflict,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProfileStoreError {
    code: ProfileStoreErrorCode,
}

impl ProfileStoreError {
    #[must_use]
    pub const fn not_found() -> Self {
        Self {
            code: ProfileStoreErrorCode::NotFound,
        }
    }

    #[must_use]
    pub const fn conflict() -> Self {
        Self {
            code: ProfileStoreErrorCode::Conflict,
        }
    }

    #[must_use]
    pub const fn unavailable() -> Self {
        Self {
            code: ProfileStoreErrorCode::Unavailable,
        }
    }

    #[must_use]
    pub const fn code(&self) -> ProfileStoreErrorCode {
        self.code
    }
}

impl fmt::Display for ProfileStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("browser profile store operation failed")
    }
}

impl Error for ProfileStoreError {}

pub trait BrowserProfileStore: Send + Sync {
    /// Idempotently creates or returns the profile record for `desired`.
    ///
    /// Existing records are returned unchanged so the broker can detect drift.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the store cannot answer authoritatively.
    fn ensure(
        &self,
        desired: &BrowserProfileRecord,
    ) -> Result<BrowserProfileRecord, ProfileStoreError>;

    /// Grants one session exclusive use of a profile directory.
    ///
    /// # Errors
    ///
    /// Conflicts while another session holds the profile.
    fn acquire(
        &self,
        profile_id: &str,
        session_id: &str,
    ) -> Result<ProfileMount, ProfileStoreError>;

    /// Ends a session's exclusive hold while retaining profile contents.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the release cannot be recorded.
    fn release(&self, profile_id: &str, session_id: &str) -> Result<(), ProfileStoreError>;
}

/// Directory-backed profile store for development and contract tests.
///
/// It enforces identity, exclusivity, and owner-only directory permissions but
/// does not itself encrypt: `root` must be a dedicated broker-only mount, and
/// production stores must provide provider-managed encryption (ADR-032).
pub struct LocalBrowserProfileStore {
    root: PathBuf,
    state: Mutex<LocalState>,
    failing: AtomicBool,
}

#[derive(Default)]
struct LocalState {
    records: BTreeMap<String, BrowserProfileRecord>,
    holders: BTreeMap<String, String>,
}

impl LocalBrowserProfileStore {
    /// Opens a store rooted at an existing, absolute, canonical directory.
    ///
    /// # Errors
    ///
    /// Rejects relative, missing, symlinked, or non-directory roots.
    pub fn new(root: &Path) -> Result<Self, ProfileStoreError> {
        if !root.is_absolute() {
            return Err(ProfileStoreError::unavailable());
        }
        let canonical = root
            .canonicalize()
            .map_err(|_error| ProfileStoreError::unavailable())?;
        if canonical != root || !canonical.is_dir() {
            return Err(ProfileStoreError::unavailable());
        }
        Ok(Self {
            root: canonical,
            state: Mutex::new(LocalState::default()),
            failing: AtomicBool::new(false),
        })
    }

    pub fn fail(&self) {
        self.failing.store(true, Ordering::Release);
    }

    pub fn recover(&self) {
        self.failing.store(false, Ordering::Release);
    }

    fn available(&self) -> Result<std::sync::MutexGuard<'_, LocalState>, ProfileStoreError> {
        if self.failing.load(Ordering::Acquire) {
            return Err(ProfileStoreError::unavailable());
        }
        self.state
            .lock()
            .map_err(|_error| ProfileStoreError::unavailable())
    }

    fn private_directory(&self, profile_id: &str) -> Result<PathBuf, ProfileStoreError> {
        let path = self.root.join(profile_id);
        match fs::DirBuilder::new().mode(PROFILE_MODE).create(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_error) => return Err(ProfileStoreError::unavailable()),
        }
        verify_private_directory(&path)?;
        Ok(path)
    }
}

impl BrowserProfileStore for LocalBrowserProfileStore {
    fn ensure(
        &self,
        desired: &BrowserProfileRecord,
    ) -> Result<BrowserProfileRecord, ProfileStoreError> {
        let mut state = self.available()?;
        if let Some(existing) = state.records.get(desired.profile_id()) {
            return Ok(existing.clone());
        }
        self.private_directory(desired.profile_id())?;
        state
            .records
            .insert(desired.profile_id().to_owned(), desired.clone());
        Ok(desired.clone())
    }

    fn acquire(
        &self,
        profile_id: &str,
        session_id: &str,
    ) -> Result<ProfileMount, ProfileStoreError> {
        if !valid_profile_id(profile_id) || !valid_session_id(session_id) {
            return Err(ProfileStoreError::not_found());
        }
        let mut state = self.available()?;
        if !state.records.contains_key(profile_id) {
            return Err(ProfileStoreError::not_found());
        }
        match state.holders.get(profile_id) {
            Some(holder) if holder != session_id => return Err(ProfileStoreError::conflict()),
            _ => {}
        }
        let path = self.root.join(profile_id);
        verify_private_directory(&path)?;
        state
            .holders
            .insert(profile_id.to_owned(), session_id.to_owned());
        ProfileMount::new(path)
    }

    fn release(&self, profile_id: &str, session_id: &str) -> Result<(), ProfileStoreError> {
        let mut state = self.available()?;
        if state
            .holders
            .get(profile_id)
            .is_some_and(|holder| holder == session_id)
        {
            state.holders.remove(profile_id);
        }
        Ok(())
    }
}

impl fmt::Debug for LocalBrowserProfileStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("LocalBrowserProfileStore { redacted: true }")
    }
}

fn verify_private_directory(path: &Path) -> Result<(), ProfileStoreError> {
    let metadata = fs::symlink_metadata(path).map_err(|_error| ProfileStoreError::unavailable())?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o777 != PROFILE_MODE {
        return Err(ProfileStoreError::unavailable());
    }
    Ok(())
}
