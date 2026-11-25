use std::{
    collections::BTreeMap,
    error::Error,
    fmt, fs,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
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
/// The largest tombstone read back: one key reference and a newline.
const MAX_TOMBSTONE_BYTES: u64 = 512;

/// The profile ID of one workspace's browser profile, for an operator
/// command that must be bound to it (#190).
///
/// # Errors
///
/// Rejects a malformed tenant or workspace.
pub fn browser_profile_id(tenant: &str, workspace: &str) -> Result<String, BrowserError> {
    ProfileScope::from_parts(tenant, workspace)
        .map(|scope| scope.profile_id())
        .map_err(|()| BrowserError::invalid_request())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProfileKeyError;

impl fmt::Display for ProfileKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("browser profile key reference is unavailable")
    }
}

impl Error for ProfileKeyError {}

/// The key bound to one workspace's profile, as the catalog names it,
/// without asking the key manager (#190).
#[derive(Clone, Eq, PartialEq)]
pub struct ProfileKeyBinding {
    reference: BrowserProfileKeyReference,
    name: String,
    exclusive: bool,
}

impl ProfileKeyBinding {
    #[must_use]
    pub fn new(
        reference: BrowserProfileKeyReference,
        name: impl Into<String>,
        exclusive: bool,
    ) -> Self {
        Self {
            reference,
            name: name.into(),
            exclusive,
        }
    }

    #[must_use]
    pub const fn reference(&self) -> &BrowserProfileKeyReference {
        &self.reference
    }

    /// The key's name in the key manager: what the operator destroys.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether no other profile is bound to the same key. Destroying a key
    /// that is not exclusive destroys another profile's key too.
    #[must_use]
    pub const fn exclusive(&self) -> bool {
        self.exclusive
    }
}

impl fmt::Debug for ProfileKeyBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProfileKeyBinding { redacted: true }")
    }
}

/// A profile key's state in the key manager, reported only with certainty.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileKeyDestruction {
    Present,
    /// Deleted, but recoverable until the retention period ends.
    SoftDeleted,
    /// Gone for good.
    Purged,
}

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

    /// The catalog's binding for a workspace's profile, without verifying
    /// the key: deleting a profile must work whatever state its key is in.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error without a binding. Providers without a
    /// catalog refuse.
    fn key_binding(
        &self,
        _tenant: &str,
        _workspace: &str,
    ) -> Result<ProfileKeyBinding, ProfileKeyError> {
        Err(ProfileKeyError)
    }

    /// The bound key's state in the key manager. Only `Purged` means the
    /// key can never decrypt anything again.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error whenever the answer is uncertain.
    fn key_destruction(
        &self,
        _tenant: &str,
        _workspace: &str,
    ) -> Result<ProfileKeyDestruction, ProfileKeyError> {
        Err(ProfileKeyError)
    }
}

#[derive(Clone)]
pub struct MemoryBrowserProfileKeyProvider {
    bindings: Arc<BTreeMap<(String, String), BrowserProfileKeyReference>>,
    destruction: Arc<Mutex<BTreeMap<BrowserProfileKeyReference, ProfileKeyDestruction>>>,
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
            destruction: Arc::new(Mutex::new(BTreeMap::new())),
            failing: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Sets a key's state, as the key manager would report it. A key that
    /// is not present no longer resolves.
    pub fn set_destruction(&self, key: &BrowserProfileKeyReference, state: ProfileKeyDestruction) {
        if let Ok(mut destruction) = self.destruction.lock() {
            destruction.insert(key.clone(), state);
        }
    }

    fn state_of(
        &self,
        key: &BrowserProfileKeyReference,
    ) -> Result<ProfileKeyDestruction, ProfileKeyError> {
        if self.failing.load(Ordering::Acquire) {
            return Err(ProfileKeyError);
        }
        Ok(self
            .destruction
            .lock()
            .map_err(|_error| ProfileKeyError)?
            .get(key)
            .copied()
            .unwrap_or(ProfileKeyDestruction::Present))
    }

    fn binding(
        &self,
        tenant: &str,
        workspace: &str,
    ) -> Result<&BrowserProfileKeyReference, ProfileKeyError> {
        self.bindings
            .get(&(tenant.to_owned(), workspace.to_owned()))
            .ok_or(ProfileKeyError)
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
        let key = self.binding(tenant, workspace)?;
        if self.state_of(key)? != ProfileKeyDestruction::Present {
            return Err(ProfileKeyError);
        }
        Ok(key.clone())
    }

    /// The reference names the key; it is exclusive when no other
    /// workspace is bound to it.
    fn key_binding(
        &self,
        tenant: &str,
        workspace: &str,
    ) -> Result<ProfileKeyBinding, ProfileKeyError> {
        if self.failing.load(Ordering::Acquire) {
            return Err(ProfileKeyError);
        }
        let key = self.binding(tenant, workspace)?;
        let users = self.bindings.values().filter(|other| *other == key).count();
        Ok(ProfileKeyBinding::new(
            key.clone(),
            key.as_str(),
            users == 1,
        ))
    }

    fn key_destruction(
        &self,
        tenant: &str,
        workspace: &str,
    ) -> Result<ProfileKeyDestruction, ProfileKeyError> {
        self.state_of(self.binding(tenant, workspace)?)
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

    /// The record a workspace's profile has under `key_reference`.
    ///
    /// # Errors
    ///
    /// Rejects a malformed tenant or workspace.
    pub fn for_workspace(
        tenant: &str,
        workspace: &str,
        key_reference: BrowserProfileKeyReference,
    ) -> Result<Self, BrowserError> {
        let scope = ProfileScope::from_parts(tenant, workspace)
            .map_err(|()| BrowserError::invalid_request())?;
        Ok(Self::desired(&scope, key_reference))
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

/// What deleting a profile did (#190).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileRemoval {
    /// The profile's files were removed.
    Deleted,
    /// It was deleted before; nothing was left.
    AlreadyDeleted,
    /// It never had files. It is closed to its key all the same.
    AlreadyAbsent,
}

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

    /// Deletes an unheld profile and closes it to `key_reference` for good:
    /// under that key it is abandoned from then on, and never launches.
    /// Repeating it changes nothing. Stores without deletion refuse.
    ///
    /// # Errors
    ///
    /// `Conflict` while any session holds the profile, `NotFound` for a
    /// malformed ID, and `Unavailable` when deletion cannot be proven,
    /// including a profile deleted under another key.
    fn delete(
        &self,
        _profile_id: &str,
        _key_reference: &BrowserProfileKeyReference,
    ) -> Result<ProfileRemoval, ProfileStoreError> {
        Err(ProfileStoreError::unavailable())
    }

    /// The key a profile was deleted under, if it was deleted.
    ///
    /// # Errors
    ///
    /// `NotFound` for a malformed ID, and `Unavailable` when the store
    /// cannot answer authoritatively.
    fn deleted_key(
        &self,
        _profile_id: &str,
    ) -> Result<Option<BrowserProfileKeyReference>, ProfileStoreError> {
        Err(ProfileStoreError::unavailable())
    }
}

/// Directory-backed profile store for development and contract tests.
///
/// It enforces identity, exclusivity, and owner-only directory permissions but
/// does not itself encrypt: `root` must be a dedicated broker-only mount, and
/// production stores must provide provider-managed encryption (ADR-032).
///
/// A session's hold is an exclusive lock on `.<profile ID>.lock` in the
/// root, so stores in other processes on the same root see it. A deleted
/// profile leaves `.<profile ID>.deleted`, naming the key it was deleted
/// under (#190).
pub struct LocalBrowserProfileStore {
    root: PathBuf,
    state: Mutex<LocalState>,
    failing: AtomicBool,
}

#[derive(Default)]
struct LocalState {
    records: BTreeMap<String, BrowserProfileRecord>,
    holders: BTreeMap<String, String>,
    /// The lock file behind each hold; dropping it releases the lock.
    locks: BTreeMap<String, fs::File>,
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

    fn marker(&self, profile_id: &str, suffix: &str) -> PathBuf {
        self.root.join(format!(".{profile_id}.{suffix}"))
    }

    /// Takes the profile's exclusive lock, shared with every process on
    /// this root. Another holder is `Conflict`.
    fn lock(&self, profile_id: &str) -> Result<fs::File, ProfileStoreError> {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(nofollow())
            .open(self.marker(profile_id, "lock"))
            .map_err(|_error| ProfileStoreError::unavailable())?;
        match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(file),
            Err(rustix::io::Errno::WOULDBLOCK) => Err(ProfileStoreError::conflict()),
            Err(_error) => Err(ProfileStoreError::unavailable()),
        }
    }

    /// The key a profile's tombstone names, if it has one.
    fn tombstone(
        &self,
        profile_id: &str,
    ) -> Result<Option<BrowserProfileKeyReference>, ProfileStoreError> {
        let path = self.marker(profile_id, "deleted");
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_error) => return Err(ProfileStoreError::unavailable()),
        };
        if !metadata.is_file() || metadata.len() > MAX_TOMBSTONE_BYTES {
            return Err(ProfileStoreError::unavailable());
        }
        let text = fs::read_to_string(&path).map_err(|_error| ProfileStoreError::unavailable())?;
        BrowserProfileKeyReference::new(text.trim_end_matches('\n'))
            .map(Some)
            .map_err(|_error| ProfileStoreError::unavailable())
    }

    /// Durably records that the profile is deleted under `key`.
    fn write_tombstone(
        &self,
        profile_id: &str,
        key: &BrowserProfileKeyReference,
    ) -> Result<(), ProfileStoreError> {
        let staging = self.marker(profile_id, "deleted.staging");
        let _stale = fs::remove_file(&staging);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staging)
            .map_err(|_error| ProfileStoreError::unavailable())?;
        std::io::Write::write_all(&mut file, format!("{}\n", key.as_str()).as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|_error| ProfileStoreError::unavailable())?;
        fs::rename(&staging, self.marker(profile_id, "deleted"))
            .map_err(|_error| ProfileStoreError::unavailable())?;
        self.sync_root()
    }

    fn sync_root(&self) -> Result<(), ProfileStoreError> {
        fs::File::open(&self.root)
            .and_then(|root| root.sync_all())
            .map_err(|_error| ProfileStoreError::unavailable())
    }
}

/// `O_NOFOLLOW`: a lock file replaced by a symlink is never opened.
fn nofollow() -> i32 {
    i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits()).unwrap_or(i32::MAX)
}

impl BrowserProfileStore for LocalBrowserProfileStore {
    fn ensure(
        &self,
        desired: &BrowserProfileRecord,
    ) -> Result<BrowserProfileRecord, ProfileStoreError> {
        let mut state = self.available()?;
        match self.tombstone(desired.profile_id())? {
            // Deleted under this key: it never launches again.
            Some(key) if key == desired.key_reference => {
                state.records.remove(desired.profile_id());
                let mut abandoned = desired.clone();
                abandoned.abandoned = true;
                return Ok(abandoned);
            }
            // A new key starts a new profile; the old one's files are gone.
            Some(_old) => {
                fs::remove_file(self.marker(desired.profile_id(), "deleted"))
                    .map_err(|_error| ProfileStoreError::unavailable())?;
                self.sync_root()?;
                state.records.remove(desired.profile_id());
            }
            None => {}
        }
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
        if !state.records.contains_key(profile_id) || self.tombstone(profile_id)?.is_some() {
            return Err(ProfileStoreError::not_found());
        }
        match state.holders.get(profile_id) {
            Some(holder) if holder != session_id => return Err(ProfileStoreError::conflict()),
            Some(_same) => {}
            None => {
                let lock = self.lock(profile_id)?;
                state.locks.insert(profile_id.to_owned(), lock);
            }
        }
        let path = self.root.join(profile_id);
        if let Err(error) = verify_private_directory(&path) {
            if !state.holders.contains_key(profile_id) {
                state.locks.remove(profile_id);
            }
            return Err(error);
        }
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
            state.locks.remove(profile_id);
        }
        Ok(())
    }

    fn delete(
        &self,
        profile_id: &str,
        key_reference: &BrowserProfileKeyReference,
    ) -> Result<ProfileRemoval, ProfileStoreError> {
        if !valid_profile_id(profile_id) {
            return Err(ProfileStoreError::not_found());
        }
        let mut state = self.available()?;
        if state.holders.contains_key(profile_id) {
            return Err(ProfileStoreError::conflict());
        }
        // Held for the whole deletion, so no process can start a browser
        // on the profile meanwhile.
        let _lock = self.lock(profile_id)?;
        let existing = self.tombstone(profile_id)?;
        let path = self.root.join(profile_id);
        let present = match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() => true,
            Ok(_symlink_or_file) => return Err(ProfileStoreError::unavailable()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_error) => return Err(ProfileStoreError::unavailable()),
        };
        match &existing {
            Some(key) if key != key_reference => return Err(ProfileStoreError::unavailable()),
            Some(_same) => {}
            // The tombstone comes first: an interrupted deletion leaves a
            // profile that never launches, and a retry finishes it.
            None => self.write_tombstone(profile_id, key_reference)?,
        }
        state.records.remove(profile_id);
        if present {
            fs::remove_dir_all(&path).map_err(|_error| ProfileStoreError::unavailable())?;
            self.sync_root()?;
            return Ok(ProfileRemoval::Deleted);
        }
        Ok(if existing.is_some() {
            ProfileRemoval::AlreadyDeleted
        } else {
            ProfileRemoval::AlreadyAbsent
        })
    }

    fn deleted_key(
        &self,
        profile_id: &str,
    ) -> Result<Option<BrowserProfileKeyReference>, ProfileStoreError> {
        if !valid_profile_id(profile_id) {
            return Err(ProfileStoreError::not_found());
        }
        let _state = self.available()?;
        self.tombstone(profile_id)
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

/// Chromium preferences the broker enforces before every launch: the browser
/// must never save, auto-sign-in with, or autofill credentials or form data
/// itself. Saved passwords would outlive the broker's grants, expiry, and
/// revocation (ADR-035).
const ENFORCED_PREFERENCES: [(&[&str], bool); 5] = [
    (&["credentials_enable_service"], false),
    (&["credentials_enable_autosignin"], false),
    (&["profile", "password_manager_enabled"], false),
    (&["autofill", "profile_enabled"], false),
    (&["autofill", "credit_card_enabled"], false),
];
const MAX_PREFERENCES_BYTES: u64 = 4 * 1024 * 1024;

/// Merges the enforced settings into `<profile>/Default/Preferences`.
///
/// Existing settings are kept; unreadable, oversized, or non-object files are
/// replaced. Symlinks are refused and files are written atomically, `0600`.
pub(crate) fn enforce_preferences(profile: &Path) -> Result<(), ProfileStoreError> {
    let default = profile.join("Default");
    match fs::DirBuilder::new().mode(PROFILE_MODE).create(&default) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_error) => return Err(ProfileStoreError::unavailable()),
    }
    let metadata =
        fs::symlink_metadata(&default).map_err(|_error| ProfileStoreError::unavailable())?;
    if !metadata.is_dir() {
        return Err(ProfileStoreError::unavailable());
    }
    let path = default.join("Preferences");
    let existing = fs::symlink_metadata(&path)
        .ok()
        .filter(|metadata| metadata.is_file() && metadata.len() <= MAX_PREFERENCES_BYTES)
        .and_then(|_metadata| fs::read(&path).ok())
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .filter(serde_json::Value::is_object);
    let mut preferences = existing.unwrap_or_else(|| serde_json::json!({}));
    for (keys, value) in ENFORCED_PREFERENCES {
        let (last, parents) = keys
            .split_last()
            .ok_or_else(ProfileStoreError::unavailable)?;
        let mut node = &mut preferences;
        for key in parents {
            if !node[*key].is_object() {
                node[*key] = serde_json::json!({});
            }
            node = &mut node[*key];
        }
        node[*last] = serde_json::Value::Bool(value);
    }
    let bytes =
        serde_json::to_vec(&preferences).map_err(|_error| ProfileStoreError::unavailable())?;
    let staging = default.join(".Preferences.tahiti");
    let _stale = fs::remove_file(&staging);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staging)
        .map_err(|_error| ProfileStoreError::unavailable())?;
    std::io::Write::write_all(&mut file, &bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_error| ProfileStoreError::unavailable())?;
    fs::rename(&staging, &path).map_err(|_error| ProfileStoreError::unavailable())
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink};

    use super::enforce_preferences;

    fn scratch(name: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("tahiti-preferences-{name}-{}", std::process::id()));
        let _ignored = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("scratch");
        path
    }

    #[test]
    fn credential_saving_is_disabled_and_other_settings_are_kept() {
        let profile = scratch("merge");
        fs::create_dir(profile.join("Default")).expect("default");
        fs::write(
            profile.join("Default/Preferences"),
            br#"{"profile":{"password_manager_enabled":true,"name":"kept"},"homepage":"x"}"#,
        )
        .expect("existing");
        enforce_preferences(&profile).expect("enforce");
        let preferences: serde_json::Value =
            serde_json::from_slice(&fs::read(profile.join("Default/Preferences")).expect("read"))
                .expect("json");
        assert_eq!(preferences["credentials_enable_service"], false);
        assert_eq!(preferences["credentials_enable_autosignin"], false);
        assert_eq!(preferences["profile"]["password_manager_enabled"], false);
        assert_eq!(preferences["autofill"]["profile_enabled"], false);
        assert_eq!(preferences["profile"]["name"], "kept");
        assert_eq!(preferences["homepage"], "x");

        fs::write(profile.join("Default/Preferences"), b"not json").expect("corrupt");
        enforce_preferences(&profile).expect("replace corrupt");
        let _ignored = fs::remove_dir_all(&profile);
    }

    #[test]
    fn symlinked_profile_directories_are_refused() {
        let profile = scratch("symlink");
        let elsewhere = scratch("target");
        symlink(&elsewhere, profile.join("Default")).expect("symlink");
        assert!(enforce_preferences(&profile).is_err());
        assert!(!elsewhere.join("Preferences").exists());
        let _ignored = fs::remove_dir_all(&profile);
        let _ignored = fs::remove_dir_all(&elsewhere);
    }
}
