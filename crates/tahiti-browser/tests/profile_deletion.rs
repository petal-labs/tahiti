//! Deleting a browser profile (#190): only an unheld profile, by its ID, is
//! deleted; a profile any session holds, in this process or another one on
//! the same store root, is refused and left untouched; and a deleted
//! profile never launches again under its old key.

use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

use tahiti_browser::{
    BrowserProfileKeyReference, BrowserProfileRecord, BrowserProfileStore,
    LocalBrowserProfileStore, ProfileRemoval, ProfileStoreErrorCode, browser_profile_id,
};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Root(PathBuf);

impl Root {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tahiti-profile-deletion-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).expect("root");
        Self(path.canonicalize().expect("canonical root"))
    }

    fn store(&self) -> LocalBrowserProfileStore {
        LocalBrowserProfileStore::new(&self.0).expect("store")
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.0);
    }
}

const SESSION: &str = "bsess_0123456789abcdef0123456789abcdef";
const OTHER_SESSION: &str = "bsess_fedcba9876543210fedcba9876543210";

fn key(name: &str) -> BrowserProfileKeyReference {
    BrowserProfileKeyReference::new(format!("keyref_{name}")).expect("key")
}

fn record(tenant: &str, workspace: &str, key: &BrowserProfileKeyReference) -> BrowserProfileRecord {
    BrowserProfileRecord::for_workspace(tenant, workspace, key.clone()).expect("record")
}

/// A profile with a cookie store in it, as a browser leaves one.
fn used(store: &LocalBrowserProfileStore, record: &BrowserProfileRecord, root: &Path) -> PathBuf {
    store.ensure(record).expect("ensure");
    let mount = store
        .acquire(record.profile_id(), SESSION)
        .expect("acquire");
    fs::create_dir(mount.path().join("Default")).expect("default");
    fs::write(mount.path().join("Default").join("Cookies"), b"sid=secret").expect("cookies");
    store
        .release(record.profile_id(), SESSION)
        .expect("release");
    root.join(record.profile_id())
}

#[test]
fn the_profile_id_binds_the_tenant_and_workspace() {
    let id = browser_profile_id("tenant-a", "workspace-a").expect("id");
    assert!(id.starts_with("bprof_"));
    assert_eq!(
        id,
        record("tenant-a", "workspace-a", &key("a")).profile_id()
    );
    assert_ne!(
        id,
        browser_profile_id("tenant-b", "workspace-a").expect("id")
    );
    assert_ne!(
        id,
        browser_profile_id("tenant-a", "workspace-b").expect("id")
    );
    assert!(browser_profile_id("tenant a", "workspace-a").is_err());
    assert!(browser_profile_id("", "workspace-a").is_err());
}

#[test]
fn an_unheld_profile_is_deleted_once_and_stays_deleted() {
    let root = Root::new();
    let store = root.store();
    let key = key("a");
    let profile = record("tenant-a", "workspace-a", &key);
    let directory = used(&store, &profile, &root.0);

    assert_eq!(
        store.delete(profile.profile_id(), &key),
        Ok(ProfileRemoval::Deleted)
    );
    assert!(!directory.exists(), "the profile's files are gone");
    assert_eq!(
        store.deleted_key(profile.profile_id()),
        Ok(Some(key.clone()))
    );
    assert_eq!(
        store.delete(profile.profile_id(), &key),
        Ok(ProfileRemoval::AlreadyDeleted)
    );
    // A new store on the same root, as after a restart, agrees.
    let restarted = root.store();
    assert_eq!(
        restarted.deleted_key(profile.profile_id()),
        Ok(Some(key.clone()))
    );
    assert_eq!(
        restarted.delete(profile.profile_id(), &key),
        Ok(ProfileRemoval::AlreadyDeleted)
    );
}

#[test]
fn a_profile_that_was_never_created_is_still_closed_to_its_key() {
    let root = Root::new();
    let store = root.store();
    let key = key("a");
    let id = browser_profile_id("tenant-a", "workspace-a").expect("id");
    assert_eq!(store.delete(&id, &key), Ok(ProfileRemoval::AlreadyAbsent));
    assert_eq!(store.deleted_key(&id), Ok(Some(key)));
}

#[test]
fn a_held_profile_is_refused_and_left_untouched() {
    let root = Root::new();
    let store = root.store();
    let key = key("a");
    let profile = record("tenant-a", "workspace-a", &key);
    let directory = used(&store, &profile, &root.0);
    let cookies = directory.join("Default").join("Cookies");

    // Held by a session of this store.
    store.acquire(profile.profile_id(), SESSION).expect("hold");
    assert_eq!(
        store
            .delete(profile.profile_id(), &key)
            .map_err(|error| error.code()),
        Err(ProfileStoreErrorCode::Conflict)
    );
    assert_eq!(fs::read(&cookies).expect("intact"), b"sid=secret");
    assert_eq!(store.deleted_key(profile.profile_id()), Ok(None));
    store
        .release(profile.profile_id(), SESSION)
        .expect("release");

    // Held by a broker in another process on the same root: a second
    // store, which shares nothing in memory with this one.
    let other = root.store();
    other.ensure(&profile).expect("ensure");
    other
        .acquire(profile.profile_id(), OTHER_SESSION)
        .expect("other process holds it");
    assert_eq!(
        store
            .delete(profile.profile_id(), &key)
            .map_err(|error| error.code()),
        Err(ProfileStoreErrorCode::Conflict)
    );
    assert_eq!(fs::read(&cookies).expect("intact"), b"sid=secret");
    // And while this store deletes, nobody else can take it.
    other
        .release(profile.profile_id(), OTHER_SESSION)
        .expect("release");
    assert_eq!(
        store.delete(profile.profile_id(), &key),
        Ok(ProfileRemoval::Deleted)
    );
    assert!(!directory.exists());
}

#[test]
fn a_held_profile_cannot_be_taken_by_another_process() {
    let root = Root::new();
    let (first, second) = (root.store(), root.store());
    let key = key("a");
    let profile = record("tenant-a", "workspace-a", &key);
    first.ensure(&profile).expect("ensure");
    second.ensure(&profile).expect("ensure");
    first.acquire(profile.profile_id(), SESSION).expect("hold");
    assert_eq!(
        second
            .acquire(profile.profile_id(), OTHER_SESSION)
            .map(|_mount| ())
            .map_err(|error| error.code()),
        Err(ProfileStoreErrorCode::Conflict)
    );
    first
        .release(profile.profile_id(), SESSION)
        .expect("release");
    second
        .acquire(profile.profile_id(), OTHER_SESSION)
        .expect("free once released");
}

#[test]
fn a_deleted_profile_never_launches_under_its_old_key() {
    let root = Root::new();
    let store = root.store();
    let old = key("old");
    let profile = record("tenant-a", "workspace-a", &old);
    used(&store, &profile, &root.0);
    store.delete(profile.profile_id(), &old).expect("delete");

    // Under the old key it is abandoned, which the broker never launches,
    // and it cannot be held.
    for store in [&store, &root.store()] {
        let found = store.ensure(&profile).expect("ensure");
        assert!(found.abandoned(), "a deleted profile is abandoned");
        assert_eq!(
            store
                .acquire(profile.profile_id(), SESSION)
                .map(|_mount| ())
                .map_err(|error| error.code()),
            Err(ProfileStoreErrorCode::NotFound)
        );
    }

    // A new key starts a new, empty profile.
    let renewed = record("tenant-a", "workspace-a", &key("new"));
    let fresh = root.store();
    let found = fresh.ensure(&renewed).expect("ensure");
    assert!(!found.abandoned());
    assert_eq!(fresh.deleted_key(renewed.profile_id()), Ok(None));
    let mount = fresh
        .acquire(renewed.profile_id(), SESSION)
        .expect("acquire");
    assert_eq!(fs::read_dir(mount.path()).expect("empty").count(), 0);
}

#[test]
fn deletion_refuses_what_it_cannot_prove() {
    let root = Root::new();
    let store = root.store();
    let key = key("a");
    let profile = record("tenant-a", "workspace-a", &key);
    store.delete(profile.profile_id(), &key).expect("delete");
    // A tombstone under another key is a binding that changed: uncertain.
    assert_eq!(
        store
            .delete(profile.profile_id(), &self::key("b"))
            .map_err(|error| error.code()),
        Err(ProfileStoreErrorCode::Unavailable)
    );

    // Malformed IDs touch nothing.
    for id in ["", "bprof_", "../bprof_x", "bsess_0123"] {
        assert_eq!(
            store.delete(id, &key).map_err(|error| error.code()),
            Err(ProfileStoreErrorCode::NotFound),
            "{id}"
        );
    }

    // A profile directory replaced by a symlink is never followed.
    let outside = Root::new();
    fs::write(outside.0.join("keep"), b"keep").expect("outside file");
    let other = record("tenant-a", "workspace-b", &key);
    symlink(&outside.0, root.0.join(other.profile_id())).expect("symlink");
    assert_eq!(
        store
            .delete(other.profile_id(), &key)
            .map_err(|error| error.code()),
        Err(ProfileStoreErrorCode::Unavailable)
    );
    assert_eq!(fs::read(outside.0.join("keep")).expect("kept"), b"keep");
}

#[test]
fn the_store_failing_deletes_nothing() {
    let root = Root::new();
    let store = root.store();
    let key = key("a");
    let profile = record("tenant-a", "workspace-a", &key);
    let directory = used(&store, &profile, &root.0);
    store.fail();
    assert_eq!(
        store
            .delete(profile.profile_id(), &key)
            .map_err(|error| error.code()),
        Err(ProfileStoreErrorCode::Unavailable)
    );
    assert!(directory.exists());
    store.recover();
    let mode = fs::metadata(&directory).expect("dir").permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
}
