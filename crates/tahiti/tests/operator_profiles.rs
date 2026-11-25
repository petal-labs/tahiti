//! Operator commands for browser profiles (#190), against the real service
//! over mutual TLS: `delete` removes an unheld profile, bound to its profile
//! ID, and names the key to destroy; `confirm-destroyed` reports that key's
//! state. Each is authorized per tenant and audited before it acts.

mod support;

use std::{fs, path::PathBuf, sync::Arc};

use serde_json::{Value, json};
use support::{OPERATOR, Raw, TempDir, TestService, WORKLOAD_A};
use tahiti::{ManagedProfiles, OperatorOperation};
use tahiti_browser::{
    BrowserProfileKeyReference, BrowserProfileRecord, BrowserProfileStore,
    LocalBrowserProfileStore, MemoryBrowserProfileKeyProvider, ProfileKeyDestruction,
    browser_profile_id,
};
use tahiti_protocol::ProtocolVersion;

const HEADERS: [(&str, &str); 2] = [
    ("tahiti-protocol-version", "1.7"),
    ("content-type", "application/json"),
];
const SESSION: &str = "bsess_0123456789abcdef0123456789abcdef";
const KEY_A: &str = "keyref_profile_a_0123456789abcdef";

struct Fixture {
    service: TestService,
    root: TempDir,
    store: Arc<LocalBrowserProfileStore>,
    keys: MemoryBrowserProfileKeyProvider,
}

fn key(name: &str) -> BrowserProfileKeyReference {
    BrowserProfileKeyReference::new(name).expect("key")
}

async fn fixture() -> Fixture {
    let service = TestService::start().await;
    let root = TempDir::new("profiles");
    let path = root.path.canonicalize().expect("canonical");
    let store = Arc::new(LocalBrowserProfileStore::new(&path).expect("store"));
    let keys = MemoryBrowserProfileKeyProvider::try_new([
        (("tenant-a", "workspace-a"), key(KEY_A)),
        (("tenant-a", "workspace-c"), key("keyref_profile_c")),
        (("tenant-b", "workspace-b"), key("keyref_profile_b")),
    ])
    .expect("keys");
    service
        .service
        .attach_browser_profiles(Arc::new(ManagedProfiles::new(
            Arc::clone(&store),
            keys.clone(),
        )))
        .expect("attach profiles");
    Fixture {
        service,
        root,
        store,
        keys,
    }
}

impl Fixture {
    fn root(&self) -> PathBuf {
        self.root.path.canonicalize().expect("canonical")
    }

    /// A profile a browser used and left, with a cookie store in it.
    fn used(&self, tenant: &str, workspace: &str, key: &str) -> PathBuf {
        let record =
            BrowserProfileRecord::for_workspace(tenant, workspace, self::key(key)).expect("record");
        self.store.ensure(&record).expect("ensure");
        let mount = self
            .store
            .acquire(record.profile_id(), SESSION)
            .expect("acquire");
        fs::create_dir(mount.path().join("Default")).expect("default");
        fs::write(mount.path().join("Default").join("Cookies"), b"sid=secret").expect("cookies");
        self.store
            .release(record.profile_id(), SESSION)
            .expect("release");
        self.root().join(record.profile_id())
    }

    fn audited(&self) -> Vec<(OperatorOperation, String, Option<String>)> {
        self.service
            .operator_audit
            .events()
            .expect("audit")
            .iter()
            .map(|event| {
                (
                    event.operation(),
                    event.tenant().to_owned(),
                    event.resource_uid().map(str::to_owned),
                )
            })
            .collect()
    }
}

fn id(tenant: &str, workspace: &str) -> String {
    browser_profile_id(tenant, workspace).expect("profile id")
}

fn body(tenant: &str, workspace: &str, profile_id: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "version": ProtocolVersion::current(),
        "tenant": tenant,
        "workspace": workspace,
        "profile_id": profile_id,
    }))
    .expect("body")
}

async fn command_on(service: &TestService, principal: &str, name: &str, body: Vec<u8>) -> Raw {
    let leaf = service.pki.workload(&[principal]);
    service
        .raw_with(
            &leaf,
            "POST",
            &format!("/v1/operator/browser-profiles/{name}"),
            &HEADERS,
            body,
        )
        .await
}

async fn command(fixture: &Fixture, principal: &str, name: &str, body: Vec<u8>) -> Raw {
    command_on(&fixture.service, principal, name, body).await
}

fn reply(raw: &Raw) -> Value {
    assert_eq!(raw.status, 200, "{raw:?}");
    let reply: Value = serde_json::from_slice(&raw.body).expect("reply");
    assert_eq!(
        reply["version"],
        serde_json::to_value(ProtocolVersion::current()).expect("version")
    );
    reply
}

fn refused(raw: &Raw) -> (u16, String) {
    (raw.status, raw.error_code())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unheld_profile_is_deleted_by_its_id_and_its_key_confirmed_destroyed() {
    let fixture = fixture().await;
    let directory = fixture.used("tenant-a", "workspace-a", KEY_A);
    let request = || body("tenant-a", "workspace-a", &id("tenant-a", "workspace-a"));

    // Confirming before deleting is refused: nothing is deleted yet.
    let early = command(&fixture, OPERATOR, "confirm-destroyed", request()).await;
    assert_eq!(refused(&early), (409, "lease_conflict".to_owned()));

    let deleted = reply(&command(&fixture, OPERATOR, "delete", request()).await);
    assert_eq!(deleted["outcome"], "deleted");
    assert_eq!(deleted["key_name"], KEY_A);
    assert_eq!(deleted["key_exclusive"], true);
    assert!(!directory.exists(), "the profile's files are gone");
    let again = reply(&command(&fixture, OPERATOR, "delete", request()).await);
    assert_eq!(again["outcome"], "already_deleted");

    // The key is destroyed by the operator, and reported only as Key Vault
    // reports it.
    let confirm = || async { command(&fixture, OPERATOR, "confirm-destroyed", request()).await };
    assert_eq!(reply(&confirm().await)["key"], "present");
    fixture
        .keys
        .set_destruction(&key(KEY_A), ProfileKeyDestruction::SoftDeleted);
    assert_eq!(reply(&confirm().await)["key"], "soft_deleted");
    fixture
        .keys
        .set_destruction(&key(KEY_A), ProfileKeyDestruction::Purged);
    assert_eq!(reply(&confirm().await)["key"], "purged");
    fixture.keys.fail();
    assert_eq!(refused(&confirm().await), (500, "internal".to_owned()));
    fixture.keys.recover();

    // Every authorized command was audited first, bound to the profile ID.
    let profile = id("tenant-a", "workspace-a");
    let audited = fixture.audited();
    assert_eq!(audited.len(), 7);
    assert!(audited.iter().all(|(_operation, tenant, resource)| {
        tenant == "tenant-a" && resource.as_deref() == Some(profile.as_str())
    }));
    assert_eq!(
        audited
            .iter()
            .filter(|(operation, ..)| *operation == OperatorOperation::DeleteBrowserProfile)
            .count(),
        2
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn no_command_deletes_another_tenants_profile_or_one_in_use() {
    let fixture = fixture().await;
    let tenant_b = fixture.used("tenant-b", "workspace-b", "keyref_profile_b");
    let cookies_b = tenant_b.join("Default").join("Cookies");

    // The operator does not manage tenant B: refused before any audit.
    for name in ["delete", "confirm-destroyed"] {
        let foreign = command(
            &fixture,
            OPERATOR,
            name,
            body("tenant-b", "workspace-b", &id("tenant-b", "workspace-b")),
        )
        .await;
        assert_eq!(refused(&foreign), (403, "forbidden".to_owned()));
    }
    assert_eq!(fixture.audited(), Vec::new());
    // Tenant B's profile ID named under a workspace the operator manages,
    // or another workspace's ID, matches nothing.
    for (workspace, profile) in [
        ("workspace-a", id("tenant-b", "workspace-b")),
        ("workspace-a", id("tenant-a", "workspace-c")),
    ] {
        let renamed = command(
            &fixture,
            OPERATOR,
            "delete",
            body("tenant-a", workspace, &profile),
        )
        .await;
        assert_eq!(refused(&renamed), (409, "lease_conflict".to_owned()));
    }
    assert_eq!(fs::read(&cookies_b).expect("intact"), b"sid=secret");

    // A profile a live browser session holds, in this process or another
    // one on the same store root, is refused and left untouched.
    let directory = fixture.used("tenant-a", "workspace-a", KEY_A);
    let cookies = directory.join("Default").join("Cookies");
    let profile = id("tenant-a", "workspace-a");
    let other_process = LocalBrowserProfileStore::new(&fixture.root()).expect("store");
    for holder in [&*fixture.store, &other_process] {
        let record = BrowserProfileRecord::for_workspace("tenant-a", "workspace-a", key(KEY_A))
            .expect("record");
        holder.ensure(&record).expect("ensure");
        holder.acquire(&profile, SESSION).expect("hold");
        let held = command(
            &fixture,
            OPERATOR,
            "delete",
            body("tenant-a", "workspace-a", &profile),
        )
        .await;
        assert_eq!(refused(&held), (409, "lease_conflict".to_owned()));
        assert_eq!(fs::read(&cookies).expect("intact"), b"sid=secret");
        let unconfirmed = command(
            &fixture,
            OPERATOR,
            "confirm-destroyed",
            body("tenant-a", "workspace-a", &profile),
        )
        .await;
        assert_eq!(refused(&unconfirmed), (409, "lease_conflict".to_owned()));
        holder.release(&profile, SESSION).expect("release");
    }

    // A workload certificate is never an operator, even for its own profile.
    let workload = command(
        &fixture,
        WORKLOAD_A,
        "delete",
        body("tenant-a", "workspace-a", &profile),
    )
    .await;
    assert_eq!(refused(&workload), (403, "forbidden".to_owned()));
    assert_eq!(fs::read(&cookies).expect("intact"), b"sid=secret");
    assert_eq!(fs::read(&cookies_b).expect("intact"), b"sid=secret");
}

#[tokio::test(flavor = "multi_thread")]
async fn profile_commands_need_a_closed_request_audit_and_profiles() {
    let fixture = fixture().await;
    let directory = fixture.used("tenant-a", "workspace-a", KEY_A);
    let profile = id("tenant-a", "workspace-a");

    let mut unknown: Value =
        serde_json::from_slice(&body("tenant-a", "workspace-a", &profile)).expect("json");
    unknown["force"] = json!(true);
    for document in [
        unknown,
        json!({"version": ProtocolVersion::current(), "tenant": "tenant-a", "workspace": "workspace-a"}),
        json!({"version": ProtocolVersion::current(), "tenant": "tenant-a", "workspace": "workspace-a", "profile_id": "bprof_../x"}),
        json!({"version": ProtocolVersion::current(), "tenant": "Tenant/A", "workspace": "workspace-a", "profile_id": profile}),
    ] {
        let raw = command(
            &fixture,
            OPERATOR,
            "delete",
            serde_json::to_vec(&document).expect("body"),
        )
        .await;
        assert_eq!(refused(&raw), (400, "invalid_request".to_owned()));
    }
    let unknown_command = command(
        &fixture,
        OPERATOR,
        "purge",
        body("tenant-a", "workspace-a", &profile),
    )
    .await;
    assert_eq!(unknown_command.status, 404);

    // Without durable operator audit, nothing is deleted.
    fixture.service.operator_audit.fail();
    let unaudited = command(
        &fixture,
        OPERATOR,
        "delete",
        body("tenant-a", "workspace-a", &profile),
    )
    .await;
    assert_eq!(refused(&unaudited), (500, "internal".to_owned()));
    fixture.service.operator_audit.recover();
    assert!(directory.exists(), "nothing changed without audit");

    // A key that cannot be named is uncertain: nothing is deleted.
    fixture.keys.fail();
    let unnamed = command(
        &fixture,
        OPERATOR,
        "delete",
        body("tenant-a", "workspace-a", &profile),
    )
    .await;
    assert_eq!(refused(&unnamed), (500, "internal".to_owned()));
    fixture.keys.recover();
    assert!(directory.exists());

    // A service without browser profiles has none to delete.
    let bare = TestService::start().await;
    let raw = command_on(
        &bare,
        OPERATOR,
        "delete",
        body("tenant-a", "workspace-a", &profile),
    )
    .await;
    assert_eq!(refused(&raw), (500, "internal".to_owned()));
    // And profiles attach once.
    let store = Arc::new(LocalBrowserProfileStore::new(&fixture.root()).expect("store"));
    assert!(
        fixture
            .service
            .service
            .attach_browser_profiles(Arc::new(ManagedProfiles::new(store, fixture.keys.clone())))
            .is_err()
    );
}
