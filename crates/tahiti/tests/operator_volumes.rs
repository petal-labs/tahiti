//! Operator lifecycle commands for workspace volumes (#189), against the
//! real service over mutual TLS: retire quarantines a detached volume,
//! recover undoes that, and confirming destruction reports the key's state.
//! Each is authorized per tenant, audited before it acts, and bound to the
//! volume's resource UID.

mod support;

use serde_json::{Value, json};
use support::{
    OPERATOR, Options, Raw, TestService, TestVolumes, WORKLOAD_A, WORKLOAD_B, key, spec,
};
use tahiti::OperatorOperation;
use tahiti_protocol::ProtocolVersion;
use tahiti_workspace::{KeyDestructionState, VolumeAuditDecision};

const HEADERS: [(&str, &str); 2] = [
    ("tahiti-protocol-version", "1.7"),
    ("content-type", "application/json"),
];

struct Fixture {
    service: TestService,
    volumes: TestVolumes,
}

async fn fixture() -> Fixture {
    let volumes = TestVolumes::new();
    let service = TestService::start_with(Options {
        volumes: Some(std::sync::Arc::clone(&volumes.volumes)),
        ..Options::default()
    })
    .await;
    Fixture { service, volumes }
}

/// Runs and ends one sandbox for `principal`, so its workspace volume
/// exists and is detached. Returns the volume's claim and resource UID.
async fn used_volume(fixture: &Fixture, principal: &str, sandbox: &str) -> (String, String) {
    let client = fixture.service.client(principal);
    let claim = client
        .create_sandbox(&key(sandbox), &spec(sandbox, &[]))
        .await
        .expect("create");
    let mounted = fixture
        .service
        .backend
        .mounted(&claim.lease_id)
        .expect("mounted");
    client
        .release_sandbox(&key(sandbox), sandbox)
        .await
        .expect("release");
    fixture.service.service.reconcile().await.expect("reap");
    let uid = fixture.volumes.uid(&mounted);
    (mounted, uid)
}

fn body(tenant: &str, workspace: &str, uid: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "version": ProtocolVersion::current(),
        "tenant": tenant,
        "workspace": workspace,
        "resource_uid": uid,
    }))
    .expect("body")
}

async fn command(fixture: &Fixture, principal: &str, name: &str, body: Vec<u8>) -> Raw {
    let leaf = fixture.service.pki.workload(&[principal]);
    fixture
        .service
        .raw_with(
            &leaf,
            "POST",
            &format!("/v1/operator/volumes/{name}"),
            &HEADERS,
            body,
        )
        .await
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
async fn a_retired_volume_never_mounts_until_it_is_recovered() {
    let fixture = fixture().await;
    let (_claim, uid) = used_volume(&fixture, WORKLOAD_A, "sbx-1").await;
    let request = || body("tenant-a", "workspace-a", &uid);

    let retired = reply(&command(&fixture, OPERATOR, "retire", request()).await);
    assert_eq!(retired["outcome"], "retired");
    assert_eq!(retired["key_name"], "keyref_service_a_0123456789abcdef");
    assert_eq!(retired["key_exclusive"], true);
    let again = reply(&command(&fixture, OPERATOR, "retire", request()).await);
    assert_eq!(again["outcome"], "already_retired");

    // The workspace's next sandbox cannot mount it.
    let refused_mount = fixture
        .service
        .client(WORKLOAD_A)
        .create_sandbox(&key("sbx-2"), &spec("sbx-2", &[]))
        .await;
    assert!(refused_mount.is_err(), "a retired volume never mounts");

    let recovered = reply(&command(&fixture, OPERATOR, "recover", request()).await);
    assert_eq!(recovered["outcome"], "recovered");
    let again = reply(&command(&fixture, OPERATOR, "recover", request()).await);
    assert_eq!(again["outcome"], "already_active");
    fixture
        .service
        .client(WORKLOAD_A)
        .create_sandbox(&key("sbx-3"), &spec("sbx-3", &[]))
        .await
        .expect("the recovered volume mounts");

    let events = fixture.service.operator_audit.events().expect("audit");
    let operations: Vec<_> = events
        .iter()
        .map(tahiti::OperatorAuditEvent::operation)
        .collect();
    assert_eq!(
        operations,
        [
            OperatorOperation::RetireVolume,
            OperatorOperation::RetireVolume,
            OperatorOperation::RecoverVolume,
            OperatorOperation::RecoverVolume,
        ]
    );
    for event in &events {
        assert_eq!(event.principal(), OPERATOR);
        assert_eq!(event.tenant(), "tenant-a");
        assert_eq!(event.workspace(), "workspace-a");
        assert_eq!(event.resource_uid(), Some(uid.as_str()));
        assert_eq!(event.sandbox_id(), None);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn destruction_is_confirmed_only_once_the_key_is_purged() {
    let fixture = fixture().await;
    let (_claim, uid) = used_volume(&fixture, WORKLOAD_A, "sbx-1").await;
    let request = || body("tenant-a", "workspace-a", &uid);

    let not_retired = command(&fixture, OPERATOR, "confirm-destroyed", request()).await;
    assert_eq!(refused(&not_retired), (409, "lease_conflict".to_owned()));
    reply(&command(&fixture, OPERATOR, "retire", request()).await);
    for (state, expected) in [
        (KeyDestructionState::Present, "present"),
        (KeyDestructionState::SoftDeleted, "soft_deleted"),
        (KeyDestructionState::Purged, "purged"),
    ] {
        fixture
            .volumes
            .keys
            .set_destruction("tenant-a", "workspace-a", state)
            .expect("key state");
        let confirmed = reply(&command(&fixture, OPERATOR, "confirm-destroyed", request()).await);
        assert_eq!(confirmed["key"], expected);
    }
    let decisions: Vec<_> = fixture
        .volumes
        .audit
        .events()
        .expect("volume audit")
        .iter()
        .map(tahiti_workspace::VolumeAuditEvent::decision)
        .collect();
    assert!(decisions.contains(&VolumeAuditDecision::DestructionConfirmed));

    // A purged key cannot protect the disk again.
    let recover = command(&fixture, OPERATOR, "recover", request()).await;
    assert_eq!(refused(&recover), (500, "internal".to_owned()));
}

#[tokio::test(flavor = "multi_thread")]
async fn no_operator_reaches_another_tenant_or_an_attached_volume() {
    let fixture = fixture().await;
    let (_claim, uid_b) = used_volume(&fixture, WORKLOAD_B, "sbx-b").await;

    let foreign = command(
        &fixture,
        OPERATOR,
        "retire",
        body("tenant-b", "workspace-b", &uid_b),
    )
    .await;
    assert_eq!(refused(&foreign), (403, "forbidden".to_owned()));
    assert_eq!(
        fixture
            .service
            .operator_audit
            .events()
            .expect("audit")
            .len(),
        0
    );
    // Tenant B's UID named under tenant A's workspace matches nothing.
    let renamed = command(
        &fixture,
        OPERATOR,
        "retire",
        body("tenant-a", "workspace-a", &uid_b),
    )
    .await;
    assert_eq!(refused(&renamed), (409, "lease_conflict".to_owned()));

    // A live sandbox holds its workspace's volume.
    let claim = fixture
        .service
        .client(WORKLOAD_A)
        .create_sandbox(&key("live"), &spec("live", &[]))
        .await
        .expect("create");
    let mounted = fixture
        .service
        .backend
        .mounted(&claim.lease_id)
        .expect("mounted");
    let uid = fixture.volumes.uid(&mounted);
    let live = command(
        &fixture,
        OPERATOR,
        "retire",
        body("tenant-a", "workspace-a", &uid),
    )
    .await;
    assert_eq!(refused(&live), (409, "lease_conflict".to_owned()));

    // Tenant B's volume is untouched and mounts again.
    fixture
        .service
        .client(WORKLOAD_B)
        .create_sandbox(&key("sbx-b2"), &spec("sbx-b2", &[]))
        .await
        .expect("tenant B's volume still mounts");
}

#[tokio::test(flavor = "multi_thread")]
async fn volume_commands_need_an_operator_a_closed_request_and_volumes() {
    use tahiti_workspace::WorkspaceVolumeBackend as _;

    let fixture = fixture().await;
    let (claim, uid) = used_volume(&fixture, WORKLOAD_A, "sbx-1").await;
    let workload = command(
        &fixture,
        WORKLOAD_A,
        "retire",
        body("tenant-a", "workspace-a", &uid),
    )
    .await;
    assert_eq!(refused(&workload), (403, "forbidden".to_owned()));

    let mut unknown: Value =
        serde_json::from_slice(&body("tenant-a", "workspace-a", &uid)).expect("json");
    unknown["force"] = json!(true);
    for document in [
        unknown,
        json!({"version": ProtocolVersion::current(), "tenant": "tenant-a", "workspace": "workspace-a"}),
        json!({"version": ProtocolVersion::current(), "tenant": "tenant-a", "workspace": "workspace-a", "resource_uid": "uid with space"}),
        json!({"version": ProtocolVersion::current(), "tenant": "Tenant/A", "workspace": "workspace-a", "resource_uid": uid}),
    ] {
        let raw = command(
            &fixture,
            OPERATOR,
            "retire",
            serde_json::to_vec(&document).expect("body"),
        )
        .await;
        assert_eq!(refused(&raw), (400, "invalid_request".to_owned()));
    }
    let unknown_command = command(
        &fixture,
        OPERATOR,
        "delete",
        body("tenant-a", "workspace-a", &uid),
    )
    .await;
    assert_eq!(unknown_command.status, 404);

    // Without durable operator audit, nothing changes.
    fixture.service.operator_audit.fail();
    let unaudited = command(
        &fixture,
        OPERATOR,
        "retire",
        body("tenant-a", "workspace-a", &uid),
    )
    .await;
    assert_eq!(refused(&unaudited), (500, "internal".to_owned()));
    fixture.service.operator_audit.recover();
    let resource = fixture
        .volumes
        .backend
        .resource(&claim.replace("tahiti-ws-", "vol_"))
        .expect("the volume still exists");
    assert!(!resource.retired(), "nothing changed without audit");

    // A service without workspace volumes has none to retire.
    let bare = TestService::start().await;
    let leaf = bare.pki.workload(&[OPERATOR]);
    let raw = bare
        .raw_with(
            &leaf,
            "POST",
            "/v1/operator/volumes/retire",
            &HEADERS,
            body("tenant-a", "workspace-a", &uid),
        )
        .await;
    assert_eq!(refused(&raw), (500, "internal".to_owned()));
}
