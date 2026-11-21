//! `AzureDiskVolumeBackend` on AKS: run inside the cluster, as the control
//! plane runs, with its service account's Kubernetes access and its key
//! reference resolved through AKS workload identity and Key Vault.
//!
//! Ignored by default. Run it with `--ignored` in a pod whose service
//! account is federated with an identity that may read the key, with these
//! variables besides workload identity's own:
//! - `TAHITI_LIVE_ROOTS`: a PEM bundle of public roots;
//! - `TAHITI_LIVE_KEY_CATALOG`: the `KeyCatalog` binding both workspaces to
//!   the key;
//! - `TAHITI_LIVE_DISK_CATALOG`: the `DiskCatalog` mapping the key to its
//!   storage class and Disk Encryption Set;
//! - `TAHITI_LIVE_RECORD_KEY`: the record key file;
//! - `TAHITI_LIVE_TENANT`, `TAHITI_LIVE_WORKSPACE`, and
//!   `TAHITI_LIVE_OTHER_WORKSPACE`: the workspaces the key catalog binds.
//!
//! It writes known files through an attached claim, checks that a detached
//! checksum job on the real disk reports exactly their digest, restores the
//! disk onto replacement compute, and checks that a relabelled claim never
//! attaches. The service account also needs `create`, `get`, and `delete`
//! on pods, for the writer pod only.

use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use k8s_openapi::api::core::v1::{PersistentVolume, PersistentVolumeClaim, Pod};
use kube::{
    Api,
    api::{DeleteParams, Patch, PatchParams, PostParams},
};
use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use serde_json::json;
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_azure::{
    KEY_VAULT_SCOPE, KeyCatalog, KeyVaultClient, KeyVaultKeyProvider, WorkloadIdentity,
    WorkloadIdentityConfig,
};
use tahiti_azure_disk::{
    AzureDiskConfig, AzureDiskVolumeBackend, DEFAULT_READER_IMAGE, DiskCatalog, RecordKey,
    testing::{Entry, Tree},
};
use tahiti_driver::CancellationToken;
use tahiti_manager::SystemClock;
use tahiti_workspace::{
    MemoryVolumeAuditSink, SnapshotIntegrityKey, SnapshotManifestManager, SnapshotManifestRequest,
    VolumeErrorCode, WorkspaceVolumeBackend, WorkspaceVolumeManager,
};

const IMAGE_DIGEST: &str =
    "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_missing| panic!("{name} is required"))
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(env(name)).unwrap_or_else(|_error| panic!("{name} is readable"))
}

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("ms")
}

fn owner(workspace: &str) -> AuthorizationContext {
    IdentityBinding::new(
        &format!("spiffe://tahiti.live/workload/{workspace}"),
        &env("TAHITI_LIVE_TENANT"),
        workspace,
        "run-live",
    )
    .expect("identity")
    .bind_verified_credential(now_ms() + 3_600_000)
    .expect("credential")
}

/// A provider resolving through AKS workload identity and Key Vault.
fn key_provider(roots: &[CertificateDer<'static>]) -> KeyVaultKeyProvider {
    let catalog = KeyCatalog::from_json(&read("TAHITI_LIVE_KEY_CATALOG")).expect("key catalog");
    let identity = WorkloadIdentity::new(
        &WorkloadIdentityConfig::from_env().expect("workload identity environment"),
        KEY_VAULT_SCOPE,
        roots,
    )
    .expect("workload identity");
    let vault = KeyVaultClient::new(catalog.vault(), roots, Arc::new(identity)).expect("vault");
    KeyVaultKeyProvider::new(vault, catalog).expect("key provider")
}

/// The files the writer pod creates, as the reader must see them.
fn written() -> Tree {
    let mut tree = Tree::formatted();
    tree.write(
        "notes.txt",
        b"persistent workspace on an encrypted Azure disk\n",
    );
    tree.write("src/main.rs", b"fn main() {}\n");
    tree.write("with space\tand tab", b"x y\tz");
    tree.put(
        "./private",
        Entry::File(b"secret".to_vec()),
        0o600,
        65_532,
        65_532,
    );
    tree.put(
        "./src/link",
        Entry::Link("../notes.txt".to_owned()),
        0o777,
        65_532,
        65_532,
    );
    tree
}

fn run<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

/// Runs a pod that builds `tree` on the claim, waits for it to finish, and
/// deletes it, so the disk is free again.
fn write_through_pod(namespace: &str, claim: &str, tree: &Tree) {
    run(async {
        let client = kube::Client::try_default().await.expect("client");
        let pods: Api<Pod> = Api::namespaced(client, namespace);
        let pod: Pod = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "tahiti-live-writer"},
            "spec": {
                "restartPolicy": "Never",
                "automountServiceAccountToken": false,
                "containers": [{
                    "name": "writer",
                    "image": DEFAULT_READER_IMAGE,
                    "command": ["/bin/sh", "-c", tree.setup_script()],
                    "volumeMounts": [{"name": "workspace", "mountPath": "/volume"}],
                }],
                "volumes": [{"name": "workspace", "persistentVolumeClaim": {"claimName": claim}}],
            },
        }))
        .expect("pod");
        pods.create(&PostParams::default(), &pod)
            .await
            .expect("writer created");
        let deadline = Instant::now() + Duration::from_secs(600);
        loop {
            let phase = pods
                .get("tahiti-live-writer")
                .await
                .expect("writer")
                .status
                .and_then(|status| status.phase);
            match phase.as_deref() {
                Some("Succeeded") => break,
                Some("Failed") => panic!("the writer failed"),
                _ if Instant::now() > deadline => panic!("the writer never finished"),
                _ => tokio::time::sleep(Duration::from_secs(2)).await,
            }
        }
        pods.delete("tahiti-live-writer", &DeleteParams::default())
            .await
            .expect("writer deleted");
        while pods
            .get_opt("tahiti-live-writer")
            .await
            .expect("lookup")
            .is_some()
        {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
}

/// The bound volume's CSI driver, disk, and Disk Encryption Set attribute.
fn bound_volume(namespace: &str, claim: &str) -> (String, String, Option<String>) {
    run(async {
        let client = kube::Client::try_default().await.expect("client");
        let claims: Api<PersistentVolumeClaim> = Api::namespaced(client.clone(), namespace);
        let name = claims
            .get(claim)
            .await
            .expect("claim")
            .spec
            .and_then(|spec| spec.volume_name)
            .expect("bound");
        let volume = Api::<PersistentVolume>::all(client)
            .get(&name)
            .await
            .expect("volume");
        let csi = volume.spec.and_then(|spec| spec.csi).expect("csi volume");
        let set = csi.volume_attributes.as_ref().and_then(|attributes| {
            attributes
                .iter()
                .find(|(key, _value)| key.eq_ignore_ascii_case("diskEncryptionSetID"))
                .map(|(_key, value)| value.clone())
        });
        (csi.driver, csi.volume_handle, set)
    })
}

#[test]
#[ignore = "needs an AKS cluster with Azure Disk CSI, a Disk Encryption Set, and workload identity; see the module documentation"]
fn a_workspace_disk_round_trips_on_aks() {
    let roots: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(env("TAHITI_LIVE_ROOTS"))
            .expect("roots")
            .map(|root| root.expect("root"))
            .collect();
    let keys = key_provider(&roots);

    let disks = DiskCatalog::from_json(&read("TAHITI_LIVE_DISK_CATALOG")).expect("disk catalog");
    let namespace = disks.namespace().to_owned();
    let config = AzureDiskConfig::new(
        disks,
        RecordKey::new(&read("TAHITI_LIVE_RECORD_KEY")).expect("record key"),
    )
    .with_checksum_timeout(Duration::from_secs(600))
    .expect("timeout");
    let backend =
        AzureDiskVolumeBackend::new(config, kube::Client::try_default()).expect("backend");
    let audit = Arc::new(MemoryVolumeAuditSink::new());
    let volumes = WorkspaceVolumeManager::new(backend.clone(), keys, SystemClock, audit.clone());
    let cancellation = CancellationToken::new();
    let workspace = env("TAHITI_LIVE_WORKSPACE");
    let authorization = owner(&workspace);

    let started = Instant::now();
    let target = volumes.claim(&authorization, &cancellation).expect("claim");
    let attachment = volumes
        .attach(&authorization, &target, "compute-writer", &cancellation)
        .expect("attach");
    println!(
        "claimed and attached through workload identity and Key Vault in {:?}",
        started.elapsed()
    );
    let claim = format!(
        "tahiti-ws-{}",
        target.volume_id().trim_start_matches("vol_")
    );
    let tree = written();
    let started = Instant::now();
    write_through_pod(&namespace, &claim, &tree);
    println!(
        "writer pod provisioned, attached, and wrote the disk in {:?}",
        started.elapsed()
    );
    let (driver, disk, set) = bound_volume(&namespace, &claim);
    println!(
        "bound volume: driver {driver}, disk {disk}, diskEncryptionSetID present: {}",
        set.is_some()
    );
    assert!(
        backend
            .inspect(target.volume_id())
            .expect("record")
            .encrypted_at_rest(),
        "the live claim, storage class, and volume verify as encrypted"
    );
    volumes
        .detach(&authorization, &attachment, &cancellation)
        .expect("detach");

    let snapshots = SnapshotManifestManager::new(
        backend.clone(),
        key_provider(&roots),
        SystemClock,
        audit,
        SnapshotIntegrityKey::new(1, [9; 32]).expect("integrity key"),
    );
    let request = SnapshotManifestRequest::new(IMAGE_DIGEST, "policy-live.1").expect("request");
    let started = Instant::now();
    let manifest = snapshots
        .create(&authorization, &target, &request, &cancellation)
        .expect("manifest");
    println!(
        "detached checksum job read the disk in {:?}: {}",
        started.elapsed(),
        manifest.content_checksum()
    );
    assert_eq!(
        manifest.content_checksum(),
        tree.checksum(),
        "the reader on the real disk reports the written tree's digest"
    );
    let bytes = manifest.to_bytes().expect("manifest bytes");
    let started = Instant::now();
    let restored = snapshots
        .restore(
            &authorization,
            &bytes,
            &request,
            "compute-restored",
            &cancellation,
        )
        .expect("restore");
    println!(
        "restored onto replacement compute in {:?}",
        started.elapsed()
    );
    assert_eq!(restored.compute_id(), "compute-restored");
    volumes
        .detach(&authorization, &restored, &cancellation)
        .expect("detach the restored compute");

    relabelled_claim_never_attaches(&volumes, &namespace);
}

type Volumes = WorkspaceVolumeManager<AzureDiskVolumeBackend, KeyVaultKeyProvider, SystemClock>;

/// A relabelled claim never attaches, and its disk is never read.
fn relabelled_claim_never_attaches(volumes: &Volumes, namespace: &str) {
    let cancellation = CancellationToken::new();
    // A relabelled claim never attaches, and its disk is never read.
    let other = env("TAHITI_LIVE_OTHER_WORKSPACE");
    let other_owner = owner(&other);
    let other_target = volumes
        .claim(&other_owner, &cancellation)
        .expect("other claim");
    let other_claim = format!(
        "tahiti-ws-{}",
        other_target.volume_id().trim_start_matches("vol_")
    );
    run(async {
        let client = kube::Client::try_default().await.expect("client");
        let claims: Api<PersistentVolumeClaim> = Api::namespaced(client, namespace);
        claims
            .patch(
                &other_claim,
                &PatchParams::default(),
                &Patch::Merge(json!({"metadata": {"annotations": {"tahiti.dev/owner-binding": "f".repeat(32)}}})),
            )
            .await
            .expect("relabel");
    });
    let error = volumes
        .attach(&other_owner, &other_target, "compute-other", &cancellation)
        .expect_err("relabelled");
    println!("relabelled claim: {:?}", error.code());
    assert_eq!(error.code(), VolumeErrorCode::Integrity);
}
