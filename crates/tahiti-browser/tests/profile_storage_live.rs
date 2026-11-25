//! DG-03 on the production runtime (#108, ADR-032): the Phase 6 browser
//! overhead benchmark with the profile on an encrypted per-workspace volume
//! or on an ephemeral tmpfs, inside a Kata VM (ADR-005).
//!
//! `scripts/benchmark-profile-storage.sh` runs the ignored tests in a pod and
//! passes what the Kubernetes API attests about that pod in
//! `TAHITI_PROFILE_ATTESTATION`. Each test refuses to run, rather than
//! measure something else, unless the attestation names Kata and the
//! production storage class and the guest's own view agrees: its kernel is
//! not the node's, and the profile root is its own mount of the attested
//! kind. The other environment variables are:
//! - `TAHITI_PROFILE_ROOT`: the profile mount, absolute and canonical;
//! - `TAHITI_CHROMIUM` and `TAHITI_REQUIRE_CHROMIUM=1`;
//! - `TAHITI_BENCH_RUNS`, as in the Phase 6 gate;
//! - for the retention test, `TAHITI_RETENTION_PHASE` (`sign-in` or `check`)
//!   and `TAHITI_SITE_KEY`, 64 hex digits shared by every pod of one run.

mod support;

use std::{
    fmt, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use serde::Deserialize;
use tokio::runtime::Runtime;

use support::{
    ProfileRoot, chromium,
    overhead::{self, sign_in, signed_in},
};

/// The production `RuntimeClass` and handler (ADR-005).
const KATA: &str = "kata-qemu";
/// The production storage class's CSI provisioner: Azure Disk.
const PRODUCTION_PROVISIONER: &str = "disk.csi.azure.com";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Storage {
    /// A per-workspace volume on the production storage class.
    EncryptedVolume,
    /// A memory-backed `emptyDir`, gone when the pod ends.
    Tmpfs,
}

/// What the Kubernetes API says about the benchmark's pod.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attestation {
    runtime_class: String,
    handler: String,
    node_kernel: String,
    storage: Storage,
    #[serde(default)]
    storage_class: Option<StorageClass>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StorageClass {
    name: String,
    provisioner: String,
    customer_managed_key: bool,
}

/// Why the benchmark refused to run.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Unattested,
    NotKata,
    SharedKernel,
    NotProductionStorage,
    NotAMount,
    WrongFilesystem(String),
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unattested => "the pod's runtime and storage are not attested",
            Self::NotKata => "the runtime is not Kata; no fallback is permitted",
            Self::SharedKernel => "the guest shares the node's kernel, so it is not in a VM",
            Self::NotProductionStorage => {
                "the profile is not on the customer-key-encrypted production storage class"
            }
            Self::NotAMount => "the profile root is not its own mount",
            Self::WrongFilesystem(_) => "the profile root's filesystem is not the attested kind",
        })?;
        if let Self::WrongFilesystem(found) = self {
            write!(formatter, " ({found})")?;
        }
        Ok(())
    }
}

/// What the guest verified, for the result record.
#[derive(Debug, PartialEq, Eq)]
struct Verified {
    storage: Storage,
    storage_class: Option<String>,
    filesystem: String,
}

/// Decides whether the benchmark may run: never on another runtime or
/// storage, and never on a silent fallback such as the container's root
/// filesystem.
fn preflight(
    attestation: Option<&str>,
    root: &Path,
    mountinfo: &str,
    guest_kernel: &str,
) -> Result<Verified, Refusal> {
    let attestation: Attestation = attestation
        .and_then(|text| serde_json::from_str(text).ok())
        .ok_or(Refusal::Unattested)?;
    if attestation.runtime_class != KATA || attestation.handler != KATA {
        return Err(Refusal::NotKata);
    }
    let node_kernel = attestation.node_kernel.trim();
    if node_kernel.is_empty() || node_kernel == guest_kernel.trim() {
        return Err(Refusal::SharedKernel);
    }
    let storage_class = match (attestation.storage, &attestation.storage_class) {
        (Storage::EncryptedVolume, Some(class))
            if class.provisioner == PRODUCTION_PROVISIONER
                && class.customer_managed_key
                && !class.name.is_empty() =>
        {
            Some(class.name.clone())
        }
        (Storage::Tmpfs, None) => None,
        _other => return Err(Refusal::NotProductionStorage),
    };
    let filesystem = mount_filesystem(mountinfo, root).ok_or(Refusal::NotAMount)?;
    let memory_backed = matches!(filesystem.as_str(), "tmpfs" | "ramfs");
    let acceptable = match attestation.storage {
        Storage::Tmpfs => filesystem == "tmpfs",
        Storage::EncryptedVolume => !memory_backed && filesystem != "overlay",
    };
    if !acceptable {
        return Err(Refusal::WrongFilesystem(filesystem));
    }
    Ok(Verified {
        storage: attestation.storage,
        storage_class,
        filesystem,
    })
}

/// The filesystem type mounted exactly at `root`; the last of stacked mounts.
fn mount_filesystem(mountinfo: &str, root: &Path) -> Option<String> {
    let root = root.to_str()?;
    mountinfo
        .lines()
        .filter_map(|line| {
            let (mount, filesystem) = line.split_once(" - ")?;
            let point = mount.split(' ').nth(4)?;
            (unescape(point) == root).then(|| filesystem.split(' ').next().map(str::to_owned))?
        })
        .next_back()
}

/// Mount points escape space, tab, newline, and backslash as octal.
fn unescape(field: &str) -> String {
    field
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Runs the preflight against this guest, or panics with the refusal.
fn verified_root() -> (PathBuf, Verified) {
    let root = std::env::var_os("TAHITI_PROFILE_ROOT").map(PathBuf::from);
    let root = root
        .filter(|root| root.is_absolute() && root.canonicalize().is_ok_and(|real| real == *root))
        .unwrap_or_else(|| panic!("refused: {}", Refusal::NotAMount));
    let verified = preflight(
        std::env::var("TAHITI_PROFILE_ATTESTATION").ok().as_deref(),
        &root,
        &fs::read_to_string("/proc/self/mountinfo").unwrap_or_default(),
        &fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default(),
    )
    .unwrap_or_else(|refusal| panic!("refused: {refusal}"));
    println!(
        "phase6-overhead metric=profile_storage storage={} storage_class={} filesystem={}",
        match verified.storage {
            Storage::EncryptedVolume => "encrypted-volume",
            Storage::Tmpfs => "tmpfs",
        },
        verified.storage_class.as_deref().unwrap_or("none"),
        verified.filesystem
    );
    (root, verified)
}

/// A new owner-only directory under the profile root.
fn fresh_directory(root: &Path, name: &str) -> PathBuf {
    let path = root.join(name);
    fs::create_dir(&path).unwrap_or_else(|_error| panic!("{name} must not exist yet"));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("mode");
    path
}

#[test]
#[ignore = "runs in a Kata pod from scripts/benchmark-profile-storage.sh"]
fn profile_storage_overhead_is_measured_on_kata() {
    let executable = chromium().expect("TAHITI_CHROMIUM");
    let (root, _verified) = verified_root();
    let bench = fresh_directory(&root, "bench");
    let live = fresh_directory(&root, "live");
    overhead::measure(
        &executable,
        &bench,
        ProfileRoot::Retained(live),
        overhead::bench_runs(),
    )
    .assert_bounded();
}

#[test]
#[ignore = "runs in Kata pods from scripts/benchmark-profile-storage.sh"]
fn login_is_retained_across_restarts_on_the_encrypted_volume() {
    let executable = chromium().expect("TAHITI_CHROMIUM");
    let (root, verified) = verified_root();
    assert_eq!(
        verified.storage,
        Storage::EncryptedVolume,
        "login retention across restarts is measured on the encrypted volume"
    );
    let key = site_key(&std::env::var("TAHITI_SITE_KEY").unwrap_or_default())
        .expect("TAHITI_SITE_KEY must be 64 hex digits");
    let phase = std::env::var("TAHITI_RETENTION_PHASE").unwrap_or_default();
    let profiles = match phase.as_str() {
        "sign-in" => fresh_directory(&root, "retention"),
        "check" => root.join("retention"),
        _other => panic!("TAHITI_RETENTION_PHASE must be sign-in or check"),
    };
    let runtime = Runtime::new().expect("runtime");
    let (_site, live) = overhead::start_live_on(
        &runtime,
        executable,
        ProfileRoot::Retained(profiles),
        Some(key),
    );
    if phase == "sign-in" {
        sign_in(&live);
        assert!(signed_in(&live.snapshot()), "the first pod signed in");
        println!("phase6-overhead metric=restart_sign_in signed_in=1");
        return;
    }
    live.navigate("https://forms.example.com/account")
        .expect("account");
    let retained = signed_in(&live.snapshot());
    println!(
        "phase6-overhead metric=restart_login_retention retained={}",
        u8::from(retained)
    );
    assert!(retained, "the login survived the restart");
}

fn site_key(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut key = [0_u8; 32];
    for (slot, pair) in key.iter_mut().zip(bytes.chunks(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(key)
}

const NODE_KERNEL: &str = "6.8.0-1073-azure";
const GUEST_KERNEL: &str = "6.18.56";
const MOUNTS: &str = "\
1043 1030 0:110 / / rw,relatime - virtiofs kataShared rw
1044 1043 0:112 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
1050 1043 0:110 /pvc /profile rw,relatime - virtiofs kataShared rw
1051 1043 0:120 / /tmpfs\\040profile rw,nosuid,nodev - tmpfs tmpfs rw,size=1048576k
1052 1043 0:110 /scratch /scratch rw,relatime - virtiofs kataShared rw
";

fn volume(class: &str, provisioner: &str, customer_key: bool) -> String {
    serde_json::json!({
        "runtime_class": KATA,
        "handler": KATA,
        "node_kernel": NODE_KERNEL,
        "storage": "encrypted-volume",
        "storage_class": {
            "name": class,
            "provisioner": provisioner,
            "customer_managed_key": customer_key,
        },
    })
    .to_string()
}

fn tmpfs() -> String {
    serde_json::json!({
        "runtime_class": KATA,
        "handler": KATA,
        "node_kernel": NODE_KERNEL,
        "storage": "tmpfs",
    })
    .to_string()
}

fn check(attestation: &str, root: &str) -> Result<Verified, Refusal> {
    preflight(Some(attestation), Path::new(root), MOUNTS, GUEST_KERNEL)
}

#[test]
fn the_benchmark_runs_only_on_kata_with_the_attested_storage() {
    assert_eq!(
        check(
            &volume("tahiti-profile", PRODUCTION_PROVISIONER, true),
            "/profile"
        ),
        Ok(Verified {
            storage: Storage::EncryptedVolume,
            storage_class: Some("tahiti-profile".to_owned()),
            filesystem: "virtiofs".to_owned(),
        })
    );
    assert_eq!(
        check(&tmpfs(), "/tmpfs profile"),
        Ok(Verified {
            storage: Storage::Tmpfs,
            storage_class: None,
            filesystem: "tmpfs".to_owned(),
        })
    );
}

#[test]
fn the_benchmark_refuses_any_runtime_but_kata() {
    let attested = volume("tahiti-profile", PRODUCTION_PROVISIONER, true);
    for (class, handler) in [
        ("kata-qemu", "runc"),
        ("kata-qemu", "runsc"),
        ("gvisor", "runsc"),
        ("runc", "runc"),
        ("", ""),
    ] {
        let mut document: serde_json::Value = serde_json::from_str(&attested).expect("json");
        document["runtime_class"] = class.into();
        document["handler"] = handler.into();
        assert_eq!(
            check(&document.to_string(), "/profile"),
            Err(Refusal::NotKata),
            "{class}/{handler}"
        );
    }
    // A runc container shares the node's kernel, whatever the API claims.
    assert_eq!(
        preflight(Some(&attested), Path::new("/profile"), MOUNTS, NODE_KERNEL),
        Err(Refusal::SharedKernel)
    );
    let mut unknown: serde_json::Value = serde_json::from_str(&attested).expect("json");
    unknown["node_kernel"] = "".into();
    assert_eq!(
        check(&unknown.to_string(), "/profile"),
        Err(Refusal::SharedKernel)
    );
}

#[test]
fn the_benchmark_refuses_any_storage_but_the_production_class() {
    for attestation in [
        volume("tahiti-profile", PRODUCTION_PROVISIONER, false),
        volume("tahiti-profile", "file.csi.azure.com", true),
        volume("", PRODUCTION_PROVISIONER, true),
        serde_json::json!({
            "runtime_class": KATA, "handler": KATA, "node_kernel": NODE_KERNEL,
            "storage": "encrypted-volume",
        })
        .to_string(),
        serde_json::json!({
            "runtime_class": KATA, "handler": KATA, "node_kernel": NODE_KERNEL,
            "storage": "tmpfs",
            "storage_class": {"name": "c", "provisioner": PRODUCTION_PROVISIONER, "customer_managed_key": true},
        })
        .to_string(),
    ] {
        assert_eq!(
            check(&attestation, "/profile"),
            Err(Refusal::NotProductionStorage),
            "{attestation}"
        );
    }
}

#[test]
fn the_benchmark_never_falls_back_to_another_filesystem() {
    let attested = volume("tahiti-profile", PRODUCTION_PROVISIONER, true);
    // The profile root is the container's root filesystem, not a mount.
    assert_eq!(check(&attested, "/profile/store"), Err(Refusal::NotAMount));
    assert_eq!(check(&tmpfs(), "/missing"), Err(Refusal::NotAMount));
    // A volume that is really memory, and tmpfs that is really disk.
    assert_eq!(
        check(&attested, "/tmpfs profile"),
        Err(Refusal::WrongFilesystem("tmpfs".to_owned()))
    );
    assert_eq!(
        check(&tmpfs(), "/scratch"),
        Err(Refusal::WrongFilesystem("virtiofs".to_owned()))
    );
    let overlay = "1 0 0:1 / /profile rw - overlay overlay rw\n";
    assert_eq!(
        preflight(
            Some(&attested),
            Path::new("/profile"),
            overlay,
            GUEST_KERNEL
        ),
        Err(Refusal::WrongFilesystem("overlay".to_owned()))
    );
}

#[test]
fn the_benchmark_refuses_a_missing_or_malformed_attestation() {
    for attestation in [
        None,
        Some(""),
        Some("{}"),
        Some("not json"),
        Some(
            r#"{"runtime_class":"kata-qemu","handler":"kata-qemu","node_kernel":"k","storage":"disk"}"#,
        ),
    ] {
        assert_eq!(
            preflight(attestation, Path::new("/profile"), MOUNTS, GUEST_KERNEL)
                .map(|verified| verified.storage),
            Err(Refusal::Unattested),
            "{attestation:?}"
        );
    }
    let mut extra: serde_json::Value = serde_json::from_str(&tmpfs()).expect("json");
    extra["fallback"] = true.into();
    assert_eq!(
        check(&extra.to_string(), "/tmpfs profile"),
        Err(Refusal::Unattested)
    );
}

#[test]
fn the_site_key_is_exactly_32_bytes_of_hex() {
    assert_eq!(site_key(&"0f".repeat(32)), Some([0x0f; 32]));
    for bad in ["", "0f", &"0g".repeat(32), &"0f".repeat(33)] {
        assert_eq!(site_key(bad), None, "{bad}");
    }
}
