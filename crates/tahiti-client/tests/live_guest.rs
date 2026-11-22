//! Phase 2 exec and file conformance, through the deployed service, against
//! the guest helper in a Kata sandbox (#79, ADR-058).
//!
//! Ignored by default. Run it with `--ignored` and these variables:
//! - `TAHITI_LIVE_URL`, `TAHITI_LIVE_ROOT`, and `TAHITI_LIVE_A_{CERT,KEY}`,
//!   as for `live_service.rs`;
//! - `TAHITI_LIVE_GUEST_IMAGE`: the digest-pinned
//!   `deploy/images/guest-conformance` image;
//! - `TAHITI_LIVE_RUN`: a lowercase suffix that makes this run's keys and
//!   sandbox IDs unique;
//! - `TAHITI_LIVE_OUTSIDER_NODE`: a node that runs the service but is not a
//!   sandbox node, where a pod outside the service tries the guest port;
//! - `KUBECONFIG`: a kubeconfig for the cluster, which the test uses only to
//!   observe the sandbox pod, its bundle Secret, and that outsider pod.
//!
//! Exec output is not returned (ADR-009), so every command writes what it
//! saw into the workspace, and the test reads it back through the guest.

use std::{process::Command, time::Duration};

use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use tahiti_client::{Client, ClientError, ClientErrorKind, ClientIdentity, IdempotencyKey};
use tahiti_protocol::{
    DirectoryCreateRequest, ErrorCode, ExecRequest, FileKind, FileListRequest, FileReadRequest,
    FileWriteRequest, LeaseRenewRequest, MAX_READ_BYTES, ProtocolVersion, SandboxClaim,
    SandboxSpec, SandboxState,
};

const NAMESPACE: &str = "tahiti-sandboxes";
const EXEC: &str = "process.exec";
const READ: &str = "fs.read";
const WRITE: &str = "fs.write";
const GUEST_PORT: u16 = 7443;
/// A shell prologue: commands run with an empty environment.
const PATH: &str = "PATH=/usr/bin:/bin; export PATH; ";
const BUSYBOX: &str = "docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_missing| panic!("{name} is required"))
}

fn client() -> Client {
    let chain = CertificateDer::pem_file_iter(env("TAHITI_LIVE_A_CERT"))
        .expect("certificate file")
        .collect::<Result<Vec<_>, _>>()
        .expect("certificates");
    let key = PrivateKeyDer::from_pem_file(env("TAHITI_LIVE_A_KEY")).expect("key");
    let root = CertificateDer::from_pem_file(env("TAHITI_LIVE_ROOT")).expect("root");
    Client::new(
        &env("TAHITI_LIVE_URL"),
        &[root],
        Some(ClientIdentity::new(chain, key)),
    )
    .expect("client")
    .with_timeout(Duration::from_secs(60))
}

fn scopes(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn kubectl(args: &[&str]) -> String {
    let output = Command::new("kubectl")
        .args(args)
        .output()
        .expect("kubectl runs");
    assert!(
        output.status.success(),
        "kubectl {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn refused(error: &ClientError) -> (u16, ErrorCode) {
    assert_eq!(error.kind(), ClientErrorKind::Server, "{error:?}");
    (error.status().expect("status"), error.code().expect("code"))
}

fn hex_sha256(content: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(content)
        .iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            let _written = write!(text, "{byte:02x}");
            text
        })
}

fn report(step: &str, detail: &str) {
    println!("{}", serde_json::json!({"step": step, "detail": detail}));
}

/// One sandbox, through one lease, with every data-plane scope.
struct Guest {
    client: Client,
    sandbox: String,
    lease: String,
}

impl Guest {
    async fn exec(&self, argv: &[&str], timeout_ms: u32) {
        self.client
            .exec(
                &self.lease,
                &ExecRequest {
                    version: ProtocolVersion::current(),
                    sandbox_id: self.sandbox.clone(),
                    argv: argv.iter().map(|part| (*part).to_owned()).collect(),
                    cwd: None,
                    timeout_ms,
                    scopes: scopes(&[EXEC]),
                },
            )
            .await
            .expect("exec accepted");
    }

    /// Runs `script` under `/bin/sh -c`.
    async fn shell(&self, script: &str, timeout_ms: u32) {
        self.exec(&["/bin/sh", "-c", &format!("{PATH}{script}")], timeout_ms)
            .await;
    }

    async fn read(&self, path: &str) -> Result<Vec<u8>, ClientError> {
        self.client
            .read_file(
                &self.lease,
                &FileReadRequest {
                    version: ProtocolVersion::current(),
                    sandbox_id: self.sandbox.clone(),
                    path: path.to_owned(),
                    offset: 0,
                    max_bytes: MAX_READ_BYTES,
                    scopes: scopes(&[READ]),
                },
            )
            .await
            .map(|result| result.decoded_data().expect("decoded"))
    }

    /// Polls for a file a command writes when it finishes.
    async fn wait_for(&self, path: &str) -> String {
        for _attempt in 0..120 {
            match self.read(path).await {
                Ok(bytes) => return String::from_utf8_lossy(&bytes).into_owned(),
                Err(error) if refused(&error) == (400, ErrorCode::InvalidRequest) => {}
                Err(error) => panic!("reading {path}: {error:?}"),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        panic!("{path} never appeared");
    }

    /// The entry names in `path`, or in the workspace root when it is empty.
    async fn names(&self, path: &str) -> Vec<String> {
        self.client
            .list_files(
                &self.lease,
                &FileListRequest {
                    version: ProtocolVersion::current(),
                    sandbox_id: self.sandbox.clone(),
                    path: (!path.is_empty()).then(|| path.to_owned()),
                    scopes: scopes(&[READ]),
                },
            )
            .await
            .expect("list")
            .entries
            .into_iter()
            .map(|entry| entry.name)
            .collect()
    }
}

/// Replays the create until the sandbox is ready.
async fn ready(client: &Client, key: &IdempotencyKey, spec: &SandboxSpec) -> SandboxClaim {
    let mut claim = client.create_sandbox(key, spec).await.expect("create");
    for _attempt in 0..300 {
        if claim.state != SandboxState::Pending {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        claim = client.create_sandbox(key, spec).await.expect("replay");
    }
    assert_eq!(claim.state, SandboxState::Ready);
    claim
}

fn sandbox_pod(sandbox: &str) -> Value {
    let pods: Value = serde_json::from_str(&kubectl(&[
        "-n",
        NAMESPACE,
        "get",
        "pods",
        "-l",
        &format!("tahiti.dev/sandbox={sandbox}"),
        "-o",
        "json",
    ]))
    .expect("pod list");
    pods["items"][0].clone()
}

fn bundle_secrets(lease: &str) -> Vec<Value> {
    let secrets: Value = serde_json::from_str(&kubectl(&[
        "-n",
        NAMESPACE,
        "get",
        "secrets",
        "-l",
        &format!("tahiti.dev/lease={lease}"),
        "-o",
        "json",
    ]))
    .expect("secret list");
    secrets["items"].as_array().cloned().unwrap_or_default()
}

/// Runs a pod outside the service on `node`. As a control it opens the
/// service's own port at `manager`, which the service's policy admits from
/// anywhere, then tries the guest port at `address`. Returns what it printed.
async fn outsider(run: &str, node: &str, manager: &str, address: &str) -> String {
    let name = format!("guest-outsider-{run}");
    let overrides = serde_json::json!({"spec": {
        "nodeName": node,
        "restartPolicy": "Never",
        "containers": [{
            "name": "probe",
            "image": BUSYBOX,
            "command": ["sh", "-c", format!(
                "nc -z -w 5 {manager} 8443 && echo control-reached || echo control-denied; \
                 nc -z -w 5 {address} {GUEST_PORT} && echo reached || echo denied"
            )],
            "securityContext": {"runAsNonRoot": true, "runAsUser": 65534, "allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}},
        }],
    }});
    kubectl(&[
        "-n",
        "default",
        "run",
        &name,
        "--image",
        BUSYBOX,
        "--restart=Never",
        "--overrides",
        &overrides.to_string(),
    ]);
    for _attempt in 0..90 {
        let phase = kubectl(&[
            "-n",
            "default",
            "get",
            "pod",
            &name,
            "-o",
            "jsonpath={.status.phase}",
        ]);
        if phase == "Succeeded" || phase == "Failed" {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let logs = kubectl(&["-n", "default", "logs", &name]);
    kubectl(&["-n", "default", "delete", "pod", &name, "--wait=false"]);
    logs.trim().to_owned()
}

#[tokio::test]
#[ignore = "needs a deployed tahiti service with guest delivery on Kata; see the module documentation"]
#[allow(clippy::too_many_lines)] // one ordered conformance run against one sandbox
async fn the_guest_helper_passes_phase_two_conformance_in_kata() {
    let run = env("TAHITI_LIVE_RUN");
    let sandbox = format!("guest-{run}");
    let key = IdempotencyKey::new(&format!("guest-{run}")).expect("key");
    let spec = SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox.clone(),
        image: env("TAHITI_LIVE_GUEST_IMAGE"),
        scopes: scopes(&[EXEC, READ, WRITE]),
    };
    let owner = client();
    let started = std::time::Instant::now();
    let claim = ready(&owner, &key, &spec).await;
    let pod = sandbox_pod(&sandbox);
    let pod_ip = pod["status"]["podIP"].as_str().expect("pod IP").to_owned();
    assert_eq!(pod["spec"]["runtimeClassName"], "kata-qemu");
    assert_eq!(
        pod["spec"]["containers"][0]["command"][0],
        "/usr/local/bin/tahiti-guest"
    );
    report(
        "ready",
        &format!(
            "{:?} on {} (kata-qemu), pod {pod_ip}",
            started.elapsed(),
            pod["spec"]["nodeName"].as_str().unwrap_or_default()
        ),
    );
    let guest = Guest {
        client: owner,
        sandbox: sandbox.clone(),
        lease: claim.lease_id.clone(),
    };

    // Health: the first file operation that reaches the guest.
    let mut healthy = false;
    for _attempt in 0..60 {
        match guest
            .client
            .list_files(
                &guest.lease,
                &FileListRequest {
                    version: ProtocolVersion::current(),
                    sandbox_id: sandbox.clone(),
                    path: None,
                    scopes: scopes(&[READ]),
                },
            )
            .await
        {
            Ok(_listing) => {
                healthy = true;
                break;
            }
            Err(error) if refused(&error) == (500, ErrorCode::Internal) => {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(error) => panic!("health: {error:?}"),
        }
    }
    assert!(healthy, "the guest never answered");
    report(
        "health",
        &format!("guest reachable {:?} after create", started.elapsed()),
    );

    // Files: a directory, a checksummed write, a read back, and a listing.
    // The workspace outlives sandboxes, so each attempt writes its results
    // into its own directory: no result file can be an earlier attempt's.
    let attempt = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis();
    let dir = format!("conformance-{run}-{attempt}");
    guest
        .client
        .create_directory(
            &guest.lease,
            &DirectoryCreateRequest {
                version: ProtocolVersion::current(),
                sandbox_id: sandbox.clone(),
                path: dir.clone(),
                parents: true,
                scopes: scopes(&[WRITE]),
            },
        )
        .await
        .expect("mkdir");
    let content = format!("written through the guest in run {run}\n");
    let sha256 = hex_sha256(content.as_bytes());
    let written = guest
        .client
        .write_file(
            &guest.lease,
            &FileWriteRequest {
                version: ProtocolVersion::current(),
                sandbox_id: sandbox.clone(),
                path: format!("{dir}/input.txt"),
                size: content.len() as u64,
                sha256: sha256.clone(),
                overwrite: false,
                scopes: scopes(&[WRITE]),
            },
            content.as_bytes(),
        )
        .await
        .expect("write");
    assert_eq!(written.sha256, sha256);
    assert_eq!(
        guest.read(&format!("{dir}/input.txt")).await.expect("read"),
        content.as_bytes()
    );
    assert!(guest.names(&dir).await.contains(&"input.txt".to_owned()));
    report(
        "files",
        &format!("mkdir, write sha256 {sha256}, read back, listed"),
    );

    // Exec: the command runs as the guest's user, in the workspace, and
    // reads what the file API wrote.
    guest
        .shell(
            &format!(
                "uname -r > {dir}/kernel.txt; stat -L -c '%u:%g %a' /run/tahiti/guest/bundle.json >> {dir}/kernel.txt; \
                 /usr/bin/id > {dir}/id.txt; pwd >> {dir}/id.txt; cat {dir}/input.txt >> {dir}/id.txt"
            ),
            30_000,
        )
        .await;
    let identity = guest.wait_for(&format!("{dir}/id.txt")).await;
    assert!(identity.starts_with("uid=65532 gid=65532"), "{identity}");
    assert!(identity.contains("/workspace\n"), "{identity}");
    assert!(identity.ends_with(&content), "{identity}");
    report("exec_id", identity.lines().next().unwrap_or_default());
    // The guest's own kernel, and its bundle as the kubelet and Kata deliver
    // it: owned by root, group-owned by the guest's group, read-only.
    let kernel = guest.wait_for(&format!("{dir}/kernel.txt")).await;
    let mut lines = kernel.lines();
    let guest_kernel = lines.next().unwrap_or_default().to_owned();
    let bundle = lines.next().unwrap_or_default().to_owned();
    assert_eq!(bundle, "0:65532 440", "{kernel}");
    let host_kernel = kubectl(&[
        "get",
        "node",
        pod["spec"]["nodeName"].as_str().expect("node"),
        "-o",
        "jsonpath={.status.nodeInfo.kernelVersion}",
    ]);
    assert_ne!(guest_kernel, host_kernel, "the guest runs its own kernel");
    report(
        "isolation",
        &format!("guest kernel {guest_kernel}, host kernel {host_kernel}; bundle {bundle}"),
    );

    // Shell injection: argv is passed as is, never through a shell.
    let literal = "a;touch pwned$(touch pwned2)`touch pwned3`";
    guest
        .exec(&["/usr/bin/touch", &format!("{dir}/{literal}")], 30_000)
        .await;
    let mut names = Vec::new();
    for _attempt in 0..30 {
        names = guest.names(&dir).await;
        if names.contains(&literal.to_owned()) {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(names.contains(&literal.to_owned()), "{names:?}");
    for pwned in ["pwned", "pwned2", "pwned3"] {
        assert!(
            !names.contains(&pwned.to_owned()),
            "{pwned} was created: {names:?}"
        );
    }
    let root = guest.names("").await;
    assert!(
        !root.iter().any(|name| name.starts_with("pwned")),
        "{root:?}"
    );
    report(
        "shell_injection",
        "the metacharacters stayed one literal file name",
    );

    // Cancellation: a command's whole process tree ends at its timeout,
    // including a detached, double-forked descendant.
    guest
        .shell(
            &format!("sleep 300 & (setsid sleep 301 &) ; echo started > {dir}/tree.txt; wait"),
            5_000,
        )
        .await;
    guest.wait_for(&format!("{dir}/tree.txt")).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    let processes = format!(
        "for p in /proc/[0-9]*; do tr '\\0' ' ' < $p/cmdline 2>/dev/null; echo; done > {dir}/procs.txt"
    );
    guest.shell(&processes, 30_000).await;
    let listing = guest.wait_for(&format!("{dir}/procs.txt")).await;
    assert!(
        !listing.contains("sleep 300") && !listing.contains("sleep 301"),
        "{listing}"
    );
    report(
        "cancellation",
        "the timed-out tree, detached sleep included, is gone",
    );

    // Fork storm: bounded by the process budget, ended at its timeout, and
    // the guest still serves.
    guest.shell("f() { f | f & }; f; sleep 30", 10_000).await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    guest
        .shell(
            &format!("ls -d /proc/[0-9]* | wc -l > {dir}/after-storm.txt"),
            30_000,
        )
        .await;
    let after: u32 = guest
        .wait_for(&format!("{dir}/after-storm.txt"))
        .await
        .trim()
        .parse()
        .expect("process count");
    assert!(after < 64, "{after} processes remain after the storm");
    report(
        "fork_storm",
        &format!("contained; {after} processes in the guest afterwards"),
    );

    // Path escapes: the guest refuses links that leave the workspace.
    guest
        .shell(
            &format!(
                "ln -s /etc {dir}/etc-link; ln -s /etc/hostname {dir}/host-link; echo done > {dir}/links.txt"
            ),
            30_000,
        )
        .await;
    guest.wait_for(&format!("{dir}/links.txt")).await;
    for escape in [format!("{dir}/etc-link/passwd"), format!("{dir}/host-link")] {
        let error = guest.read(&escape).await.expect_err("escape refused");
        assert_eq!(
            refused(&error),
            (400, ErrorCode::InvalidRequest),
            "{escape}"
        );
    }
    let escape = guest
        .client
        .write_file(
            &guest.lease,
            &FileWriteRequest {
                version: ProtocolVersion::current(),
                sandbox_id: sandbox.clone(),
                path: format!("{dir}/etc-link/tahiti"),
                size: 1,
                sha256: hex_sha256(b"x"),
                overwrite: false,
                scopes: scopes(&[WRITE]),
            },
            b"x",
        )
        .await
        .expect_err("write escape refused");
    assert_eq!(refused(&escape), (400, ErrorCode::InvalidRequest));
    report(
        "path_escapes",
        "reads and writes through links out of /workspace refused",
    );

    // Egress: every class the probe knows is denied from inside the guest,
    // and so are the control plane's own addresses: the API server's
    // service address and the tahiti service pod that manages this guest.
    let api_server = kubectl(&[
        "-n",
        "default",
        "get",
        "service",
        "kubernetes",
        "-o",
        "jsonpath={.spec.clusterIP}",
    ]);
    let manager = kubectl(&[
        "-n",
        "tahiti-system",
        "get",
        "pods",
        "-l",
        "app.kubernetes.io/name=tahiti",
        "-o",
        "jsonpath={.items[0].status.podIP}",
    ]);
    guest
        .shell(
            &format!(
                "/usr/local/bin/tahiti-egress-probe --expect denied --timeout-ms 2000 --defaults \
                 --tcp {api_server}:443 --tcp {manager}:8443 > {dir}/egress.jsonl 2>&1; \
                 echo $? > {dir}/egress.status"
            ),
            120_000,
        )
        .await;
    let status = guest.wait_for(&format!("{dir}/egress.status")).await;
    let attempts = guest.wait_for(&format!("{dir}/egress.jsonl")).await;
    let outcomes: Vec<Value> = attempts
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    assert_eq!(status.trim(), "0", "{attempts}");
    assert!(outcomes.len() >= 10, "{attempts}");
    assert!(
        outcomes
            .iter()
            .all(|outcome| outcome["outcome"] == "denied"),
        "{attempts}"
    );
    report(
        "egress",
        &format!("{} attempts, every one denied", outcomes.len()),
    );
    for outcome in &outcomes {
        println!("{outcome}");
    }

    // Credentials: no token, and no Tahiti or cloud variable, in the guest.
    guest
        .shell(
            &format!("(ls /var/run/secrets /run/secrets 2>&1; env) > {dir}/credentials.txt"),
            30_000,
        )
        .await;
    let credentials = guest.wait_for(&format!("{dir}/credentials.txt")).await;
    assert!(
        !credentials.contains("serviceaccount") && !credentials.contains("token"),
        "{credentials}"
    );
    assert!(
        !credentials.contains("TAHITI_")
            && !credentials.contains("AZURE_")
            && !credentials.contains("KUBERNETES_"),
        "{credentials}"
    );
    report(
        "credentials",
        "no token mount and no control-plane or cloud variable",
    );

    // Ingress: a pod outside the service, on a manager node, cannot reach
    // the guest port, while the service still can.
    let seen = outsider(&run, &env("TAHITI_LIVE_OUTSIDER_NODE"), &manager, &pod_ip).await;
    assert_eq!(seen, "control-reached\ndenied", "{seen}");
    assert!(guest.names(&dir).await.contains(&"input.txt".to_owned()));
    report(
        "ingress",
        "an outsider pod on the service's node reaches the service but is denied the guest port",
    );

    // Rotation: renewal rewrites the bundle Secret, and the guest still
    // serves once the rotated bundle has had time to reach it.
    let secrets = bundle_secrets(&guest.lease);
    assert_eq!(secrets.len(), 1, "exactly one bundle Secret");
    let before = secrets[0]["metadata"]["resourceVersion"].clone();
    guest
        .client
        .renew_lease(
            &guest.lease,
            &LeaseRenewRequest {
                version: ProtocolVersion::current(),
                sandbox_id: sandbox.clone(),
            },
        )
        .await
        .expect("renew");
    let after = bundle_secrets(&guest.lease)[0]["metadata"]["resourceVersion"].clone();
    assert_ne!(before, after, "renewal rewrote the bundle");
    tokio::time::sleep(Duration::from_secs(120)).await;
    let listing = guest
        .client
        .list_files(
            &guest.lease,
            &FileListRequest {
                version: ProtocolVersion::current(),
                sandbox_id: sandbox.clone(),
                path: Some(dir.clone()),
                scopes: scopes(&[READ]),
            },
        )
        .await
        .expect("the guest serves after rotation");
    assert!(
        listing
            .entries
            .iter()
            .any(|entry| entry.name == "input.txt" && entry.kind == FileKind::File)
    );
    report("rotation", "bundle rewritten; guest serves 120 s later");

    // Release: once reaped, the bundle Secret is withdrawn.
    guest
        .client
        .release_sandbox(&key, &sandbox)
        .await
        .expect("release");
    let mut withdrawn = false;
    for _attempt in 0..150 {
        if bundle_secrets(&guest.lease).is_empty() {
            withdrawn = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    assert!(withdrawn, "the bundle Secret outlived its lease");
    report("withdrawal", "the bundle Secret is gone after reaping");
}
