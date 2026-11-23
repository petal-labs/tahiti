//! The detached-disk checksum reader: a Job that mounts one claim read-only
//! and reports only a 64-hex digest of its tree, never a file byte.

use std::time::Duration;

use k8s_openapi::api::{batch::v1::Job, core::v1::Pod};
use serde_json::json;

use crate::record::COMPONENT;

/// The reader's script, run by `BusyBox` `sh` with the disk at `/volume`.
///
/// It hashes one line per entry below the root, in byte order of the
/// path: the path in hex, the entry's type (`f`, `d`, `l`, or `o`), its
/// octal permissions, owner, and group, then for a file its size and the
/// SHA-256 of its content, and for a symbolic link its target in hex. Only
/// the SHA-256 of all lines is written, to the termination message. A path
/// holding a newline, or any entry it cannot read, fails the run, so the
/// digest is never ambiguous or partial.
pub const READER_SCRIPT: &str = r#"set -euo pipefail
cd /volume
hex() { printf '%s' "$1" | od -An -v -tx1 | tr -d ' \n'; }
if [ -n "$(find . -name '*
*' | head -n 1)" ]; then exit 3; fi
find . -mindepth 1 | LC_ALL=C sort | while IFS= read -r path; do
  if [ -L "$path" ]; then kind=l; size=-; content=$(hex "$(readlink "$path")")
  elif [ -f "$path" ]; then kind=f; size=$(stat -c %s "$path"); content=$(sha256sum < "$path" | cut -c1-64)
  elif [ -d "$path" ]; then kind=d; size=-; content=-
  else kind=o; size=-; content=-
  fi
  printf '%s %s %s %s %s\n' "$(hex "$path")" "$kind" "$(stat -c '%a %u %g' "$path")" "$size" "$content"
done | sha256sum | cut -c1-64 > /dev/termination-log
"#;
/// The value of [`COMPONENT`] on checksum jobs.
pub(crate) const CHECKSUM_COMPONENT: &str = "volume-checksum";
const MAX_MESSAGE_BYTES: usize = 4_096;

/// A job that checksums `claim` with `image` within `deadline`.
pub(crate) fn job(name: &str, claim: &str, image: &str, deadline: Duration) -> Result<Job, ()> {
    serde_json::from_value(json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": name,
            "labels": {COMPONENT: CHECKSUM_COMPONENT},
        },
        "spec": {
            "backoffLimit": 0,
            "activeDeadlineSeconds": deadline.as_secs().max(1),
            "ttlSecondsAfterFinished": 300,
            "template": {
                "metadata": {"labels": {COMPONENT: CHECKSUM_COMPONENT}},
                "spec": {
                    "restartPolicy": "Never",
                    "automountServiceAccountToken": false,
                    "enableServiceLinks": false,
                    "hostNetwork": false,
                    "hostPID": false,
                    "hostIPC": false,
                    "securityContext": {
                        "runAsUser": 0,
                        "runAsGroup": 0,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [{
                        "name": "checksum",
                        "image": image,
                        "imagePullPolicy": "IfNotPresent",
                        "command": ["/bin/sh", "-c", READER_SCRIPT],
                        "terminationMessagePolicy": "File",
                        "securityContext": {
                            "privileged": false,
                            "allowPrivilegeEscalation": false,
                            "readOnlyRootFilesystem": true,
                            // Root reads every file only through
                            // DAC_OVERRIDE, which the namespace's baseline
                            // Pod Security level admits (ADR-060). On the
                            // read-only claim and root, it can change nothing.
                            "capabilities": {"drop": ["ALL"], "add": ["DAC_OVERRIDE"]},
                        },
                        "resources": {
                            "requests": {"cpu": "100m", "memory": "64Mi"},
                            "limits": {"cpu": "1", "memory": "128Mi"},
                        },
                        "volumeMounts": [{"name": "workspace", "mountPath": "/volume", "readOnly": true}],
                    }],
                    "volumes": [{
                        "name": "workspace",
                        "persistentVolumeClaim": {"claimName": claim, "readOnly": true},
                    }],
                },
            },
        },
    }))
    .map_err(|_error| ())
}

/// How a checksum job's pod stands.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Outcome {
    Running,
    Checksum(String),
    Failed,
}

/// Reads the reader container's termination: a digest from a clean exit,
/// or a failure for any other exit or message.
pub(crate) fn outcome(pods: &[Pod]) -> Outcome {
    let [pod] = pods else {
        return if pods.is_empty() {
            Outcome::Running
        } else {
            Outcome::Failed
        };
    };
    let terminated = pod
        .status
        .as_ref()
        .and_then(|status| status.container_statuses.as_deref())
        .and_then(|statuses| statuses.iter().find(|status| status.name == "checksum"))
        .and_then(|status| status.state.as_ref())
        .and_then(|state| state.terminated.as_ref());
    let Some(terminated) = terminated else {
        return Outcome::Running;
    };
    let message = terminated.message.as_deref().unwrap_or_default();
    let digest = message.strip_suffix('\n').unwrap_or(message);
    let valid = message.len() <= MAX_MESSAGE_BYTES
        && digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if terminated.exit_code == 0 && valid {
        Outcome::Checksum(digest.to_owned())
    } else {
        Outcome::Failed
    }
}

#[cfg(test)]
mod tests {
    use crate::{DEFAULT_CHECKSUM_TIMEOUT, DEFAULT_READER_IMAGE};

    /// The admission policy (ADR-060) is tested against the backend's own
    /// checksum job, kept in `tests/admission/fixtures`, so the policy and
    /// the template cannot drift apart. `TAHITI_UPDATE_ADMISSION_FIXTURES=1`
    /// rewrites it.
    #[test]
    fn the_admission_fixture_is_the_backends_own_checksum_job() {
        let job = super::job(
            "tahiti-sum-0123456789abcdef",
            "tahiti-ws-0123456789abcdef0123456789abcdef",
            DEFAULT_READER_IMAGE,
            DEFAULT_CHECKSUM_TIMEOUT,
        )
        .expect("job");
        let rendered = format!("{}\n", serde_json::to_string_pretty(&job).expect("json"));
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/admission/fixtures/job-checksum.json");
        if std::env::var_os("TAHITI_UPDATE_ADMISSION_FIXTURES").is_some() {
            std::fs::create_dir_all(path.parent().expect("directory")).expect("directory");
            std::fs::write(&path, &rendered).expect("fixture written");
        }
        let kept = std::fs::read_to_string(&path).unwrap_or_default();
        assert_eq!(
            kept, rendered,
            "job-checksum.json differs from the backend's job; rerun with TAHITI_UPDATE_ADMISSION_FIXTURES=1"
        );
    }
}
