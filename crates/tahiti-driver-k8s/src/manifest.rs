use std::fmt::Write;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tahiti_auth::AuthorizationContext;
use tahiti_driver::{DriverError, ReconcileTarget, WorkspaceMount};
use tahiti_protocol::{Lease, ProtocolVersion, SandboxSpec, Validate};

use crate::{
    RuntimeProfile,
    guest::{bundle_mount, bundle_volume, guest_command, guest_port, is_bundle_volume},
};

pub(crate) const TENANT_LABEL: &str = "tahiti.dev/tenant";
pub(crate) const WORKSPACE_LABEL: &str = "tahiti.dev/workspace";
pub(crate) const RUN_LABEL: &str = "tahiti.dev/run";
pub(crate) const SANDBOX_LABEL: &str = "tahiti.dev/sandbox";
pub(crate) const OWNER_LABEL: &str = "tahiti.dev/owner";
pub(crate) const SPEC_LABEL: &str = "tahiti.dev/spec";
pub(crate) const LEASE_LABEL: &str = "tahiti.dev/lease";
/// The workspace claim a sandbox mounts, when it mounts one (ADR-057).
pub(crate) const WORKSPACE_CLAIM_LABEL: &str = "tahiti.dev/workspace-claim";
const WORKSPACE_VOLUME: &str = "workspace";
const TMP_VOLUME: &str = "tmp";
/// The runtime profile and `RuntimeClass` a sandbox was created for.
pub(crate) const RUNTIME_PROFILE_LABEL: &str = "tahiti.dev/runtime-profile";
pub(crate) const RUNTIME_CLASS_LABEL: &str = "tahiti.dev/runtime-class";

/// Namespace baseline that denies all ingress and egress for every
/// Tahiti-managed pod. It is never relaxed by the driver.
pub(crate) const ISOLATION_POLICY_NAME: &str = "tahiti-sandbox-isolation";
pub(crate) const MANAGED_BY_LABEL: &str = "app.kubernetes.io/managed-by";
/// Node label set only after the node has loaded and verified the pinned
/// deny-all nftables ruleset (ADR-018).
pub(crate) const NETWORK_BASELINE_LABEL: &str = "tahiti.dev/network-baseline";
pub(crate) const NETWORK_BASELINE_VERSION: &str = "v1";

pub(crate) fn render_isolation_policy() -> Value {
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": ISOLATION_POLICY_NAME,
            "labels": {MANAGED_BY_LABEL: "tahiti"},
        },
        "spec": {
            "podSelector": {"matchLabels": {MANAGED_BY_LABEL: "tahiti"}},
            "policyTypes": ["Ingress", "Egress"],
        }
    })
}

/// True only for a policy that still selects every Tahiti pod and allows no
/// traffic in either direction. Any added rule, narrowed selector, or dropped
/// policy type counts as weakened.
pub(crate) fn is_isolating(policy: &Value) -> bool {
    let spec = &policy["spec"];
    let no_rules = |field: &str| {
        spec.get(field)
            .is_none_or(|rules| rules.as_array().is_some_and(Vec::is_empty))
    };
    let mut types: Vec<&str> = spec["policyTypes"]
        .as_array()
        .map_or_else(Vec::new, |types| {
            types.iter().filter_map(Value::as_str).collect()
        });
    types.sort_unstable();
    policy["apiVersion"] == "networking.k8s.io/v1"
        && policy["kind"] == "NetworkPolicy"
        && spec["podSelector"] == json!({"matchLabels": {MANAGED_BY_LABEL: "tahiti"}})
        && types == ["Egress", "Ingress"]
        && no_rules("ingress")
        && no_rules("egress")
}

#[cfg(test)]
pub(crate) fn render_sandbox(
    authorization: &AuthorizationContext,
    spec: &SandboxSpec,
) -> Result<Value, DriverError> {
    render_sandbox_for(authorization, spec, RuntimeProfile::Production)
}

pub(crate) fn render_sandbox_for(
    authorization: &AuthorizationContext,
    spec: &SandboxSpec,
    profile: RuntimeProfile,
) -> Result<Value, DriverError> {
    render_sandbox_with_lease(authorization, spec, None, None, profile)
}

pub(crate) fn render_leased_sandbox(
    authorization: &AuthorizationContext,
    spec: &SandboxSpec,
    lease_id: &str,
    workspace: Option<&WorkspaceMount>,
    profile: RuntimeProfile,
) -> Result<Value, DriverError> {
    Lease {
        version: ProtocolVersion::current(),
        lease_id: lease_id.to_owned(),
        sandbox_id: spec.sandbox_id.clone(),
        expires_at_unix_ms: 1,
    }
    .validate()
    .map_err(|_error| DriverError::invalid_request())?;
    render_sandbox_with_lease(authorization, spec, Some(lease_id), workspace, profile)
}

fn render_sandbox_with_lease(
    authorization: &AuthorizationContext,
    spec: &SandboxSpec,
    lease_id: Option<&str>,
    workspace: Option<&WorkspaceMount>,
    profile: RuntimeProfile,
) -> Result<Value, DriverError> {
    spec.validate()
        .map_err(|_error| DriverError::invalid_request())?;
    let mut labels = labels(authorization, spec, lease_id, profile);
    // A persistent workspace keeps its ownership between mounts, so the
    // kubelet re-owns it only when its root does not already match, and a
    // detached checksum (ADR-030) is not changed by the next mount.
    let workspace_volume = match workspace {
        Some(mount) => {
            labels[WORKSPACE_CLAIM_LABEL] = Value::String(mount.claim().to_owned());
            json!({"name": WORKSPACE_VOLUME, "persistentVolumeClaim": {"claimName": mount.claim()}})
        }
        None => json!({"name": WORKSPACE_VOLUME, "emptyDir": {"sizeLimit": "1Gi"}}),
    };
    let mut sandbox = json!({
        "apiVersion": "agents.x-k8s.io/v1beta1",
        "kind": "Sandbox",
        "metadata": {
            "name": resource_name(authorization, &spec.sandbox_id),
            "labels": labels,
        },
        "spec": {
            "service": false,
            "failedPodPolicy": "Retain",
            "operatingMode": "Running",
            "podTemplate": {
                "metadata": {"labels": labels},
                "spec": {
                    "runtimeClassName": profile.runtime_class(),
                    "nodeSelector": {NETWORK_BASELINE_LABEL: NETWORK_BASELINE_VERSION},
                    "tolerations": [{
                        "key": "tahiti.dev/sandbox",
                        "operator": "Equal",
                        "value": "true",
                        "effect": "NoSchedule"
                    }],
                    "automountServiceAccountToken": false,
                    "enableServiceLinks": false,
                    "hostNetwork": false,
                    "hostPID": false,
                    "hostIPC": false,
                    "restartPolicy": "Never",
                    "securityContext": {
                        "runAsNonRoot": true,
                        "runAsUser": 65532,
                        "runAsGroup": 65532,
                        "fsGroup": 65532,
                        "fsGroupChangePolicy": "OnRootMismatch",
                        "seccompProfile": {"type": "RuntimeDefault"}
                    },
                    "containers": [{
                        "name": "workload",
                        "image": spec.image,
                        "securityContext": {
                            "privileged": false,
                            "allowPrivilegeEscalation": false,
                            "readOnlyRootFilesystem": true,
                            "runAsNonRoot": true,
                            "capabilities": {"drop": ["ALL"]}
                        },
                        "resources": {
                            "requests": {"cpu": "100m", "memory": "128Mi"},
                            "limits": {"cpu": "1", "memory": "1Gi"}
                        },
                        "volumeMounts": [
                            {"name": "workspace", "mountPath": "/workspace"},
                            {"name": "tmp", "mountPath": "/tmp"}
                        ]
                    }],
                    "volumes": [
                        workspace_volume,
                        {"name": TMP_VOLUME, "emptyDir": {"sizeLimit": "256Mi"}}
                    ]
                }
            }
        }
    });
    // A leased sandbox runs the guest helper, which reads its lease's bundle
    // from the one Secret the service delivers (ADR-058).
    if let Some(lease_id) = lease_id {
        let pod = &mut sandbox["spec"]["podTemplate"]["spec"];
        let container = &mut pod["containers"][0];
        container["command"] = guest_command();
        container["ports"] = guest_port();
        push(&mut container["volumeMounts"], bundle_mount());
        push(&mut pod["volumes"], bundle_volume(&label_value(lease_id)));
    }
    Ok(sandbox)
}

fn push(array: &mut Value, item: Value) {
    if let Some(items) = array.as_array_mut() {
        items.push(item);
    }
}

pub(crate) fn resource_name(authorization: &AuthorizationContext, sandbox_id: &str) -> String {
    resource_name_for(
        authorization.tenant(),
        authorization.workspace(),
        authorization.run(),
        sandbox_id,
    )
}

pub(crate) fn reconciliation_name(target: &ReconcileTarget) -> String {
    resource_name_for(
        target.tenant(),
        target.workspace(),
        target.run(),
        target.sandbox_id(),
    )
}

fn resource_name_for(tenant: &str, workspace: &str, run: &str, sandbox_id: &str) -> String {
    format!(
        "tahiti-{}",
        short_hash(&format!("{tenant}\0{workspace}\0{run}\0{sandbox_id}"))
    )
}

pub(crate) fn owns(resource: &Value, authorization: &AuthorizationContext) -> bool {
    let labels = &resource["metadata"]["labels"];
    labels[OWNER_LABEL].as_str() == Some(&owner_hash(authorization))
        && labels[TENANT_LABEL].as_str() == Some(&label_value(authorization.tenant()))
        && labels[WORKSPACE_LABEL].as_str() == Some(&label_value(authorization.workspace()))
        && labels[RUN_LABEL].as_str() == Some(&label_value(authorization.run()))
}

pub(crate) fn owns_reconciliation(resource: &Value, target: &ReconcileTarget) -> bool {
    let labels = &resource["metadata"]["labels"];
    labels[OWNER_LABEL].as_str()
        == Some(&owner_hash_for(
            target.tenant(),
            target.workspace(),
            target.run(),
        ))
        && labels[TENANT_LABEL].as_str() == Some(&label_value(target.tenant()))
        && labels[WORKSPACE_LABEL].as_str() == Some(&label_value(target.workspace()))
        && labels[RUN_LABEL].as_str() == Some(&label_value(target.run()))
        && labels[SANDBOX_LABEL].as_str() == Some(&label_value(target.sandbox_id()))
        && labels[LEASE_LABEL].as_str() == Some(&label_value(target.lease_id()))
}

pub(crate) fn spec_matches(
    resource: &Value,
    spec: &SandboxSpec,
    workspace: Option<&WorkspaceMount>,
    profile: RuntimeProfile,
) -> bool {
    resource["metadata"]["labels"][WORKSPACE_CLAIM_LABEL].as_str()
        == workspace.map(WorkspaceMount::claim)
        && resource["metadata"]["labels"][SPEC_LABEL].as_str() == Some(&spec_hash(spec))
        && resource["spec"]["podTemplate"]["spec"]["containers"][0]["image"].as_str()
            == Some(&spec.image)
        && is_hardened(resource, profile)
}

/// True only for a Sandbox still pinned to `profile`'s `RuntimeClass`, with
/// the profile's labels, and with every other hardening control intact.
pub(crate) fn is_hardened(resource: &Value, profile: RuntimeProfile) -> bool {
    let pod = &resource["spec"]["podTemplate"]["spec"];
    let container = &pod["containers"][0];
    let labels = &resource["metadata"]["labels"];
    pod["runtimeClassName"] == profile.runtime_class()
        && labels[RUNTIME_PROFILE_LABEL] == profile.label()
        && labels[RUNTIME_CLASS_LABEL] == profile.runtime_class()
        && pod["nodeSelector"] == json!({NETWORK_BASELINE_LABEL: NETWORK_BASELINE_VERSION})
        && pod.get("affinity").is_none()
        && pod.get("nodeName").is_none()
        && pod["automountServiceAccountToken"] == false
        && pod["hostNetwork"] == false
        && pod["hostPID"] == false
        && pod["hostIPC"] == false
        && pod.get("serviceAccountName").is_none()
        && container["securityContext"]["privileged"] == false
        && container["securityContext"]["allowPrivilegeEscalation"] == false
        && container["securityContext"]["readOnlyRootFilesystem"] == true
        && no_host_paths(pod)
        && only_sandbox_volumes(
            pod,
            labels[WORKSPACE_CLAIM_LABEL].as_str(),
            labels[LEASE_LABEL].as_str(),
        )
        && runs_only_its_guest(container, labels[LEASE_LABEL].as_str())
}

/// A leased sandbox's container runs exactly the guest helper, listens only
/// on the guest port, and mounts its bundle read-only. An unleased one runs
/// its image unchanged and mounts no bundle.
fn runs_only_its_guest(container: &Value, lease: Option<&str>) -> bool {
    let base_mounts = json!([
        {"name": WORKSPACE_VOLUME, "mountPath": "/workspace"},
        {"name": TMP_VOLUME, "mountPath": "/tmp"}
    ]);
    match lease {
        Some(_lease) => {
            let mut mounts = base_mounts;
            push(&mut mounts, bundle_mount());
            container["command"] == guest_command()
                && container.get("args").is_none()
                && container["ports"] == guest_port()
                && container["volumeMounts"] == mounts
        }
        None => {
            container.get("command").is_none()
                && container.get("ports").is_none()
                && container["volumeMounts"] == base_mounts
        }
    }
}

fn no_host_paths(pod: &Value) -> bool {
    pod["volumes"].as_array().is_some_and(|volumes| {
        volumes
            .iter()
            .all(|volume| volume.get("hostPath").is_none())
    })
}

/// True only for exactly the sandbox's volumes: an ephemeral `tmp`, a
/// `workspace` that is either ephemeral or, when the sandbox is labelled with
/// a claim, exactly that claim, writable, and, for a leased sandbox, exactly
/// its own lease's bundle Secret (ADR-058). Nothing else, such as another
/// secret, a projected token, or a second claim, may be mounted.
fn only_sandbox_volumes(pod: &Value, claim: Option<&str>, lease: Option<&str>) -> bool {
    let volumes = pod["volumes"].as_array().map(Vec::as_slice);
    let (workspace, tmp) = match (volumes, lease) {
        (Some([workspace, tmp]), None) => (workspace, tmp),
        (Some([workspace, tmp, bundle]), Some(lease)) if is_bundle_volume(bundle, lease) => {
            (workspace, tmp)
        }
        _ => return false,
    };
    let ephemeral = |volume: &Value| {
        volume.as_object().is_some_and(|fields| {
            fields.len() == 2 && fields.contains_key("name") && fields.contains_key("emptyDir")
        })
    };
    let workspace_ok = match claim {
        Some(claim) => {
            workspace
                .as_object()
                .is_some_and(|fields| fields.len() == 2)
                && workspace["persistentVolumeClaim"]
                    .as_object()
                    .is_some_and(|source| {
                        source.len() == 1
                            && source.get("claimName").and_then(Value::as_str) == Some(claim)
                    })
        }
        None => ephemeral(workspace),
    };
    workspace["name"] == WORKSPACE_VOLUME
        && workspace_ok
        && tmp["name"] == TMP_VOLUME
        && ephemeral(tmp)
}

fn labels(
    authorization: &AuthorizationContext,
    spec: &SandboxSpec,
    lease_id: Option<&str>,
    profile: RuntimeProfile,
) -> Value {
    let mut labels = json!({
        MANAGED_BY_LABEL: "tahiti",
        TENANT_LABEL: label_value(authorization.tenant()),
        WORKSPACE_LABEL: label_value(authorization.workspace()),
        RUN_LABEL: label_value(authorization.run()),
        SANDBOX_LABEL: label_value(&spec.sandbox_id),
        OWNER_LABEL: owner_hash(authorization),
        SPEC_LABEL: spec_hash(spec),
        RUNTIME_PROFILE_LABEL: profile.label(),
        RUNTIME_CLASS_LABEL: profile.runtime_class(),
    });
    if let Some(lease_id) = lease_id {
        labels[LEASE_LABEL] = Value::String(label_value(lease_id));
    }
    labels
}

fn owner_hash(authorization: &AuthorizationContext) -> String {
    owner_hash_for(
        authorization.tenant(),
        authorization.workspace(),
        authorization.run(),
    )
}

/// The ownership labels of a leased target's resources, without the spec,
/// profile, or lease labels.
pub(crate) fn owner_labels(target: &ReconcileTarget) -> Value {
    json!({
        MANAGED_BY_LABEL: "tahiti",
        TENANT_LABEL: label_value(target.tenant()),
        WORKSPACE_LABEL: label_value(target.workspace()),
        RUN_LABEL: label_value(target.run()),
        SANDBOX_LABEL: label_value(target.sandbox_id()),
        OWNER_LABEL: owner_hash_for(target.tenant(), target.workspace(), target.run()),
    })
}

fn owner_hash_for(tenant: &str, workspace: &str, run: &str) -> String {
    short_hash(&format!("{tenant}\0{workspace}\0{run}"))
}

fn spec_hash(spec: &SandboxSpec) -> String {
    short_hash(&format!(
        "{}.{}\0{}\0{}\0{}",
        spec.version.major,
        spec.version.minor,
        spec.sandbox_id,
        spec.image,
        spec.scopes.join("\0")
    ))
}

pub(crate) fn label_value(value: &str) -> String {
    let valid_edges = value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric);
    if value.len() <= 63 && valid_edges {
        value.to_owned()
    } else {
        format!("id-{}", short_hash(value))
    }
}

pub(crate) fn short_hash(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    digest[..16]
        .iter()
        .fold(String::with_capacity(32), |mut output, byte| {
            write!(output, "{byte:02x}").expect("writing to a string cannot fail");
            output
        })
}
