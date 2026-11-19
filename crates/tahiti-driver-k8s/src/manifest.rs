use std::fmt::Write;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tahiti_auth::AuthorizationContext;
use tahiti_driver::{DriverError, ReconcileTarget};
use tahiti_protocol::{Lease, ProtocolVersion, SandboxSpec, Validate};

use crate::RuntimeProfile;

pub(crate) const TENANT_LABEL: &str = "tahiti.dev/tenant";
pub(crate) const WORKSPACE_LABEL: &str = "tahiti.dev/workspace";
pub(crate) const RUN_LABEL: &str = "tahiti.dev/run";
pub(crate) const SANDBOX_LABEL: &str = "tahiti.dev/sandbox";
pub(crate) const OWNER_LABEL: &str = "tahiti.dev/owner";
pub(crate) const SPEC_LABEL: &str = "tahiti.dev/spec";
pub(crate) const LEASE_LABEL: &str = "tahiti.dev/lease";
/// The runtime profile and `RuntimeClass` a sandbox was created for.
pub(crate) const RUNTIME_PROFILE_LABEL: &str = "tahiti.dev/runtime-profile";
pub(crate) const RUNTIME_CLASS_LABEL: &str = "tahiti.dev/runtime-class";

/// Namespace baseline that denies all ingress and egress for every
/// Tahiti-managed pod. It is never relaxed by the driver.
pub(crate) const ISOLATION_POLICY_NAME: &str = "tahiti-sandbox-isolation";
const MANAGED_BY_LABEL: &str = "app.kubernetes.io/managed-by";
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
    render_sandbox_with_lease(authorization, spec, None, profile)
}

pub(crate) fn render_leased_sandbox(
    authorization: &AuthorizationContext,
    spec: &SandboxSpec,
    lease_id: &str,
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
    render_sandbox_with_lease(authorization, spec, Some(lease_id), profile)
}

fn render_sandbox_with_lease(
    authorization: &AuthorizationContext,
    spec: &SandboxSpec,
    lease_id: Option<&str>,
    profile: RuntimeProfile,
) -> Result<Value, DriverError> {
    spec.validate()
        .map_err(|_error| DriverError::invalid_request())?;
    let labels = labels(authorization, spec, lease_id, profile);
    Ok(json!({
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
                        {"name": "workspace", "emptyDir": {"sizeLimit": "1Gi"}},
                        {"name": "tmp", "emptyDir": {"sizeLimit": "256Mi"}}
                    ]
                }
            }
        }
    }))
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

pub(crate) fn spec_matches(resource: &Value, spec: &SandboxSpec, profile: RuntimeProfile) -> bool {
    resource["metadata"]["labels"][SPEC_LABEL].as_str() == Some(&spec_hash(spec))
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
}

fn no_host_paths(pod: &Value) -> bool {
    pod["volumes"].as_array().is_some_and(|volumes| {
        volumes
            .iter()
            .all(|volume| volume.get("hostPath").is_none())
    })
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

fn label_value(value: &str) -> String {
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

fn short_hash(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    digest[..16]
        .iter()
        .fold(String::with_capacity(32), |mut output, byte| {
            write!(output, "{byte:02x}").expect("writing to a string cannot fail");
            output
        })
}
