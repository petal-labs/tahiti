use std::fmt::Write;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tahiti_auth::AuthorizationContext;
use tahiti_driver::DriverError;
use tahiti_protocol::{SandboxSpec, Validate};

use crate::config::RUNTIME_CLASS;

pub(crate) const TENANT_LABEL: &str = "tahiti.dev/tenant";
pub(crate) const WORKSPACE_LABEL: &str = "tahiti.dev/workspace";
pub(crate) const RUN_LABEL: &str = "tahiti.dev/run";
pub(crate) const SANDBOX_LABEL: &str = "tahiti.dev/sandbox";
pub(crate) const OWNER_LABEL: &str = "tahiti.dev/owner";
pub(crate) const SPEC_LABEL: &str = "tahiti.dev/spec";

pub(crate) fn render_sandbox(
    authorization: &AuthorizationContext,
    spec: &SandboxSpec,
) -> Result<Value, DriverError> {
    spec.validate()
        .map_err(|_error| DriverError::invalid_request())?;
    let labels = labels(authorization, spec);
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
                    "runtimeClassName": RUNTIME_CLASS,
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
    format!(
        "tahiti-{}",
        short_hash(&format!(
            "{}\0{}\0{}\0{sandbox_id}",
            authorization.tenant(),
            authorization.workspace(),
            authorization.run()
        ))
    )
}

pub(crate) fn owns(resource: &Value, authorization: &AuthorizationContext) -> bool {
    let labels = &resource["metadata"]["labels"];
    labels[OWNER_LABEL].as_str() == Some(&owner_hash(authorization))
        && labels[TENANT_LABEL].as_str() == Some(&label_value(authorization.tenant()))
        && labels[WORKSPACE_LABEL].as_str() == Some(&label_value(authorization.workspace()))
        && labels[RUN_LABEL].as_str() == Some(&label_value(authorization.run()))
}

pub(crate) fn spec_matches(resource: &Value, spec: &SandboxSpec) -> bool {
    resource["metadata"]["labels"][SPEC_LABEL].as_str() == Some(&spec_hash(spec))
        && resource["spec"]["podTemplate"]["spec"]["containers"][0]["image"].as_str()
            == Some(&spec.image)
        && is_hardened(resource)
}

pub(crate) fn is_hardened(resource: &Value) -> bool {
    let pod = &resource["spec"]["podTemplate"]["spec"];
    let container = &pod["containers"][0];
    pod["runtimeClassName"] == RUNTIME_CLASS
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

fn labels(authorization: &AuthorizationContext, spec: &SandboxSpec) -> Value {
    json!({
        "app.kubernetes.io/managed-by": "tahiti",
        TENANT_LABEL: label_value(authorization.tenant()),
        WORKSPACE_LABEL: label_value(authorization.workspace()),
        RUN_LABEL: label_value(authorization.run()),
        SANDBOX_LABEL: label_value(&spec.sandbox_id),
        OWNER_LABEL: owner_hash(authorization),
        SPEC_LABEL: spec_hash(spec),
    })
}

fn owner_hash(authorization: &AuthorizationContext) -> String {
    short_hash(&format!(
        "{}\0{}\0{}",
        authorization.tenant(),
        authorization.workspace(),
        authorization.run()
    ))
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
