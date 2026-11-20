use serde_json::{Value, json};

use crate::{ConformanceConfig, DriverError};

/// The browser is ready when its `DevTools` endpoint answers on loopback. The
/// check runs inside the container, because the node baseline denies every
/// connection into a sandbox, including kubelet HTTP probes (ADR-018).
const BROWSER_READY: &str = "exec 3<>/dev/tcp/127.0.0.1/9222 && printf 'GET /json/version HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nConnection: close\\r\\n\\r\\n' >&3 && grep -q '\"Browser\"' <&3";

/// Renders a hardened Agent Sandbox manifest for an explicitly declared runtime.
///
/// # Errors
/// Returns a sanitized error for invalid configuration, names, or runtimes.
pub fn render_sandbox(
    config: &ConformanceConfig,
    runtime_class: &str,
    name: &str,
) -> Result<Value, DriverError> {
    config.validate()?;
    if !config
        .runtime_classes
        .iter()
        .any(|value| value == runtime_class)
    {
        return Err(DriverError::unsupported_runtime());
    }
    if name.is_empty()
        || name.len() > 63
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(DriverError::invalid_config());
    }
    Ok(json!({
        "apiVersion": "agents.x-k8s.io/v1beta1", "kind": "Sandbox",
        "metadata": {"name": name, "namespace": config.namespace, "labels": {"app.kubernetes.io/part-of": "tahiti-conformance"}},
        "spec": {"podTemplate": {"spec": {
            "runtimeClassName": runtime_class,
            // Only on sandbox nodes that verified the deny-all baseline, as
            // production sandboxes are scheduled (ADR-018).
            "nodeSelector": {"tahiti.dev/network-baseline": "v1"},
            "tolerations": [{"key": "tahiti.dev/sandbox", "operator": "Equal", "value": "true", "effect": "NoSchedule"}],
            "automountServiceAccountToken": false,
            "enableServiceLinks": false, "hostNetwork": false, "hostPID": false, "hostIPC": false,
            "restartPolicy": "Never",
            "securityContext": {"runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532, "fsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [
                {"name": "hello", "image": config.hello_image, "command": ["/bin/sleep"], "args": ["86400"], "securityContext": container_security(), "volumeMounts": [{"name": "workspace", "mountPath": "/workspace"}, {"name": "tmp", "mountPath": "/tmp"}]},
                {"name": "browser", "image": config.browser_image, "ports": [{"containerPort": 9222, "name": "devtools"}], "readinessProbe": {"exec": {"command": ["/usr/bin/bash", "-c", BROWSER_READY]}}, "securityContext": container_security(), "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}, {"name": "shm", "mountPath": "/dev/shm"}]}
            ],
            "volumes": [{"name": "workspace", "emptyDir": {}}, {"name": "tmp", "emptyDir": {}}, {"name": "shm", "emptyDir": {"medium": "Memory", "sizeLimit": "2Gi"}}]
        }}}
    }))
}

fn container_security() -> Value {
    json!({"privileged": false, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "runAsNonRoot": true, "capabilities": {"drop": ["ALL"]}})
}
