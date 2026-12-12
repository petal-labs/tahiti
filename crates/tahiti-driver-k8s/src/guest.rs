//! Delivering the guest helper's credentials into a leased sandbox and
//! reaching it (ADR-058).
//!
//! A leased sandbox runs `tahiti-guest` from its image as the container
//! command. Its lease's bundle arrives in one Secret, mounted read-only, that
//! the service writes before the sandbox exists and rewrites to rotate. The
//! manager reaches the helper on [`GUEST_PORT`] at the pod address the
//! Sandbox reports, through one exactly verified ingress policy that admits
//! only the service's own pods. When the service runs the egress proxy, a
//! second exactly verified policy lets every Tahiti pod reach only the
//! service's pods on the proxy port (ADR-059).

use base64::Engine as _;
use serde_json::{Value, json};

use crate::manifest::{LEASE_LABEL, MANAGED_BY_LABEL, label_value, short_hash};

/// The port the guest helper listens on in every leased sandbox.
pub const GUEST_PORT: u16 = 7443;
/// Where every guest image must install the helper.
pub const GUEST_BINARY: &str = "/usr/local/bin/tahiti-guest";
pub(crate) const BUNDLE_VOLUME: &str = "guest-bundle";
pub(crate) const BUNDLE_DIRECTORY: &str = "/run/tahiti/guest";
const BUNDLE_KEY: &str = "bundle.json";
/// The interception authority's certificate, which a guest granted egress
/// trusts; empty for every other guest (ADR-059).
const INTERCEPTION_AUTHORITY_KEY: &str = "interception-ca.pem";
/// The largest interception authority certificate a Secret carries (#220).
pub const MAX_INTERCEPTION_AUTHORITY_BYTES: usize = tahiti_tls::MAX_INTERCEPTION_AUTHORITY_BYTES;
/// Readable by its owner, root; the pod's `fsGroup` adds group read, so only
/// the guest's group can read it, and nothing can write it.
const BUNDLE_MODE: u16 = 0o400;
/// The largest bundle a Secret may carry, matching the helper's own limit (#220).
pub const MAX_GUEST_BUNDLE_BYTES: usize = tahiti_tls::MAX_GUEST_BUNDLE_BYTES;

pub(crate) const GUEST_INGRESS_POLICY_NAME: &str = "tahiti-guest-ingress";
pub(crate) const GUEST_EGRESS_POLICY_NAME: &str = "tahiti-guest-egress";
/// The label every service pod carries (`deploy/service/tahiti.yaml`).
const MANAGER_POD_LABEL: (&str, &str) = ("app.kubernetes.io/name", "tahiti");
const NAMESPACE_NAME_LABEL: &str = "kubernetes.io/metadata.name";

/// The guest helper's command line. The image's own entrypoint never runs.
pub(crate) fn guest_command() -> Value {
    json!([
        GUEST_BINARY,
        "--bundle",
        format!("{BUNDLE_DIRECTORY}/{BUNDLE_KEY}"),
        "--workspace",
        "/workspace",
        "--listen",
        format!("0.0.0.0:{GUEST_PORT}"),
    ])
}

pub(crate) fn guest_port() -> Value {
    json!([{"name": "guest", "containerPort": GUEST_PORT, "protocol": "TCP"}])
}

pub(crate) fn bundle_mount() -> Value {
    json!({"name": BUNDLE_VOLUME, "mountPath": BUNDLE_DIRECTORY, "readOnly": true})
}

/// The one Secret holding a lease's bundle. It is named from the lease's
/// label value, so a Sandbox's labels alone name the Secret it may mount.
pub(crate) fn bundle_secret_name(lease_label: &str) -> String {
    format!("tahiti-guest-{}", short_hash(lease_label))
}

pub(crate) fn bundle_secret_for_lease(lease_id: &str) -> String {
    bundle_secret_name(&label_value(lease_id))
}

pub(crate) fn bundle_volume(lease_label: &str) -> Value {
    json!({
        "name": BUNDLE_VOLUME,
        "secret": {
            "secretName": bundle_secret_name(lease_label),
            "defaultMode": BUNDLE_MODE,
            "items": [
                {"key": BUNDLE_KEY, "path": BUNDLE_KEY},
                {"key": INTERCEPTION_AUTHORITY_KEY, "path": INTERCEPTION_AUTHORITY_KEY},
            ],
        }
    })
}

/// True only for exactly [`bundle_volume`] of `lease_label`.
pub(crate) fn is_bundle_volume(volume: &Value, lease_label: &str) -> bool {
    *volume == bundle_volume(lease_label)
}

pub(crate) fn render_bundle_secret(
    labels: &Value,
    lease_id: &str,
    bundle: &[u8],
    interception_authority: &[u8],
) -> Value {
    let encode = |bytes| base64::engine::general_purpose::STANDARD.encode(bytes);
    json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": bundle_secret_for_lease(lease_id),
            "labels": labels,
        },
        "type": "Opaque",
        "data": {
            BUNDLE_KEY: encode(bundle),
            INTERCEPTION_AUTHORITY_KEY: encode(interception_authority),
        },
    })
}

/// Admits the service's pods, in its own namespace, to the guest port of
/// every Tahiti pod. Nothing else: the deny-all isolation policy still
/// selects every pod, and a `NetworkPolicy` only ever adds allowances.
pub(crate) fn render_guest_ingress_policy(manager_namespace: &str) -> Value {
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": GUEST_INGRESS_POLICY_NAME,
            "labels": {MANAGED_BY_LABEL: "tahiti"},
        },
        "spec": {
            "podSelector": {"matchLabels": {MANAGED_BY_LABEL: "tahiti"}},
            "policyTypes": ["Ingress"],
            "ingress": [{
                "from": [{
                    "namespaceSelector": {"matchLabels": {NAMESPACE_NAME_LABEL: manager_namespace}},
                    "podSelector": {"matchLabels": {MANAGER_POD_LABEL.0: MANAGER_POD_LABEL.1}},
                }],
                "ports": [{"protocol": "TCP", "port": GUEST_PORT}],
            }],
        }
    })
}

/// True only for a policy whose rules are exactly
/// [`render_guest_ingress_policy`]'s: a broadened source, another port, an
/// egress rule, or a second peer counts as weakened.
pub(crate) fn is_guest_ingress(policy: &Value, manager_namespace: &str) -> bool {
    let expected = render_guest_ingress_policy(manager_namespace);
    policy["apiVersion"] == expected["apiVersion"]
        && policy["kind"] == expected["kind"]
        && policy["spec"] == expected["spec"]
}

/// Lets every Tahiti pod open TCP to the service's pods, in its own
/// namespace, on the egress proxy's port, and nowhere else. The deny-all
/// isolation policy still selects every pod; the proxy authenticates each
/// guest and decides each destination.
pub(crate) fn render_guest_egress_policy(manager_namespace: &str, port: u16) -> Value {
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": GUEST_EGRESS_POLICY_NAME,
            "labels": {MANAGED_BY_LABEL: "tahiti"},
        },
        "spec": {
            "podSelector": {"matchLabels": {MANAGED_BY_LABEL: "tahiti"}},
            "policyTypes": ["Egress"],
            "egress": [{
                "to": [{
                    "namespaceSelector": {"matchLabels": {NAMESPACE_NAME_LABEL: manager_namespace}},
                    "podSelector": {"matchLabels": {MANAGER_POD_LABEL.0: MANAGER_POD_LABEL.1}},
                }],
                "ports": [{"protocol": "TCP", "port": port}],
            }],
        }
    })
}

/// True only for a policy whose rules are exactly
/// [`render_guest_egress_policy`]'s.
pub(crate) fn is_guest_egress(policy: &Value, manager_namespace: &str, port: u16) -> bool {
    let expected = render_guest_egress_policy(manager_namespace, port);
    policy["apiVersion"] == expected["apiVersion"]
        && policy["kind"] == expected["kind"]
        && policy["spec"] == expected["spec"]
}

/// The guest address of a ready Sandbox: its first reported pod IP.
pub(crate) fn guest_address(resource: &Value) -> Option<std::net::SocketAddr> {
    let ip = resource["status"]["podIPs"]
        .as_array()?
        .first()?
        .as_str()?
        .parse()
        .ok()?;
    Some(std::net::SocketAddr::new(ip, GUEST_PORT))
}

/// The Secret labels that tie a bundle to its owner and lease.
pub(crate) fn bundle_labels(owner_labels: &Value, lease_id: &str) -> Value {
    let mut labels = owner_labels.clone();
    labels[LEASE_LABEL] = Value::String(label_value(lease_id));
    labels
}
