use serde_json::Value;
use tahiti_driver_k8s::RuntimeProfile;

use crate::{BenchError, BenchErrorCode};

/// Requires a running sandbox's pod to keep every control the production
/// driver set: the profile's runtime class, no host access or privilege, no
/// service-account token, and bounded CPU and memory. A benchmark measures
/// nothing on a pod that fails any of these.
///
/// # Errors
///
/// Returns `control_disabled` naming no detail of the pod.
pub fn verify_controls(pod: &Value, profile: RuntimeProfile) -> Result<(), BenchError> {
    let spec = &pod["spec"];
    let containers = spec["containers"].as_array();
    let holds = spec["runtimeClassName"] == profile.runtime_class()
        && spec["automountServiceAccountToken"] == false
        && ["hostNetwork", "hostPID", "hostIPC"]
            .iter()
            .all(|field| spec[field] != true)
        && spec["nodeSelector"]["tahiti.dev/network-baseline"] == "v1"
        && spec["securityContext"]["runAsNonRoot"] == true
        && spec["volumes"].as_array().is_some_and(|volumes| {
            volumes
                .iter()
                .all(|volume| volume.get("hostPath").is_none())
        })
        && containers.is_some_and(|containers| {
            !containers.is_empty() && containers.iter().all(container_holds)
        });
    if holds {
        Ok(())
    } else {
        Err(BenchError::new(BenchErrorCode::ControlDisabled))
    }
}

fn container_holds(container: &Value) -> bool {
    let context = &container["securityContext"];
    let resources = &container["resources"];
    context["privileged"] != true
        && context["allowPrivilegeEscalation"] == false
        && context["readOnlyRootFilesystem"] == true
        && context["capabilities"]["drop"]
            .as_array()
            .is_some_and(|dropped| dropped.iter().any(|capability| capability == "ALL"))
        && ["limits", "requests"].iter().all(|kind| {
            ["cpu", "memory"]
                .iter()
                .all(|resource| resources[kind][resource].is_string())
        })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use tahiti_driver_k8s::RuntimeProfile;

    use super::verify_controls;

    fn pod() -> Value {
        json!({"spec": {
            "runtimeClassName": "kata-qemu",
            "automountServiceAccountToken": false,
            "hostNetwork": false,
            "hostPID": false,
            "hostIPC": false,
            "nodeSelector": {"tahiti.dev/network-baseline": "v1"},
            "securityContext": {"runAsNonRoot": true},
            "containers": [{
                "securityContext": {
                    "privileged": false,
                    "allowPrivilegeEscalation": false,
                    "readOnlyRootFilesystem": true,
                    "capabilities": {"drop": ["ALL"]}
                },
                "resources": {
                    "requests": {"cpu": "100m", "memory": "128Mi"},
                    "limits": {"cpu": "1", "memory": "1Gi"}
                }
            }],
            "volumes": [{"name": "workspace", "emptyDir": {}}]
        }})
    }

    #[test]
    fn the_production_pod_holds_and_every_weakening_is_refused() {
        assert!(verify_controls(&pod(), RuntimeProfile::Production).is_ok());
        assert!(verify_controls(&pod(), RuntimeProfile::LocalDevelopmentGvisor).is_err());

        let weakenings: [fn(&mut Value); 12] = [
            |pod| pod["spec"]["runtimeClassName"] = json!("runc"),
            |pod| pod["spec"]["automountServiceAccountToken"] = json!(true),
            |pod| pod["spec"]["hostPID"] = json!(true),
            |pod| pod["spec"]["nodeSelector"] = json!({}),
            |pod| pod["spec"]["securityContext"]["runAsNonRoot"] = json!(false),
            |pod| pod["spec"]["volumes"][0]["hostPath"] = json!({"path": "/"}),
            |pod| pod["spec"]["containers"] = json!([]),
            |pod| pod["spec"]["containers"][0]["securityContext"]["privileged"] = json!(true),
            |pod| {
                pod["spec"]["containers"][0]["securityContext"]["allowPrivilegeEscalation"] =
                    json!(true);
            },
            |pod| pod["spec"]["containers"][0]["securityContext"]["capabilities"] = json!({}),
            |pod| pod["spec"]["containers"][0]["resources"]["limits"]["memory"] = Value::Null,
            |pod| pod["spec"]["containers"][0]["resources"]["requests"] = json!({}),
        ];
        for weaken in weakenings {
            let mut weakened = pod();
            weaken(&mut weakened);
            assert!(verify_controls(&weakened, RuntimeProfile::Production).is_err());
        }
    }
}
