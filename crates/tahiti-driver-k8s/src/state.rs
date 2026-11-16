use serde_json::Value;
use tahiti_protocol::SandboxState;

pub(crate) fn map_state(resource: &Value) -> SandboxState {
    if resource["metadata"].get("deletionTimestamp").is_some() {
        return SandboxState::Stopped;
    }
    let Some(conditions) = resource["status"]["conditions"].as_array() else {
        return SandboxState::Pending;
    };
    if suspended(conditions) {
        return SandboxState::Stopped;
    }
    let ready = conditions
        .iter()
        .find(|condition| condition["type"] == "Ready");
    let Some(ready) = ready else {
        return SandboxState::Pending;
    };
    if is_stale(resource, ready) {
        return SandboxState::Pending;
    }
    map_ready(ready)
}

fn is_stale(resource: &Value, condition: &Value) -> bool {
    resource["metadata"]["generation"]
        .as_u64()
        .is_some_and(|generation| condition["observedGeneration"].as_u64() != Some(generation))
}

fn suspended(conditions: &[Value]) -> bool {
    conditions.iter().any(|condition| {
        condition["type"] == "Suspended" && condition["status"].as_str() == Some("True")
    })
}

fn map_ready(condition: &Value) -> SandboxState {
    match condition["status"].as_str() {
        Some("True") => SandboxState::Ready,
        Some("False") => match condition["reason"].as_str() {
            Some("PodFailed" | "InvalidConfiguration" | "MultiplePods") => SandboxState::Failed,
            Some("PodSucceeded" | "SandboxExpired" | "SandboxSuspended") => SandboxState::Stopped,
            _ => SandboxState::Pending,
        },
        _ => SandboxState::Pending,
    }
}
