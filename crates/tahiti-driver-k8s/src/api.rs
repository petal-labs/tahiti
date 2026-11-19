use std::{future::Future, pin::Pin};

use kube::{
    Api, Client,
    api::{ApiResource, DeleteParams, DynamicObject, GroupVersionKind, PostParams, Preconditions},
};
use serde_json::Value;

pub(crate) type ApiFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, ApiError>> + Send + 'a>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ApiError {
    AlreadyExists,
    NotFound,
    Failed,
}

/// Create, read, and delete for one namespaced Kubernetes resource kind.
pub(crate) trait ResourceApi: Send + Sync {
    fn create(&self, manifest: Value) -> ApiFuture<'_, Value>;
    fn get<'a>(&'a self, name: &'a str) -> ApiFuture<'a, Value>;
    fn delete<'a>(&'a self, name: &'a str, uid: &'a str) -> ApiFuture<'a, ()>;
}

/// Reads cluster-scoped `node.k8s.io/v1` `RuntimeClasses`.
pub(crate) trait RuntimeClassApi: Send + Sync {
    fn get<'a>(&'a self, name: &'a str) -> ApiFuture<'a, Value>;
}

/// One fixed `RuntimeClass`, for tests of everything but the preflight.
#[cfg(test)]
pub(crate) struct StaticRuntimeClass(pub(crate) Value);

#[cfg(test)]
impl RuntimeClassApi for StaticRuntimeClass {
    fn get<'a>(&'a self, name: &'a str) -> ApiFuture<'a, Value> {
        Box::pin(async move {
            if self.0["metadata"]["name"] == name {
                Ok(self.0.clone())
            } else {
                Err(ApiError::NotFound)
            }
        })
    }
}

pub(crate) struct KubeRuntimeClasses {
    api: Api<DynamicObject>,
}

impl KubeRuntimeClasses {
    pub(crate) fn new(client: Client) -> Self {
        let gvk = GroupVersionKind::gvk("node.k8s.io", "v1", "RuntimeClass");
        let resource = ApiResource::from_gvk_with_plural(&gvk, "runtimeclasses");
        Self {
            api: Api::all_with(client, &resource),
        }
    }
}

impl RuntimeClassApi for KubeRuntimeClasses {
    fn get<'a>(&'a self, name: &'a str) -> ApiFuture<'a, Value> {
        Box::pin(async move {
            let object = self.api.get(name).await.map_err(map_kube_error)?;
            serde_json::to_value(object).map_err(|_error| ApiError::Failed)
        })
    }
}

pub(crate) struct KubeResourceApi {
    api: Api<DynamicObject>,
}

impl KubeResourceApi {
    pub(crate) fn sandboxes(client: Client, namespace: &str) -> Self {
        let gvk = GroupVersionKind::gvk("agents.x-k8s.io", "v1beta1", "Sandbox");
        Self::new(client, namespace, &gvk, "sandboxes")
    }

    pub(crate) fn network_policies(client: Client, namespace: &str) -> Self {
        let gvk = GroupVersionKind::gvk("networking.k8s.io", "v1", "NetworkPolicy");
        Self::new(client, namespace, &gvk, "networkpolicies")
    }

    fn new(client: Client, namespace: &str, gvk: &GroupVersionKind, plural: &str) -> Self {
        let resource = ApiResource::from_gvk_with_plural(gvk, plural);
        Self {
            api: Api::namespaced_with(client, namespace, &resource),
        }
    }
}

impl ResourceApi for KubeResourceApi {
    fn create(&self, manifest: Value) -> ApiFuture<'_, Value> {
        Box::pin(async move {
            let object = serde_json::from_value::<DynamicObject>(manifest)
                .map_err(|_error| ApiError::Failed)?;
            let created = self
                .api
                .create(&PostParams::default(), &object)
                .await
                .map_err(map_kube_error)?;
            serde_json::to_value(created).map_err(|_error| ApiError::Failed)
        })
    }

    fn get<'a>(&'a self, name: &'a str) -> ApiFuture<'a, Value> {
        Box::pin(async move {
            let resource = self.api.get(name).await.map_err(map_kube_error)?;
            serde_json::to_value(resource).map_err(|_error| ApiError::Failed)
        })
    }

    fn delete<'a>(&'a self, name: &'a str, uid: &'a str) -> ApiFuture<'a, ()> {
        Box::pin(async move {
            let params = DeleteParams::default().preconditions(Preconditions {
                uid: Some(uid.to_owned()),
                resource_version: None,
            });
            self.api
                .delete(name, &params)
                .await
                .map(|_response| ())
                .map_err(map_kube_error)
        })
    }
}

fn map_kube_error(error: kube::Error) -> ApiError {
    match error {
        kube::Error::Api(response) if response.code == 404 => ApiError::NotFound,
        kube::Error::Api(response) if response.code == 409 => ApiError::AlreadyExists,
        _ => ApiError::Failed,
    }
}

#[cfg(test)]
mod tests {
    use kube::error::Status;

    use super::{ApiError, map_kube_error};

    #[test]
    fn kubernetes_errors_collapse_to_sanitized_categories() {
        for (code, expected) in [
            (404, ApiError::NotFound),
            (409, ApiError::AlreadyExists),
            (403, ApiError::Failed),
        ] {
            let error = kube::Error::Api(
                Status::failure("sensitive", "reason")
                    .with_code(code)
                    .boxed(),
            );
            assert_eq!(map_kube_error(error), expected);
        }
    }
}
