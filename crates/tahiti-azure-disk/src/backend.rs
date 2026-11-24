use std::{
    collections::BTreeMap,
    fmt,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use k8s_openapi::api::{
    batch::v1::Job,
    core::v1::{PersistentVolume, PersistentVolumeClaim, Pod},
    storage::v1::StorageClass,
};
use kube::{
    Api,
    api::{DeleteParams, ListParams, PostParams, PropagationPolicy},
};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use tahiti_azure::{AzureError, AzureErrorKind, BlockingRuntime};
use tahiti_workspace::{
    VolumeBackendError, VolumeResource, WorkspaceVolumeBackend, WorkspaceVolumeRecord,
};

use crate::{
    AzureDiskConfig, DiskError,
    reader::{self, Outcome},
    record::{self, ACCESS_MODE, COMPONENT, Holder, Observed, WORKSPACE_VOLUME, claim_name},
};

/// Counts attaches on a claim, so a checksum can tell that the disk was
/// attached, and possibly written, while it was read.
pub(crate) const ATTACHES: &str = "tahiti.dev/attaches";
const MAX_ATTEMPTS: usize = 3;
const POLL_INTERVAL: Duration = Duration::from_millis(500);

fn unavailable() -> VolumeBackendError {
    VolumeBackendError::unavailable()
}

fn conflict() -> VolumeBackendError {
    VolumeBackendError::conflict()
}

/// A Kubernetes API failure as a backend error: `404` and `409` keep their
/// meaning, and everything else, including a refusal, is an outage.
fn api_error(error: &kube::Error) -> VolumeBackendError {
    match error {
        kube::Error::Api(status) if status.code == 404 => VolumeBackendError::not_found(),
        kube::Error::Api(status) if status.code == 409 => conflict(),
        _other => unavailable(),
    }
}

/// Workspace volumes as Azure Disk CSI persistent volume claims, each on
/// the storage class of its key's Disk Encryption Set (ADR-056).
///
/// The claim is the system of record. Its record is integrity-protected by
/// an HMAC, and its encryption is checked against the live storage class
/// and bound volume on every read. Attach is an exclusive, optimistically
/// concurrent holder on the claim, and the claim admits a single pod. The
/// detached checksum is computed by a read-only job that reports only a
/// digest.
#[derive(Clone)]
pub struct AzureDiskVolumeBackend {
    runtime: Arc<BlockingRuntime>,
    shared: Arc<Shared>,
}

struct Shared {
    client: kube::Client,
    config: AzureDiskConfig,
    jobs: AtomicU64,
}

impl AzureDiskVolumeBackend {
    /// Starts the backend's runtime and creates its Kubernetes client
    /// there, such as `kube::Client::try_default()`.
    ///
    /// # Errors
    ///
    /// Returns `Unavailable` when the runtime or the client cannot start.
    pub fn new<F>(config: AzureDiskConfig, client: F) -> Result<Self, DiskError>
    where
        F: Future<Output = Result<kube::Client, kube::Error>> + Send + 'static,
    {
        let runtime =
            BlockingRuntime::new("tahiti-azure-disk").map_err(|_error| DiskError::unavailable())?;
        let client = runtime
            .run(async move {
                client
                    .await
                    .map_err(|_error| AzureError::of(AzureErrorKind::Unavailable))
            })
            .map_err(|_error| DiskError::unavailable())?;
        Ok(Self {
            runtime: Arc::new(runtime),
            shared: Arc::new(Shared {
                client,
                config,
                jobs: AtomicU64::new(0),
            }),
        })
    }

    fn run<T, F>(&self, work: impl FnOnce(Arc<Shared>) -> F) -> Result<T, VolumeBackendError>
    where
        T: Send + 'static,
        F: Future<Output = Result<T, VolumeBackendError>> + Send + 'static,
    {
        let work = work(Arc::clone(&self.shared));
        self.runtime
            .run(async move { Ok(work.await) })
            .map_err(|_error| unavailable())?
    }
}

impl Shared {
    fn claims(&self) -> Api<PersistentVolumeClaim> {
        Api::namespaced(self.client.clone(), &self.config.catalog.namespace)
    }

    fn jobs(&self) -> Api<Job> {
        Api::namespaced(self.client.clone(), &self.config.catalog.namespace)
    }

    fn pods(&self) -> Api<Pod> {
        Api::namespaced(self.client.clone(), &self.config.catalog.namespace)
    }

    async fn call<T>(
        &self,
        call: impl Future<Output = Result<T, kube::Error>>,
    ) -> Result<T, VolumeBackendError> {
        match tokio::time::timeout(self.config.api_timeout, call).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => Err(api_error(&error)),
            Err(_elapsed) => Err(unavailable()),
        }
    }

    /// Reads an object that may be absent.
    async fn optional<T>(
        &self,
        call: impl Future<Output = Result<T, kube::Error>>,
    ) -> Result<Option<T>, VolumeBackendError> {
        match self.call(call).await {
            Ok(value) => Ok(Some(value)),
            Err(error) if error == VolumeBackendError::not_found() => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn claim(&self, volume_id: &str) -> Result<PersistentVolumeClaim, VolumeBackendError> {
        let name = claim_name(volume_id).ok_or_else(VolumeBackendError::not_found)?;
        self.call(self.claims().get(&name)).await
    }

    /// The claim's record, verified against its live storage class and
    /// volume.
    async fn record(
        &self,
        volume_id: &str,
        claim: &PersistentVolumeClaim,
    ) -> Result<WorkspaceVolumeRecord, VolumeBackendError> {
        self.observed(volume_id, claim)
            .await
            .map(|(record, _terminating)| record)
    }

    /// The claim's verified record, and whether it is terminating.
    async fn observed(
        &self,
        volume_id: &str,
        claim: &PersistentVolumeClaim,
    ) -> Result<(WorkspaceVolumeRecord, bool), VolumeBackendError> {
        let spec = claim.spec.as_ref();
        let storage_class = match spec.and_then(|spec| spec.storage_class_name.as_deref()) {
            Some(name) => {
                self.optional(Api::<StorageClass>::all(self.client.clone()).get(name))
                    .await?
            }
            None => None,
        };
        let volume = match spec.and_then(|spec| spec.volume_name.as_deref()) {
            Some(name) => {
                self.optional(Api::<PersistentVolume>::all(self.client.clone()).get(name))
                    .await?
            }
            None => None,
        };
        let observed = Observed {
            claim,
            storage_class: storage_class.as_ref(),
            volume: volume.as_ref(),
        };
        let record = record::record(
            &observed,
            volume_id,
            &self.config.catalog,
            &self.config.record_key,
        )?;
        Ok((record, record::terminating(&observed)))
    }

    /// The claim as an operator lifecycle command sees it (#189).
    async fn resource(&self, volume_id: &str) -> Result<VolumeResource, VolumeBackendError> {
        let claim = self.claim(volume_id).await?;
        let (record, terminating) = self.observed(volume_id, &claim).await?;
        let holder = match record::holder(&claim, volume_id, &self.config.record_key) {
            Holder::Nobody => None,
            Holder::Compute(compute) => Some(compute),
            Holder::Unverifiable => return Err(conflict()),
        };
        let uid = claim.metadata.uid.as_deref().ok_or_else(conflict)?;
        VolumeResource::new(
            uid,
            record,
            record::retired(&claim),
            terminating,
            holder.as_deref(),
        )
        .map_err(|_error| conflict())
    }

    /// Re-signs the claim with `uid` with the retirement marker set to
    /// `retired`. The write is optimistically concurrent, so it never
    /// lands on a claim that changed, such as one a compute just attached.
    async fn set_retired(
        &self,
        volume_id: &str,
        uid: &str,
        retired: bool,
    ) -> Result<(), VolumeBackendError> {
        for _attempt in 0..MAX_ATTEMPTS {
            let mut claim = self.claim(volume_id).await?;
            if claim.metadata.uid.as_deref() != Some(uid) {
                return Err(conflict());
            }
            let (record, terminating) = self.observed(volume_id, &claim).await?;
            // An unverified record is never re-signed: that would launder
            // it. A held claim is never retired, and a lost or deleting one
            // never returns to service.
            if !record.encrypted_at_rest()
                || retired
                    && record::holder(&claim, volume_id, &self.config.record_key) != Holder::Nobody
                || !retired && terminating
            {
                return Err(conflict());
            }
            if record::retired(&claim) == retired {
                return Ok(());
            }
            record::set_retired(&mut claim, &record, retired, &self.config.record_key);
            if self.replace(&claim).await? {
                return Ok(());
            }
        }
        Err(conflict())
    }

    /// The claim and its record, when the record proves an encrypted,
    /// live disk. Anything less is a conflict: no holder changes on it.
    async fn usable(
        &self,
        volume_id: &str,
    ) -> Result<(PersistentVolumeClaim, Holder), VolumeBackendError> {
        let claim = self.claim(volume_id).await?;
        let record = self.record(volume_id, &claim).await?;
        if !record.encrypted_at_rest() || record.abandoned() {
            return Err(conflict());
        }
        let holder = record::holder(&claim, volume_id, &self.config.record_key);
        Ok((claim, holder))
    }

    async fn ensure(
        &self,
        desired: WorkspaceVolumeRecord,
    ) -> Result<WorkspaceVolumeRecord, VolumeBackendError> {
        let volume_id = desired.volume_id().to_owned();
        let name = claim_name(&volume_id).ok_or_else(conflict)?;
        if self.optional(self.claims().get(&name)).await?.is_none() {
            let class = self
                .config
                .catalog
                .for_key(desired.key_reference())
                .ok_or_else(unavailable)?;
            // A claim is created only on a storage class that encrypts with
            // the key's Disk Encryption Set; otherwise its disk would not be.
            let found = self
                .optional(Api::<StorageClass>::all(self.client.clone()).get(&class.storage_class))
                .await?;
            if !found.is_some_and(|found| record::storage_class_encrypts(&found, class)) {
                return Err(unavailable());
            }
            let mut annotations = record::annotations(&desired, class, &self.config.record_key);
            annotations.insert(ATTACHES.to_owned(), "0".to_owned());
            let claim: PersistentVolumeClaim = serde_json::from_value(json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {
                    "name": name,
                    "labels": {COMPONENT: WORKSPACE_VOLUME},
                    "annotations": annotations,
                },
                "spec": {
                    "storageClassName": class.storage_class,
                    "accessModes": [ACCESS_MODE],
                    "volumeMode": "Filesystem",
                    "resources": {"requests": {
                        "storage": format!("{}Gi", self.config.catalog.disk_size_gib),
                    }},
                },
            }))
            .map_err(|_error| unavailable())?;
            match self
                .call(self.claims().create(&PostParams::default(), &claim))
                .await
            {
                // Another manager may have created it first; either way its
                // record is read below.
                Ok(_created) => {}
                Err(error) if error == conflict() => {}
                Err(error) => return Err(error),
            }
        }
        let claim = self.claim(&volume_id).await?;
        self.record(&volume_id, &claim).await
    }

    async fn attach(&self, volume_id: &str, compute_id: &str) -> Result<(), VolumeBackendError> {
        for _attempt in 0..MAX_ATTEMPTS {
            let (mut claim, holder) = self.usable(volume_id).await?;
            match holder {
                Holder::Compute(current) if current == compute_id => return Ok(()),
                Holder::Compute(_) | Holder::Unverifiable => return Err(conflict()),
                Holder::Nobody => {}
            }
            if self.hold(&mut claim, volume_id, compute_id).await? {
                return Ok(());
            }
        }
        Err(conflict())
    }

    /// Makes `compute_id` the claim's holder, if the claim is unchanged
    /// since it was read. Returns whether it was.
    async fn hold(
        &self,
        claim: &mut PersistentVolumeClaim,
        volume_id: &str,
        compute_id: &str,
    ) -> Result<bool, VolumeBackendError> {
        let attaches = attaches(claim).ok_or_else(conflict)?;
        record::set_holder(claim, volume_id, Some(compute_id), &self.config.record_key);
        claim
            .metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(
                ATTACHES.to_owned(),
                (attaches.saturating_add(1)).to_string(),
            );
        self.replace(claim).await
    }

    async fn replace(&self, claim: &PersistentVolumeClaim) -> Result<bool, VolumeBackendError> {
        let name = claim.metadata.name.clone().ok_or_else(conflict)?;
        match self
            .call(self.claims().replace(&name, &PostParams::default(), claim))
            .await
        {
            Ok(_replaced) => Ok(true),
            Err(error) if error == conflict() => Ok(false),
            Err(error) => Err(error),
        }
    }

    async fn detach(&self, volume_id: &str, compute_id: &str) -> Result<(), VolumeBackendError> {
        for _attempt in 0..MAX_ATTEMPTS {
            let mut claim = self.claim(volume_id).await?;
            match record::holder(&claim, volume_id, &self.config.record_key) {
                Holder::Nobody => return Ok(()),
                Holder::Compute(current) if current == compute_id => {}
                Holder::Compute(_) | Holder::Unverifiable => return Err(conflict()),
            }
            record::set_holder(&mut claim, volume_id, None, &self.config.record_key);
            if self.replace(&claim).await? {
                return Ok(());
            }
        }
        Err(conflict())
    }

    /// The checksum of a detached, usable claim, and its attach count when
    /// the reading started.
    async fn detached_checksum(
        &self,
        volume_id: &str,
    ) -> Result<(String, u64), VolumeBackendError> {
        let (claim, holder) = self.usable(volume_id).await?;
        if holder != Holder::Nobody {
            return Err(conflict());
        }
        let attaches = attaches(&claim).ok_or_else(conflict)?;
        let name = claim.metadata.name.clone().ok_or_else(conflict)?;
        Ok((self.checksum(volume_id, &name).await?, attaches))
    }

    async fn attach_snapshot(
        &self,
        volume_id: &str,
        compute_id: &str,
        expected: &str,
    ) -> Result<(), VolumeBackendError> {
        let (checksum, attaches_before) = self.detached_checksum(volume_id).await?;
        if checksum != expected {
            return Err(conflict());
        }
        // Nothing may have attached between the reading and this attach.
        let (mut claim, holder) = self.usable(volume_id).await?;
        if holder != Holder::Nobody || attaches(&claim) != Some(attaches_before) {
            return Err(conflict());
        }
        if self.hold(&mut claim, volume_id, compute_id).await? {
            Ok(())
        } else {
            Err(conflict())
        }
    }

    /// Runs one checksum job for `claim` and deletes it afterwards.
    async fn checksum(&self, volume_id: &str, claim: &str) -> Result<String, VolumeBackendError> {
        let name = self.job_name(volume_id);
        let job = reader::job(
            &name,
            claim,
            &self.config.reader_image,
            self.config.checksum_timeout,
        )
        .map_err(|()| unavailable())?;
        self.call(self.jobs().create(&PostParams::default(), &job))
            .await?;
        let result = self.await_checksum(&name).await;
        let delete = DeleteParams {
            propagation_policy: Some(PropagationPolicy::Background),
            ..DeleteParams::default()
        };
        // A job left behind expires on its own after it finishes.
        let _deleted = self.call(self.jobs().delete(&name, &delete)).await;
        result
    }

    async fn await_checksum(&self, job: &str) -> Result<String, VolumeBackendError> {
        let deadline = Instant::now() + self.config.checksum_timeout;
        let pods = ListParams::default().labels(&format!("job-name={job}"));
        loop {
            let listed = self.call(self.pods().list(&pods)).await?;
            match reader::outcome(&listed.items) {
                Outcome::Checksum(digest) => return Ok(digest),
                Outcome::Failed => return Err(unavailable()),
                Outcome::Running if Instant::now() >= deadline => return Err(unavailable()),
                Outcome::Running => tokio::time::sleep(POLL_INTERVAL).await,
            }
        }
    }

    fn job_name(&self, volume_id: &str) -> String {
        let count = self.jobs.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let digest = Sha256::digest(format!("{volume_id}\0{nanos}\0{count}").as_bytes());
        let suffix = digest[..8].iter().fold(String::new(), |mut text, byte| {
            use std::fmt::Write as _;
            let _infallible = write!(text, "{byte:02x}");
            text
        });
        format!("tahiti-sum-{suffix}")
    }
}

fn attaches(claim: &PersistentVolumeClaim) -> Option<u64> {
    claim
        .metadata
        .annotations
        .as_ref()?
        .get(ATTACHES)?
        .parse()
        .ok()
}

impl WorkspaceVolumeBackend for AzureDiskVolumeBackend {
    fn ensure(
        &self,
        desired: &WorkspaceVolumeRecord,
    ) -> Result<WorkspaceVolumeRecord, VolumeBackendError> {
        let desired = desired.clone();
        self.run(|shared| async move { shared.ensure(desired).await })
    }

    fn inspect(&self, volume_id: &str) -> Result<WorkspaceVolumeRecord, VolumeBackendError> {
        let volume_id = volume_id.to_owned();
        self.run(|shared| async move {
            let claim = shared.claim(&volume_id).await?;
            shared.record(&volume_id, &claim).await
        })
    }

    fn snapshot_checksum(&self, volume_id: &str) -> Result<String, VolumeBackendError> {
        let volume_id = volume_id.to_owned();
        self.run(|shared| async move {
            shared
                .detached_checksum(&volume_id)
                .await
                .map(|(checksum, _attaches)| checksum)
        })
    }

    fn attach_snapshot(
        &self,
        volume_id: &str,
        compute_id: &str,
        expected_checksum: &str,
    ) -> Result<(), VolumeBackendError> {
        let (volume_id, compute_id, expected) = (
            volume_id.to_owned(),
            compute_id.to_owned(),
            expected_checksum.to_owned(),
        );
        self.run(|shared| async move {
            shared
                .attach_snapshot(&volume_id, &compute_id, &expected)
                .await
        })
    }

    fn attach(&self, volume_id: &str, compute_id: &str) -> Result<(), VolumeBackendError> {
        let (volume_id, compute_id) = (volume_id.to_owned(), compute_id.to_owned());
        self.run(|shared| async move { shared.attach(&volume_id, &compute_id).await })
    }

    fn detach(&self, volume_id: &str, compute_id: &str) -> Result<(), VolumeBackendError> {
        let (volume_id, compute_id) = (volume_id.to_owned(), compute_id.to_owned());
        self.run(|shared| async move { shared.detach(&volume_id, &compute_id).await })
    }

    fn resource(&self, volume_id: &str) -> Result<VolumeResource, VolumeBackendError> {
        let volume_id = volume_id.to_owned();
        self.run(|shared| async move { shared.resource(&volume_id).await })
    }

    fn set_retired(
        &self,
        volume_id: &str,
        resource_uid: &str,
        retired: bool,
    ) -> Result<(), VolumeBackendError> {
        let (volume_id, uid) = (volume_id.to_owned(), resource_uid.to_owned());
        self.run(|shared| async move { shared.set_retired(&volume_id, &uid, retired).await })
    }

    fn holder(&self, volume_id: &str) -> Result<Option<String>, VolumeBackendError> {
        let volume_id = volume_id.to_owned();
        self.run(|shared| async move {
            let claim = shared.claim(&volume_id).await?;
            match record::holder(&claim, &volume_id, &shared.config.record_key) {
                Holder::Nobody => Ok(None),
                Holder::Compute(compute) => Ok(Some(compute)),
                Holder::Unverifiable => Err(conflict()),
            }
        })
    }
}

/// The persistent volume claim a workspace volume lives in, `tahiti-ws-<32
/// hex>`, which a sandbox mounts (ADR-057). `None` for anything but a
/// workspace volume ID.
#[must_use]
pub fn workspace_claim(volume_id: &str) -> Option<String> {
    claim_name(volume_id)
}

impl fmt::Debug for AzureDiskVolumeBackend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AzureDiskVolumeBackend")
            .field("config", &self.shared.config)
            .finish_non_exhaustive()
    }
}
