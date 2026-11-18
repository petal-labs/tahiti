use std::{
    future::Future,
    pin::pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
};

use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_driver::{
    CancellationToken, DriverError, ReconcileDriver, ReconcileFuture, ReconcileObservation,
    ReconcileTarget,
};
use tahiti_manager::{
    FakeClock, LeaseManager, LeaseRequest, LeaseTarget, ManagerErrorCode, MemoryLifecycleAuditSink,
    MemoryPauseResumeAuditSink, MemoryStateStore,
};
use tahiti_workspace::{
    KeyReference, MemoryVolumeAuditSink, MemoryWorkspaceKeyProvider, MemoryWorkspaceVolumeBackend,
    WorkspaceVolumeManager,
};

const PAYLOAD: &[u8] = b"workspace survives paused compute replacement";

#[test]
fn workspace_checksum_survives_pause_reclaim_and_fresh_lease_resume() {
    let clock = FakeClock::new(10_000);
    let state = MemoryStateStore::new();
    let leases = LeaseManager::open(state.clone(), clock.clone()).expect("lease manager");
    let volume_backend = MemoryWorkspaceVolumeBackend::new();
    let volumes = WorkspaceVolumeManager::new(
        volume_backend.clone(),
        MemoryWorkspaceKeyProvider::try_new([(
            ("tenant-a", "workspace-a"),
            KeyReference::new("keyref_workspace_a_0123456789abcdef").expect("key reference"),
        )])
        .expect("key provider"),
        clock.clone(),
        Arc::new(MemoryVolumeAuditSink::new()),
    );
    let old_owner = owner("run-old", 20_000);
    let old_lease = LeaseRequest::new("lease-old", "sandbox-1", 5_000).expect("old lease");
    leases.acquire(&old_owner, &old_lease).expect("acquire");

    let cancellation = CancellationToken::new();
    let volume = volumes.claim(&old_owner, &cancellation).expect("claim");
    let old_attachment = volumes
        .attach(&old_owner, &volume, "lease-old", &cancellation)
        .expect("attach old compute");
    volume_backend
        .write_fixture(&old_attachment, PAYLOAD)
        .expect("write fixture");
    let checksum = volume_backend
        .checksum(&old_attachment)
        .expect("initial checksum");

    let lifecycle_audit = MemoryPauseResumeAuditSink::new();
    leases
        .pause(
            &old_owner,
            &LeaseTarget::new("lease-old", "sandbox-1").expect("old target"),
            &lifecycle_audit,
            &cancellation,
        )
        .expect("pause");
    drop(leases);

    let resumed_manager = LeaseManager::open(state, clock.clone()).expect("restart manager");
    block_on(resumed_manager.reconcile_once(
        &ReapingDriver::new("uid-old"),
        &MemoryLifecycleAuditSink::new(),
        &cancellation,
    ))
    .expect("reclaim old compute");
    clock.set(20_000);
    let fresh_owner = owner("run-new", 30_000);
    volumes
        .detach(&fresh_owner, &old_attachment, &cancellation)
        .expect("freshly authorized detach of retained volume");

    resumed_manager
        .resume(
            &fresh_owner,
            &LeaseRequest::new("lease-new", "sandbox-1", 5_000).expect("new lease"),
            &lifecycle_audit,
            &cancellation,
        )
        .expect("resume");
    let new_attachment = volumes
        .attach(&fresh_owner, &volume, "lease-new", &cancellation)
        .expect("attach replacement compute");
    assert_eq!(
        volume_backend
            .checksum(&new_attachment)
            .expect("resumed checksum"),
        checksum
    );
    assert!(volume_backend.checksum(&old_attachment).is_err());
    assert_eq!(volume_backend.volume_count().expect("volume count"), 1);
    assert!(matches!(
        resumed_manager
            .active_lease(
                &old_owner,
                &LeaseTarget::new("lease-old", "sandbox-1").expect("old target"),
            )
            .expect_err("old lease stays revoked")
            .code(),
        ManagerErrorCode::NotFound | ManagerErrorCode::StaleLease
    ));
}

fn owner(run: &str, expires_at_unix_ms: u64) -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/pause-resume",
        "tenant-a",
        "workspace-a",
        run,
    )
    .expect("identity")
    .bind_verified_credential(expires_at_unix_ms)
    .expect("credential")
}

struct ReapingDriver {
    present: AtomicBool,
    uid: String,
    target: Mutex<Option<ReconcileTarget>>,
}

impl ReapingDriver {
    fn new(uid: &str) -> Self {
        Self {
            present: AtomicBool::new(true),
            uid: uid.to_owned(),
            target: Mutex::new(None),
        }
    }
}

impl ReconcileDriver for ReapingDriver {
    fn observe<'a>(
        &'a self,
        target: &'a ReconcileTarget,
        _cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, Option<ReconcileObservation>> {
        Box::pin(async move {
            *self
                .target
                .lock()
                .map_err(|_error| DriverError::internal())? = Some(target.clone());
            self.present
                .load(Ordering::Acquire)
                .then(|| ReconcileObservation::new(&self.uid))
                .transpose()
        })
    }

    fn reap<'a>(
        &'a self,
        _target: &'a ReconcileTarget,
        _observation: &'a ReconcileObservation,
        _cancellation: &'a CancellationToken,
    ) -> ReconcileFuture<'a, ()> {
        Box::pin(async move {
            self.present.store(false, Ordering::Release);
            Ok(())
        })
    }
}

fn block_on<F: Future>(future: F) -> F::Output {
    let mut context = Context::from_waker(Waker::noop());
    let mut future = pin!(future);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => return output,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}
