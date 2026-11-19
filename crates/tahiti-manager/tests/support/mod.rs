use tahiti_auth::{AuthorizationContext, IdentityBinding};

#[allow(dead_code)]
pub fn authorization(tenant: &str, workspace: &str, run: &str) -> AuthorizationContext {
    authorization_until(tenant, workspace, run, u64::MAX)
}

#[allow(dead_code)]
pub fn authorization_until(
    tenant: &str,
    workspace: &str,
    run: &str,
    expires_at_unix_ms: u64,
) -> AuthorizationContext {
    IdentityBinding::new("spiffe://tahiti.test/workload/unit", tenant, workspace, run)
        .expect("authorization fixture")
        .bind_verified_credential(expires_at_unix_ms)
        .expect("credential expiry fixture")
}

/// A cluster on which every ended lease's sandbox is already gone.
#[allow(dead_code)]
pub struct AbsentSandbox;

impl tahiti_driver::ReconcileDriver for AbsentSandbox {
    fn observe<'a>(
        &'a self,
        _target: &'a tahiti_driver::ReconcileTarget,
        _cancellation: &'a tahiti_driver::CancellationToken,
    ) -> tahiti_driver::ReconcileFuture<'a, Option<tahiti_driver::ReconcileObservation>> {
        Box::pin(async { Ok(None) })
    }

    fn reap<'a>(
        &'a self,
        _target: &'a tahiti_driver::ReconcileTarget,
        _observation: &'a tahiti_driver::ReconcileObservation,
        _cancellation: &'a tahiti_driver::CancellationToken,
    ) -> tahiti_driver::ReconcileFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

/// Reconciles one ended lease, as must happen before its sandbox ID can be
/// leased again.
#[allow(dead_code)]
pub fn reconcile_absent<S: tahiti_manager::StateStore, C: tahiti_manager::Clock>(
    manager: &tahiti_manager::LeaseManager<S, C>,
) {
    use std::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    let audit = tahiti_manager::MemoryLifecycleAuditSink::new();
    let cancellation = tahiti_driver::CancellationToken::new();
    let mut future = pin!(manager.reconcile_once(&AbsentSandbox, &audit, &cancellation));
    let mut context = Context::from_waker(Waker::noop());
    let report = loop {
        if let Poll::Ready(report) = future.as_mut().poll(&mut context) {
            break report;
        }
        std::thread::yield_now();
    };
    assert_eq!(
        report.expect("reconcile ended lease").status(),
        tahiti_manager::ReconcileStatus::AlreadyAbsent
    );
}
