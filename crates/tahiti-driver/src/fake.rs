use std::{collections::BTreeMap, sync::Mutex};

use tahiti_protocol::{SandboxSpec, SandboxState, SandboxStatus, Validate, negotiate};

use crate::{
    CancellationToken, DriverError, DriverFuture, DriverResult, SandboxDriver, SandboxTarget,
};

#[derive(Clone)]
struct Record {
    spec: SandboxSpec,
    status: SandboxStatus,
}

#[derive(Default)]
pub struct FakeSandboxDriver {
    records: Mutex<BTreeMap<String, Record>>,
}

impl FakeSandboxDriver {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn transition<'a>(
        &'a self,
        target: &'a SandboxTarget,
        state: SandboxState,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        Box::pin(async move { self.transition_now(target, state, cancellation) })
    }

    fn create_now(&self, spec: &SandboxSpec, cancellation: &CancellationToken) -> DriverResult {
        check_cancelled(cancellation)?;
        spec.validate()
            .map_err(|_error| DriverError::invalid_request())?;
        let version = negotiate(spec.version).map_err(|_error| DriverError::invalid_request())?;
        let mut records = self
            .records
            .lock()
            .map_err(|_error| DriverError::internal())?;
        if let Some(record) = records.get(&spec.sandbox_id) {
            return if record.spec == *spec {
                Ok(record.status.clone())
            } else {
                Err(DriverError::conflict())
            };
        }
        check_cancelled(cancellation)?;
        let status = SandboxStatus {
            version,
            sandbox_id: spec.sandbox_id.clone(),
            state: SandboxState::Pending,
        };
        records.insert(
            spec.sandbox_id.clone(),
            Record {
                spec: spec.clone(),
                status: status.clone(),
            },
        );
        Ok(status)
    }

    fn status_now(&self, target: &SandboxTarget, cancellation: &CancellationToken) -> DriverResult {
        check_cancelled(cancellation)?;
        let records = self
            .records
            .lock()
            .map_err(|_error| DriverError::internal())?;
        records
            .get(target.sandbox_id())
            .map(|record| with_version(&record.status, target.version()))
            .ok_or_else(DriverError::not_found)
    }

    fn destroy_now(
        &self,
        target: &SandboxTarget,
        cancellation: &CancellationToken,
    ) -> DriverResult {
        check_cancelled(cancellation)?;
        let mut records = self
            .records
            .lock()
            .map_err(|_error| DriverError::internal())?;
        let record = records
            .get_mut(target.sandbox_id())
            .ok_or_else(DriverError::not_found)?;
        check_cancelled(cancellation)?;
        record.status.state = SandboxState::Stopped;
        Ok(with_version(&record.status, target.version()))
    }

    fn transition_now(
        &self,
        target: &SandboxTarget,
        state: SandboxState,
        cancellation: &CancellationToken,
    ) -> DriverResult {
        check_cancelled(cancellation)?;
        let mut records = self
            .records
            .lock()
            .map_err(|_error| DriverError::internal())?;
        let record = records
            .get_mut(target.sandbox_id())
            .ok_or_else(DriverError::not_found)?;
        if !valid_transition(record.status.state, state) {
            return Err(DriverError::invalid_transition());
        }
        check_cancelled(cancellation)?;
        record.status.state = state;
        Ok(with_version(&record.status, target.version()))
    }
}

impl SandboxDriver for FakeSandboxDriver {
    fn create<'a>(
        &'a self,
        spec: &'a SandboxSpec,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        Box::pin(async move { self.create_now(spec, cancellation) })
    }

    fn status<'a>(
        &'a self,
        target: &'a SandboxTarget,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        Box::pin(async move { self.status_now(target, cancellation) })
    }

    fn destroy<'a>(
        &'a self,
        target: &'a SandboxTarget,
        cancellation: &'a CancellationToken,
    ) -> DriverFuture<'a> {
        Box::pin(async move { self.destroy_now(target, cancellation) })
    }
}

fn check_cancelled(cancellation: &CancellationToken) -> Result<(), DriverError> {
    if cancellation.is_cancelled() {
        Err(DriverError::cancelled())
    } else {
        Ok(())
    }
}

fn valid_transition(current: SandboxState, next: SandboxState) -> bool {
    current == next
        || matches!(
            (current, next),
            (
                SandboxState::Pending,
                SandboxState::Ready | SandboxState::Failed
            ) | (SandboxState::Ready, SandboxState::Failed)
        )
}

fn with_version(
    status: &SandboxStatus,
    version: tahiti_protocol::ProtocolVersion,
) -> SandboxStatus {
    SandboxStatus {
        version,
        sandbox_id: status.sandbox_id.clone(),
        state: status.state,
    }
}
