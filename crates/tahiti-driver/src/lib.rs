//! Runtime-neutral sandbox lifecycle driver contract.

mod cancellation;
mod driver;
mod error;
mod fake;
mod registry;
mod target;

pub use cancellation::CancellationToken;
pub use driver::{DriverFuture, DriverResult, SandboxDriver};
pub use error::{DriverError, DriverErrorCode};
pub use fake::FakeSandboxDriver;
pub use registry::DriverRegistry;
pub use target::SandboxTarget;
