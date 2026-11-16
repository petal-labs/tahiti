use std::{collections::BTreeMap, sync::Arc};

use crate::{DriverError, SandboxDriver};

pub struct DriverRegistry {
    drivers: BTreeMap<String, Arc<dyn SandboxDriver>>,
}

impl DriverRegistry {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            drivers: BTreeMap::new(),
        }
    }

    /// Builds a registry containing one configured driver.
    ///
    /// # Errors
    ///
    /// Returns a sanitized invalid-request error when the driver name is not a
    /// bounded lowercase identifier.
    pub fn single<D>(name: &str, driver: Arc<D>) -> Result<Self, DriverError>
    where
        D: SandboxDriver + 'static,
    {
        validate_name(name)?;
        let mut drivers = BTreeMap::new();
        let erased: Arc<dyn SandboxDriver> = driver;
        drivers.insert(name.to_owned(), erased);
        Ok(Self { drivers })
    }

    /// Resolves an explicitly configured driver without applying a fallback.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error for an invalid or unconfigured driver name.
    pub fn resolve(&self, name: &str) -> Result<Arc<dyn SandboxDriver>, DriverError> {
        validate_name(name)?;
        self.drivers
            .get(name)
            .cloned()
            .ok_or_else(DriverError::unknown_driver)
    }
}

fn validate_name(name: &str) -> Result<(), DriverError> {
    let valid_length = !name.is_empty() && name.len() <= 64;
    let valid_characters = name.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
    });
    if valid_length && valid_characters {
        Ok(())
    } else {
        Err(DriverError::invalid_request())
    }
}
