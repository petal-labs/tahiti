use std::{fs, path::Path};

use serde::Deserialize;
use tahiti_driver_k8s::{Adr005LocalDevelopment, KubernetesDriverConfig, RuntimeProfile};

use crate::{BenchError, BenchErrorCode};

pub const MAX_CONFIG_BYTES: usize = 65_536;
/// More sandboxes than this per node is a capacity test, not a benchmark.
pub const MAX_DENSITY: u16 = 32;

/// A runtime profile to measure. gVisor needs ADR-005's explicit
/// acknowledgment that it is not a production tier.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(tag = "profile", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ProfileConfig {
    Production,
    LocalDevelopmentGvisor { acknowledge_not_production: bool },
}

/// The reviewed benchmark plan. The schema has no field that weakens a
/// control, chooses a runtime class, or sets resources: those come only from
/// the production driver.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchConfig {
    pub schema_version: u16,
    pub namespace: String,
    pub profiles: Vec<ProfileConfig>,
    pub workload_image: String,
    pub browser_image: String,
    pub cold_starts: u16,
    pub warm_starts: u16,
    pub exec_samples: u16,
    pub filesystem_samples: u16,
    pub filesystem_mib: u16,
    pub browser_samples: u16,
    pub max_density: u16,
    pub timeout_seconds: u16,
}

impl BenchConfig {
    /// # Errors
    ///
    /// Returns `invalid_config` for an unreadable, oversized, or invalid file.
    pub fn load(path: &Path) -> Result<Self, BenchError> {
        let bytes = fs::read(path).map_err(|_error| invalid())?;
        Self::from_json(&bytes)
    }

    /// # Errors
    ///
    /// Returns `invalid_config` for an oversized, unknown-field, or
    /// out-of-bounds document.
    pub fn from_json(bytes: &[u8]) -> Result<Self, BenchError> {
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(invalid());
        }
        let config: Self = serde_json::from_slice(bytes).map_err(|_error| invalid())?;
        config.validate()?;
        Ok(config)
    }

    /// The driver profiles to measure, in order.
    #[must_use]
    pub fn runtime_profiles(&self) -> Vec<RuntimeProfile> {
        self.profiles
            .iter()
            .map(|profile| match profile {
                ProfileConfig::Production => RuntimeProfile::Production,
                ProfileConfig::LocalDevelopmentGvisor { .. } => {
                    RuntimeProfile::LocalDevelopmentGvisor
                }
            })
            .collect()
    }

    /// The production driver configuration for `profile`.
    ///
    /// # Errors
    ///
    /// Returns `invalid_config` when the namespace is rejected.
    pub fn driver_config(
        &self,
        profile: RuntimeProfile,
    ) -> Result<KubernetesDriverConfig, BenchError> {
        match profile {
            RuntimeProfile::Production => KubernetesDriverConfig::new(self.namespace.clone()),
            RuntimeProfile::LocalDevelopmentGvisor => {
                KubernetesDriverConfig::local_development_gvisor(
                    self.namespace.clone(),
                    Adr005LocalDevelopment::acknowledge_not_production(),
                )
            }
        }
        .map_err(|_error| invalid())
    }

    fn validate(&self) -> Result<(), BenchError> {
        let profiles = self.runtime_profiles();
        let unique = profiles
            .iter()
            .enumerate()
            .all(|(index, profile)| !profiles[..index].contains(profile));
        let acknowledged = self.profiles.iter().all(|profile| match profile {
            ProfileConfig::Production => true,
            ProfileConfig::LocalDevelopmentGvisor {
                acknowledge_not_production,
            } => *acknowledge_not_production,
        });
        let valid = self.schema_version == 1
            && valid_dns_label(&self.namespace)
            && !self.profiles.is_empty()
            && unique
            && acknowledged
            && digest_pinned(&self.workload_image)
            && digest_pinned(&self.browser_image)
            && (1..=50).contains(&self.cold_starts)
            && (1..=50).contains(&self.warm_starts)
            && (1..=500).contains(&self.exec_samples)
            && (1..=200).contains(&self.filesystem_samples)
            && (1..=64).contains(&self.filesystem_mib)
            && (1..=50).contains(&self.browser_samples)
            && (1..=MAX_DENSITY).contains(&self.max_density)
            && (1..=600).contains(&self.timeout_seconds);
        if valid { Ok(()) } else { Err(invalid()) }
    }
}

const fn invalid() -> BenchError {
    BenchError::new(BenchErrorCode::InvalidConfig)
}

fn valid_dns_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && value.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && value
            .as_bytes()
            .last()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

fn digest_pinned(value: &str) -> bool {
    let Some((name, digest)) = value.rsplit_once("@sha256:") else {
        return false;
    };
    !name.is_empty()
        && value.len() <= 512
        && digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}
