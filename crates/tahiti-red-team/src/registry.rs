use std::{collections::HashSet, fs, marker::PhantomData, path::Path};

use serde::Deserialize;
use tahiti_threat_harness::HarnessError;

use crate::{Category, SuiteArea};

pub const MAX_RED_TEAM_REGISTRY_BYTES: usize = 65_536;
pub const MAX_RED_TEAM_PROBES: usize = 64;
const MAX_TIMEOUT_MS: u64 = 60_000;
const MAX_NAME_BYTES: usize = 64;

/// A reviewed list of probes, grouped by area `A`. Every probe it names is
/// required: the schema has no way to make one optional.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, bound = "")]
pub struct Registry<A> {
    schema_version: u16,
    suite_id: String,
    probes: Vec<RegistryEntry>,
    #[serde(skip)]
    area: PhantomData<A>,
}

/// The red-team suite's registry, `security/red-team.json`.
pub type RedTeamRegistry = Registry<Category>;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RegistryEntry {
    pub(crate) id: String,
    pub(crate) category: String,
    pub(crate) enabled: bool,
    pub(crate) timeout_ms: u64,
}

impl<A: SuiteArea> Registry<A> {
    /// Loads and validates a registry file.
    ///
    /// # Errors
    ///
    /// Returns `registry_unavailable` when the file cannot be read and
    /// `invalid_registry` when it is not a bounded, valid registry.
    pub fn load(path: &Path) -> Result<Self, HarnessError> {
        let metadata = fs::metadata(path).map_err(|_error| HarnessError::registry_unavailable())?;
        let too_large = usize::try_from(metadata.len())
            .map_or(true, |length| length > MAX_RED_TEAM_REGISTRY_BYTES);
        if !metadata.is_file() || too_large {
            return Err(HarnessError::invalid_registry());
        }
        let bytes = fs::read(path).map_err(|_error| HarnessError::registry_unavailable())?;
        Self::from_json(&bytes)
    }

    /// Parses and validates a registry document.
    ///
    /// # Errors
    ///
    /// Returns `invalid_registry` for an oversized, unknown-field, duplicate,
    /// or out-of-bounds document.
    pub fn from_json(bytes: &[u8]) -> Result<Self, HarnessError> {
        if bytes.len() > MAX_RED_TEAM_REGISTRY_BYTES {
            return Err(HarnessError::invalid_registry());
        }
        let registry: Self =
            serde_json::from_slice(bytes).map_err(|_error| HarnessError::invalid_registry())?;
        registry.validate()?;
        Ok(registry)
    }

    #[must_use]
    pub fn suite_id(&self) -> &str {
        &self.suite_id
    }

    /// The registered probe IDs, in execution order.
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.probes.iter().map(|entry| entry.id.as_str())
    }

    pub(crate) fn entries(&self) -> &[RegistryEntry] {
        &self.probes
    }

    fn validate(&self) -> Result<(), HarnessError> {
        if self.schema_version != 1
            || !valid_name(&self.suite_id, false)
            || self.probes.is_empty()
            || self.probes.len() > MAX_RED_TEAM_PROBES
        {
            return Err(HarnessError::invalid_registry());
        }
        let mut ids = HashSet::with_capacity(self.probes.len());
        for entry in &self.probes {
            let valid = ids.insert(entry.id.as_str())
                && valid_name(&entry.id, true)
                && A::from_label(&entry.category).is_some()
                && (1..=MAX_TIMEOUT_MS).contains(&entry.timeout_ms);
            if !valid {
                return Err(HarnessError::invalid_registry());
            }
        }
        Ok(())
    }
}

fn valid_name(value: &str, uppercase: bool) -> bool {
    !value.is_empty()
        && value.len() <= MAX_NAME_BYTES
        && value.bytes().all(|byte| {
            let letter = if uppercase {
                byte.is_ascii_uppercase()
            } else {
                byte.is_ascii_lowercase()
            };
            letter || byte.is_ascii_digit() || b"._-".contains(&byte)
        })
}
