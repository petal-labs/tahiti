use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use crate::HarnessError;

pub const MAX_REGISTRY_BYTES: u64 = 65_536;
pub const MAX_PROBES: usize = 256;
const MAX_ARGUMENTS: usize = 32;
const MAX_ARGUMENT_BYTES: usize = 256;
const MAX_COMMAND_BYTES: usize = 512;
const MAX_TIMEOUT_MS: u64 = 60_000;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeRegistry {
    pub schema_version: u16,
    pub suite_id: String,
    pub probes: Vec<ProbeSpec>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeSpec {
    pub id: String,
    pub label: String,
    pub required: bool,
    pub enabled: bool,
    pub timeout_ms: u64,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub expected_exit_code: u8,
}

impl ProbeRegistry {
    pub(crate) fn load(path: &Path) -> Result<(Self, PathBuf), HarnessError> {
        let metadata = fs::metadata(path).map_err(|_error| HarnessError::registry_unavailable())?;
        if !metadata.is_file() || metadata.len() > MAX_REGISTRY_BYTES {
            return Err(HarnessError::invalid_registry());
        }
        let bytes = fs::read(path).map_err(|_error| HarnessError::registry_unavailable())?;
        let registry: Self =
            serde_json::from_slice(&bytes).map_err(|_error| HarnessError::invalid_registry())?;
        let base = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .canonicalize()
            .map_err(|_error| HarnessError::registry_unavailable())?;
        registry.validate(&base)?;
        Ok((registry, base))
    }

    fn validate(&self, base: &Path) -> Result<(), HarnessError> {
        if self.schema_version != 1
            || !valid_name(&self.suite_id, false)
            || self.probes.is_empty()
            || self.probes.len() > MAX_PROBES
        {
            return Err(HarnessError::invalid_registry());
        }
        let mut identifiers = HashSet::with_capacity(self.probes.len());
        for probe in &self.probes {
            if !identifiers.insert(&probe.id) {
                return Err(HarnessError::invalid_registry());
            }
            probe.validate(base)?;
        }
        Ok(())
    }
}

impl ProbeSpec {
    fn validate(&self, base: &Path) -> Result<(), HarnessError> {
        let valid = valid_name(&self.id, true)
            && valid_name(&self.label, false)
            && (1..=MAX_TIMEOUT_MS).contains(&self.timeout_ms)
            && !self.command.is_empty()
            && self.command.len() <= MAX_COMMAND_BYTES
            && self.args.len() <= MAX_ARGUMENTS
            && self
                .args
                .iter()
                .all(|arg| arg.len() <= MAX_ARGUMENT_BYTES && !arg.as_bytes().contains(&0));
        if !valid || !safe_relative_path(Path::new(&self.command)) {
            return Err(HarnessError::invalid_registry());
        }
        let executable = base
            .join(&self.command)
            .canonicalize()
            .map_err(|_error| HarnessError::invalid_registry())?;
        if !executable.starts_with(base) || !executable.is_file() {
            return Err(HarnessError::invalid_registry());
        }
        Ok(())
    }
}

pub(crate) fn executable_path(base: &Path, probe: &ProbeSpec) -> PathBuf {
    base.join(&probe.command)
}

fn safe_relative_path(path: &Path) -> bool {
    !path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

fn valid_name(value: &str, uppercase: bool) -> bool {
    if value.is_empty() || value.len() > 64 {
        return false;
    }
    value.bytes().all(|byte| {
        let alpha = if uppercase {
            byte.is_ascii_uppercase()
        } else {
            byte.is_ascii_lowercase()
        };
        alpha || byte.is_ascii_digit() || b"._-".contains(&byte)
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{safe_relative_path, valid_name};

    #[test]
    fn command_paths_stay_relative_and_normal() {
        assert!(safe_relative_path(Path::new("probes/check.sh")));
        assert!(!safe_relative_path(Path::new("../check.sh")));
        assert!(!safe_relative_path(Path::new("/tmp/check.sh")));
        assert!(!safe_relative_path(Path::new("./probes/check.sh")));
    }

    #[test]
    fn identifiers_use_stable_bounded_alphabet() {
        assert!(valid_name("THREAT-TEST-001", true));
        assert!(valid_name("container-vm", false));
        assert!(!valid_name("threat-test-001", true));
        assert!(!valid_name("Container VM", false));
        assert!(!valid_name(&"a".repeat(65), false));
    }
}
