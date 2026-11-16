mod error;
mod schema;
mod validation;

use std::path::Path;

pub use error::{GateError, GateErrorCode};
use schema::Manifest;
use serde::Serialize;

const MAX_MANIFEST_BYTES: u64 = 65_536;

#[derive(Debug, Serialize)]
pub struct GateReport {
    phase: &'static str,
    status: &'static str,
    verified_work_items: usize,
}

/// Verifies all committed Phase 0 evidence beneath `root`.
///
/// # Errors
///
/// Returns a stable, sanitized [`GateError`] when the manifest is malformed,
/// evidence is missing or failed, a decision is not accepted, a required probe
/// is skipped, or the runtime policy permits a downgrade.
pub fn verify_gate(manifest_path: &Path, root: &Path) -> Result<GateReport, GateError> {
    validate_manifest_location(manifest_path, root)?;
    let metadata = std::fs::metadata(manifest_path).map_err(|_| GateError::missing_evidence())?;
    if !metadata.is_file() || metadata.len() > MAX_MANIFEST_BYTES {
        return Err(GateError::invalid_manifest());
    }
    let bytes = std::fs::read(manifest_path).map_err(|_| GateError::missing_evidence())?;
    let manifest: Manifest =
        serde_json::from_slice(&bytes).map_err(|_| GateError::invalid_manifest())?;
    validation::validate(&manifest, root)?;
    Ok(GateReport {
        phase: "phase-0",
        status: "passed",
        verified_work_items: manifest.work_items.len(),
    })
}

fn validate_manifest_location(manifest_path: &Path, root: &Path) -> Result<(), GateError> {
    let canonical_root = root
        .canonicalize()
        .map_err(|_| GateError::missing_evidence())?;
    let canonical_manifest = manifest_path
        .canonicalize()
        .map_err(|_| GateError::missing_evidence())?;
    if !canonical_manifest.starts_with(canonical_root) {
        return Err(GateError::invalid_manifest());
    }
    Ok(())
}
