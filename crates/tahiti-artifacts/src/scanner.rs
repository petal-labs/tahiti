use std::{
    error::Error,
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use tahiti_driver::CancellationToken;

use crate::{QuarantinedArtifact, model::valid_metadata};

#[derive(Clone, Eq, PartialEq)]
pub struct ScanReport {
    clean: bool,
    scanner: String,
    version: String,
}

impl ScanReport {
    /// Creates a clean scan result with bounded scanner provenance.
    ///
    /// # Errors
    ///
    /// Rejects malformed scanner metadata.
    pub fn clean(
        scanner: impl Into<String>,
        version: impl Into<String>,
    ) -> Result<Self, ArtifactScannerError> {
        Self::new(true, scanner.into(), version.into())
    }

    /// Creates a malware result with bounded scanner provenance.
    ///
    /// # Errors
    ///
    /// Rejects malformed scanner metadata.
    pub fn malware(
        scanner: impl Into<String>,
        version: impl Into<String>,
    ) -> Result<Self, ArtifactScannerError> {
        Self::new(false, scanner.into(), version.into())
    }

    fn new(clean: bool, scanner: String, version: String) -> Result<Self, ArtifactScannerError> {
        if !valid_metadata(&scanner) || !valid_metadata(&version) {
            return Err(ArtifactScannerError);
        }
        Ok(Self {
            clean,
            scanner,
            version,
        })
    }

    pub(crate) const fn is_clean(&self) -> bool {
        self.clean
    }

    pub(crate) fn scanner(&self) -> &str {
        &self.scanner
    }

    pub(crate) fn version(&self) -> &str {
        &self.version
    }
}

impl fmt::Debug for ScanReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ScanReport { redacted: true }")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArtifactScannerError;

impl ArtifactScannerError {
    #[must_use]
    pub const fn unavailable() -> Self {
        Self
    }
}

impl fmt::Display for ArtifactScannerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("artifact scanner is unavailable")
    }
}

impl Error for ArtifactScannerError {}

pub trait ArtifactScanner: Send + Sync {
    /// Scans the exact immutable bytes later offered to the artifact store.
    ///
    /// # Errors
    ///
    /// Returns a sanitized dependency error; callers must retain quarantine.
    fn scan(
        &self,
        artifact: &QuarantinedArtifact,
        cancellation: &CancellationToken,
    ) -> Result<ScanReport, ArtifactScannerError>;
}

#[derive(Clone)]
pub struct MemoryArtifactScanner {
    scanner: Arc<String>,
    version: Arc<String>,
    signatures: Arc<Vec<Vec<u8>>>,
    failing: Arc<AtomicBool>,
    scan_calls: Arc<AtomicUsize>,
}

impl MemoryArtifactScanner {
    /// Creates a deterministic signature scanner for contract tests.
    ///
    /// # Errors
    ///
    /// Rejects malformed metadata, empty signatures, or excessive signature catalogs.
    pub fn try_new(
        scanner: impl Into<String>,
        version: impl Into<String>,
        signatures: impl IntoIterator<Item = Vec<u8>>,
    ) -> Result<Self, ArtifactScannerError> {
        let scanner = scanner.into();
        let version = version.into();
        let signatures: Vec<Vec<u8>> = signatures.into_iter().collect();
        if !valid_metadata(&scanner)
            || !valid_metadata(&version)
            || signatures.is_empty()
            || signatures.len() > 64
            || signatures
                .iter()
                .any(|signature| signature.is_empty() || signature.len() > 1_024)
        {
            return Err(ArtifactScannerError);
        }
        Ok(Self {
            scanner: Arc::new(scanner),
            version: Arc::new(version),
            signatures: Arc::new(signatures),
            failing: Arc::new(AtomicBool::new(false)),
            scan_calls: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub fn fail(&self) {
        self.failing.store(true, Ordering::Release);
    }

    pub fn recover(&self) {
        self.failing.store(false, Ordering::Release);
    }

    #[must_use]
    pub fn scan_calls(&self) -> usize {
        self.scan_calls.load(Ordering::Acquire)
    }
}

impl ArtifactScanner for MemoryArtifactScanner {
    fn scan(
        &self,
        artifact: &QuarantinedArtifact,
        cancellation: &CancellationToken,
    ) -> Result<ScanReport, ArtifactScannerError> {
        self.scan_calls.fetch_add(1, Ordering::AcqRel);
        if self.failing.load(Ordering::Acquire) || cancellation.is_cancelled() {
            return Err(ArtifactScannerError);
        }
        let malicious = self.signatures.iter().any(|signature| {
            artifact
                .bytes()
                .windows(signature.len())
                .any(|window| window == signature)
        });
        Ok(if malicious {
            ScanReport::malware((*self.scanner).clone(), (*self.version).clone())?
        } else {
            ScanReport::new(true, (*self.scanner).clone(), (*self.version).clone())?
        })
    }
}

impl fmt::Debug for MemoryArtifactScanner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryArtifactScanner { redacted: true }")
    }
}
