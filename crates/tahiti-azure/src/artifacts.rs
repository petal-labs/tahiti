use std::{fmt, time::Duration};

use serde::{Deserialize, Serialize};
use tahiti_artifacts::{
    ArtifactPublication, ArtifactQuarantine, ArtifactQuarantineError, ArtifactScanner,
    ArtifactScannerError, ArtifactStore, ArtifactStoreError, MAX_ARTIFACT_BYTES, PublishedArtifact,
    QuarantinedArtifact, ScanReport,
};
use tahiti_driver::CancellationToken;

use crate::{
    AzureError, BlobContainer, BlobName, ETag, Precondition, PutOutcome, blocking::BlockingRuntime,
};

/// The index tag Defender for Storage writes with its verdict.
pub const DEFENDER_RESULT_TAG: &str = "Malware Scanning scan result";
/// Defender's verdict for a blob with no threat.
pub const DEFENDER_CLEAN: &str = "No threats found";
/// Defender's verdict for a blob with a threat.
pub const DEFENDER_MALICIOUS: &str = "Malicious";
/// The scanner and version every Defender report names.
pub const DEFENDER_SCANNER: &str = "defender-for-storage";
pub const DEFENDER_SCANNER_VERSION: &str = "malware-scanning";
/// Bounds on how long [`DefenderScanner`] waits for a verdict.
pub const MIN_SCAN_DEADLINE: Duration = Duration::from_secs(1);
pub const MAX_SCAN_DEADLINE: Duration = Duration::from_mins(15);
const SCAN_POLL: Duration = Duration::from_millis(500);
const RECEIPT_VERSION: u16 = 1;
const MAX_RECEIPT_BYTES: usize = 8_192;

fn quarantine_name(id: &str) -> Result<BlobName, AzureError> {
    if !hex64(id) {
        return Err(AzureError::configuration());
    }
    BlobName::new(&format!("quarantine/{id}"))
}

fn hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Reads a blob of at most `MAX_ARTIFACT_BYTES`, with its entity tag.
async fn read_bounded(
    container: &BlobContainer,
    name: &BlobName,
) -> Result<Option<(Vec<u8>, ETag)>, AzureError> {
    Ok(container
        .get(name, MAX_ARTIFACT_BYTES)
        .await?
        .map(|blob| (blob.bytes.to_vec(), blob.etag)))
}

/// Quarantine in Azure blobs: one write-once blob per quarantine ID, which
/// Defender for Storage scans on upload (ADR-051).
pub struct BlobArtifactQuarantine {
    container: BlobContainer,
    runtime: BlockingRuntime,
}

impl BlobArtifactQuarantine {
    /// # Errors
    ///
    /// Returns a configuration error when the runtime cannot start.
    pub fn new(container: BlobContainer) -> Result<Self, AzureError> {
        Ok(Self {
            container,
            runtime: BlockingRuntime::new("tahiti-azure-quarantine")?,
        })
    }
}

impl ArtifactQuarantine for BlobArtifactQuarantine {
    fn stage(
        &self,
        id: &str,
        bytes: Vec<u8>,
    ) -> Result<QuarantinedArtifact, ArtifactQuarantineError> {
        let unavailable = |_error| ArtifactQuarantineError::Unavailable;
        if bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(ArtifactQuarantineError::Unavailable);
        }
        let name = quarantine_name(id).map_err(unavailable)?;
        let container = self.container.clone();
        let staged = bytes.clone();
        let identical = self
            .runtime
            .run(async move {
                match container.put(&name, &staged, &Precondition::Absent).await? {
                    PutOutcome::Written => Ok(true),
                    PutOutcome::PreconditionFailed => Ok(read_bounded(&container, &name)
                        .await?
                        .is_some_and(|(existing, _etag)| existing == staged)),
                }
            })
            .map_err(unavailable)?;
        if identical {
            Ok(QuarantinedArtifact::new(id, bytes))
        } else {
            Err(ArtifactQuarantineError::Conflict)
        }
    }
}

impl fmt::Debug for BlobArtifactQuarantine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BlobArtifactQuarantine")
            .field("container", &self.container)
            .finish_non_exhaustive()
    }
}

/// Defender for Storage's verdict on a quarantine blob, read from its index
/// tag. The scanner waits for the verdict up to a deadline. Before and
/// after, it checks that the blob holds exactly the quarantined bytes at an
/// unchanged entity tag, so the verdict is about those bytes.
pub struct DefenderScanner {
    container: BlobContainer,
    deadline: Duration,
    runtime: BlockingRuntime,
}

impl DefenderScanner {
    /// A scanner over the quarantine container that waits at most
    /// `deadline` for each verdict.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for a deadline outside
    /// [`MIN_SCAN_DEADLINE`] to [`MAX_SCAN_DEADLINE`], or when the runtime
    /// cannot start.
    pub fn new(container: BlobContainer, deadline: Duration) -> Result<Self, AzureError> {
        if !(MIN_SCAN_DEADLINE..=MAX_SCAN_DEADLINE).contains(&deadline) {
            return Err(AzureError::configuration());
        }
        Ok(Self {
            container,
            deadline,
            runtime: BlockingRuntime::new("tahiti-azure-scanner")?,
        })
    }
}

/// What a verdict wait ended with.
enum Verdict {
    Clean,
    Malicious,
}

impl ArtifactScanner for DefenderScanner {
    fn scan(
        &self,
        artifact: &QuarantinedArtifact,
        cancellation: &CancellationToken,
    ) -> Result<ScanReport, ArtifactScannerError> {
        let unavailable = |_error| ArtifactScannerError::unavailable();
        let name = quarantine_name(artifact.id()).map_err(unavailable)?;
        let (container, deadline) = (self.container.clone(), self.deadline);
        let (expected, cancellation) = (artifact.bytes().to_vec(), cancellation.clone());
        let verdict = self
            .runtime
            .run(async move {
                tokio::time::timeout(
                    deadline,
                    await_verdict(&container, &name, &expected, &cancellation),
                )
                .await
                .map_err(|_elapsed| AzureError::unavailable())?
            })
            .map_err(unavailable)?;
        match verdict {
            Verdict::Clean => ScanReport::clean(DEFENDER_SCANNER, DEFENDER_SCANNER_VERSION),
            Verdict::Malicious => ScanReport::malware(DEFENDER_SCANNER, DEFENDER_SCANNER_VERSION),
        }
    }
}

async fn await_verdict(
    container: &BlobContainer,
    name: &BlobName,
    expected: &[u8],
    cancellation: &CancellationToken,
) -> Result<Verdict, AzureError> {
    let (stored, etag) = read_bounded(container, name)
        .await?
        .ok_or_else(AzureError::unavailable)?;
    if stored != expected {
        return Err(AzureError::unavailable());
    }
    let verdict = loop {
        if cancellation.is_cancelled() {
            return Err(AzureError::unavailable());
        }
        match container.get_tags(name).await?.get(DEFENDER_RESULT_TAG) {
            Some(value) if value == DEFENDER_CLEAN => break Verdict::Clean,
            Some(value) if value == DEFENDER_MALICIOUS => break Verdict::Malicious,
            // "Not scanned", "Scan aborted", an error, or anything else is no
            // verdict: the artifact stays in quarantine.
            Some(_other) => return Err(AzureError::unavailable()),
            None => tokio::time::sleep(SCAN_POLL).await,
        }
    };
    let unchanged = read_bounded(container, name)
        .await?
        .is_some_and(|(_bytes, current)| current == etag);
    if unchanged {
        Ok(verdict)
    } else {
        Err(AzureError::unavailable())
    }
}

impl fmt::Debug for DefenderScanner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DefenderScanner")
            .field("container", &self.container)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    version: u16,
    request_binding: String,
    artifact: PublishedArtifact,
}

/// Published artifacts in Azure blobs: each object is content-addressed
/// (`objects/sha256/<hex>`), and each publication has a write-once receipt
/// (`receipts/<id>.json`) binding its idempotency key to the object and
/// its provenance. The container carries an immutability policy.
pub struct BlobArtifactStore {
    container: BlobContainer,
    runtime: BlockingRuntime,
}

impl BlobArtifactStore {
    /// # Errors
    ///
    /// Returns a configuration error when the runtime cannot start.
    pub fn new(container: BlobContainer) -> Result<Self, AzureError> {
        Ok(Self {
            container,
            runtime: BlockingRuntime::new("tahiti-azure-artifacts")?,
        })
    }

    /// Reads a published object, verifying it against its own address.
    ///
    /// # Errors
    ///
    /// Returns `Unavailable` for a missing object, one that does not match
    /// its address, or any service failure.
    pub fn read(&self, artifact_id: &str) -> Result<Vec<u8>, AzureError> {
        let name = object_name(artifact_id)?;
        let container = self.container.clone();
        let expected = artifact_id.to_owned();
        self.runtime.run(async move {
            let (bytes, _etag) = read_bounded(&container, &name)
                .await?
                .ok_or_else(AzureError::unavailable)?;
            (address(&bytes) == expected)
                .then_some(bytes)
                .ok_or_else(AzureError::unavailable)
        })
    }
}

fn object_name(artifact_id: &str) -> Result<BlobName, AzureError> {
    let hex = artifact_id
        .strip_prefix("sha256:")
        .filter(|hex| hex64(hex))
        .ok_or_else(AzureError::configuration)?;
    BlobName::new(&format!("objects/sha256/{hex}"))
}

fn address(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    format!("sha256:{:x}", Sha256::digest(bytes))
}

enum Outcome {
    Published(PublishedArtifact),
    Conflict,
    Integrity,
}

async fn existing_receipt(
    container: &BlobContainer,
    name: &BlobName,
    publication_binding: &str,
) -> Result<Option<Outcome>, AzureError> {
    let Some(stored) = container.get(name, MAX_RECEIPT_BYTES).await? else {
        return Ok(None);
    };
    let receipt: Receipt =
        serde_json::from_slice(&stored.bytes).map_err(|_error| AzureError::malformed())?;
    if receipt.version != RECEIPT_VERSION {
        return Err(AzureError::malformed());
    }
    Ok(Some(if receipt.request_binding == publication_binding {
        Outcome::Published(receipt.artifact)
    } else {
        Outcome::Conflict
    }))
}

async fn publish(
    container: &BlobContainer,
    publication: &ArtifactPublication,
) -> Result<Outcome, AzureError> {
    if !hex64(publication.receipt_id()) || !hex64(publication.request_binding()) {
        return Err(AzureError::configuration());
    }
    let receipt_name = BlobName::new(&format!("receipts/{}.json", publication.receipt_id()))?;
    if let Some(outcome) =
        existing_receipt(container, &receipt_name, publication.request_binding()).await?
    {
        return Ok(outcome);
    }
    // The object first: it is content-addressed, so writing it again is
    // harmless, and a receipt never names an object that is not there.
    let artifact = publication.artifact();
    if address(publication.bytes()) != artifact.artifact_id() {
        return Ok(Outcome::Integrity);
    }
    let object_name = object_name(artifact.artifact_id())?;
    if container
        .put(&object_name, publication.bytes(), &Precondition::Absent)
        .await?
        == PutOutcome::PreconditionFailed
    {
        let matches = read_bounded(container, &object_name)
            .await?
            .is_some_and(|(existing, _etag)| existing == publication.bytes());
        if !matches {
            return Ok(Outcome::Integrity);
        }
    }
    let receipt = serde_json::to_vec(&Receipt {
        version: RECEIPT_VERSION,
        request_binding: publication.request_binding().to_owned(),
        artifact: artifact.clone(),
    })
    .map_err(|_error| AzureError::malformed())?;
    match container
        .put(&receipt_name, &receipt, &Precondition::Absent)
        .await?
    {
        PutOutcome::Written => Ok(Outcome::Published(artifact.clone())),
        // A concurrent publish of the same key won: its receipt decides.
        PutOutcome::PreconditionFailed => {
            existing_receipt(container, &receipt_name, publication.request_binding())
                .await?
                .ok_or_else(AzureError::unavailable)
        }
    }
}

impl ArtifactStore for BlobArtifactStore {
    fn publish(
        &self,
        publication: &ArtifactPublication,
    ) -> Result<PublishedArtifact, ArtifactStoreError> {
        let container = self.container.clone();
        let publication = publication.clone();
        match self
            .runtime
            .run(async move { publish(&container, &publication).await })
        {
            Ok(Outcome::Published(artifact)) => Ok(artifact),
            Ok(Outcome::Conflict) => Err(ArtifactStoreError::Conflict),
            Ok(Outcome::Integrity) => Err(ArtifactStoreError::Integrity),
            Err(_error) => Err(ArtifactStoreError::Unavailable),
        }
    }
}

impl fmt::Debug for BlobArtifactStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BlobArtifactStore")
            .field("container", &self.container)
            .finish_non_exhaustive()
    }
}
