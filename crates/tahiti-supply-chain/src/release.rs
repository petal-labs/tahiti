//! Tahiti's own release images: the trust policy that admits them, and the
//! signed provenance, SBOM, and vulnerability-scan attestations the release
//! script attaches to each image as OCI referrers (ADR-061).

use serde::Deserialize;
use serde_json::{Value, json};

use crate::attestation::{
    MAX_ATTESTATION_BYTES, PROVENANCE, SBOM, STATEMENT_TYPE, VULNERABILITIES,
};
use crate::policy::valid_code;
use crate::provenance::fail;
use crate::reference::valid_name;
use crate::time::parse_rfc3339_utc;
use crate::{
    ImageReference, ProvenanceError, ProvenanceErrorCode, ProvenanceKey, ProvenanceTrust,
    TRUST_POLICY_VERSION, TrustPolicy,
};

/// The only builder the release trust policy accepts: the reviewed release
/// script, run by an operator from a clean checkout.
pub const RELEASE_BUILDER_ID: &str =
    "https://github.com/petal-labs/tahiti/scripts/release-images.sh@v1";
/// The build type recorded in release-image provenance.
pub const RELEASE_BUILD_TYPE: &str = "https://github.com/petal-labs/tahiti/release/image@v1";
/// The release images, by repository name below the release registry.
pub const RELEASE_IMAGES: [&str; 2] = ["tahiti", "tahiti-guest"];
/// How long a release image's scan stays fresh. A release image must be
/// rescanned and its scan re-signed within this age to keep starting.
pub const RELEASE_MAX_SCAN_AGE_SECONDS: u64 = 7 * 24 * 60 * 60;
/// The longest a release waiver may run. A waiver is a deliberate, reviewed
/// exception, renewed only by a new release policy revision.
pub const RELEASE_MAX_WAIVER_SECONDS: u64 = 90 * 24 * 60 * 60;
/// The largest Trivy report the signer reads.
pub const MAX_SCAN_REPORT_BYTES: usize = 64 * 1_048_576;
const MAX_FINDINGS: usize = 10_000;
const MAX_VULNERABILITY_ID_BYTES: usize = 128;
const SOURCE_REPOSITORY: &str = "https://github.com/petal-labs/tahiti";
const SCANNER_URI: &str = "pkg:github/aquasecurity/trivy";

/// The Containerfile each release image is built from.
fn containerfile(name: &str) -> Option<&'static str> {
    match name {
        "tahiti" => Some("deploy/images/tahiti/Containerfile"),
        "tahiti-guest" => Some("deploy/images/guest/Containerfile"),
        _ => None,
    }
}

/// An operator's exception for one vulnerability in one release image
/// digest, until an expiry at most 90 days away.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseWaiver {
    digest: String,
    vulnerability_id: String,
    expires_unix_ms: u64,
}

impl ReleaseWaiver {
    /// Parses `<registry>/<release image>@sha256:<hex>=<vulnerability>@<YYYY-MM-DD>`.
    /// The waiver expires at the start of that date, UTC.
    ///
    /// # Errors
    ///
    /// Returns `InvalidContext` for an image that is not a digest-pinned
    /// release image of `registry`, an invalid vulnerability ID, or an
    /// expiry that is not after `now_unix_ms` and within 90 days of it.
    pub fn parse(spec: &str, registry: &str, now_unix_ms: u64) -> Result<Self, ProvenanceError> {
        let invalid = || ProvenanceError::new(ProvenanceErrorCode::InvalidContext);
        let (image, waived) = spec.split_once('=').ok_or_else(invalid)?;
        let (vulnerability_id, date) = waived.rsplit_once('@').ok_or_else(invalid)?;
        let reference = ImageReference::parse(image).map_err(|_error| invalid())?;
        let release = RELEASE_IMAGES
            .iter()
            .any(|name| reference.repository() == format!("{registry}/{name}"));
        let valid_id = valid_code(&vulnerability_id.to_ascii_lowercase());
        let valid_date = date.len() == 10 && date.bytes().all(|b| b.is_ascii_digit() || b == b'-');
        let expires_unix_ms = valid_date
            .then(|| parse_rfc3339_utc(&format!("{date}T00:00:00Z")))
            .flatten()
            .ok_or_else(invalid)?;
        let latest = now_unix_ms.saturating_add(RELEASE_MAX_WAIVER_SECONDS * 1_000);
        if !release || !valid_id || expires_unix_ms <= now_unix_ms || expires_unix_ms > latest {
            return Err(invalid());
        }
        Ok(Self {
            digest: reference.digest().to_owned(),
            vulnerability_id: vulnerability_id.to_owned(),
            expires_unix_ms,
        })
    }

    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    #[must_use]
    pub fn vulnerability_id(&self) -> &str {
        &self.vulnerability_id
    }

    #[must_use]
    pub const fn expires_unix_ms(&self) -> u64 {
        self.expires_unix_ms
    }
}

/// Builds the release trust policy for the images pushed below `registry`:
/// the release key, exactly the release repositories, exactly the release
/// builder, a seven-day scan age, no revocations, and exactly the given
/// waivers. Later revisions revoke digests or keys by editing the document.
///
/// # Errors
///
/// Returns `InvalidKey` when the trust document names another builder, and
/// `InvalidContext` for an invalid registry or a zero revision.
pub fn release_trust_policy(
    trust: &ProvenanceTrust,
    registry: &str,
    revision: u64,
    waivers: &[ReleaseWaiver],
) -> Result<Vec<u8>, ProvenanceError> {
    if trust.builder_id() != RELEASE_BUILDER_ID {
        return fail(ProvenanceErrorCode::InvalidKey);
    }
    let repositories: Vec<String> = RELEASE_IMAGES
        .iter()
        .map(|name| format!("{registry}/{name}"))
        .collect();
    if revision == 0 || !repositories.iter().all(|name| valid_name(name)) {
        return fail(ProvenanceErrorCode::InvalidContext);
    }
    let document = serde_json::to_vec_pretty(&json!({
        "version": TRUST_POLICY_VERSION,
        "revision": revision,
        "trusted_keys": [{"key_id": trust.key_id(), "public_key": trust.public_key_hex()}],
        "allowed_repositories": repositories,
        "allowed_builders": [RELEASE_BUILDER_ID],
        "revoked_digests": [],
        "revoked_key_ids": [],
        "max_scan_age_seconds": RELEASE_MAX_SCAN_AGE_SECONDS,
        "vulnerability_waivers": waivers
            .iter()
            .map(|waiver| json!({
                "digest": waiver.digest,
                "vulnerability_id": waiver.vulnerability_id,
                "expires_unix_ms": waiver.expires_unix_ms,
            }))
            .collect::<Vec<_>>(),
    }))
    .map_err(|_error| ProvenanceError::new(ProvenanceErrorCode::InvalidContext))?;
    // The generator never emits a policy that admission would refuse.
    TrustPolicy::from_json(&document)
        .map_err(|_error| ProvenanceError::new(ProvenanceErrorCode::InvalidContext))?;
    Ok(document)
}

/// A digest-pinned release image and the commit it was built from.
#[derive(Clone, Debug)]
pub struct ReleaseImage {
    reference: ImageReference,
    containerfile: &'static str,
    commit: String,
}

impl ReleaseImage {
    /// # Errors
    ///
    /// Returns `InvalidContext` for a reference that is not digest-pinned,
    /// that names no release image, or a commit that is not 40 lowercase
    /// hex characters.
    pub fn new(reference: &str, commit: &str) -> Result<Self, ProvenanceError> {
        let invalid = || ProvenanceError::new(ProvenanceErrorCode::InvalidContext);
        let reference = ImageReference::parse(reference).map_err(|_error| invalid())?;
        let name = reference
            .repository()
            .rsplit_once('/')
            .map_or("", |(_registry, name)| name);
        let containerfile = containerfile(name).ok_or_else(invalid)?;
        let valid_commit = commit.len() == 40
            && commit
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if !valid_commit {
            return Err(invalid());
        }
        Ok(Self {
            reference,
            containerfile,
            commit: commit.to_owned(),
        })
    }

    #[must_use]
    pub const fn reference(&self) -> &ImageReference {
        &self.reference
    }

    fn statement(&self, predicate_type: &str, predicate: &Value) -> Value {
        json!({
            "_type": STATEMENT_TYPE,
            "subject": [{
                "name": self.reference.repository(),
                "digest": {"sha256": self.reference.digest_hex()},
            }],
            "predicateType": predicate_type,
            "predicate": predicate,
        })
    }
}

/// The three signed DSSE envelopes for one release image.
pub struct ReleaseAttestations {
    provenance: Vec<u8>,
    sbom: Vec<u8>,
    scan: Vec<u8>,
}

impl ReleaseAttestations {
    #[must_use]
    pub fn provenance(&self) -> &[u8] {
        &self.provenance
    }

    #[must_use]
    pub fn sbom(&self) -> &[u8] {
        &self.sbom
    }

    #[must_use]
    pub fn scan(&self) -> &[u8] {
        &self.scan
    }

    /// The envelopes in attachment order: provenance, SBOM, scan.
    #[must_use]
    pub fn into_envelopes(self) -> Vec<Vec<u8>> {
        vec![self.provenance, self.sbom, self.scan]
    }
}

/// Signs SLSA v1 provenance, the image's `CycloneDX` SBOM, and its Trivy
/// scan, each as an in-toto statement about exactly this digest.
///
/// `scanned_at` is when the scan finished, as RFC 3339 UTC; admission
/// measures the scan's age from it.
///
/// # Errors
///
/// Returns `InvalidEvidence` for an SBOM that is not `CycloneDX` 1.x JSON,
/// a report that is not a Trivy schema-2 JSON report, a scan time that is
/// not UTC, input over its bound, or an envelope too large to admit.
pub fn sign_release_attestations(
    image: &ReleaseImage,
    sbom: &[u8],
    scan_report: &[u8],
    scanned_at: &str,
    key: &ProvenanceKey,
) -> Result<ReleaseAttestations, ProvenanceError> {
    let bom = cyclonedx(sbom)?;
    let scan = vulnerability_scan(scan_report, scanned_at)?;
    let provenance = image.statement(
        PROVENANCE,
        &json!({
            "buildDefinition": {
                "buildType": RELEASE_BUILD_TYPE,
                "externalParameters": {
                    "source": {"repository": SOURCE_REPOSITORY, "commit": image.commit},
                    "containerfile": image.containerfile,
                    "image": image.reference.repository(),
                },
                "resolvedDependencies": [{
                    "uri": format!("git+{SOURCE_REPOSITORY}"),
                    "digest": {"gitCommit": image.commit},
                }],
            },
            "runDetails": {"builder": {"id": RELEASE_BUILDER_ID}},
        }),
    );
    let sign = |statement: &Value| {
        let envelope = key.sign_statement(statement)?;
        if envelope.len() > MAX_ATTESTATION_BYTES {
            return fail(ProvenanceErrorCode::InvalidEvidence);
        }
        Ok(envelope)
    };
    Ok(ReleaseAttestations {
        provenance: sign(&provenance)?,
        sbom: sign(&image.statement(SBOM, &bom))?,
        scan: sign(&image.statement(VULNERABILITIES, &scan))?,
    })
}

/// Accepts a `CycloneDX` 1.x JSON BOM that fits in one attestation.
fn cyclonedx(sbom: &[u8]) -> Result<Value, ProvenanceError> {
    if sbom.len() > MAX_ATTESTATION_BYTES {
        return fail(ProvenanceErrorCode::InvalidEvidence);
    }
    let bom: Value = serde_json::from_slice(sbom)
        .map_err(|_error| ProvenanceError::new(ProvenanceErrorCode::InvalidEvidence))?;
    let valid = bom.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX")
        && bom
            .get("specVersion")
            .and_then(Value::as_str)
            .is_some_and(|version| version.starts_with("1."))
        && bom.get("components").is_some_and(Value::is_array);
    if !valid {
        return fail(ProvenanceErrorCode::InvalidEvidence);
    }
    Ok(bom)
}

#[derive(Deserialize)]
struct TrivyReport {
    #[serde(rename = "SchemaVersion")]
    schema_version: u16,
    #[serde(rename = "ArtifactName")]
    _artifact_name: String,
    #[serde(rename = "Trivy", default)]
    trivy: Option<TrivyTool>,
    #[serde(rename = "Results", default)]
    results: Vec<TrivyResult>,
}

#[derive(Deserialize)]
struct TrivyTool {
    #[serde(rename = "Version")]
    version: String,
}

#[derive(Deserialize)]
struct TrivyResult {
    #[serde(rename = "Vulnerabilities", default)]
    vulnerabilities: Vec<TrivyVulnerability>,
}

#[derive(Deserialize)]
struct TrivyVulnerability {
    #[serde(rename = "VulnerabilityID")]
    id: String,
    #[serde(rename = "Severity")]
    severity: String,
}

/// Converts a Trivy schema-2 JSON report into an in-toto `vulns/v0.1`
/// predicate. Every finding carries Trivy's severity, so admission judges
/// it exactly as Trivy rated it.
fn vulnerability_scan(report: &[u8], scanned_at: &str) -> Result<Value, ProvenanceError> {
    let invalid = || ProvenanceError::new(ProvenanceErrorCode::InvalidEvidence);
    if report.len() > MAX_SCAN_REPORT_BYTES || parse_rfc3339_utc(scanned_at).is_none() {
        return Err(invalid());
    }
    let report: TrivyReport = serde_json::from_slice(report).map_err(|_error| invalid())?;
    if report.schema_version != 2 {
        return Err(invalid());
    }
    let mut findings = Vec::new();
    for vulnerability in report
        .results
        .iter()
        .flat_map(|result| &result.vulnerabilities)
    {
        let valid_id = !vulnerability.id.is_empty()
            && vulnerability.id.len() <= MAX_VULNERABILITY_ID_BYTES
            && !vulnerability
                .id
                .chars()
                .any(|c| c.is_control() || c.is_whitespace());
        if !valid_id || vulnerability.severity.is_empty() || findings.len() == MAX_FINDINGS {
            return Err(invalid());
        }
        findings.push(json!({
            "id": vulnerability.id,
            "severity": [{"method": "trivy", "score": vulnerability.severity}],
        }));
    }
    let version = report
        .trivy
        .map(|tool| tool.version)
        .filter(|version| {
            !version.is_empty()
                && version.len() <= 32
                && version
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".+-".contains(&byte))
        })
        .unwrap_or_else(|| "unknown".to_owned());
    Ok(json!({
        "scanner": {
            "uri": format!("{SCANNER_URI}@{version}"),
            "version": version,
            "result": findings,
        },
        "metadata": {"scanStartedOn": scanned_at, "scanFinishedOn": scanned_at},
    }))
}
