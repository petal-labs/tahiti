use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::Signature;
use serde::Deserialize;
use serde_json::Value;

use crate::time::parse_rfc3339_utc;
use crate::{ImageReference, TrustPolicy};

/// The most attestations considered for one image.
pub const MAX_ATTESTATIONS: usize = 32;
/// The largest single attestation envelope.
pub const MAX_ATTESTATION_BYTES: usize = 4 * 1_048_576;
const MAX_SIGNATURES: usize = 8;
const MAX_SUBJECTS: usize = 64;
const MAX_FINDINGS: usize = 10_000;

pub(crate) const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub(crate) const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub(crate) const PROVENANCE: &str = "https://slsa.dev/provenance/v1";
pub(crate) const SBOM: &str = "https://cyclonedx.org/bom";
pub(crate) const VULNERABILITIES: &str = "https://in-toto.io/attestation/vulns/v0.1";

/// What one verified attestation proves about the image.
pub(crate) enum Evidence {
    Provenance {
        builder: String,
    },
    Sbom,
    Scan {
        finished_unix_ms: Option<u64>,
        findings: Vec<Finding>,
    },
}

pub(crate) struct Finding {
    pub(crate) id: String,
    pub(crate) critical: bool,
}

pub(crate) struct Verified {
    pub(crate) key_id: String,
    pub(crate) evidence: Evidence,
}

#[derive(Deserialize)]
struct EnvelopeWire {
    #[serde(rename = "payloadType")]
    payload_type: String,
    payload: String,
    signatures: Vec<SignatureWire>,
}

#[derive(Deserialize)]
struct SignatureWire {
    keyid: String,
    sig: String,
}

#[derive(Deserialize)]
struct StatementWire {
    #[serde(rename = "_type")]
    statement_type: String,
    subject: Vec<SubjectWire>,
    #[serde(rename = "predicateType")]
    predicate_type: String,
    predicate: Value,
}

#[derive(Deserialize)]
struct SubjectWire {
    digest: SubjectDigest,
}

#[derive(Deserialize)]
struct SubjectDigest {
    #[serde(default)]
    sha256: Option<String>,
}

/// Verifies one DSSE envelope and returns its evidence when a trusted,
/// unrevoked key signed an in-toto statement about exactly this image.
/// Anything else, including malformed input, proves nothing and yields
/// `None`: an attacker can add junk, but never trust.
pub(crate) fn verify(
    envelope: &[u8],
    image: &ImageReference,
    policy: &TrustPolicy,
) -> Option<Verified> {
    let envelope: EnvelopeWire = serde_json::from_slice(envelope).ok()?;
    if envelope.payload_type != PAYLOAD_TYPE || envelope.signatures.len() > MAX_SIGNATURES {
        return None;
    }
    let payload = STANDARD.decode(&envelope.payload).ok()?;
    let signed = pae(&envelope.payload_type, &payload);
    let key_id = envelope.signatures.iter().find_map(|signature| {
        let key = policy.key(&signature.keyid)?;
        let bytes: [u8; 64] = STANDARD.decode(&signature.sig).ok()?.try_into().ok()?;
        key.verify_strict(&signed, &Signature::from_bytes(&bytes))
            .ok()
            .map(|()| signature.keyid.clone())
    })?;
    let statement: StatementWire = serde_json::from_slice(&payload).ok()?;
    let about_image = statement.statement_type == STATEMENT_TYPE
        && statement.subject.len() <= MAX_SUBJECTS
        && statement
            .subject
            .iter()
            .any(|subject| subject.digest.sha256.as_deref() == Some(image.digest_hex()));
    if !about_image {
        return None;
    }
    let evidence = match statement.predicate_type.as_str() {
        PROVENANCE => provenance(&statement.predicate)?,
        SBOM => sbom(&statement.predicate)?,
        VULNERABILITIES => scan(&statement.predicate)?,
        _ => return None,
    };
    Some(Verified { key_id, evidence })
}

/// The DSSE v1 pre-authentication encoding.
pub(crate) fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut encoded = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    encoded.extend_from_slice(payload);
    encoded
}

fn provenance(predicate: &Value) -> Option<Evidence> {
    let build_type = predicate.pointer("/buildDefinition/buildType")?.as_str()?;
    let builder = predicate.pointer("/runDetails/builder/id")?.as_str()?;
    (!build_type.is_empty() && !builder.is_empty()).then(|| Evidence::Provenance {
        builder: builder.to_owned(),
    })
}

fn sbom(predicate: &Value) -> Option<Evidence> {
    let cyclonedx = predicate.get("bomFormat")?.as_str()? == "CycloneDX"
        && predicate
            .get("specVersion")?
            .as_str()
            .is_some_and(|version| version.starts_with("1."))
        && predicate.get("components")?.is_array();
    cyclonedx.then_some(Evidence::Sbom)
}

fn scan(predicate: &Value) -> Option<Evidence> {
    let results = predicate.pointer("/scanner/result")?.as_array()?;
    if results.len() > MAX_FINDINGS {
        return None;
    }
    let finished_unix_ms = predicate
        .pointer("/metadata/scanFinishedOn")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_utc);
    let mut findings = Vec::with_capacity(results.len());
    for result in results {
        let id = result.get("id")?.as_str()?;
        let severities = result.get("severity")?.as_array()?;
        // A finding whose severity cannot be read is treated as critical.
        let critical = severities.is_empty()
            || severities.iter().any(|severity| {
                severity
                    .get("score")
                    .and_then(Value::as_str)
                    .is_none_or(critical_score)
            });
        findings.push(Finding {
            id: id.to_owned(),
            critical,
        });
    }
    Some(Evidence::Scan {
        finished_unix_ms,
        findings,
    })
}

/// A score is critical when it names CRITICAL or is a CVSS score of at least
/// 9.0; an unreadable score is treated as critical.
fn critical_score(score: &str) -> bool {
    if score.eq_ignore_ascii_case("critical") {
        return true;
    }
    if [
        "high",
        "medium",
        "moderate",
        "low",
        "negligible",
        "none",
        "unknown",
    ]
    .iter()
    .any(|name| score.eq_ignore_ascii_case(name))
    {
        return false;
    }
    score
        .parse::<f64>()
        .map_or(true, |value| !(0.0..9.0).contains(&value))
}
