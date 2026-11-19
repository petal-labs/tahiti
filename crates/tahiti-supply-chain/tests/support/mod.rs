#![allow(dead_code)]

use std::sync::Arc;

use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use tahiti_manager::FakeClock;
use tahiti_supply_chain::{
    AdmissionAuditSink, ImageAdmission, InMemoryAdmissionAuditSink, TrustPolicy,
};

/// 2026-11-19T00:00:00Z.
pub const NOW_MS: u64 = 1_795_046_400_000;
pub const SCANNED: &str = "2026-11-18T12:00:00Z";
pub const REPOSITORY: &str = "registry.tahiti.test/workloads/agent";
pub const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
pub const OTHER_DIGEST: &str =
    "sha256:2222222222222222222222222222222222222222222222222222222222222222";
pub const BUILDER: &str =
    "https://github.com/petal-labs/tahiti/.github/workflows/ci.yml@refs/heads/main";
pub const TRUSTED: &str = "release-2026";
pub const SECOND: &str = "release-backup";

pub fn image() -> String {
    format!("{REPOSITORY}@{DIGEST}")
}

pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub fn public_hex(seed: u8) -> String {
    key(seed)
        .verifying_key()
        .to_bytes()
        .iter()
        .fold(String::new(), |mut hex, byte| {
            use std::fmt::Write;
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

/// Signs `statement` as an in-toto DSSE envelope.
pub fn envelope(seed: u8, key_id: &str, statement: &Value) -> Vec<u8> {
    typed_envelope(seed, key_id, "application/vnd.in-toto+json", statement)
}

/// Signs `statement` as a DSSE envelope of any payload type.
pub fn typed_envelope(seed: u8, key_id: &str, payload_type: &str, statement: &Value) -> Vec<u8> {
    let payload = serde_json::to_vec(statement).expect("statement");
    let mut pae = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    pae.extend_from_slice(&payload);
    let signature = key(seed).sign(&pae);
    serde_json::to_vec(&json!({
        "payloadType": payload_type,
        "payload": STANDARD.encode(&payload),
        "signatures": [{"keyid": key_id, "sig": STANDARD.encode(signature.to_bytes())}],
    }))
    .expect("envelope")
}

pub fn statement(digest: &str, predicate_type: &str, predicate: &Value) -> Value {
    json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": REPOSITORY, "digest": {"sha256": digest.trim_start_matches("sha256:")}}],
        "predicateType": predicate_type,
        "predicate": predicate,
    })
}

pub fn provenance(digest: &str, builder: &str) -> Value {
    statement(
        digest,
        "https://slsa.dev/provenance/v1",
        &json!({
            "buildDefinition": {
                "buildType": "https://actions.github.io/buildtypes/workflow/v1",
                "externalParameters": {"workflow": {"ref": "refs/heads/main"}},
            },
            "runDetails": {"builder": {"id": builder}},
        }),
    )
}

pub fn sbom(digest: &str) -> Value {
    statement(
        digest,
        "https://cyclonedx.org/bom",
        &json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"type": "library", "name": "openssl", "version": "3.0.15"}],
        }),
    )
}

pub fn scan(digest: &str, finished: &str, findings: &[(&str, &str)]) -> Value {
    let result: Vec<Value> = findings
        .iter()
        .map(|(id, score)| json!({"id": id, "severity": [{"method": "nvd", "score": score}]}))
        .collect();
    statement(
        digest,
        "https://in-toto.io/attestation/vulns/v0.1",
        &json!({
            "scanner": {
                "uri": "pkg:github/aquasecurity/trivy@v0.76.2",
                "version": "0.76.2",
                "result": result,
            },
            "metadata": {"scanStartedOn": finished, "scanFinishedOn": finished},
        }),
    )
}

/// A complete, valid set of attestations for `digest`, signed by `TRUSTED`.
pub fn attestations(digest: &str) -> Vec<Vec<u8>> {
    vec![
        envelope(1, TRUSTED, &provenance(digest, BUILDER)),
        envelope(1, TRUSTED, &sbom(digest)),
        envelope(
            1,
            TRUSTED,
            &scan(digest, SCANNED, &[("CVE-2026-0001", "HIGH")]),
        ),
    ]
}

pub fn policy_document(revision: u64) -> Value {
    json!({
        "version": 1,
        "revision": revision,
        "trusted_keys": [
            {"key_id": TRUSTED, "public_key": public_hex(1)},
            {"key_id": SECOND, "public_key": public_hex(2)},
        ],
        "allowed_repositories": [REPOSITORY],
        "allowed_builders": [BUILDER],
        "revoked_digests": [],
        "revoked_key_ids": [],
        "max_scan_age_seconds": 86_400,
        "vulnerability_waivers": [],
    })
}

pub fn policy(document: &Value) -> TrustPolicy {
    TrustPolicy::from_json(&serde_json::to_vec(document).expect("policy json")).expect("policy")
}

pub struct Fixture {
    pub admission: Arc<ImageAdmission<FakeClock>>,
    pub audit: Arc<InMemoryAdmissionAuditSink>,
    pub clock: FakeClock,
}

pub fn fixture() -> Fixture {
    fixture_with(&policy_document(1))
}

pub fn fixture_with(document: &Value) -> Fixture {
    let clock = FakeClock::new(NOW_MS);
    let audit = Arc::new(InMemoryAdmissionAuditSink::new());
    let sink: Arc<dyn AdmissionAuditSink> = audit.clone();
    let admission = Arc::new(ImageAdmission::new(policy(document), sink, clock.clone()));
    Fixture {
        admission,
        audit,
        clock,
    }
}
