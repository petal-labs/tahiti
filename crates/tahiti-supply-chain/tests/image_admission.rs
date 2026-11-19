mod support;

use std::{sync::Arc, thread};

use serde_json::json;
use support::*;
use tahiti_supply_chain::{
    ADMISSION_ERROR_VERSION, AdmissionAuditDecision, AdmissionAuditError, AdmissionAuditEvent,
    AdmissionAuditSink, AdmissionError, AdmissionErrorCode, ImageAdmission, ImageReference,
    MAX_ATTESTATION_BYTES, MAX_ATTESTATIONS, TRUST_POLICY_VERSION, TrustPolicy,
};

type Mutation = Box<dyn Fn(&mut serde_json::Value)>;

#[allow(clippy::needless_pass_by_value)]
fn rejected(result: Result<impl Sized, AdmissionError>) -> AdmissionErrorCode {
    match result {
        Ok(_) => panic!("the image must be rejected"),
        Err(error) => error.code(),
    }
}

#[test]
fn an_approved_signed_digest_is_admitted_and_audited() {
    let fixture = fixture();
    let admitted = fixture
        .admission
        .admit(&image(), &attestations(DIGEST))
        .expect("approved image");
    assert_eq!(admitted.reference().repository(), REPOSITORY);
    assert_eq!(admitted.reference().digest(), DIGEST);
    assert_eq!(admitted.policy_revision(), 1);
    assert_eq!(admitted.signers(), [TRUSTED]);

    let events = fixture.audit.events().expect("audit");
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.decision(), AdmissionAuditDecision::Admitted);
    assert_eq!(event.reason(), None);
    assert_eq!(event.digest(), Some(DIGEST));
    assert_eq!(event.repository(), Some(REPOSITORY));
    assert_eq!(event.policy_revision(), 1);
    assert_eq!(event.version(), 1);
    assert_eq!(event.at_unix_ms(), NOW_MS);
}

#[test]
fn mutable_tags_and_malformed_references_are_rejected() {
    let fixture = fixture();
    let hex = DIGEST.trim_start_matches("sha256:");
    for reference in [
        format!("{REPOSITORY}:latest"),
        format!("{REPOSITORY}:1.0@{DIGEST}"),
        REPOSITORY.to_owned(),
    ] {
        assert_eq!(
            rejected(fixture.admission.admit(&reference, &attestations(DIGEST))),
            AdmissionErrorCode::MutableReference,
            "{reference}"
        );
    }
    for reference in [
        String::new(),
        format!("agent@{DIGEST}"),
        format!("Registry.tahiti.test/agent@{DIGEST}"),
        format!("{REPOSITORY}@sha512:{hex}"),
        format!("{REPOSITORY}@sha256:{}", &hex[..63]),
        format!("{REPOSITORY}@sha256:{}", "AB".repeat(32)),
        format!("{REPOSITORY} @{DIGEST}"),
        format!("registry.tahiti.test/a//b@{DIGEST}"),
        format!("registry.tahiti.test/{}@{DIGEST}", "a".repeat(512)),
    ] {
        assert_eq!(
            rejected(ImageReference::parse(&reference)),
            AdmissionErrorCode::InvalidReference,
            "{reference}"
        );
    }
    let parsed = ImageReference::parse(&format!("registry.tahiti.test:5000/a/b-c@{DIGEST}"))
        .expect("a registry port is allowed");
    assert_eq!(parsed.repository(), "registry.tahiti.test:5000/a/b-c");
}

#[test]
fn unsigned_untrusted_and_mismatched_attestations_are_rejected() {
    let fixture = fixture();
    let unsigned = |attestations: Vec<Vec<u8>>| {
        assert_eq!(
            rejected(fixture.admission.admit(&image(), &attestations)),
            AdmissionErrorCode::Unsigned
        );
    };
    unsigned(Vec::new());
    // Signed by a key the policy does not trust.
    unsigned(vec![
        envelope(9, TRUSTED, &provenance(DIGEST, BUILDER)),
        envelope(9, TRUSTED, &sbom(DIGEST)),
        envelope(9, TRUSTED, &scan(DIGEST, SCANNED, &[])),
    ]);
    // Signed by a trusted key under another key's ID.
    unsigned(vec![
        envelope(2, TRUSTED, &provenance(DIGEST, BUILDER)),
        envelope(2, TRUSTED, &sbom(DIGEST)),
        envelope(2, TRUSTED, &scan(DIGEST, SCANNED, &[])),
    ]);
    // Statements about another digest.
    unsigned(attestations(OTHER_DIGEST));
    // A payload changed after signing.
    let tampered: Vec<Vec<u8>> = attestations(DIGEST)
        .into_iter()
        .map(|envelope| {
            let mut value: serde_json::Value = serde_json::from_slice(&envelope).expect("json");
            let payload = value["payload"].as_str().expect("payload").to_owned();
            value["payload"] = json!(format!("{}AA==", payload.trim_end_matches('=')));
            serde_json::to_vec(&value).expect("json")
        })
        .collect();
    unsigned(tampered);
    // A validly signed payload of another type is not an in-toto statement.
    unsigned(vec![
        typed_envelope(1, TRUSTED, "text/plain", &provenance(DIGEST, BUILDER)),
        typed_envelope(1, TRUSTED, "text/plain", &sbom(DIGEST)),
        typed_envelope(1, TRUSTED, "text/plain", &scan(DIGEST, SCANNED, &[])),
    ]);
    // Garbage is ignored, never trusted.
    unsigned(vec![b"not json".to_vec(), b"{}".to_vec()]);
}

#[test]
fn missing_provenance_sbom_or_scan_is_rejected() {
    let fixture = fixture();
    let admit = |attestations: Vec<Vec<u8>>| fixture.admission.admit(&image(), &attestations);
    let provenance_ok = envelope(1, TRUSTED, &provenance(DIGEST, BUILDER));
    let sbom_ok = envelope(1, TRUSTED, &sbom(DIGEST));
    let scan_ok = envelope(1, TRUSTED, &scan(DIGEST, SCANNED, &[]));

    assert_eq!(
        rejected(admit(vec![sbom_ok.clone(), scan_ok.clone()])),
        AdmissionErrorCode::MissingProvenance
    );
    // Provenance from a builder the policy does not allow is no provenance.
    let foreign = envelope(
        1,
        TRUSTED,
        &provenance(
            DIGEST,
            "https://github.com/attacker/fork/.github/workflows/ci.yml@refs/heads/main",
        ),
    );
    assert_eq!(
        rejected(admit(vec![foreign, sbom_ok.clone(), scan_ok.clone()])),
        AdmissionErrorCode::MissingProvenance
    );
    assert_eq!(
        rejected(admit(vec![provenance_ok.clone(), scan_ok])),
        AdmissionErrorCode::MissingSbom
    );
    let not_cyclonedx = envelope(
        1,
        TRUSTED,
        &statement(
            DIGEST,
            "https://cyclonedx.org/bom",
            &json!({"bomFormat": "SPDX", "specVersion": "1.6", "components": []}),
        ),
    );
    assert_eq!(
        rejected(admit(vec![
            provenance_ok.clone(),
            not_cyclonedx,
            envelope(1, TRUSTED, &scan(DIGEST, SCANNED, &[]))
        ])),
        AdmissionErrorCode::MissingSbom
    );
    assert_eq!(
        rejected(admit(vec![provenance_ok.clone(), sbom_ok.clone()])),
        AdmissionErrorCode::MissingVulnerabilityScan
    );
    for finished in ["2026-11-17T23:59:59Z", "2026-11-19T00:10:00Z", "yesterday"] {
        let scan = envelope(1, TRUSTED, &scan(DIGEST, finished, &[]));
        assert_eq!(
            rejected(admit(vec![provenance_ok.clone(), sbom_ok.clone(), scan])),
            AdmissionErrorCode::StaleVulnerabilityScan,
            "{finished}"
        );
    }
}

#[test]
fn prohibited_critical_vulnerabilities_are_rejected_unless_waived() {
    let critical = |findings: &[(&str, &str)], document: &serde_json::Value| {
        let fixture = fixture_with(document);
        fixture.admission.admit(
            &image(),
            &[
                envelope(1, TRUSTED, &provenance(DIGEST, BUILDER)),
                envelope(1, TRUSTED, &sbom(DIGEST)),
                envelope(1, TRUSTED, &scan(DIGEST, SCANNED, findings)),
            ],
        )
    };
    let base = policy_document(1);
    assert_eq!(
        rejected(critical(&[("CVE-2026-9999", "CRITICAL")], &base)),
        AdmissionErrorCode::CriticalVulnerability
    );
    assert_eq!(
        rejected(critical(&[("CVE-2026-9998", "critical")], &base)),
        AdmissionErrorCode::CriticalVulnerability
    );
    assert_eq!(
        rejected(critical(&[("CVE-2026-9997", "9.8")], &base)),
        AdmissionErrorCode::CriticalVulnerability
    );
    critical(
        &[("CVE-2026-0001", "HIGH"), ("CVE-2026-0002", "8.9")],
        &base,
    )
    .expect("non-critical findings are admitted");

    let waived = |digest: &str, expires: u64| {
        let mut document = policy_document(1);
        document["vulnerability_waivers"] = json!([{
            "digest": digest,
            "vulnerability_id": "CVE-2026-9999",
            "expires_unix_ms": expires,
        }]);
        document
    };
    critical(
        &[("CVE-2026-9999", "CRITICAL")],
        &waived(DIGEST, NOW_MS + 1),
    )
    .expect("an unexpired waiver for this digest admits the finding");
    assert_eq!(
        rejected(critical(
            &[("CVE-2026-9999", "CRITICAL")],
            &waived(DIGEST, NOW_MS)
        )),
        AdmissionErrorCode::CriticalVulnerability,
        "an expired waiver admits nothing"
    );
    assert_eq!(
        rejected(critical(
            &[("CVE-2026-9999", "CRITICAL")],
            &waived(OTHER_DIGEST, NOW_MS + 1)
        )),
        AdmissionErrorCode::CriticalVulnerability,
        "a waiver for another digest admits nothing"
    );
    assert_eq!(
        rejected(critical(
            &[("CVE-2026-9999", "CRITICAL"), ("CVE-2026-8888", "CRITICAL")],
            &waived(DIGEST, NOW_MS + 1)
        )),
        AdmissionErrorCode::CriticalVulnerability,
        "a waiver covers only its own finding"
    );
}

#[test]
fn revocation_and_policy_updates_take_effect_and_cannot_roll_back() {
    let fixture = fixture();
    let admitted = fixture
        .admission
        .admit(&image(), &attestations(DIGEST))
        .expect("approved image");

    let mut revoked = policy_document(2);
    revoked["revoked_digests"] = json!([DIGEST]);
    fixture
        .admission
        .update_policy(policy(&revoked))
        .expect("newer policy");
    assert_eq!(fixture.admission.policy_revision(), 2);
    assert_eq!(
        rejected(fixture.admission.admit(&image(), &attestations(DIGEST))),
        AdmissionErrorCode::Revoked
    );
    assert_eq!(
        rejected(fixture.admission.revalidate(&admitted)),
        AdmissionErrorCode::Revoked,
        "a running image is re-checked against the current policy"
    );

    // A policy may not roll back to an older or equal revision.
    for revision in [1, 2] {
        assert_eq!(
            rejected(
                fixture
                    .admission
                    .update_policy(policy(&policy_document(revision)))
            ),
            AdmissionErrorCode::PolicyRollback
        );
    }
    assert_eq!(fixture.admission.policy_revision(), 2);

    // Revoking a signing key revokes everything only it signed.
    let mut key_revoked = policy_document(3);
    key_revoked["revoked_key_ids"] = json!([TRUSTED]);
    fixture
        .admission
        .update_policy(policy(&key_revoked))
        .expect("newer policy");
    assert_eq!(
        rejected(fixture.admission.admit(&image(), &attestations(DIGEST))),
        AdmissionErrorCode::Unsigned
    );
    let mut digest_only = policy_document(4);
    digest_only["revoked_key_ids"] = json!([TRUSTED]);
    let unaffected = ImageAdmission::new(
        policy(&policy_document(1)),
        std::sync::Arc::new(tahiti_supply_chain::InMemoryAdmissionAuditSink::new()),
        fixture.clock.clone(),
    );
    let admitted_elsewhere = unaffected
        .admit(&image(), &attestations(DIGEST))
        .expect("admitted");
    unaffected
        .update_policy(policy(&digest_only))
        .expect("revoke key");
    assert_eq!(
        rejected(unaffected.revalidate(&admitted_elsewhere)),
        AdmissionErrorCode::Unsigned,
        "a running image whose signers are all revoked fails revalidation"
    );

    let mut moved = policy_document(4);
    moved["allowed_repositories"] = json!(["registry.tahiti.test/workloads/other"]);
    fixture
        .admission
        .update_policy(policy(&moved))
        .expect("newer policy");
    assert_eq!(
        rejected(fixture.admission.admit(&image(), &attestations(DIGEST))),
        AdmissionErrorCode::UntrustedRepository
    );
    assert_eq!(
        rejected(fixture.admission.revalidate(&admitted)),
        AdmissionErrorCode::UntrustedRepository
    );
}

#[test]
fn policies_are_versioned_strict_and_bounded() {
    let parse = |document: &serde_json::Value| {
        TrustPolicy::from_json(&serde_json::to_vec(document).expect("json"))
    };
    let parsed = parse(&policy_document(7)).expect("valid policy");
    assert_eq!(parsed.revision(), 7);
    assert_eq!(TRUST_POLICY_VERSION, 1);

    let mutations: Vec<(&str, Mutation)> = vec![
        ("future version", Box::new(|d| d["version"] = json!(2))),
        (
            "unknown field",
            Box::new(|d| d["allow_unsigned"] = json!(true)),
        ),
        ("revision zero", Box::new(|d| d["revision"] = json!(0))),
        (
            "no trusted keys",
            Box::new(|d| d["trusted_keys"] = json!([])),
        ),
        (
            "bad public key",
            Box::new(|d| d["trusted_keys"][0]["public_key"] = json!("abcd")),
        ),
        (
            "duplicate key id",
            Box::new(|d| d["trusted_keys"][1]["key_id"] = json!(TRUSTED)),
        ),
        (
            "no repositories",
            Box::new(|d| d["allowed_repositories"] = json!([])),
        ),
        (
            "wildcard repository",
            Box::new(|d| d["allowed_repositories"] = json!(["registry.tahiti.test/*"])),
        ),
        (
            "no builders",
            Box::new(|d| d["allowed_builders"] = json!([])),
        ),
        (
            "tag as revoked digest",
            Box::new(|d| d["revoked_digests"] = json!(["latest"])),
        ),
        (
            "unknown revoked key",
            Box::new(|d| d["revoked_key_ids"] = json!(["nobody"])),
        ),
        (
            "zero scan age",
            Box::new(|d| d["max_scan_age_seconds"] = json!(0)),
        ),
        (
            "year-long scan age",
            Box::new(|d| d["max_scan_age_seconds"] = json!(31_536_000)),
        ),
        (
            "waiver without expiry",
            Box::new(|d| {
                d["vulnerability_waivers"] =
                    json!([{"digest": DIGEST, "vulnerability_id": "CVE-2026-9999"}]);
            }),
        ),
        (
            "too many keys",
            Box::new(|d| {
                d["trusted_keys"] = json!(
                    (0..17)
                        .map(|index| json!({"key_id": format!("key-{index}"), "public_key": public_hex(1)}))
                        .collect::<Vec<_>>()
                );
            }),
        ),
    ];
    for (name, mutate) in mutations {
        let mut document = policy_document(1);
        mutate(&mut document);
        assert_eq!(
            rejected(parse(&document)),
            AdmissionErrorCode::Configuration,
            "{name}"
        );
    }
    assert_eq!(
        rejected(TrustPolicy::from_json(b"{\"version\":1} trailing")),
        AdmissionErrorCode::Configuration
    );
    assert_eq!(
        rejected(TrustPolicy::from_json(&vec![b' '; 1_048_577])),
        AdmissionErrorCode::Configuration
    );
}

#[test]
fn attestation_inputs_are_bounded() {
    let fixture = fixture();
    let mut many = attestations(DIGEST);
    many.resize(MAX_ATTESTATIONS + 1, b"{}".to_vec());
    assert_eq!(
        rejected(fixture.admission.admit(&image(), &many)),
        AdmissionErrorCode::InvalidAttestations
    );
    let mut oversized = attestations(DIGEST);
    oversized.push(vec![b' '; MAX_ATTESTATION_BYTES + 1]);
    assert_eq!(
        rejected(fixture.admission.admit(&image(), &oversized)),
        AdmissionErrorCode::InvalidAttestations
    );
}

struct FailingAudit;

impl AdmissionAuditSink for FailingAudit {
    fn record(&self, _event: &AdmissionAuditEvent) -> Result<(), AdmissionAuditError> {
        Err(AdmissionAuditError::unavailable())
    }
}

#[test]
fn errors_and_audit_are_versioned_redacted_and_fail_closed() {
    let fixture = fixture();
    let error = fixture
        .admission
        .admit(&format!("{REPOSITORY}:latest"), &[])
        .expect_err("mutable");
    assert_eq!(
        serde_json::to_value(error.envelope()).expect("envelope"),
        json!({
            "version": ADMISSION_ERROR_VERSION,
            "code": "mutable_reference",
            "message": "sandbox image must be pinned by digest",
        })
    );
    assert_eq!(format!("{error:?}"), "AdmissionError { redacted: true }");
    let codes = [
        (AdmissionErrorCode::InvalidReference, "invalid_reference"),
        (AdmissionErrorCode::MutableReference, "mutable_reference"),
        (
            AdmissionErrorCode::UntrustedRepository,
            "untrusted_repository",
        ),
        (AdmissionErrorCode::Revoked, "revoked"),
        (AdmissionErrorCode::Unsigned, "unsigned"),
        (AdmissionErrorCode::MissingProvenance, "missing_provenance"),
        (AdmissionErrorCode::MissingSbom, "missing_sbom"),
        (
            AdmissionErrorCode::MissingVulnerabilityScan,
            "missing_vulnerability_scan",
        ),
        (
            AdmissionErrorCode::StaleVulnerabilityScan,
            "stale_vulnerability_scan",
        ),
        (
            AdmissionErrorCode::CriticalVulnerability,
            "critical_vulnerability",
        ),
        (
            AdmissionErrorCode::InvalidAttestations,
            "invalid_attestations",
        ),
        (AdmissionErrorCode::Configuration, "configuration"),
        (AdmissionErrorCode::PolicyRollback, "policy_rollback"),
        (AdmissionErrorCode::AuditUnavailable, "audit_unavailable"),
        (
            AdmissionErrorCode::AttestationsUnavailable,
            "attestations_unavailable",
        ),
        (AdmissionErrorCode::Internal, "internal"),
    ];
    for (code, name) in codes {
        assert_eq!(code.as_str(), name);
    }

    let events = fixture.audit.events().expect("audit");
    assert_eq!(events[0].decision(), AdmissionAuditDecision::Rejected);
    assert_eq!(
        events[0].reason(),
        Some(AdmissionErrorCode::MutableReference)
    );
    assert_eq!(
        events[0].digest(),
        None,
        "an unpinned reference names no digest"
    );
    assert_eq!(
        format!("{:?}", events[0]),
        "AdmissionAuditEvent { redacted: true }"
    );

    let failing = ImageAdmission::new(
        policy(&policy_document(1)),
        Arc::new(FailingAudit),
        fixture.clock.clone(),
    );
    for reference in [image(), format!("{REPOSITORY}:latest")] {
        assert_eq!(
            rejected(failing.admit(&reference, &attestations(DIGEST))),
            AdmissionErrorCode::AuditUnavailable,
            "no decision without an audit record"
        );
    }
}

#[test]
fn concurrent_admissions_each_see_one_policy_revision() {
    let fixture = fixture();
    let admission = fixture.admission.clone();
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let admission = admission.clone();
            thread::spawn(move || {
                (0..50)
                    .map(|_| {
                        admission
                            .admit(&image(), &attestations(DIGEST))
                            .map(|admitted| admitted.policy_revision())
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut revoked = policy_document(2);
    revoked["revoked_digests"] = json!([DIGEST]);
    admission.update_policy(policy(&revoked)).expect("revoke");
    for worker in workers {
        for outcome in worker.join().expect("worker") {
            match outcome {
                Ok(revision) => assert_eq!(revision, 1, "only the old policy admits"),
                Err(error) => assert_eq!(error.code(), AdmissionErrorCode::Revoked),
            }
        }
    }
    for event in fixture.audit.events().expect("audit") {
        match event.decision() {
            AdmissionAuditDecision::Admitted => assert_eq!(event.policy_revision(), 1),
            AdmissionAuditDecision::Rejected => assert_eq!(event.policy_revision(), 2),
        }
    }
    assert_eq!(
        rejected(admission.admit(&image(), &attestations(DIGEST))),
        AdmissionErrorCode::Revoked
    );
}
