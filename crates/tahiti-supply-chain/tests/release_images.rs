//! Tahiti's own release images: attestations signed by the release key are
//! admitted under the release trust policy, and an unsigned, tag-only, or
//! revoked release image is refused (#144).

mod support;

use std::{
    future::Future,
    pin::pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use serde_json::{Value, json};
use support::NOW_MS;
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_driver::{CancellationToken, FakeSandboxDriver, SandboxDriver};
use tahiti_manager::FakeClock;
use tahiti_protocol::{ProtocolVersion, SandboxSpec};
use tahiti_supply_chain::{
    AdmissionAuditSink, AdmissionErrorCode, AdmittedSandboxDriver, AttestationFuture,
    AttestationSource, ImageAdmission, ImageReference, InMemoryAdmissionAuditSink,
    ProvenanceErrorCode, ProvenanceKey, ProvenanceTrust, RELEASE_BUILDER_ID, RELEASE_IMAGES,
    RELEASE_MAX_SCAN_AGE_SECONDS, ReleaseImage, ReleaseWaiver, TrustPolicy, release_trust_policy,
    sign_release_attestations,
};

const REGISTRY: &str = "registry.tahiti.test/release";
const DIGEST: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
const COMMIT: &str = "26287b8d4f3e2a1b0c9d8e7f6a5b4c3d2e1f0a9b";
const SCANNED: &str = "2026-11-18T12:00:00Z";
const SEED: &str = "0101010101010101010101010101010101010101010101010101010101010101";
const OTHER_SEED: &str = "0202020202020202020202020202020202020202020202020202020202020202";

fn block_on<F: Future>(future: F) -> F::Output {
    let mut context = Context::from_waker(Waker::noop());
    let mut future = pin!(future);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
        std::thread::yield_now();
    }
}

fn release_key(seed: &str) -> ProvenanceKey {
    ProvenanceKey::from_seed_hex("tahiti-release", seed).expect("release key")
}

fn trust(key: &ProvenanceKey, builder: &str) -> ProvenanceTrust {
    ProvenanceTrust::from_json(
        &serde_json::to_vec(&json!({
            "version": 1,
            "key_id": "tahiti-release",
            "public_key": key.public_key_hex(),
            "builder_id": builder,
        }))
        .expect("trust json"),
    )
    .expect("trust")
}

fn policy_document(revision: u64) -> Value {
    let key = release_key(SEED);
    let document = release_trust_policy(&trust(&key, RELEASE_BUILDER_ID), REGISTRY, revision, &[])
        .expect("release policy");
    serde_json::from_slice(&document).expect("policy json")
}

fn policy(document: &Value) -> TrustPolicy {
    TrustPolicy::from_json(&serde_json::to_vec(document).expect("json")).expect("policy")
}

fn service_image() -> String {
    format!("{REGISTRY}/tahiti@{DIGEST}")
}

/// A Trivy JSON report (schema 2) with the given findings.
fn trivy(findings: &[(&str, &str)]) -> Vec<u8> {
    let vulnerabilities: Vec<Value> = findings
        .iter()
        .map(|(id, severity)| {
            json!({"VulnerabilityID": id, "PkgName": "libexample", "Severity": severity})
        })
        .collect();
    serde_json::to_vec(&json!({
        "SchemaVersion": 2,
        "Trivy": {"Version": "0.76.2"},
        "ArtifactName": "tahiti.oci.tar",
        "ArtifactType": "container_image",
        "Results": [
            {"Target": "debian 12.12", "Class": "os-pkgs", "Vulnerabilities": vulnerabilities},
            {"Target": "Rust", "Class": "lang-pkgs"},
        ],
    }))
    .expect("trivy json")
}

fn cyclonedx() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "components": [{"type": "library", "name": "openssl", "version": "3.0.17"}],
    }))
    .expect("sbom json")
}

/// The three attestations the release script attaches, for `image`.
fn attest(image: &str, seed: &str, findings: &[(&str, &str)]) -> Vec<Vec<u8>> {
    attest_scanned(image, seed, findings, SCANNED)
}

fn attest_scanned(
    image: &str,
    seed: &str,
    findings: &[(&str, &str)],
    scanned: &str,
) -> Vec<Vec<u8>> {
    let release = ReleaseImage::new(image, COMMIT).expect("release image");
    sign_release_attestations(
        &release,
        &cyclonedx(),
        &trivy(findings),
        scanned,
        &release_key(seed),
    )
    .expect("signed attestations")
    .into_envelopes()
}

fn admission(document: &Value) -> Arc<ImageAdmission<FakeClock>> {
    let audit: Arc<dyn AdmissionAuditSink> = Arc::new(InMemoryAdmissionAuditSink::new());
    Arc::new(ImageAdmission::new(
        policy(document),
        audit,
        FakeClock::new(NOW_MS),
    ))
}

fn rejected(result: Result<impl Sized, tahiti_supply_chain::AdmissionError>) -> AdmissionErrorCode {
    match result {
        Ok(_admitted) => panic!("the image was admitted"),
        Err(error) => error.code(),
    }
}

/// Serves fixed attestations, as the image's OCI referrers would.
struct Referrers(Vec<Vec<u8>>);

impl AttestationSource for Referrers {
    fn attestations<'a>(
        &'a self,
        _reference: &'a ImageReference,
        _cancellation: &'a CancellationToken,
    ) -> AttestationFuture<'a> {
        Box::pin(async move { Ok(self.0.clone()) })
    }
}

fn authorization() -> AuthorizationContext {
    IdentityBinding::new(
        "spiffe://tahiti.test/workload/unit",
        "tenant-a",
        "workspace-a",
        "run-a",
    )
    .expect("binding")
    .context()
    .clone()
}

fn spec(image: &str) -> SandboxSpec {
    SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: "sandbox-1".to_owned(),
        image: image.to_owned(),
        scopes: Vec::new(),
    }
}

#[test]
fn the_committed_release_key_yields_the_release_trust_policy() {
    let committed = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../security/release/release-signing-key.json"
    ))
    .expect("committed release key");
    let trust = ProvenanceTrust::from_json(&committed).expect("release trust document");
    let document: Value = serde_json::from_slice(
        &release_trust_policy(&trust, REGISTRY, 7, &[]).expect("release policy"),
    )
    .expect("json");
    policy(&document);
    assert_eq!(document["revision"], 7);
    assert_eq!(
        document["allowed_repositories"],
        json!(
            RELEASE_IMAGES
                .iter()
                .map(|name| format!("{REGISTRY}/{name}"))
                .collect::<Vec<_>>()
        )
    );
    assert_eq!(document["allowed_builders"], json!([RELEASE_BUILDER_ID]));
    assert_eq!(document["trusted_keys"][0]["key_id"], "tahiti-release");
    assert_eq!(
        document["max_scan_age_seconds"],
        RELEASE_MAX_SCAN_AGE_SECONDS
    );
    assert_eq!(document["revoked_digests"], json!([]));
    assert_eq!(document["vulnerability_waivers"], json!([]));
}

#[test]
fn signed_release_images_start_through_the_admitted_driver() {
    let admission = admission(&policy_document(1));
    let cancellation = CancellationToken::new();
    for name in RELEASE_IMAGES {
        let image = format!("{REGISTRY}/{name}@{DIGEST}");
        let driver = AdmittedSandboxDriver::new(
            FakeSandboxDriver::new(),
            admission.clone(),
            Arc::new(Referrers(attest(
                &image,
                SEED,
                &[("CVE-2026-0001", "HIGH")],
            ))),
        );
        block_on(driver.create(&authorization(), &spec(&image), &cancellation))
            .expect("a signed release image starts");
    }
}

#[test]
fn an_unsigned_release_image_is_refused() {
    let admission = admission(&policy_document(1));
    let image = service_image();
    assert_eq!(
        rejected(admission.admit(&image, &[])),
        AdmissionErrorCode::Unsigned
    );
    assert_eq!(
        rejected(admission.admit(&image, &attest(&image, OTHER_SEED, &[]))),
        AdmissionErrorCode::Unsigned,
        "a key the release policy does not trust proves nothing"
    );
    let cancellation = CancellationToken::new();
    let driver = AdmittedSandboxDriver::new(
        FakeSandboxDriver::new(),
        admission,
        Arc::new(Referrers(Vec::new())),
    );
    let error = block_on(driver.create(&authorization(), &spec(&image), &cancellation))
        .expect_err("an unsigned release image never starts");
    assert_eq!(error.code(), tahiti_driver::DriverErrorCode::ImageRejected);
}

#[test]
fn a_tag_only_release_image_is_refused() {
    let admission = admission(&policy_document(1));
    let attestations = attest(&service_image(), SEED, &[]);
    for image in [
        format!("{REGISTRY}/tahiti:v1.0.0"),
        format!("{REGISTRY}/tahiti:v1.0.0@{DIGEST}"),
    ] {
        assert_eq!(
            rejected(admission.admit(&image, &attestations)),
            AdmissionErrorCode::MutableReference,
            "{image}"
        );
    }
    assert!(
        ReleaseImage::new(&format!("{REGISTRY}/tahiti:v1.0.0"), COMMIT).is_err(),
        "the release script cannot sign a tag"
    );
}

#[test]
fn a_revoked_release_image_or_key_is_refused() {
    let admission = admission(&policy_document(1));
    let image = service_image();
    let attestations = attest(&image, SEED, &[]);
    let admitted = admission
        .admit(&image, &attestations)
        .expect("admitted before revocation");

    let mut digest_revoked = policy_document(2);
    digest_revoked["revoked_digests"] = json!([DIGEST]);
    admission
        .update_policy(policy(&digest_revoked))
        .expect("newer revision");
    assert_eq!(
        rejected(admission.admit(&image, &attestations)),
        AdmissionErrorCode::Revoked
    );
    assert_eq!(
        rejected(admission.revalidate(&admitted)),
        AdmissionErrorCode::Revoked,
        "a running release image is flagged for stopping"
    );

    let mut key_revoked = policy_document(3);
    key_revoked["revoked_key_ids"] = json!(["tahiti-release"]);
    admission
        .update_policy(policy(&key_revoked))
        .expect("newer revision");
    let guest = format!("{REGISTRY}/tahiti-guest@{DIGEST}");
    assert_eq!(
        rejected(admission.admit(&guest, &attest(&guest, SEED, &[]))),
        AdmissionErrorCode::Unsigned,
        "nothing the revoked release key signed is trusted"
    );
}

#[test]
fn a_critical_finding_in_the_release_scan_is_refused() {
    let admission = admission(&policy_document(1));
    let image = service_image();
    assert_eq!(
        rejected(admission.admit(
            &image,
            &attest(&image, SEED, &[("CVE-2026-9999", "CRITICAL")])
        )),
        AdmissionErrorCode::CriticalVulnerability
    );
}

#[test]
fn signing_refuses_malformed_evidence_and_inputs() {
    let key = release_key(SEED);
    let release = ReleaseImage::new(&service_image(), COMMIT).expect("release image");
    let sign = |sbom: &[u8], scan: &[u8], scanned: &str| {
        sign_release_attestations(&release, sbom, scan, scanned, &key)
            .err()
            .map(|error| error.code())
    };
    let not_cyclonedx = serde_json::to_vec(&json!({"spdxVersion": "SPDX-2.3"})).expect("json");
    let old_schema = serde_json::to_vec(&json!({"SchemaVersion": 1, "Results": []})).expect("json");
    let no_id = serde_json::to_vec(&json!({
        "SchemaVersion": 2,
        "ArtifactName": "x",
        "Results": [{"Vulnerabilities": [{"Severity": "LOW"}]}],
    }))
    .expect("json");
    let invalid = Some(ProvenanceErrorCode::InvalidEvidence);
    assert_eq!(sign(&not_cyclonedx, &trivy(&[]), SCANNED), invalid);
    assert_eq!(sign(b"not json", &trivy(&[]), SCANNED), invalid);
    assert_eq!(sign(&cyclonedx(), &old_schema, SCANNED), invalid);
    assert_eq!(sign(&cyclonedx(), &no_id, SCANNED), invalid);
    assert_eq!(sign(&cyclonedx(), b"{}", SCANNED), invalid);
    assert_eq!(
        sign(&cyclonedx(), &trivy(&[]), "2026-11-18T12:00:00+01:00"),
        invalid,
        "a scan time is UTC"
    );
    let oversized = vec![b' '; 4 * 1_048_576];
    assert_eq!(sign(&oversized, &trivy(&[]), SCANNED), invalid);

    assert_eq!(
        ReleaseImage::new(&service_image(), "not-a-commit")
            .err()
            .map(|error| error.code()),
        Some(ProvenanceErrorCode::InvalidContext)
    );
}

#[test]
fn the_release_policy_refuses_a_foreign_builder_or_registry() {
    let key = release_key(SEED);
    let ci_builder =
        "https://github.com/petal-labs/tahiti/.github/workflows/ci.yml@refs/heads/main";
    assert_eq!(
        release_trust_policy(&trust(&key, ci_builder), REGISTRY, 1, &[])
            .err()
            .map(|error| error.code()),
        Some(ProvenanceErrorCode::InvalidKey),
        "the release policy trusts only the release builder"
    );
    for registry in [
        "registry.tahiti.test/release:v1",
        "Registry.Tahiti.Test",
        "",
        "registry.tahiti.test/release/",
    ] {
        assert!(
            release_trust_policy(&trust(&key, RELEASE_BUILDER_ID), registry, 1, &[]).is_err(),
            "{registry}"
        );
    }
    assert!(
        release_trust_policy(&trust(&key, RELEASE_BUILDER_ID), REGISTRY, 0, &[]).is_err(),
        "revisions start at 1"
    );
}

const GUEST_DIGEST: &str =
    "sha256:4444444444444444444444444444444444444444444444444444444444444444";

fn waiver(spec: &str) -> Result<ReleaseWaiver, tahiti_supply_chain::ProvenanceError> {
    ReleaseWaiver::parse(spec, REGISTRY, NOW_MS)
}

#[test]
fn a_waiver_admits_one_critical_finding_for_one_release_digest_until_it_expires() {
    // NOW_MS is 2026-11-19T00:00:00Z.
    let guest = format!("{REGISTRY}/tahiti-guest@{GUEST_DIGEST}");
    let waived = waiver(&format!("{guest}=CVE-2023-45853@2026-12-31")).expect("waiver");
    let key = release_key(SEED);
    let document: Value = serde_json::from_slice(
        &release_trust_policy(
            &trust(&key, RELEASE_BUILDER_ID),
            REGISTRY,
            1,
            std::slice::from_ref(&waived),
        )
        .expect("release policy"),
    )
    .expect("json");
    assert_eq!(
        document["vulnerability_waivers"],
        json!([{
            "digest": GUEST_DIGEST,
            "vulnerability_id": "CVE-2023-45853",
            "expires_unix_ms": 1_798_675_200_000_u64,
        }]),
        "the waiver expires at the start of its date, UTC"
    );
    let admission = admission(&document);
    let zlib = [("CVE-2023-45853", "CRITICAL")];
    admission
        .admit(&guest, &attest(&guest, SEED, &zlib))
        .expect("the waived finding is admitted for the guest digest");
    let service = service_image();
    assert_eq!(
        rejected(admission.admit(&service, &attest(&service, SEED, &zlib))),
        AdmissionErrorCode::CriticalVulnerability,
        "the waiver covers only the digest it names"
    );
    assert_eq!(
        rejected(admission.admit(
            &guest,
            &attest(
                &guest,
                SEED,
                &[
                    ("CVE-2023-45853", "CRITICAL"),
                    ("CVE-2026-9999", "CRITICAL")
                ]
            )
        )),
        AdmissionErrorCode::CriticalVulnerability,
        "and only the finding it names"
    );

    // A scan fresh at the waiver's expiry, so only the expiry decides.
    let clock = FakeClock::new(1_798_675_200_000 - 1);
    let expiring = ImageAdmission::new(
        policy(&document),
        Arc::new(InMemoryAdmissionAuditSink::new()) as Arc<dyn AdmissionAuditSink>,
        clock.clone(),
    );
    let rescanned = attest_scanned(&guest, SEED, &zlib, "2026-12-30T12:00:00Z");
    expiring
        .admit(&guest, &rescanned)
        .expect("admitted until the last moment before expiry");
    clock.set(1_798_675_200_000);
    assert_eq!(
        rejected(expiring.admit(&guest, &rescanned)),
        AdmissionErrorCode::CriticalVulnerability,
        "an expired waiver admits nothing"
    );
}

#[test]
fn a_waiver_is_bounded_and_names_one_release_image() {
    let guest = format!("{REGISTRY}/tahiti-guest@{GUEST_DIGEST}");
    for spec in [
        // In the past, today, or beyond 90 days.
        format!("{guest}=CVE-2023-45853@2026-11-18"),
        format!("{guest}=CVE-2023-45853@2026-11-19"),
        format!("{guest}=CVE-2023-45853@2027-02-18"),
        // Not a date, not a vulnerability ID, or no expiry at all.
        format!("{guest}=CVE-2023-45853@2026-13-01"),
        format!("{guest}=CVE 2023@2026-12-31"),
        format!("{guest}=@2026-12-31"),
        format!("{guest}=CVE-2023-45853"),
        // Not a release image of this registry, or not by digest.
        format!(
            "registry.other.test/release/tahiti-guest@{GUEST_DIGEST}=CVE-2023-45853@2026-12-31"
        ),
        format!("{REGISTRY}/agent@{GUEST_DIGEST}=CVE-2023-45853@2026-12-31"),
        format!("{REGISTRY}/tahiti-guest:v1=CVE-2023-45853@2026-12-31"),
    ] {
        assert!(waiver(&spec).is_err(), "{spec}");
    }
    assert_eq!(
        waiver(&format!("{guest}=CVE-2023-45853@2027-02-17"))
            .expect("90 days is the limit")
            .vulnerability_id(),
        "CVE-2023-45853"
    );
}
