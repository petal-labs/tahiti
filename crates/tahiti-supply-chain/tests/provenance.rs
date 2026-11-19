use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

use serde_json::{Value, json};
use tahiti_supply_chain::{
    BuildContext, ProvenanceErrorCode, ProvenanceKey, ProvenanceTrust, sign_evidence,
    verify_evidence,
};

const SEED: &str = "0101010101010101010101010101010101010101010101010101010101010101";
const OTHER_SEED: &str = "0202020202020202020202020202020202020202020202020202020202020202";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const BUILDER: &str =
    "https://github.com/petal-labs/tahiti/.github/workflows/ci.yml@refs/heads/main";

/// A throwaway evidence directory, removed when dropped.
struct Evidence {
    root: PathBuf,
}

impl Drop for Evidence {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn sha256(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let digest = <sha2::Sha256 as sha2::Digest>::digest(bytes);
    digest.iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

fn evidence() -> Evidence {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "tahiti-provenance-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let files = [
        (
            "sbom/rust-tahiti.cdx.json",
            b"{\"bomFormat\":\"CycloneDX\"}".as_slice(),
        ),
        (
            "scan/egress-probe-image.json",
            b"{\"Results\":[]}".as_slice(),
        ),
        ("image/egress-probe.tar", b"image bytes".as_slice()),
    ];
    let mut entries = Vec::new();
    for (path, bytes) in files {
        let file = root.join(path);
        fs::create_dir_all(file.parent().expect("parent")).expect("mkdir");
        fs::write(&file, bytes).expect("write");
        entries.push(json!({"path": path, "sha256": sha256(bytes)}));
    }
    write_manifest(
        &root,
        &json!({"version": 1, "commit": COMMIT, "files": entries}),
    );
    Evidence { root }
}

fn write_manifest(root: &Path, manifest: &Value) {
    fs::write(
        root.join("manifest.json"),
        serde_json::to_vec(manifest).expect("json"),
    )
    .expect("manifest");
}

fn context() -> BuildContext {
    BuildContext::new(
        "petal-labs/tahiti",
        COMMIT,
        "refs/heads/main",
        44_556_701_908,
    )
    .expect("context")
}

fn key(seed: &str) -> ProvenanceKey {
    ProvenanceKey::from_seed_hex("tahiti-ci-provenance", seed).expect("key")
}

fn trust(seed: &str, builder: &str) -> ProvenanceTrust {
    let document = json!({
        "version": 1,
        "key_id": "tahiti-ci-provenance",
        "public_key": key(seed).public_key_hex(),
        "builder_id": builder,
    });
    ProvenanceTrust::from_json(&serde_json::to_vec(&document).expect("json")).expect("trust")
}

#[allow(clippy::needless_pass_by_value)]
fn code<T>(result: Result<T, tahiti_supply_chain::ProvenanceError>) -> ProvenanceErrorCode {
    match result {
        Ok(_) => panic!("must fail"),
        Err(error) => error.code(),
    }
}

#[test]
fn signed_evidence_verifies_against_the_committed_key() {
    let evidence = evidence();
    let envelope = sign_evidence(&evidence.root, &context(), &key(SEED)).expect("signed");
    let verified =
        verify_evidence(&evidence.root, &envelope, &trust(SEED, BUILDER)).expect("verified");
    assert_eq!(verified.commit(), COMMIT);
    assert_eq!(
        verified.subjects(),
        4,
        "three evidence files and the manifest"
    );
    assert_eq!(
        verified.invocation(),
        "https://github.com/petal-labs/tahiti/actions/runs/44556701908"
    );

    // The envelope is in-toto SLSA provenance in the format admission reads.
    let outer: Value = serde_json::from_slice(&envelope).expect("envelope");
    assert_eq!(outer["payloadType"], "application/vnd.in-toto+json");
    assert_eq!(outer["signatures"][0]["keyid"], "tahiti-ci-provenance");
    let payload = base64_decode(outer["payload"].as_str().expect("payload"));
    let statement: Value = serde_json::from_slice(&payload).expect("statement");
    assert_eq!(statement["_type"], "https://in-toto.io/Statement/v1");
    assert_eq!(statement["predicateType"], "https://slsa.dev/provenance/v1");
    assert_eq!(
        statement["predicate"]["runDetails"]["builder"]["id"],
        BUILDER
    );
    assert_eq!(
        statement["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"],
        COMMIT
    );
    let encoded = String::from_utf8(envelope).expect("utf-8");
    assert!(
        !encoded.contains(SEED),
        "the private key never appears in output"
    );
}

fn base64_decode(value: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .expect("base64")
}

#[test]
fn tampered_substituted_or_extra_evidence_fails_verification() {
    let evidence = evidence();
    let envelope = sign_evidence(&evidence.root, &context(), &key(SEED)).expect("signed");
    let trusted = trust(SEED, BUILDER);

    fs::write(evidence.root.join("image/egress-probe.tar"), b"other bytes").expect("tamper");
    assert_eq!(
        code(verify_evidence(&evidence.root, &envelope, &trusted)),
        ProvenanceErrorCode::DigestMismatch
    );
    fs::write(evidence.root.join("image/egress-probe.tar"), b"image bytes").expect("restore");
    verify_evidence(&evidence.root, &envelope, &trusted).expect("restored evidence verifies");

    // A manifest that lists an unsigned extra file is not covered.
    let mut manifest: Value =
        serde_json::from_slice(&fs::read(evidence.root.join("manifest.json")).expect("read"))
            .expect("json");
    fs::write(evidence.root.join("scan/extra.json"), b"{}").expect("extra");
    manifest["files"]
        .as_array_mut()
        .expect("files")
        .push(json!({"path": "scan/extra.json", "sha256": sha256(b"{}")}));
    write_manifest(&evidence.root, &manifest);
    assert_eq!(
        code(verify_evidence(&evidence.root, &envelope, &trusted)),
        ProvenanceErrorCode::DigestMismatch,
        "the manifest itself is a signed subject"
    );
}

#[test]
fn the_wrong_key_or_builder_is_refused() {
    let evidence = evidence();
    let envelope = sign_evidence(&evidence.root, &context(), &key(OTHER_SEED)).expect("signed");
    assert_eq!(
        code(verify_evidence(
            &evidence.root,
            &envelope,
            &trust(SEED, BUILDER)
        )),
        ProvenanceErrorCode::Unsigned
    );
    let envelope = sign_evidence(&evidence.root, &context(), &key(SEED)).expect("signed");
    assert_eq!(
        code(verify_evidence(
            &evidence.root,
            &envelope,
            &trust(
                SEED,
                "https://github.com/attacker/fork/.github/workflows/ci.yml@refs/heads/main"
            )
        )),
        ProvenanceErrorCode::UntrustedBuilder
    );
    assert!(key(SEED).matches(&trust(SEED, BUILDER)));
    assert!(
        !key(OTHER_SEED).matches(&trust(SEED, BUILDER)),
        "a wrong CI secret is detected before signing"
    );
    assert_eq!(
        format!("{:?}", key(SEED)),
        "ProvenanceKey { redacted: true }"
    );
}

#[test]
fn signing_refuses_evidence_that_does_not_match_its_manifest() {
    let evidence = evidence();
    fs::write(evidence.root.join("sbom/rust-tahiti.cdx.json"), b"changed").expect("tamper");
    assert_eq!(
        code(sign_evidence(&evidence.root, &context(), &key(SEED))),
        ProvenanceErrorCode::DigestMismatch
    );

    for path in [
        "../outside.json",
        "/etc/passwd",
        "sbom/../../x",
        "",
        "notes/readme.txt",
    ] {
        let evidence = self::evidence();
        write_manifest(
            &evidence.root,
            &json!({"version": 1, "commit": COMMIT, "files": [{"path": path, "sha256": sha256(b"x")}]}),
        );
        assert_eq!(
            code(sign_evidence(&evidence.root, &context(), &key(SEED))),
            ProvenanceErrorCode::InvalidEvidence,
            "{path:?}"
        );
    }
    let evidence = self::evidence();
    write_manifest(&evidence.root, &json!({"version": 2, "files": []}));
    assert_eq!(
        code(sign_evidence(&evidence.root, &context(), &key(SEED))),
        ProvenanceErrorCode::InvalidEvidence
    );
}

#[test]
fn keys_contexts_and_trust_are_strictly_validated() {
    for seed in ["", "zz", &SEED[..62], &format!("{SEED}00")] {
        assert_eq!(
            code(ProvenanceKey::from_seed_hex("tahiti-ci-provenance", seed)),
            ProvenanceErrorCode::InvalidKey
        );
    }
    assert_eq!(
        code(ProvenanceKey::from_seed_hex("Bad Key", SEED)),
        ProvenanceErrorCode::InvalidKey
    );
    for (repository, commit, git_ref) in [
        ("petal-labs", COMMIT, "refs/heads/main"),
        ("petal-labs/tahiti/x", COMMIT, "refs/heads/main"),
        ("petal-labs/tahiti", "abc", "refs/heads/main"),
        ("petal-labs/tahiti", COMMIT, "main"),
        ("petal-labs/tahiti", COMMIT, "refs/heads/ma in"),
    ] {
        assert_eq!(
            code(BuildContext::new(repository, commit, git_ref, 1)),
            ProvenanceErrorCode::InvalidContext,
            "{repository} {commit} {git_ref}"
        );
    }
    let parse =
        |document: Value| ProvenanceTrust::from_json(&serde_json::to_vec(&document).expect("json"));
    let valid = json!({"version": 1, "key_id": "tahiti-ci-provenance", "public_key": key(SEED).public_key_hex(), "builder_id": BUILDER});
    parse(valid.clone()).expect("valid trust");
    for mutate in [
        |d: &mut Value| d["version"] = json!(2),
        |d: &mut Value| d["extra"] = json!(true),
        |d: &mut Value| d["public_key"] = json!("abcd"),
        |d: &mut Value| d["builder_id"] = json!("http://insecure"),
    ] {
        let mut document = valid.clone();
        mutate(&mut document);
        assert_eq!(code(parse(document)), ProvenanceErrorCode::InvalidKey);
    }
}
