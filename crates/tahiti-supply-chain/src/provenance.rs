use std::{
    collections::BTreeMap,
    error::Error,
    fmt, fs,
    io::Read,
    path::{Component, Path},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::attestation::{PAYLOAD_TYPE, PROVENANCE, STATEMENT_TYPE, pae};
use crate::policy::valid_code;

/// The schema version of a provenance trust document and evidence manifest.
pub const PROVENANCE_TRUST_VERSION: u16 = 1;
/// The build type recorded for Tahiti's CI supply-chain evidence.
pub const EVIDENCE_BUILD_TYPE: &str =
    "https://github.com/petal-labs/tahiti/ci/supply-chain-evidence@v1";
const MAX_EVIDENCE_FILES: usize = 256;
const MAX_MANIFEST_BYTES: usize = 1_048_576;
const MAX_ENVELOPE_BYTES: usize = 4 * 1_048_576;
const EVIDENCE_DIRECTORIES: [&str; 3] = ["sbom", "scan", "image"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProvenanceErrorCode {
    InvalidKey,
    InvalidContext,
    InvalidEvidence,
    DigestMismatch,
    Unsigned,
    UntrustedBuilder,
    Io,
}

/// A provenance failure. It carries only a code, never key material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProvenanceError {
    code: ProvenanceErrorCode,
}

impl ProvenanceError {
    pub(crate) const fn new(code: ProvenanceErrorCode) -> Self {
        Self { code }
    }

    #[must_use]
    pub const fn code(&self) -> ProvenanceErrorCode {
        self.code
    }
}

impl fmt::Display for ProvenanceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.code {
            ProvenanceErrorCode::InvalidKey => "provenance key or trust document is invalid",
            ProvenanceErrorCode::InvalidContext => "build context is invalid",
            ProvenanceErrorCode::InvalidEvidence => "evidence manifest is invalid",
            ProvenanceErrorCode::DigestMismatch => "evidence does not match its digests",
            ProvenanceErrorCode::Unsigned => "provenance has no trusted signature",
            ProvenanceErrorCode::UntrustedBuilder => "provenance names an untrusted builder",
            ProvenanceErrorCode::Io => "evidence could not be read",
        })
    }
}

impl Error for ProvenanceError {}

pub(crate) fn fail<T>(code: ProvenanceErrorCode) -> Result<T, ProvenanceError> {
    Err(ProvenanceError::new(code))
}

/// Where and from what the evidence was built: a GitHub Actions run of
/// this repository's CI workflow at one commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuildContext {
    repository: String,
    commit: String,
    git_ref: String,
    run_id: u64,
}

impl BuildContext {
    /// Creates a context from the GitHub Actions run.
    ///
    /// # Errors
    ///
    /// Rejects a repository that is not `owner/name`, a commit that is not
    /// 40 lowercase hex characters, or a ref that is not `refs/...`.
    pub fn new(
        repository: &str,
        commit: &str,
        git_ref: &str,
        run_id: u64,
    ) -> Result<Self, ProvenanceError> {
        let name = |part: &str| {
            !part.is_empty()
                && part.len() <= 100
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        };
        let valid_repository = repository
            .split_once('/')
            .is_some_and(|(owner, repo)| name(owner) && name(repo));
        let valid_commit = commit.len() == 40
            && commit
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        let valid_ref = git_ref.len() <= 256
            && git_ref.strip_prefix("refs/").is_some_and(|rest| {
                !rest.is_empty()
                    && rest
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
            });
        if !valid_repository || !valid_commit || !valid_ref || run_id == 0 {
            return fail(ProvenanceErrorCode::InvalidContext);
        }
        Ok(Self {
            repository: repository.to_owned(),
            commit: commit.to_owned(),
            git_ref: git_ref.to_owned(),
            run_id,
        })
    }

    /// The SLSA builder ID: this repository's CI workflow at the ref.
    fn builder_id(&self) -> String {
        format!(
            "https://github.com/{}/.github/workflows/ci.yml@{}",
            self.repository, self.git_ref
        )
    }

    fn invocation(&self) -> String {
        format!(
            "https://github.com/{}/actions/runs/{}",
            self.repository, self.run_id
        )
    }
}

/// The CI provenance signing key. It is read from the CI secret, never
/// written, logged, or included in output.
pub struct ProvenanceKey {
    key_id: String,
    signing: SigningKey,
}

impl ProvenanceKey {
    /// Creates a key from a 32-byte Ed25519 seed in lowercase hex.
    ///
    /// # Errors
    ///
    /// Rejects an invalid key ID or a seed that is not 64 hex characters.
    pub fn from_seed_hex(key_id: &str, seed: &str) -> Result<Self, ProvenanceError> {
        if !valid_code(key_id) {
            return fail(ProvenanceErrorCode::InvalidKey);
        }
        let bytes = Zeroizing::new(
            decode_32(seed.trim()).ok_or(ProvenanceError::new(ProvenanceErrorCode::InvalidKey))?,
        );
        Ok(Self {
            key_id: key_id.to_owned(),
            signing: SigningKey::from_bytes(&bytes),
        })
    }

    /// Returns the public key in lowercase hex, for the trust document.
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        hex(&self.signing.verifying_key().to_bytes())
    }

    /// Signs an in-toto statement as a DSSE envelope, over the DSSE
    /// pre-authentication encoding, exactly as admission verifies it.
    pub(crate) fn sign_statement(&self, statement: &Value) -> Result<Vec<u8>, ProvenanceError> {
        let payload = serde_json::to_vec(statement)
            .map_err(|_error| ProvenanceError::new(ProvenanceErrorCode::InvalidEvidence))?;
        let signature: Signature = self.signing.sign(&pae(PAYLOAD_TYPE, &payload));
        serde_json::to_vec_pretty(&json!({
            "payloadType": PAYLOAD_TYPE,
            "payload": STANDARD.encode(&payload),
            "signatures": [{"keyid": self.key_id, "sig": STANDARD.encode(signature.to_bytes())}],
        }))
        .map_err(|_error| ProvenanceError::new(ProvenanceErrorCode::InvalidEvidence))
    }

    /// Reports whether this key is the one `trust` names, so a wrong CI
    /// secret is caught before anything is signed.
    #[must_use]
    pub fn matches(&self, trust: &ProvenanceTrust) -> bool {
        self.key_id == trust.key_id && self.signing.verifying_key() == trust.public
    }
}

impl fmt::Debug for ProvenanceKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProvenanceKey { redacted: true }")
    }
}

/// The committed trust anchor: the CI key's public half and the only builder
/// it may sign for.
#[derive(Clone, Debug)]
pub struct ProvenanceTrust {
    key_id: String,
    public: VerifyingKey,
    builder_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustWire {
    version: u16,
    key_id: String,
    public_key: String,
    builder_id: String,
}

impl ProvenanceTrust {
    /// Decodes a trust document strictly.
    ///
    /// # Errors
    ///
    /// Rejects another version, unknown fields, an invalid key, or a builder
    /// that is not an `https://` URL.
    pub fn from_json(document: &[u8]) -> Result<Self, ProvenanceError> {
        let wire: TrustWire = serde_json::from_slice(document)
            .map_err(|_error| ProvenanceError::new(ProvenanceErrorCode::InvalidKey))?;
        let public =
            decode_32(&wire.public_key).and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok());
        let valid_builder = wire.builder_id.starts_with("https://")
            && wire.builder_id.len() <= 256
            && !wire
                .builder_id
                .chars()
                .any(|c| c.is_control() || c.is_whitespace());
        match public {
            Some(public)
                if wire.version == PROVENANCE_TRUST_VERSION
                    && valid_code(&wire.key_id)
                    && valid_builder =>
            {
                Ok(Self {
                    key_id: wire.key_id,
                    public,
                    builder_id: wire.builder_id,
                })
            }
            _ => fail(ProvenanceErrorCode::InvalidKey),
        }
    }
}

impl ProvenanceTrust {
    pub(crate) fn key_id(&self) -> &str {
        &self.key_id
    }

    pub(crate) fn public_key_hex(&self) -> String {
        hex(&self.public.to_bytes())
    }

    pub(crate) fn builder_id(&self) -> &str {
        &self.builder_id
    }
}

/// What a verified provenance envelope proves.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedProvenance {
    commit: String,
    invocation: String,
    subjects: usize,
}

impl VerifiedProvenance {
    #[must_use]
    pub fn commit(&self) -> &str {
        &self.commit
    }

    #[must_use]
    pub fn invocation(&self) -> &str {
        &self.invocation
    }

    /// Returns how many files the signature covers, the manifest included.
    #[must_use]
    pub const fn subjects(&self) -> usize {
        self.subjects
    }
}

#[derive(Deserialize)]
struct ManifestWire {
    version: u16,
    files: Vec<ManifestFile>,
}

#[derive(Deserialize)]
struct ManifestFile {
    path: String,
    sha256: String,
}

/// Signs SLSA v1 provenance for an evidence directory: every file the
/// manifest lists, each checked against its recorded digest, and the
/// manifest itself.
///
/// # Errors
///
/// Fails when the manifest is invalid, names a path outside the evidence
/// directories, or does not match the files on disk.
pub fn sign_evidence(
    dir: &Path,
    context: &BuildContext,
    key: &ProvenanceKey,
) -> Result<Vec<u8>, ProvenanceError> {
    let subjects = subjects(dir)?;
    let statement = json!({
        "_type": STATEMENT_TYPE,
        "subject": subjects
            .iter()
            .map(|(name, digest)| json!({"name": name, "digest": {"sha256": digest}}))
            .collect::<Vec<_>>(),
        "predicateType": PROVENANCE,
        "predicate": {
            "buildDefinition": {
                "buildType": EVIDENCE_BUILD_TYPE,
                "externalParameters": {
                    "workflow": {
                        "repository": format!("https://github.com/{}", context.repository),
                        "path": ".github/workflows/ci.yml",
                        "ref": context.git_ref,
                    },
                },
                "resolvedDependencies": [{
                    "uri": format!("git+https://github.com/{}@{}", context.repository, context.git_ref),
                    "digest": {"gitCommit": context.commit},
                }],
            },
            "runDetails": {
                "builder": {"id": context.builder_id()},
                "metadata": {"invocationId": context.invocation()},
            },
        },
    });
    key.sign_statement(&statement)
}

/// Verifies a provenance envelope against the trust anchor and the files on
/// disk: the trusted key signed it, the trusted builder built it, and it
/// covers exactly the evidence present, byte for byte.
///
/// # Errors
///
/// Returns `Unsigned`, `UntrustedBuilder`, `DigestMismatch`, or
/// `InvalidEvidence`.
pub fn verify_evidence(
    dir: &Path,
    envelope: &[u8],
    trust: &ProvenanceTrust,
) -> Result<VerifiedProvenance, ProvenanceError> {
    #[derive(Deserialize)]
    struct Envelope {
        #[serde(rename = "payloadType")]
        payload_type: String,
        payload: String,
        signatures: Vec<Sig>,
    }
    #[derive(Deserialize)]
    struct Sig {
        keyid: String,
        sig: String,
    }
    if envelope.len() > MAX_ENVELOPE_BYTES {
        return fail(ProvenanceErrorCode::Unsigned);
    }
    let unsigned = || ProvenanceError::new(ProvenanceErrorCode::Unsigned);
    let envelope: Envelope = serde_json::from_slice(envelope).map_err(|_error| unsigned())?;
    if envelope.payload_type != PAYLOAD_TYPE {
        return Err(unsigned());
    }
    let payload = STANDARD
        .decode(&envelope.payload)
        .map_err(|_error| unsigned())?;
    let signed = pae(&envelope.payload_type, &payload);
    let trusted = envelope.signatures.iter().any(|signature| {
        signature.keyid == trust.key_id
            && STANDARD
                .decode(&signature.sig)
                .ok()
                .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
                .is_some_and(|bytes| {
                    trust
                        .public
                        .verify_strict(&signed, &Signature::from_bytes(&bytes))
                        .is_ok()
                })
    });
    if !trusted {
        return Err(unsigned());
    }
    let statement: Value = serde_json::from_slice(&payload).map_err(|_error| unsigned())?;
    if statement["_type"] != STATEMENT_TYPE || statement["predicateType"] != PROVENANCE {
        return Err(unsigned());
    }
    if statement
        .pointer("/predicate/runDetails/builder/id")
        .and_then(Value::as_str)
        != Some(trust.builder_id.as_str())
    {
        return fail(ProvenanceErrorCode::UntrustedBuilder);
    }
    let mut signed_subjects = BTreeMap::new();
    for subject in statement["subject"].as_array().ok_or_else(unsigned)? {
        let (Some(name), Some(digest)) = (
            subject["name"].as_str(),
            subject.pointer("/digest/sha256").and_then(Value::as_str),
        ) else {
            return Err(unsigned());
        };
        signed_subjects.insert(name.to_owned(), digest.to_owned());
    }
    // The files present now, hashed afresh, must be exactly what was signed.
    if subjects(dir)? != signed_subjects {
        return fail(ProvenanceErrorCode::DigestMismatch);
    }
    Ok(VerifiedProvenance {
        commit: statement
            .pointer("/predicate/buildDefinition/resolvedDependencies/0/digest/gitCommit")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        invocation: statement
            .pointer("/predicate/runDetails/metadata/invocationId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        subjects: signed_subjects.len(),
    })
}

/// Reads the manifest and returns every evidence file's digest, checked
/// against the manifest, plus the manifest's own digest.
fn subjects(dir: &Path) -> Result<BTreeMap<String, String>, ProvenanceError> {
    let invalid = || ProvenanceError::new(ProvenanceErrorCode::InvalidEvidence);
    let manifest_bytes = fs::read(dir.join("manifest.json")).map_err(|_error| invalid())?;
    if manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(invalid());
    }
    let manifest: ManifestWire =
        serde_json::from_slice(&manifest_bytes).map_err(|_error| invalid())?;
    if manifest.version != PROVENANCE_TRUST_VERSION
        || manifest.files.is_empty()
        || manifest.files.len() > MAX_EVIDENCE_FILES
    {
        return Err(invalid());
    }
    let mut subjects = BTreeMap::new();
    for file in &manifest.files {
        if !valid_evidence_path(&file.path) || decode_32(&file.sha256).is_none() {
            return Err(invalid());
        }
        let digest = hash_file(&dir.join(&file.path))?;
        if digest != file.sha256 {
            return fail(ProvenanceErrorCode::DigestMismatch);
        }
        if subjects.insert(file.path.clone(), digest).is_some() {
            return Err(invalid());
        }
    }
    subjects.insert(
        "manifest.json".to_owned(),
        hex(&Sha256::digest(&manifest_bytes)),
    );
    Ok(subjects)
}

/// Accepts only a relative path of normal components below one of the
/// evidence directories.
fn valid_evidence_path(path: &str) -> bool {
    let path = Path::new(path);
    let mut components = path.components();
    let top = components.next();
    path.components().count() >= 2
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
        && top.is_some_and(|top| {
            EVIDENCE_DIRECTORIES
                .iter()
                .any(|directory| top.as_os_str() == *directory)
        })
}

fn hash_file(path: &Path) -> Result<String, ProvenanceError> {
    let mut file = fs::File::open(path)
        .map_err(|_error| ProvenanceError::new(ProvenanceErrorCode::DigestMismatch))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|_error| ProvenanceError::new(ProvenanceErrorCode::Io))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex(&hasher.finalize()))
}

fn decode_32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let pair = value.get(index * 2..index * 2 + 2)?;
        if !pair
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(bytes)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| {
            [
                DIGITS[usize::from(byte >> 4)],
                DIGITS[usize::from(byte & 0x0f)],
            ]
        })
        .map(char::from)
        .collect()
}
