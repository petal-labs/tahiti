//! Signs and verifies Tahiti's CI supply-chain evidence provenance.
//!
//! ```text
//! tahiti-provenance generate-key <key-id> <private-key-file>
//! tahiti-provenance sign <evidence-dir> <trust.json> <out.dsse.json>
//! tahiti-provenance verify <evidence-dir> <trust.json> <provenance.dsse.json>
//! tahiti-provenance release-policy <release-key.json> <registry> <revision> <out.json> [<image@digest>=<vulnerability>@<YYYY-MM-DD>]...
//! tahiti-provenance attest-image <image@digest> <commit> <sbom.cdx.json> <trivy.json> <scanned-at> <release-key.json> <policy.json> <out-dir>
//! tahiti-provenance admit-image <image@digest> <policy.json> <envelope>...
//! ```
//!
//! `sign` reads the Ed25519 seed from `TAHITI_PROVENANCE_SIGNING_KEY` and the
//! build from the GitHub Actions environment. `attest-image` reads the
//! release seed from the owner-only file named by
//! `TAHITI_RELEASE_SIGNING_KEY_FILE`. No seed is ever printed.

use std::{env, fs, io::Write, path::Path, process::ExitCode, sync::Arc};

use tahiti_manager::{Clock as _, SystemClock};
use tahiti_supply_chain::{
    AdmissionAuditSink, BuildContext, ImageAdmission, InMemoryAdmissionAuditSink,
    PROVENANCE_TRUST_VERSION, ProvenanceKey, ProvenanceTrust, ReleaseImage, ReleaseWaiver,
    TrustPolicy, release_trust_policy, sign_evidence, sign_release_attestations, verify_evidence,
};
use zeroize::Zeroizing;

const KEY_ENV: &str = "TAHITI_PROVENANCE_SIGNING_KEY";
const RELEASE_KEY_FILE_ENV: &str = "TAHITI_RELEASE_SIGNING_KEY_FILE";
const MAX_INPUT_BYTES: u64 = 64 * 1_048_576;

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let result = match arguments.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["generate-key", key_id, out] => generate_key(key_id, Path::new(out)),
        ["sign", dir, trust, out] => sign(Path::new(dir), Path::new(trust), Path::new(out)),
        ["verify", dir, trust, envelope] => verify(Path::new(dir), Path::new(trust), Path::new(envelope)),
        ["release-policy", trust, registry, revision, out, waivers @ ..] => {
            release_policy(Path::new(trust), registry, revision, Path::new(out), waivers)
        }
        ["attest-image", image, commit, sbom, scan, scanned_at, trust, policy, out] => attest_image(
            image,
            commit,
            [Path::new(sbom), Path::new(scan)],
            scanned_at,
            [Path::new(trust), Path::new(policy)],
            Path::new(out),
        ),
        ["admit-image", image, policy, envelopes @ ..] if !envelopes.is_empty() => {
            admit_image(image, Path::new(policy), envelopes)
        }
        _ => Err("usage: tahiti-provenance generate-key <key-id> <private-key-file> | sign <evidence-dir> <trust.json> <out> | verify <evidence-dir> <trust.json> <provenance> | release-policy <release-key.json> <registry> <revision> <out.json> [<waiver>...] | attest-image <image@digest> <commit> <sbom> <trivy-report> <scanned-at> <release-key.json> <policy.json> <out-dir> | admit-image <image@digest> <policy.json> <envelope>...".to_owned()),
    };
    match result {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("tahiti-provenance: {message}");
            ExitCode::FAILURE
        }
    }
}

fn read_trust(path: &Path) -> Result<ProvenanceTrust, String> {
    let document = fs::read(path).map_err(|_error| "cannot read the trust document".to_owned())?;
    ProvenanceTrust::from_json(&document).map_err(|error| error.to_string())
}

/// Writes a new seed to `out` (mode 0600, never overwriting) and prints the
/// trust document to commit. The seed itself is never printed.
fn generate_key(key_id: &str, out: &Path) -> Result<String, String> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom(&mut seed)?;
    let hex = Zeroizing::new(seed.iter().fold(String::new(), |mut hex, byte| {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
        hex
    }));
    let key = ProvenanceKey::from_seed_hex(key_id, &hex).map_err(|error| error.to_string())?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(out).map_err(|_error| {
        "cannot create the private key file; it must not already exist".to_owned()
    })?;
    file.write_all(hex.as_bytes())
        .map_err(|_error| "cannot write the private key file".to_owned())?;
    let trust = serde_json::json!({
        "version": PROVENANCE_TRUST_VERSION,
        "key_id": key_id,
        "public_key": key.public_key_hex(),
        "builder_id": "https://github.com/<owner>/<repository>/.github/workflows/ci.yml@refs/heads/main",
    });
    serde_json::to_string_pretty(&trust).map_err(|error| error.to_string())
}

fn getrandom(buffer: &mut [u8; 32]) -> Result<(), String> {
    let mut urandom =
        fs::File::open("/dev/urandom").map_err(|_error| "no system randomness".to_owned())?;
    std::io::Read::read_exact(&mut urandom, buffer)
        .map_err(|_error| "no system randomness".to_owned())
}

fn sign(dir: &Path, trust_path: &Path, out: &Path) -> Result<String, String> {
    let trust = read_trust(trust_path)?;
    let seed = Zeroizing::new(env::var(KEY_ENV).map_err(|_error| format!("{KEY_ENV} is not set"))?);
    let key = ProvenanceKey::from_seed_hex("tahiti-ci-provenance", &seed)
        .map_err(|error| error.to_string())?;
    if !key.matches(&trust) {
        return Err(format!("{KEY_ENV} is not the key the trust document names"));
    }
    let variable = |name: &str| env::var(name).map_err(|_error| format!("{name} is not set"));
    let run_id = variable("GITHUB_RUN_ID")?
        .parse::<u64>()
        .map_err(|_error| "GITHUB_RUN_ID is not a run number".to_owned())?;
    let context = BuildContext::new(
        &variable("GITHUB_REPOSITORY")?,
        &variable("GITHUB_SHA")?,
        &variable("GITHUB_REF")?,
        run_id,
    )
    .map_err(|error| error.to_string())?;
    let envelope = sign_evidence(dir, &context, &key).map_err(|error| error.to_string())?;
    // The signer verifies its own output before anything is retained.
    verify_evidence(dir, &envelope, &trust).map_err(|error| error.to_string())?;
    fs::write(out, envelope).map_err(|_error| "cannot write the provenance".to_owned())?;
    Ok(format!(
        "signed provenance for {} written",
        context_summary(dir)
    ))
}

fn verify(dir: &Path, trust_path: &Path, envelope_path: &Path) -> Result<String, String> {
    let trust = read_trust(trust_path)?;
    let envelope =
        fs::read(envelope_path).map_err(|_error| "cannot read the provenance".to_owned())?;
    let verified = verify_evidence(dir, &envelope, &trust).map_err(|error| error.to_string())?;
    Ok(format!(
        "verified provenance: {} subjects from commit {} ({})",
        verified.subjects(),
        verified.commit(),
        verified.invocation()
    ))
}

fn context_summary(dir: &Path) -> String {
    dir.file_name().map_or_else(
        || "evidence".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    )
}

/// Reads an input file, refusing anything larger than the signer accepts.
fn read_bounded(path: &Path, what: &str) -> Result<Vec<u8>, String> {
    let metadata = fs::metadata(path).map_err(|_error| format!("cannot read the {what}"))?;
    if !metadata.is_file() || metadata.len() > MAX_INPUT_BYTES {
        return Err(format!("the {what} is not a file within the size limit"));
    }
    fs::read(path).map_err(|_error| format!("cannot read the {what}"))
}

fn release_policy(
    trust: &Path,
    registry: &str,
    revision: &str,
    out: &Path,
    waivers: &[&str],
) -> Result<String, String> {
    let trust = read_trust(trust)?;
    let revision = revision
        .parse::<u64>()
        .map_err(|_error| "the revision is not a number".to_owned())?;
    let now = SystemClock
        .now_unix_ms()
        .map_err(|_error| "no trusted clock".to_owned())?;
    let waivers = waivers
        .iter()
        .map(|spec| {
            ReleaseWaiver::parse(spec, registry, now).map_err(|_error| {
                format!(
                    "invalid waiver {spec}: it names a release image by digest, a \
                     vulnerability, and a date at most 90 days away"
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let document = release_trust_policy(&trust, registry, revision, &waivers)
        .map_err(|error| error.to_string())?;
    write_new(out, &document, "policy")?;
    Ok(format!(
        "release trust policy revision {revision} written, with {} waiver(s)",
        waivers.len()
    ))
}

/// Reads the release seed from an owner-only file, so it never appears in
/// the environment, the command line, or the process list.
fn release_key(trust: &ProvenanceTrust) -> Result<ProvenanceKey, String> {
    let path = env::var(RELEASE_KEY_FILE_ENV)
        .map_err(|_error| format!("{RELEASE_KEY_FILE_ENV} is not set"))?;
    let metadata =
        fs::metadata(&path).map_err(|_error| "cannot read the release key file".to_owned())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("the release key file must be readable only by its owner".to_owned());
        }
    }
    if !metadata.is_file() || metadata.len() > 128 {
        return Err("the release key file is not a key".to_owned());
    }
    let seed = Zeroizing::new(
        fs::read_to_string(&path)
            .map_err(|_error| "cannot read the release key file".to_owned())?,
    );
    let key =
        ProvenanceKey::from_seed_hex("tahiti-release", &seed).map_err(|error| error.to_string())?;
    if !key.matches(trust) {
        return Err("the release key file is not the key the trust document names".to_owned());
    }
    Ok(key)
}

/// Signs the release image's attestations, then admits them under the
/// release policy before writing anything, so nothing unadmittable is ever
/// attached.
fn attest_image(
    image: &str,
    commit: &str,
    [sbom, scan]: [&Path; 2],
    scanned_at: &str,
    [trust_path, policy_path]: [&Path; 2],
    out: &Path,
) -> Result<String, String> {
    let trust = read_trust(trust_path)?;
    let policy = read_bounded(policy_path, "trust policy")?;
    let key = release_key(&trust)?;
    let release = ReleaseImage::new(image, commit).map_err(|error| error.to_string())?;
    let attestations = sign_release_attestations(
        &release,
        &read_bounded(sbom, "SBOM")?,
        &read_bounded(scan, "scan report")?,
        scanned_at,
        &key,
    )
    .map_err(|error| error.to_string())?;
    admit(
        image,
        &policy,
        &[
            attestations.provenance().to_vec(),
            attestations.sbom().to_vec(),
            attestations.scan().to_vec(),
        ],
    )?;
    fs::create_dir_all(out).map_err(|_error| "cannot create the output directory".to_owned())?;
    write_new(
        &out.join("provenance.dsse.json"),
        attestations.provenance(),
        "provenance",
    )?;
    write_new(
        &out.join("sbom.dsse.json"),
        attestations.sbom(),
        "SBOM attestation",
    )?;
    write_new(
        &out.join("scan.dsse.json"),
        attestations.scan(),
        "scan attestation",
    )?;
    Ok(format!(
        "signed and admitted attestations for {image} written"
    ))
}

fn admit_image(image: &str, policy_path: &Path, envelopes: &[&str]) -> Result<String, String> {
    let policy = read_bounded(policy_path, "trust policy")?;
    let mut attestations = Vec::with_capacity(envelopes.len());
    for envelope in envelopes {
        attestations.push(read_bounded(Path::new(envelope), "attestation")?);
    }
    admit(image, &policy, &attestations)
}

fn admit(image: &str, policy: &[u8], attestations: &[Vec<u8>]) -> Result<String, String> {
    let policy = TrustPolicy::from_json(policy).map_err(|error| error.to_string())?;
    let audit: Arc<dyn AdmissionAuditSink> = Arc::new(InMemoryAdmissionAuditSink::new());
    let admitted = ImageAdmission::new(policy, audit, SystemClock)
        .admit(image, attestations)
        .map_err(|error| format!("admission refused the image: {:?}", error.code()))?;
    Ok(format!(
        "admitted {image} under policy revision {}, signed by {}",
        admitted.policy_revision(),
        admitted.signers().join(", ")
    ))
}

fn write_new(path: &Path, contents: &[u8], what: &str) -> Result<(), String> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_error| format!("cannot create the {what} file; it must not already exist"))?;
    file.write_all(contents)
        .map_err(|_error| format!("cannot write the {what} file"))
}
