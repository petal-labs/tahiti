//! Signs and verifies Tahiti's CI supply-chain evidence provenance.
//!
//! ```text
//! tahiti-provenance generate-key <key-id> <private-key-file>
//! tahiti-provenance sign <evidence-dir> <trust.json> <out.dsse.json>
//! tahiti-provenance verify <evidence-dir> <trust.json> <provenance.dsse.json>
//! ```
//!
//! `sign` reads the Ed25519 seed from `TAHITI_PROVENANCE_SIGNING_KEY` and the
//! build from the GitHub Actions environment. The seed is never printed.

use std::{env, fs, io::Write, path::Path, process::ExitCode};

use tahiti_supply_chain::{
    BuildContext, PROVENANCE_TRUST_VERSION, ProvenanceKey, ProvenanceTrust, sign_evidence,
    verify_evidence,
};
use zeroize::Zeroizing;

const KEY_ENV: &str = "TAHITI_PROVENANCE_SIGNING_KEY";

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let result = match arguments.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["generate-key", key_id, out] => generate_key(key_id, Path::new(out)),
        ["sign", dir, trust, out] => sign(Path::new(dir), Path::new(trust), Path::new(out)),
        ["verify", dir, trust, envelope] => verify(Path::new(dir), Path::new(trust), Path::new(envelope)),
        _ => Err("usage: tahiti-provenance generate-key <key-id> <private-key-file> | sign <evidence-dir> <trust.json> <out> | verify <evidence-dir> <trust.json> <provenance>".to_owned()),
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
