//! `OciAttestationSource` against a real Azure Container Registry, with an
//! Entra token exchanged for a pull token.
//!
//! Ignored by default. Run it with `--ignored` and these variables:
//! - `TAHITI_LIVE_OCI_IMAGE`: the digest-pinned image, such as
//!   `tahiti.azurecr.io/sandbox/probe@sha256:<64 hex>`, whose referrers
//!   hold its signed attestations;
//! - `TAHITI_LIVE_OCI_ROOTS`: a PEM bundle of public roots;
//! - `TAHITI_LIVE_OCI_ENTRA_TOKEN_FILE`: an Entra token for `ACR_SCOPE`
//!   whose identity may pull the repository;
//! - `TAHITI_LIVE_OCI_POLICY`: the trust policy for the attestations;
//! - `TAHITI_LIVE_OCI_BLOB_HOSTS`: the comma-separated blob hosts downloads
//!   may redirect to, such as `.blob.core.windows.net`;
//! - `TAHITI_LIVE_OCI_ENVELOPES`: how many DSSE referrers the image holds.
//!
//! It admits the image through `AdmittedSandboxDriver`, checks the fetched
//! envelopes, and checks that a refused identity fails closed.

use std::{sync::Arc, time::Instant};

use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use tahiti_auth::IdentityBinding;
use tahiti_azure::{AzureErrorKind, testing::FixedToken};
use tahiti_driver::{CancellationToken, FakeSandboxDriver, SandboxDriver};
use tahiti_manager::SystemClock;
use tahiti_oci::{OciAttestationSource, OciConfig};
use tahiti_protocol::{ProtocolVersion, SandboxSpec};
use tahiti_supply_chain::{
    AdmissionAuditDecision, AdmissionAuditSink, AdmittedSandboxDriver, ImageAdmission,
    ImageReference, InMemoryAdmissionAuditSink, TrustPolicy,
};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_missing| panic!("{name} is required"))
}

fn run<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

fn start_source(registry: &str, entra: &str) -> OciAttestationSource {
    let roots: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(env("TAHITI_LIVE_OCI_ROOTS"))
            .expect("roots")
            .map(|root| root.expect("root"))
            .collect();
    let hosts = env("TAHITI_LIVE_OCI_BLOB_HOSTS");
    let hosts: Vec<&str> = hosts.split(',').map(str::trim).collect();
    let config = OciConfig::new(
        &format!("https://{registry}"),
        Arc::new(FixedToken::new(entra)),
    )
    .expect("config")
    .with_blob_hosts(&hosts)
    .expect("blob hosts");
    OciAttestationSource::new(config, &roots).expect("source")
}

#[test]
#[ignore = "needs an Azure Container Registry holding signed referrers; see the module documentation"]
fn an_image_is_admitted_from_real_acr_referrers() {
    let image = env("TAHITI_LIVE_OCI_IMAGE");
    let reference = ImageReference::parse(&image).expect("reference");
    let registry = reference
        .repository()
        .split_once('/')
        .expect("registry")
        .0
        .to_owned();
    let entra = std::fs::read_to_string(env("TAHITI_LIVE_OCI_ENTRA_TOKEN_FILE")).expect("token");
    let expected: usize = env("TAHITI_LIVE_OCI_ENVELOPES").parse().expect("count");
    let source = Arc::new(start_source(&registry, entra.trim()));

    let started = Instant::now();
    let envelopes = run(source.fetch(&reference, &CancellationToken::new())).expect("fetched");
    println!(
        "fetched {} envelopes ({} bytes) in {:?}",
        envelopes.len(),
        envelopes.iter().map(Vec::len).sum::<usize>(),
        started.elapsed()
    );
    assert_eq!(envelopes.len(), expected);
    for envelope in &envelopes {
        let parsed: serde_json::Value = serde_json::from_slice(envelope).expect("json envelope");
        assert_eq!(parsed["payloadType"], "application/vnd.in-toto+json");
    }

    let policy =
        TrustPolicy::from_json(&std::fs::read(env("TAHITI_LIVE_OCI_POLICY")).expect("policy file"))
            .expect("policy");
    let audit = Arc::new(InMemoryAdmissionAuditSink::new());
    let sink: Arc<dyn AdmissionAuditSink> = audit.clone();
    let admission = Arc::new(ImageAdmission::new(policy, sink, SystemClock));
    let driver = AdmittedSandboxDriver::new(FakeSandboxDriver::new(), admission, source);
    let authorization = IdentityBinding::new(
        "spiffe://tahiti.test/workload/live",
        "tenant-live",
        "workspace-live",
        "run-live",
    )
    .expect("binding")
    .context()
    .clone();
    let spec = SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: "sandbox-live".to_owned(),
        image: image.clone(),
        scopes: Vec::new(),
    };
    let started = Instant::now();
    run(driver.create(&authorization, &spec, &CancellationToken::new())).expect("admitted");
    let event = audit.events().expect("audit").remove(0);
    println!(
        "admitted in {:?}: signers {:?}, policy revision {}",
        started.elapsed(),
        event.signers(),
        event.policy_revision()
    );
    assert_eq!(event.decision(), AdmissionAuditDecision::Admitted);

    let refused = start_source(&registry, "not-an-entra-token");
    let error = run(refused.fetch(&reference, &CancellationToken::new())).expect_err("refused");
    println!("refused identity: {:?}", error.kind());
    assert_eq!(error.kind(), AzureErrorKind::Unauthenticated);
}
