//! `OciAttestationSource` against an in-process registry with ACR's token
//! endpoints, over TLS, running the same admission contract as the memory
//! source in `tahiti-supply-chain`.

#[path = "../../tahiti-supply-chain/tests/support/mod.rs"]
mod support;

use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::Response;
use http_body_util::Full;

use support::*;
use tahiti_auth::{AuthorizationContext, IdentityBinding};
use tahiti_azure::{
    AzureError, AzureErrorKind,
    testing::{FailingToken, FixedToken, Server},
};
use tahiti_driver::{CancellationToken, DriverErrorCode, FakeSandboxDriver, SandboxDriver};
use tahiti_oci::{
    DSSE_ARTIFACT_TYPE, MAX_BLOB_HOSTS, MAX_OCI_DEADLINE, MAX_OCI_TIMEOUT, OciAttestationSource,
    OciConfig,
    testing::{FakeRegistry, RegistryFault, Route, STORAGE_HOST},
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec, SandboxState};
use tahiti_supply_chain::{
    AdmissionAuditDecision, AdmissionErrorCode, AdmittedSandboxDriver, ImageReference,
    MAX_ATTESTATION_BYTES, MAX_ATTESTATIONS,
};

const ENTRA: &str = "entra-token-do-not-leak";
const HOST: &str = "registry.tahiti.test";
const PATH: &str = "workloads/agent";

fn run<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

fn registry() -> FakeRegistry {
    FakeRegistry::start(HOST, ENTRA)
}

fn config(registry: &FakeRegistry) -> OciConfig {
    OciConfig::new(&format!("https://{HOST}"), Arc::new(FixedToken::new(ENTRA)))
        .expect("config")
        .with_resolution(HOST, registry.address())
        .with_resolution(STORAGE_HOST, registry.storage_address())
        .with_blob_hosts(&[STORAGE_HOST])
        .expect("blob hosts")
        .with_timeout(Duration::from_secs(2))
        .expect("timeout")
}

fn source_with(registry: &FakeRegistry, config: OciConfig) -> OciAttestationSource {
    OciAttestationSource::new(config, &registry.roots()).expect("source")
}

fn source(registry: &FakeRegistry) -> OciAttestationSource {
    source_with(registry, config(registry))
}

fn reference() -> ImageReference {
    ImageReference::parse(&image()).expect("reference")
}

fn attach_all(registry: &FakeRegistry, digest: &str) {
    for envelope in attestations(digest) {
        registry.attach(PATH, digest, &envelope);
    }
}

fn fetch(source: &OciAttestationSource) -> Result<Vec<Vec<u8>>, AzureError> {
    run(source.fetch(&reference(), &CancellationToken::new()))
}

fn kind(source: &OciAttestationSource) -> AzureErrorKind {
    fetch(source).expect_err("fails closed").kind()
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

fn spec() -> SandboxSpec {
    SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: "sandbox-1".to_owned(),
        image: image(),
        scopes: Vec::new(),
    }
}

#[test]
fn an_approved_image_is_admitted_through_its_oci_referrers() {
    let registry = registry();
    attach_all(&registry, DIGEST);
    attach_all(&registry, OTHER_DIGEST);
    let fixture = fixture();
    let driver = AdmittedSandboxDriver::new(
        FakeSandboxDriver::new(),
        fixture.admission.clone(),
        Arc::new(source(&registry)),
    );
    let created = run(driver.create(&authorization(), &spec(), &CancellationToken::new()))
        .expect("an approved signed digest starts");
    assert_eq!(created.state, SandboxState::Pending);
    let events = fixture.audit.events().expect("audit");
    assert_eq!(events[0].decision(), AdmissionAuditDecision::Admitted);
    assert_eq!(events[0].signers(), [TRUSTED]);

    // The envelopes come back byte for byte, only this digest's.
    let mut fetched = fetch(&source(&registry)).expect("fetched");
    let mut expected = attestations(DIGEST);
    fetched.sort();
    expected.sort();
    assert_eq!(fetched, expected);

    // The Entra token goes only to the exchange, and the pull token, scoped
    // to the one repository, only to the registry API.
    let requests = registry.requests();
    for request in &requests {
        let in_form = request.form.contains(ENTRA);
        assert_eq!(
            in_form,
            request.route == Some(Route::Exchange),
            "{request:?}"
        );
        assert!(
            !request
                .authorization
                .as_deref()
                .unwrap_or("")
                .contains(ENTRA),
            "{request:?}"
        );
    }
    assert!(
        requests
            .iter()
            .filter(|request| request.route == Some(Route::Token))
            .all(|request| request
                .form
                .contains("scope=repository%3Aworkloads%2Fagent%3Apull"))
    );
    assert!(
        requests
            .iter()
            .all(|request| request.route != Some(Route::Storage))
    );
    let referrers = requests
        .iter()
        .find(|request| request.route == Some(Route::Referrers))
        .expect("referrers");
    assert_eq!(
        referrers.target,
        format!(
            "/v2/{PATH}/referrers/{DIGEST}?artifactType=application%2Fvnd.dsse.envelope.v1%2Bjson"
        )
    );
}

#[test]
fn a_rejected_image_from_its_referrers_never_reaches_the_driver() {
    let cases: [(&str, Vec<Vec<u8>>, AdmissionErrorCode); 3] = [
        ("no referrers", Vec::new(), AdmissionErrorCode::Unsigned),
        (
            "an untrusted signer",
            attestations(DIGEST)
                .iter()
                .map(|_envelope| envelope(9, TRUSTED, &provenance(DIGEST, BUILDER)))
                .collect(),
            AdmissionErrorCode::Unsigned,
        ),
        (
            "a critical finding",
            vec![
                envelope(1, TRUSTED, &provenance(DIGEST, BUILDER)),
                envelope(1, TRUSTED, &sbom(DIGEST)),
                envelope(
                    1,
                    TRUSTED,
                    &scan(DIGEST, SCANNED, &[("CVE-2026-9999", "CRITICAL")]),
                ),
            ],
            AdmissionErrorCode::CriticalVulnerability,
        ),
    ];
    for (case, envelopes, reason) in cases {
        let registry = registry();
        for envelope in &envelopes {
            registry.attach(PATH, DIGEST, envelope);
        }
        let fixture = fixture();
        let driver = AdmittedSandboxDriver::new(
            FakeSandboxDriver::new(),
            fixture.admission.clone(),
            Arc::new(source(&registry)),
        );
        let error = run(driver.create(&authorization(), &spec(), &CancellationToken::new()))
            .expect_err(case);
        assert_eq!(error.code(), DriverErrorCode::ImageRejected, "{case}");
        assert_eq!(
            fixture.audit.events().expect("audit")[0].reason(),
            Some(reason),
            "{case}"
        );
    }
}

#[test]
fn other_referrer_types_are_skipped_and_other_registries_refused() {
    let registry = registry();
    attach_all(&registry, DIGEST);
    let notation = registry.attach_artifact(
        PATH,
        DIGEST,
        DIGEST,
        "application/vnd.cncf.notary.signature",
        "application/jose+json",
        b"{\"not\":\"dsse\"}",
    );
    let fetched = fetch(&source(&registry)).expect("fetched");
    assert_eq!(fetched.len(), 3);
    assert!(
        registry
            .requests()
            .iter()
            .all(|request| !request.target.contains(&notation)),
        "a referrer of another type is never downloaded"
    );

    let foreign =
        ImageReference::parse(&format!("other.azurecr.io/{PATH}@{DIGEST}")).expect("reference");
    let before = registry.requests().len();
    let error = run(source(&registry).fetch(&foreign, &CancellationToken::new()))
        .expect_err("another registry");
    assert_eq!(error.kind(), AzureErrorKind::Configuration);
    assert_eq!(registry.requests().len(), before, "nothing was sent");
}

#[test]
fn blob_redirects_reach_only_allowed_hosts_and_never_carry_the_credential() {
    let registry = registry();
    attach_all(&registry, DIGEST);
    registry.redirect_blobs(true);
    assert_eq!(fetch(&source(&registry)).expect("redirected").len(), 3);
    let downloads: Vec<_> = registry
        .requests()
        .into_iter()
        .filter(|request| request.route == Some(Route::Storage))
        .collect();
    assert_eq!(downloads.len(), 3);
    for download in &downloads {
        assert_eq!(download.authorization, None, "{download:?}");
        assert!(download.target.contains("&sig=signed"), "{download:?}");
    }

    // Each refused target would have served the blob: an allowed host
    // over plain HTTP or with credentials, or hosts that only resemble an
    // allowed one, each a real server that counts what reaches it.
    let lookalikes: Vec<(&str, Server, Arc<AtomicUsize>)> = [
        "attacker.test",
        "xstorage.test",
        "storage.test.attacker.test",
    ]
    .into_iter()
    .map(|host| {
        let reached = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reached);
        let server = Server::start_as(host, move |_request| {
            counter.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Response::new(Full::new(Bytes::new())) })
        });
        (host, server, reached)
    })
    .collect();
    let mut probing = config(&registry);
    let mut roots = registry.roots();
    for (host, server, _reached) in &lookalikes {
        probing = probing.with_resolution(host, server.address());
        roots.push(server.root());
    }
    let probing = OciAttestationSource::new(probing, &roots).expect("source");
    let port = registry.storage_address().port();
    let mut locations = vec![
        format!("http://{STORAGE_HOST}:{port}/blobs/{{digest}}?sig=signed"),
        format!("https://user@{STORAGE_HOST}:{port}/blobs/{{digest}}?sig=signed"),
        "/relative/blob".to_owned(),
    ];
    for (host, server, _reached) in &lookalikes {
        locations.push(format!(
            "https://{host}:{}/blobs/{{digest}}",
            server.address().port()
        ));
    }
    let downloads = registry.count(Route::Storage);
    for location in locations {
        registry.fail(RegistryFault::Redirect(location.clone()));
        assert_eq!(
            fetch(&probing).expect_err("refused").kind(),
            AzureErrorKind::Unavailable,
            "{location}"
        );
    }
    assert_eq!(
        registry.count(Route::Storage),
        downloads,
        "nothing reached the store"
    );
    for (host, _server, reached) in &lookalikes {
        assert_eq!(reached.load(Ordering::SeqCst), 0, "{host} was reached");
    }
    registry.recover();

    let unallowed = config(&registry).with_blob_hosts(&[]).expect("no hosts");
    assert_eq!(
        kind(&source_with(&registry, unallowed)),
        AzureErrorKind::Unavailable
    );
    let suffix = config(&registry).with_blob_hosts(&[".test"]);
    assert!(suffix.is_err(), "a one-label suffix is refused");
}

#[test]
fn tampered_or_misfiled_content_fails_the_whole_fetch() {
    let registry = registry();
    attach_all(&registry, DIGEST);
    for fault in [RegistryFault::TamperedBlob, RegistryFault::TamperedManifest] {
        registry.fail(fault.clone());
        assert_eq!(
            kind(&source(&registry)),
            AzureErrorKind::Malformed,
            "{fault:?}"
        );
    }
    registry.recover();
    registry.redirect_blobs(true);
    registry.fail(RegistryFault::TamperedBlob);
    assert_eq!(kind(&source(&registry)), AzureErrorKind::Malformed);
    registry.recover();
    registry.redirect_blobs(false);

    // Listed under this digest, but the manifest names another subject.
    let _misfiled = registry.attach_artifact(
        PATH,
        DIGEST,
        OTHER_DIGEST,
        DSSE_ARTIFACT_TYPE,
        DSSE_ARTIFACT_TYPE,
        &envelope(1, TRUSTED, &sbom(OTHER_DIGEST)),
    );
    assert_eq!(kind(&source(&registry)), AzureErrorKind::Malformed);

    let wrong_layer = FakeRegistry::start(HOST, ENTRA);
    let _wrong_layer = wrong_layer.attach_artifact(
        PATH,
        DIGEST,
        DIGEST,
        DSSE_ARTIFACT_TYPE,
        "application/vnd.in-toto+json",
        &envelope(1, TRUSTED, &sbom(DIGEST)),
    );
    assert_eq!(kind(&source(&wrong_layer)), AzureErrorKind::Malformed);
}

#[test]
fn malformed_oversized_and_paged_answers_fail_closed() {
    let registry = registry();
    attach_all(&registry, DIGEST);
    let cases = [
        (RegistryFault::Body(Route::Referrers, b"not json".to_vec()), AzureErrorKind::Malformed),
        (
            RegistryFault::Body(
                Route::Referrers,
                br#"{"schemaVersion":1,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#
                    .to_vec(),
            ),
            AzureErrorKind::Malformed,
        ),
        (
            RegistryFault::Body(
                Route::Referrers,
                format!(
                    r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","artifactType":"{DSSE_ARTIFACT_TYPE}","digest":"sha256:ABC","size":10}}]}}"#
                )
                .into_bytes(),
            ),
            AzureErrorKind::Malformed,
        ),
        (
            RegistryFault::Body(Route::Referrers, vec![b' '; 1_048_577]),
            AzureErrorKind::TooLarge,
        ),
        (RegistryFault::Paged, AzureErrorKind::TooLarge),
        (RegistryFault::Body(Route::Exchange, b"{}".to_vec()), AzureErrorKind::Malformed),
        (
            RegistryFault::Body(Route::Token, br#"{"access_token":"bad token"}"#.to_vec()),
            AzureErrorKind::Malformed,
        ),
    ];
    for (fault, expected) in cases {
        registry.fail(fault.clone());
        assert_eq!(kind(&source(&registry)), expected, "{fault:?}");
    }
    registry.recover();

    let crowded = FakeRegistry::start(HOST, ENTRA);
    for index in 0..=MAX_ATTESTATIONS {
        crowded.attach(PATH, DIGEST, format!("{{\"envelope\":{index}}}").as_bytes());
    }
    assert_eq!(kind(&source(&crowded)), AzureErrorKind::TooLarge);
    assert_eq!(
        crowded.count(Route::Manifest),
        0,
        "nothing past the referrers"
    );

    let oversized = FakeRegistry::start(HOST, ENTRA);
    oversized.attach(PATH, DIGEST, &vec![b'x'; MAX_ATTESTATION_BYTES + 1]);
    assert_eq!(kind(&source(&oversized)), AzureErrorKind::TooLarge);
    assert_eq!(
        oversized.count(Route::Blob),
        0,
        "an oversized layer is never downloaded"
    );
}

#[test]
fn refused_identities_fail_closed_and_a_refused_pull_token_is_replaced() {
    let registry = registry();
    attach_all(&registry, DIGEST);

    let wrong = OciConfig::new(
        &format!("https://{HOST}"),
        Arc::new(FixedToken::new("another-identity")),
    )
    .expect("config")
    .with_resolution(HOST, registry.address());
    assert_eq!(
        kind(&source_with(&registry, wrong)),
        AzureErrorKind::Unauthenticated
    );
    let no_identity = OciConfig::new(
        &format!("https://{HOST}"),
        Arc::new(FailingToken(AzureError::of(
            AzureErrorKind::Unauthenticated,
        ))),
    )
    .expect("config")
    .with_resolution(HOST, registry.address());
    let before = registry.requests().len();
    assert_eq!(
        kind(&source_with(&registry, no_identity)),
        AzureErrorKind::Unauthenticated
    );
    assert_eq!(
        registry.requests().len(),
        before,
        "nothing sent without an identity"
    );

    // One source reuses its pull token.
    let source = source(&registry);
    let exchanges = registry.count(Route::Exchange);
    fetch(&source).expect("first");
    fetch(&source).expect("second");
    assert_eq!(registry.count(Route::Exchange), exchanges + 1);

    // A refused pull token is forgotten, and the next fetch replaces it.
    registry.fail(RegistryFault::Status(Route::Referrers, 401));
    assert_eq!(kind(&source), AzureErrorKind::Unauthenticated);
    registry.recover();
    fetch(&source).expect("a new token");
    assert_eq!(registry.count(Route::Exchange), exchanges + 2);

    for route in [Route::Exchange, Route::Token] {
        registry.fail(RegistryFault::Status(route, 401));
        assert_eq!(
            kind(&self::source(&registry)),
            AzureErrorKind::Unauthenticated,
            "{route:?}"
        );
    }
}

#[test]
fn an_unavailable_or_stalled_registry_fails_closed_within_its_deadline() {
    let registry = registry();
    attach_all(&registry, DIGEST);
    for (route, code) in [
        (Route::Referrers, 503),
        (Route::Referrers, 404),
        (Route::Manifest, 500),
        (Route::Blob, 429),
        (Route::Exchange, 503),
    ] {
        registry.fail(RegistryFault::Status(route, code));
        assert_eq!(
            kind(&source(&registry)),
            AzureErrorKind::Unavailable,
            "{route:?} {code}"
        );
    }
    registry.redirect_blobs(true);
    registry.fail(RegistryFault::Status(Route::Storage, 403));
    assert_eq!(kind(&source(&registry)), AzureErrorKind::Unavailable);
    registry.redirect_blobs(false);

    let quick = config(&registry)
        .with_timeout(Duration::from_millis(200))
        .expect("timeout");
    registry.fail(RegistryFault::Stall(Route::Blob));
    assert_eq!(
        kind(&source_with(&registry, quick)),
        AzureErrorKind::Timeout
    );
    let bounded = config(&registry)
        .with_deadline(Duration::from_millis(300))
        .expect("deadline");
    registry.fail(RegistryFault::Stall(Route::Exchange));
    let started = std::time::Instant::now();
    assert_eq!(
        kind(&source_with(&registry, bounded)),
        AzureErrorKind::Timeout
    );
    assert!(started.elapsed() < Duration::from_secs(2));

    // Through the driver, an outage is audited and nothing starts.
    let fixture = fixture();
    let driver = AdmittedSandboxDriver::new(
        FakeSandboxDriver::new(),
        fixture.admission.clone(),
        Arc::new(source(&registry)),
    );
    registry.fail(RegistryFault::Status(Route::Referrers, 503));
    let error = run(driver.create(&authorization(), &spec(), &CancellationToken::new()))
        .expect_err("unavailable");
    assert_eq!(error.code(), DriverErrorCode::ImageRejected);
    assert_eq!(
        fixture.audit.events().expect("audit")[0].reason(),
        Some(AdmissionErrorCode::AttestationsUnavailable)
    );
    registry.recover();
    run(driver.create(&authorization(), &spec(), &CancellationToken::new()))
        .expect("admitted after recovery");
}

#[test]
fn a_cancelled_fetch_sends_nothing() {
    let registry = registry();
    attach_all(&registry, DIGEST);
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let error = run(source(&registry).fetch(&reference(), &cancellation)).expect_err("cancelled");
    assert_eq!(error.kind(), AzureErrorKind::Interrupted);
    assert!(registry.requests().is_empty());
}

#[test]
fn unsafe_configuration_is_refused() {
    let entra = || Arc::new(FixedToken::new(ENTRA));
    for registry in [
        "http://registry.tahiti.test",
        "https://registry.tahiti.test/v2",
        "https://registry.tahiti.test/?x=1",
        "https://user@registry.tahiti.test",
        "https://Registry.Tahiti.test",
        "registry.tahiti.test",
    ] {
        assert!(OciConfig::new(registry, entra()).is_err(), "{registry}");
    }
    let base = || OciConfig::new("https://tahiti.azurecr.io", entra()).expect("config");
    let too_many: Vec<String> = (0..=MAX_BLOB_HOSTS)
        .map(|index| format!("h{index}.test"))
        .collect();
    let too_many: Vec<&str> = too_many.iter().map(String::as_str).collect();
    for hosts in [
        &[".com"][..],
        &["Blob.core.windows.net"],
        &["a.test", "a.test"],
        &["*.blob.core.windows.net"],
        &["https://blob.core.windows.net"],
        &too_many,
    ] {
        assert!(base().with_blob_hosts(hosts).is_err(), "{hosts:?}");
    }
    assert!(
        base()
            .with_blob_hosts(&[".blob.core.windows.net", "x.data.azurecr.io"])
            .is_ok()
    );
    for duration in [Duration::ZERO, MAX_OCI_TIMEOUT + Duration::from_millis(1)] {
        assert!(base().with_timeout(duration).is_err());
    }
    for duration in [Duration::ZERO, MAX_OCI_DEADLINE + Duration::from_millis(1)] {
        assert!(base().with_deadline(duration).is_err());
    }
    assert_eq!(
        OciAttestationSource::new(base(), &[])
            .expect_err("no roots")
            .kind(),
        AzureErrorKind::Configuration
    );
}

#[test]
fn no_credential_appears_in_debug_output_or_errors() {
    let registry = registry();
    attach_all(&registry, DIGEST);
    let source = source(&registry);
    fetch(&source).expect("fetched");
    let debug = format!("{source:?} {:?}", config(&registry));
    assert!(debug.contains(HOST));
    for secret in [ENTRA, "refresh-", "pull-"] {
        assert!(!debug.contains(secret), "{secret} in {debug}");
    }
    registry.fail(RegistryFault::Status(Route::Referrers, 401));
    let error = fetch(&source).expect_err("refused");
    assert_eq!(error.to_string(), "azure service refused the credential");
}
