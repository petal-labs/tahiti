use std::{env, sync::Arc, time::Duration};

use tahiti_auth::IdentityBinding;
use tahiti_driver::{CancellationToken, SandboxDriver, SandboxTarget};
use tahiti_driver_k8s::{
    InMemoryRuntimeAuditSink, KubernetesDriverConfig, KubernetesSandboxDriver, RuntimeAuditDecision,
};
use tahiti_protocol::{ProtocolVersion, SandboxSpec, SandboxState};

const NAMESPACE_ENV: &str = "TAHITI_LIVE_NAMESPACE";
const IMAGE_ENV: &str = "TAHITI_LIVE_IMAGE";
const ALLOW_LEGACY_CA_ENV: &str = "TAHITI_LIVE_ALLOW_LEGACY_CA";

/// Verifies that a DER-encoded Kubernetes cluster CA certificate uses the
/// pinned `ECDSA-P384` algorithm (`secp384r1` SPKI and `ecdsa-with-SHA384`
/// signature), rejecting kubeadm's default RSA-2048 and weaker P-256 CAs (#217).
fn verify_cluster_ca_algorithm(ca_der: &[u8]) -> Result<(), String> {
    use x509_parser::{oid_registry, prelude::FromDer as _};

    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(ca_der)
        .map_err(|error| format!("failed to parse cluster CA DER: {error}"))?;
    if cert.signature_algorithm.algorithm != oid_registry::OID_SIG_ECDSA_WITH_SHA384 {
        return Err(format!(
            "cluster CA signature algorithm is {}, expected ecdsa-with-SHA384 ({})",
            cert.signature_algorithm.algorithm,
            oid_registry::OID_SIG_ECDSA_WITH_SHA384
        ));
    }
    let spki = cert.public_key();
    if spki.algorithm.algorithm != oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY {
        return Err(format!(
            "cluster CA SPKI algorithm is {}, expected id-ecPublicKey ({})",
            spki.algorithm.algorithm,
            oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY
        ));
    }
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|params| params.as_oid().ok())
        .ok_or_else(|| "cluster CA SPKI is missing EC curve OID parameter".to_owned())?;
    if curve != oid_registry::OID_NIST_EC_P384 {
        return Err(format!(
            "cluster CA EC curve is {curve}, expected secp384r1 / P-384 ({})",
            oid_registry::OID_NIST_EC_P384
        ));
    }
    Ok(())
}

async fn assert_live_cluster_ca_matches_policy() {
    let kube_config = kube::Config::infer()
        .await
        .expect("Kubernetes client configuration must load");
    let roots = kube_config
        .root_cert
        .as_deref()
        .filter(|certs| !certs.is_empty())
        .expect("Kubernetes client config must expose at least one cluster CA certificate");
    for ca_der in roots {
        verify_cluster_ca_algorithm(ca_der).expect(
            "live cluster CA must use ECDSA-P384 (set TAHITI_LIVE_ALLOW_LEGACY_CA=1 for pre-existing clusters awaiting CA rotation)",
        );
    }
}

#[test]
fn kubeadm_config_pins_ecdsa_p384_encryption_algorithm() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let kubeadm_path = manifest_dir.join("../../deploy/cluster/kubeadm.yaml");
    let contents = std::fs::read_to_string(&kubeadm_path)
        .expect("deploy/cluster/kubeadm.yaml must be readable");
    assert!(
        contents
            .lines()
            .any(|line| line.trim() == "encryptionAlgorithm: ECDSA-P384"),
        "deploy/cluster/kubeadm.yaml must explicitly set `encryptionAlgorithm: ECDSA-P384`"
    );
}

#[test]
fn cluster_ca_verifier_accepts_ecdsa_p384_and_rejects_p256_ed25519_and_rsa_2048() {
    fn self_signed_ca(algorithm: &'static rcgen::SignatureAlgorithm) -> Vec<u8> {
        let key = rcgen::KeyPair::generate_for(algorithm).expect("generate key");
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        params
            .self_signed(&key)
            .expect("self-sign CA")
            .der()
            .to_vec()
    }

    // ECDSA P-384 CA (matching deploy/cluster/kubeadm.yaml) is accepted.
    let p384 = self_signed_ca(&rcgen::PKCS_ECDSA_P384_SHA384);
    assert_eq!(verify_cluster_ca_algorithm(&p384), Ok(()));

    // Weaker ECDSA P-256 and Ed25519 CAs are rejected.
    let p256 = self_signed_ca(&rcgen::PKCS_ECDSA_P256_SHA256);
    assert!(
        verify_cluster_ca_algorithm(&p256).is_err(),
        "ECDSA P-256 cluster CA must be rejected"
    );
    let ed25519 = self_signed_ca(&rcgen::PKCS_ED25519);
    assert!(
        verify_cluster_ca_algorithm(&ed25519).is_err(),
        "Ed25519 cluster CA must be rejected"
    );

    // Kubeadm's implicit default RSA-2048 CA is also rejected (verified via openssl).
    let output = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=legacy-rsa2048-ca",
            "-keyout",
            "/dev/null",
            "-outform",
            "DER",
        ])
        .output()
        .expect("openssl must be available to generate RSA-2048 negative fixture");
    assert!(
        output.status.success(),
        "openssl rsa:2048 generation failed"
    );
    assert!(
        verify_cluster_ca_algorithm(&output.stdout).is_err(),
        "kubeadm default RSA-2048 cluster CA must be rejected"
    );
}

#[tokio::test]
#[ignore = "requires a live Kubernetes cluster configured in KUBECONFIG"]
async fn cluster_ca_uses_pinned_encryption_algorithm() {
    assert_live_cluster_ca_matches_policy().await;
}

#[tokio::test]
#[ignore = "requires an explicit live Kubernetes namespace and image"]
async fn sandbox_reaches_ready_and_is_destroyed() {
    if env::var(ALLOW_LEGACY_CA_ENV).as_deref() != Ok("1") {
        assert_live_cluster_ca_matches_policy().await;
    }
    let namespace = env::var(NAMESPACE_ENV).expect("TAHITI_LIVE_NAMESPACE must be set");
    let image = env::var(IMAGE_ENV).expect("TAHITI_LIVE_IMAGE must be set");
    let config = KubernetesDriverConfig::new(namespace).expect("namespace must be valid");
    let audit = Arc::new(InMemoryRuntimeAuditSink::new());
    let driver = KubernetesSandboxDriver::try_default(&config, audit.clone())
        .await
        .expect("Kubernetes client must load");
    let authorization = IdentityBinding::new(
        "spiffe://tahiti.test/workload/live-smoke",
        "tenant-live",
        "workspace-live",
        "run-issue-9",
    )
    .expect("live identity must be valid");
    let authorization = authorization.context();
    let cancellation = CancellationToken::new();
    let spec = SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: "issue-9-live-smoke".to_owned(),
        image,
        scopes: Vec::new(),
    };
    let target = SandboxTarget::new(spec.version, spec.sandbox_id.clone()).expect("valid target");

    driver
        .destroy(authorization, &target, &cancellation)
        .await
        .expect("pre-test cleanup must succeed");
    let created = driver.create(authorization, &spec, &cancellation).await;
    if let Err(error) = created {
        let _cleanup = driver.destroy(authorization, &target, &cancellation).await;
        panic!("sandbox create failed: {error}");
    }

    let observed = wait_for_terminal(&driver, authorization, &target, &cancellation).await;
    driver
        .destroy(authorization, &target, &cancellation)
        .await
        .expect("post-test cleanup must succeed");
    let observed = observed.expect("sandbox status must succeed");
    assert_eq!(observed, SandboxState::Ready);
    // The runtime identity is observable in audit: the create was admitted
    // only after the cluster's kata-qemu class proved to be Kata.
    let events = audit.events().expect("runtime audit");
    let admitted = events
        .iter()
        .find(|event| event.decision() == RuntimeAuditDecision::Admitted)
        .expect("the create was admitted to a verified runtime");
    assert_eq!(admitted.runtime_class(), "kata-qemu");
    assert_eq!(admitted.observed_handler(), Some("kata-qemu"));
    assert_eq!(admitted.isolation(), "vm");
    assert!(admitted.production());
}

async fn wait_for_terminal(
    driver: &KubernetesSandboxDriver,
    authorization: &tahiti_auth::AuthorizationContext,
    target: &SandboxTarget,
    cancellation: &CancellationToken,
) -> Result<SandboxState, tahiti_driver::DriverError> {
    for _attempt in 0..120 {
        let state = driver
            .status(authorization, target, cancellation)
            .await?
            .state;
        if state != SandboxState::Pending {
            return Ok(state);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Ok(SandboxState::Pending)
}
