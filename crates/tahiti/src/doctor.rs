//! `tahiti doctor --config <path>`: fail-closed preflight diagnostics (#204).
//!
//! Validates local configuration, TLS 1.3 mTLS material, identity/operator
//! separation, digest-pinned `allowed_images`, audit stream writability,
//! reference key, state lock availability, egress roots, and (unless
//! `--offline`) live Kubernetes Kata `RuntimeClass`, namespace Pod Security,
//! deny-all `NetworkPolicy`, and node `nftables` attestation.

use std::{fmt, io::Read as _, path::Path, sync::Arc};

use k8s_openapi::api::core::v1::{Namespace, Node};
use kube::{Api, Client, api::ListParams};
use serde::Serialize;
use tahiti_driver_k8s::{KubernetesDriverConfig, KubernetesSandboxDriver};
use tahiti_egress::{ResolvingPolicy, SystemResolver};
use tahiti_guest_channel::Pseudonymizer;
use tahiti_manager::FileStateStore;

use crate::{
    FileRuntimeAuditSink, ServiceConfig, audit::probe, identity::IdentityPolicy,
    operator::OperatorPolicy, server,
};

const MAX_REFERENCE_KEY_BYTES: u64 = 4_096;

/// Outcome of one preflight check.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorStatus {
    Pass,
    Warn,
    Fail,
}

/// One diagnostic finding. Messages are redacted and actionable.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DoctorCheck {
    pub name: &'static str,
    pub status: DoctorStatus,
    pub detail: String,
}

/// Aggregated result of `tahiti doctor`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DoctorReport {
    pub passed: bool,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    fn from_checks(checks: Vec<DoctorCheck>) -> Self {
        let passed = checks
            .iter()
            .all(|check| check.status != DoctorStatus::Fail);
        Self { passed, checks }
    }
}

impl fmt::Display for DoctorReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for check in &self.checks {
            let label = match check.status {
                DoctorStatus::Pass => "PASS",
                DoctorStatus::Warn => "WARN",
                DoctorStatus::Fail => "FAIL",
            };
            writeln!(formatter, "[{label}] {}: {}", check.name, check.detail)?;
        }
        if self.passed {
            writeln!(formatter, "tahiti doctor: all required checks passed")
        } else {
            writeln!(
                formatter,
                "tahiti doctor: one or more required checks failed"
            )
        }
    }
}

/// Runs preflight checks for the configuration at `config_path`.
///
/// When `offline` is `true`, live Kubernetes API checks are skipped so the
/// configuration, TLS material, reference key, and local paths can be verified
/// before cluster rollout.
pub async fn diagnose(config_path: &Path, offline: bool) -> DoctorReport {
    let mut checks = Vec::new();
    let Ok(mut config) = ServiceConfig::load(config_path) else {
        checks.push(DoctorCheck {
            name: "config",
            status: DoctorStatus::Fail,
            detail: "configuration file is unreadable or failed closed-schema validation"
                .to_owned(),
        });
        return DoctorReport::from_checks(checks);
    };
    checks.push(DoctorCheck {
        name: "config",
        status: DoctorStatus::Pass,
        detail: format!(
            "valid v1 configuration ({} workload identities)",
            config.identities().len()
        ),
    });

    checks.push(check_tls(&config));
    checks.push(check_allowed_images(&config));
    checks.push(check_reference_key(&config));
    checks.push(check_audit_streams(&mut config));
    checks.push(check_state_lock(&config));
    if config.egress().is_some() {
        checks.push(check_egress(&config));
    }
    checks.push(check_identities(&mut config));
    if !offline {
        check_kubernetes(&config, &mut checks).await;
    }
    DoctorReport::from_checks(checks)
}

fn check_tls(config: &ServiceConfig) -> DoctorCheck {
    match server::tls_config(config.tls()) {
        Ok(_) => DoctorCheck {
            name: "tls",
            status: DoctorStatus::Pass,
            detail: "TLS 1.3 server certificate chain, private key, and client CA verified"
                .to_owned(),
        },
        Err(_) => DoctorCheck {
            name: "tls",
            status: DoctorStatus::Fail,
            detail: "TLS certificate chain, private key, or client CA is unreadable or mismatched"
                .to_owned(),
        },
    }
}

fn check_identities(config: &mut ServiceConfig) -> DoctorCheck {
    let Ok(policy) = IdentityPolicy::new(config.take_identities()) else {
        return DoctorCheck {
            name: "identities",
            status: DoctorStatus::Fail,
            detail: "workload identity bindings are invalid".to_owned(),
        };
    };
    if let Some(operators) = config.operators_mut() {
        let Ok(operator_policy) = OperatorPolicy::new(operators.take_bindings()) else {
            return DoctorCheck {
                name: "identities",
                status: DoctorStatus::Fail,
                detail: "operator bindings are invalid".to_owned(),
            };
        };
        if operator_policy
            .principals()
            .any(|principal| policy.binds(principal))
        {
            return DoctorCheck {
                name: "identities",
                status: DoctorStatus::Fail,
                detail: "an operator principal overlaps with a workload principal".to_owned(),
            };
        }
    }
    DoctorCheck {
        name: "identities",
        status: DoctorStatus::Pass,
        detail: "SPIFFE workload and operator bindings verified with strict separation".to_owned(),
    }
}

fn check_allowed_images(config: &ServiceConfig) -> DoctorCheck {
    match config.allowed_images() {
        Some(images) => DoctorCheck {
            name: "allowed_images",
            status: DoctorStatus::Pass,
            detail: format!(
                "{} digest-pinned sandbox image(s) allowlisted",
                images.len()
            ),
        },
        None => DoctorCheck {
            name: "allowed_images",
            status: DoctorStatus::Warn,
            detail: "allowed_images is not set; consider pinning approved guest image digests"
                .to_owned(),
        },
    }
}

fn check_reference_key(config: &ServiceConfig) -> DoctorCheck {
    let path = &config.audit().reference_key;
    let Ok(file) = std::fs::File::open(path) else {
        return DoctorCheck {
            name: "reference_key",
            status: DoctorStatus::Fail,
            detail: "file-audit reference key cannot be opened".to_owned(),
        };
    };
    let mut key = zeroize::Zeroizing::new(Vec::new());
    if file
        .take(MAX_REFERENCE_KEY_BYTES + 1)
        .read_to_end(&mut key)
        .is_err()
        || key.len() as u64 > MAX_REFERENCE_KEY_BYTES
        || Pseudonymizer::new(&key).is_err()
    {
        return DoctorCheck {
            name: "reference_key",
            status: DoctorStatus::Fail,
            detail: "file-audit reference key must be 32..=4096 readable bytes".to_owned(),
        };
    }
    DoctorCheck {
        name: "reference_key",
        status: DoctorStatus::Pass,
        detail: "file-audit HMAC reference key verified".to_owned(),
    }
}

fn check_audit_streams(config: &mut ServiceConfig) -> DoctorCheck {
    let operator_audit = config
        .operators_mut()
        .map(|operators| operators.audit().to_owned());
    let audit = config.audit();
    let egress_audit = config.egress().map(|egress| egress.audit().to_owned());
    for path in [
        &audit.control,
        &audit.lifecycle,
        &audit.exec,
        &audit.files,
        &audit.runtime,
    ]
    .into_iter()
    .chain(egress_audit.as_ref())
    .chain(operator_audit.as_ref())
    {
        if probe(path).is_err() {
            return DoctorCheck {
                name: "audit_streams",
                status: DoctorStatus::Fail,
                detail: "one or more configured audit streams cannot be opened for appending"
                    .to_owned(),
            };
        }
    }
    DoctorCheck {
        name: "audit_streams",
        status: DoctorStatus::Pass,
        detail: "all configured audit streams are writable".to_owned(),
    }
}

fn check_state_lock(config: &ServiceConfig) -> DoctorCheck {
    match FileStateStore::open(config.state_path()) {
        Ok(store) => {
            drop(store);
            DoctorCheck {
                name: "state_lock",
                status: DoctorStatus::Pass,
                detail: "state directory is writable and lock is unheld".to_owned(),
            }
        }
        Err(_) => DoctorCheck {
            name: "state_lock",
            status: DoctorStatus::Fail,
            detail: "state lock is held by another manager or state directory is not writable"
                .to_owned(),
        },
    }
}

fn check_egress(config: &ServiceConfig) -> DoctorCheck {
    let Some(egress) = config.egress() else {
        return DoctorCheck {
            name: "egress",
            status: DoctorStatus::Pass,
            detail: "egress proxy disabled".to_owned(),
        };
    };
    let Some((_store, metadata)) = crate::startup::load_roots_with_metadata(egress.roots()) else {
        return DoctorCheck {
            name: "egress",
            status: DoctorStatus::Fail,
            detail: "egress destination root CA bundle is unreadable, malformed, or contains no valid roots"
                .to_owned(),
        };
    };
    if ResolvingPolicy::new(egress.rules().to_vec(), Arc::new(SystemResolver)).is_err() {
        return DoctorCheck {
            name: "egress",
            status: DoctorStatus::Fail,
            detail: "egress allowlist rules failed validation".to_owned(),
        };
    }
    let age_label = metadata
        .bundle_age_days
        .map_or_else(|| "unknown".to_owned(), |days| format!("{days}d"));
    let newest_label = metadata
        .newest_not_before_unix_seconds
        .map_or_else(|| "unknown".to_owned(), |ts| ts.to_string());
    let stale = metadata
        .bundle_age_days
        .is_some_and(|days| days > crate::MAX_TRUST_BUNDLE_AGE_DAYS);
    let status = if stale {
        DoctorStatus::Warn
    } else {
        DoctorStatus::Pass
    };
    let detail = if stale {
        format!(
            "egress roots ({} root(s), age {age_label} exceeds {}d freshness window, newest notBefore {newest_label}) and {} allowlist rule(s) verified",
            metadata.root_count,
            crate::MAX_TRUST_BUNDLE_AGE_DAYS,
            egress.rules().len()
        )
    } else {
        format!(
            "egress roots ({} root(s), age {age_label}, newest notBefore {newest_label}) and {} allowlist rule(s) verified",
            metadata.root_count,
            egress.rules().len()
        )
    };
    DoctorCheck {
        name: "egress",
        status,
        detail,
    }
}

async fn check_kubernetes(config: &ServiceConfig, checks: &mut Vec<DoctorCheck>) {
    let Ok(mut driver_config) = KubernetesDriverConfig::new(config.namespace()) else {
        checks.push(DoctorCheck {
            name: "kubernetes_runtime",
            status: DoctorStatus::Fail,
            detail: "configured Kubernetes sandbox namespace is invalid".to_owned(),
        });
        return;
    };
    if let Some(egress) = config.egress() {
        driver_config = driver_config.with_guest_egress_port(egress.listen().port());
    }
    let runtime_audit = Arc::new(FileRuntimeAuditSink::new(&config.audit().runtime));
    let Ok(driver) = KubernetesSandboxDriver::try_default(&driver_config, runtime_audit).await
    else {
        checks.push(DoctorCheck {
            name: "kubernetes_api",
            status: DoctorStatus::Fail,
            detail: "Kubernetes API is unreachable or kubeconfig is missing".to_owned(),
        });
        return;
    };
    match driver.preflight().await {
        Ok(()) => checks.push(DoctorCheck {
            name: "kubernetes_runtime",
            status: DoctorStatus::Pass,
            detail: "Kata RuntimeClass (kata-qemu) and namespace deny-all isolation policy verified"
                .to_owned(),
        }),
        Err(_) => checks.push(DoctorCheck {
            name: "kubernetes_runtime",
            status: DoctorStatus::Fail,
            detail: "Kata RuntimeClass (kata-qemu) or sandbox namespace deny-all isolation policy failed preflight".to_owned(),
        }),
    }

    let Ok(client) = Client::try_default().await else {
        return;
    };
    let namespaces: Api<Namespace> = Api::all(client.clone());
    match namespaces.get(config.namespace()).await {
        Ok(ns) => {
            let pss = ns
                .metadata
                .labels
                .as_ref()
                .and_then(|labels| labels.get("pod-security.kubernetes.io/enforce"))
                .map(String::as_str);
            if matches!(pss, Some("baseline" | "restricted")) {
                checks.push(DoctorCheck {
                    name: "sandbox_namespace_pss",
                    status: DoctorStatus::Pass,
                    detail: "sandbox namespace enforces Pod Security Standard".to_owned(),
                });
            } else {
                checks.push(DoctorCheck {
                    name: "sandbox_namespace_pss",
                    status: DoctorStatus::Fail,
                    detail: "sandbox namespace does not enforce baseline or restricted Pod Security Standard".to_owned(),
                });
            }
        }
        Err(_) => checks.push(DoctorCheck {
            name: "sandbox_namespace_pss",
            status: DoctorStatus::Fail,
            detail: "could not inspect sandbox namespace Pod Security labels".to_owned(),
        }),
    }

    let nodes: Api<Node> = Api::all(client);
    let params = ListParams::default().labels("tahiti.dev/network-baseline=v1");
    match nodes.list(&params).await {
        Ok(list) if !list.items.is_empty() => checks.push(DoctorCheck {
            name: "node_network_baseline",
            status: DoctorStatus::Pass,
            detail: format!(
                "{} sandbox node(s) attested with tahiti.dev/network-baseline=v1",
                list.items.len()
            ),
        }),
        Ok(_) => checks.push(DoctorCheck {
            name: "node_network_baseline",
            status: DoctorStatus::Fail,
            detail: "no nodes carry the tahiti.dev/network-baseline=v1 attestation label"
                .to_owned(),
        }),
        Err(_) => checks.push(DoctorCheck {
            name: "node_network_baseline",
            status: DoctorStatus::Warn,
            detail: "could not list nodes to verify tahiti.dev/network-baseline=v1 attestation (requires node list permission)".to_owned(),
        }),
    }
}
