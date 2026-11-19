use std::{
    collections::BTreeSet,
    fmt,
    sync::{Arc, RwLock},
};

use tahiti_manager::Clock;

use crate::attestation::{Evidence, MAX_ATTESTATION_BYTES, MAX_ATTESTATIONS, verify};
use crate::{
    AdmissionAuditDecision, AdmissionAuditEvent, AdmissionAuditSink, AdmissionError,
    AdmissionErrorCode, ImageReference, TrustPolicy,
};

/// An image admitted under one policy revision.
#[derive(Clone, Eq, PartialEq)]
pub struct AdmittedImage {
    reference: ImageReference,
    policy_revision: u64,
    signers: Vec<String>,
}

impl AdmittedImage {
    #[must_use]
    pub const fn reference(&self) -> &ImageReference {
        &self.reference
    }

    #[must_use]
    pub const fn policy_revision(&self) -> u64 {
        self.policy_revision
    }

    /// Returns the key IDs whose signatures the admission relied on.
    #[must_use]
    pub fn signers(&self) -> &[String] {
        &self.signers
    }
}

impl fmt::Debug for AdmittedImage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "AdmittedImage({:?}, revision {})",
            self.reference, self.policy_revision
        )
    }
}

/// Admits sandbox images under a trust policy that can be updated, never
/// rolled back. Every decision reads one policy snapshot, is audited before
/// it returns, and fails closed.
pub struct ImageAdmission<C> {
    policy: RwLock<Arc<TrustPolicy>>,
    audit: Arc<dyn AdmissionAuditSink>,
    clock: C,
}

impl<C: Clock> ImageAdmission<C> {
    #[must_use]
    pub fn new(policy: TrustPolicy, audit: Arc<dyn AdmissionAuditSink>, clock: C) -> Self {
        Self {
            policy: RwLock::new(Arc::new(policy)),
            audit,
            clock,
        }
    }

    /// Returns the revision of the policy in force.
    #[must_use]
    pub fn policy_revision(&self) -> u64 {
        self.snapshot().map_or(0, |policy| policy.revision())
    }

    /// Replaces the policy with a strictly newer revision, such as one that
    /// revokes a digest or a key. Later decisions use it; none mix the two.
    ///
    /// # Errors
    ///
    /// Returns `PolicyRollback` for a revision that does not increase.
    pub fn update_policy(&self, policy: TrustPolicy) -> Result<(), AdmissionError> {
        let mut current = self
            .policy
            .write()
            .map_err(|_error| AdmissionError::new(AdmissionErrorCode::Internal))?;
        if policy.revision() <= current.revision() {
            return Err(AdmissionError::new(AdmissionErrorCode::PolicyRollback));
        }
        *current = Arc::new(policy);
        Ok(())
    }

    /// Admits `image` when it is digest-pinned, from an allowed repository,
    /// not revoked, and covered by trusted signed provenance, an SBOM, and a
    /// fresh vulnerability scan without unwaived critical findings.
    ///
    /// # Errors
    ///
    /// Returns the first failed requirement, or `AuditUnavailable` when the
    /// decision could not be recorded.
    pub fn admit(
        &self,
        image: &str,
        attestations: &[Vec<u8>],
    ) -> Result<AdmittedImage, AdmissionError> {
        let (policy, now) = self.context()?;
        let reference = ImageReference::parse(image).ok();
        let decision = decide(&policy, image, attestations, now);
        self.record(&policy, reference.as_ref(), decision, now)
    }

    /// Re-checks an admitted image against the current policy, so a running
    /// sandbox can be stopped when its image, repository, or signers are
    /// revoked.
    ///
    /// # Errors
    ///
    /// Returns `UntrustedRepository`, `Revoked`, or `Unsigned`, or
    /// `AuditUnavailable` when the decision could not be recorded.
    pub fn revalidate(&self, admitted: &AdmittedImage) -> Result<AdmittedImage, AdmissionError> {
        let (policy, now) = self.context()?;
        let reference = admitted.reference();
        let decision = standing(&policy, reference).and_then(|()| {
            if admitted
                .signers
                .iter()
                .any(|signer| policy.key(signer).is_some())
            {
                Ok(admitted.signers.clone())
            } else {
                Err(AdmissionErrorCode::Unsigned)
            }
        });
        self.record(&policy, Some(reference), decision, now)
    }

    /// Records that the attestations for `reference` could not be fetched.
    pub(crate) fn unavailable(&self, reference: &ImageReference) -> AdmissionError {
        match self.context() {
            Ok((policy, now)) => self
                .record(
                    &policy,
                    Some(reference),
                    Err(AdmissionErrorCode::AttestationsUnavailable),
                    now,
                )
                .err()
                .unwrap_or(AdmissionError::new(
                    AdmissionErrorCode::AttestationsUnavailable,
                )),
            Err(error) => error,
        }
    }

    fn snapshot(&self) -> Result<Arc<TrustPolicy>, AdmissionError> {
        self.policy
            .read()
            .map(|policy| policy.clone())
            .map_err(|_error| AdmissionError::new(AdmissionErrorCode::Internal))
    }

    fn context(&self) -> Result<(Arc<TrustPolicy>, u64), AdmissionError> {
        let policy = self.snapshot()?;
        let now = self
            .clock
            .now_unix_ms()
            .map_err(|_error| AdmissionError::new(AdmissionErrorCode::Internal))?;
        Ok((policy, now))
    }

    fn record(
        &self,
        policy: &TrustPolicy,
        reference: Option<&ImageReference>,
        decision: Result<Vec<String>, AdmissionErrorCode>,
        now: u64,
    ) -> Result<AdmittedImage, AdmissionError> {
        let event = AdmissionAuditEvent {
            decision: if decision.is_ok() {
                AdmissionAuditDecision::Admitted
            } else {
                AdmissionAuditDecision::Rejected
            },
            reason: decision.as_ref().err().copied(),
            repository: reference.map(|reference| reference.repository().to_owned()),
            digest: reference.map(|reference| reference.digest().to_owned()),
            policy_revision: policy.revision(),
            signers: decision
                .as_ref()
                .map_or_else(|_error| Vec::new(), Clone::clone),
            at_unix_ms: now,
        };
        self.audit
            .record(&event)
            .map_err(|_error| AdmissionError::new(AdmissionErrorCode::AuditUnavailable))?;
        match (decision, reference) {
            (Ok(signers), Some(reference)) => Ok(AdmittedImage {
                reference: reference.clone(),
                policy_revision: policy.revision(),
                signers,
            }),
            (Err(code), _) => Err(AdmissionError::new(code)),
            (Ok(_), None) => Err(AdmissionError::new(AdmissionErrorCode::Internal)),
        }
    }
}

impl<C> fmt::Debug for ImageAdmission<C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ImageAdmission { redacted: true }")
    }
}

/// Checks what does not depend on attestations: the repository and digest.
fn standing(policy: &TrustPolicy, reference: &ImageReference) -> Result<(), AdmissionErrorCode> {
    if !policy.repositories.contains(reference.repository()) {
        return Err(AdmissionErrorCode::UntrustedRepository);
    }
    if policy.revoked_digests.contains(reference.digest()) {
        return Err(AdmissionErrorCode::Revoked);
    }
    Ok(())
}

/// Decides one admission and returns the signers relied on.
fn decide(
    policy: &TrustPolicy,
    image: &str,
    attestations: &[Vec<u8>],
    now: u64,
) -> Result<Vec<String>, AdmissionErrorCode> {
    if attestations.len() > MAX_ATTESTATIONS
        || attestations
            .iter()
            .any(|attestation| attestation.len() > MAX_ATTESTATION_BYTES)
    {
        return Err(AdmissionErrorCode::InvalidAttestations);
    }
    let reference = ImageReference::parse(image).map_err(|error| error.code())?;
    standing(policy, &reference)?;
    let verified: Vec<_> = attestations
        .iter()
        .filter_map(|attestation| verify(attestation, &reference, policy))
        .collect();
    if verified.is_empty() {
        return Err(AdmissionErrorCode::Unsigned);
    }
    let mut signers = BTreeSet::new();
    let provenance = verified.iter().find(|verified| {
        matches!(&verified.evidence, Evidence::Provenance { builder } if policy.builders.contains(builder))
    });
    let Some(provenance) = provenance else {
        return Err(AdmissionErrorCode::MissingProvenance);
    };
    signers.insert(provenance.key_id.clone());
    let Some(sbom) = verified
        .iter()
        .find(|verified| matches!(verified.evidence, Evidence::Sbom))
    else {
        return Err(AdmissionErrorCode::MissingSbom);
    };
    signers.insert(sbom.key_id.clone());
    // The newest readable scan decides; an unreadable time is no scan time.
    let scans = verified
        .iter()
        .filter_map(|verified| match &verified.evidence {
            Evidence::Scan {
                finished_unix_ms,
                findings,
            } => Some((verified, *finished_unix_ms, findings)),
            _ => None,
        });
    let mut newest = None;
    let mut any_scan = false;
    for (verified, finished, findings) in scans {
        any_scan = true;
        if let Some(finished) = finished
            && newest.is_none_or(|(_, best, _)| finished > best)
        {
            newest = Some((verified, finished, findings));
        }
    }
    if !any_scan {
        return Err(AdmissionErrorCode::MissingVulnerabilityScan);
    }
    let Some((scan, finished, findings)) = newest else {
        return Err(AdmissionErrorCode::StaleVulnerabilityScan);
    };
    if finished > now || now - finished > policy.max_scan_age_ms {
        return Err(AdmissionErrorCode::StaleVulnerabilityScan);
    }
    if findings
        .iter()
        .any(|finding| finding.critical && !policy.waived(reference.digest(), &finding.id, now))
    {
        return Err(AdmissionErrorCode::CriticalVulnerability);
    }
    signers.insert(scan.key_id.clone());
    Ok(signers.into_iter().collect())
}
