use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, Mutex},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tahiti_manager::{Clock, LeaseTarget};
use zeroize::Zeroizing;

use crate::{
    ApprovalAuditEvent, ApprovalAuditSink, ApprovalDenialReason, ApprovalError, ApprovalStateStore,
    AuthorizedBrokerAction, BrokerActionScope, BrokerIdentityScope, RevocationChecker,
    RevocationErrorCode,
};

pub const MAX_APPROVAL_ARGUMENTS: usize = 32;
pub const MAX_APPROVAL_BODY_BYTES: usize = 65_536;
pub const MAX_APPROVAL_USES: u16 = 16;
pub const MAX_APPROVAL_GRANTS: usize = 1_024;
const MAX_ARGUMENT_NAME_BYTES: usize = 64;
const MAX_ARGUMENT_VALUE_BYTES: usize = 4_096;
const MAX_ARGUMENT_BYTES: usize = 16_384;
pub const MAX_APPROVAL_STATE_BYTES: usize = 1_048_576;
const APPROVAL_STATE_VERSION: u8 = 1;
const MAX_COMMIT_ATTEMPTS: usize = 8;
const DIGEST_DOMAIN: &[u8] = b"tahiti-approval-input-v1\0";

/// The exact input an approval binds: normalized arguments and a body,
/// held in zeroizing memory, and their versioned digest. The connector
/// receives exactly this input, so what executes is what was approved.
#[derive(Clone, Eq, PartialEq)]
pub struct ApprovalInput {
    digest: String,
    arguments: BTreeMap<String, Zeroizing<String>>,
    body: Zeroizing<Vec<u8>>,
}

impl ApprovalInput {
    /// Hashes normalized arguments and an exact body using a versioned frame.
    ///
    /// # Errors
    ///
    /// Rejects duplicate, malformed, control-bearing, or oversized input.
    pub fn try_new<K, V>(
        arguments: impl IntoIterator<Item = (K, V)>,
        body: &[u8],
    ) -> Result<Self, ApprovalError>
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        if body.len() > MAX_APPROVAL_BODY_BYTES {
            return Err(ApprovalError::invalid_input());
        }
        let arguments = normalize_arguments(arguments)?;
        Ok(Self {
            digest: hash_input(&arguments, body),
            arguments,
            body: Zeroizing::new(body.to_vec()),
        })
    }

    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub(crate) fn argument(&self, name: &str) -> Option<&str> {
        self.arguments.get(name).map(|value| value.as_str())
    }

    pub(crate) fn argument_names(&self) -> impl Iterator<Item = &str> {
        self.arguments.keys().map(String::as_str)
    }

    pub(crate) fn body(&self) -> &[u8] {
        &self.body
    }
}

fn normalize_arguments<K, V>(
    arguments: impl IntoIterator<Item = (K, V)>,
) -> Result<BTreeMap<String, Zeroizing<String>>, ApprovalError>
where
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut normalized = BTreeMap::new();
    let mut total = 0usize;
    for (name, value) in arguments {
        let name = name.as_ref();
        let value = value.as_ref();
        validate_argument(name, value)?;
        total = total.saturating_add(name.len()).saturating_add(value.len());
        if total > MAX_ARGUMENT_BYTES
            || normalized
                .insert(name.to_owned(), Zeroizing::new(value.to_owned()))
                .is_some()
        {
            return Err(ApprovalError::invalid_input());
        }
    }
    if normalized.len() > MAX_APPROVAL_ARGUMENTS {
        return Err(ApprovalError::invalid_input());
    }
    Ok(normalized)
}

fn validate_argument(name: &str, value: &str) -> Result<(), ApprovalError> {
    let valid_name = !name.is_empty()
        && name.len() <= MAX_ARGUMENT_NAME_BYTES
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
        });
    let valid_value =
        value.len() <= MAX_ARGUMENT_VALUE_BYTES && !value.chars().any(char::is_control);
    if !valid_name || !valid_value {
        return Err(ApprovalError::invalid_input());
    }
    Ok(())
}

fn hash_input(arguments: &BTreeMap<String, Zeroizing<String>>, body: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(DIGEST_DOMAIN);
    hash.update(
        u32::try_from(arguments.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for (name, value) in arguments {
        update_frame(&mut hash, name.as_bytes());
        update_frame(&mut hash, value.as_bytes());
    }
    hash.update(u64::try_from(body.len()).unwrap_or(u64::MAX).to_be_bytes());
    hash.update(body);
    hex(&hash.finalize())
}

fn update_frame(hash: &mut Sha256, value: &[u8]) {
    hash.update(u32::try_from(value.len()).unwrap_or(u32::MAX).to_be_bytes());
    hash.update(value);
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

impl fmt::Debug for ApprovalInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApprovalInput { redacted: true }")
    }
}

#[derive(Clone)]
pub struct ApprovalGrant {
    stored: StoredGrant,
}

impl ApprovalGrant {
    /// Binds a grant to one trusted subject, action scope, and input digest.
    ///
    /// # Errors
    ///
    /// Rejects malformed identifiers, expiry, or use counts.
    pub fn for_action(
        grant_id: &str,
        action: &AuthorizedBrokerAction,
        input: &ApprovalInput,
        expires_at_unix_ms: u64,
        allowed_uses: u16,
    ) -> Result<Self, ApprovalError> {
        validate_grant_id(grant_id)?;
        if expires_at_unix_ms == 0
            || expires_at_unix_ms > action.lease_expires_at_unix_ms()
            || !(1..=MAX_APPROVAL_USES).contains(&allowed_uses)
        {
            return Err(ApprovalError::invalid_input());
        }
        Ok(Self {
            stored: StoredGrant::new(
                grant_id,
                action,
                input.digest(),
                expires_at_unix_ms,
                allowed_uses,
            ),
        })
    }
}

impl fmt::Debug for ApprovalGrant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApprovalGrant { redacted: true }")
    }
}

pub struct ApprovedBrokerAction {
    grant_id: String,
    action: AuthorizedBrokerAction,
    input: ApprovalInput,
    revocations: Arc<dyn RevocationChecker>,
}

impl ApprovedBrokerAction {
    #[must_use]
    pub fn grant_id(&self) -> &str {
        &self.grant_id
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        AuthorizedBrokerAction,
        String,
        ApprovalInput,
        Arc<dyn RevocationChecker>,
    ) {
        (self.action, self.grant_id, self.input, self.revocations)
    }
}

impl fmt::Debug for ApprovedBrokerAction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApprovedBrokerAction { redacted: true }")
    }
}

pub struct ApprovalLedger<S, C> {
    store: S,
    clock: C,
    audit: Arc<dyn ApprovalAuditSink>,
    revocations: Arc<dyn RevocationChecker>,
    state: Mutex<LedgerState>,
}

struct LedgerState {
    grants: BTreeMap<String, StoredGrant>,
    snapshot: Option<Vec<u8>>,
}

impl<S: ApprovalStateStore, C> ApprovalLedger<S, C> {
    /// Opens validated durable approval state or a new empty ledger.
    ///
    /// # Errors
    ///
    /// Fails closed on unavailable, malformed, or oversized state.
    pub fn open(
        store: S,
        clock: C,
        audit: Arc<dyn ApprovalAuditSink>,
        revocations: Arc<dyn RevocationChecker>,
    ) -> Result<Self, ApprovalError> {
        let state = load_state(&store)?;
        Ok(Self {
            store,
            clock,
            audit,
            revocations,
            state: Mutex::new(state),
        })
    }

    /// Persists one immutable approval grant.
    ///
    /// # Errors
    ///
    /// Rejects duplicate or excessive grants and storage uncertainty.
    pub fn issue(&self, grant: ApprovalGrant) -> Result<(), ApprovalError> {
        let stored = grant.stored;
        let mut state = self.lock()?;
        for _attempt in 0..MAX_COMMIT_ATTEMPTS {
            if state.grants.len() >= MAX_APPROVAL_GRANTS
                || state.grants.contains_key(&stored.grant_id)
            {
                return Err(ApprovalError::configuration());
            }
            let mut candidate = state.grants.clone();
            candidate.insert(stored.grant_id.clone(), stored.clone());
            if commit(&self.store, &mut state, candidate)? {
                return Ok(());
            }
        }
        Err(ApprovalError::store_unavailable())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, LedgerState>, ApprovalError> {
        self.state
            .lock()
            .map_err(|_error| ApprovalError::store_unavailable())
    }
}

impl<S: ApprovalStateStore, C: Clock> ApprovalLedger<S, C> {
    /// Atomically burns one matching grant use and returns a single-dispatch action.
    ///
    /// # Errors
    ///
    /// Fails closed on mismatch, expiry, replay, persistence, audit, or clock uncertainty.
    pub fn consume(
        &self,
        action: AuthorizedBrokerAction,
        grant_id: &str,
        input: &ApprovalInput,
    ) -> Result<ApprovedBrokerAction, ApprovalError> {
        validate_grant_id(grant_id)?;
        let now = self
            .clock
            .now_unix_ms()
            .map_err(|_error| ApprovalError::clock_unavailable())?;
        match self.revocations.check(grant_id, action.scope().connector()) {
            Ok(()) => {}
            Err(error) if error.code() == RevocationErrorCode::Revoked => {
                return self.deny(&action, grant_id, ApprovalDenialReason::Revoked, now);
            }
            Err(error) if error.code() == RevocationErrorCode::AuditUnavailable => {
                return Err(ApprovalError::audit_unavailable());
            }
            Err(_error) => return Err(ApprovalError::revocation_unavailable()),
        }
        let mut state = self.lock()?;
        for _attempt in 0..MAX_COMMIT_ATTEMPTS {
            let reason = state
                .grants
                .get(grant_id)
                .and_then(|grant| denial_reason(grant, &action, input, now));
            if !state.grants.contains_key(grant_id) || reason.is_some() {
                return self.deny(
                    &action,
                    grant_id,
                    reason.unwrap_or(ApprovalDenialReason::Unavailable),
                    now,
                );
            }
            let mut candidate = state.grants.clone();
            let grant = candidate
                .get_mut(grant_id)
                .ok_or_else(ApprovalError::denied)?;
            grant.remaining_uses = grant.remaining_uses.saturating_sub(1);
            let remaining = grant.remaining_uses;
            if commit(&self.store, &mut state, candidate)? {
                self.audit
                    .record(&ApprovalAuditEvent::consumed(
                        grant_id,
                        action.subject().clone(),
                        remaining,
                        now,
                    ))
                    .map_err(|_error| ApprovalError::audit_unavailable())?;
                return Ok(ApprovedBrokerAction {
                    grant_id: grant_id.to_owned(),
                    action,
                    input: input.clone(),
                    revocations: self.revocations.clone(),
                });
            }
        }
        Err(ApprovalError::store_unavailable())
    }

    fn deny(
        &self,
        action: &AuthorizedBrokerAction,
        grant_id: &str,
        reason: ApprovalDenialReason,
        now: u64,
    ) -> Result<ApprovedBrokerAction, ApprovalError> {
        self.audit
            .record(&ApprovalAuditEvent::denied(
                grant_id,
                action.subject().clone(),
                reason,
                now,
            ))
            .map_err(|_error| ApprovalError::audit_unavailable())?;
        Err(ApprovalError::denied())
    }
}

fn denial_reason(
    grant: &StoredGrant,
    action: &AuthorizedBrokerAction,
    input: &ApprovalInput,
    now: u64,
) -> Option<ApprovalDenialReason> {
    if grant.expires_at_unix_ms <= now {
        Some(ApprovalDenialReason::Expired)
    } else if grant.remaining_uses == 0 {
        Some(ApprovalDenialReason::Exhausted)
    } else if !grant.matches(action) {
        Some(ApprovalDenialReason::Scope)
    } else if grant.input_digest != input.digest {
        Some(ApprovalDenialReason::Input)
    } else {
        None
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredGrant {
    grant_id: String,
    tenant: String,
    workspace: String,
    run: String,
    lease_id: String,
    sandbox_id: String,
    credential_id: String,
    connector: String,
    action: String,
    resource: String,
    destination: String,
    input_digest: String,
    expires_at_unix_ms: u64,
    allowed_uses: u16,
    remaining_uses: u16,
}

impl StoredGrant {
    fn new(
        grant_id: &str,
        approved: &AuthorizedBrokerAction,
        input_digest: &str,
        expires_at_unix_ms: u64,
        allowed_uses: u16,
    ) -> Self {
        let subject = approved.subject();
        let scope = approved.scope();
        Self {
            grant_id: grant_id.to_owned(),
            tenant: subject.tenant().to_owned(),
            workspace: subject.workspace().to_owned(),
            run: subject.run().to_owned(),
            lease_id: subject.lease_id().to_owned(),
            sandbox_id: subject.sandbox_id().to_owned(),
            credential_id: scope.credential().as_str().to_owned(),
            connector: scope.connector().to_owned(),
            action: scope.action().to_owned(),
            resource: scope.resource().to_owned(),
            destination: scope.destination().to_owned(),
            input_digest: input_digest.to_owned(),
            expires_at_unix_ms,
            allowed_uses,
            remaining_uses: allowed_uses,
        }
    }

    fn matches(&self, approved: &AuthorizedBrokerAction) -> bool {
        let subject = approved.subject();
        let scope = approved.scope();
        self.tenant == subject.tenant()
            && self.workspace == subject.workspace()
            && self.run == subject.run()
            && self.lease_id == subject.lease_id()
            && self.sandbox_id == subject.sandbox_id()
            && self.credential_id == scope.credential().as_str()
            && self.connector == scope.connector()
            && self.action == scope.action()
            && self.resource == scope.resource()
            && self.destination == scope.destination()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedApprovalState {
    version: u8,
    grants: Vec<StoredGrant>,
}

fn load_state<S: ApprovalStateStore>(store: &S) -> Result<LedgerState, ApprovalError> {
    let Some(bytes) = store
        .load()
        .map_err(|_error| ApprovalError::store_unavailable())?
    else {
        return Ok(LedgerState {
            grants: BTreeMap::new(),
            snapshot: None,
        });
    };
    if bytes.len() > MAX_APPROVAL_STATE_BYTES {
        return Err(ApprovalError::configuration());
    }
    let persisted: PersistedApprovalState =
        serde_json::from_slice(&bytes).map_err(|_error| ApprovalError::configuration())?;
    if persisted.version != APPROVAL_STATE_VERSION || persisted.grants.len() > MAX_APPROVAL_GRANTS {
        return Err(ApprovalError::configuration());
    }
    let mut grants = BTreeMap::new();
    for grant in persisted.grants {
        validate_stored(&grant)?;
        if grants.insert(grant.grant_id.clone(), grant).is_some() {
            return Err(ApprovalError::configuration());
        }
    }
    Ok(LedgerState {
        grants,
        snapshot: Some(bytes),
    })
}

fn validate_stored(grant: &StoredGrant) -> Result<(), ApprovalError> {
    validate_grant_id(&grant.grant_id).map_err(|_error| ApprovalError::configuration())?;
    BrokerIdentityScope::new(&grant.tenant, &grant.workspace, &grant.run)
        .map_err(|_error| ApprovalError::configuration())?;
    LeaseTarget::new(&grant.lease_id, &grant.sandbox_id)
        .map_err(|_error| ApprovalError::configuration())?;
    let scope = BrokerActionScope::new(
        &grant.credential_id,
        &grant.connector,
        &grant.action,
        &grant.resource,
        &grant.destination,
    )
    .map_err(|_error| ApprovalError::configuration())?;
    let valid = scope.destination() == grant.destination
        && valid_digest(&grant.input_digest)
        && grant.expires_at_unix_ms != 0
        && (1..=MAX_APPROVAL_USES).contains(&grant.allowed_uses)
        && grant.remaining_uses <= grant.allowed_uses;
    valid.then_some(()).ok_or_else(ApprovalError::configuration)
}

fn commit<S: ApprovalStateStore>(
    store: &S,
    current: &mut LedgerState,
    grants: BTreeMap<String, StoredGrant>,
) -> Result<bool, ApprovalError> {
    let state = PersistedApprovalState {
        version: APPROVAL_STATE_VERSION,
        grants: grants.values().cloned().collect(),
    };
    let bytes = serde_json::to_vec(&state).map_err(|_error| ApprovalError::store_unavailable())?;
    if bytes.len() > MAX_APPROVAL_STATE_BYTES {
        return Err(ApprovalError::configuration());
    }
    let swapped = store
        .compare_and_swap(current.snapshot.as_deref(), &bytes)
        .map_err(|_error| ApprovalError::store_unavailable())?;
    if swapped {
        current.grants = grants;
        current.snapshot = Some(bytes);
    } else {
        *current = load_state(store)?;
    }
    Ok(swapped)
}

fn validate_grant_id(value: &str) -> Result<(), ApprovalError> {
    let payload = value.strip_prefix("grant_");
    let valid = value.len() == 38
        && payload.is_some_and(|hex| {
            hex.len() == 32
                && hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
    valid.then_some(()).ok_or_else(ApprovalError::invalid_input)
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl<S, C> fmt::Debug for ApprovalLedger<S, C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApprovalLedger { redacted: true }")
    }
}
