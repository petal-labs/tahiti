//! Broker-held credential autofill (ADR-035).
//!
//! The browser is a Phase 4 `BrokerConnector`: authorization (ADR-024),
//! exact approval grants (ADR-026), revocation (ADR-027), and secret
//! resolution (ADR-025) all run in `tahiti-broker`. The connector receives the
//! resolved secret only inside its callback and types it into the bound page
//! element; nothing about the value is returned to the guest.

use std::{
    fmt,
    sync::{Arc, Mutex},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use tahiti_auth::AuthorizationContext;
use tahiti_broker::{
    ApprovalErrorCode, ApprovalInput, ApprovalLedger, ApprovalStateStore, ApprovedBrokerAction,
    BrokerActionRequest, BrokerAuthorizer, BrokerCancellationToken, BrokerConnector,
    BrokerErrorCode, BrokerExecutionError, BrokerExecutor, ConnectorError, ConnectorInvocation,
    ConnectorOutput, OAuthAccessToken, OAuthTokenLifecycle, OAuthTokenResolver, ResponseProjection,
};
use tahiti_driver::CancellationToken;
use tahiti_manager::{Clock, StateStore};
use zeroize::Zeroizing;

use crate::{BrowserActionError, BrowserError, NavigationUrl, broker::SharedSession};

/// Connector name the credential catalog and broker policy must use.
pub const AUTOFILL_CONNECTOR: &str = "browser-autofill";
/// The single broker action an autofill grant authorizes.
pub const AUTOFILL_ACTION: &str = "browser.fill";
/// Longest username or password a login secret may carry, in characters.
pub const MAX_LOGIN_PART_CHARS: usize = 1_024;
const FILLED_FIELD: &str = "filled";

/// Which half of a login credential to fill, and the field kind it requires.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutofillField {
    Username,
    Password,
}

impl AutofillField {
    /// The broker resource string that binds a grant to this field.
    #[must_use]
    pub const fn resource(self) -> &'static str {
        match self {
            Self::Username => "field:username",
            Self::Password => "field:password",
        }
    }

    /// The `<input type>` values that may receive this field.
    pub(crate) const fn input_types(self) -> &'static [&'static str] {
        match self {
            Self::Password => &["password"],
            Self::Username => &["text", "email", "tel"],
        }
    }

    /// Whether an `<input>` of `input_type` may receive this field.
    pub(crate) fn accepts(self, input_type: &str) -> bool {
        self.input_types().contains(&input_type)
    }
}

/// Encodes a login credential for the broker-only token wrapper.
///
/// The trusted resolver returns standard base64 of `username NUL password`, so
/// passwords of any printable characters fit the bounded token charset. The
/// connector decodes it only inside its callback, into zeroizing memory.
///
/// # Errors
///
/// Rejects empty, oversized, or control-bearing parts.
pub fn login_secret(
    username: &str,
    password: &str,
    expires_at_unix_ms: u64,
) -> Result<OAuthAccessToken, BrowserError> {
    if !valid_login_part(username) || !valid_login_part(password) {
        return Err(BrowserError::invalid_request());
    }
    let joined = Zeroizing::new(format!("{username}\0{password}"));
    OAuthAccessToken::new(
        STANDARD.encode(joined.as_bytes()),
        expires_at_unix_ms,
        OAuthTokenLifecycle::Issued,
    )
    .map_err(|_error| BrowserError::invalid_request())
}

fn valid_login_part(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= MAX_LOGIN_PART_CHARS
        && !value.chars().any(char::is_control)
}

/// Decodes one field from a login secret; the result zeroizes on drop.
fn decode_login(token: &OAuthAccessToken, field: AutofillField) -> Option<Zeroizing<String>> {
    let bytes = Zeroizing::new(STANDARD.decode(token.expose_to_connector()).ok()?);
    let text = std::str::from_utf8(&bytes).ok()?;
    let (username, password) = text.split_once('\0')?;
    let part = match field {
        AutofillField::Username => username,
        AutofillField::Password => password,
    };
    valid_login_part(part).then(|| Zeroizing::new(part.to_owned()))
}

/// The opaque, non-secret references one autofill request carries.
#[derive(Clone, Eq, PartialEq)]
pub struct AutofillAuthorityRef {
    request: String,
    credential: String,
    grant: String,
}

impl AutofillAuthorityRef {
    /// Validates the request, credential, and grant identifier formats.
    ///
    /// # Errors
    ///
    /// Rejects anything but `req_`, `conn_`, and `grant_` plus 32 lowercase hex.
    pub fn new(
        request_id: &str,
        credential_id: &str,
        grant_id: &str,
    ) -> Result<Self, BrowserError> {
        let valid = opaque(request_id, "req_")
            && opaque(credential_id, "conn_")
            && opaque(grant_id, "grant_");
        if !valid {
            return Err(BrowserError::invalid_request());
        }
        Ok(Self {
            request: request_id.to_owned(),
            credential: credential_id.to_owned(),
            grant: grant_id.to_owned(),
        })
    }

    pub(crate) fn request_id(&self) -> &str {
        &self.request
    }

    pub(crate) fn credential_id(&self) -> &str {
        &self.credential
    }

    pub(crate) fn grant_id(&self) -> &str {
        &self.grant
    }
}

impl fmt::Debug for AutofillAuthorityRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AutofillAuthorityRef { redacted: true }")
    }
}

pub(crate) fn opaque(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// Whether a refused autofill approval is definitive or uncertain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AutofillAuthorityError {
    /// Policy, approval, revocation, or lease refused the exact fill.
    Denied,
    /// Authorization, approval, or audit state could not be read or written.
    Unavailable,
}

/// The credential broker's decision and execution for one fill.
pub trait AutofillAuthority: Send + Sync {
    /// Authorizes the exact fill and consumes one use of its approval grant.
    ///
    /// # Errors
    ///
    /// Denies on any policy, grant, or revocation mismatch.
    fn approve(
        &self,
        authorization: &AuthorizationContext,
        request: &BrokerActionRequest,
        grant_id: &str,
    ) -> Result<ApprovedBrokerAction, AutofillAuthorityError>;

    /// Resolves the secret and runs the browser connector exactly once.
    ///
    /// # Errors
    ///
    /// Returns the broker's classified execution error.
    fn execute(
        &self,
        approval: ApprovedBrokerAction,
        connector: Arc<BrowserAutofillConnector>,
        cancellation: &BrokerCancellationToken,
    ) -> Result<(), BrokerExecutionError>;
}

/// `AutofillAuthority` built from the Phase 4 broker components.
pub struct BrokerAutofillAuthority<S, C, A, K, R> {
    authorizer: Arc<BrokerAuthorizer<S, C>>,
    ledger: Arc<ApprovalLedger<A, K>>,
    resolver: Arc<R>,
    clock: K,
}

impl<S, C, A, K, R> BrokerAutofillAuthority<S, C, A, K, R> {
    #[must_use]
    pub const fn new(
        authorizer: Arc<BrokerAuthorizer<S, C>>,
        ledger: Arc<ApprovalLedger<A, K>>,
        resolver: Arc<R>,
        clock: K,
    ) -> Self {
        Self {
            authorizer,
            ledger,
            resolver,
            clock,
        }
    }
}

impl<S, C, A, K, R> fmt::Debug for BrokerAutofillAuthority<S, C, A, K, R> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrokerAutofillAuthority { redacted: true }")
    }
}

impl<S, C, A, K, R> AutofillAuthority for BrokerAutofillAuthority<S, C, A, K, R>
where
    S: StateStore,
    C: Clock,
    A: ApprovalStateStore + Send + Sync,
    K: Clock + Clone,
    R: OAuthTokenResolver,
{
    fn approve(
        &self,
        authorization: &AuthorizationContext,
        request: &BrokerActionRequest,
        grant_id: &str,
    ) -> Result<ApprovedBrokerAction, AutofillAuthorityError> {
        let action =
            self.authorizer
                .authorize(authorization, request)
                .map_err(|error| match error.code() {
                    BrokerErrorCode::Denied | BrokerErrorCode::InvalidRequest => {
                        AutofillAuthorityError::Denied
                    }
                    _ => AutofillAuthorityError::Unavailable,
                })?;
        let input = ApprovalInput::try_new(std::iter::empty::<(&str, &str)>(), b"")
            .map_err(|_error| AutofillAuthorityError::Unavailable)?;
        self.ledger
            .consume(action, grant_id, &input)
            .map_err(|error| match error.code() {
                ApprovalErrorCode::Denied | ApprovalErrorCode::InvalidInput => {
                    AutofillAuthorityError::Denied
                }
                _ => AutofillAuthorityError::Unavailable,
            })
    }

    fn execute(
        &self,
        approval: ApprovedBrokerAction,
        connector: Arc<BrowserAutofillConnector>,
        cancellation: &BrokerCancellationToken,
    ) -> Result<(), BrokerExecutionError> {
        let executor = BrokerExecutor::new(
            self.resolver.clone(),
            connector,
            ResponseProjection::try_new([FILLED_FIELD])?,
            self.clock.clone(),
        )?;
        executor
            .execute(approval, cancellation)
            .map(|_projected| ())
    }
}

/// Why the connector refused to type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FillRejection {
    /// The document, origin, or invocation no longer matches the approval.
    ScopeChanged,
    /// The element is not an input of the field's kind.
    NotActionable,
    /// The element no longer exists.
    Stale,
}

pub(crate) struct FillTarget {
    pub(crate) live: SharedSession,
    pub(crate) backend_node_id: i64,
    pub(crate) document_id: String,
    pub(crate) origin: String,
    pub(crate) field: AutofillField,
    /// Control epoch the fill was authorized in.
    pub(crate) epoch: u64,
}

/// The trusted connector that types one resolved secret into one element.
pub struct BrowserAutofillConnector {
    target: Mutex<Option<FillTarget>>,
    rejection: Mutex<Option<FillRejection>>,
}

impl BrowserAutofillConnector {
    pub(crate) fn armed(target: FillTarget) -> Self {
        Self {
            target: Mutex::new(Some(target)),
            rejection: Mutex::new(None),
        }
    }

    pub(crate) fn rejection(&self) -> Option<FillRejection> {
        self.rejection.lock().ok().and_then(|rejection| *rejection)
    }

    fn reject(&self, reason: FillRejection) -> ConnectorError {
        if let Ok(mut rejection) = self.rejection.lock() {
            *rejection = Some(reason);
        }
        ConnectorError::rejected()
    }
}

impl fmt::Debug for BrowserAutofillConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BrowserAutofillConnector { redacted: true }")
    }
}

impl BrokerConnector for BrowserAutofillConnector {
    fn name(&self) -> &str {
        AUTOFILL_CONNECTOR
    }

    fn execute(
        &self,
        invocation: &ConnectorInvocation,
        token: &OAuthAccessToken,
        cancellation: &BrokerCancellationToken,
    ) -> Result<ConnectorOutput, ConnectorError> {
        let target = self
            .target
            .lock()
            .ok()
            .and_then(|mut target| target.take())
            .ok_or_else(ConnectorError::unavailable)?;
        if invocation.action() != AUTOFILL_ACTION
            || invocation.resource() != target.field.resource()
            || invocation.destination() != target.origin
        {
            return Err(self.reject(FillRejection::ScopeChanged));
        }
        let secret = decode_login(token, target.field)
            .ok_or_else(|| self.reject(FillRejection::ScopeChanged))?;
        if cancellation.is_cancelled() {
            return Err(ConnectorError::unavailable());
        }
        let mut live = target
            .live
            .lock()
            .map_err(|_error| ConnectorError::unavailable())?;
        let browser_cancellation = CancellationToken::new();
        // Re-check the bound page immediately before typing: the approval was
        // for this document and origin, never for whatever is open now.
        let document = live
            .process
            .document_id(&browser_cancellation)
            .map_err(|_error| ConnectorError::unavailable())?;
        let origin = live
            .process
            .page_metadata(&browser_cancellation)
            .ok()
            .and_then(|page| NavigationUrl::parse(page.url()).ok())
            .map(|url| url.origin().to_owned());
        // A user takeover between approval and fill moves the epoch and the
        // controller; the secret is never set for a page the agent lost.
        let agent_controls = matches!(live.controller, crate::broker::Controller::Agent)
            && live.epoch == target.epoch;
        if !agent_controls
            || document != target.document_id
            || origin.as_deref() != Some(target.origin.as_str())
        {
            return Err(self.reject(FillRejection::ScopeChanged));
        }
        match live.process.fill_secret(
            target.backend_node_id,
            target.field,
            &secret,
            &browser_cancellation,
        ) {
            Ok(_report) => ConnectorOutput::try_new([(FILLED_FIELD, "true")]),
            Err(BrowserActionError::NotActionable) => {
                Err(self.reject(FillRejection::NotActionable))
            }
            Err(BrowserActionError::ElementStale) => Err(self.reject(FillRejection::Stale)),
            Err(_error) => Err(ConnectorError::outcome_unknown()),
        }
    }
}
