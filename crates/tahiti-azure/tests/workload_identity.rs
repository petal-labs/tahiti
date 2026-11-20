//! Entra workload identity: the federated token is exchanged for an access
//! token, cached, and never shown; every refusal or malformed answer fails
//! closed, and a failure is never cached.

use std::{path::PathBuf, sync::Arc};

use tahiti_azure::{
    AzureErrorKind, BlobContainer, BlobName, STORAGE_SCOPE, TokenSource, WorkloadIdentity,
    WorkloadIdentityConfig,
    testing::{AuthorityBehavior, FAKE_TOKEN, FakeAuthority, FakeBlobService},
};

const TENANT: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const CLIENT: &str = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
const ASSERTION: &str = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQifQ.c2ln";

struct TokenFile(PathBuf);

impl TokenFile {
    fn new(label: &str, contents: Option<&str>) -> Self {
        let path =
            std::env::temp_dir().join(format!("tahiti-azure-{label}-{}-token", std::process::id()));
        if let Some(contents) = contents {
            std::fs::write(&path, contents).expect("token file");
        }
        Self(path)
    }
}

impl Drop for TokenFile {
    fn drop(&mut self) {
        let _ignored = std::fs::remove_file(&self.0);
    }
}

fn config(authority: &FakeAuthority, file: &TokenFile) -> WorkloadIdentityConfig {
    WorkloadIdentityConfig {
        tenant_id: TENANT.to_owned(),
        client_id: CLIENT.to_owned(),
        token_file: file.0.clone(),
        authority: authority.url(),
    }
}

fn identity(authority: &FakeAuthority, file: &TokenFile) -> WorkloadIdentity {
    WorkloadIdentity::new(&config(authority, file), STORAGE_SCOPE, &[authority.root()])
        .expect("identity")
}

fn issue(token: &str) -> AuthorityBehavior {
    AuthorityBehavior::Issue {
        token: token.to_owned(),
        expires_in: 3_600,
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

#[test]
fn the_federated_token_is_exchanged_once_and_cached() {
    let authority = FakeAuthority::start(issue("issued-access-token"));
    let file = TokenFile::new("exchange", Some(&format!("{ASSERTION}\n")));
    let identity = identity(&authority, &file);
    runtime().block_on(async {
        identity.token().await.expect("token");
        identity.token().await.expect("cached token");
    });
    let requests = authority.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.path, format!("/{TENANT}/oauth2/v2.0/token"));
    let field = |name: &str| request.form.get(name).map(String::as_str);
    assert_eq!(field("client_id"), Some(CLIENT));
    assert_eq!(field("scope"), Some(STORAGE_SCOPE));
    assert_eq!(field("grant_type"), Some("client_credentials"));
    assert_eq!(
        field("client_assertion_type"),
        Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
    );
    assert_eq!(field("client_assertion"), Some(ASSERTION));
}

#[test]
fn an_issued_token_authenticates_blob_calls() {
    let authority = FakeAuthority::start(issue(FAKE_TOKEN));
    let service = FakeBlobService::start(&["tahiti-state"]);
    let file = TokenFile::new("blob", Some(ASSERTION));
    let container = BlobContainer::new(
        &service.url(),
        "tahiti-state",
        &[service.root()],
        Arc::new(identity(&authority, &file)),
    )
    .expect("container");
    let name = BlobName::new("probe").expect("name");
    runtime().block_on(async {
        assert!(
            container
                .get(&name, 16)
                .await
                .expect("authorized")
                .is_none()
        );
    });

    // A token the service does not accept is refused as unauthenticated.
    service.set_token("rotated-token");
    let error = runtime()
        .block_on(container.get(&name, 16))
        .expect_err("refused");
    assert_eq!(error.kind(), AzureErrorKind::Unauthenticated);
}

#[test]
fn refusals_and_malformed_answers_fail_closed_and_are_never_cached() {
    let authority = FakeAuthority::start(AuthorityBehavior::Refuse);
    let file = TokenFile::new("refusals", Some(ASSERTION));
    let identity = identity(&authority, &file);
    let rt = runtime();
    let kind =
        |identity: &WorkloadIdentity| rt.block_on(identity.token()).expect_err("no token").kind();
    assert_eq!(kind(&identity), AzureErrorKind::Unauthenticated);
    authority.set_behavior(AuthorityBehavior::Unavailable);
    assert_eq!(kind(&identity), AzureErrorKind::Unavailable);
    let long = "a".repeat(tahiti_azure::MAX_TOKEN_BYTES + 1);
    for body in [
        "not json".to_owned(),
        r#"{"token_type":"Bearer","expires_in":3600}"#.to_owned(),
        r#"{"token_type":"mac","expires_in":3600,"access_token":"t"}"#.to_owned(),
        r#"{"token_type":"Bearer","expires_in":0,"access_token":"t"}"#.to_owned(),
        r#"{"token_type":"Bearer","expires_in":999999,"access_token":"t"}"#.to_owned(),
        r#"{"token_type":"Bearer","expires_in":3600,"access_token":"has space"}"#.to_owned(),
        r#"{"token_type":"Bearer","expires_in":3600,"access_token":""}"#.to_owned(),
        format!(r#"{{"token_type":"Bearer","expires_in":3600,"access_token":"{long}"}}"#),
    ] {
        authority.set_behavior(AuthorityBehavior::Raw(body.clone()));
        assert_eq!(kind(&identity), AzureErrorKind::Malformed, "{body}");
    }
    authority.set_behavior(AuthorityBehavior::Raw("x".repeat(70_000)));
    assert_eq!(kind(&identity), AzureErrorKind::TooLarge);

    // Recovery: the next call asks again and succeeds.
    authority.set_behavior(issue("recovered-token"));
    rt.block_on(identity.token()).expect("recovered");
}

#[test]
fn the_token_file_is_read_on_every_refresh() {
    let authority = FakeAuthority::start(issue("issued-access-token"));
    let file = TokenFile::new("missing", None);
    let identity = identity(&authority, &file);
    let rt = runtime();
    assert_eq!(
        rt.block_on(identity.token()).expect_err("no file").kind(),
        AzureErrorKind::Unauthenticated
    );
    assert!(
        authority.requests().is_empty(),
        "nothing sent without a token"
    );
    std::fs::write(&file.0, "has space").expect("bad file");
    assert!(rt.block_on(identity.token()).is_err());
    std::fs::write(&file.0, "x".repeat(tahiti_azure::MAX_TOKEN_BYTES + 1)).expect("big file");
    assert!(rt.block_on(identity.token()).is_err());
    assert_eq!(authority.requests().len(), 0);
    std::fs::write(&file.0, ASSERTION).expect("projected file");
    rt.block_on(identity.token()).expect("token");
    assert_eq!(authority.requests().len(), 1);
}

#[test]
fn configuration_is_validated_and_nothing_shows_a_token() {
    let authority = FakeAuthority::start(issue("issued-access-token"));
    let file = TokenFile::new("config", Some(ASSERTION));
    let roots = [authority.root()];
    let valid = config(&authority, &file);
    let mut invalid = Vec::new();
    for tenant in [
        "",
        "contoso.onmicrosoft.com",
        "72f988bf86f141af91ab2d7cd011db47",
    ] {
        invalid.push(WorkloadIdentityConfig {
            tenant_id: tenant.to_owned(),
            ..valid.clone()
        });
    }
    invalid.push(WorkloadIdentityConfig {
        client_id: "client".to_owned(),
        ..valid.clone()
    });
    for path in ["relative/token", "/var/run/../token"] {
        invalid.push(WorkloadIdentityConfig {
            token_file: PathBuf::from(path),
            ..valid.clone()
        });
    }
    for authority in [
        "http://login.microsoftonline.com",
        "https://login.test/tenant",
    ] {
        invalid.push(WorkloadIdentityConfig {
            authority: authority.to_owned(),
            ..valid.clone()
        });
    }
    for config in &invalid {
        assert!(
            WorkloadIdentity::new(config, STORAGE_SCOPE, &roots).is_err(),
            "{config:?}"
        );
    }
    assert!(WorkloadIdentity::new(&valid, "storage", &roots).is_err());
    assert!(WorkloadIdentity::new(&valid, STORAGE_SCOPE, &[]).is_err());

    let identity = WorkloadIdentity::new(&valid, STORAGE_SCOPE, &roots).expect("identity");
    let token = runtime().block_on(identity.token()).expect("token");
    for shown in [
        format!("{identity:?}"),
        format!("{token:?}"),
        format!("{valid:?}"),
    ] {
        assert!(!shown.contains("issued-access-token"), "{shown}");
        assert!(!shown.contains(ASSERTION), "{shown}");
    }
}
