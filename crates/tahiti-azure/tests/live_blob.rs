//! The Blob state stores against a real Azure storage account.
//!
//! Ignored by default. Run it with `--ignored` and these variables:
//! - `TAHITI_LIVE_BLOB_URL`: the account origin, such as
//!   `https://account.blob.core.windows.net`;
//! - `TAHITI_LIVE_BLOB_CONTAINER`: an existing container;
//! - `TAHITI_LIVE_BLOB_ROOTS`: a PEM bundle holding the account's root CA;
//! - `TAHITI_LIVE_BLOB_TOKEN_FILE`: a file holding a Blob Storage bearer
//!   token, such as `az account get-access-token --resource
//!   https://storage.azure.com/ --query accessToken -o tsv`;
//! - `TAHITI_LIVE_RUN`: a lowercase suffix that makes this run's blobs
//!   unique;
//! - `TAHITI_LIVE_BLOB_SCOPE`: `account` when the token's identity holds a
//!   data role on the whole account, otherwise unset.
//!
//! It proves what the in-process fake cannot: that Azure answers the
//! preconditions, a missing blob, and a missing container as the adapters
//! expect, over TLS 1.3.

use std::{
    sync::{Arc, Barrier},
    time::Duration,
};

use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use tahiti_azure::{
    AccessToken, AzureErrorKind, BlobApprovalStateStore, BlobContainer, BlobName,
    BlobRevocationStateStore, Precondition, PutOutcome, TokenFuture, TokenSource,
};
use tahiti_broker::{ApprovalStateStore, RevocationStateStore};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_missing| panic!("{name} is required"))
}

struct FileToken(AccessToken);

impl TokenSource for FileToken {
    fn token(&self) -> TokenFuture<'_> {
        let token = self.0.clone();
        Box::pin(async move { Ok(token) })
    }
}

fn roots() -> Vec<CertificateDer<'static>> {
    // A system bundle may hold certificates webpki cannot use as anchors;
    // keep only those it accepts.
    CertificateDer::pem_file_iter(env("TAHITI_LIVE_BLOB_ROOTS"))
        .expect("roots")
        .filter_map(Result::ok)
        .filter(webpki_anchor)
        .collect()
}

fn webpki_anchor(root: &CertificateDer<'static>) -> bool {
    let mut store = rustls::RootCertStore::empty();
    store.add(root.clone()).is_ok()
}

fn tokens(token: &str) -> Arc<dyn TokenSource> {
    Arc::new(FileToken(AccessToken::new(token).expect("token")))
}

fn container_named(name: &str, token: &str) -> BlobContainer {
    BlobContainer::new(&env("TAHITI_LIVE_BLOB_URL"), name, &roots(), tokens(token))
        .expect("container")
        .with_timeout(Duration::from_secs(30))
}

fn container() -> BlobContainer {
    let token = std::fs::read_to_string(env("TAHITI_LIVE_BLOB_TOKEN_FILE")).expect("token file");
    container_named(&env("TAHITI_LIVE_BLOB_CONTAINER"), token.trim())
}

fn name(label: &str) -> BlobName {
    BlobName::new(&format!("live/{}/{label}.json", env("TAHITI_LIVE_RUN"))).expect("name")
}

#[test]
#[ignore = "needs an Azure storage account; see the module documentation"]
fn the_stores_hold_their_contract_on_azure() {
    // The memory-store contract, through two hosts' stores on one blob.
    let first = BlobApprovalStateStore::new(container(), name("approvals")).expect("store");
    let second = BlobApprovalStateStore::new(container(), name("approvals")).expect("store");
    assert_eq!(first.load().expect("empty load"), None);
    assert!(!first.compare_and_swap(Some(b"ghost"), b"a").expect("cas"));
    assert!(first.compare_and_swap(None, b"a").expect("create"));
    assert_eq!(second.load().expect("load"), Some(b"a".to_vec()));
    assert!(!second.compare_and_swap(None, b"b").expect("create again"));
    assert!(
        !second
            .compare_and_swap(Some(b"stale"), b"b")
            .expect("stale")
    );
    assert!(second.compare_and_swap(Some(b"a"), b"b").expect("swap"));
    assert!(!first.compare_and_swap(Some(b"a"), b"c").expect("lost race"));
    assert_eq!(first.load().expect("load"), Some(b"b".to_vec()));

    // Concurrent hosts: exactly one wins.
    let revocations =
        || BlobRevocationStateStore::new(container(), name("revocations")).expect("store");
    assert!(
        revocations()
            .compare_and_swap(None, b"base")
            .expect("create")
    );
    let hosts = 8;
    let barrier = Barrier::new(hosts);
    let winners = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..hosts)
            .map(|host| {
                let (store, barrier) = (revocations(), &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    store
                        .compare_and_swap(Some(b"base"), format!("host-{host}").as_bytes())
                        .expect("cas")
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().expect("thread"))
            .filter(|won| *won)
            .count()
    });
    assert_eq!(winners, 1);
}

#[test]
#[ignore = "needs an Azure storage account; see the module documentation"]
fn azure_answers_preconditions_and_missing_state_as_the_adapters_expect() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let blobs = container();
        let blob = name("preconditions");
        assert!(blobs.get(&blob, 64).await.expect("BlobNotFound").is_none());
        assert_eq!(
            blobs
                .put(&blob, b"one", &Precondition::Absent)
                .await
                .expect("create"),
            PutOutcome::Written
        );
        // If-None-Match: * on an existing blob is refused (409).
        assert_eq!(
            blobs
                .put(&blob, b"two", &Precondition::Absent)
                .await
                .expect("exists"),
            PutOutcome::PreconditionFailed
        );
        let stored = blobs.get(&blob, 64).await.expect("read").expect("present");
        assert_eq!(stored.bytes.as_ref(), b"one");
        let stale = stored.etag.clone();
        assert_eq!(
            blobs
                .put(&blob, b"three", &Precondition::Matches(stored.etag))
                .await
                .expect("swap"),
            PutOutcome::Written
        );
        // If-Match on the replaced entity tag is refused (412).
        assert_eq!(
            blobs
                .put(&blob, b"four", &Precondition::Matches(stale))
                .await
                .expect("stale"),
            PutOutcome::PreconditionFailed
        );
        let stored = blobs.get(&blob, 64).await.expect("read").expect("present");
        assert_eq!(stored.bytes.as_ref(), b"three");
        // A blob over the caller's bound fails.
        assert_eq!(
            blobs.get(&blob, 2).await.expect_err("bounded").kind(),
            AzureErrorKind::TooLarge
        );

        // A missing container is never empty state. Azure answers
        // ContainerNotFound to an identity with account-wide data rights,
        // and AuthorizationPermissionMismatch to one scoped to another
        // container; both fail closed.
        let token = std::fs::read_to_string(env("TAHITI_LIVE_BLOB_TOKEN_FILE")).expect("token");
        let missing = container_named(&format!("missing-{}", env("TAHITI_LIVE_RUN")), token.trim());
        let refused = missing
            .get(&blob, 64)
            .await
            .expect_err("missing container")
            .kind();
        let expected = match std::env::var("TAHITI_LIVE_BLOB_SCOPE").as_deref() {
            Ok("account") => AzureErrorKind::Unavailable,
            _container => AzureErrorKind::Unauthenticated,
        };
        assert_eq!(refused, expected);
        // A token Azure does not accept is refused.
        let forged = container_named(
            &env("TAHITI_LIVE_BLOB_CONTAINER"),
            "eyJhbGciOiJub25lIn0.e30.",
        );
        assert_eq!(
            forged.get(&blob, 64).await.expect_err("forged").kind(),
            AzureErrorKind::Unauthenticated
        );
    });
}
