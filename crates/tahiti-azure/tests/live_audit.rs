//! The append-blob audit log against a real Azure container that carries a
//! time-based immutability policy with protected appends.
//!
//! Ignored by default. It needs the variables of `live_blob.rs`, with
//! `TAHITI_LIVE_AUDIT_CONTAINER` naming the immutable container. It prints
//! the measured append latency.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use tahiti_azure::{
    AccessToken, BlobAuditLog, BlobContainer, BlobName, Precondition, PutOutcome, TokenFuture,
    TokenSource, verify_segment,
};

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

fn anchor(root: &CertificateDer<'static>) -> bool {
    rustls::RootCertStore::empty().add(root.clone()).is_ok()
}

fn container() -> BlobContainer {
    let roots: Vec<_> = CertificateDer::pem_file_iter(env("TAHITI_LIVE_BLOB_ROOTS"))
        .expect("roots")
        .filter_map(Result::ok)
        .filter(anchor)
        .collect();
    let token = std::fs::read_to_string(env("TAHITI_LIVE_BLOB_TOKEN_FILE")).expect("token");
    BlobContainer::new(
        &env("TAHITI_LIVE_BLOB_URL"),
        &env("TAHITI_LIVE_AUDIT_CONTAINER"),
        &roots,
        Arc::new(FileToken(AccessToken::new(token.trim()).expect("token"))),
    )
    .expect("container")
    .with_timeout(Duration::from_secs(30))
}

#[test]
#[ignore = "needs an immutable Azure container; see the module documentation"]
fn the_audit_log_is_append_only_and_verifies_on_azure() {
    let log = BlobAuditLog::open(
        container(),
        &format!("live/{}/audit", env("TAHITI_LIVE_RUN")),
    )
    .expect("log");
    let mut latencies = Vec::new();
    for index in 0..20 {
        let started = Instant::now();
        log.append("live", &serde_json::json!({ "index": index }))
            .expect("append");
        latencies.push(started.elapsed());
    }
    latencies.sort();
    println!(
        "append latency ms: p50={} p95={} max={}",
        latencies[10].as_millis(),
        latencies[18].as_millis(),
        latencies[19].as_millis()
    );

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let blobs = container();
    let name = BlobName::new(&log.segment()).expect("name");
    let stored = runtime
        .block_on(blobs.get(&name, 1 << 20))
        .expect("read")
        .expect("present");
    let summary = verify_segment(&stored.bytes).expect("verifies");
    assert_eq!(summary.records, 20);

    // The immutability policy refuses an overwrite; the precondition
    // refuses a create over the segment.
    for precondition in [Precondition::Matches(stored.etag), Precondition::Absent] {
        let outcome = runtime.block_on(blobs.put(&name, b"rewritten", &precondition));
        println!("overwrite with {precondition:?}: {outcome:?}");
        assert!(!matches!(outcome, Ok(PutOutcome::Written)));
    }
    let after = runtime
        .block_on(blobs.get(&name, 1 << 20))
        .expect("read")
        .expect("present");
    assert_eq!(after.bytes, stored.bytes);
}
