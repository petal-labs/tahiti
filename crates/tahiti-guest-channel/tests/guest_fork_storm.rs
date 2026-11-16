//! Runs alone in its own test binary so the user's task count, which
//! `RLIMIT_NPROC` limits, is not disturbed by concurrently running tests.
#![cfg(target_os = "linux")]

mod support;

use std::time::{Duration, Instant};

use support::{Fixture, assert_no_survivors, request};
use tahiti_guest_channel::{ExecLimits, ExecTermination};

#[tokio::test]
async fn fork_storm_remains_within_the_process_budget() {
    const HEADROOM: u64 = 64;
    let fixture = Fixture::start(Some(ExecLimits {
        max_processes: tasks_of_current_user() + HEADROOM,
        ..ExecLimits::default()
    }))
    .await;
    // bash, unlike dash, retries a failed fork instead of exiting, so the storm
    // keeps pressing against the limit until the deadline.
    let mut storm = request(
        &[
            "/bin/bash",
            "-c",
            "exec 2>/dev/null; while :; do /bin/sleep 3600.701 & done",
        ],
        None,
    );
    storm.timeout_ms = 2_000;

    let sampler = tokio::spawn(async {
        let mut peak = 0;
        let until = Instant::now() + Duration::from_millis(1_800);
        while Instant::now() < until {
            peak = peak.max(running_sleeps("3600.701"));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        peak
    });
    let (termination, _output) = fixture.run(&storm).await.expect("fork storm exec");
    let peak = u64::try_from(sampler.await.expect("sampler")).expect("peak");
    assert_eq!(termination, ExecTermination::TimedOut);
    assert!(peak > 0, "the storm should have started processes");
    assert!(peak <= HEADROOM, "fork storm reached {peak} processes");
    assert_no_survivors("3600.701").await;
}

/// Counts every task (thread) of the current user, which is what the kernel
/// compares against `RLIMIT_NPROC`.
fn tasks_of_current_user() -> u64 {
    let uid = std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .expect("id");
    let uid = String::from_utf8_lossy(&uid.stdout).trim().to_owned();
    let output = std::process::Command::new("/bin/ps")
        .args(["-L", "-o", "lwp=", "-u", &uid])
        .output()
        .expect("ps");
    u64::try_from(String::from_utf8_lossy(&output.stdout).lines().count()).expect("task count")
}

/// Counts processes actually running `/bin/sleep <token>`, excluding shells
/// whose own script text merely mentions the token.
fn running_sleeps(token: &str) -> usize {
    let prefix = format!("/bin/sleep {token}");
    let output = std::process::Command::new("/bin/ps")
        .args(["-A", "-o", "args="])
        .output()
        .expect("ps");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.starts_with(&prefix))
        .count()
}
