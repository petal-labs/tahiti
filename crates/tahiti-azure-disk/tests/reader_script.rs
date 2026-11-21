//! `READER_SCRIPT` in the pinned `BusyBox` image, under the checksum job's
//! own restrictions, against the encoding the fake cluster computes.
//!
//! Ignored by default: it needs Docker. Run it with `--ignored`.

use std::{
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

use tahiti_azure_disk::{
    DEFAULT_READER_IMAGE, READER_SCRIPT,
    testing::{Entry, Tree},
};

fn fixture() -> Tree {
    let mut tree = Tree::formatted();
    tree.write("notes.txt", b"persistent workspace fixture");
    tree.write("src/main.rs", b"fn main() {}\n");
    tree.write("with space\tand tab", b"x y\tz");
    tree.write("\u{fc}n\u{ef}code", "\u{e9}".as_bytes());
    tree.write("empty", b"");
    tree.put(
        "./private",
        Entry::File(b"secret".to_vec()),
        0o600,
        65_532,
        65_532,
    );
    tree.put(
        "./setuid",
        Entry::File(b"#!/bin/sh\n".to_vec()),
        0o4755,
        0,
        0,
    );
    tree.put(
        "./src/link",
        Entry::Link("../notes.txt".to_owned()),
        0o777,
        65_532,
        65_532,
    );
    tree.put("./pipe", Entry::Other, 0o644, 0, 0);
    tree
}

/// Builds `tree` in a fresh volume, then runs the reader on it read-only,
/// as root with only `DAC_READ_SEARCH`, without network, returning its exit
/// code and termination message.
fn read(tree: &Tree, extra: &str) -> (i32, String) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let volume = format!(
        "tahiti-reader-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    );
    let docker = |args: &[&str]| {
        Command::new("docker")
            .args(args)
            .output()
            .expect("docker runs")
    };
    let created = docker(&["volume", "create", &volume]);
    assert!(created.status.success(), "volume");
    let setup = format!("{}{extra}", tree.setup_script());
    let built = docker(&[
        "run",
        "--rm",
        "-v",
        &format!("{volume}:/volume"),
        DEFAULT_READER_IMAGE,
        "sh",
        "-c",
        &setup,
    ]);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    // The script runs in a subshell, as in its own container, so its exit
    // code is kept and its termination message read afterwards.
    let script = format!(
        "touch /dev/termination-log\n(\n{READER_SCRIPT})\ncode=$?\ncat /dev/termination-log\nexit $code\n"
    );
    let run = docker(&[
        "run",
        "--rm",
        "--user",
        "0",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "DAC_READ_SEARCH",
        "--read-only",
        "--security-opt",
        "no-new-privileges",
        "--network",
        "none",
        "-v",
        &format!("{volume}:/volume:ro"),
        DEFAULT_READER_IMAGE,
        "sh",
        "-c",
        &script,
    ]);
    let _removed = docker(&["volume", "rm", "-f", &volume]);
    (
        run.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&run.stdout).into_owned(),
    )
}

#[test]
#[ignore = "needs Docker to run the pinned `BusyBox` image"]
fn the_reader_matches_the_reference_encoding() {
    let tree = fixture();
    let (code, message) = read(&tree, "");
    assert_eq!(code, 0, "{message}");
    assert_eq!(message.trim_end(), tree.checksum());
    println!("reader digest {}", tree.checksum());

    let mut changed = tree.clone();
    changed.write("notes.txt", b"persistent workspace fixturf");
    assert_ne!(changed.checksum(), tree.checksum());
    let (_code, message) = read(&changed, "");
    assert_eq!(message.trim_end(), changed.checksum());
}

#[test]
#[ignore = "needs Docker to run the pinned `BusyBox` image"]
fn an_ambiguous_tree_fails_the_reader() {
    let (code, _message) = read(&fixture(), "printf x > '/volume/bad\nname'\n");
    assert_eq!(code, 3, "a newline in a path is refused");
}
