//! `trible pile signing-key switch`: the cutover's key switch, with
//! throwaway keys in a temporary directory and a manifest written here.
#![cfg(unix)]

use assert_cmd::Command;
use std::path::Path;

fn signing_key(args: &[&str]) -> std::process::Output {
    Command::cargo_bin("trible")
        .unwrap()
        .args(["pile", "signing-key"])
        .args(args)
        .output()
        .unwrap()
}

fn text(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn field<'a>(text: &'a str, name: &str) -> &'a str {
    text.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
        .unwrap_or_else(|| panic!("no {name:?} line in:\n{text}"))
}

/// An old key at self.key, a new key at self.key.next, and a manifest.
fn fixture(keys: &Path, manifests: &Path) -> std::path::PathBuf {
    let pile = keys.join("data.pile");
    let old = signing_key(&["init", pile.to_str().unwrap()]);
    assert!(old.status.success(), "{old:?}");
    let next = keys.join("self.key.next");
    let new = signing_key(&[
        "init",
        "--scheme",
        "ml-dsa-44",
        "--key",
        next.to_str().unwrap(),
        pile.to_str().unwrap(),
    ]);
    assert!(new.status.success(), "{new:?}");
    let manifest = manifests.join("manifest");
    std::fs::write(
        &manifest,
        format!(
            "triblespace-key-cutover-manifest-v1\ncoordinator coord\nhost h1 dir {} old-ed25519 {} new-handle {}\n",
            keys.display(),
            field(&text(&old), "public-key"),
            field(&text(&new), "handle"),
        ),
    )
    .unwrap();
    manifest
}

fn switch(keys: &Path, manifest: &Path, action: &[&str]) -> std::process::Output {
    let mut args = vec![
        "switch",
        "--dir",
        keys.to_str().unwrap(),
        "--manifest",
        manifest.to_str().unwrap(),
        "--host",
        "h1",
    ];
    args.extend_from_slice(action);
    signing_key(&args)
}

#[test]
fn the_switch_walks_forward_and_d_refuses_a_rollback() {
    let keys = tempfile::tempdir().unwrap();
    let manifests = tempfile::tempdir().unwrap();
    let manifest = fixture(keys.path(), manifests.path());
    let old_bytes = std::fs::read(keys.path().join("self.key")).unwrap();

    let status = switch(keys.path(), &manifest, &["status"]);
    assert!(status.status.success(), "{status:?}");
    assert_eq!(field(&text(&status), "journal"), "absent");
    assert_eq!(field(&text(&status), "state"), "1");

    let run = switch(keys.path(), &manifest, &["run"]);
    assert!(!run.status.success(), "ran without a journal");
    assert!(String::from_utf8_lossy(&run.stderr).contains("no cutover journal"));

    for action in [&["init"][..], &["intent", "forward"], &["run"]] {
        let output = switch(keys.path(), &manifest, action);
        assert!(output.status.success(), "{action:?}: {output:?}");
    }
    let status = text(&switch(keys.path(), &manifest, &["status"]));
    assert_eq!(field(&status, "state"), "5");
    assert_eq!(field(&status, "intent"), "forward");
    assert_eq!(
        std::fs::read(keys.path().join("self.ed25519.key")).unwrap(),
        old_bytes
    );
    let show = signing_key(&["show", keys.path().join("self.key").to_str().unwrap()]);
    assert!(show.status.success(), "{show:?}");

    let decided = switch(keys.path(), &manifest, &["forward-only"]);
    assert!(decided.status.success(), "{decided:?}");
    let rollback = switch(
        keys.path(),
        &manifest,
        &["intent", "rollback", "--authorised-by", "coord"],
    );
    assert!(
        !rollback.status.success(),
        "a rollback after D was accepted"
    );
    assert!(String::from_utf8_lossy(&rollback.stderr).contains("forward-only"));
    assert_eq!(
        field(
            &text(&switch(keys.path(), &manifest, &["status"])),
            "forward-only"
        ),
        "yes"
    );
}

#[test]
fn the_switch_has_no_default_directory_or_manifest() {
    let keys = tempfile::tempdir().unwrap();
    let manifests = tempfile::tempdir().unwrap();
    let manifest = fixture(keys.path(), manifests.path());
    for args in [
        vec![
            "switch",
            "--manifest",
            manifest.to_str().unwrap(),
            "--host",
            "h1",
            "status",
        ],
        vec![
            "switch",
            "--dir",
            keys.path().to_str().unwrap(),
            "--host",
            "h1",
            "status",
        ],
        vec![
            "switch",
            "--dir",
            keys.path().to_str().unwrap(),
            "--manifest",
            manifest.to_str().unwrap(),
            "status",
        ],
    ] {
        let output = signing_key(&args);
        assert!(!output.status.success(), "{args:?} ran");
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
    }
}

#[test]
fn a_partial_journal_line_blocks_the_switch() {
    let keys = tempfile::tempdir().unwrap();
    let manifests = tempfile::tempdir().unwrap();
    let manifest = fixture(keys.path(), manifests.path());
    assert!(switch(keys.path(), &manifest, &["init"]).status.success());
    let journal = keys.path().join("self.key.cutover");
    let mut bytes = std::fs::read(&journal).unwrap();
    bytes.extend_from_slice(b"1 partial");
    std::fs::write(&journal, &bytes).unwrap();
    for action in [&["intent", "forward"][..], &["run"]] {
        let output = switch(keys.path(), &manifest, action);
        assert!(!output.status.success(), "{action:?} acted");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("unknown"),
            "{action:?}: {output:?}"
        );
    }
    assert!(field(
        &text(&switch(keys.path(), &manifest, &["status"])),
        "journal"
    )
    .starts_with("unknown"));
    assert_eq!(std::fs::read(&journal).unwrap(), bytes);
}
