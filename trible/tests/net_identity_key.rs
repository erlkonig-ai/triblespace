//! /39 sync identity comes from the existing key file.

use std::path::Path;

use assert_cmd::Command;
use triblespace_core::signing::{SCHEME_ED25519, SCHEME_ML_DSA_44};
use triblespace_core::signing_key_file::{self, LoadedKey};

fn trible(args: &[&str], path_args: &[&Path]) -> std::process::Output {
    let mut command = Command::cargo_bin("trible").unwrap();
    command.env_clear().args(args);
    for path in path_args {
        command.arg(path);
    }
    command.output().unwrap()
}

fn identity(key: &Path) -> std::process::Output {
    trible(&["pile", "net", "identity", "--key"], &[key])
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn node_line(output: &std::process::Output) -> String {
    let stdout = text(&output.stdout);
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("node: "))
        .unwrap_or_else(|| {
            panic!(
                "no node line; stdout:\n{stdout}\nstderr:\n{}",
                text(&output.stderr)
            )
        })
        .to_owned()
}

/// Net's endpoint id for the key file at `path`, from an independent load
/// through core's validated loader.
fn net_endpoint(path: &Path) -> String {
    match signing_key_file::load_any(path).unwrap() {
        LoadedKey::Typed(signer) => triblespace_net::identity::endpoint_identity_of(signer)
            .unwrap()
            .endpoint_id()
            .to_string(),
        LoadedKey::Legacy(_) => panic!("{} is legacy", path.display()),
    }
}

#[test]
fn a_typed_ml_dsa_44_key_file_is_the_endpoint_core_and_net_name() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("scratch.key");
    let created = signing_key_file::init_typed(&path, SCHEME_ML_DSA_44).unwrap();
    let handle = hex::encode(signing_key_file::signer_handle(&created));
    let before = std::fs::read(&path).unwrap();

    let output = identity(&path);
    assert!(output.status.success(), "stderr:\n{}", text(&output.stderr));
    let node = node_line(&output);
    assert_eq!(
        node, handle,
        "the endpoint is core's handle of the key file"
    );
    assert_eq!(
        node,
        net_endpoint(&path),
        "the endpoint is Net's id of the key"
    );
    assert!(text(&output.stdout).contains("key: typed ML-DSA-44"));
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "the key file is unchanged"
    );
}

#[test]
fn identity_never_creates_a_key() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("absent.key");

    let output = identity(&path);
    assert!(
        !output.status.success(),
        "stdout:\n{}",
        text(&output.stdout)
    );
    assert!(!path.exists(), "identity created {}", path.display());
    assert!(
        text(&output.stderr).contains(&path.display().to_string()),
        "the error names the file; stderr:\n{}",
        text(&output.stderr)
    );
}

#[test]
fn typed_ed25519_uses_the_existing_key_handle() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("typed-ed25519.key");
    let key = signing_key_file::init_typed(&path, SCHEME_ED25519).unwrap();
    let out = identity(&path);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(
        node_line(&out),
        hex::encode(signing_key_file::signer_handle(&key))
    );
}

#[test]
fn sync_on_a_missing_key_creates_nothing_and_gives_no_generation_advice() {
    let directory = tempfile::tempdir().unwrap();
    let pile = directory.path().join("scratch.pile");
    std::fs::File::create(&pile).unwrap();
    let path = directory.path().join("absent.key");
    let pile_before = std::fs::read(&pile).unwrap();

    let output = trible(
        &["pile", "net", "sync", "--duration", "1", "--key"],
        &[&path, &pile],
    );
    assert!(
        !output.status.success(),
        "stdout:\n{}",
        text(&output.stdout)
    );
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains(&path.display().to_string()),
        "the error names the file; {stderr}"
    );
    assert!(
        stderr.contains("nothing was created"),
        "the error says nothing was created; {stderr}"
    );
    assert!(!path.exists(), "sync created {}", path.display());
    // A missing existing identity is never answered with "generate a
    // replacement": a new key is a different identity, not the missing one.
    assert!(
        !stderr.contains("signing-key init") && !stderr.to_lowercase().contains("create a"),
        "no generation advice; {stderr}"
    );
    assert!(!stderr.contains("node: "), "no endpoint started; {stderr}");
    assert_eq!(
        std::fs::read(&pile).unwrap(),
        pile_before,
        "the pile is untouched"
    );
}
