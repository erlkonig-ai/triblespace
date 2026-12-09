//! A production /38 endpoint runs as the node's own typed ML-DSA-44 key.
//!
//! `net sync` refuses an untyped legacy Ed25519 file and a typed Ed25519 file
//! before it binds anything and before it writes to the pile, and its
//! diagnostic names the command that makes the supported key and the explicit
//! migration. Nothing is derived, replaced or generated. `net identity` keeps
//! inspecting a legacy file, and says it is no endpoint.
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use triblespace_core::signing::SCHEME_ED25519;
use triblespace_core::signing_key_file;

fn trible(args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_trible"));
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if name == "PILE" || name == "PERSONA" || name.starts_with("TRIBLESPACE_") {
            command.env_remove(key);
        }
    }
    command.args(args).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn listing(dir: &Path) -> Vec<PathBuf> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    names.sort();
    names
}

/// `net sync` with the key at `key` on an empty pile beside it: refused, with
/// the pile, the key and the directory exactly as they were.
fn sync_is_refused(dir: &Path, key: &Path) -> String {
    let pile = dir.join("node.pile");
    std::fs::File::create(&pile).unwrap();
    let pile_before = std::fs::read(&pile).unwrap();
    let key_before = std::fs::read(key).unwrap();
    let files_before = listing(dir);
    let output = trible(&[
        "pile",
        "net",
        "sync",
        pile.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
        "--bind",
        "127.0.0.1:0",
        "--provider-publication-budget",
        "0",
        "--duration",
        "2",
    ]);
    let stderr = text(&output.stderr);
    let stdout = text(&output.stdout);
    println!("stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(!output.status.success(), "refused; stderr:\n{stderr}");
    assert!(
        !stderr.contains("bound:") && !stdout.contains("bound:"),
        "refused before binding:\n{stderr}"
    );
    assert_eq!(std::fs::read(&pile).unwrap(), pile_before, "no pile write");
    assert_eq!(
        std::fs::read(key).unwrap(),
        key_before,
        "the key is unchanged"
    );
    assert_eq!(listing(dir), files_before, "nothing is created or renamed");
    assert!(
        stderr.contains("trible pile signing-key init --scheme ml-dsa-44"),
        "names the command that makes the supported key:\n{stderr}"
    );
    assert!(
        stderr.contains("migrat"),
        "points at explicit migration:\n{stderr}"
    );
    stderr
}

#[test]
fn net_sync_refuses_an_untyped_legacy_key_before_binding_or_writing() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("self.key");
    signing_key_file::init(&key).unwrap();
    let stderr = sync_is_refused(dir.path(), &key);
    assert!(stderr.contains("untyped legacy Ed25519"), "{stderr}");
}

#[test]
fn net_sync_refuses_a_typed_ed25519_key_before_binding_or_writing() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("self.key");
    signing_key_file::init_typed(&key, SCHEME_ED25519).unwrap();
    sync_is_refused(dir.path(), &key);
}

#[test]
fn the_key_signing_key_init_makes_is_the_endpoint_net_identity_names() {
    let dir = tempfile::tempdir().unwrap();
    let pile = dir.path().join("node.pile");
    std::fs::File::create(&pile).unwrap();
    let key = dir.path().join("node.key");
    let init = trible(&[
        "pile",
        "signing-key",
        "init",
        pile.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
        "--scheme",
        "ml-dsa-44",
    ]);
    assert!(init.status.success(), "{}", text(&init.stderr));
    let handle = hex::encode(signing_key_file::signer_handle(
        &signing_key_file::load_typed(&key).unwrap(),
    ));
    let identity = trible(&["pile", "net", "identity", "--key", key.to_str().unwrap()]);
    let stdout = text(&identity.stdout);
    assert!(identity.status.success(), "{}", text(&identity.stderr));
    assert!(stdout.contains(&format!("node: {handle}")), "{stdout}");
    assert!(stdout.contains("typed ML-DSA-44"), "{stdout}");
}

#[test]
fn net_identity_names_no_endpoint_for_a_legacy_key_and_signing_key_show_still_reads_it() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("self.key");
    let legacy = signing_key_file::init(&key).unwrap();
    let before = std::fs::read(&key).unwrap();
    let output = trible(&["pile", "net", "identity", "--key", key.to_str().unwrap()]);
    let stdout = text(&output.stdout);
    let stderr = text(&output.stderr);
    println!("{stdout}\n{stderr}");
    assert!(!output.status.success(), "no endpoint: {stdout}");
    assert!(!stdout.contains("node: "), "no derived endpoint: {stdout}");
    assert!(stderr.contains("untyped legacy Ed25519"), "{stderr}");
    assert!(
        stderr.contains("trible pile signing-key init --scheme ml-dsa-44"),
        "{stderr}"
    );
    assert!(stderr.contains("migrat"), "{stderr}");
    assert_eq!(std::fs::read(&key).unwrap(), before);

    // Offline inspection of the legacy key keeps working.
    let show = trible(&[
        "pile",
        "signing-key",
        "show",
        "--legacy-ed25519",
        key.to_str().unwrap(),
    ]);
    let shown = text(&show.stdout);
    assert!(show.status.success(), "{}", text(&show.stderr));
    assert!(
        shown
            .to_uppercase()
            .contains(&hex::encode_upper(legacy.verifying_key().to_bytes())),
        "{shown}"
    );
    assert_eq!(std::fs::read(&key).unwrap(), before);
}

#[test]
fn net_identity_help_describes_the_refusal_not_a_derivation() {
    let output = trible(&["pile", "net", "identity", "--help"]);
    let help = text(&output.stdout);
    assert!(output.status.success(), "{}", text(&output.stderr));
    let flat = help.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(!flat.contains("placeholder"), "no derivation remains: {flat}");
    assert!(!flat.contains("derivation"), "no derivation remains: {flat}");
    assert!(flat.contains("untyped legacy Ed25519"), "{flat}");
    assert!(flat.contains("refuse"), "says it refuses a legacy key: {flat}");
    assert!(flat.contains("no endpoint"), "{flat}");
}
